// SPDX-License-Identifier: Apache-2.0
import {
  ListObjectsV2Command,
  HeadObjectCommand,
} from '@aws-sdk/client-s3';
import { S3Config } from '../types.js';
import { createS3Client } from '../utils/api.js';

export interface ListObjectsArgs {
  bucket: string;
  region?: string;
  prefix?: string;
  maxKeys?: number;
  flagSensitive?: boolean;
}

// Patterns that indicate potentially sensitive data
const SENSITIVE_PATTERNS: { pattern: RegExp; label: string; severity: 'HIGH' | 'MEDIUM' }[] = [
  // Credentials & keys
  { pattern: /\.pem$|\.key$|\.p12$|\.pfx$|\.jks$/i, label: 'Certificate/Key file', severity: 'HIGH' },
  { pattern: /credentials|\.aws\//i, label: 'AWS credentials', severity: 'HIGH' },
  { pattern: /private[\-_]?key|id_rsa|id_ecdsa|id_ed25519/i, label: 'SSH/Private key', severity: 'HIGH' },
  { pattern: /secret[\-_]?key|api[\-_]?key|access[\-_]?key/i, label: 'API/secret key', severity: 'HIGH' },
  { pattern: /password|passwd|shadow/i, label: 'Password file', severity: 'HIGH' },
  { pattern: /\.env$|\.env\./i, label: 'Environment variables file', severity: 'HIGH' },
  // Backups & archives with sensitive names
  { pattern: /backup|\.bak$|\.dump$|\.sql$|\.db$/i, label: 'Database backup', severity: 'HIGH' },
  { pattern: /\/etc\/|\/shadow|\/passwd/i, label: 'System config file path', severity: 'HIGH' },
  // Logs
  { pattern: /access[\-_.]log|auth\.log|syslog|secure\.log/i, label: 'System/auth log', severity: 'MEDIUM' },
  { pattern: /cloudtrail|flowlog|vpcflow/i, label: 'Audit log', severity: 'MEDIUM' },
  // PII / sensitive data
  { pattern: /ssn|social[\-_]?security|credit[\-_]?card|passport/i, label: 'PII data indicator', severity: 'HIGH' },
  { pattern: /\.(csv|xlsx?|json)$/i, label: 'Data export file', severity: 'MEDIUM' },
  // Config
  { pattern: /config\.json|settings\.json|application\.yml|appsettings/i, label: 'App config file', severity: 'MEDIUM' },
  { pattern: /terraform\.tfstate|\.tfvars/i, label: 'Terraform state/vars', severity: 'HIGH' },
  { pattern: /kubeconfig|kube[\-_]?config/i, label: 'Kubernetes config', severity: 'HIGH' },
  { pattern: /docker[\-_]?compose|dockerfile/i, label: 'Container config', severity: 'MEDIUM' },
];

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function checkSensitive(key: string): { isSensitive: boolean; label: string; severity: 'HIGH' | 'MEDIUM' } | null {
  for (const { pattern, label, severity } of SENSITIVE_PATTERNS) {
    if (pattern.test(key)) {
      return { isSensitive: true, label, severity };
    }
  }
  return null;
}

export async function handleListObjects(
  config: S3Config,
  args: ListObjectsArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createS3Client(config, region);
  const maxKeys = Math.min(args.maxKeys ?? 100, 1000);
  const flagSensitive = args.flagSensitive ?? true;

  const lines: string[] = [];
  lines.push(`S3 Object Listing`);
  lines.push(`Bucket: ${args.bucket}`);
  lines.push(`Region: ${region}`);
  if (args.prefix) lines.push(`Prefix: ${args.prefix}`);
  lines.push(`Max:    ${maxKeys} objects`);
  lines.push('');

  const resp = await client.send(
    new ListObjectsV2Command({
      Bucket: args.bucket,
      Prefix: args.prefix,
      MaxKeys: maxKeys,
    })
  );

  const objects = resp.Contents ?? [];
  if (objects.length === 0) {
    lines.push('No objects found.');
    if (args.prefix) lines.push(`(No objects with prefix "${args.prefix}")`);
    return lines.join('\n');
  }

  const totalSize = objects.reduce((sum, o) => sum + (o.Size ?? 0), 0);
  lines.push(`Objects: ${objects.length}${resp.IsTruncated ? '+' : ''} | Total size: ${formatSize(totalSize)}`);
  if (resp.IsTruncated) {
    lines.push(`⚠️  Results truncated. Use prefix filter or increase max_keys to see more.`);
  }
  lines.push('');

  const sensitiveFindings: { key: string; label: string; severity: string; size: string }[] = [];
  const highRisk: string[] = [];
  const mediumRisk: string[] = [];
  const normal: string[] = [];

  for (const obj of objects) {
    const key = obj.Key ?? '';
    const size = formatSize(obj.Size ?? 0);
    const modified = obj.LastModified?.toISOString().replace('T', ' ').substring(0, 16) ?? 'N/A';
    const storageClass = obj.StorageClass ?? 'STANDARD';

    const sensitive = flagSensitive ? checkSensitive(key) : null;

    if (sensitive) {
      sensitiveFindings.push({ key, label: sensitive.label, severity: sensitive.severity, size });
      if (sensitive.severity === 'HIGH') {
        highRisk.push(`🔴 [${sensitive.label}] ${key}  (${size}, ${modified})`);
      } else {
        mediumRisk.push(`🟡 [${sensitive.label}] ${key}  (${size}, ${modified})`);
      }
    } else {
      normal.push(`   ${key}  (${size}, ${modified}${storageClass !== 'STANDARD' ? `, ${storageClass}` : ''})`);
    }
  }

  if (sensitiveFindings.length > 0) {
    lines.push(`⚠️  SENSITIVE FILES DETECTED: ${sensitiveFindings.filter((f) => f.severity === 'HIGH').length} HIGH, ${sensitiveFindings.filter((f) => f.severity === 'MEDIUM').length} MEDIUM`);
    lines.push('');

    if (highRisk.length > 0) {
      lines.push('🔴 HIGH RISK FILES:');
      lines.push(...highRisk);
      lines.push('');
    }
    if (mediumRisk.length > 0) {
      lines.push('🟡 MEDIUM RISK FILES:');
      lines.push(...mediumRisk);
      lines.push('');
    }
    lines.push('─────────────────────────────────────────────');
    lines.push('');
  }

  if (normal.length > 0) {
    lines.push('Other Objects:');
    lines.push(...normal);
  }

  if (sensitiveFindings.length > 0) {
    lines.push('');
    lines.push('DATA EXFILTRATION RISK ASSESSMENT:');
    if (highRisk.length > 0) {
      lines.push('  🔴 HIGH: Credential/key files found. If this bucket is public, credentials may be exposed.');
      lines.push('     Immediate actions: verify bucket policy/ACL, rotate any exposed credentials.');
    }
    lines.push('');
    lines.push('  Use get_bucket_policy and get_bucket_acl to check if these files are publicly accessible.');
  }

  return lines.join('\n');
}

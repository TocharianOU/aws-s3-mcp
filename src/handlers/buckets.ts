// SPDX-License-Identifier: Apache-2.0
import {
  ListBucketsCommand,
  GetBucketLocationCommand,
  GetBucketEncryptionCommand,
  GetBucketVersioningCommand,
  GetBucketLoggingCommand,
  GetPublicAccessBlockCommand,
  GetBucketPolicyStatusCommand,
  GetBucketAclCommand,
} from '@aws-sdk/client-s3';
import { S3Config } from '../types.js';
import { createS3Client } from '../utils/api.js';

export interface ListBucketsArgs {
  region?: string;
  includeDetails?: boolean;
  publicOnly?: boolean;
}

interface BucketDetail {
  name: string;
  region: string;
  created: string;
  isPublic: boolean;
  publicVia: string[];
  encrypted: boolean;
  encryptionAlgo: string;
  versioning: string;
  loggingEnabled: boolean;
  blockPublicAccess: boolean;
}

async function getBucketRegion(client: ReturnType<typeof createS3Client>, bucket: string): Promise<string> {
  try {
    const resp = await client.send(new GetBucketLocationCommand({ Bucket: bucket }));
    return resp.LocationConstraint ?? 'us-east-1';
  } catch {
    return 'unknown';
  }
}

async function getBucketDetail(
  config: S3Config,
  bucket: string,
  region: string
): Promise<BucketDetail> {
  const client = createS3Client(config, region === 'unknown' ? undefined : region);
  const detail: BucketDetail = {
    name: bucket,
    region,
    created: '',
    isPublic: false,
    publicVia: [],
    encrypted: false,
    encryptionAlgo: 'NONE',
    versioning: 'Disabled',
    loggingEnabled: false,
    blockPublicAccess: false,
  };

  // Public access block
  try {
    const pab = await client.send(new GetPublicAccessBlockCommand({ Bucket: bucket }));
    const cfg = pab.PublicAccessBlockConfiguration;
    const allBlocked =
      (cfg?.BlockPublicAcls ?? false) &&
      (cfg?.BlockPublicPolicy ?? false) &&
      (cfg?.IgnorePublicAcls ?? false) &&
      (cfg?.RestrictPublicBuckets ?? false);
    detail.blockPublicAccess = allBlocked;
  } catch {
    detail.blockPublicAccess = false;
  }

  // Policy public status
  try {
    const ps = await client.send(new GetBucketPolicyStatusCommand({ Bucket: bucket }));
    if (ps.PolicyStatus?.IsPublic) {
      detail.isPublic = true;
      detail.publicVia.push('bucket policy');
    }
  } catch {
    // No policy or access denied
  }

  // ACL
  if (!detail.blockPublicAccess) {
    try {
      const acl = await client.send(new GetBucketAclCommand({ Bucket: bucket }));
      for (const grant of acl.Grants ?? []) {
        const grantee = grant.Grantee;
        if (
          grantee?.URI === 'http://acs.amazonaws.com/groups/global/AllUsers' ||
          grantee?.URI === 'http://acs.amazonaws.com/groups/global/AuthenticatedUsers'
        ) {
          detail.isPublic = true;
          const label =
            grantee.URI.includes('AllUsers') ? 'ACL:AllUsers' : 'ACL:AuthenticatedUsers';
          detail.publicVia.push(`${label}(${grant.Permission})`);
        }
      }
    } catch {
      // Access denied
    }
  }

  // Encryption
  try {
    const enc = await client.send(new GetBucketEncryptionCommand({ Bucket: bucket }));
    const rules = enc.ServerSideEncryptionConfiguration?.Rules ?? [];
    if (rules.length > 0) {
      detail.encrypted = true;
      const algo = rules[0]?.ApplyServerSideEncryptionByDefault?.SSEAlgorithm ?? 'AES256';
      const kmsMaster = rules[0]?.ApplyServerSideEncryptionByDefault?.KMSMasterKeyID;
      detail.encryptionAlgo =
        algo === 'aws:kms' ? `KMS${kmsMaster ? ' (CMK)' : ' (AWS managed)'}` : algo;
    }
  } catch {
    detail.encrypted = false;
  }

  // Versioning
  try {
    const ver = await client.send(new GetBucketVersioningCommand({ Bucket: bucket }));
    detail.versioning = ver.Status ?? 'Disabled';
  } catch {
    detail.versioning = 'Unknown';
  }

  // Logging
  try {
    const log = await client.send(new GetBucketLoggingCommand({ Bucket: bucket }));
    detail.loggingEnabled = !!log.LoggingEnabled?.TargetBucket;
  } catch {
    detail.loggingEnabled = false;
  }

  return detail;
}

export async function handleListBuckets(
  config: S3Config,
  args: ListBucketsArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createS3Client(config, region);

  const listResp = await client.send(new ListBucketsCommand({}));
  const buckets = listResp.Buckets ?? [];

  if (buckets.length === 0) {
    return ['S3 Buckets', 'No S3 buckets found in this account.'].join('\n');
  }

  const lines: string[] = [];
  lines.push(`S3 Bucket Inventory (${buckets.length} total)`);
  lines.push(`Owner: ${listResp.Owner?.DisplayName ?? listResp.Owner?.ID ?? 'unknown'}`);
  lines.push('');

  if (!args.includeDetails) {
    // Quick list mode
    for (const b of buckets) {
      lines.push(`  • ${b.Name}  (created: ${b.CreationDate?.toISOString().substring(0, 10) ?? 'N/A'})`);
    }
    lines.push('');
    lines.push(`Tip: Use include_details: true for full security analysis (encryption, public access, ACL, versioning, logging).`);
    lines.push(`Use get_bucket_policy / get_bucket_acl for specific buckets.`);
    lines.push(`Use list_objects to enumerate bucket contents.`);
    return lines.join('\n');
  }

  // Detailed analysis — parallel fetch
  lines.push('Fetching security details for all buckets (this may take a moment)...');
  lines.push('');

  const bucketNames = buckets.map((b) => b.Name ?? '');
  const bucketCreated: Record<string, string> = {};
  for (const b of buckets) {
    bucketCreated[b.Name ?? ''] = b.CreationDate?.toISOString().substring(0, 10) ?? 'N/A';
  }

  // Get regions in parallel first
  const regionMap: Record<string, string> = {};
  await Promise.all(
    bucketNames.map(async (name) => {
      regionMap[name] = await getBucketRegion(client, name);
    })
  );

  // Get full details in parallel (batched to avoid rate limiting)
  const BATCH = 10;
  const details: BucketDetail[] = [];
  for (let i = 0; i < bucketNames.length; i += BATCH) {
    const batch = bucketNames.slice(i, i + BATCH);
    const batchDetails = await Promise.all(
      batch.map((name) => getBucketDetail(config, name, regionMap[name] ?? 'us-east-1'))
    );
    details.push(...batchDetails);
  }

  // Set creation dates
  for (const d of details) {
    d.created = bucketCreated[d.name] ?? 'N/A';
  }

  const filteredDetails = args.publicOnly ? details.filter((d) => d.isPublic) : details;

  // Summary
  const publicCount = details.filter((d) => d.isPublic).length;
  const unencryptedCount = details.filter((d) => !d.encrypted).length;
  const noLoggingCount = details.filter((d) => !d.loggingEnabled).length;
  const noVersioningCount = details.filter((d) => d.versioning !== 'Enabled').length;

  if (publicCount > 0) lines.push(`🔴 ${publicCount} PUBLICLY ACCESSIBLE bucket(s)`);
  if (unencryptedCount > 0) lines.push(`⚠️  ${unencryptedCount} UNENCRYPTED bucket(s)`);
  if (noLoggingCount > 0) lines.push(`⚠️  ${noLoggingCount} bucket(s) without access logging`);
  if (noVersioningCount > 0) lines.push(`ℹ️  ${noVersioningCount} bucket(s) without versioning`);
  lines.push('');

  for (const d of filteredDetails) {
    const publicIcon = d.isPublic ? '🔴' : '✅';
    const encIcon = d.encrypted ? '🔒' : '🔓';
    lines.push(`${publicIcon} ${d.name}`);
    lines.push(`  Region:       ${d.region}  |  Created: ${d.created}`);
    if (d.isPublic) {
      lines.push(`  ⚠️  PUBLIC via: ${d.publicVia.join(', ')}`);
    }
    lines.push(`  ${encIcon} Encryption: ${d.encryptionAlgo}`);
    lines.push(`  Public Block: ${d.blockPublicAccess ? '✅ All blocked' : '❌ NOT fully blocked'}`);
    lines.push(`  Versioning:   ${d.versioning}`);
    lines.push(`  Logging:      ${d.loggingEnabled ? '✅ Enabled' : '❌ Disabled'}`);
    lines.push('');
  }

  if (publicCount > 0) {
    lines.push('─────────────────────────────────────────────');
    lines.push('🔴 PUBLIC BUCKET RISK:');
    lines.push('  Public S3 buckets can expose sensitive data to the entire internet.');
    lines.push('  Use get_bucket_policy and get_bucket_acl to analyze exact exposure.');
    lines.push('  Use list_objects to see what data is accessible.');
  }

  return lines.join('\n');
}

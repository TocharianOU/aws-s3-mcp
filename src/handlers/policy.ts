// SPDX-License-Identifier: Apache-2.0
import {
  GetBucketPolicyCommand,
  GetBucketAclCommand,
  GetPublicAccessBlockCommand,
} from '@aws-sdk/client-s3';
import { S3Config } from '../types.js';
import { createS3Client } from '../utils/api.js';

export interface GetBucketPolicyArgs {
  bucket: string;
  region?: string;
}

export interface GetBucketAclArgs {
  bucket: string;
  region?: string;
}

// ─── Policy Analysis ─────────────────────────────────────────────────────────

interface PolicyStatement {
  Sid?: string;
  Effect: string;
  Principal?: unknown;
  Action?: unknown;
  Resource?: unknown;
  Condition?: unknown;
}

function analyzePolicyStatement(stmt: PolicyStatement): { risk: string; findings: string[] } {
  const findings: string[] = [];
  let risk = 'LOW';

  const principal = stmt.Principal;
  const effect = stmt.Effect;
  const actions = Array.isArray(stmt.Action)
    ? stmt.Action
    : typeof stmt.Action === 'string'
    ? [stmt.Action]
    : [];

  // Check for wildcard principal
  const isWildcardPrincipal =
    principal === '*' ||
    (typeof principal === 'object' &&
      principal !== null &&
      'AWS' in principal &&
      (principal as Record<string, unknown>)['AWS'] === '*');

  const isAllow = effect === 'Allow';

  if (isAllow && isWildcardPrincipal) {
    risk = 'HIGH';
    findings.push('🔴 CRITICAL: Principal "*" (anyone) + Effect Allow = PUBLIC ACCESS');
  }

  // Check for sensitive actions
  const sensitiveActions = ['s3:GetObject', 's3:PutObject', 's3:DeleteObject', 's3:*', 's3:ListBucket'];
  const matchedActions = actions.filter((a) =>
    sensitiveActions.some((sa) => a === sa || a === '*')
  );
  if (matchedActions.length > 0 && isAllow && isWildcardPrincipal) {
    findings.push(`  Actions exposed: ${matchedActions.join(', ')}`);
  }

  // Cross-account
  if (
    isAllow &&
    typeof principal === 'object' &&
    principal !== null &&
    !isWildcardPrincipal
  ) {
    const awsPrincipals = (principal as Record<string, unknown>)['AWS'];
    const allPrincipals = Array.isArray(awsPrincipals)
      ? awsPrincipals
      : awsPrincipals
      ? [awsPrincipals]
      : [];
    const externalAccounts = allPrincipals.filter(
      (p) => typeof p === 'string' && p.includes('arn:aws') && !p.includes(':root')
    );
    if (externalAccounts.length > 0) {
      risk = risk === 'HIGH' ? 'HIGH' : 'MEDIUM';
      findings.push(`🟡 Cross-account access granted to: ${externalAccounts.join(', ')}`);
    }
  }

  // Condition check (mitigating factor)
  if (stmt.Condition) {
    findings.push(`  ✅ Condition present (may restrict access): ${JSON.stringify(stmt.Condition).substring(0, 100)}`);
    if (risk === 'HIGH') risk = 'MEDIUM'; // Condition reduces risk
  }

  if (findings.length === 0 && isAllow) {
    findings.push(`  Effect: Allow | Actions: ${actions.slice(0, 3).join(', ')}${actions.length > 3 ? '...' : ''}`);
  } else if (effect === 'Deny') {
    findings.push(`  Effect: Deny (restricts access) | Actions: ${actions.slice(0, 3).join(', ')}`);
    risk = 'LOW';
  }

  return { risk, findings };
}

export async function handleGetBucketPolicy(
  config: S3Config,
  args: GetBucketPolicyArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createS3Client(config, region);

  const lines: string[] = [];
  lines.push(`S3 Bucket Policy Analysis`);
  lines.push(`Bucket: ${args.bucket}`);
  lines.push(`Region: ${region}`);
  lines.push('');

  // Check public access block first
  try {
    const pab = await client.send(new GetPublicAccessBlockCommand({ Bucket: args.bucket }));
    const cfg = pab.PublicAccessBlockConfiguration;
    const allBlocked =
      (cfg?.BlockPublicAcls ?? false) &&
      (cfg?.BlockPublicPolicy ?? false) &&
      (cfg?.IgnorePublicAcls ?? false) &&
      (cfg?.RestrictPublicBuckets ?? false);
    if (allBlocked) {
      lines.push('✅ Public Access Block: ALL settings enabled (policy cannot make bucket public)');
    } else {
      const disabled = [];
      if (!cfg?.BlockPublicAcls) disabled.push('BlockPublicAcls');
      if (!cfg?.BlockPublicPolicy) disabled.push('BlockPublicPolicy');
      if (!cfg?.IgnorePublicAcls) disabled.push('IgnorePublicAcls');
      if (!cfg?.RestrictPublicBuckets) disabled.push('RestrictPublicBuckets');
      lines.push(`⚠️  Public Access Block: INCOMPLETE – disabled: ${disabled.join(', ')}`);
    }
    lines.push('');
  } catch {
    lines.push('⚠️  Public Access Block: unable to retrieve (may not be configured)');
    lines.push('');
  }

  // Get bucket policy
  let policyDoc: { Statement?: PolicyStatement[] } | null = null;
  try {
    const policyResp = await client.send(new GetBucketPolicyCommand({ Bucket: args.bucket }));
    if (policyResp.Policy) {
      policyDoc = JSON.parse(policyResp.Policy) as { Statement?: PolicyStatement[] };
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('NoSuchBucketPolicy') || msg.includes('The bucket policy does not exist')) {
      lines.push('ℹ️  No bucket policy configured.');
      lines.push('   Note: Without a policy, access is controlled by ACLs and Public Access Block settings.');
    } else {
      lines.push(`Error retrieving policy: ${msg}`);
    }
    return lines.join('\n');
  }

  if (!policyDoc?.Statement?.length) {
    lines.push('ℹ️  Bucket policy exists but contains no statements.');
    return lines.join('\n');
  }

  const statements = policyDoc.Statement;
  lines.push(`Policy Statements (${statements.length}):`);
  lines.push('');

  let overallRisk = 'LOW';
  for (let i = 0; i < statements.length; i++) {
    const stmt = statements[i];
    const { risk, findings } = analyzePolicyStatement(stmt);
    if (risk === 'HIGH') overallRisk = 'HIGH';
    else if (risk === 'MEDIUM' && overallRisk !== 'HIGH') overallRisk = 'MEDIUM';

    const riskIcon = risk === 'HIGH' ? '🔴' : risk === 'MEDIUM' ? '🟡' : '🔵';
    lines.push(`${riskIcon} Statement ${i + 1}${stmt.Sid ? ` (${stmt.Sid})` : ''}`);
    lines.push(...findings);
    lines.push('');
  }

  // Raw policy (truncated)
  lines.push('─────────────────────────────────────────────');
  const rawPolicy = JSON.stringify(policyDoc, null, 2);
  if (rawPolicy.length > 2000) {
    lines.push('Raw Policy (truncated to 2000 chars):');
    lines.push(rawPolicy.substring(0, 2000) + '\n... (use break_token_rule:true for full output)');
  } else {
    lines.push('Raw Policy:');
    lines.push(rawPolicy);
  }

  lines.push('');
  lines.push(`Overall Policy Risk: ${overallRisk === 'HIGH' ? '🔴 HIGH' : overallRisk === 'MEDIUM' ? '🟡 MEDIUM' : '🔵 LOW'}`);

  return lines.join('\n');
}

// ─── ACL Analysis ─────────────────────────────────────────────────────────────

export async function handleGetBucketAcl(
  config: S3Config,
  args: GetBucketAclArgs
): Promise<string> {
  const region = args.region ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const client = createS3Client(config, region);

  const lines: string[] = [];
  lines.push(`S3 Bucket ACL Analysis`);
  lines.push(`Bucket: ${args.bucket}`);
  lines.push(`Region: ${region}`);
  lines.push('');

  const aclResp = await client.send(new GetBucketAclCommand({ Bucket: args.bucket }));

  const owner = aclResp.Owner;
  lines.push(`Owner: ${owner?.DisplayName ?? owner?.ID ?? 'unknown'}`);
  lines.push('');

  const grants = aclResp.Grants ?? [];
  if (grants.length === 0) {
    lines.push('No ACL grants found.');
    return lines.join('\n');
  }

  lines.push(`ACL Grants (${grants.length}):`);
  lines.push('');

  let hasPublicGrant = false;
  for (const grant of grants) {
    const grantee = grant.Grantee;
    const permission = grant.Permission ?? 'UNKNOWN';

    if (grantee?.URI === 'http://acs.amazonaws.com/groups/global/AllUsers') {
      hasPublicGrant = true;
      lines.push(`🔴 CRITICAL: AllUsers (public internet) → ${permission}`);
      lines.push('   This means ANYONE on the internet has this permission on the bucket');
    } else if (grantee?.URI === 'http://acs.amazonaws.com/groups/global/AuthenticatedUsers') {
      hasPublicGrant = true;
      lines.push(`🟡 HIGH: AuthenticatedUsers (ALL AWS accounts) → ${permission}`);
      lines.push('   Any AWS account holder (200M+ users) has this permission');
    } else if (grantee?.Type === 'CanonicalUser') {
      const isOwner = grantee.ID === owner?.ID;
      lines.push(`✅ Owner/Canonical: ${grantee.DisplayName ?? grantee.ID?.substring(0, 20) + '...'}${isOwner ? ' (bucket owner)' : ' ⚠️ DIFFERENT user'} → ${permission}`);
    } else {
      lines.push(`🔵 Other: ${grantee?.URI ?? grantee?.EmailAddress ?? grantee?.ID ?? 'unknown'} → ${permission}`);
    }
    lines.push('');
  }

  if (hasPublicGrant) {
    lines.push('─────────────────────────────────────────────');
    lines.push('🔴 REMEDIATION:');
    lines.push('  1. Enable all Public Access Block settings on the bucket');
    lines.push('  2. Remove public ACL grants (or use bucket policy to restrict access)');
    lines.push('  3. Set bucket ownership to "Bucket owner enforced" to disable ACLs entirely');
  }

  return lines.join('\n');
}

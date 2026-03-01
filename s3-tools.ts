// SPDX-License-Identifier: Apache-2.0
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { S3Config } from './src/types.js';
import { handleListBuckets } from './src/handlers/buckets.js';
import { handleGetBucketPolicy, handleGetBucketAcl } from './src/handlers/policy.js';
import { handleListObjects } from './src/handlers/objects.js';
import { checkTokenLimit } from './src/utils/token-limiter.js';

const DEFAULT_MAX_TOKENS = Number(process.env.MAX_TOKEN_CALL ?? 20000);

export function registerS3Tools(server: McpServer, config: S3Config) {
  // ── list_buckets ──────────────────────────────────────────────────────────
  server.tool(
    'list_buckets',
    'List all S3 buckets in the account. With include_details:true, performs a full security audit: public access status, encryption, versioning, access logging, and ACL/policy exposure flags. Use public_only:true to focus on exposed buckets.',
    {
      region: z.string().optional().describe('AWS region for the API call (bucket list is global, default: configured region).'),
      include_details: z
        .boolean()
        .optional()
        .describe(
          'Fetch full security details for every bucket: public access block, encryption, versioning, logging. Slower but comprehensive. Default: false (quick list).'
        ),
      public_only: z
        .boolean()
        .optional()
        .describe('When used with include_details:true, only show publicly accessible buckets. Default: false.'),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ region, include_details, public_only, max_tokens, break_token_rule }) => {
      try {
        const result = await handleListBuckets(config, {
          region,
          includeDetails: include_details,
          publicOnly: public_only,
        });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );

  // ── get_bucket_policy ─────────────────────────────────────────────────────
  server.tool(
    'get_bucket_policy',
    'Retrieve and analyze an S3 bucket policy for public/cross-account access risks. Identifies statements with wildcard Principal ("*"), dangerous Allow actions (s3:GetObject on *), and cross-account grants. Also checks Public Access Block configuration.',
    {
      bucket: z.string().describe('S3 bucket name (e.g. "my-company-logs").'),
      region: z
        .string()
        .optional()
        .describe('Bucket region (e.g. us-east-1). Required for cross-region buckets.'),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ bucket, region, max_tokens, break_token_rule }) => {
      try {
        const result = await handleGetBucketPolicy(config, { bucket, region });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );

  // ── get_bucket_acl ────────────────────────────────────────────────────────
  server.tool(
    'get_bucket_acl',
    'Retrieve and analyze an S3 bucket ACL (Access Control List). Flags grants to AllUsers (public internet) and AuthenticatedUsers (all AWS accounts) which indicate public exposure. Shows owner and all grantees with their permissions.',
    {
      bucket: z.string().describe('S3 bucket name.'),
      region: z
        .string()
        .optional()
        .describe('Bucket region. Required for cross-region buckets.'),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ bucket, region, max_tokens, break_token_rule }) => {
      try {
        const result = await handleGetBucketAcl(config, { bucket, region });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );

  // ── list_objects ──────────────────────────────────────────────────────────
  server.tool(
    'list_objects',
    'List objects in an S3 bucket and automatically flag sensitive files: credentials (.pem/.key/.env), database backups (.sql/.dump), Terraform state files, SSH keys, app config files, PII data indicators. Critical for data exfiltration investigations.',
    {
      bucket: z.string().describe('S3 bucket name.'),
      region: z
        .string()
        .optional()
        .describe('Bucket region. Required for cross-region buckets.'),
      prefix: z
        .string()
        .optional()
        .describe('Key prefix filter (like a folder path), e.g. "logs/2024/" or "backups/".'),
      max_keys: z
        .number()
        .optional()
        .describe('Maximum number of objects to list (default: 100, max: 1000).'),
      flag_sensitive: z
        .boolean()
        .optional()
        .describe('Auto-detect and flag sensitive file names/patterns (default: true).'),
      max_tokens: z.number().optional().describe(`Max output tokens. Default: ${DEFAULT_MAX_TOKENS}.`),
      break_token_rule: z.boolean().optional().describe('Bypass token limit check.'),
    },
    async ({ bucket, region, prefix, max_keys, flag_sensitive, max_tokens, break_token_rule }) => {
      try {
        const result = await handleListObjects(config, {
          bucket,
          region,
          prefix,
          maxKeys: max_keys,
          flagSensitive: flag_sensitive,
        });
        const check = checkTokenLimit(result, max_tokens ?? DEFAULT_MAX_TOKENS, break_token_rule);
        if (!check.allowed) return { content: [{ type: 'text', text: check.error! }], isError: true };
        return { content: [{ type: 'text', text: result }] };
      } catch (err: unknown) {
        return { content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }], isError: true };
      }
    }
  );
}

// SPDX-License-Identifier: Apache-2.0
import { S3Client } from '@aws-sdk/client-s3';
import { S3Config } from '../types.js';

export function createS3Client(config: S3Config, regionOverride?: string): S3Client {
  const region = regionOverride ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const timeout = config.timeout ?? 30000;

  const cfg: ConstructorParameters<typeof S3Client>[0] = {
    region,
    requestHandler: { requestTimeout: timeout } as Record<string, unknown>,
    // Force path-style for cross-region bucket operations
    forcePathStyle: false,
  };

  const accessKeyId = config.accessKeyId ?? process.env.AWS_ACCESS_KEY_ID;
  const secretAccessKey = config.secretAccessKey ?? process.env.AWS_SECRET_ACCESS_KEY;
  if (accessKeyId && secretAccessKey) {
    const sessionToken = config.sessionToken ?? process.env.AWS_SESSION_TOKEN;
    cfg.credentials = {
      accessKeyId,
      secretAccessKey,
      ...(sessionToken ? { sessionToken } : {}),
    };
  }
  return new S3Client(cfg);
}

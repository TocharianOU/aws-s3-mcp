// SPDX-License-Identifier: Apache-2.0
import { z } from 'zod';

export const S3ConfigSchema = z.object({
  accessKeyId: z.string().optional(),
  secretAccessKey: z.string().optional(),
  region: z.string().optional(),
  sessionToken: z.string().optional(),
  timeout: z.number().optional(),
});

export type S3Config = z.infer<typeof S3ConfigSchema>;

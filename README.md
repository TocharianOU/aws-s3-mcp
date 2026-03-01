# aws-s3-mcp

AWS S3 MCP Server for data exfiltration investigations and security audits.

## Tools

| Tool | Description |
|------|-------------|
| `list_buckets` | Bucket inventory with optional full security audit (public access, encryption, versioning, logging) |
| `get_bucket_policy` | Analyze bucket policy for public/cross-account access risks |
| `get_bucket_acl` | Analyze ACL for AllUsers/AuthenticatedUsers grants |
| `list_objects` | List objects; auto-flags sensitive files (.pem, .env, .sql, SSH keys, Terraform state, etc.) |

## Configuration

| Variable | Description |
|----------|-------------|
| `AWS_ACCESS_KEY_ID` | AWS access key |
| `AWS_SECRET_ACCESS_KEY` | AWS secret key |
| `AWS_DEFAULT_REGION` | Default region (e.g. `us-east-1`) |
| `AWS_SESSION_TOKEN` | Optional session token |
| `MAX_TOKEN_CALL` | Token limit per call (default: 20000) |

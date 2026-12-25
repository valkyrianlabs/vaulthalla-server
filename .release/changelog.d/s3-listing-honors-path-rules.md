- S3 gateway (security): ListObjects, ListObjectsV2 and ListMultipartUploads leave out what path overrides hide from the
  key's principal or from the key's own role, by the mount's rule; paging, KeyCount, IsTruncated and continuation tokens
  are those of a bucket holding only the visible keys.
- S3 gateway: a vault-allowlist key can be made for a principal whose access to the vault is an allow override.

## Fixes

A Cloudflare R2 bucket can be attached to a vault. The check of what a bucket supports failed on R2, so attaching was refused,
and it left a small test object under `.vaulthalla/probe/` in the bucket, which you can delete.

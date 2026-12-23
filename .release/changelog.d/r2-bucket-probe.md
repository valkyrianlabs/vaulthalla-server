- Fix the bucket probe on Cloudflare R2, which answers uploads with version ids but can't list versions: the probe failed
  there and left its test object in the bucket, so an R2 bucket could not be attached to a vault.

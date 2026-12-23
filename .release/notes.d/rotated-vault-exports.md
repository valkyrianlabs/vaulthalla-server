## Export the keys of rotated S3 vaults again

If you have ever rotated the key of a vault with a bucket (S3, R2 or B2), export its keys once more after this upgrade:
`vh vault keys export <vault>`. An export made after a rotation could lack the older key that parts of the bucket's encrypted
index still use. Recovering the vault from its bucket with such an export could then lose the names of some folders and
files. Nothing in your vaults or buckets is damaged, and vaults that were never rotated aren't affected.

Also fixed: while a rotation was running, a file edited but not yet uploaded was listed in the bucket's index under the wrong
key, so a recovery from the bucket couldn't open it.

## S3 vaults

**Storage tiers by directory.** One vault can now keep part of its files in another storage class than the rest, such as
old tapes in Glacier Deep Archive and everything else in Standard:

```bash
vh fs tier set media /tapes deep_archive
```

- Files added below the directory take its tier, on every way in. The nearest directory with a tier decides, else the
  vault's own. The tier stays with the directory when it is renamed or moved.
- `vh fs tier show` tells which tier a path has, where it is set, and which storage class a file has now.
- Files that are already stored stay as they are. `vh fs tier apply` rewrites them inside the bucket; it first shows how
  many there are and what replacing them early costs, and does it only with `--yes`.
- Changing it needs the same permission as the vault's own tier. It isn't in the web console yet.
- With a directory in a tier the price catalog has no price for, the cost of uploads to that vault is reported as
  unknown, and a price budget in `enforce` mode refuses them.

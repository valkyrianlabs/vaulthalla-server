## Vault keys

- `vh vault keys inspect` (`info`, `show`) shows when the key was last exported and which version, or `null`. It showed the
  current time and your own name as if you had just exported it. `exported_by` is gone from its output, because the
  server doesn't record who exported a key there.

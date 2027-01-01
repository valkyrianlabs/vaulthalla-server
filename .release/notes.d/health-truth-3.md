## Health

- **Findings name every vault.** "The buckets of vaults 4, 5, 6 and 7 aren't the ones they knew" has the vaults' names now, and so do
  the other storage and budget findings and `vh status`.
- **A changed setting is told in words:** `cooper changed device_server.remote from off to on` in `vh health events`, the console and the
  audit trail, where it had been the whole section as JSON and nobody's name. The value of a secret is left out.
- **Failed operations stand where they happened.** The trend dated them by the sample that counted them: minutes late for the
  server, up to an hour for a vault. What was recorded before keeps its place.
- **"Records are past their cleanup time" means it.** Sync history is cleaned once an hour and the audit trail once a day, so a busy
  server always had something just past its time. Now it takes two days of cleanups that left it, and a preview cache that is over its
  limit until the next round is no finding either.

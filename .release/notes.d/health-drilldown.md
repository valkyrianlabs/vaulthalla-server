## Health

- **`vh vault sync runs`** lists a vault's sync runs of the last 30 days: when each started, how long it took, how it ended, what it
  did and the error it ended with. Whoever may see the vault's sync health may see them.
- **When operations failed.** The server records how many file operations and uploads to shares failed over time, for each vault and
  for the whole server, from this version on. Until now there was only the total of the last 24 hours.
- **For clients of the API:** a health finding about failed operations names the newest failures, never cancelled ones, each with its
  record; a failed sync among the health events names its run; and the points of a trend have the
  lowest, average and highest value of their time beside the last one.

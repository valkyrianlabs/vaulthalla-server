## Health

- **A failed move or rename says why,** such as "the destination already exists": in the answer, in the operation queue and in Health,
  which had only said that the error names a file.
- **The Sync page tells of a sync that stopped early,** at a request limit or because the bucket isn't the one the vault knew. It had said
  "Nothing is being sent right now".
- **A vault's page shows what is wrong now.** The last stall stayed on it in red after the vault had recovered.
- **A run the server left in the middle** is shown with its last sign of life instead of "less than a second" and "0 B".
- Health's checks can be read in a window of 1024 pixels, and a server that just started is up for less than a minute, not "0 ms".
- "See its last syncs" gives the command that lists them, `vh vault sync runs`.

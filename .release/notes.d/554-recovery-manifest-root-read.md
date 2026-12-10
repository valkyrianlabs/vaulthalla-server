## Recovery

- **A bucket restore no longer guesses past a failed read.** If reading the bucket's manifest root fails while
  `vh vault recover` picks the key that opens it (a network or provider error), the restore now stops with that error so
  you can run it again, instead of going on in a way that could rebuild the vault without its names and folders.

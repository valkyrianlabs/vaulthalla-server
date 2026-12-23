## Performance

- An idle server no longer keeps a CPU core busy. Since 1.27.0 the service that starts mirrors looked for work without a
  pause instead of once a second, on every server, with or without linked servers.

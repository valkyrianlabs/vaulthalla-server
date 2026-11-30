## Documentation

- The command reference now has a page per `vh` namespace, with every command, option, type and default, and the
  configuration reference lists each `config.yaml` key with its built-in default. Both are checked against the
  source on every change, which corrected the documented token lifetimes (60 minutes and 7 days) and other defaults.
- `vh help` is more precise: `vh vault list` no longer marks its filters as required, defaults show as defaults, and
  every `vh s3-gateway` command has a description.

- CLI help: `vh vault list` no longer lists `--local`, `--s3` and `--json` as required; option defaults that were only
  in the help prose are stated as defaults; the `vh s3-gateway` commands without a description get one; `vault update`
  and `vault sync set` no longer show create's defaults.
- Docs: the CLI reference has one page per `vh` namespace and the configuration reference states each key's built-in
  default; both are checked against the source in CI (`pmdocs facts check`).

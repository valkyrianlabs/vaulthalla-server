## Uploads

- `vh fs put` takes files as large as every other upload does: up to `transfer.max_file_bytes`, by default just under
  64 GiB. It refused files over 2 GiB.
- `websocket_server.max_upload_size_mb` is gone from `config.yaml` and the console's settings. Nothing else followed it,
  and a value saved in the console was lost at the next restart. To limit uploads, set `transfer.max_file_bytes`.
- "Largest file to preview" keeps the value saved in the console: it fell back to 100 MiB at the next restart.

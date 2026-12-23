- vh fs put and the AI file tools follow transfer.max_file_bytes instead of websocket_server.max_upload_size_mb (2 GiB),
  which is removed; protocol 1's websocket_server.max_upload_size_bytes reports the transfer limit.
- config.yaml: http_preview_server's and s3_gateway's sizes are read back as they were saved.

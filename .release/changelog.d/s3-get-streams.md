- S3 gateway: GetObject, whole or ranged, sends the object as it reads the encrypted file, 256 KiB at a time, and stops
  reading when the client leaves; memory per request no longer depends on the object or range. Damage found mid-answer
  ends the connection short of Content-Length instead of answering with a body that looks complete.
- S3 gateway: at least 16 workers (two on hosts of up to five cores before, which four viewers behind one rclone mount
  could deadlock), and a connection that is idle or stalled for 60 seconds is closed: the socket timeouts that were
  meant to do this never fired.
- S3 gateway: a ranged GET makes 11 database transactions instead of 21, and a key's last use is written once a minute
  instead of on every request.
- Docs: a media server on another machine reads a vault through a read-only rclone mount over the S3 gateway.

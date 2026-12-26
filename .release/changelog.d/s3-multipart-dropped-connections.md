- S3 sync: a multipart part whose TLS handshake, name lookup or HTTP/2 stream fails is sent again instead of ending the
  upload; retries are per part (six, with backoff) within an allowance for the whole upload that its PUT limit and the
  conservative cost estimate include.
- S3 sync: the parts of an upload share one connection, and a stalled one fails its part after 60 seconds.

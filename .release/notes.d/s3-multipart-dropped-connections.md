## S3 and R2 sync

### A dropped connection no longer ends a large upload

Large files go up in parts, thousands of them for a file of tens of gigabytes. One TLS handshake cut off along the way
(`CURL=35`) ended the whole upload, and the next sync round started the file again from its first byte.

- **Such a part is sent again**, as are parts that fail because a name could not be looked up, an HTTP/2 stream was
  closed, or S3 gave up on a quiet connection (`RequestTimeout`). A refused request or an untrusted certificate still
  ends the upload at once.
- **Each part has its own retries**: six, with growing pauses that add up to 45 to 90 seconds, so a short network outage
  is waited out. Before, one upload had three retries for all its parts, sent without a pause.
- **A connection that goes silent** fails its part after 60 seconds, and the part is sent again. Before, it could hold the
  upload for good.
- **Parts share one connection** instead of opening one each. A single upload in 5 MiB parts was 2 to 3 times as fast in
  tests with a provider 25 to 80 ms away; with 64 MiB parts it gained about a fifth.

An upload's request limit and the conservative cost estimate now allow six retries and one more for every 100 parts,
instead of three. Every retry is counted as a request.

## S3 gateway

### GET sends an object as it is read

A `GetObject` answer is no longer built in memory. The gateway now sends an object as it reads it from the encrypted
file, 256 KiB at a time, whatever the object's size and whatever range was asked for, and stops reading the moment the
client closes the connection. Before, every answer was read into memory in full and then copied once more: a 2 GiB
range cost 4 GiB, and a client that asked for large ranges of a large object could exhaust the server's memory.

Measured with a 50 GB film read through `rclone mount` (rclone 1.60, its default settings) on a server limited to 8 GB:

| | 1.42.0 | This release |
| --- | --- | --- |
| Reading the film from its start | the server was stopped by the memory limit after about 50 seconds | 290 MiB/s |
| Server memory while reading | grew with every request, past 8 GB | 71 MiB |
| A seek (median, slowest of 24) | 0.9 s, 4.8 s | 30 ms, 62 ms |
| Four viewers at 120 Mbit/s who each jump every 5 seconds | each fell behind 4 to 5 seconds in a minute | none fell behind |

That makes a vault usable as the library of a media server on **another machine**: it mounts the vault read-only with
`rclone mount` and a key that can only read the vaults you select, and nothing of the vault is stored there.
[Serve A Media Library From A Vault](/vaults/media-library#a-media-server-on-another-machine) has the key, the rclone
systemd unit, the check that keeps the media server from starting without the mount, and the settings measured. One
limit remains and is described there: the gateway's listing does not yet follow changes made to a vault outside the
gateway, so a film added, replaced or renamed while the library is mounted can be listed with a stale size or name.

What else changes for S3 clients:

- **An object damaged on disk.** Each chunk is authenticated before it is sent. Damage found after the answer has begun
  ends the connection short of the announced `Content-Length`, so the client reports a failed download; the server's
  log names the object. Damage in the first 256 KiB is still answered with `500 InternalError`. No unverified byte is
  sent in either case, and a short answer is never passed off as the object.
- **More requests at once.** The gateway serves one connection per worker and had two workers on a server of up to
  five processor cores, nine on one of 18. Two viewers could hold both, and a third request then waited until one of
  them finished: four viewers behind one rclone mount stopped altogether. The gateway now has at least 16 workers.
- **Idle and stalled connections are closed after 60 seconds.** A connection that sends no request, an upload that
  stops, or a client that stops reading its answer for 60 seconds is closed. This was the intent before, but the
  timeout never took effect, and such a connection kept its worker until the client went away. A paused player is
  unaffected: its mount asks again from where it stopped when playback resumes.
- **A key's last use is recorded once a minute**, not on every request: `vh s3-gateway creds list` is accurate to the
  minute. That write was more than half of the database time of a ranged GET.
- **A conditional GET checks both rights first.** A key that may read an object's metadata but not its content gets
  `403 AccessDenied` for a GET with `If-None-Match` or `If-Match`; before it could get `304` or `412`.

Unchanged: status codes, `Content-Range`, ETags, conditional requests, metadata headers, the answers for archived and
unavailable objects, and budgets and usage accounting. A whole object in the format older versions wrote is still
authenticated in full before its first byte is sent. Two reads still build the object in memory: an object that exists
only upstream and has no file in the vault yet, and the source of a `CopyObject`.

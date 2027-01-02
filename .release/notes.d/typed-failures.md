## Health

**A failed sync says why in plain words.** When a sync, one of its operations, a move or copy, or an upload through a share link
fails, the web console now says what happened ("The bucket refused access."), what kind of cause it has and whether trying
again can help. The original message is one click away under **Details**. `vh vault sync runs` and `vh health` say the same, and
with `--json` they carry it as data.

Each failure has a code that stays the same, such as `s3.access_denied`, `net.dns` or `disk.full`, with the provider's own status,
code and request id where there are any. The documentation lists every code and what to do about it. Syncs that failed before the
upgrade show their message as they did.

#!/usr/bin/env python3
"""The harness' fake S3 (tools/harness/vhh/fake_s3.py) for a live walk, with faults that can be changed while it runs.

    fakes3.py <tree> <port> <mode file>

The mode file is read on every request, one line per bucket, "<bucket> <mode>":
    ok                 answers (so does a bucket without a line)
    deny               403 AccessDenied to everything
    nowrite            403 AccessDenied to PUT, POST and DELETE
    e500               503 SlowDown to everything
    slow:<bytes/s>     uploads take as long as they would at that speed
    hang:<seconds>     waits that long before each answer
"""
import pathlib
import sys
import time

TREE, PORT, MODE = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3])
sys.path.insert(0, str(pathlib.Path(TREE) / "tools" / "harness"))
from vhh.fake_s3 import FakeS3, Handler  # noqa: E402

BUCKETS = ("reels", "archive", "broken", "budgeted")


def mode_of(bucket: str) -> str:
    try:
        lines = MODE.read_text().splitlines()
    except FileNotFoundError:
        return "ok"
    return next((words[1] for words in map(str.split, lines) if len(words) == 2 and words[0] == bucket), "ok")


class Faulty(Handler):
    def _refuse(self, method: str, bucket: str, status: int, code: str, message: str):
        if length := int(self.headers.get("Content-Length") or 0):
            self.rfile.read(length)
        self._entry = {"t": time.time(), "method": method, "bucket": bucket, "key": "", "query": [], "range": None,
                       "status": 0, "bytes_out": 0}
        return self._error(status, code, message, head=method == "HEAD")

    def _dispatch(self, method: str):
        bucket = self.path.lstrip("/").split("/")[0].split("?")[0]
        mode, _, value = mode_of(bucket).partition(":")
        if mode == "deny" or (mode == "nowrite" and method in ("PUT", "POST", "DELETE")):
            return self._refuse(method, bucket, 403, "AccessDenied", "Access Denied")
        if mode == "e500":
            return self._refuse(method, bucket, 503, "SlowDown", "Please reduce your request rate.")
        if mode == "hang":
            time.sleep(int(value))
        elif mode == "slow" and method == "PUT" and (length := int(self.headers.get("Content-Length") or 0)) > 1000:
            time.sleep(min(length / int(value), 300))
        return super()._dispatch(method)


s3 = FakeS3(PORT)
s3.httpd.RequestHandlerClass = type("BoundHandler", (Faulty,), {"store": s3.store})
for name in BUCKETS:
    s3.create_bucket(name)
s3.thread.start()
print("up", s3.endpoint, flush=True)
s3.thread.join()

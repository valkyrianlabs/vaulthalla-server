#!/usr/bin/env python3
"""The harness' fake S3 (tools/harness/vhh/fake_s3.py) for a live walk, with faults that can be changed while it runs.

    fakes3.py <tree> <port> <mode file> [<bucket> ...]

The mode file is read on every request, one line per bucket, "<bucket> <mode>"; the bucket "*" stands for those without a line:
    ok                 answers (so does a bucket without a line)
    deny               403 AccessDenied to everything
    nowrite            403 AccessDenied to PUT, POST and DELETE
    secret:<secret>    403 SignatureDoesNotMatch to what isn't signed with this secret
    expired            400 ExpiredToken
    gone               404 NoSuchBucket
    region:<region>    301 PermanentRedirect to this region
    e500, e503         503 SlowDown to everything, 503 ServiceUnavailable
    e502               502 with a page of HTML, as a proxy in between answers
    drop               closes the connection without an answer
    slow:<bytes/s>     uploads take as long as they would at that speed
    hang:<seconds>     waits that long before each answer
A question to the address itself ("/") is always answered. FAKES3_TLS=<file with key and certificate>: over https.
Stopped with SIGTERM, it leaves its buckets in "<mode file>.<port>" and has them again when it is started: an outage, not a loss.
"""
import hashlib
import hmac
import os
import pathlib
import pickle
import signal
import ssl
import sys
import time
from urllib.parse import parse_qsl, quote, urlsplit

TREE, PORT, MODE = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3])
sys.path.insert(0, str(pathlib.Path(TREE) / "tools" / "harness"))
from vhh.fake_s3 import FakeS3, Handler  # noqa: E402

BUCKETS = ("reels", "archive", "broken", "budgeted", *sys.argv[4:])
REFUSALS = {
    "deny": (403, "AccessDenied", "Access Denied"),
    "expired": (400, "ExpiredToken", "The provided token has expired."),
    "gone": (404, "NoSuchBucket", "The specified bucket does not exist"),
    "e500": (503, "SlowDown", "Please reduce your request rate."),
    "e503": (503, "ServiceUnavailable", "Service is unable to handle request."),
}


def mode_of(bucket: str) -> str:
    try:
        lines = MODE.read_text().splitlines()
    except FileNotFoundError:
        return "ok"
    modes = dict(words for words in map(str.split, lines) if len(words) == 2)
    return modes.get(bucket, modes.get("*", "ok"))


def signature(handler: Handler, method: str, secret: str) -> tuple[str, str]:
    """The signature the request has (AWS Signature Version 4, in its header), and the one this secret makes."""
    fields = dict(f.strip().split("=", 1) for f in handler.headers.get("Authorization", "").partition(" ")[2].split(",") if "=" in f)
    _, _, scope = fields.get("Credential", "//").partition("/")
    url = urlsplit(handler.path)
    query = "&".join(sorted(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in parse_qsl(url.query, keep_blank_values=True)))
    names = fields.get("SignedHeaders", "")
    headers = "".join(f"{n}:{' '.join((handler.headers.get(n) or '').split())}\n" for n in names.split(";"))
    canonical = "\n".join((method, url.path, query, headers, names, handler.headers.get("x-amz-content-sha256", "")))
    told = "\n".join(("AWS4-HMAC-SHA256", handler.headers.get("x-amz-date", ""), scope, hashlib.sha256(canonical.encode()).hexdigest()))
    key = ("AWS4" + secret).encode()
    for part in (*scope.split("/"), told):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return fields.get("Signature", ""), key.hex()


class Faulty(Handler):
    def _refuse(self, method: str, bucket: str, status: int, code: str, message: str, headers: dict | None = None):
        if length := int(self.headers.get("Content-Length") or 0):
            self.rfile.read(length)
        self._entry = {"t": time.time(), "method": method, "bucket": bucket, "key": "", "query": [], "range": None,
                       "status": 0, "bytes_out": 0}
        return self._error(status, code, message, head=method == "HEAD", headers=headers)

    def _dispatch(self, method: str):
        bucket = self.path.lstrip("/").split("/")[0].split("?")[0]
        mode, _, value = mode_of(bucket).partition(":") if bucket and bucket != "__vhh" else ("ok", "", "")
        if mode in REFUSALS:
            return self._refuse(method, bucket, *REFUSALS[mode])
        if mode == "nowrite" and method in ("PUT", "POST", "DELETE"):
            return self._refuse(method, bucket, *REFUSALS["deny"])
        if mode == "secret":
            given, wanted = signature(self, method, value)
            if given != wanted:
                return self._refuse(method, bucket, 403, "SignatureDoesNotMatch",
                                    "The request signature we calculated does not match the signature you provided.")
        if mode == "region":
            return self._refuse(method, bucket, 301, "PermanentRedirect", "The bucket must be addressed at another endpoint.",
                                {"x-amz-bucket-region": value})
        if mode == "e502":
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._entry = {"status": 0, "bytes_out": 0}
            return self._send(502, b"<html><body><h1>502 Bad Gateway</h1></body></html>", {"Content-Type": "text/html"}, head=method == "HEAD")
        if mode == "drop":
            self.close_connection = True
            return None
        if mode == "hang":
            time.sleep(int(value))
        elif mode == "slow" and method == "PUT" and (length := int(self.headers.get("Content-Length") or 0)) > 1000:
            time.sleep(min(length / int(value), 300))
        return super()._dispatch(method)


s3 = FakeS3(PORT)
s3.httpd.RequestHandlerClass = type("BoundHandler", (Faulty,), {"store": s3.store})
if pem := os.environ.get("FAKES3_TLS"):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem)
    s3.httpd.socket = tls.wrap_socket(s3.httpd.socket, server_side=True)
kept = pathlib.Path(f"{MODE}.{PORT}")
if kept.exists():
    s3.store.buckets, s3.store._seq = pickle.loads(kept.read_bytes())
    kept.unlink()
for name in BUCKETS:
    if name not in s3.store.buckets:
        s3.create_bucket(name)


def keep(*_):
    kept.write_bytes(pickle.dumps((s3.store.buckets, s3.store._seq)))
    os._exit(0)


signal.signal(signal.SIGTERM, keep)
s3.thread.start()
print("up", s3.endpoint, flush=True)
s3.thread.join()

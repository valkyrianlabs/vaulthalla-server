"""The rehearsal's provider: the harness's fake S3 with archive tiers, outages, a ledger of every request, and a state
that can be put away and brought back.

It is the witness for what a server did to its buckets. Each request is written down with who sent it (by address), the
S3 operation, the object, the bytes both ways and the answer; nothing here asks a Vaulthalla server for its view.
"""
from __future__ import annotations

import copy
import hashlib
import pickle
import socket
import threading
import time
import uuid
from pathlib import Path
from xml.etree import ElementTree as ET

from vhh.fake_s3 import FakeS3, Handler, Version

ARCHIVED = {"GLACIER", "DEEP_ARCHIVE"}
WRITES = {"PutObject", "CopyObject", "CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload",
          "AbortMultipartUpload", "RestoreObject", "PutBucketConfig"}
DELETES = {"DeleteObject", "DeleteObjectVersion", "DeleteObjects"}


def operation(method: str, key: str, query: list[str] | dict, copied: bool = False) -> str:
    """The S3 name of a request, the way a provider bills and logs it."""
    q = set(query)
    if not key:
        if method == "GET":
            for sub in ("versioning", "location", "lifecycle", "object-lock", "tagging", "policy", "cors", "encryption",
                        "notification"):
                if sub in q:
                    return "GetBucketConfig"
            return "ListObjectVersions" if "versions" in q else "ListMultipartUploads" if "uploads" in q else "ListObjects"
        if method == "HEAD":
            return "HeadBucket"
        if method == "POST" and "delete" in q:
            return "DeleteObjects"
        return "PutBucketConfig"
    if method == "GET":
        return "ListParts" if "uploadId" in q else "GetObject"
    if method == "HEAD":
        return "HeadObject"
    if method == "POST":
        return ("CreateMultipartUpload" if "uploads" in q else "RestoreObject" if "restore" in q
                else "CompleteMultipartUpload")
    if method == "PUT":
        return "UploadPart" if "uploadId" in q else "CopyObject" if copied else "PutObject"
    if method == "DELETE":
        return ("AbortMultipartUpload" if "uploadId" in q else "DeleteObjectVersion" if "versionId" in q
                else "DeleteObject")
    return method


class ProviderHandler(Handler):
    provider: "Provider" = None  # set by Provider

    def _body(self) -> bytes:
        stash, self._stash = getattr(self, "_stash", None), None
        if stash is None:
            stash = super()._body()
        self._entry["bytes_in"] = self._entry.get("bytes_in", 0) + len(stash)
        return stash

    def _dispatch(self, method: str):
        bucket, key, query = self._route()
        if bucket != "__vhh" and self.provider.is_down(bucket):
            self.provider.refused += 1
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)   # the line is dead: no answer, not even an error
            except OSError:
                pass
            return
        self._entry = {}
        self._stash = super()._body() if int(self.headers.get("Content-Length") or 0) or \
            self.headers.get("Transfer-Encoding") else None   # read outside the store's lock: uploads run side by side
        if key and method in ("GET", "PUT") and not key.startswith(".vaulthalla/"):
            self.provider.take_time()
        super()._dispatch(method)

    def _send(self, status, *args, **kw):
        self._entry.setdefault("who", self.provider.who(self.client_address[0]))
        self._entry.setdefault("op", "ListBuckets")   # every other request was named where it was understood
        super()._send(status, *args, **kw)

    def _object(self, method: str, name: str, key: str, query: dict):
        self._entry.update(who=self.provider.who(self.client_address[0]),
                           op=operation(method, key, query, "x-amz-copy-source" in self.headers),
                           storage_class=self.headers.get("x-amz-storage-class"), bytes_in=0)
        b = self.store.buckets.get(name)
        if b is not None and method == "POST" and "restore" in query:
            return self._restore(b, key)
        if b is not None and method == "GET" and "uploadId" not in query:
            v = self.store.find(b, key, query["versionId"]) if "versionId" in query else self.store.latest(b, key)
            if v is not None and not v.delete_marker and self._cold(v):
                return self._error(403, "InvalidObjectState", "The operation is not valid for the object's storage class")
        if b is not None and method == "PUT" and (source := self.headers.get("x-amz-copy-source")):
            from urllib.parse import unquote
            sbucket, _, skey = unquote(source.lstrip("/")).partition("/")
            sb = self.store.buckets.get(sbucket)
            sv = self.store.latest(sb, skey.partition("?")[0]) if sb else None
            if sv is not None and self._cold(sv):
                self._body()
                return self._error(403, "InvalidObjectState")
        super()._object(method, name, key, query)

    def _bucket(self, method: str, name: str, query: dict):
        self._entry.update(who=self.provider.who(self.client_address[0]), op=operation(method, "", query), bytes_in=0)
        super()._bucket(method, name, query)

    def _delete_objects(self, b, body: bytes):
        ns = "{http://s3.amazonaws.com/doc/2006-03-01/}"
        root = ET.fromstring(body)
        self._entry["keys"] = [o.findtext(ns + "Key") or o.findtext("Key") for o in
                               list(root.iter(ns + "Object")) + list(root.iter("Object"))]
        super()._delete_objects(b, body)

    def _cold(self, v: Version) -> bool:
        return (v.storage_class or "STANDARD") in ARCHIVED and self.provider.restored.get(v.etag, 0) < time.time()

    def _restore(self, b, key: str):
        self._body()
        v = self.store.latest(b, key)
        if v is None or v.delete_marker:
            return self._error(404, "NoSuchKey")
        if (v.storage_class or "STANDARD") not in ARCHIVED:
            return self._error(403, "InvalidObjectState")
        self.provider.restored[v.etag] = time.time() + 7 * 86400   # a real one takes hours; the drill does not wait
        v.restored = True   # the fake S3 underneath asks the object itself
        return self._send(202)


class Provider(FakeS3):
    """All buckets of all servers. `hosts` names the servers by address."""

    def __init__(self, address: str, port: int = 9000):
        super().__init__(port)
        self.httpd.server_close()
        self.hosts: dict[str, str] = {}
        self.restored: dict[str, float] = {}
        self.down: set[str] = set()
        self.refused = 0
        self._pace: tuple[int, float] | None = None
        self._paced, self._pace_lock = 0, threading.Lock()
        from http.server import ThreadingHTTPServer
        handler = type("BoundProvider", (ProviderHandler,), {"store": self.store, "provider": self})

        class Httpd(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 256

            def handle_error(self, request, client_address):  # a client that hung up is not the drill's problem
                pass

        self.httpd = Httpd((address, port), handler)
        self.address = address
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="vhh-provider", daemon=True)

    @property
    def endpoint(self) -> str:
        return f"http://bucket:{self.httpd.server_address[1]}"

    def who(self, ip: str) -> str:
        return self.hosts.get(ip, ip)

    def is_down(self, bucket: str) -> bool:
        return bucket in self.down or "*" in self.down

    # ---- a slow line
    def pace(self, at_once: int | None, seconds: float = 0) -> None:
        """The next `at_once` bodies of files go through as usual, each one after them takes `seconds`. None: all as usual."""
        with self._pace_lock:
            self._pace, self._paced = None if at_once is None else (at_once, seconds), 0

    def paced(self) -> int:
        """How many bodies have been asked for since pace()."""
        with self._pace_lock:
            return self._paced

    def take_time(self) -> None:
        with self._pace_lock:
            self._paced += 1
            wait = self._pace[1] if self._pace and self._paced > self._pace[0] else 0
        time.sleep(wait)

    def open_uploads(self) -> list[str]:
        """Uploads in parts that were begun and neither finished nor given up."""
        with self.store.lock:
            return [f"{name}/{u['key']}" for name, b in self.store.buckets.items() for u in b.uploads.values()]

    # ---- what happened
    def mark(self) -> int:
        with self.store.lock:
            return len(self.store.log)

    def since(self, mark: int) -> list[dict]:
        with self.store.lock:
            return [dict(r) for r in self.store.log[mark:]]

    def last_request_at(self) -> float:
        with self.store.lock:
            return self.store.log[-1]["t"] if self.store.log else 0.0

    # ---- what there is
    def inventory(self) -> dict:
        """bucket → key → versions, newest first: id, ETag, size, content digest, storage class, delete marker."""
        out = {}
        with self.store.lock:
            for name, b in self.store.buckets.items():
                out[name] = {k: [{"version": v.version_id, "etag": v.etag, "size": len(v.body), "class": v.storage_class,
                                  "digest": "" if v.delete_marker else self._digest(v), "deleted": v.delete_marker}
                                 for v in reversed(stack)] for k, stack in sorted(b.objects.items()) if stack}
        return out

    @staticmethod
    def _digest(v: Version) -> str:
        cached = getattr(v, "_sha", None)
        if cached is None:
            cached = v._sha = hashlib.sha256(v.body).hexdigest()
        return cached

    # ---- a change nobody told a server about (another program at the provider)
    def put(self, bucket: str, key: str, body: bytes, storage_class: str | None = None) -> None:
        with self.store.lock:
            self.store.write(self.store.buckets[bucket], key,
                             Version("", body, '"' + hashlib.md5(body).hexdigest() + '"', time.time(),
                                     storage_class=storage_class))

    def delete(self, bucket: str, key: str) -> None:
        with self.store.lock:
            self.store.delete(self.store.buckets[bucket], key)

    def read(self, bucket: str, key: str) -> bytes:
        v = self.current(bucket, key)
        if v is None:
            raise KeyError(f"{bucket}/{key}")
        return v.body

    # ---- put away and bring back
    def state(self) -> dict:
        with self.store.lock:
            return {"buckets": copy.deepcopy(self.store.buckets), "seq": self.store._seq, "restored": dict(self.restored)}

    def restore_state(self, state: dict) -> None:
        with self.store.lock:
            self.store.buckets = copy.deepcopy(state["buckets"])
            self.store._seq = state["seq"]
            self.restored = dict(state["restored"])
            self.store.log.clear()
        self.down.clear()

    def save(self, path: Path) -> None:
        with open(path, "wb") as f:
            pickle.dump(self.state(), f, protocol=pickle.HIGHEST_PROTOCOL)

    def load(self, path: Path) -> None:
        with open(path, "rb") as f:
            self.restore_state(pickle.load(f))   # the drill's own file, written by save()


def new_id() -> str:
    return uuid.uuid4().hex[:8]

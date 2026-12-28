#!/usr/bin/env python3
"""The rehearsal's hands and eyes inside a server: python3 agent.py <task>, arguments as JSON on standard input, the
result as JSON on standard output. Standard library only (it runs on the server's own Python).

It looks at files the way a program does: through the mount, through the S3 gateway, and at the state directory on disk.
It never asks Vaulthalla what it thinks is there. The drill imports `blob` from here too, so what a file should hold is
computed twice, on both sides, from the file's name in the plan, and never read back from a server.
"""
import hashlib
import hmac
import http.client
import json
import os
import pwd
import random
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote
from xml.etree import ElementTree as ET

MIB = 1 << 20


def blob(seed, size):
    """The generated content for `seed`: always the same bytes, in pieces so that a large file needs little memory."""
    rng = random.Random(seed)
    while size > 0:
        n = min(size, MIB)
        yield rng.randbytes(n)
        size -= n


def blob_hash(seed, size):
    h = hashlib.sha256()
    for piece in blob(seed, size):
        h.update(piece)
    return h.hexdigest()


# ---------------------------------------------------------------------------------------------------- write

def _write_one(root, f):
    path = os.path.join(root, f["path"].lstrip("/"))
    try:
        if f.get("link") is not None:
            os.symlink(f["link"], path)
            return None
        with open(path, "wb") as out:
            for piece in blob(f["seed"], f["size"]):
                out.write(piece)
        if f.get("mode") is not None:
            os.chmod(path, f["mode"])
        if f.get("mtime") is not None:
            os.utime(path, (f["mtime"], f["mtime"]))
        return None
    except OSError as e:
        return {"path": f["path"], "error": f"{type(e).__name__} {e.errno} {e.strerror}"}


def write(root, files, dirs=(), threads=8):
    for d in dirs:
        os.makedirs(os.path.join(root, d.lstrip("/")), exist_ok=True)
    for d in sorted({os.path.dirname(f["path"].lstrip("/")) for f in files}):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    with ThreadPoolExecutor(threads) as pool:
        failed = [r for r in pool.map(lambda f: _write_one(root, f), files) if r]
    return {"written": len(files) - len(failed), "failed": failed}


def change(root, steps):
    """Changes in order: {"do": write|move|remove|mkdir|chmod, …}."""
    failed = []
    for s in steps:
        at = os.path.join(root, s["path"].lstrip("/"))
        try:
            if s["do"] == "write":
                bad = _write_one(root, s)
                if bad:
                    failed.append(bad)
            elif s["do"] == "move":
                os.rename(at, os.path.join(root, s["to"].lstrip("/")))
            elif s["do"] == "remove":
                os.rmdir(at) if os.path.isdir(at) and not os.path.islink(at) else os.unlink(at)
            elif s["do"] == "mkdir":
                os.makedirs(at, exist_ok=True)
            elif s["do"] == "chmod":
                os.chmod(at, s["mode"])
        except OSError as e:
            failed.append({"path": s["path"], "do": s["do"], "error": f"{e.errno} {e.strerror}"})
    return {"failed": failed}


# ---------------------------------------------------------------------------------------------------- read

def _hash_file(path):
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        while piece := f.read(MIB):
            h.update(piece)
            n += len(piece)
    return h.hexdigest(), n


def scan(root, hashes=True, skip=(), threads=8):
    """path → what a program sees there. `skip`: paths whose content is not read (reading would fetch it)."""
    skip = set(skip)
    entries, files = {}, []
    todo = [""]
    while todo:
        rel = todo.pop()
        try:
            with os.scandir(os.path.join(root, rel)) as it:
                found = list(it)
        except OSError as e:
            entries["/" + rel] = {"kind": "d", "error": e.errno}
            continue
        for e in found:
            path = f"{rel}/{e.name}" if rel else e.name
            if path.startswith((".vh", ".upload-http-")) or "/.upload-http-" in path:
                continue
            try:
                s = os.lstat(os.path.join(root, path))
            except OSError as err:
                entries["/" + path] = {"kind": "?", "error": err.errno}
                continue
            kind = "d" if stat.S_ISDIR(s.st_mode) else "l" if stat.S_ISLNK(s.st_mode) else "f"
            row = {"kind": kind, "mode": stat.S_IMODE(s.st_mode), "uid": s.st_uid, "gid": s.st_gid}
            if kind == "d":
                todo.append(path)
            elif kind == "l":
                row["target"] = os.readlink(os.path.join(root, path))
            else:
                row["size"], row["mtime"] = s.st_size, s.st_mtime_ns // 1000
                files.append(path)
            entries["/" + path] = row

    def read(path):
        row = entries["/" + path]
        try:
            row["sha256"], got = _hash_file(os.path.join(root, path))
            if got != row["size"]:
                row["read"] = got
        except OSError as e:
            row["error"] = e.errno

    if hashes:
        with ThreadPoolExecutor(threads) as pool:
            list(pool.map(read, [p for p in files if "/" + p not in skip]))
    return entries


def scan_all(mount, vaults, **kw):
    return {v: scan(os.path.join(mount, v), **{**kw, **(vaults[v] or {})}) for v in vaults}


def disk(root, hashes=True, threads=8):
    """Every file under the state directory (as root): size, time and digest of what is really on the disk."""
    rows = {}
    for base, _, names in os.walk(root):
        for n in names:
            p = os.path.join(base, n)
            try:
                s = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(s.st_mode):
                rows[os.path.relpath(p, root)] = {"size": s.st_size, "mtime": s.st_mtime_ns // 1000}

    def read(p):
        try:
            rows[p]["sha256"], _ = _hash_file(os.path.join(root, p))
        except OSError as e:
            rows[p]["error"] = e.errno
    if hashes:
        with ThreadPoolExecutor(threads) as pool:
            list(pool.map(read, list(rows)))
    return rows


def rights(mount, probes, who):
    """What this account may do, tried for real: list a folder, read a file, open one for writing, make a folder. Nothing
    is written into a file, and the caller removes the folder an account may make but not remove."""
    out = {}
    for name, p in probes.items():
        at = os.path.join(mount, p["path"].lstrip("/"))
        try:
            if p["do"] == "list":
                out[name] = f"{len(os.listdir(at))} entries"
            elif p["do"] == "read":
                out[name] = _hash_file(at)[0]
            elif p["do"] == "overwrite":
                os.close(os.open(at, os.O_WRONLY))
                out[name] = "opened"
            elif p["do"] == "mkdir":
                made = os.path.join(at, f"probe-{who}")
                os.mkdir(made)
                try:
                    os.rmdir(made)
                    out[name] = "made and removed"
                except OSError as e:
                    out[name] = f"made, not removed: errno {e.errno}"
        except OSError as e:
            out[name] = f"errno {e.errno}"
    return out


# ---------------------------------------------------------------------------------------------------- S3 gateway

class S3:
    """A small S3 client (SigV4, path style) for the server's own gateway."""

    def __init__(self, port, access, secret, region="us-east-1"):
        self.port, self.access, self.secret, self.region = port, access, secret, region

    def request(self, method, path, query=None, body=b"", headers=None):
        now = datetime.now(timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        digest = hashlib.sha256(body).hexdigest()
        q = "&".join(f"{quote(k, safe='-_.~')}={quote(str(v), safe='-_.~')}" for k, v in sorted((query or {}).items()))
        uri = quote(path, safe="/-_.~")
        h = {"host": f"127.0.0.1:{self.port}", "x-amz-content-sha256": digest, "x-amz-date": stamp, **(headers or {})}
        names = ";".join(sorted(h))
        canonical = "\n".join([method, uri, q, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), names, digest])
        scope = f"{day}/{self.region}/s3/aws4_request"
        text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        k = ("AWS4" + self.secret).encode()
        for part in (day, self.region, "s3", "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, text.encode(), hashlib.sha256).hexdigest()
        h["authorization"] = (f"AWS4-HMAC-SHA256 Credential={self.access}/{scope}, SignedHeaders={names}, Signature={sig}")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        conn.request(method, uri + ("?" + q if q else ""), body=body or None, headers=h)
        return conn, conn.getresponse()

    def list(self, bucket):
        token, rows = None, {}
        while True:
            q = {"list-type": "2", "max-keys": "1000"}
            if token:
                q["continuation-token"] = token
            conn, r = self.request("GET", f"/{bucket}", q)
            body = r.read()
            conn.close()
            if r.status != 200:
                return {"error": r.status, "body": body[:200].decode("utf-8", "replace")}
            root = ET.fromstring(body)
            ns = root.tag.split("}")[0] + "}" if "}" in root.tag else ""
            for c in root.iter(ns + "Contents"):
                rows[c.findtext(ns + "Key")] = {"size": int(c.findtext(ns + "Size")), "etag": c.findtext(ns + "ETag")}
            token = root.findtext(ns + "NextContinuationToken")
            if not token:
                return rows


def gateway(port, access, secret, buckets, threads=6, hashes=True):
    """bucket → key → size, ETag and the digest of the bytes the gateway hands out."""
    s3 = S3(port, access, secret)
    out = {}
    for b in buckets:
        rows = s3.list(b)
        out[b] = rows
        if "error" in rows or not hashes:
            continue

        def get(key, b=b, rows=rows):
            conn, r = s3.request("GET", f"/{b}/{key}")
            h = hashlib.sha256()
            while piece := r.read(MIB):
                h.update(piece)
            conn.close()
            rows[key]["status"] = r.status
            if r.status == 200:
                rows[key]["sha256"] = h.hexdigest()
        with ThreadPoolExecutor(threads) as pool:
            list(pool.map(get, [k for k in rows if not k.endswith("/")]))
    return out


def gateway_put(port, access, secret, bucket, files):
    s3 = S3(port, access, secret)
    out = {}
    for f in files:
        body = b"".join(blob(f["seed"], f["size"]))
        conn, r = s3.request("PUT", f"/{bucket}/{f['path'].lstrip('/')}", body=body)
        r.read()
        conn.close()
        out[f["path"]] = r.status
    return out


def shell():
    """Commands for as long as standard input stays open, each as its own user: one JSON line in, one out, side by side."""
    told = threading.Lock()

    def one(ask):
        try:
            who = pwd.getpwnam(ask["user"])
            me = {} if who.pw_uid == os.geteuid() else {
                "user": who.pw_uid, "group": who.pw_gid, "extra_groups": os.getgrouplist(who.pw_name, who.pw_gid)}
            cp = subprocess.run(ask["cmd"], input=(ask["stdin"] or "").encode("utf-8", "surrogateescape"), capture_output=True,
                                env={**os.environ, "HOME": who.pw_dir, **ask["env"]}, cwd="/", timeout=ask["timeout"], **me)
            said = {"code": cp.returncode if cp.returncode >= 0 else 128 - cp.returncode,
                    "out": cp.stdout.decode("utf-8", "surrogateescape"), "err": cp.stderr.decode("utf-8", "surrogateescape")}
        except subprocess.TimeoutExpired:
            said = {"code": 124, "out": "", "err": "", "late": True}
        except (OSError, KeyError) as e:   # as a shell says it: no such program, no such user
            said = {"code": 127, "out": "", "err": f"{ask['cmd'][0]}: {e}"}
        with told:
            print(json.dumps({"id": ask["id"], **said}), flush=True)

    for line in sys.stdin:
        threading.Thread(target=one, args=(json.loads(line),), daemon=True).start()


TASKS = {"write": write, "change": change, "scan_all": scan_all, "disk": disk, "rights": rights, "gateway": gateway,
         "gateway_put": gateway_put}

if __name__ == "__main__":
    if sys.argv[1] == "shell":
        shell()
        sys.exit()
    args = json.load(sys.stdin)
    begin = time.monotonic()
    result = TASKS[sys.argv[1]](**args)
    json.dump(result, sys.stdout)
    print(f"{sys.argv[1]}: {time.monotonic() - begin:.1f} s", file=sys.stderr)

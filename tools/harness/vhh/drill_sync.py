"""Live sync progress and copies, watched during a real sync (design/sync/progress.md).

    sudo tools/harness/vhh.sh drill sync --build build [--mb 500]        # fake S3 with a slow line that fails once
    sudo tools/harness/drill_recover_r2.sh --drill sync --build build    # live Cloudflare R2 (vh-test-sync-drill)

One private daemon writes a vault with small files, several large ones and one very large one to a bucket, while a console
session follows it by push. The fake bucket is slow for each connection and faster for several at once, as a real provider
is over a long line. It cuts the connection of one part of the largest file halfway, and refuses one small file until it is
told otherwise.

Pass criteria: the events come at most once a second and each says everything; a large file moves in small steps before it is
complete; the cut part is reported with its reason and its next try while it waits; the refused file is reported while the
round still runs; the time left holds what really was left; the copy's figures say what is missing and why during the round,
and after the next one that everything is there by the provider's checksum; watching sent the provider nothing.
"""
from __future__ import annotations

import asyncio
import json
import os
import pwd
import random
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

import vhh._repo  # noqa: F401 - tools.lab importable
from vhh.drill import Bucket, DrillError, Node, Report, vault_id_of
from vhh.fake_s3 import FakeS3, Handler
from vhh.instance import Instance

VAULT = "Reels"
MB = 1 << 20
R2_BUCKET = "vh-test-sync-drill"


class SlowHandler(Handler):
    """Reads uploads outside the store's lock, at the line's speed, and fails what the drill asked to fail."""

    line = None  # set by SlowS3

    def _body(self) -> bytes:
        stash, self._stash = getattr(self, "_stash", None), None
        return super()._body() if stash is None else stash

    def _dispatch(self, method: str):
        size = int(self.headers.get("Content-Length") or 0)
        if method == "PUT" and not self.path.startswith("/__vhh"):
            _, key, query = self._route()
            cut = size // 2 if self.line.cuts(key, query) else None
            body = bytearray()
            while len(body) < size:
                chunk = self.rfile.read(min(64 * 1024, size - len(body)))
                if not chunk:
                    self.close_connection = True
                    return
                body += chunk
                if cut is not None and len(body) >= cut:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.close_connection = True
                    return
                self.line.wait(len(chunk))
            self._stash = bytes(body)
            if self.line.refuses(key, query, size):
                self._entry = {"t": time.time(), "method": method, "bucket": "", "key": key, "query": [], "range": None,
                               "status": 0, "bytes_out": 0}
                self._stash = None
                return self._error(400, "InvalidRequest", "refused by the drill")
        super()._dispatch(method)


class SlowS3(FakeS3):
    """`each` bytes a second for a connection, `all_together` for all of them."""

    def __init__(self, each: float, all_together: float, port: int = 0):
        super().__init__(port)
        self.each, self.all_together = each, all_together
        self.lock = threading.Lock()
        self.free_at = 0.0
        self.cut_part = 0          # cut this part number, once
        self.cut_at: float | None = None
        self.refusing = True       # the first small object of the pass, until it is told otherwise
        self.refused: str | None = None
        self.httpd.RequestHandlerClass = type("BoundSlowHandler", (SlowHandler,), {"store": self.store, "line": self})

    def wait(self, size: int) -> None:
        now = time.monotonic()
        with self.lock:
            self.free_at = max(self.free_at, now) + size / self.all_together
            shared = self.free_at - now
        time.sleep(max(size / self.each, shared))

    def cuts(self, key: str, query: dict) -> bool:
        with self.lock:
            if not self.cut_part or int(query.get("partNumber", 0)) != self.cut_part:
                return False
            self.cut_part, self.cut_at = 0, time.time()
            return True

    def refuses(self, key: str, query: dict, size: int) -> bool:
        if query or not key.startswith("o/") or size < 256 * 1024:
            return False
        with self.lock:
            if self.refusing and self.refused is None:
                self.refused = key
            return self.refusing and key == self.refused


def write_files(staging: Path, mb: int, rng: random.Random) -> int:
    """Small files, five large ones and one that is as large as all of those: what a film library looks like."""
    (staging / "Small").mkdir(parents=True)
    (staging / "Large").mkdir()
    sizes = {f"Small/clip {n:02d}.mov": rng.randint(300 * 1024, 3 * MB) for n in range(24)}
    sizes |= {f"Large/reel {n}.mov": int(mb * MB * 0.09) for n in range(1, 6)}
    sizes["Large/the long one.mov"] = int(mb * MB * 0.5)
    for name, size in sizes.items():
        with (staging / name).open("wb") as f:
            left = size
            while left > 0:
                f.write(rng.randbytes(min(left, 4 * MB)))
                left -= 4 * MB
    return sum(sizes.values())


def web_account(node: Node) -> tuple[str, str]:
    """A console account that may do everything in the drill's vault; its password stays in memory."""
    env = [f"VAULTHALLA_CLI_SOCKET={node.inst.socket_path}", "VAULTHALLA_NONINTERACTIVE=1", "PATH=/usr/bin:/bin"]
    cp = subprocess.run(["runuser", "-u", node.admin, "--", "env", "-i", *env, node.cli, "user", "create", "drill_web",
                         "--role", "unprivileged", "--email", "drill_web@drill.invalid"],
                        capture_output=True, text=True, timeout=60, cwd=str(node.private))
    m = re.search(r"^Password:\s*(\S+)\s*$", cp.stdout, re.M)
    if cp.returncode != 0 or not m:
        raise DrillError(f"user create failed (exit {cp.returncode}; output withheld: it may hold a secret)")
    return "drill_web", m.group(1)


class Watch:
    """A console session that follows the vault, and one that asks for its copies meanwhile."""

    def __init__(self, node: Node, account: tuple[str, str], vault: int):
        self.node, self.account, self.vault = node, account, vault
        self.events: list[tuple[float, dict]] = []   # when, SyncVaultProgress
        self.copies: list[tuple[float, dict]] = []   # when, SyncVaultParity
        self.missing: list[dict] = []
        self.errors: list[str] = []

    async def _session(self):
        from tools.lab.pentest.client import Target as NetTarget, Ws, ok
        ws = Ws(NetTarget(hostname="127.0.0.1", connect_ip="127.0.0.1", ws_port=self.node.inst.target.ws_port,
                          http_port=self.node.inst.target.http_port))
        await ws.__aenter__()
        signed = await ws.sign_in(*self.account)
        if not ok(signed):
            raise DrillError(f"sign-in: {signed.get('status')} {signed.get('error')}")
        return ws

    async def follow(self, until, timeout: float, start) -> None:
        """Subscribes, calls `start`, and collects events and copies until `until(progress)` holds for an event."""
        follower, asker = await self._session(), await self._session()
        try:
            first = await follower.must("sync.progress.subscribe", {"vault_id": self.vault})
            for v in first["vaults"]:
                self.events.append((time.time(), v))
            await asyncio.to_thread(start)
            asking = asyncio.create_task(self._ask(asker))
            end = time.monotonic() + timeout
            try:
                while time.monotonic() < end:
                    msg = json.loads(await asyncio.wait_for(follower.conn.recv(), timeout=end - time.monotonic()))
                    if msg.get("command") != "sync.progress.changed":
                        continue
                    self.events.append((time.time(), msg["data"]["vault"]))
                    if until(msg["data"]["vault"]):
                        return
                raise DrillError(f"the sync didn't end within {timeout:.0f} s")
            finally:
                asking.cancel()
        except asyncio.TimeoutError:
            seen = [{"last": r["last"], "running": r["running"], "next": r["next"]} for _, v in self.events[-2:]
                    for r in v["remotes"]]
            raise DrillError(f"no such event within {timeout:.0f} s; {len(self.events)} events, the last {json.dumps(seen)}") from None
        finally:
            for ws in (follower, asker):
                await ws.__aexit__(None, None, None)

    async def _ask(self, ws) -> None:
        while True:
            try:
                self.copies.append((time.time(), await ws.must("sync.parity.get", {"vault_id": self.vault})))
                if not self.missing:
                    page = await ws.must("sync.parity.missing", {"vault_id": self.vault, "limit": 5})
                    self.missing = page["files"]
            except Exception as e:  # noqa: BLE001 - reported as a failed check
                self.errors.append(str(e))
            await asyncio.sleep(3)

    async def ask_once(self) -> dict:
        ws = await self._session()
        try:
            return await ws.must("sync.parity.get", {"vault_id": self.vault})
        finally:
            await ws.__aexit__(None, None, None)


def running(vault: dict) -> dict | None:
    return vault["remotes"][0]["running"] if vault["remotes"] else None


def ended_after_moving(started: list[bool]):
    """True for the first event without a running pass after one that moved files."""
    def check(vault: dict) -> bool:
        now = running(vault)
        if now and now["total"]["files"]:
            started.append(True)
        return bool(started) and not now
    return check


def succeeded_after(run: str | None):
    """True for the first event whose last round is a later one than `run` and got everything through. A round of one small
    file is over within the second between two events, so it may never be seen running."""
    def check(vault: dict) -> bool:
        remote = vault["remotes"][0]
        return not remote["running"] and bool(remote["last"]) and remote["last"]["run"] != run \
            and remote["last"]["status"] == "success"
    return check


def tell(watch: Watch, start: float) -> list[dict]:
    """What the watcher saw, one line every few seconds: the report's table."""
    rows, last = [], 0.0
    for at, vault in watch.events:
        now = running(vault)
        if not now or not now["total"]["files"] or at - last < 4:
            continue
        last = at
        left = now["time_left"]
        rows.append({"t": round(at - start), "phase": now["phase"], "files": f"{now['done']['files']}/{now['total']['files']}",
                     "mb": f"{now['bytes_moved'] // MB}/{now['total']['bytes'] // MB}", "moving": len(now["active"]),
                     "mb_s": round((now["bytes_per_second"] or 0) / MB, 1), "failed": now["failed"]["files"],
                     "left_s": f"{left['low_seconds']}-{left['high_seconds']}" if left else "-",
                     "alone_s": left["alone"]["seconds"] if left and left["alone"] else None})
    return rows


def judge(report: Report, watch: Watch, start: float, *, line: SlowS3 | None) -> None:
    moving = [(at, running(v)) for at, v in watch.events if running(v) and running(v)["total"]["files"]]
    if not report.check("a running round was pushed", bool(moving), f"{len(watch.events)} events"):
        return
    end = next((at for at, v in reversed(watch.events) if not running(v)), moving[-1][0])
    gaps = [b[0] - a[0] for a, b in zip(watch.events, watch.events[1:])]
    report.check("at most one event a second (with the odd early one after a stall)",
                 len(watch.events) <= (end - start) * 1.15 + 3, f"{len(watch.events)} in {end - start:.0f} s")
    report.check("no silence longer than 7 s while it runs", max(gaps, default=0) < 7, f"{max(gaps, default=0):.1f} s")
    report.check("totals never shrink and nothing exceeds them", all(
        p["bytes_moved"] <= p["total"]["bytes"] and p["done"]["files"] + p["failed"]["files"] <= p["total"]["files"]
        for _, p in moving))

    steps = {}
    for _, p in moving:
        for f in p["active"]:
            steps.setdefault(f["path"], []).append((f["bytes_done"], f["bytes"]))
    longest = steps.get("/Large/the long one.mov", [])
    inside = {done for done, size in longest if 0 < done < size}
    report.check("the largest file moves in small steps before it is complete", len(inside) >= 8, f"{len(inside)} steps")
    report.check("several files are shown at once", max(len(p["active"]) for _, p in moving) >= 4)
    report.check("file names are shown to an account that may see them", "/Large/the long one.mov" in steps, str(list(steps)[:4]))

    left = [(at, p["time_left"]) for at, p in moving if p["time_left"]]
    report.check("a time left is given", bool(left))
    late = [(at, t) for at, t in left if end - at > 8]
    held = [t["low_seconds"] * 0.7 - 5 <= end - at <= t["high_seconds"] * 1.4 + 5 for at, t in late]
    report.check("the time left holds what was really left (9 of 10 events, a third either way)",
                 not held or sum(held) / len(held) >= 0.9,
                 f"{sum(held)}/{len(held)}; misses {[(round(end - at), t['low_seconds'], t['high_seconds']) for (at, t), h in zip(late, held) if not h][:6]}")

    if line:
        retries = [(at, f) for at, p in moving for f in p["active"] if f["retry"]]
        report.check("the cut part is shown while it waits, with its reason and next try", bool(retries)
                     and retries[0][1]["retry"]["cause"] == "connection" and retries[0][1]["state"] == "retrying"
                     and line.cut_at is not None and retries[0][0] - line.cut_at < 3,
                     json.dumps(retries[0][1] if retries else None))
        failed = [(at, p) for at, p in moving if p["failed"]["files"]]
        report.check("the refused file is reported while the round still runs", bool(failed) and end - failed[0][0] > 10
                     and bool(failed[0][1]["failures"][0]["error"]), json.dumps(failed[0][1]["failures"] if failed else None))

    during = [c["remotes"][0] for at, c in watch.copies if moving[0][0] < at < end - 3]
    partial = [r for r in during if r["held"]["files"] < r["all"]["files"]]
    reasons = {m["reason"] for r in during for m in r["missing"]}
    report.check("the copy is shown as incomplete during the round, and why", bool(partial) and "sending" in reasons
                 and (not line or "failed" in reasons), f"{sorted(reasons)}; {watch.errors[:2]}")
    report.check("what is missing is listed by name", bool(watch.missing) and all(f["path"] for f in watch.missing))
    report.check("held and missing add up to the vault", all(
        r["held"]["files"] + sum(m["files"] for m in r["missing"]) == r["all"]["files"] for r in during))


def run(build: Path, *, mb: int = 500, s3: str = "fake", keep: bool = False, out: Path | None = None,
        pace: float = 1.0) -> tuple[bool, dict]:
    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)   # ended from outside, the daemon, its database and the bucket still go
    report = Report()
    run_id = time.strftime("%Y%m%dT%H%M%S") + "_" + secrets.token_hex(3)
    admin = os.environ.get("SUDO_USER") or "coop"
    private = Path(f"/tmp/vhh_sync_{run_id}")
    private.mkdir(mode=0o700)
    pw = pwd.getpwnam(admin)
    os.chown(private, pw.pw_uid, pw.pw_gid)
    out = Path(out) if out else private / "report.json"
    summary: dict = {"run_id": run_id, "s3": s3}
    line: SlowS3 | None = None
    node: Node | None = None
    bucket: Bucket | None = None
    live_tool = build / "core" / "vh_live_bucket"
    live_env = {k: os.environ[k] for k in os.environ if k.startswith("VH_R2_ADMIN_")}
    live_env |= {"PATH": "/usr/bin:/bin", "VH_LIVE_TESTS": "1"}
    try:
        if s3 == "fake":
            # One connection gets 6 MB/s, all together 24: the last file alone is four times slower than the crowd.
            line = SlowS3(6 * MB * pace, 24 * MB * pace).__enter__()
            name = f"vh-test-drill-{secrets.token_hex(4)}"
            line.create_bucket(name, None)
            line.cut_part = 5
            bucket = Bucket(name, line, line.endpoint, "AKIAVHHDRILL", secrets.token_hex(16), "other", "us-east-1")
        else:
            missing = [k for k in ("VH_R2_ADMIN_ACCESS_KEY", "VH_R2_ADMIN_SECRET_KEY", "VH_R2_ADMIN_ENDPOINT")
                       if k not in live_env]
            if missing:
                raise DrillError(f"live drill needs {', '.join(missing)} in the environment")
            cp = subprocess.run([str(live_tool), "create", R2_BUCKET], env=live_env, capture_output=True, text=True, timeout=300)
            if cp.returncode != 0:
                raise DrillError(f"vh_live_bucket create failed: {cp.stdout[-300:]}{cp.stderr[-300:]}")
            bucket = Bucket(R2_BUCKET, None, live_env["VH_R2_ADMIN_ENDPOINT"], live_env["VH_R2_ADMIN_ACCESS_KEY"],
                            live_env["VH_R2_ADMIN_SECRET_KEY"], "cloudflare-r2", live_env.get("VH_R2_ADMIN_REGION", "auto"))
        inst = Instance(build, run_id=f"syncdrill_{run_id}", own_tpm=True)
        inst.start()
        node = Node(inst, admin, private)
        code, _ = node.frame(["api-key", "create", "drill", "--access", bucket.access, "--secret", bucket.secret,
                              "--provider", bucket.provider, "--endpoint", bucket.endpoint, "--region", bucket.region])
        if code != 0:
            raise DrillError(f"api-key create failed ({code})")
        vid = vault_id_of(node.vh("vault", "create", VAULT, "--s3", "--api-key", "drill", "--bucket", bucket.name).stdout)
        node.vh("vault", "sync", "set", str(vid), "--sync-strategy", "sync", "--s3-budget-preset", "unlimited")
        account = web_account(node)
        node.vh("vault", "role", "assign", str(vid), "power_user", "-u", account[0])
        remote = node.vh_json("vault", "remote", "list", str(vid))[1]["remotes"][0]["name"]

        # Everything is written while the bucket is paused, so that one round takes all of it.
        node.vh("vault", "remote", "set", str(vid), remote, "--pause")
        staging = private / "staging"
        summary["bytes"] = write_files(staging, mb, random.Random(0x5c))
        subprocess.run(["chown", "-R", f"{admin}:{admin}", str(staging)], check=True)
        print(f"vhh drill sync: {summary['bytes'] // MB} MB to {bucket.name}", flush=True)
        node.sh(f"cp -r {staging}/. MNT/{VAULT.lower()}/ || cp -r {staging}/. MNT/{VAULT}/", timeout=900)
        shutil.rmtree(staging)

        watch = Watch(node, account, vid)
        start = time.time()

        def resume():
            node.vh("vault", "remote", "set", str(vid), remote, "--resume")
            node.vh("vault", "sync", str(vid))
        requests = len(line.requests()) if line else 0
        try:
            asyncio.run(watch.follow(ended_after_moving([]), 900, resume))
        finally:
            summary["table"] = tell(watch, start)
            for row in summary["table"]:
                print("  " + "  ".join(f"{k} {v}" for k, v in row.items() if v is not None), flush=True)
        judge(report, watch, start, line=line)
        summary["events"] = len(watch.events)

        if line:
            log = line.requests()[requests:]
            first, last = (next(at for at, v in seq if running(v) and running(v)["phase"] == "transferring")
                           for seq in (watch.events, list(reversed(watch.events))))
            asked = [r for r in log if r["method"] in ("GET", "HEAD") and first + 1 < r["t"] < last - 1]
            report.check("watching asked the provider nothing", not asked, json.dumps(asked[:3]))
            again = Watch(node, account, vid)
            failed_run = watch.events[-1][1]["remotes"][0]["last"]
            report.check("a round that left a file behind says so when it is over",
                         failed_run["status"] == "error" and failed_run["failed"]["files"] == 1, json.dumps(failed_run))
            line.refusing = False
            requests = len(line.requests())
            asyncio.run(again.follow(succeeded_after(failed_run["run"]), 20, lambda: node.vh("vault", "sync", str(vid))))
            sent = {r["key"] for r in line.requests()[requests:] if r["method"] == "PUT" and r["key"].startswith("o/")}
            report.check("the next round sends only the file that failed", sent == {line.refused}, f"{len(sent)} objects")

        copy = asyncio.run(watch.ask_once())["remotes"][0]
        report.check("afterwards the copy is complete, by the provider's checksums", copy["held"]["files"] == copy["all"]["files"] == 30
                     and copy["proof"]["checksum"]["files"] == 30 and not copy["missing"], json.dumps(copy))
        report.check("and the last full sync is recorded", bool(copy["last_success_at"]) and time.time() - copy["last_success_at"] < 120)
        summary["copy"] = {k: copy[k] for k in ("all", "held", "proof", "missing")}
    except (DrillError, KeyboardInterrupt) as e:
        report.check("drill completed", False, str(e) or type(e).__name__)
    finally:
        if node is not None:
            node.close()
            try:
                node.inst.stop()
            except Exception as e:  # noqa: BLE001
                report.check("instance stopped", False, str(e))
        if line:
            line.__exit__(None, None, None)
        elif bucket is not None:
            cp = subprocess.run([str(live_tool), "delete", bucket.name], env=live_env, capture_output=True, text=True, timeout=600)
            report.check("live bucket deleted (HeadBucket: gone)", cp.returncode == 0, cp.stdout[-300:])
        summary["checks"] = report.checks
        summary["ok"] = report.ok
        out.write_text(json.dumps(summary, indent=2))
        if not keep:
            shutil.rmtree(private / "staging", ignore_errors=True)
    return report.ok, summary


def serve(port: int, name: str, *, pace: float = 1.0) -> int:
    """The slow bucket alone, for another program's live test (Desktop's LiveSyncProgressTests): any credential will do, part
    3 of the first multipart upload is cut once, and nothing is refused. Runs until its standard input closes."""
    import sys
    line = SlowS3(6 * MB * pace, 24 * MB * pace, port)
    line.refusing = False
    line.cut_part = 3
    with line:
        line.create_bucket(name, "Enabled")
        print(f"{line.endpoint} {name}", flush=True)
        sys.stdin.read()
    return 0


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(prog="vhh.drill_sync", description=serve.__doc__)
    ap.add_argument("command", choices=("serve",))
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--bucket", default="vh-test-slow")
    ap.add_argument("--pace", type=float, default=1.0, help="1 is 6 MB/s for a connection, 24 for all")
    a = ap.parse_args()
    raise SystemExit(serve(a.port, a.bucket, pace=a.pace))

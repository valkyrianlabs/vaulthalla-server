"""A hybrid vault whose bucket archives everything (vault/LocalSpaceMover.hpp, ops/Hybrid.hpp).

    sudo tools/harness/vhh.sh drill hybrid --build build

One vault with the tier `deep_archive` on the harness's own bucket: a mirror first, then hybrid. Two folders are stored on disk,
two in the cloud. The daemon is killed three times while files leave, wherever that hits it, and starts again.

Pass criteria: becoming hybrid sends, deletes and moves nothing; nothing goes before somebody agreed that archived copies are
enough; the files of the two folders leave the disk by themselves, also those that come later, and the others stay; no object is
deleted, sent again or downloaded through all of it; every file has its bytes, here or in the bucket, after each kill; the vault
can't become a mirror while files are in the cloud only; a freed file opens again after its restore, with the same bytes, and
stays then; what somebody writes over an object or deletes in the bucket never replaces or removes a file, and an object that is
gone is reported by name.
"""
from __future__ import annotations

import json
import os
import pwd
import random
import secrets
import shutil
import signal
import subprocess
import time
from pathlib import Path

from vhh.drill import Bucket, DrillError, Node, Report, vault_id_of
from vhh.fake_s3 import FakeS3
from vhh.instance import Instance

VAULT = "Studio"
MB = 1 << 20
AWAY = ("Scans", "Raw")
HERE = ("Projects", "Photos")


def write_files(staging: Path, rng: random.Random, folders: dict[str, list[int]], tag: str) -> list[str]:
    names = []
    for folder, sizes in folders.items():
        (staging / folder).mkdir(parents=True, exist_ok=True)
        for n, size in enumerate(sizes):
            name = f"{folder}/{tag} {n:02d}.bin"
            (staging / name).write_bytes(rng.randbytes(size))
            names.append(name)
    return names


class Disk:
    """Which files have their bytes in the daemon's backing store: said by the store itself, not by the daemon."""

    def __init__(self, node: Node, vault: int):
        self.node, self.vault = node, vault

    def sizes(self) -> list[int]:
        out = []
        for root, _, files in os.walk(self.node.inst.backing):
            out += [os.path.getsize(os.path.join(root, f)) for f in files if ".thumb" not in root]
        return out

    def here(self, path: str) -> int:
        """Files at the path that are on this disk, as `vh fs keep show` counts them."""
        text = self.node.vh("fs", "keep", "show", str(self.vault), path).stdout
        return next((int(line.split(":", 1)[1].split()[0].replace(",", "")) for line in text.splitlines()
                     if line.strip().lower().startswith("on this server")), -1)


def run(build: Path, *, out: Path | None = None) -> tuple[bool, dict]:
    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)   # ended from outside, the daemon, its database and the bucket still go
    report = Report()
    run_id = time.strftime("%Y%m%dT%H%M%S") + "_" + secrets.token_hex(3)
    admin = os.environ.get("SUDO_USER") or "coop"
    private = Path(f"/tmp/vhh_hybrid_{run_id}")
    private.mkdir(mode=0o700)
    pw = pwd.getpwnam(admin)
    os.chown(private, pw.pw_uid, pw.pw_gid)
    out = Path(out) if out else private / "report.json"
    summary: dict = {"run_id": run_id, "report": str(out)}
    rng = random.Random(0xB0)
    node: Node | None = None
    s3 = FakeS3().__enter__()
    try:
        name = f"vh-test-drill-{secrets.token_hex(4)}"
        s3.create_bucket(name, None)
        bucket = Bucket(name, s3, s3.endpoint, "AKIAVHHDRILL", secrets.token_hex(16), "aws", "us-east-1")
        inst = Instance(build, run_id=f"hybriddrill_{run_id}", own_tpm=True)
        inst.start()
        node = Node(inst, admin, private)
        code, said = node.frame(["api-key", "create", "drill", "--access", bucket.access, "--secret", bucket.secret,
                                 "--provider", bucket.provider, "--endpoint", bucket.endpoint, "--region", bucket.region])
        if code != 0:
            raise DrillError(f"api-key create failed ({code}): {said[-300:]}")
        vid = vault_id_of(node.vh("vault", "create", VAULT, "--s3", "--api-key", "drill", "--bucket", bucket.name,
                                  "--storage-tier", "deep_archive").stdout)
        info = node.vh("vault", "sync", "info", str(vid)).stdout.lower()
        report.check("a new bucket vault is hybrid", "hybrid" in info, info[-600:])
        node.vh("vault", "sync", "set", str(vid), "--sync-strategy", "mirror", "--s3-budget-preset", "unlimited")
        disk = Disk(node, vid)
        staging = private / "staging"
        sums: dict[str, str] = {}

        def add(folders: dict[str, list[int]], tag: str) -> None:
            names = write_files(staging, rng, folders, tag)
            for line in subprocess.run(["sha256sum", "--", *names], cwd=staging, capture_output=True, text=True,
                                       check=True).stdout.splitlines():
                digest, _, file = line.partition("  ")
                sums[file] = digest
            subprocess.run(["chown", "-R", f"{admin}:{admin}", str(staging)], check=True)
            node.sh(f"cp -r {staging}/. MNT/{VAULT.lower()}/", timeout=300)
            shutil.rmtree(staging)

        def objects() -> dict[str, str]:
            return {k: v[0]["etag"] for k, v in bucket.keys().items() if k.startswith("o/") and not v[0]["delete_marker"]}

        def until(what: str, so, seconds: float) -> bool:
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if so():
                    return True
                time.sleep(0.3)
            return report.check(what, False, f"not within {seconds:.0f} s: "
                                + "; ".join(f"{f} {disk.here('/' + f)}" for f in (*AWAY, *HERE)))

        add({f: [40 * MB] * 6 + [200_000] * 20 for f in AWAY} | {f: [3 * MB] * 4 for f in HERE}, "first")
        node.sync(vid)
        sent = objects()
        report.check("everything is in the bucket, archived", len(sent) == len(sums) and all(
            s3.current(bucket.name, k).storage_class == "DEEP_ARCHIVE" for k in sent), f"{len(sent)} of {len(sums)}")

        # ---- a mirror becomes hybrid
        s3.clear_requests()
        node.vh("vault", "sync", "hybrid", str(vid), "--yes")
        node.sync(vid)
        report.check("becoming hybrid moves nothing", objects() == sent and all(disk.here(f"/{f}") > 0 for f in (*AWAY, *HERE))
                     and not [r for r in s3.requests() if r["key"].startswith("o/") and r["method"] in ("GET", "PUT", "DELETE")])

        # ---- the agreement
        refused = node.vh("fs", "store", str(vid), "/Scans", "cloud", "--yes", check=False)
        report.check("an archive needs the agreement", refused.returncode != 0 and "archived" in refused.stdout + refused.stderr,
                     (refused.stdout + refused.stderr)[-300:])
        shown = node.vh("fs", "store", str(vid), "/Scans", "cloud").stdout
        summary["shown"] = shown
        time.sleep(3)
        report.check("nothing went without it", disk.here("/Scans") == 26 and len(disk.sizes()) >= len(sums), shown[-600:])

        # ---- they leave, and the daemon is killed meanwhile
        s3.clear_requests()
        for folder in AWAY:
            node.vh("fs", "store", str(vid), f"/{folder}", "cloud", "--archived-ok", "--yes")
        kills = []
        for _ in range(3):
            before = len(disk.sizes())
            end = time.monotonic() + 60
            while len(disk.sizes()) >= before and time.monotonic() < end:
                time.sleep(0.01)
            time.sleep(rng.random() * 0.5)
            inst.restart(kill=True)
            left = {f: disk.here(f"/{f}") for f in AWAY}
            kills.append({"before": before, "left": left})
            report.check("after a kill the bucket has every object", objects() == sent, json.dumps(kills[-1]))
            if not sum(left.values()):
                break
        summary["kills"] = kills
        report.check("a kill hit it while files were leaving", any(0 < sum(k["left"].values()) < 52 for k in kills), json.dumps(kills))
        node.vh("vault", "sync", str(vid))
        if until("all of them leave", lambda: not sum(disk.here(f"/{f}") for f in AWAY), 120):
            report.check("all of them leave", True)
        report.check("the other folders stay", all(disk.here(f"/{f}") == 4 for f in HERE))

        # ---- what comes later, and later passes
        add({"Scans": [30 * MB, 100_000], "Projects": [100_000]}, "later")
        node.sync(vid)
        if until("what is added later goes too", lambda: not disk.here("/Scans"), 120):
            report.check("what is added later goes too", True)
        report.check("and only there", disk.here("/Projects") == 5)
        for _ in range(2):
            node.vh("vault", "sync", str(vid))
            time.sleep(4)
        now = objects()
        report.check("no object was replaced or deleted", {k: now.get(k) for k in sent} == sent and len(now) == len(sums),
                     f"{len(now)} objects for {len(sums)} files")
        log = [r for r in s3.requests() if r["key"].startswith("o/")]
        report.check("none was downloaded, deleted or sent twice", not [r for r in log if r["method"] in ("GET", "DELETE")]
                     and len({r["key"] for r in log if r["method"] == "PUT"} - set(sent)) == 3
                     and not {r["key"] for r in log if r["method"] == "PUT"} & set(sent),
                     json.dumps([r for r in log if r["method"] in ("GET", "DELETE")][:3]))

        back = node.vh("vault", "sync", "set", str(vid), "--sync-strategy", "mirror", check=False)
        report.check("it can't become a mirror while files are in the cloud only",
                     back.returncode != 0 and "/Scans" in back.stdout + back.stderr, (back.stdout + back.stderr)[-400:])

        # ---- opening one again
        one = "Scans/first 03.bin"
        early = node.sh(f"cat 'MNT/{VAULT.lower()}/{one}' > /dev/null && echo read || echo refused", timeout=60).stdout.strip()
        report.check("an archived one doesn't open before its restore", early == "refused", early)
        node.vh("fs", "restore", str(vid), f"/{one}", "--yes")
        back = node.sh(f"sha256sum 'MNT/{VAULT.lower()}/{one}'", timeout=60).stdout.split()[0]
        report.check("after it, it has the same bytes", back == sums[one])
        node.vh("vault", "sync", str(vid))
        time.sleep(8)
        report.check("and stays for now", disk.here("/Scans") == 1, str(disk.here("/Scans")))
        for folder in HERE:
            for file in (f for f in sums if f.startswith(folder)):
                if node.sh(f"sha256sum 'MNT/{VAULT.lower()}/{file}'").stdout.split()[0] != sums[file]:
                    report.check("the files that stayed are whole", False, file)

        # ---- somebody else changes the bucket
        report.check("nothing is reported lost", "neither here" not in node.vh("fs", "keep", "show", str(vid), "/").stdout)
        on_disk = [k for k in sent if 2 * MB < len(s3.current(bucket.name, k).body) < 5 * MB]   # Projects and Photos
        for n, key in enumerate(on_disk):
            bucket.admin("put", b"somebody else's", key=key) if n % 2 else bucket.admin("purge", b"x", key=key)
        for key in sent:
            if (v := s3.current(bucket.name, key)) and len(v.body) > 39 * MB:
                bucket.admin("purge", b"x", key=key)
        node.vh("vault", "sync", "reconcile", str(vid), "--allow-list-scan")
        node.vh("vault", "sync", str(vid))   # the listing renews the index, the pass after it compares
        end = time.monotonic() + 60
        text = ""
        while time.monotonic() < end and "first 00.bin" not in text:
            time.sleep(2)
            text = node.vh("fs", "keep", "show", str(vid), "/").stdout
        summary["lost"] = text
        report.check("objects that are gone are reported by the files' names", "first 00.bin" in text, text[-600:])
        # The pass that reported them may have sent these already: another one then has nothing to publish.
        def whole() -> int:
            return sum(1 for k in on_disk if (v := s3.current(bucket.name, k)) and len(v.body) > 2 * MB)
        while time.monotonic() < end + 60 and whole() < len(on_disk):
            time.sleep(2)
        node.vh("vault", "sync", str(vid))
        time.sleep(8)
        report.check("what is on disk is sent again over what was changed or deleted", on_disk and whole() == len(on_disk),
                     f"{whole()} of {len(on_disk)} objects")
        report.check("and its files are as they were", all(
            node.sh(f"sha256sum 'MNT/{VAULT.lower()}/{f}'").stdout.split()[0] == sums[f] for f in sums if f.startswith(HERE)))
        report.check("no conflict comes of it", "no open" in (said := node.vh("sync", "resolve", "--list").stdout.lower())
                     or not said.strip(), said[-300:])
        listed = node.sh(f"ls 'MNT/{VAULT.lower()}/Scans' | wc -l").stdout.strip()
        report.check("a file whose object is gone stays listed", listed == "28", listed)
    except (DrillError, KeyboardInterrupt) as e:
        report.check("drill completed", False, str(e) or type(e).__name__)
    finally:
        if node is not None:
            node.close()
            try:
                node.inst.stop()
            except Exception as e:  # noqa: BLE001
                report.check("instance stopped", False, str(e))
        s3.__exit__(None, None, None)
        summary["checks"] = report.checks
        summary["ok"] = report.ok
        out.write_text(json.dumps(summary, indent=2))
        shutil.rmtree(private / "staging", ignore_errors=True)
    return report.ok, summary

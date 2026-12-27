"""A disk that is nearly full before and after the upgrade. The new release keeps a part of every disk free (disk.keep_free)
and refuses what would take it, so files the old one still took are refused now: nothing that is there may suffer from that,
a save that is refused may cost nobody the file, and with room again everything goes on by itself."""
from __future__ import annotations

import os
from pathlib import PurePosixPath

from vhh.upgrade import features, judge, plan, record, trash, world
from vhh.upgrade.machines import OWNER, Server
from vhh.upgrade.plan import Vault
from vhh.upgrade.world import World

SERVER = "others"
BEFORE, AFTER = 1700, 700       # MiB free: enough for the package, and then less than 5 % of a 24 GB disk
TARGETS = ("cache keep local plain", "sync keep local sealed", "mirror keep local plain", "sync ask plain", "Rules")
KEPT = 0.05                     # disk.keep_free: auto, on a disk under 100 GB
GROWS = "/drift/local 1.txt"
NEW, OVER, THERE, GONE = "/full/new.bin", "/drift/local 0.txt", "/drift/came while full.bin", "/drift/gone here 0.txt"


def leave(s: Server, mib: int) -> None:
    """Fills the server's disk until this much is free."""
    ballast = s.path("/ballast")
    ballast.unlink(missing_ok=True)
    os.sync()
    free = s.disk.free_bytes()
    with open(ballast, "wb") as f:
        os.posix_fallocate(f.fileno(), 0, max(1, free - (mib << 20)))


def try_to_write(w: World, v: Vault, path: str, size: int, seed: str) -> str | None:
    """As `features.write`, but the plan stays as it is. The error a program got, None if there was none."""
    task = plan.File(path, size, seed).to_task()
    failed = w.servers[v.server].agent("write", user=OWNER, root=w.root(v), files=[task])["failed"]
    return str(failed[0]) if failed else None


def nearly_full(r) -> None:
    w = r.thaw(SERVER)
    s = w.servers[SERVER]
    vaults = [w.plan(f"{SERVER}/{n}") for n in TARGETS]
    cloud = [v for v in vaults if v.strategy]
    fetching = [v for v in cloud if v.layout == "transparent" and v.strategy == "sync"]
    before, objects, mark = r.take(w, SERVER, "before (nearly full)"), r.provider.inventory(), r.provider.mark()
    leave(s, BEFORE)
    r.upgrade(w, SERVER)
    r.fact("free after the upgrade", s.disk.free_bytes())
    leave(s, AFTER)
    s.restart()
    for _ in range(2):
        ended = world.sync_all(w, SERVER)
    r.same("every round ends well while nothing has to be stored", [
        f"{x['vault']}: {x['status']} {x['error'] or x['stall'] or ''}" for x in ended if x["status"] != "success"])
    r.same("published vaults transferred and deleted nothing",
           judge.unasked_transfers(r.provider.since(mark), r.publishing(w)))
    r.same("every object in the buckets is there, the same version",
           judge.compare_objects(objects, r.provider.inventory(), bookkeeping=False))
    r.compare(w, SERVER, before, r.take(w, SERVER, "after (nearly full)"), "nearly full")

    # What a program and a bucket bring now.
    keys = [v.key() for v in vaults]

    def seen() -> dict:
        return record.files(w, SERVER, keys=keys, skip={k: x for k, x in r.unread(w).items() if k in keys})
    for v in vaults:
        features.change(w, v, {"do": "mkdir", "path": str(PurePosixPath(NEW).parent)})
        v.dirs.append(str(PurePosixPath(NEW).parent))
    was = seen()
    said = {v.key(): try_to_write(w, v, NEW, 2 * plan.MIB, f"{v.name}:full") for v in vaults}
    r.fact("a new file", said)
    r.same("a new file is refused for want of space", [f"{k}: {x}" for k, x in said.items() if not x or "28" not in x])
    r.same("and leaves nothing behind that looks like a file", [f"{k}{p}" for k, x in seen().items() for p in x if p == NEW])
    drifted = [v for v in vaults if v.name != "Rules"]
    said = {v.key(): try_to_write(w, v, OVER, 3 * plan.MIB, f"{v.name}:over") for v in drifted}
    r.fact("a file written over", said)
    now, waits = seen(), {}
    for v in drifted:
        waits[v.key()] = [p for p in trash.listed(w, v, earlier=True)] if trash.keeps_replaced(s) else []
    lost, told = [], {}
    for v in drifted:
        k, planned = v.key(), v.file(OVER)
        here = now[k].get(OVER, {}).get("sha256")
        told[k] = ("as it was" if here == planned.sha256 else "written over" if said[k] is None else
                   f"{now[k].get(OVER, {}).get('size', 'gone')} bytes") + (
                       ", the earlier content in the trash" if OVER in waits[k] else "")
        if said[k] is not None and here != planned.sha256 and OVER not in waits[k]:
            lost.append(f"{k}{OVER}: refused ({said[k]}), and what it held is nowhere: {told[k]}")
    r.fact("what became of the file written over", told)
    r.same("a save that is refused costs nobody the file", lost)
    for v in fetching:
        r.provider.put(v.bucket, THERE.lstrip("/"), features.body(f"{v.name}:came", 2 * plan.MIB))
    world.relist(w, SERVER, fetching)
    ended = world.sync_all(w, SERVER, fetching)
    r.fact("a file that came into the bucket", {x["vault"]: f"{x['status']}: {x['stall'] or x['error'] or ''}" for x in ended})
    r.same("no file from a bucket is there with other content than it has there", [
        f"{v.key()}{THERE}: {x}" for v in fetching if (x := seen()[v.key()].get(THERE))
        and x.get("sha256") != plan.File(THERE, 2 * plan.MIB, f"{v.name}:came").sha256])
    for v in drifted:
        features.forget(w, v, GONE)
    r.same("a file can still be deleted", [f"{k}{GONE}" for k, x in seen().items() if GONE in x])
    r.same("and nothing else has changed", [
        f for f in judge.compare_files({k: {p: x for p, x in was[k].items() if p not in (OVER, GONE)} for k in keys},
                                       {k: {p: x for p, x in rows.items() if p not in (OVER, GONE, THERE)}
                                        for k, rows in seen().items()}, fields=("kind", "size", "sha256", "target"))])

    # The disk gets too full in the middle of a save: there is room for what the file held, and not for what it is to hold.
    leave(s, round(s.disk.size_bytes() * KEPT / plan.MIB) + 16)
    grows = {v.key(): try_to_write(w, v, GROWS, 64 * plan.MIB, f"{v.name}:grows") for v in drifted}
    now = seen()
    r.fact("a file that grew too much for the disk", grows)
    r.same("a save that fails on the way leaves the file as it was", [
        f"{v.key()}{GROWS}: {grows[v.key()] or 'was not refused'}, {now[v.key()].get(GROWS)}" for v in drifted
        if not grows[v.key()] or now[v.key()].get(GROWS, {}).get("sha256") != v.file(GROWS).sha256])

    # Room again.
    s.path("/ballast").unlink()
    for v in vaults:
        features.write(w, v, NEW, 2 * plan.MIB, f"{v.name}:full")
    for v in drifted:
        features.write(w, v, OVER, 3 * plan.MIB, f"{v.name}:over")
    for v in fetching:
        v.files.append(plan.File(THERE, 2 * plan.MIB, f"{v.name}:came"))
    for _ in range(3):
        ended = world.sync_all(w, SERVER, cloud)
    r.same("with room again every round ends well", [
        f"{x['vault']}: {x['status']} {x['error'] or x['stall'] or ''}" for x in ended if x["status"] != "success"])
    want = r.expected(w, SERVER)
    r.same("and every file is there, those that had to wait too", judge.against_plan({k: want[k] for k in keys}, seen()))
    top = {v.bucket: r.provider.inventory()[v.bucket] for v in cloud if v.layout == "transparent"}
    r.same("in the buckets as well", [
        f"{v.bucket}/{p.lstrip('/')}: missing or other content" for v in cloud if v.layout == "transparent" for p in (NEW, OVER)
        if top[v.bucket].get(p.lstrip("/"), [{"digest": None}])[0].get("digest") != v.file(p).sha256])

"""An upgrade while the server is in the middle of moving files: every bucket vault has uploads, large ones in parts too,
and downloads waiting, the line is slow, and apt stops the service with transfers under way. Nothing may get lost by that,
and nothing may be sent again and again."""
from __future__ import annotations

import json
import threading
from collections import Counter

from vhh.upgrade import features, judge, plan, record, trash, trouble, world
from vhh.upgrade.world import World

SERVER = "others"
UP, DOWN, LARGE = 8, 6, 12 << 20      # new files per vault on either side; above 5 MiB an upload goes in parts
FAST, SLOW = 0.25, 8.0                # the share of the files that moves at once; seconds for each one after that
SENT = {"PutObject", "CompleteMultipartUpload"}
GONE = "/drift/gone here 0.txt"


def moved(requests: list[dict], keys: set[tuple[str, str]] | None = None) -> Counter:
    """(bucket, object) → how often a file's object was sent whole. `keys`: only these."""
    return Counter((r["bucket"], r["key"]) for r in requests if r["op"] in SENT and r["status"] == 200
                   and not world.is_bookkeeping(r) and (keys is None or (r["bucket"], r["key"]) in keys))


def not_in_the_bucket(files: list[tuple[str, str, plan.File]], inventory: dict, clear: set[str]) -> list[str]:
    """(bucket, object, file) that the bucket doesn't hold as its current version; in a clear bucket also with other bytes."""
    out = []
    for bucket, key, f in files:
        top = inventory.get(bucket, {}).get(key, [{"deleted": True}])[0]
        if top["deleted"]:
            out.append(f"{bucket}/{key}: {f.path} is not there")
        elif bucket in clear and top["digest"] != f.sha256:
            out.append(f"{bucket}/{key}: {f.path} holds other bytes")
        elif bucket not in clear and top["size"] < f.size:
            out.append(f"{bucket}/{key}: {f.path} has {top['size']} bytes, less than its {f.size}")
    return out


def lost_objects(before: dict, after: dict, deleted: dict[str, str | bool]) -> list[str]:
    """Objects that were there and are gone or changed. In each bucket one file was deleted: `deleted` is its name in a clear
    bucket; a sealed one's objects have no names to follow (False), so there one missing object is right."""
    out = []
    for bucket, name in deleted.items():
        was = before[bucket]
        found = judge.compare_objects({bucket: was}, {bucket: {k: x for k, x in after[bucket].items() if k in was}},
                                      bookkeeping=False)
        if name:
            out += [f for f in found if not f.startswith(f"{bucket}/{name}: ")]
        elif len(found) > 1 or any("new version" in f or "rewritten" in f for f in found):
            out += found
    return out


def sends_new_files(v: plan.Vault, new_migrations: list[str]) -> bool:
    """Whether a file written on the server reaches the bucket. A `mirror` sent it only with keep_local until migration 211,
    which makes both sides hold everything."""
    return v.strategy != "mirror" or v.policy == "keep_local" or any(m.startswith("211_") for m in new_migrations)


def in_the_middle(r) -> None:
    w: World = r.thaw(SERVER)
    s = w.servers[SERVER]
    # mirror + keep_remote follows its bucket: what exists on the server only is removed there, upgrade or not.
    combos = [v for v in w.of(SERVER) if "/drift" in v.dirs and (v.strategy, v.policy) != ("mirror", "keep_remote")]
    fetches = [v for v in combos if v.layout == "transparent" and v.strategy in ("cache", "sync")]
    before, mark = r.provider.inventory(), r.provider.mark()
    want_down = {v.key(): [plan.File(f"/drift/from there {k}.bin", 150_000 + k, f"{v.name}:from there:{k}")
                           for k in range(DOWN)] for v in fetches}
    large = [v for v in combos if v.policy == "keep_local"]
    pending = trouble.new_migrations(r)
    never_sent = {(v.bucket, f"/drift/busy {k}.bin") for v in combos for k in range(UP) if not sends_new_files(v, pending)}
    up = len(combos) * UP + len(large) - len(never_sent)
    total = up + sum(map(len, want_down.values()))
    r.provider.pace(round(total * FAST), SLOW)
    for v in combos:
        for k in range(UP):
            features.write(w, v, f"/drift/busy {k}.bin", 200_000 + k, f"{v.name}:busy:{k}")
        if v in large:
            features.write(w, v, "/drift/busy large.bin", LARGE + 7, f"{v.name}:busy:large")
        features.forget(w, v, GONE)
    for v in fetches:
        for f in want_down[v.key()]:
            r.provider.put(v.bucket, f.path.lstrip("/"), features.body(f.seed, f.size))
    world.relist(w, SERVER, fetches)
    for v in combos:
        s.vh("vault", "sync", str(w.id(v)), check=False)

    def begun() -> bool:
        return r.provider.paced() >= round(total * FAST)
    world.wait("a sync in full swing", begun, 300, 0.2)

    # ---- the upgrade, and what was under way when the service stopped
    seen: dict = {}

    def watch() -> None:
        pid = s.unit().get("MainPID")
        while s.unit().get("MainPID") == pid and not stop.wait(0.2):
            seen["at"] = r.provider.mark()
    stop = threading.Event()
    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    r.upgrade(w, SERVER)
    stop.set()
    watcher.join(30)
    sent_before = moved(r.provider.since(mark)[:seen["at"] - mark])
    r.fact("sent when the old service stopped", {"files": sum(sent_before.values()), "of": up})
    r.check("the service was stopped in the middle of its transfers", sum(sent_before.values()) < up,
            f"{sum(sent_before.values())} files were sent already")
    r.provider.pace(None)
    world.relist(w, SERVER, fetches)
    for _ in range(3):
        last = world.sync_all(w, SERVER, combos)
    r.same("every vault's last round ends well", [f"{x['vault']}: {x['status']} {x['error'] or x['stall'] or ''}" for x in last
                                                  if x["status"] != "success" or x["failed"]])
    # ---- the files, here and in the buckets
    keys = [v.key() for v in combos]
    wanted = {k: dict(x) for k, x in r.expected(w, SERVER).items() if k in keys}
    for key, files in want_down.items():
        wanted[key].update(plan.expected([plan.Vault(SERVER, key.split("/", 1)[1], files)])[key])
    r.same("every file is on the server with its content, those that came from a bucket too",
           judge.against_plan(wanted, record.files(w, SERVER, keys=keys)))
    uids = {(x[0], x[1]): x[2] for x in json.loads(s.sql(
        "SELECT json_agg(json_build_array(v.name, e.path, f.object_uid)) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
        "JOIN vault v ON v.id = e.vault_id"))}
    objects = [(v.bucket, trash.object_key(v, f.path, uids.get((v.name, f.path))), f)
               for v in combos for f in [*v.files, *want_down.get(v.key(), [])]
               if f.link is None and (v.name, f.path) in uids   # what the server lacks was named above
               and (v.bucket, f.path) not in never_sent]
    now, clear = r.provider.inventory(), {v.bucket for v in combos if v.layout == "transparent"}
    r.same("and in its bucket", not_in_the_bucket(objects, now, clear))
    # ---- what it cost
    requests = r.provider.since(mark)
    mine = {(b, k) for b, k, f in objects if f.path.startswith("/drift/busy")}
    often = moved(requests, mine)
    r.fact("files sent twice, as the first try was cut off or not recorded", sum(1 for n in often.values() if n == 2))
    r.same("no file is sent more than twice", [f"{b}/{k}: {n} times" for (b, k), n in often.items() if n > 2])
    r.same("nothing else is sent", [f"{b}/{k}" for b, k in moved(requests) if (b, k) not in mine])
    r.same("no object that was there is gone or changed, but for the one file deleted in each vault",
           lost_objects({b: before[b] for b in {v.bucket for v in combos}}, now, {v.bucket: v.layout == "transparent" and
                                                                                 GONE.lstrip("/") for v in combos}))
    r.fact("uploads in parts left open at the provider", r.provider.open_uploads())

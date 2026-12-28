"""The trash over an upgrade. Up to 1.43 a deleted file was gone with the next sync. Since migration 209 it waits for a set
time, on the server and in every bucket, and can come back. So a release that brings it changes what a deletion does to a
bucket, and has to be careful with files that were deleted just before it was installed.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from vhh.upgrade import features, judge, plan, record, world
from vhh.upgrade.machines import MachineError, Server
from vhh.upgrade.plan import Vault
from vhh.upgrade.world import World

SERVER = "others"
DAY, KEEP = 24 * 3600, 2 * 3600    # the default, and the time the stage sets


def keeps_replaced(s: Server) -> bool:
    """Whether what a file held before it was replaced waits in the trash too, as a row of its own (migration 210)."""
    return (s.path(world.MIGRATIONS) / "210_replaced_files.sql").exists()


def rows(s: Server, since: int = 0) -> list[dict]:
    """The deleted files in the trash as the database has it, from row `since` on. An older release knows only `deleted_at`."""
    new, files_only = world.keeps_trash(s), " AND t.content_of IS NULL" if keeps_replaced(s) else ""
    why, blob = ("t.emptied_why", "b.storage_name") if new else ("NULL::text", "NULL::text")
    join = "LEFT JOIN recovery_blob b ON b.id = t.blob_id" if new else ""
    return json.loads(s.sql(
        "SELECT COALESCE(json_agg(json_build_object('id', t.id, 'vault', v.name, 'path', t.path, 'uid', t.object_uid, 'over', "
        f"t.deleted_at IS NOT NULL, 'why', {why}, 'blob', {blob}) ORDER BY t.id), '[]') FROM files_trashed t JOIN vault v "
        f"ON v.id = t.vault_id {join} WHERE t.id > {since}{files_only}"))


def object_key(v: Vault, path: str, uid: str | None) -> str:
    """The name of a file's object: its path, or its uid in base32 (128 bits and two zero ones, five at a time)."""
    if v.layout == "transparent":
        return path.lstrip("/")
    bits = uuid.UUID(uid).int << 2
    return "o/" + "".join("0123456789abcdefghjkmnpqrstvwxyz"[bits >> shift & 31] for shift in range(125, -1, -5))


def buckets(w: World, v: Vault) -> list[str]:
    second = w.things.get("second_buckets", {}).get(v.key())
    return [b for b in (v.bucket, second) if b]


def listed(w: World, v: Vault, earlier: bool = False) -> dict[str, dict]:
    """path → what `vh trash list` says of the file deleted there, or of what the file there held `earlier`."""
    return {i["path"]: i for i in w.servers[v.server].vh_json("trash", "list", str(w.id(v)))["items"]
            if i.get("earlier_content", False) == earlier}


def bring_back(w: World, v: Vault, path: str, earlier: bool = False) -> dict:
    """`vh trash restore`: what it says became of the file."""
    s, item = w.servers[v.server], listed(w, v, earlier).get(path)
    if item is None:
        return {"path": path, "error": "not listed"}
    cp = s.vh("trash", "restore", str(w.id(v)), str(item["id"]), "--json", check=False)
    try:
        return json.JSONDecoder().raw_decode(cp.stdout[cp.stdout.find("{"):])[0]["files"][0]
    except (ValueError, KeyError, IndexError):
        return {"path": path, "error": (cp.stdout + cp.stderr)[-300:]}


# ---------------------------------------------------------------------------------------------------- a day in the pair

def deleted_on_the_public_server(r, w: World, news: Vault, victim: plan.File, when: str) -> None:
    """A file deleted in a vault that is published and mirrored home: it waits in the bucket, comes back on both servers,
    and once deleted for good it is gone from both and from the bucket. The home server may run either release."""
    s, home, key = w.servers["public"], f"home/{news.name}", victim.path.lstrip("/")
    if not world.keeps_trash(s):
        return

    def in_bucket() -> bool:
        return not r.provider.inventory()[news.bucket].get(key, [{"deleted": True}])[0]["deleted"]

    def level() -> None:
        world.sync_all(w, "public", [news])
        world.wait("the copies at home", lambda: world.mirrors_level(w), 300, 1.0)

    def at_home() -> str | None:
        return record.files(w, "home", keys=[home])[home].get(victim.path, {}).get("sha256")
    r.check(f"{when}: a file deleted on the public server waits in its bucket", in_bucket())
    mark = r.provider.mark()
    said = bring_back(w, news, victim.path)
    if r.check(f"{when}: and comes back from the trash", said.get("restored_to") == victim.path, str(said)):
        news.files.append(victim)
        level()
        r.check(f"{when}: at home too, with its content", at_home() == victim.sha256)
        r.same(f"{when}: and nothing is sent for it", [
            x for x in judge.unasked_transfers(r.provider.since(mark), {news.bucket}) if f"/{key} " in x])
        features.forget(w, news, victim.path)
        level()
    world.empty_trash(w, [v for v in w.of("public") if v.strategy])
    level()
    r.check(f"{when}: deleted for good, it is gone from the bucket and at home", not in_bucket() and at_home() is None)


# ---------------------------------------------------------------------------------------------------- the stage

KINDS = ("back", "out", "lost", "new back", "new out")


def picks(v: Vault) -> dict[str, str]:
    """Files of a vault by what becomes of them. Deleted on the old release: `back` is restored after the upgrade, `out`
    waits until its time is over, `lost` has no object any more when the new release looks. Deleted on the new one: `new
    back` and `new out`."""
    if "/drift" in v.dirs:
        return dict(zip(KINDS, (f"/drift/{n}.txt" for n in ("same 0", "same 1", "local 0", "remote 0", "remote 1")), strict=True))
    usual = [f.path for f in v.files if f.link is None and f.size and not f.path.startswith((
        "/odd names", "/tapes", "/away", "/kept", "/open", "/private"))]
    where = "/tapes/" if v.name == "Tiers" else "/away/"
    special = [f.path for f in v.files if f.path.startswith(where)] or usual[2:]
    return {"back": special[0], "out": special[1], "new back": usual[0], "new out": special[2]}


def over_an_upgrade(r) -> None:
    """Files deleted right before the upgrade, while no bucket answers, so that the old release can't finish: what the new
    one makes of them, and of files deleted after it, until their time is over. Every strategy, policy and layout, a file
    in an archive tier, one that is only in its bucket, a vault with two buckets, and a local vault."""
    w = r.thaw(SERVER)
    s = w.servers[SERVER]
    combos = [v for v in w.of(SERVER) if "/drift" in v.dirs]
    cloud = [*combos, *(w.plan(f"{SERVER}/{n}") for n in ("Tiers", "Two buckets", "Freed"))]
    local = w.plan(f"{SERVER}/Rules")
    everything = [*cloud, local]
    keys, chosen = [v.key() for v in everything], {v.key(): picks(v) for v in everything}
    in_use = [v for v in combos if v.policy == "keep_local" and v.layout == "transparent"]   # their names are used again
    first = int(s.sql("SELECT COALESCE(max(id), 0) FROM files_trashed"))
    left_over = int(s.sql("SELECT count(*) FROM files_trashed t WHERE deleted_at IS NULL AND NOT EXISTS (SELECT 1 FROM "
                          "vault_remote r WHERE r.vault_id = t.vault_id)"))
    unread = r.unread(w)
    was: dict[tuple[str, str], plan.File] = {}

    def delete(v: Vault, path: str) -> None:
        was[v.key(), path] = v.file(path)
        features.forget(w, v, path)

    def files(read: tuple[str, ...] = ()) -> dict:
        """The vaults through the mount. What is only in a bucket is read when the drill has brought it back."""
        return record.files(w, SERVER, keys=keys, skip={k: [p for p in x if p not in read] for k, x in unread.items()})

    def as_planned(name: str) -> None:
        wanted = {k: x for k, x in r.expected(w, SERVER).items() if k in keys}
        r.same(name, judge.against_plan(wanted, files(), unread=unread))

    def sync(times: int = 1) -> None:
        for _ in range(times):
            world.sync_all(w, SERVER, everything, local=True)

    want: dict[tuple[str, str], str] = {}

    def stands(name: str, **becomes: str) -> None:
        """Every row stands as `want` says, once the kinds in `becomes` have moved on."""
        for v in everything:
            for kind, state in becomes.items():
                if path := chosen[v.key()].get(kind.replace("_", " ")):
                    want[v.name, path] = state
        r.same(name, judge.trash_rows(want, rows(s, first)))

    r.provider.down.add("*")
    for v in everything:
        for kind in ("back", "out", "lost"):
            if kind in chosen[v.key()]:
                delete(v, chosen[v.key()][kind])
    for v in in_use:
        for k in range(2):
            path = f"/drift/both {k}.txt"
            delete(v, path)
            features.write(w, v, path, 800 + k, f"{v.name}:in its place:{k}")
            want[v.name, path] = "waits"
    old = rows(s, first)
    if done := [x for x in old if x["over"]]:
        raise MachineError(f"the old release has finished {len(done)} of {len(old)} deletions without its buckets: {done[:3]}")
    uid = {(x["vault"], x["path"]): x["uid"] for x in old}
    for v in combos:
        path = chosen[v.key()]["lost"]
        key = object_key(v, path, uid[v.name, path])
        if key not in r.provider.inventory()[v.bucket]:
            raise MachineError(f"{v.bucket} has no object {key} for {path}")
        r.provider.delete(v.bucket, key)
    objects, mark = r.provider.inventory(), r.provider.mark()
    taken = {f"{v.bucket}/{object_key(v, chosen[v.key()]['lost'], uid[v.name, chosen[v.key()]['lost']])}" for v in combos}

    r.upgrade(w, SERVER)
    want[local.name, chosen[local.key()]["back"]] = want[local.name, chosen[local.key()]["out"]] = "over"
    for v in cloud:
        want.update({(v.name, chosen[v.key()][k]): "waits" for k in ("back", "out", "lost") if k in chosen[v.key()]})
    stands("while no bucket answers, no file is called gone")
    r.check("the records of a vault without a bucket are closed: its files were gone already", left_over > 0 and s.sql(
        "SELECT count(*) FROM files_trashed t WHERE deleted_at IS NULL AND NOT EXISTS (SELECT 1 FROM vault_remote r WHERE "
        "r.vault_id = t.vault_id)") == "0", f"{left_over} before the upgrade")
    r.provider.down.clear()
    world.relist(w, SERVER, combos)
    sync(2)
    r.fact("requests of the first rounds", judge.tally(r.provider.since(mark)))
    want.update({(v.name, chosen[v.key()]["lost"]): "gone: missing" for v in combos})
    stands("what was deleted before the upgrade waits, and what no bucket has is given up")
    replaced = {f"{v.bucket}/drift/both {k}.txt" for v in in_use for k in range(2)}

    def in_its_place(finding: str) -> str | None:
        name, what = finding.split(": ", 1)
        if name in taken and what == "deleted (delete marker)":
            return "the drill had taken it away, and the server deletes it once more"
        return "another file has the name by now, and was sent" if name in replaced else None
    r.same("and its object with it: every other one is there, the same version",
           judge.compare_objects(objects, r.provider.inventory(), bookkeeping=False), allow=in_its_place)
    as_planned("no deleted file is back in its folder, and every other file is as it was")

    def left(low: int, high: int) -> list[str]:
        out = []
        for v in cloud:
            told = {p: x for p, x in listed(w, v).items() if (v.name, p) in want}
            due = {p for (name, p), state in want.items() if name == v.name and state == "waits"}
            out += [f"{v.name}{p}: {'not listed' if p in due else 'listed'}" for p in due ^ told.keys()]
            out += [f"{v.name}{p}: {x['seconds_left']} s left" for p, x in told.items() if not low < x["seconds_left"] <= high]
        return out
    r.same("each is listed with the full time from the upgrade on", left(DAY - 3600, DAY))
    s.vh("trash", "server", "--keep", "2h", "--yes")
    r.same("a shorter time set for the server counts at once", left(KEEP - 3600, KEEP))

    def compared_again(finding: str) -> str | None:
        """Where objects have their files' names, a file that is back is a new one to the sync. Of an object somebody else
        put there it has no hash, so it compares the two sides once more: one transfer of the same content."""
        for v in combos:
            old, new = chosen[v.key()]["back"], chosen[v.key()]["new back"]
            if v.layout == "transparent" and (finding.startswith(f"PutObject {v.bucket}{old} ")
                                              or finding.startswith(f"{v.key()}{new}: mtime was ")):
                return "somebody else's object, transferred once more with the same content"
        return None

    # Back out of the trash.
    mark, back = r.provider.mark(), {}
    for v in cloud:
        path = chosen[v.key()]["back"]
        back[v.key(), path] = bring_back(w, v, path)
    for v in in_use:
        back[v.key(), "/drift/both 0.txt"] = bring_back(w, v, "/drift/both 0.txt")
    beside = {(v.key(), "/drift/both 0.txt"): "/drift/both 0 (restored).txt" for v in in_use}
    r.same("each file comes back where it was, or beside the one that has its name", [
        f"{key}{path}: {x}" for (key, path), x in back.items() if x.get("restored_to") != beside.get((key, path), path)])
    tiers = w.plan(f"{SERVER}/Tiers")
    tape = chosen[tiers.key()]["back"]
    r.check("one from an archive tier says that it is archived", bool(back[tiers.key(), tape].get("archived")),
            str(back[tiers.key(), tape]))
    s.vh("fs", "restore", str(w.id(tiers)), tape, "--yes")
    for key, path in back:
        f = was[key, path]
        w.plan(key).files.append(plan.File(beside.get((key, path), path), f.size, f.seed))
    now = files(read=tuple(path for _, path in back))
    r.same("with the content it had", [
        f"{key}{path}: {now[key].get(to)}" for (key, path) in back for to in [beside.get((key, path), path)]
        if now[key].get(to, {}).get("sha256") != was[key, path].sha256])
    sync()
    for v in cloud:
        want[v.name, chosen[v.key()]["back"]] = "over"
    want.update({(v.name, "/drift/both 0.txt"): "over" for v in in_use})
    r.same("and nothing is sent for one that has its own name", [
        x for x in judge.unasked_transfers(r.provider.since(mark), {b for v in cloud for b in buckets(w, v)})
        if not x.startswith(("GetObject", "RestoreObject vhh-tiers/")) and "(restored)" not in x], allow=compared_again)

    # Deleted on the new release: everything a file was comes back.
    before = files()
    for v in everything:
        for kind in ("new back", "new out"):
            delete(v, chosen[v.key()][kind])
    sync()
    stands("what is deleted now waits as well", new_back="waits", new_out="waits")
    said = {(v.key(), chosen[v.key()]["new back"]): bring_back(w, v, chosen[v.key()]["new back"]) for v in everything}
    for key, path in said:
        w.plan(key).files.append(was[key, path])
    now = files()
    r.same("and comes back with its content, times, mode and owner", judge.compare_files(
        {k: {p: before[k][p] for key, p in said if key == k} for k in keys},
        {k: {p: x for p, x in now[k].items() if (k, p) in said} for k in keys}, unread=unread), allow=compared_again)
    sync()
    stands("a file that is back has left the trash", new_back="over")

    # Written over on the new release: what was there before comes back beside the file, which goes on.
    if keeps_replaced(s):
        path, beside_it = "/drift/local 1.txt", "/drift/local 1 (restored).txt"
        over, before, said = [v for v in combos if v.policy != "keep_remote"], {}, {}
        for v in over:
            before[v.key()] = v.file(path)
            features.write(w, v, path, 900, f"{v.name}:written over")
            said[v.key()] = bring_back(w, v, path, earlier=True)
            v.files.append(plan.File(beside_it, before[v.key()].size, before[v.key()].seed))
        r.same("what a file held before it was written over comes back beside it", [
            f"{k}: {x}" for k, x in said.items() if x.get("restored_to") != beside_it])
        as_planned("both with their own content, and nothing else has changed")
        sync(2)
        as_planned("after the next rounds as well")

    # The time.
    world.trash_waited(s, KEEP - 1200)
    held, mark = r.provider.inventory(), r.provider.mark()
    sync(2)
    stands("twenty minutes before the time is over everything still waits")
    r.same("in the buckets too", judge.compare_objects(held, r.provider.inventory(), bookkeeping=False))
    waits = [x for x in rows(s, first) if not x["over"]]
    here, disk = {x["blob"] for x in waits if x["blob"]}, {Path(p).name for p in record.disk(w, SERVER)}
    r.check("on the server's disk as well", bool(here) and here <= disk, f"{len(here - disk)} of {len(here)} are not there")
    world.trash_waited(s, KEEP + 60)
    sync(2)
    want.update({k: "gone: time" for k, state in want.items() if state == "waits"})
    stands("when it is over everything is gone")
    named = {v.name: v for v in everything}
    due: dict[str, set[str]] = {}
    for x in waits:
        v = named[x["vault"]]
        if (v in in_use) and x["path"] == "/drift/both 1.txt":
            continue   # the object of that name is the file's that took its place
        for b in buckets(w, v):
            due.setdefault(b, set()).add(object_key(v, x["path"], x["uid"]))
    r.same("from every bucket, and nothing else with it", judge.left_the_buckets(held, r.provider.inventory(), due))
    r.fact("requests when the time is over", judge.tally(r.provider.since(mark)))
    after = {Path(p).name for p in record.disk(w, SERVER)}
    r.check("from the server's disk", not here & after, f"{len(here & after)} of {len(here)} are still there")
    as_planned("no file in use was touched")
    told = s.vh_json("trash", "server")
    r.check("the trash says that it is empty", told["files"] == 0, str({k: told[k] for k in ("files", "bytes", "keep")}))
    mark = r.provider.mark()
    s.restart()
    sync()
    r.same("a restart and another round delete nothing more", judge.deletions(r.provider.since(mark)))

"""What can go wrong around an upgrade, done on purpose: the daemon killed inside every migration, the power cut during
the installation and right after the first start, a disk with no room, buckets nobody can reach; the two ways back; and
damage planted behind the servers' backs, which the comparisons have to find.

Every case starts from the frozen world `others`, which holds every kind of vault and feature, and ends in the same
comparison as an upgrade that went well.
"""
from __future__ import annotations

import copy
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from vhh.upgrade import features, full, judge, plan, record, trash, world
from vhh.upgrade.machines import OWNER, MachineError, Server
from vhh.upgrade.world import MIGRATIONS, STATE, World

SERVER = "others"


# ---------------------------------------------------------------------------------------------------- interruptions

def interruptions(r) -> None:
    pending = new_migrations(r)
    r.fact("migrations the new release adds", pending)
    if not pending:
        r.say("  the new release adds no migration: there is none to be killed in (an older --from has some)")
    cases = [(f"killed in {name}", lambda w, name=name, n=n: killed_in(r, w, n, name)) for n, name in enumerate(pending)]
    cases += [("power cut while apt installs", lambda w: power_cut_in_apt(r, w)),
              ("power cut right after the first start", lambda w: power_cut_after_start(r, w)),
              ("no room on the disk", lambda w: no_room(r, w)),
              ("the buckets can't be reached", lambda w: unreachable(r, w))]
    for name, work in cases:
        r.say(f"  -- {name}")
        w = r.thaw(SERVER)
        before, objects, mark = r.take(w, SERVER, f"before ({name})"), r.provider.inventory(), r.provider.mark()
        work(w)
        after_trouble(r, w, name, before, objects, mark, len(pending),
                      own_file if name == cases[-1][0] else lambda finding: None)


OWN_FILE = "/written offline.txt"


def own_file(finding: str) -> str | None:
    """`unreachable` writes a file while the buckets are away and deletes it again: that much is the drill's doing."""
    # A row in the trash, and since that keeps what is deleted, its content.
    if OWN_FILE.lstrip("/") in finding or (
            re.fullmatch(r"table (files_trashed|recovery_blob): (\d+) rows, now (\d+)", finding)
            and int(finding.rsplit(" ", 1)[1]) - int(finding.split()[2]) == 1):
        return "the drill's own file, written and deleted while the buckets were away"
    return None


def after_trouble(r, w: World, name: str, before: dict, objects: dict, mark: int, migrations: int, allow) -> None:
    """The same questions as after an upgrade that went well."""
    s = w.servers[SERVER]
    r.check(f"{name}: the server ends on the new release, installed completely and running",
            s.version() == f"{r.new_version} ii" and s.unit().get("ActiveState") == "active", f"{s.version()} {s.unit()}")
    broken = s.run("dpkg", "--audit", check=False).stdout.strip()
    r.check(f"{name}: dpkg has nothing half done", not broken, broken)
    known = s.sql("SELECT count(*) || ' ' || count(DISTINCT filename) FROM schema_migrations").split()
    files = len(list(s.path(MIGRATIONS).glob("*.sql")))
    r.check(f"{name}: every migration is recorded once", known[0] == known[1] and int(known[0]) >= files,
            f"{known} recorded, {files} files, {migrations} new")
    world.sync_all(w, SERVER)
    world.sync_all(w, SERVER)
    r.same(f"{name}: published vaults transferred and deleted nothing",
           judge.unasked_transfers(r.provider.since(mark), r.publishing(w)), allow=allow)
    r.same(f"{name}: every object in the buckets is there, the same version",
           judge.compare_objects(objects, r.provider.inventory(), bookkeeping=False), allow=allow)
    r.compare(w, SERVER, before, r.take(w, SERVER, f"after ({name})"), name, allow=allow)


def new_migrations(r) -> list[str]:
    def names(folder: Path) -> set[str]:
        deb = next(d for d in folder.glob("vaulthalla_*.deb"))
        out = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
        return {line.rsplit("/", 1)[1] for line in out.splitlines() if f".{MIGRATIONS}/" in line and line.endswith(".sql")}
    return sorted(names(r.new) - names(r.old))


HOLD = """
CREATE FUNCTION public.vhh_hold() RETURNS event_trigger LANGUAGE plpgsql AS $f$
BEGIN
    -- The migrations run in one transaction that records each as it goes: this one is number {n} when {n} are recorded.
    IF (SELECT count(*) FROM public.schema_migrations) = {base} + {n} THEN PERFORM pg_sleep(120); END IF;
END $f$;
CREATE EVENT TRIGGER vhh_hold ON ddl_command_start EXECUTE FUNCTION public.vhh_hold();
"""
RELEASE = "DROP EVENT TRIGGER IF EXISTS vhh_hold; DROP FUNCTION IF EXISTS public.vhh_hold();"


def sends_new_files(v: plan.Vault, new_migrations: list[str]) -> bool:
    """Whether a file written on the server reaches the bucket. A `mirror` sent it only with keep_local until migration 211,
    which makes both sides hold everything."""
    return v.strategy != "mirror" or v.policy == "keep_local" or any(m.startswith("211_") for m in new_migrations)


def killed_in(r, w: World, n: int, name: str) -> None:
    """apt upgrade runs; the daemon it starts is held at a statement of the n-th new migration and killed there."""
    s = w.servers[SERVER]
    base = int(s.sql("SELECT count(*) FROM schema_migrations"))
    s.sql(HOLD.format(n=n, base=base))
    result: dict = {}
    s.publish_packages(r.new)
    apt = threading.Thread(target=lambda: result.update(cp=s.apt("upgrade", check=False, timeout=900)))
    apt.start()
    held = "SELECT pid FROM pg_stat_activity WHERE wait_event = 'PgSleep' AND usename <> 'postgres'"
    try:
        world.wait(f"the daemon inside {name}", lambda: s.sql(held), 300, 0.2)
        pid = s.unit()["MainPID"]
        s.run("kill", "-9", pid)
        r.fact(f"{name}: killed", {"pid": pid, "recorded then": int(s.sql("SELECT count(*) FROM schema_migrations")) - base})
        s.sql(f"SELECT pg_terminate_backend(pid) FROM ({held}) x")
        r.check(f"killed in {name}: nothing of the unfinished migrations stays",
                int(s.sql("SELECT count(*) FROM schema_migrations")) == base)
    finally:
        s.sql(RELEASE)
    apt.join(900)
    r.fact(f"{name}: apt", {"exit": result["cp"].returncode, "end": (result["cp"].stdout + result["cp"].stderr)[-400:]})
    finish_installing(r, w, f"killed in {name}")


def finish_installing(r, w: World, name: str) -> None:
    """What an administrator types after an upgrade that broke off."""
    s = w.servers[SERVER]
    said = []
    for command in (("dpkg", "--configure", "-a"), ("apt-get", "-y", "-q", "-f", "install"),
                    ("apt-get", "-y", "-q", "upgrade")):
        cp = s.run(*command, check=False, timeout=900, env={"DEBIAN_FRONTEND": "noninteractive"})
        said.append(f"{' '.join(command)}: {cp.returncode}")
        if cp.returncode != 0:
            said.append((cp.stdout + cp.stderr)[-500:])
    r.fact(f"{name}: finishing the installation", said)
    s.wait_ready()


def power_cut_in_apt(r, w: World) -> None:
    s = w.servers[SERVER]
    s.publish_packages(r.new)
    with r.lab_ignores_errors():
        apt = threading.Thread(target=lambda: s.apt("upgrade", check=False, timeout=900), daemon=True)
        apt.start()
        status = s.path("/var/lib/dpkg/status")

        def under_way():
            text = status.read_text(errors="replace")
            at = text.find("\nPackage: vaulthalla\n")
            return "half-" in text[at:at + 200] or "unpacked" in text[at:at + 200]
        world.wait("dpkg to be at work", under_way, 300, 0.05)
        s.lose_power()
        apt.join(60)
    s.start()
    r.fact("after the power cut: the package", s.version())
    finish_installing(r, w, "power cut while apt installs")


def power_cut_after_start(r, w: World) -> None:
    s = w.servers[SERVER]
    r.upgrade(w, SERVER)
    s.lose_power()
    s.start()
    r.fact("ready after the power cut", round(s.wait_ready(), 1))


def no_room(r, w: World) -> None:
    """Less space than the package needs while apt works, then room again."""
    s = w.servers[SERVER]
    s.publish_packages(r.new)
    full.leave(s, 60)
    cp = s.apt("upgrade", check=False, timeout=900)
    r.fact("no room: apt", {"exit": cp.returncode, "end": (cp.stdout + cp.stderr)[-500:], "package": s.version(),
                            "service": s.unit().get("ActiveState")})
    r.check("no room on the disk: apt says that it failed", cp.returncode != 0, (cp.stdout + cp.stderr)[-300:])
    if s.unit().get("ActiveState") == "active":
        keys = ["others/Rules", "others/Shared"]
        want = {k: v for k, v in r.expected(w, SERVER).items() if k in keys}
        r.same("no room on the disk: the files open meanwhile", judge.against_plan(want, record.files(w, SERVER, keys=keys)))
    s.path("/ballast").unlink()
    finish_installing(r, w, "no room on the disk")


def unreachable(r, w: World) -> None:
    s = w.servers[SERVER]
    r.provider.down.add("*")
    r.upgrade(w, SERVER)
    v = w.plan("others/mirror keep local plain")
    features.write(w, v, OWN_FILE, 1500, "written offline")
    s.vh("vault", "sync", str(w.id(v)), check=False)
    last = f"FROM sync_event WHERE vault_id = {w.id(v)} ORDER BY id DESC LIMIT 1"
    world.wait("a failed round", lambda: s.sql(f"SELECT status {last}") in ("error", "stalled", "success"), 180)
    r.fact("unreachable: how the round ended", s.sql(f"SELECT status || ': ' || COALESCE(error_message, '') {last}"))
    now = record.files(w, SERVER, keys=[v.key()])
    r.same("the buckets can't be reached: files kept on the server open all the same",
           judge.against_plan({v.key(): r.expected(w, SERVER)[v.key()]}, now))
    features.forget(w, v, OWN_FILE)
    r.provider.down.clear()


# ---------------------------------------------------------------------------------------------------- the way back

SKIPPED = re.compile(r"Skipping vault (.+) \(ID: \d+\) after engine initialization failed: (.+)")


def way_back(r) -> None:
    """A backup taken as the documentation says, the upgrade, then the old release again: once by installing the old
    package over the upgraded server, once by a full restore of the backup."""
    w = r.thaw(SERVER)
    s = w.servers[SERVER]
    before, objects = r.take(w, SERVER, "before"), r.provider.inventory()
    kept = back_up(r, s)
    r.upgrade(w, SERVER)
    used = w.plan("others/Shared")
    features.write(w, used, "/written after the upgrade.txt", 4000, "after the upgrade")
    upgraded = r.take(w, SERVER, "after the upgrade")

    r.say("  -- the old package over the upgraded server")
    cp = install_old(r, s)
    time.sleep(5)   # a daemon that gives up does so at once
    unit = s.unit()
    r.fact("downgrade", {"apt": cp.returncode, "package": s.version(), "unit": unit, "journal": s.journal(lines=12)[-1500:]})
    running = unit.get("ActiveState") == "active" and s.vh("version", check=False).returncode == 0
    r.fact("downgrade: the old release runs on the upgraded database", running)
    if running:   # then it has to be right; refusing to start would be a clear answer too
        left_out = {n: why for n, why in SKIPPED.findall(s.journal(lines=4000))}
        r.fact("downgrade: vaults the old release leaves closed", left_out)
        r.same("back on the old package: it leaves closed only the vaults whose setting has a name it doesn't know", [
            f"{n}: {why}" for n, why in left_out.items()
            if "Unknown conflict policy: auto" not in why or w.plan(f"{SERVER}/{n}").policy != "keep_newest"])
        closed = frozenset(f"{SERVER}/{n}" for n in left_out)
        mark = r.provider.mark()
        world.sync_all(w, SERVER, [v for v in w.of(SERVER) if v.key() not in closed])
        now = r.take(w, SERVER, "after the downgrade")
        unlike = {f.split(" was ")[0] for f in judge.compare_gateway(before["gateway"], now["gateway"])}
        r.compare(w, SERVER, upgraded, now, "back on the old package", closed=closed,
                  allow=lambda f: "as the old release listed it before"
                  if f.startswith("gateway ") and ": etag was " in f and f.split(" was ")[0] not in unlike else None)
        r.same("back on the old package: published vaults transferred and deleted nothing but today's file",
               judge.unasked_transfers(r.provider.since(mark), r.publishing(w)))
    else:
        r.check("back on the old package: it says why it doesn't start", "migration" in s.journal(lines=60).lower()
                or "newer" in s.journal(lines=60).lower(), s.journal(lines=20)[-600:])

    r.say("  -- the backup restored")
    used.remove("/written after the upgrade.txt")
    r.provider.restore_state(r.kept_buckets(SERVER))
    restore(r, s, kept)
    mark = r.provider.mark()
    world.sync_all(w, SERVER)
    world.sync_all(w, SERVER)
    r.compare(w, SERVER, before, r.take(w, SERVER, "after the restore"), "restored from the backup")
    r.same("restored from the backup: published vaults transferred and deleted nothing",
           judge.unasked_transfers(r.provider.since(mark), r.publishing(w)))
    r.same("restored from the backup: every object in the buckets is there, the same version",
           judge.compare_objects(objects, r.provider.inventory(), bookkeeping=False))
    r.same("restored from the backup: old share links work",
           [k for k, v in features.use_shares(w, SERVER).items() if w.things["seen before"]["shares"][k] != v])


def late_restore(r) -> None:
    """Back on the old release, with the backup from before the upgrade, after a day's work has reached the buckets. No
    restore takes that back, so docs/vaults/backup-and-recovery.md has every bucket read-only before the services start: the
    old release has to write nothing then. What it does without that step is recorded and not judged: it is out already.
    Every combination of strategy, policy and layout."""
    w = r.thaw(SERVER)
    s = w.servers[SERVER]
    combos = [v for v in w.of(SERVER) if "/drift" in v.dirs]
    kept = back_up(r, s)
    r.upgrade(w, SERVER)
    did = {v.key(): features.a_day(w, v, "late") for v in combos}
    for _ in range(3):
        world.sync_all(w, SERVER, combos)
    day, held = r.expected(w, SERVER), r.provider.inventory()
    cp = install_old(r, s)
    r.check("late restore: the old package installs over the new one", cp.returncode == 0, (cp.stdout + cp.stderr)[-400:])
    clear = [v for v in combos if v.layout == "transparent"]   # a sealed vault trusts its index alone
    restore(r, s, kept, before_start=PAUSE)
    mark = r.provider.mark()
    for _ in range(2):   # no listing: the old release refuses one while the bucket is read-only
        world.sync_all(w, SERVER, combos)
    r.same("late restore: with the buckets read-only before the start, the old release writes nothing to them", [
        f"{x['bucket']}/{x.get('key') or '-'}: {x.get('op') or x['method']}" for x in r.provider.since(mark)
        if x["bucket"] in {v.bucket for v in combos} and x["method"] not in ("GET", "HEAD")])
    r.same("late restore: and every version of every object is there", judge.compare_objects(
        held, r.provider.inventory(), only={v.bucket for v in combos}))
    restore(r, s, kept)
    mark = r.provider.mark()
    world.relist(w, SERVER, clear)
    for _ in range(3):
        last = world.sync_all(w, SERVER, combos)
    now, files = r.provider.inventory(), record.files(w, SERVER, keys=[v.key() for v in combos])
    r.fact("late restore: requests of the rounds after it", judge.tally(r.provider.since(mark)))
    r.fact("late restore: how the last round ended", {e["vault"]: f"{e['status']} {e.get('error') or ''}".strip()
                                                      for e in last})
    lost, told = [], {}
    for v in combos:
        told[v.name], gone = judge.after_a_late_restore(v.layout, did[v.key()], day[v.key()], files[v.key()], held[v.bucket],
                                                        now[v.bucket])
        lost += [f"{v.name}{x}" for x in gone]
    r.fact("late restore: without that step: what became of the day's work", told)
    r.fact("late restore: without that step: versions destroyed", [f for f in judge.compare_objects(
        held, now, only={v.bucket for v in combos}, bookkeeping=False) if "gone" in f])
    r.fact("late restore: without that step: neither current in the bucket nor on the server", lost)


PAUSE = ("INSERT INTO vault_remote_access (vault_id, remote_id, access, reason, set_by) SELECT vault_id, id, 'read_only', "
         "'restored from a backup', 'system:restore' FROM vault_remote ON CONFLICT (remote_id) DO UPDATE SET access = "
         "excluded.access, reason = excluded.reason, set_by = excluded.set_by, set_at = now()")


OWN_LIST = "/var/log/vaulthalla/published-roots"   # what a server published, beside its database (design/sync/restored-server.md)


def restored(r) -> None:
    """The new release restored from its own backup after a day's work has reached the buckets, step by step as
    docs/vaults/backup-and-recovery.md says ("Buckets That Have Moved On"): every bucket read-only before the start, then
    clear vaults get theirs back and let the newer files in. Encrypted ones, first as on new hardware, where nothing proves that no
    second server is running: one question for all of them. Then the same backup once more on the machine it was made on,
    whose own list settles it: no question. Nothing of the day may be lost, and nothing written to a bucket before its vault
    was dealt with."""
    w = r.thaw(SERVER)
    s = w.servers[SERVER]
    combos = [v for v in w.of(SERVER) if "/drift" in v.dirs]
    clear, sealed = ([v for v in combos if (v.layout == "transparent") == yes] for yes in (True, False))
    buckets, sealed_buckets = {v.bucket for v in combos}, {v.bucket for v in sealed}
    r.upgrade(w, SERVER)
    for _ in range(2):
        world.sync_all(w, SERVER, combos)
    kept = back_up(r, s)
    did = {v.key(): features.a_day(w, v, "late") for v in combos}
    for _ in range(3):
        world.sync_all(w, SERVER, combos)
    # A deleted file leaves a readable bucket with the trash: in every second clear vault that has happened by the restore.
    emptied = {v.key() for v in clear[::2]}
    world.empty_trash(w, [v for v in clear if v.key() in emptied])
    day, held = r.expected(w, SERVER), r.provider.inventory()
    seen = record.files(w, SERVER, keys=[v.key() for v in combos])
    planned = copy.deepcopy(day)
    undone = {v.key(): judge.undone_by_policy(day[v.key()], seen[v.key()], did[v.key()]) for v in combos}
    r.same("only keep_remote undoes a change made on the server", [
        f"{v.name}: {sorted(undone[v.key()])}" for v in combos
        if undone[v.key()] - (set() if v.policy != "keep_remote" else {"changed", *(["new"] * (v.strategy == "mirror"))})])
    pending = new_migrations(r)
    unsent = {v.key() + p for v in combos if not sends_new_files(v, pending) for p in (did[v.key()]["new"], "/late")}

    def never_sent(finding: str) -> str | None:
        return "a mirror without keep_local never sent the new file, so no bucket has it" if (
            finding.split(": ")[0] in unsent) else None
    r.check("the server keeps its own list of what it published", bool(list(s.path(OWN_LIST).glob("*"))))
    restore(r, s, kept, before_start=PAUSE, new_hardware=True)

    def writes(mark, which: set[str]) -> list[str]:
        return [f"{x['bucket']}/{x.get('key') or '-'}: {x.get('op') or x['method']}" for x in r.provider.since(mark)
                if x["bucket"] in which and x["method"] not in ("GET", "HEAD")]

    def ends(ended: list[dict], status: str) -> list[str]:
        return [f"{e['vault']}: {e['status']} {e.get('stall') or e.get('error')}" for e in ended if e["status"] != status]

    def waits() -> int:
        return int(s.sql("SELECT count(*) FROM remote_ahead WHERE accepted_at IS NULL AND taken_at IS NULL").strip())
    mark = r.provider.mark()
    ended = world.sync_all(w, SERVER, combos)
    r.same("read-only before the start: nothing is written to any bucket", writes(mark, buckets))
    r.same("read-only before the start: every round says that it is skipped", ends(ended, "stalled"))

    # New hardware: the question, and one answer.
    for v in sealed:
        s.vh("vault", "remote", "access", str(w.id(v)), "--set", "full")
    ended = world.sync_all(w, SERVER, sealed)
    r.fact("what an encrypted vault says", sorted({e.get("stall") or e.get("error") or e["status"] for e in ended})[:2])
    r.same("on new hardware an encrypted vault stops before it writes, and says why", [
        *writes(mark, sealed_buckets), *ends(ended, "stalled"),
        *(f"{e['vault']}: {e['stall']}" for e in ended if "bucket_ahead" not in (e.get("stall") or ""))])
    report = s.vh_json("vault", "remote", "catch-up", "all")
    found = {x["vault_id"]: x["buckets"][0]["plan"] or {} for x in report["vaults"]}
    plans = {v.name: found.get(w.id(v), {}) for v in sealed}
    r.fact("what taking the buckets' state in would do", plans)
    asked = "SELECT count(*) FROM operator_notification_delivery WHERE event_key = 'bucket_ahead'"
    world.wait("the operators' notification (they go out every 5 s)", lambda: s.sql(asked) != "0", 30)
    time.sleep(6)   # and a second one would have gone out by now
    told = s.sql(asked)
    r.check("the operators are told once, not once per vault", told == "1", f"{told} notifications for {len(sealed)} vaults")
    r.check("one report covers every vault that waits, and names no second server",
            set(plans) == {v.name for v in sealed} and all(plans.values()) and not report["started"]
            and not report["second_server"] and not report["unasked"], str(report)[:600])
    r.same("it counts the day's work: one file new, one changed, one deleted, one moved", [
        f"{v.name}: {plans[v.name]}" for v in sealed
        if [plans[v.name].get(k) for k in ("files_new", "files_changed", "files_deleted", "moved")] != [
            int("new" not in undone[v.key()]), int("changed" not in undone[v.key()]), 1, 1]])
    r.same("the report writes nothing", writes(mark, sealed_buckets))
    s.vh("vault", "remote", "catch-up", "all", "--confirm", "all")
    for _ in range(2):
        ended = world.sync_all(w, SERVER, sealed)
    r.same("after the one answer the encrypted vaults sync again", ends(ended, "success"))
    r.check("and nothing waits any more", waits() == 0, f"{waits()} bucket(s)")
    keys = [v.key() for v in sealed]
    r.same("and hold exactly what they held at the end of the day", judge.against_plan(
        {k: day[k] for k in keys}, record.files(w, SERVER, keys=keys)), allow=never_sent)

    # Clear vaults: since migration 211 they take in by themselves what this server had sent there. Before, the documented
    # detour over cache + ask, then their own settings again.
    knows = any(m.startswith("211_") for m in pending)
    for v in clear:
        if not knows:
            s.vh("vault", "sync", "set", str(w.id(v)), "--sync-strategy", "cache", "--on-sync-conflict", "ask")
        s.vh("vault", "remote", "access", str(w.id(v)), "--set", "full")
    if not knows:
        world.sync_all(w, SERVER, clear)
        for v in clear:
            s.vh("vault", "sync", "set", str(w.id(v)), "--sync-strategy", v.strategy, "--on-sync-conflict", v.policy)
    for _ in range(3):
        ended = world.sync_all(w, SERVER, clear)
    r.fact("how the last round of the clear vaults ended", {e["vault"]: f"{e['status']} {e.get('error') or ''}".strip()
                                                            for e in ended})
    now, files = r.provider.inventory(), record.files(w, SERVER, keys=[v.key() for v in combos])
    lost, told = [], {}
    for v in combos:
        told[v.name], gone = judge.after_a_late_restore(v.layout, did[v.key()], planned[v.key()], files[v.key()], held[v.bucket],
                                                        now[v.bucket])
        lost += [f"{v.name}{x}" for x in gone]
    r.fact("what became of the day's work", told)
    r.same("no version of any object is destroyed", [f for f in judge.compare_objects(
        held, now, only={v.bucket for v in combos}, bookkeeping=False) if "gone" in f])
    r.same("what reached a bucket after the backup is still current there or on the server", lost)
    found = judge.against_plan({v.key(): day[v.key()] for v in clear}, {v.key(): files[v.key()] for v in clear})
    if knows:
        waited = {v.key() + did[v.key()]["deleted"] for v in clear} - {k + did[k]["deleted"] for k in emptied}

        def in_trash_then(finding: str) -> str | None:
            return "deleted after the backup, and still in the trash and in the bucket: it is back" if (
                finding.split(": ")[0] in waited) else None
        r.same("a clear vault holds exactly the day's files, without a question", found,
               allow=lambda f: in_trash_then(f) or never_sent(f))
        r.same("and what was deleted since, and had left the bucket, is in its trash", [
            v.key() for v in clear if v.key() in emptied and did[v.key()]["deleted"] not in trash.listed(w, v)])
    else:
        r.same("a clear vault holds the day's files, and what was deleted since is back", [
            f for f in found if not any(p in f for v in clear for p in (did[v.key()]["deleted"], did[v.key()]["moved"]))],
            allow=never_sent)

    # The same backup again, on the machine that published the newer state: its list outlived the database.
    restore(r, s, kept, before_start=PAUSE)
    for v in sealed:
        s.vh("vault", "remote", "access", str(w.id(v)), "--set", "full")
    ended = world.sync_all(w, SERVER, sealed)
    r.same("on the same machine an encrypted vault takes its own newer state in without a question", ends(ended, "success"))
    r.check("nobody is asked anything", waits() == 0, f"{waits()} bucket(s)")
    world.sync_all(w, SERVER, sealed)
    r.same("and holds the day's work again", judge.against_plan(
        {k: day[k] for k in keys}, record.files(w, SERVER, keys=keys)), allow=never_sent)
    r.same("still no version of any object is destroyed", [f for f in judge.compare_objects(
        held, r.provider.inventory(), only=sealed_buckets, bookkeeping=False) if "gone" in f])


def home_back(r) -> None:
    """The home server alone goes back: both servers upgraded, a day's work on them, then home restored from the backup it
    made before, on the old release, beside a public server that has moved on."""
    w = r.thaw("pair")
    world.wait("the link", lambda: world.linked(w), 180)
    home, archive = w.servers["home"], next(v for v in w.of("home") if v.strategy)
    kept = back_up(r, home)
    then = copy.deepcopy(r.expected(w, "home"))
    for name in ("home", "public"):
        r.upgrade(w, name)
    world.wait("the link", lambda: world.linked(w), 300)
    r.use_pair(w, 1, "before going back")
    objects, mark = r.provider.inventory(), r.provider.mark()
    cp = install_old(r, home)
    r.check("home: the old package installs over the new one", cp.returncode == 0 and r.old_version in home.version(),
            (cp.stdout + cp.stderr)[-400:])
    restore(r, home, kept)
    world.wait("the link after the restore", lambda: world.linked(w), 300)
    copies = {f"home/{v.name}": v for v in w.of("public") if v.mirrored}
    try:
        world.wait("the copies to catch up", lambda: world.mirrors_level(w), 600, 2.0)
        level = True
    except MachineError:
        level = False
    r.check("home restored: its copies catch up with the public server by themselves", level)
    for _ in range(3):
        world.sync_all(w, "home", [archive])
    now = record.files(w, "home")
    want = {k: r.expected(w, "home")[k] if k in copies else then[k] for k in then}
    r.same("home restored: its own vaults are as they were at the backup, its copies as the public server is now",
           judge.against_plan(want, now))
    requests = [x for x in r.provider.since(mark) if x["bucket"] == archive.bucket]
    r.fact("home restored: requests to the archive's bucket", judge.tally(requests))
    r.fact("home restored: how the archive syncs", home.sql(
        "SELECT status || ' ' || COALESCE(stall_reason, '') || ' ' || COALESCE(error_message, '') FROM sync_event WHERE "
        f"vault_id = {w.id(archive)} ORDER BY id DESC LIMIT 1"))
    r.fact("home restored: what changed in the archive's bucket", judge.compare_objects(
        objects, r.provider.inventory(), only={archive.bucket}, bookkeeping=False)[:20])
    r.same("home restored: no version of an archived object is destroyed", [f for f in judge.compare_objects(
        objects, r.provider.inventory(), only={archive.bucket}, bookkeeping=False) if "gone" in f])


def install_old(r, s: Server) -> subprocess.CompletedProcess:
    """The released package again, from a repository that has nothing newer."""
    s.run("bash", "-c", "rm -f /srv/apt/vaulthalla*.deb")
    s.publish_packages(r.old, r.common)
    return s.run("apt-get", "-y", "-q", "--allow-downgrades", "install", f"vaulthalla={r.old_version}", check=False,
                 timeout=900, env={"DEBIAN_FRONTEND": "noninteractive"})


BACKUP = Path("/srv/backup")
SERVICES = ("vaulthalla.service", "vaulthalla-web.service")


def back_up(r, s: Server) -> dict:
    """docs/vaults/backup-and-recovery.md, "Back Up", with the service stopped so that files and rows belong together."""
    held = sum(f.stat().st_blocks * 512 for f in s.path(STATE).rglob("*") if f.is_file() and not f.is_symlink())
    begin = time.monotonic()
    s.run("systemctl", "stop", *SERVICES, timeout=180)
    s.run("mkdir", "-p", "-m", "700", str(BACKUP))
    s.run("bash", "-c", f"runuser -u postgres -- pg_dump -Fc vaulthalla > {BACKUP}/db.dump", timeout=1800)
    s.run("tar", "-C", "/", "-czf", f"{BACKUP}/state.tgz", "etc/vaulthalla", "var/lib/vaulthalla", timeout=3600)
    s.run("tar", "-C", "/", "-czf", f"{BACKUP}/swtpm.tgz", "var/lib/swtpm/vaulthalla", timeout=300)
    s.run("systemctl", "start", *SERVICES, timeout=180)
    s.wait_ready()
    sizes = {f.name: f.stat().st_size for f in s.path(str(BACKUP)).iterdir()}
    kept = {"seconds": round(time.monotonic() - begin, 1), "bytes": sum(sizes.values()), "parts": sizes, "state directory": held}
    r.fact("backup", kept)
    return kept


def restore(r, s: Server, kept: dict, *, before_start: str | None = None, new_hardware: bool = False) -> None:
    """The documentation's "Restore Outline": the old version, services stopped, files, database (then `before_start`, a
    statement for it), start. The logs are not part of a backup: they stay, unless it is `new_hardware`."""
    begin = time.monotonic()
    s.run("systemctl", "stop", *SERVICES, timeout=180)
    for gone in ("/etc/vaulthalla", STATE, "/var/lib/swtpm/vaulthalla"):
        s.run("bash", "-c", f"find '{gone}' -mindepth 1 -delete", timeout=900)
    for part in ("state.tgz", "swtpm.tgz"):
        s.run("tar", "-C", "/", "-xpzf", f"{BACKUP}/{part}", timeout=3600)
    owner = s.run("psql", "-XAtc", "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'vaulthalla'",
                  user="postgres").stdout.strip()
    s.run("dropdb", "--force", "vaulthalla", user="postgres")
    s.run("createdb", "-O", owner, "vaulthalla", user="postgres")
    s.run("bash", "-c", f"runuser -u postgres -- pg_restore -d vaulthalla < {BACKUP}/db.dump", timeout=1800)
    if before_start:
        s.sql(before_start)
    if new_hardware:
        s.run("bash", "-c", "find /var/log/vaulthalla -mindepth 1 -delete")
    s.run("systemctl", "start", *SERVICES, timeout=180)
    s.wait_ready()
    r.fact("restore", {"seconds": round(time.monotonic() - begin, 1), "bytes": kept["bytes"]})


# ---------------------------------------------------------------------------------------------------- planted faults

FLIP = """
import os, sys
path = sys.argv[1]
was, body = os.stat(path), bytearray(open(path, "rb").read())
body[len(body) // 2] ^= 1
open(path, "wb").write(body)
os.utime(path, ns=(was.st_atime_ns, was.st_mtime_ns))
"""
STRAY = """
import sys, urllib.request as u
for method, key, body in (("GET", sys.argv[2], None), ("DELETE", sys.argv[2], None), ("PUT", "stray.txt", b"x")):
    u.urlopen(u.Request(sys.argv[1] + key, data=body, method=method)).read()
"""


def planted(r) -> None:
    """The drill's own proof: after an upgrade that went well, one kind of damage after another, each of which has to be
    named by the comparison that is there for it. A check here passes when the damage was found."""
    w = r.thaw(SERVER)
    s = w.servers[SERVER]
    before, objects = r.take(w, SERVER, "before"), r.provider.inventory()
    r.upgrade(w, SERVER)
    clean = r.take(w, SERVER, "after the upgrade")
    r.same("without a planted fault nothing is reported", [
        *judge.compare_files(before["files"], clean["files"], unread=r.unread(w)),
        *judge.compare_disk(before["disk"], clean["disk"], ours=r.stored),
        *judge.compare_objects(objects, r.provider.inventory(), bookkeeping=False),
        *judge.compare_rights(before["rights"], clean["rights"])])
    site, plain = w.plan("others/mirror keep local plain"), w.plan("others/Rules")
    root = w.root(plain)
    paths = [f.path for f in plain.files if f.size > 200 and f.path.count("/") == 1][:3]

    def found(what: str, findings: list[str], *signs: str) -> None:
        hits = [f for f in findings if all(x in f for x in signs)]
        r.check(f"planted: {what} is found", bool(hits), f"{len(findings)} findings, none with {signs}: {findings[:4]}")
        r.fact(f"planted: {what}", hits[:3])

    def files(v):
        return judge.compare_files({v.key(): before["files"][v.key()]}, record.files(w, SERVER, keys=[v.key()]))

    # a lost file
    s.run("rm", f"{root}{paths[0]}", user=OWNER)
    found("a lost file", files(plain), paths[0], "lost")
    # a changed byte, size and time as before
    victim = f"{root}{paths[1]}"
    s.run("python3", "-c", FLIP, victim, user=OWNER)
    found("one changed byte in a file", files(plain), paths[1], "sha256")
    # a flipped bit in the stored bytes on the disk
    stored = max((p for p in clean["disk"] if r.stored(p)), key=lambda p: clean["disk"][p]["size"])
    with open(s.path(f"{STATE}/{stored}"), "r+b") as f:
        f.seek(5000)
        byte = f.read(1)
        f.seek(5000)
        f.write(bytes([byte[0] ^ 1]))
    s.run("bash", "-c", "echo 3 > /proc/sys/vm/drop_caches", check=False)
    found("a flipped bit on the disk", judge.compare_disk(before["disk"], record.disk(w, SERVER), ours=r.stored),
          stored, "other bytes")
    # a stray delete, upload and download in a published vault's bucket, sent by the server
    mark = r.provider.mark()
    key = next(k for k in objects[site.bucket] if not k.startswith(".vaulthalla/") and " " not in k and k.isascii())
    s.run("python3", "-c", STRAY, f"{r.provider.endpoint}/{site.bucket}/", key)
    audit = judge.unasked_transfers(r.provider.since(mark), r.publishing(w))
    found("a stray delete (in the requests)", audit, "DeleteObject", key)
    found("a stray download (in the requests)", audit, "GetObject", key)
    found("a stray upload (in the requests)", audit, "PutObject", "stray.txt")
    held = judge.compare_objects(objects, r.provider.inventory())
    found("a stray delete (in the bucket)", held, key)
    found("a stray upload (in the bucket)", held, "stray.txt", "new object")
    # rights, rows, settings, the gateway
    s.vh("vault", "role", "assign", str(w.id(plain)), "reader", "-u", "stranger")
    found("an account that may do more", judge.compare_rights(before["rights"], record.rights(w, SERVER)),
          "stranger", "was errno")
    found("a new role assignment", judge.compare_settings(before["settings"], record.settings(w, SERVER)), "roles", "now")
    s.sql("UPDATE vault_role SET files_permissions = set_bit(files_permissions, 12, 1 - get_bit(files_permissions, 12)) "
          "WHERE name = 'reader'")
    found("a role that allows something else", judge.compare_settings(before["settings"], record.settings(w, SERVER)),
          "role_rights", "reader")
    s.sql("DELETE FROM share_link WHERE id = (SELECT min(id::text) FROM share_link)::uuid")
    found("a lost share link", judge.compare_database(before["database"], record.database(w, SERVER), record.RESTLESS),
          "share_link")
    s.vh("vault", "sync", "set", str(w.id(site)), "--on-sync-conflict", "keep_remote")
    found("a changed conflict policy", judge.compare_settings(before["settings"], record.settings(w, SERVER)),
          "policies", site.name)
    bucket = w.secrets["gateway"][SERVER]["buckets"][0]
    s.vh("s3-gateway", "bucket", "unbind", bucket)
    found("a bucket the gateway no longer serves", judge.compare_gateway(before["gateway"], record.gateway(w, SERVER)), bucket)

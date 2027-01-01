"""Servers with something in them: installing a release, making the plan's vaults, writing their files, linking the servers.

Everything goes the way an operator goes: apt, `vh` as a person with an account, the mount, the web console's socket.
Credentials that the servers print once (gateway keys, share links, passwords) are kept in `World.secrets`, in memory and
in the world's private directory; no report holds them.
"""
from __future__ import annotations

import json
import pickle
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vhh.drill_peers import _connected, _identity, _link, _live, _pending, _window
from vhh.upgrade.bucket import Provider
from vhh.upgrade.machines import OWNER, OWNER_UID, Lab, MachineError, Server
from vhh.upgrade.plan import Vault

MOUNT = "/mnt/vaulthalla"
STATE = "/var/lib/vaulthalla"
MIGRATIONS = "/usr/share/vaulthalla/psql"
GATEWAY_PORT = 39000
PEOPLE = {"reader": 2001, "editor": 2002, "stranger": 2003}   # accounts beside the owner, each with a Linux account
PASSWORD = re.compile(r"^Password:\s*(\S+)\s*$", re.M)


def wait(what: str, ask, timeout: float = 120, every: float = 0.5):
    end = time.monotonic() + timeout
    while True:
        got = ask()
        if got:
            return got
        if time.monotonic() > end:
            raise MachineError(f"timed out after {timeout:.0f} s waiting for {what}")
        time.sleep(every)


class World:
    """The servers of one scenario, their vaults by plan key, and what the drill has to remember about them."""

    def __init__(self, lab: Lab, provider: Provider, vaults: list[Vault]):
        self.lab, self.provider, self.vaults = lab, provider, vaults
        self.servers: dict[str, Server] = {}
        self.ids: dict[str, dict] = {}        # vault key → {"id", "fuse", "uid"}; copies: "<server>/<name>" of the holder
        self.secrets: dict = {}
        self.nodes: dict[str, str] = {}       # server → node id
        self.things: dict = {}                # shares, gifts, probes, freed paths …: what features.py set up

    def of(self, server: str) -> list[Vault]:
        return [v for v in self.vaults if v.server == server]

    def plan(self, key: str) -> Vault:
        return next(v for v in self.vaults if v.key() == key)

    def id(self, v: Vault | str) -> int:
        return self.ids[v if isinstance(v, str) else v.key()]["id"]

    def root(self, v: Vault | str) -> str:
        return f"{MOUNT}/{self.ids[v if isinstance(v, str) else v.key()]['fuse']}"


# ---------------------------------------------------------------------------------------------------- freeze and thaw

def freeze(w: World, where: Path) -> float:
    """The whole world put away: servers shut down in order, their disks, the buckets, and what the drill remembers.
    Seeding takes minutes; every branch of the rehearsal then starts from the same bytes. How long the servers were off."""
    where.mkdir(parents=True, exist_ok=True, mode=0o700)
    begin = time.monotonic()
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda s: (s.shut_off(), s.disk.copy_to(where / f"{s.name}.img")), w.servers.values()))
    w.provider.save(where / "buckets.pickle")
    with open(where / "world.pickle", "wb") as f:
        pickle.dump({"vaults": w.vaults, "ids": w.ids, "secrets": w.secrets, "nodes": w.nodes, "things": w.things,
                     "subnet": w.lab.subnet, "servers": {n: int(s.address.rsplit(".", 1)[1]) for n, s in w.servers.items()}}, f)
    (where / "world.pickle").chmod(0o600)
    return time.monotonic() - begin


def frozen_subnet(where: Path) -> int | None:
    """The network this world has to run in. Linked servers know each other by address; one alone may run in any."""
    with open(where / "world.pickle", "rb") as f:   # the drill's own file, written by freeze()
        kept = pickle.load(f)
    return kept["subnet"] if len(kept["servers"]) > 1 else None


def thaw(lab: Lab, provider: Provider, where: Path, *, start: bool = True) -> World:
    """The world as it was put away. Whatever the lab ran before is removed."""
    with open(where / "world.pickle", "rb") as f:   # the drill's own file, written by freeze()
        kept = pickle.load(f)
    if len(kept["servers"]) > 1 and lab.subnet != kept["subnet"]:
        raise MachineError(f"this world lives in 10.213.{kept['subnet']}.0/24, the lab is in 10.213.{lab.subnet}.0/24")
    for s in lab.servers:
        s.remove()
    lab.servers.clear()
    provider.load(where / "buckets.pickle")
    w = World(lab, provider, kept["vaults"])
    w.ids, w.secrets, w.nodes, w.things = (kept[k] for k in ("ids", "secrets", "nodes", "things"))
    for name, number in kept["servers"].items():
        w.servers[name] = lab.server(name, number)
        provider.hosts[w.servers[name].address] = name
        w.servers[name].disk.image.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cp", "--sparse=always", str(where / f"{name}.img"), str(w.servers[name].disk.image)], check=True,
                       timeout=900)
    if start:
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda s: (s.start(), s.wait_ready()), w.servers.values()))
        for s in w.servers.values():
            last_upload(s, 3600)   # however long ago the world was seeded
    return w


# ---------------------------------------------------------------------------------------------------- install

def install(server: Server, packages: list[Path]) -> None:
    """A fresh server with the release's packages, installed with apt from a repository, and its first account."""
    server.create()
    server.publish_packages(*packages)
    server.start()
    # As the interactive installer leaves it: the person who installs is in the service's group.
    server.run("groupadd", "--system", "vaulthalla")
    server.run("useradd", "-m", "-u", str(OWNER_UID), "-G", "vaulthalla", OWNER)
    for name, uid in PEOPLE.items():
        server.run("useradd", "-m", "-u", str(uid), "-G", "vaulthalla", name)
    server.apt("update")
    server.apt("install", "vaulthalla")
    server.wait_ready()
    server.vh("setup", "assign-admin")


def upgrade(server: Server, packages: Path) -> dict:
    """`apt update && apt upgrade` with the new packages in the repository. How long it took and what apt said."""
    before = server.version()
    server.publish_packages(packages)
    begin = time.monotonic()
    cp = server.apt("upgrade", check=False, timeout=1200)
    took = time.monotonic() - begin
    return {"from": before, "to": server.version(), "exit": cp.returncode, "seconds": round(took, 1),
            "said": [line for line in (cp.stdout + cp.stderr).splitlines() if "vaulthalla" in line.lower()][-12:]}


# ---------------------------------------------------------------------------------------------------- vaults

def add_provider_key(w: World, server: str) -> None:
    """The bucket credential. The provider is AWS as far as the server knows: that is what has archive tiers."""
    secret = "NotARealSecretOnlyForTheRehearsal000000"
    command = ("api-key", "create", "main", "--access", "AKIAVHHREHEARSAL0000", "--provider", "aws",
               "--endpoint", w.provider.endpoint, "--region", "us-east-1")
    if w.servers[server].vh(*command, stdin=secret + "\n", check=False).returncode != 0:
        w.servers[server].vh(*command, "--secret", secret)  # a release that still took it as an argument (up to 1.45)


def create_vault(w: World, v: Vault) -> None:
    s = w.servers[v.server]
    # A mirror whose bucket decides would throw away what is written here while the bucket is still empty: every mirror is
    # filled as keep_local and gets its own policy when the bucket holds the files (choose_policies).
    args = ["vault", "create", v.name, "--on-sync-conflict", "keep_local" if v.strategy == "mirror" else v.policy]
    if v.strategy is None:
        args.append("--local")
    else:
        w.provider.create_bucket(v.bucket, None if v.layout == "transparent" else "Enabled")
        args += ["--s3", "--api-key", "main", "--bucket", v.bucket, "--sync-strategy", v.strategy,
                 "--encrypt" if v.encrypt else "--no-encrypt"]
        if v.tier:
            args += ["--storage-tier", v.tier]
    s.vh(*args)
    adopt_id(w, v.key(), v.server, v.name)
    if v.strategy is not None:
        s.vh("vault", "sync", "set", str(w.id(v)), "--s3-budget-preset", "unlimited", *(["--interval", v.interval] if v.interval
                                                                                      else []))
    for folder, tier in v.dir_tiers.items():   # set before the files come: a tier holds for what is added after it
        s.vh("fs", "mkdir", str(w.id(v)), folder)
        s.vh("fs", "tier", "set", str(w.id(v)), folder, tier)


def choose_policies(w: World, server: str) -> None:
    for v in w.of(server):
        if v.strategy == "mirror" and v.policy != "keep_local":
            w.servers[server].vh("vault", "sync", "set", str(w.id(v)), "--on-sync-conflict", v.policy)


def adopt_id(w: World, key: str, server: str, name: str) -> None:
    quoted = name.replace("'", "''")
    row = w.servers[server].sql(f"SELECT id, COALESCE(fuse_name, slug), uid FROM vault WHERE name = '{quoted}' "
                                "AND deleted_at IS NULL")
    if not row:
        raise MachineError(f"{server}: no vault {name!r}")
    vid, fuse, uid = row.split("|")
    w.ids[key] = {"id": int(vid), "fuse": fuse, "uid": uid, "server": server}


def make_vaults(w: World, server: str, *, at_once: int = 3, batch: int = 700, say=print) -> None:
    """The vaults of one server and their files, a batch from each of a few vaults at a time. The service restarts
    after each round: every file it takes in costs it a walk over all the paths in its cache (Registry::cacheEntry), so
    in one long run the files come in five times slower near 30,000. Until the end no commit waits for the disk."""
    s, mine, begin = w.servers[server], w.of(server), time.monotonic()
    if any(v.strategy for v in mine):
        add_provider_key(w, server)
    todo = []
    for v in mine:
        create_vault(w, v)
        plain, links = ([f.to_task() for f in v.files if (f.link is not None) == wanted] for wanted in (False, True))
        cut = [plain[i:i + batch] for i in range(0, len(plain), batch)] or [[]]
        todo.append((v, [*cut, *([links] if links else [])]))   # links last: what they point to is there then

    def write_batch(v: Vault, files: list[dict]) -> None:
        wait(f"{v.key()} on the mount", lambda: s.run("test", "-d", w.root(v), user=OWNER, check=False).returncode == 0, 60)
        r = s.agent("write", user=OWNER, root=w.root(v), files=files, dirs=v.dirs, threads=6)
        if r["failed"]:
            raise MachineError(f"{v.key()}: {len(r['failed'])} files could not be written: {r['failed'][:4]}")

    hurry(s, True)
    written = 0
    while todo:
        now = [(v, cut.pop(0)) for v, cut in todo[:at_once]]
        with ThreadPoolExecutor(at_once) as pool:
            list(pool.map(lambda x: write_batch(*x), now))
        written += sum(len(files) for _, files in now)
        todo = [(v, cut) for v, cut in todo if cut]
        if todo:
            s.restart()
            say(f"    {server}: {written} files in {time.monotonic() - begin:.0f} s")
            written, begin = 0, time.monotonic()
    hurry(s, False)


def hurry(s: Server, on: bool) -> None:
    s.run("psql", "-XAtc", f"ALTER SYSTEM {'SET synchronous_commit = off' if on else 'RESET synchronous_commit'}",
          "-c", "SELECT pg_reload_conf()", user="postgres")


# ---------------------------------------------------------------------------------------------------- sync

def rounds(s: Server, ids: list[int]) -> dict[int, tuple[int, int]]:
    """vault id → (last finished sync event, running ones). A round that a restart cut off stays 'running' in the database
    for good, so only those of this start of the service count."""
    start = s.run("systemctl", "show", "vaulthalla.service", "-p", "ExecMainStartTimestamp", "--value", "--timestamp=unix").stdout
    rows = s.sql("SELECT vault_id, COALESCE(max(id) FILTER (WHERE timestamp_end IS NOT NULL), 0), "
                 "count(*) FILTER (WHERE timestamp_end IS NULL AND status IN ('running', 'pending') "
                 f"AND timestamp_begin >= to_timestamp({int(start.strip().lstrip('@') or 0)})) FROM sync_event "
                 f"WHERE vault_id = ANY('{{{','.join(map(str, ids))}}}') GROUP BY 1")
    out = {i: (0, 0) for i in ids}
    for line in rows.splitlines():
        v, last, running = map(int, line.split("|"))
        out[v] = (last, running)
    return out


def sync_all(w: World, server: str, vaults: list[Vault] | None = None, *, timeout: float = 900,
             local: bool = False) -> list[dict]:
    """One sync round for each bucket vault (`local`: for the others too), waited for. What each round recorded: status,
    transfers, conflicts, errors."""
    s = w.servers[server]
    mine = [v for v in (vaults if vaults is not None else w.of(server)) if v.strategy or local]
    ids = [w.id(v) for v in mine]
    if not ids:
        return []
    before = rounds(s, ids)
    for i in ids:
        s.vh("vault", "sync", str(i))

    def done():
        now = rounds(s, ids)
        return all(now[i][0] > before[i][0] and now[i][1] == 0 for i in ids)
    wait(f"a sync round of {len(ids)} vaults on {server}", done, timeout, 1.0)
    rows = json.loads(s.sql(
        "SELECT COALESCE(json_agg(json_build_object('vault', vault_id, 'status', status, 'ops', num_ops_total, 'failed', "
        "num_failed_ops, 'conflicts', num_conflicts, 'up', bytes_up, 'down', bytes_down, 'stall', stall_reason, 'error', "
        "error_message) ORDER BY id), '[]') FROM sync_event WHERE " + " OR ".join(
            f"(vault_id = {i} AND id > {before[i][0]})" for i in ids)))
    names = {w.id(v): v.key() for v in mine}
    return [{**r, "vault": names[r["vault"]]} for r in rows]


def relist(w: World, server: str, vaults: list[Vault]) -> None:
    """A fresh listing of the buckets. Without it a server trusts its own index for a day and sees nothing that others did."""
    for v in vaults:
        w.servers[server].vh("vault", "sync", "reconcile", str(w.id(v)), "--allow-list-scan")


def settle(w: World, server: str, vaults: list[Vault] | None = None, *, limit: int = 8, timeout: float = 1200) -> int:
    """Sync rounds until one neither sends nor fetches nor deletes anything at the provider. How many it took."""
    from vhh.upgrade.bucket import DELETES, WRITES
    names = {v.bucket for v in (vaults if vaults is not None else w.of(server)) if v.strategy}
    if not names:
        return 0
    for n in range(1, limit + 1):
        mark = w.provider.mark()
        got = sync_all(w, server, vaults, timeout=timeout)
        moved = [r for r in w.provider.since(mark) if r["bucket"] in names and r["key"] and not is_bookkeeping(r)
                 and (r["op"] in WRITES | DELETES or r["op"] == "GetObject")]
        bad = [r for r in got if r["status"] not in ("success",)]
        if not moved and not bad:
            return n
    raise MachineError(f"{server} did not settle in {limit} rounds: {len(moved)} transfers in the last one, e.g. "
                       f"{[(r['op'], r['bucket'], r['key']) for r in moved[:4]]}; {bad[:3]}")


def is_bookkeeping(r: dict) -> bool:
    """A request for Vaulthalla's own index, manifest or key envelopes, not for a file."""
    return bool(r.get("key")) and r["key"].startswith(".vaulthalla/")


# ---------------------------------------------------------------------------------------------------- the trash

def keeps_trash(s: Server) -> bool:
    """Whether the release this server runs keeps a deleted file for a time (migration 209). Before, the next sync purged it."""
    return (s.path(MIGRATIONS) / "209_trash_keeps.sql").exists()


def trash_waited(s: Server, seconds: int) -> None:
    """Everything in the trash has waited this long now. Only those times move, in the server's own database: its clock
    stays right, as certificates, sessions and archive restores need it."""
    s.sql(f"UPDATE files_trashed SET held_since = CURRENT_TIMESTAMP - make_interval(secs => {seconds}) "
          "WHERE deleted_at IS NULL AND emptied_at IS NULL")


def last_upload(s: Server, seconds: int) -> None:
    """The last object was sent to each bucket this long ago, and its index last checked then. Releases up to 1.43 stopped an
    encrypted vault for good once that was more than a day (`max_remote_index_age`), so a stage says which it wants."""
    for table, column in (("remote_object_index", "indexed_at"), ("remote_manifest_state", "updated_at")):
        s.sql(f"UPDATE {table} t SET {column} = t.{column} + (LOCALTIMESTAMP - make_interval(secs => {seconds}) - x.last) FROM "
              f"(SELECT vault_id, max({column}) AS last FROM {table} GROUP BY 1) x WHERE x.vault_id = t.vault_id")


QUIET_DAYS = 3 * 86400


def unfinished(ended: list[dict]) -> list[str]:
    """The sync rounds (sync_all) that did not do their work, with what they said."""
    return [f"{e['vault']}: {e['status']}: {e.get('stall') or e.get('error') or 'no reason given'}" for e in ended
            if e["status"] in ("stalled", "error")]


def empty_trash(w: World, vaults: list[Vault]) -> None:
    """`vh trash empty`, and the sync round that takes the files out of the buckets."""
    for v in vaults:
        w.servers[v.server].vh("trash", "empty", str(w.id(v)), "--all", "--yes")
    for name in {v.server for v in vaults}:
        sync_all(w, name, [v for v in vaults if v.server == name])


# ---------------------------------------------------------------------------------------------------- two servers

def link_servers(w: World, home: str, public: str) -> None:
    """The public server opens a window, the home server dials it, a person compares the code."""
    a, b = w.servers[home], w.servers[public]
    for s in (a, b):
        s.vh("device", "remote", "enable")
    spki_b, port_b = wait("the public server's device listener", lambda: _identity(b), 60)
    window = _window(b)
    code, attempt, text = _link(a, f"{b.address}:{port_b}")
    if code != 0 or not attempt.get("code"):
        raise MachineError(f"linking failed: {text[-400:]}")
    request = wait("the link request", lambda: _pending(b), 60)[0]
    b.vh("peer", "approve", request["request_id"], "--code", attempt["code"])
    w.nodes = {public: window["node_id"], home: request["node_id"]}
    wait("the link", lambda: _connected(a, w.nodes[public]) and _connected(b, w.nodes[home]), 120)


def linked(w: World, home: str = "home", public: str = "public") -> bool:
    return bool(_connected(w.servers[home], w.nodes[public]) and _connected(w.servers[public], w.nodes[home]))


def mirror_home(w: World, home: str, public: str, timeout: float = 900) -> None:
    """Every vault the plan mirrors, offered by the public server, accepted at home and copied there."""
    a, b = w.servers[home], w.servers[public]
    a.restart()   # an empty cache makes the copying twice as fast (make_vaults says why)
    wait("the link", lambda: linked(w, home, public), 180)
    b.vh("peer", "policy", "set", w.nodes[home], "manager")
    a.vh("mirror", "accept-all", w.nodes[public], "on")
    mine = [v for v in w.of(public) if v.mirrored]
    for v in mine:
        b.vh("mirror", "add", str(w.id(v)), "--to", w.nodes[home])
    for v in mine:
        wait(f"{v.name} at home", lambda v=v: a.sql(f"SELECT 1 FROM vault WHERE uid = '{w.ids[v.key()]['uid']}'"), timeout)
        adopt_id(w, f"{home}/{v.name}", home, v.name)
    wait("the copies at home", lambda: mirrors_level(w, home, public), timeout, 1.0)


def mirrors_level(w: World, home: str = "home", public: str = "public") -> bool:
    """Both sides at the same position with the same digest, every content fetched, nothing pending."""
    a, b = w.servers[home], w.servers[public]
    look = ("SELECT v.uid || ' ' || m.term || ' ' || m.last_seq || ' ' || encode(m.digest, 'hex') || ' ' || m.digest_entries "
            "FROM mirror_vault m JOIN vault v ON v.id = m.vault_id WHERE {} ORDER BY v.uid")
    if b.sql("SELECT count(*) FROM vault_replication_log WHERE seq IS NULL") != "0":
        return False
    if a.sql("SELECT (SELECT count(*) FROM mirror_content_pending) + (SELECT count(*) FROM mirror_pending)") != "0":
        return False
    here, there = a.sql(look.format("m.copy_finished AND m.state = 'live'")), b.sql(look.format("true"))
    return bool(there) and here == there


def link_state(w: World, server: str, other: str) -> dict | None:
    return _live(w.servers[server], w.nodes[other])

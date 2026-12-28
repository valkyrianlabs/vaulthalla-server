"""What people turn on, set up the way they do it (the `vh` command, the console's socket, a share link in a browser):
accounts with path rules, versions, snapshots and trash, shares and gifts, gateway keys, a paired device, freed files,
"keep on this server" and a disk limit, two buckets, open conflicts, and changes made on either side while a server is off.

Every function changes the server and the plan together: `World.vaults` stays the answer to "what must be there".
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
import ssl
import subprocess
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path

import vhh._repo  # noqa: F401  (puts the repo root on sys.path for tools.lab)
from tools.lab import mfa
from tools.lab.pentest.client import Target, Ws, http_request, ok
from vhh.upgrade import judge, plan, record
from vhh.upgrade.agent import blob
from vhh.upgrade.machines import OWNER, MachineError, Server
from vhh.upgrade.plan import Vault
from vhh.upgrade.world import (GATEWAY_PORT, PASSWORD, PEOPLE, QUIET_DAYS, STATE, World, add_provider_key, adopt_id,
                               empty_trash, install, keeps_trash, last_upload, settle, sync_all, unfinished, wait)


def body(seed: str, size: int) -> bytes:
    return b"".join(blob(seed, size))


def write(w: World, v: Vault, path: str, size: int, seed: str) -> None:
    f = v.write(path, size, seed)
    r = w.servers[v.server].agent("write", user=OWNER, root=w.root(v), files=[f.to_task()])
    if r["failed"]:
        raise MachineError(f"{v.key()}{path}: {r['failed']}")


def change(w: World, v: Vault, *steps: dict) -> None:
    r = w.servers[v.server].agent("change", user=OWNER, root=w.root(v), steps=list(steps))
    if r["failed"]:
        raise MachineError(f"{v.key()}: {r['failed']}")


def forget(w: World, v: Vault, path: str) -> None:
    change(w, v, {"do": "remove", "path": path})
    v.remove(path)


# ---------------------------------------------------------------------------------------------------- the console

def target(s: Server) -> Target:
    return Target("localhost", connect_ip=s.address, insecure=True)


def _admin_password(s: Server) -> str:
    return s.path(f"{STATE}/super_admin_initial_password").read_text().split()[-1]


async def console(w: World, server: str) -> Ws:
    """A signed-in console session of the owner (the super admin), with its second factor."""
    s = w.servers[server]
    keep = w.secrets.setdefault("console", {}).setdefault(server, {"password": _admin_password(s)})
    totp = mfa.Totp.from_json(keep["totp"]) if keep.get("totp") else None
    ws = await Ws(target(s)).__aenter__()

    def enrolled(t, *_):
        keep["totp"] = t.to_json()
    msg = await ws.sign_in("admin", keep["password"], totp, enroll=True, on_enrolled=enrolled)
    if ws.totp is not None:
        keep["totp"] = ws.totp.to_json()
    if not ok(msg):
        await ws.__aexit__(None, None, None)
        raise MachineError(f"{server}: signing in to the console: {msg.get('error')}")
    return ws


def with_console(w: World, server: str, work):
    async def go():
        ws = await console(w, server)
        try:
            return await work(ws)
        finally:
            await ws.__aexit__(None, None, None)
    return asyncio.run(go())


# ---------------------------------------------------------------------------------------------------- people and rules

def people(w: World, server: str) -> None:
    s = w.servers[server]
    for name, uid in PEOPLE.items():
        said = s.vh("user", "create", name, "--role", "unprivileged", "--linux-uid", str(uid)).stdout
        found = PASSWORD.search(said)
        w.secrets.setdefault("passwords", {}).setdefault(server, {})[name] = found[1] if found else None


def rules(w: World, v: Vault) -> None:
    """A reader who may not download below /private, an editor who may not delete, and someone with no role at all."""
    s, i = w.servers[v.server], str(w.id(v))
    s.vh("vault", "role", "assign", i, "reader", "-u", "reader")
    s.vh("vault", "role", "override", "add", i, "reader", "-u", "reader", "--deny-files-download", "--pattern", "/private/**")
    s.vh("vault", "role", "assign", i, "editor", "-u", "editor")
    fuse = w.ids[v.key()]["fuse"]
    w.things.setdefault("probes", {})[v.server] = {
        f"{do} {where}": {"do": do, "path": f"{fuse}/{path}"} for do, where, path in (
            ("list", "the vault", ""), ("list", "/private", "private"), ("read", "/open", "open/amber.txt"),
            ("read", "/private", "private/amber.txt"), ("overwrite", "/open", "open/birch.txt"),
            ("overwrite", "/private", "private/birch.txt"), ("mkdir", "/open", "open"), ("mkdir", "/private", "private"))}


# ---------------------------------------------------------------------------------------------------- history

def history(w: World, v: Vault) -> None:
    """Local versions (two older ones of three files), a snapshot, and files in the trash."""
    s, i = w.servers[v.server], str(w.id(v))
    s.vh("vault", "recovery", "set", i, "--mode", "local-snapshots", "--local-versioning", "on", "--yes")
    paths = [f.path for f in v.files if f.size > 0][:3]
    first = {p: v.file(p).sha256 for p in paths}
    for n in (1, 2):
        for p in paths:
            write(w, v, p, 2000 + n, f"version:{p}:{n}")
    s.vh("snapshot", "create", i, "/", "--name", "before the upgrade")
    w.things["snapshot"] = {p: v.file(p).sha256 for p in paths}
    for p in paths:
        write(w, v, p, 3000, f"after the snapshot:{p}")
    gone = [(f.path, f.sha256) for f in v.files if f.size > 0 and f.path not in paths][-3:]
    for p, _ in gone:
        s.vh("fs", "rm", i, p)
        v.remove(p)
    w.things["versions"], w.things["trash"] = first, gone


# ---------------------------------------------------------------------------------------------------- shares and gifts

SHARES = {   # name → what it opens
    "a file": {"path": "/album/amber.txt", "kind": "file", "link": "download", "ops": ["metadata", "download"],
               "role": "share_download_only"},
    "a folder": {"path": "/album", "kind": "directory", "link": "access", "ops": ["metadata", "list", "preview", "download"],
                 "role": "share_browse_download"},
    "a drop box": {"path": "/dropbox", "kind": "directory", "link": "upload", "ops": ["metadata", "upload"],
                   "role": "share_upload_dropbox"},
}


def shares(w: World, v: Vault) -> None:
    async def work(ws):
        made = {}
        for name, sh in SHARES.items():
            entry = (await ws.must("fs.metadata", {"vault_id": w.id(v), "path": sh["path"]}))["entry"]
            data = await ws.must("share.link.create", {
                "vault_id": w.id(v), "root_entry_id": entry["id"], "root_path": sh["path"], "target_type": sh["kind"],
                "link_type": sh["link"], "access_mode": "public", "allowed_ops": sh["ops"],
                "public_role_assignment": {"vault_role_name": sh["role"]}, "name": f"rehearsal: {name}"})
            made[name] = data["public_token"]
        picks = [{"entry_id": (await ws.must("fs.metadata", {"vault_id": w.id(v), "path": p}))["entry"]["id"], "include": True}
                 for p in ("/album", "/odd names")]
        gift = await ws.send("package.create", {"vault_id": w.id(v), "name": "A gift", "recipient": "Someone",
                                                "message": "for you", "picks": picks, "draft": False})
        if ok(gift):
            made["gift"] = gift["data"]["link"]["url_path"].split("#", 1)[1]
        elif "unknown" not in str(gift.get("error")).lower():   # a release before 1.43.0 has no gifts
            raise MachineError(f"package.create: {gift.get('error')}")
        return made
    w.secrets.setdefault("shares", {})[v.server] = with_console(w, v.server, work)
    w.things["shared"] = v.key()


def use_shares(w: World, server: str, *, drop: str | None = None) -> dict[str, str]:
    """Each old link used by a visitor: what it gives, by content digest. `drop`: a file name to leave in the drop box."""
    s, tokens = w.servers[server], w.secrets["shares"][server]
    v = w.plan(w.things["shared"])

    async def http(ws: Ws, method: str, path: str, query: dict, data: bytes | None = None, kind: str = ""):
        return await asyncio.to_thread(http_request, target(s), method, path, query, data, ws.cookie_header(),
                                       {"Content-Type": kind} if kind else None)

    async def work():
        out = {}
        for name, path in (("a file", "/"), ("a folder", "/birch.txt")):   # the session lasts as long as the page is open
            async with Ws(target(s), path="/ws/share") as ws:
                await ws.must("share.session.open", {"public_token": tokens[name]})
                r = await http(ws, "GET", "/download/content", {"share": 1, "path": path})
                out[name] = hashlib.sha256(r.body).hexdigest() if r.status == 200 else f"HTTP {r.status} {r.body[:80]!r}"
        if drop:
            size, seed = 7000, f"dropped:{drop}"
            async with Ws(target(s), path="/ws/share") as ws:
                await ws.must("share.session.open", {"public_token": tokens["a drop box"]})
                r = await http(ws, "POST", "/upload/session", {"share": 1}, json.dumps(
                    {"files": [{"file_id": "f0", "path": f"/{drop}", "size_bytes": size}]}).encode(), "application/json")
                codes = [r.status]
                if r.status == 200:
                    uid = r.json()["upload_id"]
                    codes.append((await http(ws, "PUT", f"/upload/{uid}/files/f0", {"share": 1}, body(seed, size),
                                             "application/octet-stream")).status)
                    codes.append((await http(ws, "POST", f"/upload/{uid}/finish", {"share": 1})).status)
            out["a drop box"] = "accepted" if codes == [200] * 3 else f"HTTP {codes}"
            if codes == [200] * 3:
                v.write(f"/dropbox/{drop}", size, seed)
        if "gift" in tokens:
            async with Ws(target(s), path="/ws/share") as ws:
                pack = (await ws.must("package.public.open", {"token": tokens["gift"]})).get("package") or {}
                r = await http(ws, "GET", pack["download_path"].split("?")[0], _query(pack["download_path"]))
                out["gift"] = _unzipped(r.body) if r.status == 200 else f"HTTP {r.status} {r.body[:80]!r}"
        return out
    return asyncio.run(work())


def _query(url: str) -> dict:
    from urllib.parse import parse_qsl, urlsplit
    return dict(parse_qsl(urlsplit(url).query))


def _unzipped(data: bytes) -> str:
    """One digest over the names and contents in a ZIP (its own bytes hold the time it was made)."""
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        rows = sorted((i.filename, hashlib.sha256(z.read(i)).hexdigest()) for i in z.infolist())
    return f"{len(rows)} entries {hashlib.sha256(repr(rows).encode()).hexdigest()}"


# ---------------------------------------------------------------------------------------------------- the S3 gateway

def gateway(w: World, server: str, vaults: list[Vault]) -> None:
    s = w.servers[server]
    s.vh("s3-gateway", "enable")
    buckets = []
    for v in vaults:
        name = "gw-" + re.sub(r"[^a-z0-9]+", "-", v.name.lower())
        s.vh("s3-gateway", "bucket", "bind", name, "--vault", str(w.id(v)))
        buckets.append(name)
    made = s.vh_json("s3-gateway", "creds", "create", "rehearsal")
    made = made.get("credential", {}) | made
    access = made.get("access_key") or made.get("access_key_id")
    secret = made.get("secret_key") or made.get("secret_access_key") or made.get("secret")
    if not access or not secret:
        raise MachineError(f"the gateway key's fields changed: {sorted(made)}")
    w.secrets.setdefault("gateway", {})[server] = {"access": access, "secret": secret, "buckets": buckets}
    wait("the gateway", lambda: s.run("bash", "-c", f"</dev/tcp/127.0.0.1/{GATEWAY_PORT}", check=False).returncode == 0, 60)
    for v, bucket in zip(vaults, buckets):   # what a client PUT keeps the ETag that client was given (judge.BY_DESIGN)
        files = [v.write(f"/put/{k}.bin", 700 * k, f"{v.name}:put:{k}").to_task() for k in range(1, 4)]
        said = s.agent("gateway_put", user=OWNER, port=GATEWAY_PORT, access=access, secret=secret, bucket=bucket, files=files)
        if set(said.values()) != {200}:
            raise MachineError(f"the gateway refused a PUT: {said}")


# ---------------------------------------------------------------------------------------------------- a paired device

class Device:
    """A Mac's side of pairing: a P-256 key with a certificate of its own over mutual TLS 1.3."""

    def __init__(self, keep: dict):
        self.keep = keep
        if "pem" not in keep:
            with tempfile.TemporaryDirectory() as d:
                subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                                "-days", "3650", "-subj", "/CN=vhh device", "-keyout", f"{d}/k", "-out", f"{d}/c"], check=True,
                               capture_output=True)
                keep["pem"] = Path(d, "k").read_text() + Path(d, "c").read_text()

    @staticmethod
    def _spki(certificate: bytes, form: str) -> bytes:
        pub = subprocess.run(["openssl", "x509", "-inform", form, "-pubkey", "-noout"], input=certificate, check=True,
                             capture_output=True).stdout
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, check=True, capture_output=True).stdout
        return hashlib.sha256(der).digest()

    async def connect(self, address: str, port: int):
        import websockets
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        with tempfile.NamedTemporaryFile("w") as f:
            f.write(self.keep["pem"])
            f.flush()
            ctx.load_cert_chain(f.name)
        conn = await websockets.connect(f"wss://{address}:{port}/ws", ssl=ctx, open_timeout=15, close_timeout=3)
        self.server_spki = self._spki(conn.transport.get_extra_info("ssl_object").getpeercert(True), "DER")
        return conn

    @staticmethod
    async def call(conn, command: str, payload: dict | None = None) -> dict:
        rid = str(uuid.uuid4())
        await conn.send(json.dumps({"command": command, "payload": payload or {}, "requestId": rid}))
        while True:
            msg = json.loads(await asyncio.wait_for(conn.recv(), 60))
            if msg.get("requestId") == rid:
                if not ok(msg):
                    raise MachineError(f"device: {command}: {msg.get('error')} {(msg.get('data') or {}).get('code', '')}")
                return msg.get("data") or {}

    async def pair(self, s: Server, port: int) -> None:
        conn = await self.connect(s.address, port)
        try:
            mine, nonce = self._spki(self.keep["pem"].encode(), "PEM"), secrets.token_bytes(32)
            asked = await self.call(conn, "device.pair.request", {
                "name": "Rehearsal Mac", "platform": "macOS", "app_version": "1.0.0",
                "commitment": hashlib.sha256(b"vh-pair-commit-v1" + mine + nonce).hexdigest()})
            rid = asked["request_id"]
            await self.call(conn, "device.pair.confirm", {"request_id": rid, "nonce_device": nonce.hex()})
            seen = self.server_spki + mine + nonce + bytes.fromhex(asked["nonce_server"])
            digest = hashlib.sha256(b"vh-pair-v1" + seen).digest()
            code = f"{int.from_bytes(digest[:8], 'big') % 1_000_000:06d}"
            await asyncio.to_thread(s.vh, "device", "approve", rid, "--code", code)
            state = (await self.call(conn, "device.pair.status", {"request_id": rid}))["state"]
            if state != "approved":
                raise MachineError(f"the device request ended as {state}")
        finally:
            await conn.close()

    async def vaults(self, s: Server, port: int) -> list[str]:
        """What the paired device sees, over a connection of its own: proof that it is still paired."""
        conn = await self.connect(s.address, port)
        try:
            await self.call(conn, "device.server.identity")
            got = await self.call(conn, "storage.vault.list")
            rows = got.get("vaults", got) if isinstance(got, dict) else got
            return sorted(r["name"] for r in rows)
        finally:
            await conn.close()


DEVICE_PORT = 36972


def pair_device(w: World, server: str) -> None:
    s = w.servers[server]
    s.vh("device", "remote", "enable")
    s.vh("device", "pair", "--json")
    device = Device(w.secrets.setdefault("device", {}).setdefault(server, {}))
    knock = f"</dev/tcp/{s.address}/{DEVICE_PORT}"
    wait("the device listener", lambda: s.run("bash", "-c", knock, check=False).returncode == 0, 60)
    asyncio.run(device.pair(s, DEVICE_PORT))


def use_device(w: World, server: str) -> list[str]:
    return asyncio.run(Device(w.secrets["device"][server]).vaults(w.servers[server], DEVICE_PORT))


# ---------------------------------------------------------------------------------------------------- what stays on the disk

def freed(w: World, v: Vault) -> None:
    """/away and /tapes live only in the bucket (the tapes archived there), /kept stays whatever happens."""
    s, i = w.servers[v.server], str(w.id(v))
    s.vh("fs", "keep", "set", i, "/kept", "--yes")
    s.vh("fs", "keep", "set", i, "/kept/but not this", "--off")
    s.vh("fs", "free", i, "/away", "--yes")
    s.vh("fs", "free", i, "/tapes", "--archived-ok", "--yes", "--confirm", v.name)
    w.things["freed"] = {v.key(): [f.path for f in v.files if f.path.startswith("/away/")]}
    w.things["archived"] = {v.key(): [f.path for f in v.files if f.path.startswith("/tapes/")]}


def limited(w: World, v: Vault, limit: str = "12M") -> None:
    """A disk limit below what the vault holds: its sync passes free what was used least recently. A restart first: a file
    whose proof once failed is not tried again for a day, and the server remembers that only while it runs."""
    s = w.servers[v.server]
    s.vh("vault", "update", str(w.id(v)), "--local-limit", limit)
    s.restart()

    def met():
        sync_all(w, v.server, [v])
        return s.sql(f"SELECT local_bytes <= local_limit_bytes FROM s3 WHERE vault_id = {w.id(v)}") == "t"
    wait(f"{v.key()} to fit its limit", met, 120, 2)
    w.things.setdefault("limited", []).append(v.key())


def second_bucket(w: World, v: Vault) -> None:
    s, bucket = w.servers[v.server], v.bucket + "-b"
    w.provider.create_bucket(bucket, "Enabled")
    s.vh("vault", "remote", "add", str(w.id(v)), "--api-key", "main", "--bucket", bucket, "--name", "second", "--yes")
    w.things.setdefault("second_buckets", {})[v.key()] = bucket

    def full():
        rows = s.vh_json("vault", "remote", "list", str(w.id(v)))
        rows = rows.get("remotes", rows) if isinstance(rows, dict) else rows
        states = [r.get("state") for r in rows]
        if len(states) == 2 and set(states) == {"active"}:
            return True
        s.vh("vault", "sync", str(w.id(v)), check=False)
        return False
    wait("the second bucket", full, 300, 3)


# ---------------------------------------------------------------------------------------------------- changes on either side

def drift_here(w: World, vaults: list[Vault], round_: int = 1) -> None:
    """Changes on the server's side that no sync pass has seen: /drift/{same,local,remote,both,gone here,gone there}."""
    for v in vaults:
        for k in range(2):
            for side in ("local", "both"):
                write(w, v, f"/drift/{side} {k}.txt", 500 + k, f"{v.name}:{side}:{k}:here{round_}")
            if v.file(f"/drift/gone here {k}.txt"):
                forget(w, v, f"/drift/gone here {k}.txt")


THERE = ("remote", "both", "new there")   # changed there only, changed on both sides, there for the first time


def drift_there(w: World, vaults: list[Vault], round_: int = 1) -> dict[str, list[str]]:
    """The same on the bucket's side, by someone who writes to the bucket directly. An encrypted vault's objects can only
    disappear that way: nobody without its key can write a readable one. Returns what was done, per vault."""
    done = {}
    for v in vaults:
        if v.layout == "transparent":
            for k in range(2):
                for side in THERE:
                    w.provider.put(v.bucket, f"drift/{side} {k}.txt", body(f"{v.name}:{side}:{k}:there{round_}", 600 + k))
                w.provider.delete(v.bucket, f"drift/gone there {k}.txt")
            done[v.key()] = [*THERE, "gone there"]
        else:
            done[v.key()] = []
    return done


def drift_contents(v: Vault, seeded: Vault, round_: int = 1) -> dict[str, set[str]]:
    """What each file of /drift may hold after both sides changed it: what it was seeded with, the server's new content or
    the bucket's, as written."""
    out: dict[str, set[str]] = {}
    for f in [*seeded.files, *v.files]:
        if f.path.startswith("/drift/") and f.link is None:
            out.setdefault(f.path, set()).add(f.sha256)
    if v.layout == "transparent":
        for k in range(2):
            for side in THERE:
                there = hashlib.sha256(body(f"{v.name}:{side}:{k}:there{round_}", 600 + k)).hexdigest()
                out.setdefault(f"/drift/{side} {k}.txt", set()).add(there)
    return out


def follow(v: Vault, round_: int = 1) -> None:
    """The plan after the sync rounds that follow drift_here and drift_there, by the rule of migration 211 (docs/vaults/sync.md,
    "When The Bucket Changes"): the side that alone changed a file is followed, a file changed on both goes by the setting,
    and an object nobody knows is taken in. keep_local puts back what only the bucket changed. An encrypted bucket decides
    nothing: its server's changes are all there is."""
    if v.layout != "transparent":
        return
    for k in range(2):
        took = {"new there"} | ({"remote"} if v.policy != "keep_local" else set()) | (
            {"both"} if v.policy in ("keep_remote", "keep_newest") else set())
        for side in took:
            v.write(f"/drift/{side} {k}.txt", 600 + k, f"{v.name}:{side}:{k}:there{round_}")
        if v.policy != "keep_local":
            v.remove(f"/drift/gone there {k}.txt")


def drift_conflicts(vaults: list[Vault]) -> Counter:
    """What conflict_list says after those rounds: only a file that both sides changed is one."""
    stands = {"keep_local": "kept_local", "keep_remote": "kept_remote", "keep_newest": "kept_remote", "ask": "unresolved"}
    return Counter((v.name, f"/drift/both {k}.txt", stands[v.policy]) for v in vaults if v.layout == "transparent"
                   for k in range(2))


def conflict_list(w: World, server: str) -> Counter:
    """(vault, path, how it stands) of every conflict on record, counted."""
    rows = json.loads(w.servers[server].sql(
        "SELECT COALESCE(json_agg(json_build_array(v.name, e.path, c.resolution)), '[]') FROM sync_conflicts c "
        "JOIN fs_entry e ON e.id = c.file_id JOIN vault v ON v.id = e.vault_id"))
    return Counter(map(tuple, rows))


def conflicts(w: World, server: str) -> int:
    return sum(conflict_list(w, server).values())


# ---------------------------------------------------------------------------------------------------- recovery kits

KIT = f"/home/{OWNER}/kit.json"


def enroll_kit(w: World, v: Vault) -> None:
    """A recovery kit made with the server's `vh-recovery`, the vault wrapped to it, and the vault pinned in it."""
    s, i = w.servers[v.server], str(w.id(v))
    if v.server not in w.secrets.setdefault("kit", {}):
        said = s.run("vh-recovery", "kit", "create", "--output", KIT, user=OWNER).stdout
        w.secrets["kit"][v.server] = {"public": re.search(r"[A-Za-z0-9+/]{43}=", said)[0]}
    s.vh("vault", "keys", "recipient", "add", i, "--public-key", w.secrets["kit"][v.server]["public"], "--label", "rehearsal")
    settle(w, v.server, [v])
    status = s.vh("vault", "keys", "status", i, "--json").stdout
    s.run("bash", "-c", f"cat > /home/{OWNER}/status.json", user=OWNER, stdin=status)
    s.run("vh-recovery", "kit", "add-vault", KIT, "--status", f"/home/{OWNER}/status.json", user=OWNER)
    w.secrets["kit"][v.server]["text"] = s.run("cat", KIT, user=OWNER).stdout


def recover(w: World, v: Vault, packages: list[Path], r, history: str = "") -> None:
    """The vault rebuilt on a new, empty server from its bucket and the kit alone, read file by file against the plan.
    `history` names what happened to the bucket that the reader of the report should know."""
    if "text" not in w.secrets.get("kit", {}).get(v.server, {}):
        raise MachineError(f"no kit was made for {v.key()}")
    for s in w.servers.values():   # the original is gone; it must not go on publishing either
        s.stop()
    spare = w.servers["spare"] = w.lab.server("spare", 40)
    w.provider.hosts[spare.address] = "spare"
    install(spare, packages)
    add_provider_key(w, "spare")
    spare.run("bash", "-c", f"umask 077; cat > {KIT}", user=OWNER, stdin=w.secrets["kit"][v.server]["text"])
    ask = ("vault", "recover", "--api-key", "main", "--bucket", v.bucket, "--kit", KIT)
    dry = spare.vh_json(*ask, "--dry-run")
    r.check(f"{v.name}: a dry run finds the vault in its bucket and proves its keys", dry.get("freshness") == "verified",
            json.dumps({k: dry[k] for k in list(dry)[:12]}, default=str)[:600])
    spare.vh(*ask, "--json", timeout=900)
    copy = Vault("spare", v.name, v.files, v.dirs, v.policy, v.strategy, v.encrypt, v.tier)
    adopt_id(w, copy.key(), "spare", v.name)
    if v.tier in ("deep_archive", "glacier"):
        for _ in range(len(v.files) // 1000 + 1):   # up to 1,000 files a run
            spare.vh("fs", "restore", str(w.id(copy)), "/", "--tier", "bulk", "--yes", timeout=900)
    got = record.files(w, "spare", keys=[copy.key()])
    if not r.same(f"{v.name}{history}: rebuilt from its bucket alone, every file is there with its content",
                  judge.against_plan(plan.expected([copy]), got)):
        r.fact(f"{v.name}: what the new server said", spare.complaints())
        r.fact(f"{v.name}: requests that failed", judge.tally(
            [x for x in w.provider.since(0) if x["who"] == "spare" and x["status"] >= 400]))


# ---------------------------------------------------------------------------------------------------- everything together

def set_up(w: World, server: str = "others", say=print) -> None:
    """All of it, on the one server of the scenario `others`, and quiet again at the end."""
    named = {v.name: v for v in w.of(server)}

    def step(what, work):
        begin = time.monotonic()
        work()
        say(f"    {what}: {time.monotonic() - begin:.0f} s")
    step("accounts and rules", lambda: (people(w, server), rules(w, named["Rules"])))
    step("versions, a snapshot, trash", lambda: history(w, named["Versions"]))
    step("shares and a gift", lambda: shares(w, named["Shared"]))
    step("the S3 gateway", lambda: gateway(w, server, [named["Gateway"], named["mirror keep local plain"]]))
    step("a paired device", lambda: pair_device(w, server))
    step("a second bucket", lambda: second_bucket(w, named["Two buckets"]))
    step("a recovery kit", lambda: [enroll_kit(w, named[n]) for n in ("mirror keep local sealed", "Tiers")])
    step("freed and kept files", lambda: freed(w, named["Freed"]))
    step("a disk limit", lambda: limited(w, named["Limited"]))
    step("sync until quiet", lambda: settle(w, server))
    w.things["seen before"] = {"shares": use_shares(w, server), "device": use_device(w, server)}


def a_day(w: World, v: Vault, tag: str) -> dict[str, str]:
    """One new file, one changed, one moved and one deleted in this vault. What was done to which path."""
    write(w, v, f"/{tag}/new file.txt", 2222, f"{v.name}:{tag}")
    victim, moved, changed = [f.path for f in v.files if f.link is None and f.size and f.path.count("/") <= 2
                              and not f.path.startswith((f"/{tag}", "/drift", "/odd names", "/after", "/tapes", "/album",
                                                         "/open", "/private", "/dropbox", "/away", "/kept", "/put"))][-3:]
    forget(w, v, victim)
    change(w, v, {"do": "move", "path": moved, "to": moved + ".moved"})
    v.move(moved, moved + ".moved")
    write(w, v, changed, 3333, f"{v.name}:changed {tag}")
    return {"new": f"/{tag}/new file.txt", "deleted": victim, "moved": moved, "changed": changed}


def after_use(w: World, r, server: str = "others") -> None:
    """What was set up on the old release, used on the new one; then a day's work in every vault."""
    s, named = w.servers[server], {v.name: v for v in w.of(server)}
    seen = w.things["seen before"]
    now = use_shares(w, server, drop="left after the upgrade.bin")
    r.check("the drop box takes a visitor's file", now.pop("a drop box", "") == "accepted", str(now))
    r.same("old share links and the gift give the same files", [f"{k}: was {seen['shares'][k]}, is {v}" for k, v in now.items()
                                                               if seen["shares"][k] != v])
    r.check("the paired device connects and sees the same vaults", use_device(w, server) == seen["device"])

    # History: the snapshot taken before the upgrade, restored beside the files; a trashed file brought back.
    v = named["Versions"]
    i = str(w.id(v))
    snap = next(x for x in s.vh_json("snapshot", "list", i) if x["name"] == "before the upgrade")
    want = w.things["snapshot"]
    _restore(s, snap["id"], "/restored")
    got = record.files(w, server, keys=[v.key()])[v.key()]
    r.same("a snapshot taken before the upgrade gives back what it held",
           [f"{p}: other content" for p, digest in want.items() if got.get("/restored" + p, {}).get("sha256") != digest])
    versions = {p: s.vh_json("recovery", "list", i, p) for p in w.things["versions"]}
    r.same("the versions from before the upgrade are listed", [f"{p}: {len(x)}" for p, x in versions.items() if len(x) < 3])
    gone, digest = w.things["trash"][0]
    _restore(s, next(x["id"] for x in s.vh_json("recovery", "list", i, gone) if x["id"].startswith("lv-")), "/brought back")
    got = record.files(w, server, keys=[v.key()])[v.key()]
    r.check("a file deleted before the upgrade comes back with its content",
            digest in [x.get("sha256") for p, x in got.items() if p.startswith("/brought back")],
            str([p for p in got if "brought back" in p][:4]))
    s.run("rm", "-rf", f"{w.root(v)}/restored", f"{w.root(v)}/brought back", user=OWNER)

    # What is only in a bucket.
    mark = w.provider.mark()
    freed_, limited_ = named["Freed"], [w.plan(k) for k in w.things.get("limited", ())]
    s.vh("fs", "restore", str(w.id(freed_)), "/tapes", "--yes")
    expected = plan.expected([freed_, *limited_])
    r.same("freed, archived and limited files open with their content",
           judge.against_plan(expected, record.files(w, server, keys=list(expected))))
    r.fact("requests of opening every freed file", judge.tally(w.provider.since(mark)))

    # Some days on which nobody adds anything, a day's work everywhere, then the buckets and the files against the plan.
    works = [v for v in w.of(server) if "/drift" not in v.dirs or v.publishes]
    last_upload(s, QUIET_DAYS)
    did = {v.key(): a_day(w, v, "after") for v in works}
    mark = w.provider.mark()
    r.same("after some quiet days every vault still syncs", unfinished(sync_all(w, server, works)))
    settle(w, server, works)
    r.fact("requests of a day's work", judge.tally(w.provider.since(mark)))
    r.same("adding, changing, moving and deleting works in every vault",
           judge.against_plan(plan.expected(works), record.files(w, server, keys=[v.key() for v in works])))
    site, twins = named["mirror keep local plain"], named["Two buckets"]
    if keeps_trash(s):
        extra, waits = r.published(w, [site]), f"{site.bucket}{did[site.key()]['deleted']}: not a file of the vault"
        r.same("what was deleted today waits in the clear bucket of a published vault, and nothing else is there",
               [f for f in extra if f != waits] + ([] if waits in extra else [f"{did[site.key()]['deleted']}: not in the bucket"]))
        empty_trash(w, [site, twins])   # the encrypted one keeps its own: it is rebuilt from its bucket below
    r.same("and the clear bucket of a published vault holds exactly its files", r.published(w, [site]))
    live = sum(f.link is None for f in twins.files)

    def in_both() -> list[int]:
        held = w.provider.inventory()
        return [sum(k.startswith("o/") and not x[0]["deleted"] for k, x in held[b].items())
                for b in (twins.bucket, w.things["second_buckets"][twins.key()])]
    try:   # each bucket has rounds of its own: the second may still be sending when the first has settled
        wait("both buckets", lambda: in_both() == [live, live], 300)
    except MachineError:
        pass
    r.check("both buckets of one vault hold as many objects as it has files", in_both() == [live, live],
            f"{in_both()} for {live} files")
    recover(w, named["mirror keep local sealed"], r.new_packages, r, " (listed with `vh vault sync reconcile` before)")


def _restore(s: Server, what: str, to: str) -> None:
    made = s.vh_json("recovery", "plan", str(what), "--to", to)
    token = made.get("token") or made.get("confirm_token")
    if not token:
        raise MachineError(f"the restore plan's fields changed: {sorted(made)}")
    s.vh("recovery", "restore", str(made["id"]), "--token", token)

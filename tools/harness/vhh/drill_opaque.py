"""The opaque copy drill (#554, .claude/context/opaque-mirror.md): a vault published as ciphertext between two real daemons.

    sudo tools/harness/vhh.sh drill opaque --build build [--files 300] [--keep] [--out report.json]

Three private instances (own database, swtpm, state; A and B with a device listener on a private loopback port), driven
through the real `vh` as their super admin, linked by the real handshake (`vhh drill peers` helpers). A owns the vault's
keys, B holds the copy, C is a fresh server that never linked anyone. Each step prints PASS/FAIL lines; any failure
fails the drill, and the instances are stopped and their databases dropped either way.

  1. A and B linked as servers; A's local encrypted vault: a few hundred small files in a few folders, an empty file, a
     3 MiB file; a recovery kit (vh-recovery) enrolled as the vault's recovery recipient, pinned to A's status;
  2. A offers the vault (`vh mirror opaque offer --retention 2`), B's super admin sees it pending with its boundary and
     accepts; both rows linked;
  3. the publisher service delivers without a manual sync; B holds every object the head names (no object for the empty
     file), a head generation, and no plaintext (file and folder names and a content marker are searched in B's
     backing store, database dump and logs; A's dump is the positive control); B refuses the vault for ordinary use
     with `opaque_vault` (list, read, delete; a share link through the database backstop, which is the only share path
     without a signed-in console session);
  4. the object lane's requests and connections for that delivery, from A's debug log;
  5. adds, an overwrite, a rename and a delete on A reach B as new generations on their own; objects no retained
     generation names are deleted on B;
  6. B killed with a change pending: A behind for a transport reason, current again on its own once B is back, the
     replay check on link-up logged before the delivery;
  7. B rolled back to its state before 5 (its opaque vault directory and its rows for the vault, restored with B
     stopped): A fails the copy `host_chain_rolled_back`, sends nothing, raises the health finding, a manual sync stays
     failed;
  8. `vh mirror opaque end --remove-copy`: gone on B, both rows settled; offered again, accepted, published afresh;
  9. B dumps the copy, C recovers it from the dump with the kit: A's tree byte for byte;
 10. A deletes the vault with --keep-copies and purges it; the link stays linked without a vault; A recovers it from
     the copy over the link (a salvage: A's own attestation never proves its keys): the tree byte for byte;
 11. B's operator removes the copy: A's row ends host_removed and A reports the finding;
 11b. retention (#554, mirror/opaque/Retention.hpp): two small vaults offered and published; B sets 30 days then discard
     for A's copies and holds one copy per copy; A asks 7 days and shows B's report, then turns the ask off (told);
     both ended keeping the copies: B's
     `vault opaque info`, A's row and A's orphan listing (B lets A share for it) show the date 30 days from the close,
     none for the held one; B sets the other copy's own days to 0 and its sweeper discards it within a minute (row
     removed retention_expired, audited opaque.copy.discard) while the held copy stays; B then removes that one;
 12. a fresh copy published, then A unlinks B: A's row ends (unlinked), B keeps the copy closed, and nothing serves it;
 13. that kept copy is an orphan on B; D, a fourth server linked with B, sees none of B's orphans until B lets it share
     vaults with it (`vh mirror accept-all <D> on`), then sees it as facts only (`vh mirror opaque orphans`; a kit alone
     can claim it: kit_claimable); a claim with another vault's key export is refused and nothing is released (no grant
     in B's audit trail); a wrong kit is refused and B released nothing but the claim envelopes (audited, no grant); D
     claims it over the link with the kit alone (`vh vault recover --from-orphan`, the claim token from the claim
     envelope addressed to the kit): D's vault equals A's tree byte for byte, and B's copy stays as it was, an orphan;
     D deletes that vault and claims the orphan again with the kit alone and `--keep-copy`: D's vault equals A's tree,
     B's copy is open, owned by D and linked to D on both servers (B's old row re-bound); a change on D reaches B as a
     new generation whose objects are only new ones (D's `objects_sent`, B's new object ids), then D ends the copy
     keeping it there (`vh mirror opaque end --keep-copy`), so B holds an orphan again;
 14. B's super admin claims that kept copy in place with the kit (`vh vault recover --from-held`): B's vault equals D's
     tree (A's with D's change) byte for byte, and the opaque copy is gone from B (rows, directory), its host row (D's
     link) settled `claimed`.

Secrets (the kit, the key status) stay in the drill's private directory, deleted unless --keep.
"""
from __future__ import annotations

import json
import os
import pwd
import random
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from vhh.drill import DrillError, Node, Report, _write_private, snapshot_tree
from vhh.drill_peers import _b32, _connected, _identity, _json, _link, _pending, _sql, _stop, _wait, _window
from vhh.instance import Instance, InstanceError

VAULT = "opaque-drill"
MARKER = "VHH-OPAQUE-PLAINTEXT-MARKER"
# What B must never hold in the clear: file and folder names and a content marker (the vault's display name is part of
# the stated boundary, so it is not searched for).
NEEDLES = ("ledger-entry-0007", "quarterly-projections", "board-minutes", "annual-report-draft", MARKER)
# The opaque publisher's debug lines (the sync logger) on the console, which the harness keeps in artifacts/daemon.log
# and which is flushed line by line (the file log is flushed only at warnings).
LOGGING = ("logging: {log_levels: {console_log_level: debug, file_log_level: debug, subsystem_levels: "
           "{vaulthalla: info, fuse: warn, sync: debug}}}\n")
LANE_LINE = re.compile(r"Object lane to server (\d+): (\d+) request\(s\) over (\d+) connection\(s\), (\d+) resent")
CHECK_LINE = "replay check on link-up"


# ------------------------------------------------------------------------------------------------ small helpers

def _pair(a: Node, b: Node) -> tuple[str, str]:
    """A dials B's pairing window and B approves with A's code (as `vhh drill peers` step 1). Returns both node ids."""
    win = _window(b)
    _spki_b, port_b = _identity(b)
    code, att, text = _link(a, f"127.0.0.1:{port_b}")
    if code != 0 or not att.get("code"):
        raise DrillError(f"peer link failed: {text[-300:]}")
    req = _wait("B's pending request", lambda: _pending(b))[0]
    b.vh("peer", "approve", req["request_id"], "--code", att["code"])
    node_a, node_b = req["node_id"], win["node_id"]
    _wait("the link up on A", lambda: _connected(a, node_b))
    _wait("the link up on B", lambda: _connected(b, node_a))
    return node_a, node_b


def _rows(node: Node) -> list[dict]:
    code, j, text = _json(node, "mirror", "opaque", "list")
    if code != 0:
        raise DrillError(f"mirror opaque list failed: {text[-300:]}")
    return j.get("links", [])


def _row(node: Node, link_id: int) -> dict:
    return next((r for r in _rows(node) if r.get("id") == link_id), {})


def _core(a: Node, link_id: int) -> dict:
    """A's row with its publish status (`info` shows it; `list` does too for a vault that is gone)."""
    return _row(a, link_id)


def _pub(row: dict) -> dict:
    return row.get("publish") or {}


def _current(a: Node, link_id: int, after: int = 0):
    """A's row once its copy is current at the chain's head (past `after`), else None."""
    r = _core(a, link_id)
    p = _pub(r)
    if p.get("state") == "current" and p.get("generation") and p.get("generation") == p.get("chain_generation") \
            and p["generation"] > after:
        return r
    return None


def _host_vault(b: Node, vault_uid_b32: str) -> int | None:
    rows = [r for r in _rows(b) if r.get("side") == "host" and r.get("vault_uid") == vault_uid_b32 and r.get("vault_id")]
    return int(rows[-1]["vault_id"]) if rows else None


def _b_state(b: Node, vb: int) -> dict:
    """What B's store holds for the copy: head, objects (ids), generations."""
    head = _sql(b, f"SELECT COALESCE(head_generation::text, '') FROM opaque_vault WHERE vault_id = {vb}")
    objs = _sql(b, f"SELECT string_agg(object_id::text, ',' ORDER BY object_id) FROM opaque_object WHERE vault_id = {vb}")
    gens = _sql(b, "SELECT string_agg(generation::text || ':' || ciphertext_hash, ',' ORDER BY generation) "
                   f"FROM opaque_manifest_generation WHERE vault_id = {vb}")
    return {"head": int(head) if head else None, "objects": set(filter(None, objs.split(","))),
            "generations": gens}


def _a_named(a: Node, va: int, kind: str | None = None) -> set[str]:
    """The objects A's opaque chain names in its head (last_generation NULL), of one kind or all."""
    where = f" AND kind = '{kind}'" if kind else ""
    out = _sql(a, "SELECT string_agg(object_id::text, ',') FROM opaque_chain_object "
                  f"WHERE vault_id = {va} AND last_generation IS NULL{where}")
    return set(filter(None, out.split(",")))


def _content_id(a: Node, va: int, name: str) -> str:
    """The opaque object id of a file's current content (its VHF1 salt's first 16 bytes, as the chain names it)."""
    return _sql(a, "SELECT c.object_id FROM opaque_chain_object c JOIN files f ON "
                   "c.generation = encode(decode(f.encryption_iv, 'base64'), 'hex') JOIN fs_entry e ON e.id = f.fs_entry_id "
                   f"WHERE c.vault_id = {va} AND e.vault_id = {va} AND e.name = '{name}'")


def _grep(paths: list[str], data: bytes | None = None) -> list[str]:
    """Which needles occur in the files under `paths` (or in `data`)."""
    hits = []
    for needle in NEEDLES:
        if data is not None:
            if needle.encode() in data:
                hits.append(needle)
            continue
        cp = subprocess.run(["grep", "-r", "-a", "-l", "-F", "-e", needle, "--", *paths], capture_output=True,
                            timeout=300)
        if cp.returncode == 0:
            hits.append(f"{needle} in {cp.stdout.decode(errors='replace').split()[0]}")
    return hits


def _pg_dump(node: Node) -> bytes:
    cp = subprocess.run(["runuser", "-u", "postgres", "--", "pg_dump", "-d", node.inst.db_name], capture_output=True,
                        timeout=300)
    if cp.returncode != 0:
        raise DrillError(f"pg_dump {node.inst.db_name} failed: {cp.stderr.decode(errors='replace')[:300]}")
    return cp.stdout


def _psql_in(node: Node, sql: str, stdin: str = "") -> str:
    cp = subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-d", node.inst.db_name,
                         "-tAc", sql], input=stdin, capture_output=True, text=True, timeout=120)
    if cp.returncode != 0:
        raise DrillError(f"psql on {node.inst.db_name} failed: {cp.stderr.strip()[:300]}")
    return cp.stdout


def _log(node: Node) -> str:
    try:
        return node.inst.log_path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


def _tree(node: Node, name: str) -> dict:
    """path -> (kind, size, sha256 of the plaintext) through the node's mount."""
    _wait(f"{name} on the mount", lambda: (node.inst.mount / name).is_dir() or None, timeout=60)
    return {p: (e["kind"], e["size"], e.get("sha256")) for p, e in snapshot_tree(node, name).items()}


def _diff(want: dict, got: dict) -> str:
    bad = {p: (want.get(p), got.get(p)) for p in set(want) | set(got) if want.get(p) != got.get(p)}
    return json.dumps(dict(list(bad.items())[:8])) + (f" (+{len(bad) - 8} more)" if len(bad) > 8 else "")


def _refused(cp: subprocess.CompletedProcess, code: str = "opaque_vault") -> bool:
    return cp.returncode == 77 and code in (cp.stdout + cp.stderr)


def _finding(node: Node, cls: str, timeout: float = 60) -> tuple[bool, str]:
    """Whether `vh health list` reports the class within `timeout`, with what it said last."""
    end = time.monotonic() + timeout
    while True:
        code, j, text = _json(node, "health", "list")
        if any(f.get("class") == cls for f in j.get("health", {}).get("findings", [])):
            return True, ""
        if time.monotonic() > end:
            return False, text[-1500:]
        time.sleep(2)


def _build_tree(staging: Path, files: int, rng: random.Random) -> int:
    """A few folders of small files (each a marker line, then random hex), an empty file and a 3 MiB file."""
    folders = [staging / "quarterly-projections" / q for q in ("q1", "q2", "q3")] + \
              [staging / "board-minutes" / "2026", staging / "ledger-archive"]
    for f in folders:
        f.mkdir(parents=True, exist_ok=True)
    for n in range(files):
        body = f"{MARKER} {n}\n" + rng.randbytes(rng.randint(1, 2048)).hex() + "\n"
        (folders[n % len(folders)] / f"ledger-entry-{n:04d}.txt").write_text(body)
    (staging / "empty-placeholder.txt").write_bytes(b"")
    (staging / "board-minutes" / "2026" / "annual-report-draft.bin").write_bytes(
        f"{MARKER} big\n".encode() + rng.randbytes(3 * 1024 * 1024))
    return files + 2


# ------------------------------------------------------------------------------------------------ the drill

def run(build: Path, *, files: int = 300, keep: bool = False, out: Path | None = None) -> tuple[bool, dict]:
    report = Report()
    started = time.monotonic()
    run_id = time.strftime("%Y%m%dT%H%M%S") + "_" + secrets.token_hex(3)
    admin = os.environ.get("SUDO_USER") or "coop"
    private = Path(f"/tmp/vhh_opaque_{run_id}")
    private.mkdir(mode=0o700)
    pw = pwd.getpwnam(admin)
    os.chown(private, pw.pw_uid, pw.pw_gid)
    out = Path(out) if out else private / "report.json"
    summary: dict = {"run_id": run_id, "report": str(out), "files": files}
    nodes: list[Node] = []
    rng = random.Random(0x554)
    try:
        def node(tag: str, device: bool = True) -> Node:
            inst = Instance(build, run_id=f"opq{tag}_{run_id}", own_tpm=True, device_server=device,
                            config_extra=LOGGING)
            inst.start()
            n = Node(inst, admin, private)
            nodes.append(n)
            return n

        # ------------------------------------------------------------------ 1. linked servers, a vault, a kit
        print("vhh drill opaque: 1. A and B linked; A's vault and recovery kit", flush=True)
        a, b = node("a"), node("b")
        node_a, node_b = _pair(a, b)
        report.check("1: A and B linked as servers (the link up on both)", bool(_connected(a, node_b))
                     and bool(_connected(b, node_a)))
        a.vh("vault", "create", VAULT, "--local")
        va = int(_sql(a, f"SELECT id FROM vault WHERE name = '{VAULT}' AND deleted_at IS NULL"))
        vault_uid = _b32(_sql(a, f"SELECT uid FROM vault WHERE id = {va}"))
        _wait("A's mount showing the vault", lambda: (a.inst.mount / VAULT).is_dir() or None, timeout=60)
        staging = private / "staging"
        total = _build_tree(staging, files, rng)
        subprocess.run(["chown", "-R", f"{admin}:{admin}", str(staging)], check=True)
        a.sh(f"cp -r {staging}/. MNT/{VAULT}/", timeout=900)
        _wait("A's files sealed", lambda: _sql(a, (
            "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
            f"WHERE e.vault_id = {va} AND (length(f.encryption_iv) = 44 OR f.size_bytes = 0)")) == str(total) or None,
              timeout=180)
        nonempty = int(_sql(a, "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                               f"WHERE e.vault_id = {va} AND f.size_bytes > 0"))
        report.check(f"1: A's vault holds {total} files ({nonempty} with bytes, an empty one, one of 3 MiB) in folders",
                     nonempty == total - 1, f"{nonempty} of {total}")
        recovery = build / "core" / "vh-recovery"
        kit = private / "kit.json"
        cp = subprocess.run(["runuser", "-u", admin, "--", str(recovery), "kit", "create", "--output", str(kit)],
                            capture_output=True, text=True, timeout=60, cwd=str(private))
        if cp.returncode != 0:
            raise DrillError("vh-recovery kit create failed")
        a.vh("vault", "keys", "recipient", "add", str(va), "--public-key", cp.stdout.split()[0], "--label", "drill kit")
        code, status = a.vh_json("vault", "keys", "status", str(va))
        status_path = _write_private(private / "status-a.json", {"vaults": [status["vaults"][0]]}, admin)
        subprocess.run(["runuser", "-u", admin, "--", str(recovery), "kit", "add-vault", str(kit), "--status",
                        str(status_path)], check=True, capture_output=True, timeout=60)
        report.check("1: a recovery kit enrolled as the vault's recipient and pinned to A's attestation keys",
                     code == 0 and bool(status["vaults"][0].get("attestation_public_keys")))

        # ------------------------------------------------------------------ 2. the offer
        print("vhh drill opaque: 2. A offers the vault, B accepts", flush=True)
        t0 = time.monotonic()
        code, j, text = _json(a, "mirror", "opaque", "offer", str(va), "--to", node_b, "--retention", "2")
        link = j.get("link", {})
        report.check("2: A offers the vault to B as an opaque copy (offered, keep 2 generations)",
                     code == 0 and link.get("state") == "offered" and link.get("retention") == 2, text[-400:])
        la = int(link.get("id") or 0)
        offer = _wait("B's pending offer", lambda: [o for o in _json(b, "mirror", "opaque", "pending")[1].get("offers", [])
                                                  if o.get("vault_uid") == vault_uid], timeout=60)[0]
        boundary = offer.get("boundary") or {}
        report.check("2: B's super admin sees it pending: display name, size, owner node, the boundary (never keys, "
                     "names or paths)",
                     offer.get("state") == "pending" and offer.get("display_name") == VAULT
                     and offer.get("owner_node_id") == node_a and boundary.get("never") == ["keys", "names", "paths"]
                     and offer.get("size_bytes", 0) > 3 * 1024 * 1024, json.dumps(offer)[:600])
        lb = int(offer["id"])
        code, j, text = _json(b, "mirror", "opaque", "accept", str(lb))
        report.check("2: B accepts", code == 0 and j.get("link", {}).get("state") == "linked", text[-400:])
        linked = _wait("both rows linked", lambda: (_core(a, la).get("state") == "linked"
                                                    and _row(b, lb).get("state") == "linked") or None, timeout=60)
        report.check("2: both rows are linked", bool(linked))

        # ------------------------------------------------------------------ 3. delivery by the service
        print("vhh drill opaque: 3. the publisher service delivers; B holds ciphertext only", flush=True)
        try:
            cur = _wait("A's copy current (no manual sync)", lambda: _current(a, la), timeout=240)
        except DrillError as e:
            cur = None
            report.check("3: the service delivered without a manual sync", False, f"{e}; {json.dumps(_core(a, la))[:900]}")
        summary["first_delivery_seconds"] = round(time.monotonic() - t0, 1)
        if cur:
            report.check(f"3: the service delivered without a manual sync ({summary['first_delivery_seconds']} s from the "
                         "offer)", True)
        vb = _host_vault(b, vault_uid)
        if not vb:
            raise DrillError(f"B holds no opaque vault for the copy: {json.dumps(_rows(b))[:600]}")
        sb = _b_state(b, vb)
        named = _a_named(a, va)
        contents = _a_named(a, va, "content")
        head_a = int(_sql(a, f"SELECT COALESCE(head_generation, 0) FROM opaque_chain WHERE vault_id = {va}") or 0)
        summary["first_delivery"] = {"objects": len(sb["objects"]), "content_objects": len(contents),
                                     "generation": sb["head"]}
        report.check("3: B's opaque vault holds a head generation, A's chain head",
                     sb["head"] is not None and sb["head"] == head_a, f"B {sb['head']}, A {head_a}")
        report.check(f"3: B holds exactly the objects A's head names ({len(named)}: {len(contents)} contents, one per "
                     "file with bytes and none for the empty file, plus segments and envelopes)",
                     sb["objects"] == named and len(contents) == nonempty,
                     f"B {len(sb['objects'])}, A named {len(named)}, contents {len(contents)} of {nonempty}; "
                     f"only on B {sorted(sb['objects'] - named)[:3]}, only on A {sorted(named - sb['objects'])[:3]}")
        control = _grep([], data=_pg_dump(a))
        report.check("3: the plaintext search finds names on A (positive control: A's database dump)",
                     len(control) >= 3, json.dumps(control))
        b_logs = [str(b.inst.run_dir / "log"), str(b.inst.artifacts)]
        hits = _grep([str(b.inst.backing)]) + _grep(b_logs) + \
            [f"{h} in B's database dump" for h in _grep([], data=_pg_dump(b))]
        report.check("3: B holds no plaintext: no file or folder name or content marker in its backing store, database "
                     "dump or logs", not hits, json.dumps(hits))
        cp = b.vh("fs", "ls", str(vb), "/", check=False)
        report.check("3: B refuses to list the opaque vault's files (opaque_vault, exit 77)", _refused(cp),
                     (cp.stdout + cp.stderr)[-300:])
        cp = b.vh("fs", "get", str(vb), "/empty-placeholder.txt", "-o", str(private / "read-on-b"), check=False)
        report.check("3: B refuses to read a file of it (opaque_vault, exit 77)", _refused(cp),
                     (cp.stdout + cp.stderr)[-300:])
        cp = b.vh("vault", "delete", str(vb), "--yes", check=False)
        report.check("3: B refuses to delete it as a vault (opaque_vault, naming vh mirror opaque remove)",
                     _refused(cp) and "mirror opaque remove" in (cp.stdout + cp.stderr), (cp.stdout + cp.stderr)[-300:])
        share = subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-d", b.inst.db_name, "-tAc",
                                f"INSERT INTO share_link (vault_id) VALUES ({vb})"], capture_output=True, text=True,
                               timeout=60)
        report.check("3: a share link for it is refused (opaque_vault, by the database backstop: share links have no "
                     "CLI)", share.returncode != 0 and "opaque_vault" in share.stderr, share.stderr[-300:])

        # ------------------------------------------------------------------ 4. connections
        print("vhh drill opaque: 4. the object lane's connections", flush=True)
        lanes = [tuple(int(x) for x in m.groups()) for m in LANE_LINE.finditer(_log(a))]
        first = max(lanes, key=lambda t: t[1]) if lanes else None
        summary["lane"] = [{"peer": p, "requests": r, "connections": c, "resent": s} for p, r, c, s in lanes]
        if first:
            print(f"    first delivery: {first[1]} lane request(s) over {first[2]} connection(s), {first[3]} resent",
                  flush=True)
        report.check("4: the first delivery's lane requests shared few connections (A's debug log)",
                     bool(first) and first[1] >= len(named) and first[2] * 50 <= first[1],
                     json.dumps(summary["lane"]))

        # ------------------------------------------------------------------ 5. changes
        print("vhh drill opaque: 5. changes on A reach B on their own", flush=True)
        # B as it is now, for step 7 (its opaque vault directory and its rows for the vault).
        mount_b = _sql(b, f"SELECT mount_point FROM vault WHERE id = {vb}")
        snap_dir = private / "b-snapshot"
        subprocess.run(["cp", "-a", str(b.inst.backing / mount_b), str(snap_dir)], check=True, timeout=300)
        snap_rows = {t: _psql_in(b, f"COPY (SELECT * FROM {t} WHERE vault_id = {vb}) TO STDOUT")
                     for t in ("opaque_object", "opaque_manifest_generation")}
        snap_head = sb["head"]
        snap_state = sb
        g1 = head_a
        gone = {n: _content_id(a, va, n) for n in ("ledger-entry-0003.txt", "ledger-entry-0011.txt")}
        # Folders cycle q1, q2, q3, board-minutes/2026, ledger-archive: entry n is in folder n % 5.
        a.sh(f"printf 'added after the first delivery\\n' > MNT/{VAULT}/ledger-archive/ledger-entry-new1.txt"
             f" && printf 'overwritten\\n' > MNT/{VAULT}/quarterly-projections/q1/ledger-entry-0000.txt"
             f" && mv MNT/{VAULT}/quarterly-projections/q2/ledger-entry-0001.txt MNT/{VAULT}/ledger-archive/renamed.txt"
             f" && rm MNT/{VAULT}/board-minutes/2026/ledger-entry-0003.txt"
             f" && printf 'replaced\\n' > MNT/{VAULT}/quarterly-projections/q2/ledger-entry-0011.txt", timeout=120)
        r5 = _wait("A's copy current past the first generation", lambda: _current(a, la, after=g1), timeout=180)
        g2 = _pub(r5)["generation"]
        report.check("5: an add, an overwrite, a rename and deletes reach B as a new generation on their own",
                     g2 > g1 and _b_state(b, vb)["head"] == g2, f"{g1} -> {g2}")
        a.sh(f"printf 'second batch\\n' > MNT/{VAULT}/ledger-archive/ledger-entry-new2.txt")
        r5 = _wait("A's copy current past the second generation", lambda: _current(a, la, after=g2), timeout=180)
        g3 = _pub(r5)["generation"]
        sb = _b_state(b, vb)
        report.check("5: a second change reaches B as the next generation (status current)",
                     g3 > g2 and sb["head"] == g3, f"{g2} -> {g3}")
        report.check("5: the deleted and overwritten files' old objects, named by no generation B keeps (retention 2), "
                     "are deleted on B", all(i and i not in sb["objects"] for i in gone.values())
                     and _a_named(a, va) <= sb["objects"], json.dumps(gone))

        # ------------------------------------------------------------------ 6. link bounce
        print("vhh drill opaque: 6. B killed with a change pending, then back", flush=True)
        _stop(b, a, node_b)
        a.sh(f"printf 'written while B is down\\n' > MNT/{VAULT}/ledger-archive/while-down.txt")
        down = _wait("A's copy behind for a transport reason",
                     lambda: (lambda p: p if p.get("state") == "behind" else None)(_pub(_core(a, la))), timeout=120)
        report.check("6: with B down, A's copy is behind for a transport reason",
                     down.get("reason") in ("peer_link_down", "host_unreachable"), json.dumps(down)[:400])
        mark = len(_log(a))
        b.inst.restart(kill=True)
        _wait("the link back on A", lambda: _connected(a, node_b), timeout=180)
        r6 = _wait("A's copy current again on its own", lambda: _current(a, la, after=g3), timeout=180)
        g4 = _pub(r6)["generation"]
        report.check("6: once B is back the copy is current again on its own (no manual sync)",
                     _b_state(b, vb)["head"] == g4, f"generation {g4}")
        tail = _log(a)[mark:]
        at_check = tail.find(CHECK_LINE)
        at_lane = LANE_LINE.search(tail, max(at_check, 0))
        first_lane = LANE_LINE.search(tail)
        report.check("6: A's log shows the replay check on link-up before the delivery",
                     at_check >= 0 and first_lane is not None and first_lane.start() > at_check and at_lane is not None,
                     tail[max(0, at_check - 200):at_check + 300] if at_check >= 0 else "no replay check line")

        # ------------------------------------------------------------------ 7. replay detection
        print("vhh drill opaque: 7. B rolled back to its state before step 5", flush=True)
        _stop(b, a, node_b)
        shutil.rmtree(b.inst.backing / mount_b)
        subprocess.run(["cp", "-a", str(snap_dir), str(b.inst.backing / mount_b)], check=True, timeout=300)
        for t, rows in snap_rows.items():
            _psql_in(b, f"DELETE FROM {t} WHERE vault_id = {vb}")
            _psql_in(b, f"COPY {t} FROM STDIN", stdin=rows)
        _psql_in(b, f"UPDATE opaque_vault SET head_generation = {snap_head} WHERE vault_id = {vb}")
        rolled = _b_state(b, vb)
        report.check("7: B's copy restored to its state before step 5 (directory and rows, B stopped)",
                     rolled["head"] == snap_head and rolled["objects"] == snap_state["objects"]
                     and rolled["generations"] == snap_state["generations"], f"head {rolled['head']}")
        b.inst.restart(kill=True)
        _wait("the link back on A", lambda: _connected(a, node_b), timeout=180)
        failed = _wait("A failing the copy", lambda: (lambda p: p if p.get("state") == "failed" else None)(
            _pub(_core(a, la))), timeout=120)
        report.check("7: A marks the copy failed with host_chain_rolled_back on link-up",
                     failed.get("reason") == "host_chain_rolled_back", json.dumps(failed)[:400])
        a.sh(f"printf 'a change after the rollback\\n' > MNT/{VAULT}/ledger-archive/after-rollback.txt")
        time.sleep(8)  # the service's debounce (2 s) and a chain publish: nothing may follow for the failed copy
        report.check("7: nothing is sent to it (B's copy unchanged after a change on A)", _b_state(b, vb) == rolled)
        report.check("7: A raises the health finding (system.storage.opaque_copy_behind)",
                     *_finding(a, "system.storage.opaque_copy_behind"))
        code, j, text = _json(a, "mirror", "opaque", "sync", str(la))
        p = _pub(j.get("link", {}))
        report.check("7: a manual sync leaves it failed (host_chain_rolled_back), still sending nothing",
                     p.get("state") == "failed" and p.get("reason") == "host_chain_rolled_back"
                     and _b_state(b, vb) == rolled, text[-400:])

        # ------------------------------------------------------------------ 8. end and offer again
        print("vhh drill opaque: 8. end --remove-copy, offer again", flush=True)
        code, j, text = _json(a, "mirror", "opaque", "end", str(la), "--remove-copy")
        report.check("8: A ends the copy with --remove-copy", code == 0 and j.get("link", {}).get("state") in
                     ("ending", "ended"), text[-400:])
        settled = _wait("both rows settled", lambda: (lambda ra, rb: (ra, rb) if ra.get("state") == "ended"
                                                      and rb.get("state") == "removed" else None)(
            _core(a, la), _row(b, lb)), timeout=90)
        report.check("8: both rows settled (A ended, the copy removed; B removed)", settled[0].get("copy") == "removed",
                     json.dumps({"a": settled[0].get("copy"), "b": settled[1].get("state")}))
        report.check("8: B's copy and its files are gone",
                     _sql(b, f"SELECT count(*) FROM vault WHERE id = {vb}") == "0"
                     and _sql(b, f"SELECT count(*) FROM opaque_object WHERE vault_id = {vb}") == "0"
                     and not (b.inst.backing / mount_b).exists())
        code, j, text = _json(a, "mirror", "opaque", "offer", str(va), "--to", node_b)
        la = int(j.get("link", {}).get("id") or 0)
        offer = _wait("B's new pending offer", lambda: [o for o in _json(b, "mirror", "opaque", "pending")[1].get(
            "offers", []) if o.get("vault_uid") == vault_uid], timeout=60)[0]
        lb = int(offer["id"])
        b.vh("mirror", "opaque", "accept", str(lb))
        cur = _wait("the new copy current", lambda: _current(a, la), timeout=240)
        vb = _host_vault(b, vault_uid)
        report.check("8: offered again, accepted, published from scratch: current",
                     bool(cur) and vb is not None and _b_state(b, vb)["head"] == _pub(cur)["generation"]
                     and _b_state(b, vb)["objects"] == _a_named(a, va), json.dumps(_pub(cur))[:300])

        # ------------------------------------------------------------------ 9. dump, recovered on C
        print("vhh drill opaque: 9. B dumps the copy; C recovers it from the dump", flush=True)
        expected = _tree(a, VAULT)
        b.vh("vault", "opaque", "dump", str(vb), "copy.tar", timeout=600)
        archive = private / "copy.tar"
        report.check("9: B dumps the copy to a local file", archive.is_file() and archive.stat().st_size > 3 * 1024 * 1024)
        c = node("c", device=False)
        code, res = c.vh_json("vault", "recover", "--from-dump", "copy.tar", "--kit", "kit.json", check=False)
        report.check("9: C (never linked) recovers the vault from the dump with the kit (canonical)",
                     code == 0 and res.get("written") is True and res.get("mode") == "canonical",
                     json.dumps(res)[:900])
        got = _tree(c, VAULT) if code == 0 else {}
        report.check(f"9: C's tree equals A's byte for byte ({len(expected)} entries, names and content hashes)",
                     got == expected, _diff(expected, got))
        c.close()
        found = c.inst.sanitizer_reports()
        report.check(f"{c.inst.run_id}: no sanitizer report", not found, "; ".join(found)[:600])
        c.inst.stop()
        nodes.remove(c)

        # ------------------------------------------------------------------ 10. deleted with the copy kept, recovered
        print("vhh drill opaque: 10. A deletes the vault keeping its copy, then recovers it over the link", flush=True)
        cp = a.vh("vault", "delete", str(va), "--keep-copies", "--now", "--yes", check=False)
        report.check("10: A deletes the vault with --keep-copies --now", cp.returncode == 0,
                     (cp.stdout + cp.stderr)[-300:])
        _wait("A's vault purged", lambda: _sql(a, f"SELECT count(*) FROM vault WHERE id = {va}") == "0" or None,
              timeout=180)
        kept = _core(a, la)
        report.check("10: after the purge the link stays linked with no vault", kept.get("state") == "linked"
                     and kept.get("vault_id") is None and _row(b, lb).get("state") == "linked",
                     json.dumps({k: kept.get(k) for k in ("state", "vault_id", "purge_copy")}))
        code, res = a.vh_json("vault", "recover", "--from-copy", str(la), "--kit", "kit.json", "--salvage",
                              "--confirm-name", VAULT, check=False)
        report.check("10: A recovers it from the copy over the link (a salvage on its own server)",
                     code == 0 and res.get("written") is True, json.dumps(res)[:900])
        got = _tree(a, VAULT) if code == 0 else {}
        report.check("10: the recovered tree equals the vault's byte for byte", got == expected, _diff(expected, got))

        # ------------------------------------------------------------------ 11. host removal
        print("vhh drill opaque: 11. B's operator removes the copy", flush=True)
        code, j, text = _json(b, "mirror", "opaque", "remove", str(lb))
        report.check("11: B removes the copy it holds", code == 0 and j.get("link", {}).get("state") == "removed",
                     text[-300:])
        ended = _wait("A's row ended host_removed", lambda: (lambda r: r if r.get("state") == "ended" else None)(
            _core(a, la)), timeout=90)
        report.check("11: A's row ends host_removed", ended.get("reason") == "host_removed", json.dumps(ended)[:400])
        report.check("11: A reports system.storage.opaque_copy_removed",
                     *_finding(a, "system.storage.opaque_copy_removed"))

        # ------------------------------------------------------------------ 11b. retention of a kept copy
        print("vhh drill opaque: 11b. retention: the holder's period, the date both sides see, the sweeper", flush=True)
        ret: dict[str, dict] = {}
        for name in ("opaque-ret-discard", "opaque-ret-hold"):
            a.vh("vault", "create", name, "--local")
            vid = int(_sql(a, f"SELECT id FROM vault WHERE name = '{name}' AND deleted_at IS NULL"))
            _wait(f"A's mount showing {name}", lambda name=name: (a.inst.mount / name).is_dir() or None, timeout=60)
            a.sh(f"echo 'retained words {secrets.token_hex(8)}' > MNT/{name}/kept.txt")
            _wait(f"{name} sealed", lambda vid=vid: _sql(a, (
                "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                f"WHERE e.vault_id = {vid} AND length(f.encryption_iv) = 44")) == "1" or None, timeout=120)
            uid = _b32(_sql(a, f"SELECT uid FROM vault WHERE id = {vid}"))
            code, j, text = _json(a, "mirror", "opaque", "offer", str(vid), "--to", node_b)
            l_a = int(j.get("link", {}).get("id") or 0)
            pend = _wait(f"B's pending offer of {name}", lambda uid=uid: [o for o in _json(b, "mirror", "opaque",
                                                                                          "pending")[1].get(
                "offers", []) if o.get("vault_uid") == uid], timeout=60)[0]
            b.vh("mirror", "opaque", "accept", str(pend["id"]))
            _wait(f"{name} current", lambda l_a=l_a: _current(a, l_a), timeout=240)
            ret[name] = {"la": l_a, "lb": int(pend["id"]), "vb": _host_vault(b, uid)}
        # B's policy for A's copies: 30 days of its own, then discard; the hold copy overrides it per copy. A asks 7.
        code, j, text = _json(b, "mirror", "opaque", "retain-default", node_a, "--days", "30", "--at-end", "discard")
        report.check("11b: B sets its retention for A's copies (30 days, then discard)",
                     code == 0 and j.get("settings", {}).get("own_days") == 30
                     and j.get("settings", {}).get("at_end") == "discard", text[-300:])
        code, j, text = _json(b, "mirror", "opaque", "retain", str(ret["opaque-ret-hold"]["lb"]), "--at-end", "hold")
        report.check("11b: B holds one copy with no deadline (its own setting over the linked server's)",
                     code == 0 and (j.get("link", {}).get("retain") or {}).get("policy", {}).get("at_end") == "hold",
                     text[-300:])
        l_disc = ret["opaque-ret-discard"]
        code, j, text = _json(a, "mirror", "opaque", "retain", str(l_disc["la"]), "--ask", "7")
        told = _wait("A's ask told to B, B's report back", lambda: (lambda r: r if (r.get("retain") or {}).get("told")
                     and ((r.get("retain") or {}).get("holder") or {}).get("days") == 30 else None)(_core(a, l_disc["la"])),
                     timeout=60)
        report.check("11b: A's ask (7 days) reaches B, and A shows B's report: 30 days, then discard",
                     told.get("retain", {}).get("holder", {}).get("at_end") == "discard"
                     and _sql(b, f"SELECT owner_retain_days FROM opaque_vault WHERE vault_id = {l_disc['vb']}") == "7",
                     json.dumps(told.get("retain"))[:400])
        # The ask back to off (told to B too), so the copy's own period alone decides below: the longer of the owner's
        # ask and the holder's own applies, and a holder can't shorten what the owner asked.
        a.vh("mirror", "opaque", "retain", str(l_disc["la"]), "--ask", "off")
        _wait("A's ask off told to B", lambda: (lambda r: r if (r.get("retain") or {}).get("told")
                                                 and (r.get("retain") or {}).get("ask_days") is None else None)(
            _core(a, l_disc["la"])), timeout=60)
        report.check("11b: A's ask turned off reaches B too",
                     _sql(b, f"SELECT COALESCE(owner_retain_days::text, 'off') FROM opaque_vault "
                             f"WHERE vault_id = {l_disc['vb']}") == "off")
        for name in ret:
            a.vh("mirror", "opaque", "end", str(ret[name]["la"]), "--keep-copy")
        for name in ret:
            _wait(f"{name} ended on A", lambda name=name: (lambda r: r if r.get("state") == "ended" else None)(
                _core(a, ret[name]["la"])), timeout=90)
        closed_at = int(_sql(b, "SELECT EXTRACT(EPOCH FROM closed_at)::BIGINT FROM opaque_vault "
                                f"WHERE vault_id = {l_disc['vb']}") or 0)
        code, info = b.vh_json("vault", "opaque", "info", str(l_disc["vb"]))
        held_info = b.vh_json("vault", "opaque", "info", str(ret["opaque-ret-hold"]["vb"]))[1]
        report.check("11b: on B the closed copy shows its discard date (30 days from its close), the held one none",
                     code == 0 and closed_at > 0 and info.get("opaque_vault", {}).get("discard_at") == closed_at + 30 * 86400
                     and held_info.get("opaque_vault", {}).get("discard_at") is None,
                     json.dumps({"closed_at": closed_at, "discard_at": info.get("opaque_vault", {}).get("discard_at")}))
        ra = _core(a, l_disc["la"])
        report.check("11b: A, the key owner, shows the date B reported at the end",
                     (ra.get("retain") or {}).get("discard_at") == closed_at + 30 * 86400
                     and (_core(a, ret["opaque-ret-hold"]["la"]).get("retain") or {}).get("held") is True,
                     json.dumps(ra.get("retain"))[:400])
        b.vh("mirror", "accept-all", node_a, "on")
        code, j, text = _json(a, "mirror", "opaque", "orphans", node_b)
        listed = {o.get("copy"): o for o in j.get("orphans", [])}
        report.check("11b: a server listing B's orphans sees the date, and none for the held copy",
                     code == 0 and listed.get(l_disc["vb"], {}).get("discard_at") == closed_at + 30 * 86400
                     and listed.get(ret["opaque-ret-hold"]["vb"], {}).get("discard_at", "missing") is None,
                     text[-400:])
        b.vh("mirror", "accept-all", node_a, "off")
        # A zero-length period of its own: the sweeper (every minute on B) discards it and audits it; the held copy stays.
        code, j, text = _json(b, "mirror", "opaque", "retain", str(l_disc["lb"]), "--days", "0")
        report.check("11b: B gives the closed copy a zero-length period of its own (its date is its close)",
                     code == 0 and ((j.get("link", {}).get("retain") or {}).get("policy") or {}).get("discard_at")
                     == closed_at, text[-300:])
        gone = _wait("B's sweeper discarding the copy", lambda: _sql(
            b, f"SELECT count(*) FROM opaque_vault WHERE vault_id = {l_disc['vb']}") == "0" or None, timeout=150)
        rb = _row(b, l_disc["lb"])
        audits = int(_sql(b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.copy.discard' "
                             f"AND vault_id = {l_disc['vb']}"))
        report.check("11b: B's sweeper discards the copy whose retention ended (row removed, retention_expired; audited)",
                     bool(gone) and rb.get("state") == "removed" and rb.get("reason") == "retention_expired"
                     and audits == 1, json.dumps({"row": {k: rb.get(k) for k in ("state", "reason")}, "audits": audits}))
        vh_hold = ret["opaque-ret-hold"]["vb"]
        report.check("11b: the held copy is not discarded",
                     _sql(b, f"SELECT (closed_at IS NOT NULL)::text FROM opaque_vault WHERE vault_id = {vh_hold}") == "true")
        b.vh("mirror", "opaque", "remove", str(ret["opaque-ret-hold"]["lb"]))
        b.vh("mirror", "opaque", "retain-default", node_a, "--days", "default", "--at-end", "default")
        summary["retention"] = {"closed_at": closed_at, "discard_after_days": 30}

        # ------------------------------------------------------------------ 12. unlink with a live copy
        print("vhh drill opaque: 12. a fresh copy, then A unlinks B", flush=True)
        va = int(_sql(a, f"SELECT id FROM vault WHERE name = '{VAULT}' AND deleted_at IS NULL"))
        # The kit pinned the vault as it was before step 10's recovery (its vault id there): pinned again to the vault
        # as it is now, so later restores of it can be canonical (a salvage can't keep a copy).
        _wait("A's salvage pass finished (the vault under one key version)", lambda: _sql(a, (
            "SELECT count(DISTINCT f.encrypted_with_key_version) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
            f"WHERE e.vault_id = {va} AND f.size_bytes > 0")) == "1" or None, timeout=180)
        code, status = a.vh_json("vault", "keys", "status", str(va))
        status_path = _write_private(private / "status-a2.json", {"vaults": [status["vaults"][0]]}, admin)
        subprocess.run(["runuser", "-u", admin, "--", str(recovery), "kit", "add-vault", str(kit), "--status",
                        str(status_path)], check=True, capture_output=True, timeout=60)
        code, j, text = _json(a, "mirror", "opaque", "offer", str(va), "--to", node_b)
        la = int(j.get("link", {}).get("id") or 0)
        offer = _wait("B's pending offer", lambda: [o for o in _json(b, "mirror", "opaque", "pending")[1].get(
            "offers", []) if o.get("vault_uid") == vault_uid], timeout=60)[0]
        lb = int(offer["id"])
        b.vh("mirror", "opaque", "accept", str(lb))
        cur = _wait("the fresh copy current", lambda: _current(a, la), timeout=240)
        vb = _host_vault(b, vault_uid)
        report.check("12: the recovered vault offered, accepted and published: current", bool(cur) and vb is not None)
        held = _b_state(b, vb)
        cp = a.vh("peer", "unlink", node_b, check=False)
        report.check("12: A unlinks B", cp.returncode == 0, (cp.stdout + cp.stderr)[-300:])
        ra = _wait("A's row ended", lambda: (lambda r: r if r.get("state") == "ended" else None)(_core(a, la)),
                   timeout=90)
        report.check("12: A's row ends (unlinked)", ra.get("reason") in ("unlinked", "unlinked_before_told"),
                     json.dumps(ra)[:400])
        rb = _wait("B's row ended", lambda: (lambda r: r if r.get("state") == "ended" else None)(_row(b, lb)),
                   timeout=90)
        closed = _sql(b, f"SELECT (closed_at IS NOT NULL)::text FROM opaque_vault WHERE vault_id = {vb}")
        report.check("12: B keeps the copy, closed (its rows and objects there, closed_at set)",
                     closed == "true" and _b_state(b, vb) == held, json.dumps({"b": rb.get("state"), "closed": closed}))
        code, res = a.vh_json("vault", "recover", "--from-copy", str(la), "--kit", "kit.json", "--dry-run",
                              check=False)
        report.check("12: nothing serves it to A any more (a recovery over the link is refused)", code != 0,
                     json.dumps(res)[:400])
        summary["refused_after_unlink"] = res.get("error") or res.get("raw", "")[:200]
        lanes = [tuple(int(x) for x in m.groups()) for m in LANE_LINE.finditer(_log(a))]
        summary["lane_all"] = {"lanes": len(lanes), "requests": sum(t[1] for t in lanes),
                               "connections": sum(t[2] for t in lanes), "resent": sum(t[3] for t in lanes)}
        print(f"    every lane of the run on A: {summary['lane_all']}", flush=True)

        # ------------------------------------------------------------------ 13. the orphan claimed over the link
        print("vhh drill opaque: 13. D, linked with B, sees B's orphan and claims it over the link", flush=True)
        expected = _tree(a, VAULT)
        a.vh("vault", "create", "opaque-decoy", "--local")
        vdecoy = int(_sql(a, "SELECT id FROM vault WHERE name = 'opaque-decoy' AND deleted_at IS NULL"))
        export_decoy = private / "export-decoy.json"
        a.vh("vault", "keys", "export", str(vdecoy), "--output", str(export_decoy))
        os.chown(export_decoy, pw.pw_uid, pw.pw_gid)
        d = node("d")
        node_d, _node_b = _pair(d, b)
        code, j, text = _json(d, "mirror", "opaque", "orphans", node_b)
        report.check("13: before B lets D share vaults with it, D sees none of B's orphans (opaque_orphans_not_shared)",
                     code != 0 and "opaque_orphans_not_shared" in text, text[-300:])
        b.vh("mirror", "accept-all", node_d, "on")
        code, j, text = _json(d, "mirror", "opaque", "orphans", node_b)
        orphan = next((o for o in j.get("orphans", []) if o.get("copy") == vb), {})
        report.check("13: then D sees the orphan as facts only (number, display name, sizes, counts, former key owner), "
                     "claimable, by a kit alone too",
                     code == 0 and orphan.get("claimable") is True and orphan.get("kit_claimable") is True
                     and orphan.get("owner_node_id") == node_a
                     and orphan.get("display_name") == VAULT and set(orphan) == {
                         "copy", "display_name", "size_bytes", "objects", "generations", "owner_node_id", "claimable",
                         "kit_claimable", "discard_at"} and orphan.get("discard_at") is None,
                     text[-600:])
        before_d = _b_state(b, vb)
        code, res = d.vh_json("vault", "recover", "--from-orphan", f"{node_b}:{vb}", "--export", "export-decoy.json",
                              check=False)
        refused = _wait("B's audit of the refused claim", lambda: int(_sql(
            b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.claim.refused'")) or None, timeout=60)
        granted = int(_sql(b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.claim.granted'"))
        report.check("13: a claim with another vault's key export is refused (opaque_claim_refused) and nothing is "
                     "released (no grant on B, its copy unchanged)",
                     code != 0 and res.get("error") == "opaque_claim_refused" and refused >= 1 and granted == 0
                     and _b_state(b, vb) == before_d, json.dumps(res)[:400])
        # A wrong kit: another seed, pinned to the same vault. B hands it the claim envelopes, and nothing else.
        wrong_kit = private / "kit-wrong.json"
        subprocess.run(["runuser", "-u", admin, "--", str(recovery), "kit", "create", "--output", str(wrong_kit)],
                       check=True, capture_output=True, timeout=60, cwd=str(private))
        subprocess.run(["runuser", "-u", admin, "--", str(recovery), "kit", "add-vault", str(wrong_kit), "--status",
                        str(status_path)], check=True, capture_output=True, timeout=60)
        envelopes_before = int(_sql(b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.claim.envelopes'"))
        code, res = d.vh_json("vault", "recover", "--from-orphan", f"{node_b}:{vb}", "--kit", "kit-wrong.json",
                              check=False)
        handed = _wait("B's audit of the envelopes it handed out", lambda: int(_sql(
            b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.claim.envelopes'")) > envelopes_before or None,
                       timeout=60)
        granted = int(_sql(b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.claim.granted'"))
        refused_now = int(_sql(b, "SELECT count(*) FROM audit_event WHERE action = 'opaque.claim.refused'"))
        report.check("13: a wrong kit is refused (opaque_claim_kit_mismatch) before anything is presented: B handed out "
                     "the claim envelopes (audited) and nothing else (no grant, no new refusal, its copy unchanged)",
                     code != 0 and res.get("error") == "opaque_claim_kit_mismatch" and bool(handed) and granted == 0
                     and refused_now == refused and _b_state(b, vb) == before_d, json.dumps(res)[:400])
        claim_args = ("vault", "recover", "--from-orphan", f"{node_b}:{vb}", "--kit", "kit.json")
        code, res = d.vh_json(*claim_args, check=False)
        claims = 1   # each presentation that proves the key is one grant on B
        if code != 0 and res.get("error") == "salvage_required":
            claims += 1
            code, res = d.vh_json(*claim_args, "--salvage", "--confirm-name", VAULT, check=False)
        opq = res.get("opaque") or {}
        report.check(f"13: D claims the orphan over the link with the kit alone ({res.get('mode')})",
                     code == 0 and res.get("written") is True and opq.get("source") == "orphan"
                     and (opq.get("orphan") or {}).get("copy") == vb, json.dumps(res)[:900])
        got = _tree(d, VAULT) if code == 0 else {}
        report.check(f"13: D's vault equals A's tree byte for byte ({len(expected)} entries)", got == expected,
                     _diff(expected, got))
        closed = _sql(b, f"SELECT (closed_at IS NOT NULL)::text FROM opaque_vault WHERE vault_id = {vb}")
        def audited(action: str) -> int:
            return int(_sql(b, f"SELECT count(*) FROM audit_event WHERE action = '{action}'"))
        try:
            _wait("B's audit of the granted and ended claims", lambda: (
                audited("opaque.claim.granted") >= claims and audited("opaque.claim.ended") >= claims) or None,
                  timeout=60)
        except DrillError:
            pass
        granted, ended = audited("opaque.claim.granted"), audited("opaque.claim.ended")
        report.check(f"13: B's copy stays as it was, an orphan (closed, rows and objects unchanged); {claims} grant(s) "
                     "audited, each claim ended by D",
                     _b_state(b, vb) == before_d and closed == "true" and granted == claims and ended == claims,
                     json.dumps({"closed": closed, "granted": granted, "ended": ended, "claims": claims}))
        summary["orphan_claim"] = {"mode": res.get("mode"), "entries": len(expected)}

        # ---- keeping the copy: D claims it again with --keep-copy, and B's copy becomes D's
        print("vhh drill opaque: 13. D keeps B's orphan as its own opaque copy (--keep-copy)", flush=True)
        vd = int(_sql(d, f"SELECT id FROM vault WHERE name = '{VAULT}' AND deleted_at IS NULL"))
        d.vh("vault", "delete", str(vd), "--now", "--yes")
        _wait("D's restored vault purged", lambda: _sql(d, f"SELECT count(*) FROM vault WHERE id = {vd}") == "0" or None,
              timeout=180)
        code, res = d.vh_json("vault", "recover", "--from-orphan", f"{node_b}:{vb}", "--kit", "kit.json", "--keep-copy",
                              check=False)
        opq = res.get("opaque") or {}
        kept = opq.get("kept") or {}
        report.check(f"13: D claims the orphan again with the kit alone and --keep-copy ({res.get('mode')}): restored and "
                     "kept (linked)",
                     code == 0 and res.get("written") is True and res.get("mode") == "canonical"
                     and kept.get("state") == "linked",
                     json.dumps({"code": code, "mode": res.get("mode"), "kept": kept, "error": res.get("error"),
                                 "note": res.get("note"), "raw": str(res.get("raw", ""))[:300]})[:900])
        got = _tree(d, VAULT) if code == 0 else {}
        report.check(f"13: D's vault equals A's tree byte for byte again ({len(expected)} entries)", got == expected,
                     _diff(expected, got))
        ld = int(kept.get("link") or 0)
        link_uid = kept.get("link_uid") or ""
        rows_b = [r for r in _rows(b) if r.get("link_uid") == link_uid]
        old_b = _row(b, lb)
        owner = _sql(b, f"SELECT owner_node_id FROM opaque_vault WHERE vault_id = {vb}")
        closed = _sql(b, f"SELECT (closed_at IS NOT NULL)::text FROM opaque_vault WHERE vault_id = {vb}")
        report.check("13: B's copy is D's now: open, its key owner D, a row linked to D on both servers, B's old row "
                     "re-bound",
                     bool(ld) and _core(d, ld).get("state") == "linked" and len(rows_b) == 1
                     and rows_b[0].get("state") == "linked" and owner == node_d and closed == "false"
                     and old_b.get("state") == "removed" and old_b.get("reason") == "rebound",
                     json.dumps({"d": _core(d, ld).get("state") if ld else None, "b": rows_b[:1], "owner": owner,
                                 "closed": closed, "old": {k: old_b.get(k) for k in ("state", "reason")}})[:900])
        cur_d = _wait("D's kept copy current", lambda: _current(d, ld), timeout=240)
        g_d = _pub(cur_d)["generation"]
        sent_before = int(_pub(cur_d).get("objects_sent") or 0)
        held_before = _b_state(b, vb)["objects"]
        d.sh(f"printf 'changed on D after keeping the copy\n' > MNT/{VAULT}/ledger-archive/ledger-entry-new1.txt",
             timeout=120)
        cur_d = _wait("D's change delivered to B", lambda: _current(d, ld, after=g_d), timeout=240)
        sent = int(_pub(cur_d).get("objects_sent") or 0) - sent_before
        held_after = _b_state(b, vb)["objects"]
        new_on_b = held_after - held_before
        summary["keep_copy"] = {"objects_sent_first": sent_before, "objects_sent_change": sent,
                                "objects_held": len(held_after), "new_on_b": len(new_on_b)}
        print(f"    kept copy: {sent_before} object(s) sent before the change, {sent} for it, B holds "
              f"{len(held_after)}", flush=True)
        report.check(f"13: the change reached B as a new generation of only new objects ({sent} sent for it, all new on "
                     f"B; {sent_before} before it, out of {len(held_before)} held)",
                     _b_state(b, vb)["head"] == _pub(cur_d)["generation"] and 1 <= sent <= 10
                     and sent_before <= 10 and len(new_on_b) == sent, json.dumps(summary["keep_copy"]))
        # What B's copy holds from now on: D's vault, with D's change (step 14 claims it).
        kept_tree = _tree(d, VAULT)
        code, j, text = _json(d, "mirror", "opaque", "end", str(ld), "--keep-copy")
        lb = int(rows_b[0]["id"]) if rows_b else lb
        ended = _wait("B's copy closed again", lambda: _sql(b, (
            f"SELECT (closed_at IS NOT NULL)::text FROM opaque_vault WHERE vault_id = {vb}")) == "true" or None,
                      timeout=90)
        report.check("13: D ends its copy keeping it there: B holds an orphan again", code == 0 and bool(ended)
                     and _row(b, lb).get("state") == "ended", text[-300:])
        summary["orphan_claim_kept"] = {"mode": res.get("mode"), "kept": kept.get("state")}
        d.close()
        found = d.inst.sanitizer_reports()
        report.check(f"{d.inst.run_id}: no sanitizer report", not found, "; ".join(found)[:600])
        d.inst.stop()
        nodes.remove(d)

        # ------------------------------------------------------------------ 14. B claims the kept copy
        print("vhh drill opaque: 14. B claims the kept copy in place with the kit", flush=True)
        expected = kept_tree   # the copy was D's last: A's tree with D's change
        alias = _sql(b, f"SELECT trim(mount_point) FROM vault WHERE id = {vb}")
        copy_dir = b.inst.backing / alias if alias else None
        code, res = b.vh_json("vault", "recover", "--from-held", str(vb), "--kit", "kit.json", check=False)
        if code != 0 and res.get("error") == "salvage_required":
            code, res = b.vh_json("vault", "recover", "--from-held", str(vb), "--kit", "kit.json", "--salvage",
                                  "--confirm-name", VAULT, check=False)
        opq = res.get("opaque") or {}
        report.check(f"14: B claims the kept copy (opaque vault {vb}) with the kit ({res.get('mode')})",
                     code == 0 and res.get("written") is True and opq.get("source") == "held"
                     and "holds the vault's keys" in (opq.get("key_holder") or ""), json.dumps(res)[:900])
        got = _tree(b, VAULT) if code == 0 else {}
        report.check(f"14: B's claimed vault equals D's tree byte for byte (A's with D's change; {len(expected)} entries)",
                     got == expected,
                     _diff(expected, got))
        gone = _sql(b, f"SELECT count(*) FROM vault WHERE id = {vb}") == "0" and \
            _sql(b, f"SELECT count(*) FROM opaque_object WHERE vault_id = {vb}") == "0" and \
            (copy_dir is not None and not copy_dir.exists())
        rb = _row(b, lb)
        report.check("14: the opaque copy is gone from B (its rows and its directory), its host row removed (claimed)",
                     gone and rb.get("state") == "removed" and rb.get("reason") == "claimed",
                     json.dumps({"dir": str(copy_dir), "exists": bool(copy_dir and copy_dir.exists()),
                                 "row": {k: rb.get(k) for k in ("state", "reason", "vault_id")}}))
        summary["claim"] = {"mode": res.get("mode"), "claimed": opq.get("claimed"), "entries": len(expected)}
    except (DrillError, InstanceError, KeyboardInterrupt, subprocess.SubprocessError) as e:
        report.check("drill completed", False, str(e) or type(e).__name__)
    finally:
        for n in nodes:
            n.close()
            try:
                found = n.inst.sanitizer_reports()
                report.check(f"{n.inst.run_id}: no sanitizer report", not found, "; ".join(found)[:600])
                n.inst.stop()
            except Exception as e:  # noqa: BLE001
                report.check("instance stopped", False, str(e))
        summary["seconds"] = round(time.monotonic() - started, 1)
        summary["checks"] = report.checks
        summary["ok"] = report.ok
        out.write_text(json.dumps(summary, indent=2))
        if not keep:
            for f in private.iterdir():
                if f != out:
                    if f.is_dir():
                        shutil.rmtree(f, ignore_errors=True)
                    else:
                        f.unlink()
    return report.ok, summary

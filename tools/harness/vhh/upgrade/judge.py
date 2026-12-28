"""The comparisons. Pure functions from two records to a list of findings; an empty list is a pass.

Each finding is one line a person can act on: what, where, was and is. tests/test_upgrade_rehearsal.py plants every kind of
damage in a record and requires the right function to name it.
"""
from __future__ import annotations

import re
from collections import Counter

from vhh.upgrade.bucket import DELETES, WRITES

ENODATA = 61   # what the mount answers for a file whose only copy is archived
SEGMENTS = ".vaulthalla/seg/"   # the pieces of a sealed bucket's index


def _short(v) -> str:
    text = str(v)
    return text if len(text) <= 90 else text[:87] + "…"


# ---------------------------------------------------------------------------------------------------- files

def against_plan(plan: dict, seen: dict, *, unread: dict[str, list[str]] | None = None) -> list[str]:
    """The plan says what every file holds. `seen` is one record's files; `unread` names files whose content was left
    alone on purpose. Files that are there and not in the plan are findings too."""
    out = []
    for vault, rows in plan.items():
        if vault not in seen:
            out.append(f"{vault}: the whole vault is missing")
            continue
        out += compare_files({vault: rows}, {vault: seen[vault]}, fields=("kind", "size", "sha256", "target"),
                             unread=unread)
    return out


def compare_files(before: dict, after: dict, *, fields=("kind", "size", "sha256", "target", "mode", "mtime", "uid", "gid"),
                  unread: dict[str, list[str]] | None = None) -> list[str]:
    out = []
    for vault, was in before.items():
        now = after.get(vault)
        if now is None:
            out.append(f"{vault}: the whole vault is missing")
            continue
        left_alone = set((unread or {}).get(vault, ()))
        for path in was.keys() - now.keys():
            out.append(f"{vault}{path}: lost ({was[path].get('kind')})")
        for path in now.keys() - was.keys():
            out.append(f"{vault}{path}: appeared ({now[path].get('kind')}, {now[path].get('size', '-')} bytes)")
        for path in was.keys() & now.keys():
            a, b = was[path], now[path]
            if b.get("error") and b.get("error") != a.get("error"):
                out.append(f"{vault}{path}: can't be read (errno {b['error']})")
                continue
            if b.get("read") is not None:
                out.append(f"{vault}{path}: only {b['read']} of {b.get('size')} bytes come")
            for f in fields:
                if f == "sha256" and path in left_alone:
                    continue
                if f in a and a[f] != b.get(f):
                    out.append(f"{vault}{path}: {f} was {_short(a[f])}, is {_short(b.get(f))}")
    return sorted(out)


def nobodys_content(seen: dict, may_hold: dict[str, dict[str, set[str]]]) -> list[str]:
    """Files that hold what neither side ever wrote: an empty file where there is content, a mix, another file's bytes."""
    out = []
    for vault, paths in may_hold.items():
        for path, digests in paths.items():
            row = seen.get(vault, {}).get(path)
            if row and row.get("kind") == "f" and row.get("sha256") not in digests:
                out.append(f"{vault}{path}: " + (f"can't be read (errno {row['error']})" if row.get("error")
                                                 else f"holds {row['size']} bytes that nobody wrote"))
    return sorted(out)


def compare_disk(before: dict, after: dict, *, ours=lambda path: True) -> list[str]:
    """The state directory: a file that is gone or holds other bytes. New files are not a loss and are counted only."""
    out = []
    for path, a in before.items():
        if not ours(path):
            continue
        b = after.get(path)
        if b is None:
            out.append(f"{path}: gone from the disk ({a['size']} bytes)")
        elif a.get("sha256") != b.get("sha256"):
            out.append(f"{path}: other bytes on the disk ({a['size']} -> {b['size']} bytes)")
    return sorted(out)


# What a migration changes on purpose, by the file that does it: a pattern over a finding, and the reason to report. A
# finding is explained only while that migration is among those the new release adds.
BY_DESIGN = {
    "206_s3_gateway_object_generation.sql": (
        re.compile(r'^gateway [^/]+/(?!put/).+: etag was "?(vh-meta-)?[0-9a-f-]+"?, is "?vh-meta-[0-9a-f]+"?$'
                   r'|^table s3_gateway_object: \d+ rows, now \d+$'),
        "206: only what a PUT stated is kept; the ETag of any other file is derived from its content generation"),
    "208_package_delivery.sql": (
        re.compile(r'^table permission: 140 rows, now 142$'),
        "208: lists two permissions, to send gifts through a linked server; no role gets them"),
    "211_bucket_vaults.sql": (
        re.compile(r"^policies: (no longer .*'keep_newest'|now .*'auto')"),
        "211: the conflict setting keep_newest is called auto"),
    "215_shared_vaults.sql": (
        re.compile(r"^strategies: (no longer .*\('strategy', 'sync'\)|now .*\('strategy', 'mirror'\))"),
        "215: the vault type sync is called mirror"),
}

# What a migration has to leave on a server that was in use, by the file that does it: a count of rows that break it.
PROMISED = {
    "210_replaced_files.sql": ("account(s) that nobody asks before an upload replaces a file",
                               "SELECT count(*) FROM users WHERE NOT ask_before_replace"),
    "211_bucket_vaults.sql": ("vault(s) turned into a hybrid one, or left with the old name of a conflict setting",
                              "SELECT count(*) FROM rsync WHERE strategy = 'hybrid' OR conflict_policy = 'keep_newest'"),
    "213_setup_guide.sql": ("setup guide that isn't merely offered",
                            "SELECT 1 - count(*) FROM setup_guide WHERE status = 'offered' AND NOT fresh"),
    "215_shared_vaults.sql": ("vault(s) left with the type sync, which is gone",
                              "SELECT count(*) FROM rsync WHERE strategy NOT IN ('cache', 'mirror')"),
    "216_replace_unasked.sql": ("vault(s) where somebody is no longer asked before an upload replaces a file",
                                "SELECT count(*) FROM replace_unasked"),
}


def broken_promises(migrations: list[str], count) -> list[str]:
    """`count` runs a statement and returns the number it gives."""
    return [f"{m[:3]}: {n} {what}" for m in migrations if m in PROMISED for what, query in [PROMISED[m]] if (n := count(query))]


def by_design(migrations: list[str]):
    """The `allow` of a comparison across these migrations."""
    known = [BY_DESIGN[m] for m in migrations if m in BY_DESIGN]
    return lambda finding: next((why for pattern, why in known if pattern.search(finding)), None)


def compare_gateway(before: dict, after: dict) -> list[str]:
    out = []
    for bucket, was in before.items():
        now = after.get(bucket)
        if now is None or "error" in now:
            out.append(f"gateway {bucket}: not served ({(now or {}).get('error', 'missing')})")
            continue
        for key in was.keys() - now.keys():
            out.append(f"gateway {bucket}/{key}: no longer listed")
        for key in now.keys() - was.keys():
            out.append(f"gateway {bucket}/{key}: newly listed")
        for key in was.keys() & now.keys():
            for f in ("size", "etag", "status", "sha256"):
                if was[key].get(f) != now[key].get(f):
                    out.append(f"gateway {bucket}/{key}: {f} was {_short(was[key].get(f))}, is {_short(now[key].get(f))}")
    return sorted(out)


# ---------------------------------------------------------------------------------------------------- the provider

def compare_objects(before: dict, after: dict, *, only: set[str] | None = None,
                    bookkeeping: bool = True) -> list[str]:
    """Buckets, object by object and version by version. A version that was there has to be there still, unchanged; a new
    version, a delete marker or a new object is a change. `bookkeeping=False` leaves out Vaulthalla's own index objects."""
    out = []
    for bucket, was in before.items():
        if only is not None and bucket not in only:
            continue
        now = after.get(bucket)
        if now is None:
            out.append(f"{bucket}: the bucket is gone")
            continue
        for key in sorted(was.keys() | now.keys()):
            if not bookkeeping and key.startswith(".vaulthalla/"):
                continue
            a, b = was.get(key, []), now.get(key, [])
            if a == b:
                continue
            old, new = {v["version"]: v for v in a}, {v["version"]: v for v in b}
            if not b:
                out.append(f"{bucket}/{key}: gone, all {len(a)} version(s)")
            elif not a:
                out.append(f"{bucket}/{key}: new object ({b[0]['size']} bytes)")
            else:
                for vid in old.keys() - new.keys():
                    out.append(f"{bucket}/{key}: version {vid} is gone")
                for vid in new.keys() - old.keys():
                    out.append(f"{bucket}/{key}: " + ("deleted (delete marker)" if new[vid]["deleted"]
                                                      else f"new version ({new[vid]['size']} bytes)"))
                for vid in old.keys() & new.keys():
                    if old[vid] != new[vid]:
                        changed = [f for f in old[vid] if old[vid][f] != new[vid].get(f)]
                        out.append(f"{bucket}/{key}: rewritten in place ({', '.join(changed)})")
    return out


def undone_by_policy(day: dict, seen: dict, did: dict[str, str]) -> set[str]:
    """`keep_remote` puts the bucket's content back over a change made on the server, and a mirror with it removes what is
    new there, upgrade or not. Takes that over into `day`, one vault's planned files, from the record `seen` at the day's
    end. Returns which of the changed and the new file that was."""
    out = set()
    for what in ("changed", "new"):
        path, now = did[what], seen.get(did[what])
        if now is not None and now.get("sha256") == day[path]["sha256"]:
            continue
        out.add(what)
        if now is None:
            del day[path]
        else:
            day[path] = {**day[path], "sha256": now.get("sha256"), "size": now.get("size")}
    return out


def after_a_late_restore(layout: str, did: dict[str, str], day: dict, files: dict, held: dict,
                         now: dict) -> tuple[dict[str, str], list[str]]:
    """One vault after a server went back to a backup older than its bucket. `did` is the day's work since the backup,
    `day` the files at its end, `files` the server's now, `held` and `now` the bucket then and now. Returns what became of
    each piece, and the pieces that were current in the bucket and are now neither there nor on the server."""
    told, lost = {}, []
    if layout != "transparent":   # objects have no names to follow: whether any current one stopped being current
        current = {k for k, x in held.items() if not k.startswith(".vaulthalla/") and not x[0]["deleted"]}
        gone = [k for k in current if k not in now or now[k][0]["deleted"] or now[k][0]["digest"] != held[k][0]["digest"]]
        more = [k for k, x in now.items() if not k.startswith(".vaulthalla/") and not x[0]["deleted"] and k not in current]
        told["objects"] = f"{len(current)} current, {len(gone)} of them no longer, {len(more)} new"
        told["the new file"] = "on the server" if did["new"] in files else "not on the server"
        if gone and did["new"] not in files:
            lost.append(f": {len(gone)} objects of the bucket are no longer current")
        return told, lost
    for what, path in (("the new file", did["new"]), ("the changed file", did["changed"])):
        digest, key = day[path]["sha256"], path.lstrip("/")
        there = held.get(key, [{}])[0].get("digest") == digest
        top = now.get(key, [{"deleted": True}])[0]
        in_bucket = "current in the bucket" if top.get("digest") == digest else (
            "deleted from the bucket" if top["deleted"] else "overwritten in the bucket")
        here = files.get(path, {})
        on_server = "on the server" if here.get("sha256") == digest else (
            "not on the server" if not here else "another content on the server")
        told[what] = f"{in_bucket if there else 'had not reached the bucket'}, {on_server}"
        if there and top.get("digest") != digest and here.get("sha256") != digest:
            lost.append(f"{path}: {in_bucket}, {on_server}")
    for what, path in (("the deleted file", did["deleted"]), ("the moved file's old name", did["moved"])):
        top = now.get(path.lstrip("/"), [{"deleted": True}])[0]
        told[what] = ("not in the bucket" if top["deleted"] else "in the bucket again") + (
            ", on the server" if path in files else ", not on the server")
    return told, lost


def since_211(vaults) -> tuple:
    """Changes on one side or both, told apart from the control: (why a request only the upgraded server makes is right, why
    one that only the old release makes is). Before migration 211, keep_remote undid what was changed on the server alone, a
    mirror deleted objects it didn't know, and what was deleted in a bucket was uploaded again."""
    by_bucket = {v.bucket: v for v in vaults}

    def told(finding: str, more: bool) -> str | None:
        op, where = finding.split(" ", 1)
        bucket, key = where.split("/", 1)
        v = by_bucket.get(bucket)
        if v is None:
            return None
        clear = v.layout == "transparent"
        if v.policy == "keep_remote" and op == ("PutObject" if more else "GetObject") and key.startswith(
                "drift/local " if clear else "o/"):
            return "211: what only the server changed goes to the bucket, under keep_remote too"
        if clear and v.publishes and op == ("GetObject" if more else "DeleteObject") and key.startswith("drift/new there "):
            return "211: an object nobody knew is taken in, not deleted"
        if clear and v.policy != "keep_local" and not more and op == "PutObject" and key.startswith("drift/gone there "):
            return "211: what was deleted in the bucket is deleted here, not uploaded again"
        return None
    return (lambda finding: told(finding, True)), (lambda finding: told(finding, False))


def compare_outcome(a: dict, b: dict) -> list[str]:
    """Two runs of the same world, bucket by bucket: the current objects by name and content. An encrypted vault names its
    objects at random, so there the number of them is compared."""
    out = []
    for bucket in sorted(a.keys() | b.keys()):
        now = [{k: v[0]["digest"] for k, v in side.get(bucket, {}).items() if v and not v[0]["deleted"]
                and not k.startswith(".vaulthalla/")} for side in (a, b)]
        sealed = [{k for k in side if k.startswith("o/")} for side in now]
        if len(sealed[0]) != len(sealed[1]):
            out.append(f"{bucket}: {len(sealed[0])} encrypted objects, now {len(sealed[1])}")
        clear = [{k: d for k, d in side.items() if not k.startswith("o/")} for side in now]
        out += [f"{bucket}/{k}: only without the upgrade" for k in clear[0].keys() - clear[1].keys()]
        out += [f"{bucket}/{k}: only with the upgrade" for k in clear[1].keys() - clear[0].keys()]
        out += [f"{bucket}/{k}: other content" for k in clear[0].keys() & clear[1].keys() if clear[0][k] != clear[1][k]]
    return out


def trash_rows(want: dict[tuple[str, str], str], rows: list[dict]) -> list[str]:
    """How each trashed file stands against how it should, by vault and path. `waits`: it can be restored. `leaving: why`: it
    can't, and its objects are still to be deleted. `gone: why`: that is done. `over`: it ended without a reason, as a file
    that is back in its folder does, or one that an older release deleted. A row nobody expects is a finding too."""
    seen = {}
    for x in rows:
        state = ("gone: " if x["over"] else "leaving: ") + x["why"] if x.get("why") else "over" if x["over"] else "waits"
        seen.setdefault((x["vault"], x["path"]), []).append(state)
    out = [f"{vault}{path}: should be {state!r}, {'has no row' if (vault, path) not in seen else f'is {seen[vault, path][-1]!r}'}"
           for (vault, path), state in want.items() if seen.get((vault, path), [None])[-1] != state]
    return sorted(out + [f"{vault}{path}: in the trash ({states[-1]!r}), and nobody deleted it"
                         for (vault, path), states in seen.items() if (vault, path) not in want])


def left_the_buckets(before: dict, after: dict, due: dict[str, set[str]]) -> list[str]:
    """What emptying a trash did: the objects of `due` are no longer current, and every other one is the version it was."""
    out = []
    for bucket, keys in due.items():
        for key in sorted(keys):
            if not (was := before.get(bucket, {}).get(key)) or was[0]["deleted"]:
                out.append(f"{bucket}/{key}: was not there while its file waited")
            if (now := after.get(bucket, {}).get(key)) and not now[0]["deleted"]:
                out.append(f"{bucket}/{key}: still there after its time")
    rest = [{b: {k: x for k, x in held.items() if k not in due.get(b, ())} for b, held in side.items()} for side in (before, after)]
    return out + compare_objects(*rest, bookkeeping=False)


def deletions(requests: list[dict]) -> list[str]:
    """Every request that deletes a file's object."""
    return [f"{r['op']} {r['bucket']}/{r.get('key') or ','.join(r.get('keys', [])[:3])} by {r.get('who')}"
            for r in requests if r.get("op") in DELETES and not _index(r)]


def tally(requests: list[dict]) -> dict[str, dict[str, int]]:
    """bucket → S3 operation (index objects marked) → how many: every request, none left out."""
    out: dict = {}
    for r in requests:
        name = r.get("op") or r["method"]
        if (r.get("key") or "").startswith(".vaulthalla/"):
            name += " (index)"
        out.setdefault(r["bucket"] or "-", Counter())[name] += 1
    return {b: dict(sorted(c.items())) for b, c in sorted(out.items())}


def unasked_transfers(requests: list[dict], publishing: set[str]) -> list[str]:
    """For vaults that only publish (mirror + keep_local): any request that uploads, downloads, copies or deletes a file.
    Vaulthalla's own index objects are nobody's files; what is written there is counted by more_index_writes."""
    out = []
    for r in requests:
        if r["bucket"] not in publishing or not (r.get("key") or r.get("keys")) or _index(r):
            continue
        op = r.get("op") or r["method"]
        if op in DELETES or op in WRITES or op == "GetObject":
            out.append(f"{op} {r['bucket']}/{r.get('key') or ','.join(r['keys'][:3])} by {r.get('who')} -> "
                       f"{r['status']} ({r.get('bytes_in', 0)} in, {r['bytes_out']} out)")
    return out


def _index(r: dict) -> bool:
    return (r.get("key") or "").startswith(".vaulthalla/")


def more_index_writes(usual: list[dict], requests: list[dict]) -> list[str]:
    """Writes and deletes of index objects beyond what the old release makes in the same rounds, per bucket.

    Not counted: segments that are deleted. Every release clears away those that no root it keeps names and that are over
    a day old; the old one did so in anything from none to all twelve sealed buckets of the same frozen world, as its
    rounds happened to fall (2026-12-28). Whether the index is still whole is judged by rebuilding a vault from it."""
    a, b = (Counter((r["bucket"], r["op"]) for r in rows if _index(r) and (
                r["op"] in WRITES or r["op"] in DELETES and not r["key"].startswith(SEGMENTS)))
            for rows in (usual, requests))
    return [f"{bucket}: {op} on the index {b[(bucket, op)]} times, usually {a[(bucket, op)]}" for bucket, op in sorted(b - a)]


def beyond_control(control: list[dict], upgraded: list[dict]) -> tuple[list[str], list[str]]:
    """The same world, once left on the old release and once upgraded, asked for the same sync rounds. Requests that
    change or move something and that only one of the two made: (only after the upgrade, only without it)."""
    def acts(requests):
        found = Counter()
        for r in requests:
            op = r.get("op") or r["method"]
            if (r.get("key") or "").startswith(".vaulthalla/"):
                continue
            if op in WRITES | DELETES or op == "GetObject":
                if op in ("UploadPart", "CompleteMultipartUpload", "AbortMultipartUpload"):
                    continue   # one upload is told by its start; parts repeat as the line goes
                for key in r.get("keys") or [r.get("key")]:
                    found[(op, r["bucket"], key)] += 1
        return found
    a, b = acts(control), acts(upgraded)
    # New objects of an opaque vault have random names: count them per bucket instead of by name.
    def fold(only):
        named, opaque = [], Counter()
        for (op, bucket, key), n in only.items():
            if key and key.startswith("o/") and op in ("PutObject", "CreateMultipartUpload"):
                opaque[(op, bucket)] += n
            else:
                named += [f"{op} {bucket}/{key}"] * n
        return named, opaque
    extra, more = fold(b - a)
    missing, fewer = fold(a - b)
    for k in more.keys() | fewer.keys():
        d = more[k] - fewer[k]
        (extra if d > 0 else missing).extend([f"{k[0]} {k[1]}/o/…"] * abs(d))
    return sorted(extra), sorted(missing)


# ---------------------------------------------------------------------------------------------------- the rest

def compare_database(before: dict, after: dict, restless: set[str]) -> list[str]:
    out = []
    for table, n in before.items():
        if table in restless:
            continue
        if table not in after:
            out.append(f"table {table}: gone (held {n} rows)")
        elif after[table] != n:
            out.append(f"table {table}: {n} rows, now {after[table]}")
    return sorted(out)


def compare_settings(before: dict, after: dict) -> list[str]:
    out = []
    for name, was in before.items():
        now = after.get(name)
        if was == now:
            continue
        if isinstance(was, str) or isinstance(now, str) or now is None:
            out.append(f"{name}: was {_short(was)}, is {_short(now)}")
            continue
        text = lambda rows: Counter(str(sorted(r.items())) for r in rows)   # noqa: E731
        a, b = text(was), text(now)
        out += [f"{name}: no longer {r}" for r in (a - b)] + [f"{name}: now {r}" for r in (b - a)]
    return out


def compare_rights(before: dict, after: dict) -> list[str]:
    return [f"{who} {probe}: was {_short(res)}, is {_short(after.get(who, {}).get(probe))}"
            for who, probes in before.items() for probe, res in probes.items() if after.get(who, {}).get(probe) != res]

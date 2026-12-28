"""The upgrade rehearsal's parts that need no server: its plans, the comparisons (each fed with planted damage it has to
name), the provider's request log, archive tiers and outages, and the agent that reads files inside a server."""
from __future__ import annotations

import copy
import http.client
import os
import pwd
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vhh.upgrade import agent, busy, features, judge, machines, plan, trash, trouble, world
from vhh.upgrade.bucket import Provider, operation


def record() -> dict:
    return {"home/Library": {
        "/a": {"kind": "d", "mode": 0o755, "uid": 0, "gid": 0},
        "/a/one.txt": {"kind": "f", "size": 3, "mtime": 10, "mode": 0o644, "uid": 0, "gid": 0, "sha256": "11"},
        "/a/two.txt": {"kind": "f", "size": 4, "mtime": 20, "mode": 0o600, "uid": 5, "gid": 5, "sha256": "22"},
        "/link": {"kind": "l", "target": "a/one.txt", "mode": 0o777, "uid": 0, "gid": 0}}}


class CompareFiles(unittest.TestCase):
    def damaged(self, change) -> list[str]:
        after = record()
        change(after["home/Library"])
        found = judge.compare_files(record(), after)
        self.assertTrue(found, "the damage was not found")
        return found

    def test_nothing_changed_is_nothing_found(self):
        self.assertEqual(judge.compare_files(record(), record()), [])

    def test_every_kind_of_damage_is_named(self):
        self.assertIn("/a/one.txt: lost", self.damaged(lambda f: f.pop("/a/one.txt"))[0])
        self.assertIn("/a/new: appeared", self.damaged(lambda f: f.update({"/a/new": {"kind": "f", "size": 1}}))[0])
        self.assertIn("sha256 was 11, is 99", self.damaged(lambda f: f["/a/one.txt"].update(sha256="99"))[0])
        for field, value in (("size", 5), ("mtime", 11), ("mode", 0o777), ("uid", 7), ("gid", 7), ("kind", "d")):
            with self.subTest(field):
                self.assertIn(f"{field} was", self.damaged(lambda f: f["/a/one.txt"].update({field: value}))[0])
        self.assertIn("target was", self.damaged(lambda f: f["/link"].update(target="elsewhere"))[0])

    def test_a_file_that_opens_no_more_is_found_even_with_everything_else_equal(self):
        found = self.damaged(lambda f: (f["/a/one.txt"].pop("sha256"), f["/a/one.txt"].update(error=5)))
        self.assertEqual(found, ["home/Library/a/one.txt: can't be read (errno 5)"])
        self.assertIn("only 1 of 3 bytes", self.damaged(lambda f: f["/a/one.txt"].update(read=1))[0])

    def test_a_missing_vault_is_one_finding(self):
        self.assertEqual(judge.compare_files(record(), {}), ["home/Library: the whole vault is missing"])

    def test_a_file_left_unread_on_purpose_still_needs_its_name_and_size(self):
        after = record()
        after["home/Library"]["/a/one.txt"].pop("sha256")
        unread = {"home/Library": ["/a/one.txt"]}
        self.assertEqual(judge.compare_files(record(), after, unread=unread), [])
        self.assertTrue(judge.compare_files(record(), after))
        after["home/Library"]["/a/one.txt"]["size"] = 0
        self.assertIn("size was 3, is 0", judge.compare_files(record(), after, unread=unread)[0])

    def test_the_plan_is_the_measure(self):
        v = plan.Vault("home", "Library", [plan.File("/x/a.txt", 5, "seed"), plan.File("/l", link="x")], ["/x"])
        want = plan.expected([v])
        seen = {"home/Library": {"/x": {"kind": "d"}, "/l": {"kind": "l", "target": "x"},
                                 "/x/a.txt": {"kind": "f", "size": 5, "sha256": agent.blob_hash("seed", 5)}}}
        self.assertEqual(judge.against_plan(want, seen), [])
        seen["home/Library"]["/x/a.txt"]["sha256"] = agent.blob_hash("other", 5)
        self.assertEqual(len(judge.against_plan(want, seen)), 1)
        self.assertEqual(judge.against_plan(want, {}), ["home/Library: the whole vault is missing"])


def held(version="v1", digest="d1", **more) -> dict:
    return {"version": version, "etag": digest, "size": 3, "class": None, "digest": digest, "deleted": False, **more}


class CompareObjects(unittest.TestCase):
    before = {"b": {"a.txt": [held()], "c.txt": [held("v2", "d2")]}}

    def found(self, objects: dict) -> list[str]:
        return judge.compare_objects(self.before, {"b": objects})

    def test_same(self):
        self.assertEqual(judge.compare_objects(self.before, copy.deepcopy(self.before)), [])

    def test_changes(self):
        a, c = self.before["b"]["a.txt"], self.before["b"]["c.txt"]
        self.assertEqual(self.found({"a.txt": a}), ["b/c.txt: gone, all 1 version(s)"])
        self.assertEqual(self.found({"a.txt": a, "c.txt": [held("v9", "", deleted=True), *c]}), ["b/c.txt: deleted (delete marker)"])
        self.assertEqual(self.found({"a.txt": a, "c.txt": [held("v9", "d9"), *c]}), ["b/c.txt: new version (3 bytes)"])
        self.assertEqual(self.found({"a.txt": a, "c.txt": c, "z": [held()]}), ["b/z: new object (3 bytes)"])
        self.assertIn("rewritten in place", self.found({"a.txt": a, "c.txt": [held("v2", "dX")]})[0])
        self.assertIn("rewritten in place (class)", self.found({"a.txt": a, "c.txt": [{**c[0], "class": "GLACIER"}]})[0])
        self.assertEqual(judge.compare_objects(self.before, {}), ["b: the bucket is gone"])

    def test_two_outcomes(self):
        a = {"clear": {"x": [held()]}, "sealed": {"o/1": [held()], "o/2": [held()]}}
        b = {"clear": {"x": [held()]}, "sealed": {"o/7": [held()], "o/8": [held("v3", "d3")]}}
        self.assertEqual(judge.compare_outcome(a, b), [])          # random object names are no difference
        b["sealed"].pop("o/8")
        b["clear"]["x"] = [held("v2", "other")]
        self.assertEqual(judge.compare_outcome(a, b), ["clear/x: other content", "sealed: 2 encrypted objects, now 1"])


class TheTrash(unittest.TestCase):
    want = {("Home", "/kept.txt"): "waits", ("Home", "/late.txt"): "gone: time", ("Home", "/back.txt"): "over"}
    rows = [{"vault": "Home", "path": "/kept.txt", "over": False, "why": None},
            {"vault": "Home", "path": "/late.txt", "over": True, "why": "time"},
            {"vault": "Home", "path": "/back.txt", "over": True, "why": None}]

    def test_every_row_stands_as_it_should(self):
        self.assertEqual(judge.trash_rows(self.want, self.rows), [])

    def test_a_row_that_stands_otherwise_is_named(self):
        kept, late, back = self.rows
        ended = [{**kept, "over": True, "why": "disk"}, late, back]
        self.assertEqual(judge.trash_rows(self.want, ended), ["Home/kept.txt: should be 'waits', is 'gone: disk'"])
        halfway = [kept, {**late, "over": False}, back]
        self.assertEqual(judge.trash_rows(self.want, halfway), ["Home/late.txt: should be 'gone: time', is 'leaving: time'"])
        self.assertEqual(judge.trash_rows(self.want, [late, back]), ["Home/kept.txt: should be 'waits', has no row"])
        more = [*self.rows, {**kept, "path": "/other.txt"}]
        self.assertEqual(judge.trash_rows(self.want, more), ["Home/other.txt: in the trash ('waits'), and nobody deleted it"])

    def test_only_what_is_due_leaves_the_buckets(self):
        before = {"b": {"due": [held()], "stays": [held("v2", "d2")]}}
        marked = {"b": {"due": [held("v9", "", deleted=True), held()], "stays": [held("v2", "d2")]}}
        for after in (marked, {"b": {"stays": [held("v2", "d2")]}}):      # a bucket with versions, and one without
            self.assertEqual(judge.left_the_buckets(before, after, {"b": {"due"}}), [])
        self.assertEqual(judge.left_the_buckets(before, before, {"b": {"due"}}), ["b/due: still there after its time"])
        self.assertEqual(judge.left_the_buckets(before, {"b": {}}, {"b": {"due"}}), ["b/stays: gone, all 1 version(s)"])
        self.assertEqual(judge.left_the_buckets(before, marked, {"b": {"due", "never"}}),
                         ["b/never: was not there while its file waited"])

    def test_deletions(self):
        asked = [request("DeleteObject", key="a"), request("DeleteObjects", key="", keys=["c", "d"]), request("GetObject"),
                 request("DeleteObject", key=".vaulthalla/index/1")]
        self.assertEqual(judge.deletions(asked), ["DeleteObject b/a by home", "DeleteObjects b/c,d by home"])

    def test_the_name_of_an_encrypted_object(self):
        sealed, clear = plan.Vault("s", "V", strategy="mirror"), plan.Vault("s", "V", strategy="mirror", encrypt=False)
        self.assertEqual(trash.object_key(clear, "/a b/c.txt", None), "a b/c.txt")
        self.assertEqual(trash.object_key(sealed, "/x", "00000000-0000-0000-0000-000000000001"), "o/" + "0" * 25 + "4")
        self.assertEqual(trash.object_key(sealed, "/x", "ffffffff-ffff-ffff-ffff-ffffffffffff"), "o/" + "z" * 25 + "w")

    def test_what_the_stage_deletes_is_in_every_vault(self):
        for v in plan.others(0.02):
            if "/drift" in v.dirs or v.name in ("Tiers", "Two buckets", "Freed", "Rules"):
                chosen = list(trash.picks(v).values())
                self.assertEqual(len(chosen), len(set(chosen)))
                self.assertLessEqual(set(chosen), {f.path for f in v.files if f.size})


def request(op, bucket="b", key="f", **more) -> dict:
    return {"op": op, "bucket": bucket, "key": key, "method": "?", "who": "home", "status": 200, "bytes_in": 0, "bytes_out": 0, **more}


class Requests(unittest.TestCase):
    def test_only_what_moves_a_file_is_reported(self):
        quiet = [request("HeadObject"), request("ListObjects", key=""), request("GetObject", key=".vaulthalla/manifest"),
                 request("PutObject", bucket="another")]
        self.assertEqual(judge.unasked_transfers(quiet, {"b"}), [])
        for op in ("PutObject", "GetObject", "DeleteObject", "DeleteObjectVersion", "CopyObject", "CreateMultipartUpload", "RestoreObject"):
            with self.subTest(op):
                self.assertEqual(len(judge.unasked_transfers([*quiet, request(op)], {"b"})), 1)
        self.assertEqual(len(judge.unasked_transfers([request("DeleteObjects", key="", keys=["x", "y"])], {"b"})), 1)

    def test_index_writes_are_held_against_the_usual(self):
        usual = [request("PutObject", key=".vaulthalla/root"), request("GetObject", key=".vaulthalla/root")]
        self.assertEqual(judge.unasked_transfers(usual, {"b"}), [])
        self.assertEqual(judge.more_index_writes(usual, usual), [])
        self.assertEqual(judge.more_index_writes(usual, [*usual, usual[0], request("DeleteObject", key=".vaulthalla/x")]),
                         ["b: DeleteObject on the index 1 times, usually 0", "b: PutObject on the index 2 times, usually 1"])
        self.assertEqual(judge.more_index_writes(usual, [*usual, request("DeleteObject", key=".vaulthalla/seg/old")]), [])
        self.assertEqual(len(judge.more_index_writes(usual, [*usual, request("PutObject", key=".vaulthalla/seg/new")])), 1)

    def test_beside_a_control_only_the_difference_counts(self):
        both = [request("GetObject", key="a"), request("PutObject", key="o/random1", bucket="s")]
        after = [request("GetObject", key="a"), request("PutObject", key="o/random2", bucket="s")]
        self.assertEqual(judge.beyond_control(both, after), ([], []))
        extra, missing = judge.beyond_control(both, [*after, request("DeleteObject", key="a"), request("PutObject", key="o/3", bucket="s")])
        self.assertEqual((extra, missing), (["DeleteObject b/a", "PutObject s/o/…"], []))
        self.assertEqual(judge.beyond_control(both, after[1:]), ([], ["GetObject b/a"]))

    def test_the_tally_leaves_nothing_out(self):
        rows = [request("GetObject"), request("GetObject", key=".vaulthalla/x"), request("ListBuckets", bucket="", key="")]
        self.assertEqual(judge.tally(rows), {"-": {"ListBuckets": 1}, "b": {"GetObject": 1, "GetObject (index)": 1}})


class TheRest(unittest.TestCase):
    def test_database(self):
        self.assertEqual(judge.compare_database({"files": 3, "samples": 1}, {"files": 3, "samples": 9, "new": 1}, {"samples"}), [])
        self.assertEqual(judge.compare_database({"files": 3, "gone": 2}, {"files": 2}, set()),
                         ["table files: 3 rows, now 2", "table gone: gone (held 2 rows)"])

    def test_settings(self):
        was = {"roles": [{"name": "Rules", "role": "reader"}], "peers": []}
        self.assertEqual(judge.compare_settings(was, copy.deepcopy(was)), [])
        now = {"roles": [{"name": "Rules", "role": "editor"}], "peers": []}
        self.assertEqual(len(judge.compare_settings(was, now)), 2)
        self.assertEqual(len(judge.compare_settings(was, {"roles": "not readable: x", "peers": []})), 1)

    def test_rights_and_gateway(self):
        self.assertEqual(judge.compare_rights({"reader": {"read x": "errno 13"}}, {"reader": {"read x": "errno 13"}}), [])
        self.assertEqual(judge.compare_rights({"reader": {"read x": "errno 13"}}, {"reader": {"read x": "ab12"}}),
                         ["reader read x: was errno 13, is ab12"])
        was = {"gw": {"k": {"size": 1, "etag": "e", "status": 200, "sha256": "s"}}}
        self.assertEqual(judge.compare_gateway(was, copy.deepcopy(was)), [])
        self.assertIn("no longer listed", judge.compare_gateway(was, {"gw": {}})[0])
        self.assertIn("not served", judge.compare_gateway(was, {"gw": {"error": 404}})[0])
        self.assertIn("etag was e, is f", judge.compare_gateway(was, {"gw": {"k": {**was["gw"]["k"], "etag": "f"}}})[0])

    def test_a_role_that_allows_something_else_is_found(self):
        role = {"kind": "vault_role", "name": "reader", "rights": "files_permissions", "bits": "0001"}
        new = {"kind": "admin_role", "name": "admin", "rights": "gift_permissions", "bits": "0"}
        self.assertEqual(judge.compare_settings({"role_rights": [role]}, {"role_rights": [role]}), [])
        self.assertEqual(len(judge.compare_settings({"role_rights": [role]}, {"role_rights": [{**role, "bits": "0011"}]})), 2)
        self.assertEqual(len(judge.compare_settings({"role_rights": [role]}, {"role_rights": [role, new]})), 1)

    def test_a_migration_excuses_only_what_it_adds(self):
        allow = judge.by_design(["208_package_delivery.sql"])
        self.assertTrue(allow("table permission: 140 rows, now 142"))
        self.assertIsNone(allow("table permission: 142 rows, now 140"))
        self.assertIsNone(allow("table share_link: 140 rows, now 142"))

    def test_a_vault_of_the_type_sync_is_a_mirror_from_215_on(self):
        def rows(strategy):
            return {"strategies": [{"name": "a vault with a name that is quite long", "strategy": strategy,
                                    "max_remote_index_age_seconds": 86400}]}
        allow = judge.by_design(["215_shared_vaults.sql"])
        self.assertTrue(all(allow(x) for x in judge.compare_settings(rows("sync"), rows("mirror"))))
        for was, now in (("cache", "mirror"), ("sync", "cache"), ("mirror", "hybrid")):
            self.assertTrue([x for x in judge.compare_settings(rows(was), rows(now)) if not allow(x)], f"{was} to {now}")
        self.assertIsNone(judge.by_design([])(judge.compare_settings(rows("sync"), rows("mirror"))[0]))
        self.assertEqual(judge.broken_promises(["215_shared_vaults.sql"], lambda query: 0), [])
        self.assertEqual(len(judge.broken_promises(["215_shared_vaults.sql"], lambda query: 2)), 1)

    def test_commands_through_one_open_shell(self):
        me = pwd.getpwuid(os.getuid()).pw_name
        shell = machines.Shell([sys.executable, str(Path(machines.__file__).with_name("agent.py")), "shell"])
        ask = lambda *cmd, **kw: shell.run(list(cmd), **{"user": me, "env": {}, "stdin": None, "timeout": 20, **kw})   # noqa: E731
        try:
            cp = ask("sh", "-c", "cat; echo $WHAT $HOME; pwd; echo oops >&2; exit 3", stdin="Größe\n", env={"WHAT": "that"})
            self.assertEqual((cp.returncode, cp.stdout, cp.stderr),
                             (3, f"Größe\nthat {pwd.getpwnam(me).pw_dir}\n/\n", "oops\n"))
            self.assertEqual(ask("sh", "-c", "kill -9 $$").returncode, 137)
            self.assertEqual(ask("no such program").returncode, 127)
            self.assertEqual(ask("true", user="nobody of that name").returncode, 127)
            with self.assertRaises(subprocess.TimeoutExpired):
                ask("sleep", "5", timeout=0.2)
            begin = time.monotonic()   # side by side, each with its own answer
            with ThreadPoolExecutor(8) as pool:
                said = list(pool.map(lambda n: ask("sh", "-c", f"sleep 0.5; echo {n}").stdout, range(8)))
            self.assertEqual(said, [f"{n}\n" for n in range(8)])
            self.assertLess(time.monotonic() - begin, 3)
            with ThreadPoolExecutor(1) as pool:   # the server goes down under a command
                cut = pool.submit(ask, "sleep", "20")
                time.sleep(0.3)
                shell.proc.kill()
                self.assertEqual(cut.result(5).returncode, machines.Shell.GONE)
            self.assertIsNone(ask("true"))
        finally:
            shell.close()

    def test_a_file_with_content_nobody_wrote_is_found(self):
        may = {"v": {"/a": {"here", "there"}, "/gone": {"x"}}}
        for digest in ("here", "there"):
            self.assertEqual(judge.nobodys_content({"v": {"/a": {"kind": "f", "size": 3, "sha256": digest}}}, may), [])
        self.assertEqual(judge.nobodys_content({"v": {"/a": {"kind": "f", "size": 0, "sha256": "empty"}}}, may),
                         ["v/a: holds 0 bytes that nobody wrote"])
        self.assertEqual(judge.nobodys_content({"v": {"/a": {"kind": "f", "size": 3, "error": 5}}}, may),
                         ["v/a: can't be read (errno 5)"])

    def test_a_late_restore_that_loses_the_days_work_is_told(self):
        def top(digest, deleted=False):
            return [{"version": "1", "digest": digest, "deleted": deleted}]
        did = {"new": "/n", "changed": "/c", "deleted": "/d", "moved": "/m"}
        day = {"/n": {"sha256": "n"}, "/c": {"sha256": "c2"}}
        held = {"n": top("n"), "c": top("c2"), "d": top("", True)}
        ask = lambda files, now, layout="transparent": judge.after_a_late_restore(layout, did, day, files, held, now)
        old = {"/c": {"sha256": "c1"}, "/d": {"sha256": "d"}, "/m": {"sha256": "m"}}
        self.assertEqual(ask(old, held)[1], [])                                       # the bucket still has it
        self.assertEqual(ask({**old, "/n": {"sha256": "n"}, "/c": {"sha256": "c2"}}, {})[1], [])   # the server took it in
        told, lost = ask(old, {"n": top("", True), "c": top("c1"), "d": top("d")})
        self.assertEqual(lost, ["/n: deleted from the bucket, not on the server",
                                "/c: overwritten in the bucket, another content on the server"])
        self.assertEqual(told["the deleted file"], "in the bucket again, on the server")
        self.assertEqual(ask(old, held, "opaque_v1")[1], [])
        self.assertEqual(ask(old, {**held, "n": top("", True)}, "opaque_v1")[1],
                         [": 1 objects of the bucket are no longer current"])

    def test_only_the_drills_own_file_is_the_drills_doing(self):
        self.assertTrue(trouble.own_file("DeleteObject b/written offline.txt by others -> 204 (0 in, 0 out)"))
        self.assertTrue(trouble.own_file("table files_trashed: 3 rows, now 4"))
        self.assertTrue(trouble.own_file("table recovery_blob: 9 rows, now 10"))
        for finding in ("table files_trashed: 3 rows, now 5", "table files_trashed: 3 rows, now 2", "table files: 3 rows, now 4",
                        "DeleteObject b/other.txt by others -> 204 (0 in, 0 out)"):
            self.assertIsNone(trouble.own_file(finding))

    def test_a_change_is_explained_only_by_the_migration_that_makes_it(self):
        def etag(key, was, now):
            row = {"size": 1, "status": 200, "sha256": "x"}
            return judge.compare_gateway({"gw": {key: {**row, "etag": was}}}, {"gw": {key: {**row, "etag": now}}})[0]
        derived, indexed = etag("a b.txt", '"vh-meta-0a1"', '"vh-meta-0b2"'), etag("c", '"900150983cd2"', '"vh-meta-0b2"')
        new = judge.by_design(["206_s3_gateway_object_generation.sql"])
        self.assertTrue(new(derived) and new(indexed))
        self.assertIsNone(judge.by_design([])(derived))
        self.assertIsNone(new(etag("put/1.bin", '"900150983cd2"', '"vh-meta-0b2"')))    # what a PUT stated has to stay
        self.assertIsNone(new(etag("c", '"vh-meta-0b2"', '"900150983cd2"')))

    def test_disk(self):
        was = {"v/a": {"size": 1, "sha256": "1"}, "cache/x": {"size": 1, "sha256": "1"}}
        ours = lambda p: not p.startswith("cache")  # noqa: E731
        self.assertEqual(judge.compare_disk(was, {"v/a": was["v/a"], "v/new": {"size": 2}}, ours=ours), [])
        self.assertIn("gone from the disk", judge.compare_disk(was, {}, ours=ours)[0])
        self.assertIn("other bytes", judge.compare_disk(was, {"v/a": {"size": 1, "sha256": "2"}}, ours=ours)[0])


class Plans(unittest.TestCase):
    def test_the_pair_has_the_real_shape(self):
        vaults = plan.pair(1.0)
        home, public = ([v for v in vaults if v.server == s] for s in ("home", "public"))
        self.assertEqual([v.strategy for v in home].count(None), 17)
        self.assertEqual([v.policy for v in home if v.strategy is None].count("overwrite"), 1)
        archive = next(v for v in home if v.strategy)
        self.assertEqual((archive.strategy, archive.policy, archive.layout, archive.tier), ("mirror", "keep_local", "opaque_v1", "deep_archive"))
        self.assertEqual(sum(f.size > 5 * plan.MIB for f in archive.files), 52)
        self.assertEqual(sum(f.size for v in home for f in v.files) < 2 * sum(f.size for f in archive.files), True)
        self.assertEqual([(v.strategy, v.layout, v.publishes) for v in public if v.strategy], [("mirror", "transparent", True)] * 10)
        self.assertEqual(sum(v.mirrored for v in public), 9)
        self.assertEqual(sum(len(v.daily) for v in public), 8)
        entries = sum(len(rows) for rows in plan.expected([*home, *(v for v in public if v.mirrored)]).values())
        self.assertGreater(entries, 53_000)
        self.assertLess(entries, 57_000)

    def test_a_plan_is_the_same_every_time_and_has_no_path_twice(self):
        for make in (plan.pair, plan.others):
            a, b = make(0.02), make(0.02)
            self.assertEqual(plan.expected(a), plan.expected(b))
            for v in a:
                self.assertEqual(len({f.path for f in v.files}), len(v.files), v.key())

    def test_others_covers_every_combination(self):
        got = {(v.strategy, v.policy, v.layout) for v in plan.others(0.1) if "/drift" in v.dirs}
        self.assertEqual(got, {(s, p, layout) for s in plan.STRATEGIES for p in plan.POLICIES for layout in ("opaque_v1", "transparent")})

    def test_after_changes_on_both_sides_the_side_that_changed_is_followed(self):
        def holds(policy: str, clear: bool = True) -> dict[str, str]:
            v = next(v for v in plan.others(0.1) if (v.strategy, v.policy, v.layout == "transparent") == ("sync", policy, clear))
            for side in ("local", "both"):   # as drift_here does
                v.write(f"/drift/{side} 0.txt", 500, f"{v.name}:{side}:0:here1")
            v.remove("/drift/gone here 0.txt")
            features.follow(v)
            may = features.drift_contents(v, v)
            self.assertEqual([f.path for f in v.files if f.path in may and f.sha256 not in may[f.path]], [])
            return {f.path[7:-6]: f.seed.rsplit(":", 1)[1] for f in v.files if f.path.startswith("/drift/") and "0.txt" in f.path}
        followed = {"same": "0", "local": "here1", "remote": "there1", "both": "there1", "new there": "there1"}
        self.assertEqual(holds("keep_newest"), followed)
        self.assertEqual(holds("keep_remote"), followed)
        self.assertEqual(holds("ask"), {**followed, "both": "here1"})
        self.assertEqual(holds("keep_local"), {**followed, "remote": "0", "both": "here1", "gone there": "0"})
        self.assertEqual(holds("ask", clear=False), {"same": "0", "local": "here1", "remote": "0", "both": "here1",
                                                     "gone there": "0"})

    def test_only_what_both_sides_changed_is_a_conflict(self):
        got = features.drift_conflicts([v for v in plan.others(0.1) if v.strategy == "mirror"])
        self.assertEqual(sorted(got), sorted((f"mirror {p} plain", f"/drift/both {k}.txt", how) for k in range(2) for p, how in (
            ("keep local", "kept_local"), ("keep remote", "kept_remote"), ("keep newest", "kept_remote"), ("ask", "unresolved"))))

    def test_the_plan_follows_changes(self):
        v = plan.Vault("s", "v", [plan.File("/a/x", 1, "1"), plan.File("/a/y", 1, "2"), plan.File("/ab", 1, "3")], ["/a"])
        v.move("/a", "/b")
        v.write("/b/x", 2, "4")
        v.remove("/b/y")
        self.assertEqual(sorted(f.path for f in v.files), ["/ab", "/b/x"])
        self.assertEqual((v.dirs, v.file("/b/x").size), (["/b"], 2))


class TheProvider(unittest.TestCase):
    def setUp(self):
        self.p = Provider("127.0.0.1", 0)
        self.p.__enter__()
        self.addCleanup(self.p.__exit__, None, None, None)
        self.p.hosts["127.0.0.1"] = "home"
        self.p.create_bucket("b", "Enabled")
        self.url = f"http://127.0.0.1:{self.p.httpd.server_address[1]}/b/"

    def ask(self, method: str, key: str = "", body: bytes | None = None, **headers) -> int:
        req = urllib.request.Request(self.url + key, data=body, method=method, headers={k.replace("_", "-"): v for k, v in headers.items()})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                r.read()
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_the_log_says_who_did_what_to_which_object(self):
        self.assertEqual(self.ask("PUT", "k", b"hello"), 200)
        mark = self.p.mark()
        self.ask("GET", "k")
        self.ask("DELETE", "k")
        self.assertEqual([(r["who"], r["op"], r["key"], r["bytes_out"]) for r in self.p.since(mark)],
                         [("home", "GetObject", "k", 5), ("home", "DeleteObject", "k", 0)])
        self.assertEqual([v["deleted"] for v in self.p.inventory()["b"]["k"]], [True, False])

    def test_archived_objects_have_to_be_restored_first(self):
        self.ask("PUT", "k", b"hello", x_amz_storage_class="DEEP_ARCHIVE")
        self.assertEqual(self.ask("GET", "k"), 403)
        self.assertEqual(self.ask("HEAD", "k"), 200)
        self.assertEqual(self.ask("POST", "k?restore", b"<RestoreRequest/>"), 202)
        self.assertEqual(self.ask("GET", "k"), 200)

    def test_an_outage_gives_no_answer_and_ends(self):
        self.p.down.add("b")
        with self.assertRaises((http.client.HTTPException, urllib.error.URLError, OSError)):
            self.ask("GET", "k")
        self.p.down.clear()
        self.assertEqual(self.ask("GET", "k"), 404)

    def test_a_state_put_away_comes_back_whole(self):
        self.ask("PUT", "k", b"hello")
        before = self.p.inventory()
        with tempfile.TemporaryDirectory() as d:
            self.p.save(Path(d) / "s")
            self.ask("PUT", "k", b"changed")
            self.ask("DELETE", "k")
            self.assertTrue(judge.compare_objects(before, self.p.inventory()))
            self.p.load(Path(d) / "s")
        self.assertEqual(judge.compare_objects(before, self.p.inventory()), [])

    def test_operations_have_their_names(self):
        for method, key, query, copied, name in (
                ("GET", "", ["list-type"], False, "ListObjects"), ("GET", "", ["versions"], False, "ListObjectVersions"),
                ("POST", "", ["delete"], False, "DeleteObjects"), ("PUT", "k", [], True, "CopyObject"),
                ("PUT", "k", ["partNumber", "uploadId"], False, "UploadPart"), ("POST", "k", ["uploads"], False, "CreateMultipartUpload"),
                ("DELETE", "k", ["versionId"], False, "DeleteObjectVersion"), ("DELETE", "k", ["uploadId"], False, "AbortMultipartUpload")):
            self.assertEqual(operation(method, key, query, copied), name)

    def test_a_slow_line_lets_the_first_through(self):
        p = Provider("127.0.0.1", 0)
        try:
            p.pace(2, 0.2)
            took = []
            for _ in range(3):
                begin = time.monotonic()
                p.take_time()
                took.append(time.monotonic() - begin)
            self.assertEqual([t > 0.15 for t in took], [False, False, True])
            self.assertEqual(p.paced(), 3)
            p.pace(None)
            begin = time.monotonic()
            p.take_time()
            self.assertLess(time.monotonic() - begin, 0.15)
        finally:
            p.httpd.server_close()


class InTheMiddleOfASync(unittest.TestCase):
    @staticmethod
    def held(body: str, version: str = "1", deleted: bool = False) -> list[dict]:
        return [{"version": version, "size": len(body), "digest": body, "deleted": deleted, "etag": body, "class": None}]

    def test_a_file_that_did_not_reach_its_bucket_is_named(self):
        f = plan.File("/a", 3, "x")
        there = {"clear": {"a": [{**self.held("abc")[0], "digest": f.sha256}], "b": self.held("abc")},
                 "sealed": {"o/1": self.held("ab"), "o/2": self.held("abcd"), "o/3": self.held("abcd", deleted=True)}}
        ask = [("clear", "a", f), ("clear", "b", f), ("sealed", "o/1", f), ("sealed", "o/2", f), ("sealed", "o/3", f), ("none", "x", f)]
        self.assertEqual([x.split(": ")[0] for x in busy.not_in_the_bucket(ask, there, {"clear"})],
                         ["clear/b", "sealed/o/1", "sealed/o/3", "none/x"])

    def test_only_the_deleted_file_may_be_gone(self):
        was = {"clear": {k: self.held(k) for k in "ab"}, "sealed": {f"o/{k}": self.held(k) for k in "abc"}}
        rule = {"clear": "a", "sealed": False}
        now = {"clear": {"b": self.held("b")}, "sealed": {k: x for k, x in was["sealed"].items() if k != "o/a"}}
        self.assertEqual(busy.lost_objects(was, now, rule), [])
        self.assertEqual(len(busy.lost_objects(was, {**now, "clear": {}}, rule)), 1)
        self.assertEqual(len(busy.lost_objects(was, {**now, "sealed": {"o/c": self.held("c")}}, rule)), 2)
        self.assertEqual(len(busy.lost_objects(was, {**now, "sealed": {**was["sealed"], "o/a": self.held("z", "2")}}, rule)), 2)

    def test_which_mirrors_send_what_is_new(self):
        def sends(strategy: str, policy: str, *new: str) -> bool:
            return trouble.sends_new_files(plan.Vault("s", "v", strategy=strategy, policy=policy), list(new))
        self.assertTrue(sends("cache", "ask") and sends("mirror", "keep_local") and sends("mirror", "ask", "211_hybrid.sql"))
        self.assertFalse(sends("mirror", "ask", "209_trash_keeps.sql"))


class WhatMigrationsPromise(unittest.TestCase):
    def test_only_new_migrations_are_asked_and_a_broken_one_is_named(self):
        asked = []

        def count(query: str) -> int:
            asked.append(query)
            return 2 if "users" in query else 0
        self.assertEqual(judge.broken_promises(["209_trash_keeps.sql", "213_setup_guide.sql"], count), [])
        self.assertEqual(len(asked), 1)
        self.assertEqual([x[:6] for x in judge.broken_promises(["210_replaced_files.sql"], count)], ["210: 2"])

    def test_the_new_name_of_a_setting_explains_no_other_change(self):
        was = {"policies": [{"name": "a", "policy": "keep_newest"}, {"name": "b", "policy": "keep_local"}]}
        now = {"policies": [{"name": "a", "policy": "auto"}, {"name": "b", "policy": "auto"}]}
        found = judge.compare_settings(was, now)
        self.assertEqual([x for x in found if not judge.by_design(["211_bucket_vaults.sql"])(x)],
                         [x for x in found if "keep_local" in x])
        self.assertEqual(sum("keep_local" in x for x in found), 1)
        self.assertFalse(any(judge.by_design(["210_replaced_files.sql"])(x) for x in found))


class BesideTheControl(unittest.TestCase):
    def test_only_what_the_rule_changed_is_explained(self):
        more, less = judge.since_211([v for v in plan.others(0.1) if "/drift" in v.dirs])
        for finding in ("PutObject vhh-sync-keep-remote-plain/drift/local 0.txt", "PutObject vhh-sync-keep-remote-sealed/o/…",
                        "GetObject vhh-mirror-keep-local-plain/drift/new there 0.txt"):
            self.assertTrue(more(finding), finding)
            self.assertFalse(less(finding), finding)
        for finding in ("GetObject vhh-cache-keep-remote-plain/drift/local 0.txt", "GetObject vhh-cache-keep-remote-sealed/o/abc",
                        "DeleteObject vhh-mirror-keep-local-plain/drift/new there 0.txt",
                        "PutObject vhh-cache-ask-plain/drift/gone there 0.txt"):
            self.assertTrue(less(finding), finding)
            self.assertFalse(more(finding), finding)
        for finding in ("DeleteObject vhh-sync-ask-plain/drift/local 0.txt", "PutObject vhh-sync-ask-sealed/o/…",
                        "DeleteObject vhh-sync-keep-remote-sealed/o/abc", "PutObject vhh-mirror-keep-local-plain/drift/gone there 0.txt",
                        "GetObject vhh-freed/o/abc", "PutObject vhh-sync-keep-remote-plain/oak-00001.txt"):
            self.assertFalse(more(finding) or less(finding), finding)

    def test_a_round_that_did_nothing_is_named(self):
        rows = [{"vault": "home/Archive", "status": "stalled", "stall": "remote index is stale", "error": None},
                {"vault": "home/Site", "status": "success", "stall": None, "error": None},
                {"vault": "home/Other", "status": "error", "stall": None, "error": None}]
        self.assertEqual(world.unfinished(rows), ["home/Archive: stalled: remote index is stale",
                                                  "home/Other: error: no reason given"])

    def test_a_vault_the_old_release_leaves_closed_is_read_from_its_log(self):
        line = ("[error] [storage] [StorageManager] Skipping vault mirror keep newest plain (ID: 23) after engine initialization "
                "failed: Unknown conflict policy: auto\n[info] [vaulthalla] Starting runtime...")
        self.assertEqual(trouble.SKIPPED.findall(line), [("mirror keep newest plain", "Unknown conflict policy: auto")])


class ADayUnderAPolicy(unittest.TestCase):
    def test_what_keep_remote_undid_is_not_expected_back(self):
        day = {p: {"kind": "f", "size": 3333, "sha256": p} for p in ("/new", "/changed", "/other")}
        did = {"new": "/new", "changed": "/changed"}
        same = {p: dict(x) for p, x in day.items()}
        self.assertEqual(judge.undone_by_policy(same, day, did), set())
        self.assertEqual(same, day)
        seen = {"/changed": {"kind": "f", "size": 5, "sha256": "before"}, "/other": {"sha256": "damaged"}}
        self.assertEqual(judge.undone_by_policy(day, seen, did), {"changed", "new"})
        self.assertEqual(day["/changed"], {"kind": "f", "size": 5, "sha256": "before"})
        self.assertEqual((sorted(day), day["/other"]["sha256"]), (["/changed", "/other"], "/other"))


class TheAgent(unittest.TestCase):
    def test_what_it_writes_is_what_the_plan_says_it_reads(self):
        v = plan.Vault("s", "v", [*plan.odd_names(), plan.File("/big.bin", 3 * plan.MIB + 7, "big")], ["/empty folder"])
        with tempfile.TemporaryDirectory() as d:
            # A disk that folds letters or normal forms (a Mac's) can't hold these names side by side.
            Path(d, "a").touch()
            if Path(d, "A").exists():
                v.files = [f for f in v.files if f.path not in ("/odd names/upper.txt", "/odd names/Café composed.txt")]
            os.unlink(Path(d, "a"))
            links = [f.to_task() for f in v.files if f.link is not None]
            self.assertEqual(agent.write(d, [f.to_task() for f in v.files if f.link is None], v.dirs)["failed"], [])
            self.assertEqual(agent.write(d, links)["failed"], [])
            seen = agent.scan(d)
            self.assertEqual(judge.against_plan(plan.expected([v]), {"s/v": seen}), [])
            self.assertEqual(seen["/odd names/script.sh"]["mode"], 0o755)
            with open(Path(d, "big.bin"), "r+b") as f:
                f.seek(2_000_000)
                f.write(b"!")
            self.assertEqual(len(judge.against_plan(plan.expected([v]), {"s/v": agent.scan(d)})), 1)
            self.assertNotIn("sha256", agent.scan(d, skip=["/big.bin"])["/big.bin"])


if __name__ == "__main__":
    unittest.main()

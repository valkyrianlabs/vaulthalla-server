"""The upgrade rehearsal: real servers running a released package, full of generated files, upgraded with apt to the next
build, and a proof that nothing was lost, changed, transferred or deleted that shouldn't have been.

    sudo tools/harness/vhh.sh drill upgrade --from 1.43.0 --build <folder with the candidate's .deb files> [--scale 1]

Two worlds (vhh/upgrade/plan.py). `pair`: a home server and a public server, linked, the public one's vaults published to
buckets and mirrored home. `others`: one server with every sync strategy × conflict policy × layout and the features people
turn on. A world is seeded once on the released version, put away, and every stage starts from those same bytes.

What a stage compares comes from outside the servers: the plan that generated the files, the mount and the gateway read
as a program reads them, the provider's own request log and objects, the disk, the database. See .claude/context/testing.md,
"Upgrade rehearsal", for the stages, the packages it needs and what it can't show.
"""
from __future__ import annotations

import json
import os
import pickle
import shutil
import signal
import sys
import threading
import time
import traceback
import uuid
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from vhh.drill import Report
from vhh.upgrade import busy, features, full, judge, plan, record, trash, trouble, world
from vhh.upgrade.bucket import DELETES, Provider
from vhh.upgrade.machines import Lab, MachineError, Server, base_image, deb_field
from vhh.upgrade.world import World

PACKAGES = Path("/var/cache/vhh-upgrade/packages")   # <version>/*.deb and common/*.deb (what vaulthalla depends on)
PAIR_STAGES = ("home-first", "public-first", "home-back")
OTHERS_STAGES = ("others", "trash", "busy", "full-disk", "interrupted", "way-back", "late-restore", "restored", "faults")
STAGES = PAIR_STAGES + OTHERS_STAGES


class Rehearsal:
    def __init__(self, *, old: Path, common: Path, new: Path, scale: float, work: Path, run: str, keep_worlds: Path | None):
        self.old, self.common, self.new = old, common, new
        self.scale, self.work, self.run = scale, work, run
        self.worlds = keep_worlds or work / "worlds"
        self.report = Report()
        self.facts: dict = {}
        self.stage = ""
        self.lab: Lab | None = None
        self.provider: Provider | None = None
        self.old_version, self.new_version = (self._vaulthalla(d) for d in (old, new))

    @staticmethod
    def _vaulthalla(folder: Path) -> str:
        found = [d for d in folder.glob("*.deb") if deb_field(d, "Package") == "vaulthalla"]
        if len(found) != 1:
            raise MachineError(f"{folder}: expected one vaulthalla package, found {len(found)}")
        return deb_field(found[0], "Version")

    @property
    def new_packages(self) -> list[Path]:
        return [self.common, self.new]

    # ------------------------------------------------------------------------------------------ reporting
    def say(self, text: str) -> None:
        print(text, flush=True)

    def fact(self, name: str, value) -> None:
        self.facts.setdefault(self.stage, {})[name] = value

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        return self.report.check(f"{self.stage}: {name}", ok, detail)

    def same(self, name: str, findings: list[str], *, allow=lambda finding: None) -> bool:
        """A comparison: passes when nothing differs. `allow` returns why a difference is expected; those are reported as
        explained, with the reason, and never silently dropped."""
        explained = Counter()
        rest = []
        for f in findings:
            why = allow(f)
            if why:
                explained[why] += 1
            else:
                rest.append(f)
        if explained:
            self.fact(f"explained: {name}", dict(explained))
        if rest:
            self.fact(f"differences: {name}", rest[:200])
        detail = f"{len(rest)} differences: " + "; ".join(rest[:6])
        return self.check(name, not rest, detail)

    @contextmanager
    def timed(self, name: str):
        begin = time.monotonic()
        yield
        self.fact(f"seconds: {name}", round(time.monotonic() - begin, 1))

    # ------------------------------------------------------------------------------------------ worlds
    def open_lab(self, which: str) -> None:
        self.close_lab()
        kept = self.worlds / which / "world.pickle"
        subnet = world.frozen_subnet(kept.parent) if kept.exists() else None
        prefer = 64 + zlib.crc32(f"{which} {self.scale:g} {self.old_version}".encode()) % 180
        self.lab = Lab(f"{self.run}-{which}", self.work / which, subnet, prefer)
        self.lab.open()
        self.provider = Provider(self.lab.gateway)
        self.provider.__enter__()

    def close_lab(self) -> None:
        if self.provider is not None:
            self.provider.__exit__(None, None, None)
            self.provider = None
        if self.lab is not None:
            for left in self.lab.close():
                self.say(f"  left behind: {left}")
            shutil.rmtree(self.lab.work, ignore_errors=True)
            self.lab = None

    def frozen(self, which: str) -> Path:
        return self.worlds / which

    def seed(self, which: str) -> None:
        """The world on the released version, quiet, put away. Skipped when a kept one exists for this release and scale."""
        where = self.frozen(which)
        self.stage = f"seed {which}"
        if (where / "world.pickle").exists():
            told = json.loads((where / "about.json").read_text())
            if told != self.about():
                raise MachineError(f"{where} holds a world of {told}; this run needs {self.about()}")
            self.say(f"== {self.stage}: using the kept one")
            return
        self.say(f"== {self.stage} on {self.old_version}")
        begin = time.monotonic()
        self.open_lab(which)
        vaults = plan.pair(self.scale) if which == "pair" else plan.others(min(self.scale, 1.0))
        self.fact("plan", plan.summary(vaults))
        w = World(self.lab, self.provider, vaults)
        names = sorted({v.server for v in vaults})
        for n, name in enumerate(names):
            w.servers[name] = self.lab.server(name, 11 + n)
            self.provider.hosts[w.servers[name].address] = name
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda s: world.install(s, [self.common, self.old]), w.servers.values()))
            list(pool.map(lambda n: world.make_vaults(w, n, say=self.say), names))
        for n in names:
            world.settle(w, n)
            world.choose_policies(w, n)
            world.settle(w, n)
        if which == "pair":
            world.link_servers(w, "home", "public")
            world.mirror_home(w, "home", "public", timeout=3600)
            features.enroll_kit(w, next(v for v in w.of("home") if v.strategy))
        else:
            features.set_up(w, "others", say=self.say)
        self.fact("requests", judge.tally(self.provider.since(0)))
        w.things["off_seconds"] = world.freeze(w, where)
        (where / "about.json").write_text(json.dumps(self.about()))
        self.fact("seconds", round(time.monotonic() - begin))

    def about(self) -> dict:
        return {"version": self.old_version, "scale": self.scale, "plan": plan.SHAPE}

    def thaw(self, which: str) -> World:
        if self.lab is None or not self.lab.run.endswith("-" + which):
            self.open_lab(which)
        w = world.thaw(self.lab, self.provider, self.frozen(which))
        for s in w.servers.values():
            if self.old_version not in s.version():
                raise MachineError(f"{s.name} runs {s.version()}, not {self.old_version}")
        return w

    # ------------------------------------------------------------------------------------------ steps every stage uses
    def expected(self, w: World, server: str) -> dict:
        """What the plan says this server holds, its copies of the other's vaults included."""
        want = plan.expected([v for v in w.vaults if v.server == server])
        for key in w.ids:
            if key not in want and key.startswith(server + "/"):
                source = next((v for v in w.vaults if v.mirrored and v.name == key.split("/", 1)[1]), None)
                if source is not None:
                    want[key] = plan.expected([source])[source.key()]
        return want

    def unread(self, w: World) -> dict[str, list[str]]:
        """Files whose content isn't read in a comparison, because reading would fetch them: they are in the bucket only."""
        out: dict[str, list[str]] = {}
        for what in ("freed", "archived"):
            for key, paths in w.things.get(what, {}).items():
                out.setdefault(key, []).extend(paths)
        for key in w.things.get("limited", ()):
            out[key] = [f.path for f in w.plan(key).files]
        return out

    def take(self, w: World, server: str, what: str) -> dict:
        with self.timed(f"reading {server} {what}"):
            got = record.take(w, server, skip=self.unread(w))
        self.fact(f"read {server} {what}", {"files": sum(len(v) for v in got["files"].values()),
                                            "rows": sum(got["database"].values()), "on disk": len(got["disk"]),
                                            "gateway": sum(len(v) for v in got["gateway"].values())})
        unread = [k for k, v in got["settings"].items() if isinstance(v, str)]
        if unread and self.new_version in w.servers[server].version():   # two failures would compare as equal
            self.check(f"{server} {what}: every setting could be read", False, str({k: got["settings"][k] for k in unread}))
        return got

    def compare(self, w: World, server: str, before: dict, after: dict, when: str, *,
                allow=lambda finding: None, closed: frozenset[str] = frozenset()) -> None:
        """Everything about one server against what it was, and against the plan. `closed`: vaults this release doesn't open."""
        def seen(files: dict) -> dict:
            return {k: x for k, x in files.items() if k not in closed}
        by_design = judge.by_design(trouble.new_migrations(self))

        def explained(finding: str) -> str | None:
            return allow(finding) or by_design(finding)
        self.same(f"{server} {when}: every file, folder and link is there with its content, size, time, mode and owner",
                  judge.compare_files(seen(before["files"]), seen(after["files"]), unread=self.unread(w)))
        self.same(f"{server} {when}: the files hold what the plan put there",
                  judge.against_plan(seen(self.expected(w, server)), after["files"], unread=self.unread(w)))
        self.same(f"{server} {when}: the database holds as many rows of everything",
                  judge.compare_database(before["database"], after["database"], record.RESTLESS), allow=explained)
        self.same(f"{server} {when}: vaults, limits, roles, buckets and devices are set as they were",
                  judge.compare_settings(before["settings"], after["settings"]), allow=explained)
        if before["rights"]:
            self.same(f"{server} {when}: every account may do exactly what it could",
                      judge.compare_rights(before["rights"], after["rights"]))
        if before["gateway"]:
            self.same(f"{server} {when}: the S3 gateway lists and serves the same objects",
                      judge.compare_gateway(before["gateway"], after["gateway"]), allow=explained)
        self.same(f"{server} {when}: no stored file is gone from the disk or holds other bytes",
                  judge.compare_disk(before["disk"], after["disk"], ours=self.stored))

    @staticmethod
    def stored(path: str) -> bool:
        """A stored body of a vault's file, a snapshot, a version or a sealed key; not a cache or a scratch file."""
        return not any(part in path for part in ("/thumb", "thumbnails", ".cache", "/cache/", "web/", "/tmp", ".upload-staging",
                                           ".fuse-working"))

    def upgrade(self, w: World, server: str, folder: Path | None = None) -> dict:
        s = w.servers[server]
        got = world.upgrade(s, folder or self.new)
        got["down_seconds"] = down_seconds(s)
        self.fact(f"upgrade {server}", got)
        self.check(f"{server}: apt upgrade installs {self.new_version} and ends well",
                   got["exit"] == 0 and self.new_version in got["to"], f"{got}")
        ready = s.wait_ready()
        self.fact(f"answers after upgrade {server}", round(ready, 1))
        unit = s.unit()
        self.check(f"{server}: the service runs and has not restarted by itself",
                   unit.get("ActiveState") == "active" and unit.get("NRestarts") == "0", f"{unit}")
        if folder is None:
            self.same(f"{server}: the new migrations leave a server in use as they say", judge.broken_promises(
                trouble.new_migrations(self), lambda query: int(s.sql(query))))
        return got

    def quiet_rounds(self, w: World, server: str, rounds: int = 2) -> list[dict]:
        """A restart and some sync rounds with nobody changing anything: every request that causes. To be done before a
        server is read: a restart alone moves some files' times by a second (the mount shows when a write began, the
        database when it was committed), which would look like the upgrade's doing."""
        mark = self.provider.mark()
        w.servers[server].restart()
        for _ in range(rounds):
            world.sync_all(w, server)
        return self.provider.since(mark)

    @contextmanager
    def lab_ignores_errors(self):
        """Around a power cut: the commands that were running in the server end in every possible way."""
        hook, threading.excepthook = threading.excepthook, lambda args: None
        try:
            yield
        finally:
            threading.excepthook = hook

    def kept_buckets(self, server: str) -> dict:
        """The buckets as they were when the world was put away (for a restore of the server from the same moment)."""
        with open(self.frozen(server) / "buckets.pickle", "rb") as f:   # the drill's own file
            return pickle.load(f)

    def publishing(self, w: World) -> set[str]:
        return {v.bucket for v in w.vaults if v.publishes and v.bucket}

    # ------------------------------------------------------------------------------------------ the linked pair
    def pair(self, first: str, second: str) -> None:
        """One order of upgrading: both servers read on the old release, `first` upgraded, a spell with mixed versions,
        `second` upgraded, both read again; then the servers are used."""
        self.stage = f"{first}-first"
        self.say(f"== {self.stage}: {first}, then {second}")
        w = self.thaw("pair")
        world.wait("the link", lambda: world.linked(w), 180)
        world.wait("the copies", lambda: world.mirrors_level(w), 300)
        usual = {n: self.quiet_rounds(w, n) for n in w.servers}
        before = {n: self.take(w, n, "before") for n in w.servers}
        for n in w.servers:
            self.same(f"{n} before the upgrade: the files hold what the plan put there",
                      judge.against_plan(self.expected(w, n), before[n]["files"]))
        world.wait("the link", lambda: world.linked(w), 180)
        trouble.back_up(self, w.servers[first])   # as an administrator would; how long it takes and how large it is
        world.sync_all(w, first)   # the backup restarted it, and each start writes the index objects once: not the upgrade's
        world.wait("the link", lambda: world.linked(w), 180)
        self.fact("requests of a restart and two sync rounds on the old release",
                  {n: judge.tally(r) for n, r in usual.items()})
        self.same("on the old release a restart and two rounds move nothing",
                  judge.unasked_transfers([r for rows in usual.values() for r in rows], self.publishing(w)))
        objects = self.provider.inventory()

        mark = self.provider.mark()
        self.upgrade(w, first)
        self.after_upgrade(w, first, before[first], objects, mark, "alone upgraded", usual[first])
        world.wait("the link between the two versions", lambda: world.linked(w), 300)
        self.check("the servers are linked while their versions differ", world.linked(w))
        self.use_pair(w, 1, "with mixed versions")

        objects = self.provider.inventory()
        usual[second] = self.quiet_rounds(w, second)   # and what was written today is recorded as a restart leaves it
        before[second] = self.take(w, second, "before its upgrade")
        mark = self.provider.mark()
        self.upgrade(w, second)
        self.after_upgrade(w, second, before[second], objects, mark, "upgraded too", usual[second])
        world.wait("the link", lambda: world.linked(w), 300)
        self.check("the servers are linked again", world.linked(w))
        self.use_pair(w, 2, "with both upgraded")
        for n in w.servers:
            after = self.take(w, n, "at the end")
            self.same(f"{n} at the end: the files hold what the plan put there, today's changes included",
                      judge.against_plan(self.expected(w, n), after["files"]))
        self.recover_archive(w)

    def after_upgrade(self, w: World, server: str, before: dict, objects: dict, mark: int, when: str,
                      usual: list[dict]) -> None:
        world.sync_all(w, server)
        world.sync_all(w, server)
        requests = self.provider.since(mark)
        self.fact(f"requests from the upgrade of {server} to the end of two sync rounds", judge.tally(requests))
        self.same(f"{server} {when}: no upload, download or deletion in the buckets of its published vaults",
                  judge.unasked_transfers(requests, self.publishing(w)))
        self.same(f"{server} {when}: the index objects are written no more often than by any restart",
                  judge.more_index_writes(usual, requests))
        self.same(f"{server} {when}: every object in the buckets is there, the same version",
                  judge.compare_objects(objects, self.provider.inventory(), bookkeeping=False))
        self.compare(w, server, before, self.take(w, server, when), when)

    def use_pair(self, w: World, day: int, when: str) -> None:
        """A day of normal use on both servers, checked in the buckets and in the copies at home."""
        site = next(v for v in w.of("public") if v.daily)
        news = next(v for v in w.of("public") if v.mirrored and v is not site)
        local, archive = next(v for v in w.of("home") if v.strategy is None), next(v for v in w.of("home") if v.strategy)
        conflicts = {n: features.conflicts(w, n) for n in w.servers}
        for s in w.servers.values():
            if self.new_version in s.version():
                world.last_upload(s, world.QUIET_DAYS)   # some days on which nobody added anything came before this one
        mark, gone = self.provider.mark(), {}
        for n, path in enumerate(site.daily):
            features.write(w, site, path, 950 + n * 37 + day, f"feed-{n}:day-{day}")
        for v in (news, local, archive):
            features.write(w, v, f"/new on day {day}.txt", 1234 + day, f"{v.name}:new:{day}")
            victim, moved, changed = [f.path for f in v.files if f.link is None and f.size and "odd names" not in f.path][
                day * 3:day * 3 + 3]
            gone[v.key()] = v.file(victim)
            features.forget(w, v, victim)
            features.change(w, v, {"do": "move", "path": moved, "to": moved + ".moved"})
            v.move(moved, moved + ".moved")
            features.write(w, v, changed, 4321, f"{v.name}:changed:{day}")
        ended = [e for n in w.servers for e in world.sync_all(w, n)]
        self.same(f"{when}: every bucket got its sync round", world.unfinished(ended))
        world.wait("the copies at home", lambda: world.mirrors_level(w), 300, 1.0)
        requests = self.provider.since(mark)
        self.fact(f"requests of a day's changes {when}", judge.tally(requests))
        self.fact(f"new conflict records {when}", {n: features.conflicts(w, n) - conflicts[n] for n in w.servers})
        trash.deleted_on_the_public_server(self, w, news, gone[news.key()], when)
        self.same(f"{when}: the buckets hold exactly the files of the public server's vaults",
                  self.published(w, [site, news]))
        home = record.files(w, "home", keys=[f"home/{v.name}" for v in (site, news)] + [local.key(), archive.key()])
        want = self.expected(w, "home")
        self.same(f"{when}: today's changes are in the copies at home and in home's own vaults",
                  judge.against_plan({k: want[k] for k in home}, home))

    def published(self, w: World, vaults) -> list[str]:
        """A transparent bucket against the plan, object by object."""
        out = []
        held = self.provider.inventory()
        for v in vaults:
            objects = {k: s[0] for k, s in held[v.bucket].items() if not s[0]["deleted"] and not k.startswith(".vaulthalla/")
                       and not k.endswith("/")}
            files = {f.path.lstrip("/"): f for f in v.files if f.link is None}
            out += [f"{v.bucket}/{k}: missing" for k in files.keys() - objects.keys()]
            out += [f"{v.bucket}/{k}: not a file of the vault" for k in objects.keys() - files.keys()]
            out += [f"{v.bucket}/{k}: other content" for k in files.keys() & objects.keys()
                    if objects[k]["digest"] != files[k].sha256]
        return out

    def recover_archive(self, w: World) -> None:
        """The home server's encrypted archive rebuilt on an empty server from its bucket and a recovery kit alone."""
        archive = next(v for v in w.of("home") if v.strategy)
        with self.timed("recovering the archive from its bucket"):
            features.recover(w, archive, self.new_packages, self)

    # ------------------------------------------------------------------------------------------ everything else
    def others(self) -> None:
        """The combinations: the same world upgraded and, as a control, left on the old release, with the same changes
        made on both sides while the daemon was off and the same sync rounds. What only the upgraded one did stands out."""
        self.stage = "others"
        self.say("== others: every strategy, policy and layout, beside a control on the old release")
        runs = {}
        for branch in ("control", "upgraded"):
            w = self.thaw("others")
            s = w.servers["others"]
            before = self.take(w, "others", f"before ({branch})")
            if branch == "upgraded":
                self.same("before the upgrade: the files hold what the plan put there",
                          judge.against_plan(self.expected(w, "others"), before["files"], unread=self.unread(w)))
            objects = self.provider.inventory()
            mark = self.provider.mark()
            if branch == "upgraded":
                self.upgrade(w, "others")
            else:
                s.restart()
            for _ in range(2):
                world.sync_all(w, "others")
            quiet = self.provider.since(mark)
            self.fact(f"requests of two quiet rounds ({branch})", judge.tally(quiet))
            self.fact(f"index objects deleted in them ({branch})", [
                f"{q['bucket']}/{q['key']}" for q in quiet if q["op"] in DELETES and (q.get("key") or "").startswith(".vaulthalla/")])
            after = self.take(w, "others", f"after two quiet rounds ({branch})")
            if branch == "upgraded":
                self.same("quiet: no upload, download or deletion in the buckets of published vaults",
                          judge.unasked_transfers(quiet, self.publishing(w)))
                self.same("quiet: the index objects are written no more often than by any restart",
                          judge.more_index_writes(runs["control"]["quiet"], quiet))
                self.same("quiet: every object in every bucket is there, the same version",
                          judge.compare_objects(objects, self.provider.inventory(), bookkeeping=False))
                self.compare(w, "others", before, after, "after the upgrade")
            # Now the changes nobody was there to see.
            combos = [v for v in w.vaults if "/drift" in v.dirs]
            features.drift_here(w, combos)
            s.run("systemctl", "stop", "vaulthalla.service", timeout=180)
            features.drift_there(w, combos)
            mark = self.provider.mark()
            s.run("systemctl", "start", "vaulthalla.service", timeout=180)
            s.wait_ready()
            world.relist(w, "others", combos)
            for _ in range(3):
                world.sync_all(w, "others")
            if branch == "upgraded":
                self.kept_for_a_day(w, combos)
            if world.keeps_trash(s):   # an older release deletes at once what now waits: let its time pass
                held, gone = self.provider.inventory(), [f"drift/gone here {n}.txt" for n in range(2)]
                self.same(f"what was deleted waits in its clear bucket ({branch})", [
                    f"{v.bucket}/{k}: gone" for v in combos if v.layout == "transparent" for k in gone
                    if held[v.bucket].get(k, [{"deleted": True}])[0]["deleted"]])
                world.trash_waited(s, 2 * trash.DAY)
                world.sync_all(w, "others")
                world.sync_all(w, "others")
            requests = self.provider.since(mark)
            self.fact(f"requests after changes on both sides ({branch})", judge.tally(requests))
            runs[branch] = {"quiet": quiet, "requests": requests, "conflicts": features.conflict_list(w, "others"),
                            "files": record.files(w, "others", keys=[v.key() for v in combos]),
                            "objects": {v.bucket: self.provider.inventory()[v.bucket] for v in combos}, "w": w, "combos": combos}
        a, b = runs["control"], runs["upgraded"]
        for what in ("quiet", "requests"):
            extra, missing = judge.beyond_control(a[what], b[what])
            name = "with nothing changed" if what == "quiet" else "after changes on both sides"
            more, less = judge.since_211(b["combos"]) if what == "requests" else (lambda _: None, lambda _: None)
            self.same(f"{name}: the upgraded server transfers and deletes nothing the old release would not", extra, allow=more)
            self.same(f"{name}: and leaves out nothing the old release would do", missing, allow=less)
        for v in b["combos"]:
            features.follow(v)
        seeded = {v.key(): v for v in plan.others(min(self.scale, 1.0))}
        odd = {k: judge.nobodys_content(r["files"], {v.key(): features.drift_contents(v, seeded[v.key()]) for v in r["combos"]})
               for k, r in runs.items()}
        self.fact("files with content nobody wrote, on the old release", odd["control"])
        self.same("every file is as the side left it that changed it, or as the conflict setting says",
                  judge.against_plan(plan.expected(b["combos"]), b["files"]))
        self.same("every file changed on either side holds what somebody wrote", odd["upgraded"])
        clear = [v for v in b["combos"] if v.layout == "transparent"]
        undecided = {f"{v.bucket}/drift/both {k}.txt: other content" for v in clear if v.policy == "ask" for k in range(2)}
        self.same("every readable bucket holds exactly those files, and its own version of what waits for a decision",
                  sorted(undecided ^ set(self.published(b["w"], clear))))
        sealed = [{v.bucket: r["objects"][v.bucket] for v in r["combos"] if v not in clear and v.layout != "transparent"}
                  for r in (a, b)]
        self.same("every encrypted bucket holds as many objects as on the old release", judge.compare_outcome(*sealed))
        want = features.drift_conflicts(b["combos"])
        self.same("only files that both sides changed are conflicts", [
            *(f"{c}: no conflict" for c in (want - b["conflicts"]).elements()),
            *(f"{c}: only one side changed it" for c in (b["conflicts"] - want).elements())])
        self.fact("open conflicts", sorted(map(str, b["conflicts"].elements())))
        self.use_others(b["w"])

    def kept_for_a_day(self, w: World, combos: list[plan.Vault]) -> None:
        """What a bucket made the server delete or replace waits in the trash, and for a day at least: nobody was asked."""
        s, missing = w.servers["others"], []
        for v in combos:
            if v.layout != "transparent" or v.policy == "keep_local":
                continue
            gone, over = trash.listed(w, v), trash.listed(w, v, earlier=True)
            for k in range(2):
                if f"/drift/gone there {k}.txt" not in gone:
                    missing.append(f"{v.name}/drift/gone there {k}.txt: deleted in the bucket, and not in the trash here")
                if f"/drift/remote {k}.txt" not in over:
                    missing.append(f"{v.name}/drift/remote {k}.txt: replaced from the bucket, and not in the trash here")
        self.same("what the buckets deleted or replaced here waits in the trash", missing)
        world.trash_waited(s, 20 * 3600)
        world.sync_all(w, "others", combos)
        self.same("and is still there after 20 hours", [f"{v.name}/drift/gone there {k}.txt: gone" for v in combos if
                  v.layout == "transparent" and v.policy != "keep_local" for k in range(2)
                  if f"/drift/gone there {k}.txt" not in trash.listed(w, v)])

    def use_others(self, w: World) -> None:
        """What people set up before the upgrade, used after it."""
        features.after_use(w, self)

    # ------------------------------------------------------------------------------------------ interruptions, way back
    def trash(self) -> None:
        trash.over_an_upgrade(self)

    def busy(self) -> None:
        busy.in_the_middle(self)

    def full_disk(self) -> None:
        full.nearly_full(self)

    def interrupted(self) -> None:
        trouble.interruptions(self)

    def way_back(self) -> None:
        trouble.way_back(self)

    def late_restore(self) -> None:
        trouble.late_restore(self)

    def restored(self) -> None:
        trouble.restored(self)

    def home_back(self) -> None:
        trouble.home_back(self)

    def faults(self) -> None:
        trouble.planted(self)

    def run_stage(self, name: str) -> None:
        begin = time.monotonic()
        try:
            which = "pair" if name in PAIR_STAGES else "others"
            self.seed(which)
            self.stage = name
            if name.endswith("-first"):
                first = name.removesuffix("-first")
                self.pair(first, "public" if first == "home" else "home")
            else:
                {"others": self.others, "trash": self.trash, "busy": self.busy, "full-disk": self.full_disk,
                 "interrupted": self.interrupted, "way-back": self.way_back,
                 "late-restore": self.late_restore, "restored": self.restored,
                 "home-back": self.home_back, "faults": self.faults}[name]()
        except Exception as e:  # noqa: BLE001 - one stage that breaks must not hide the others
            traceback.print_exc()
            self.check("the stage ran to its end", False, f"{type(e).__name__}: {e}")
            for s in (self.lab.servers if self.lab else ()):
                try:
                    self.fact(f"what {s.name} said last", {"journal": s.journal(lines=60)[-6000:], "complaints": s.complaints()})
                except Exception:  # noqa: BLE001 - a server that is off has no journal to give
                    pass
        self.facts.setdefault(name, {})["seconds"] = round(time.monotonic() - begin)


def down_seconds(s: Server) -> float | None:
    """How long the service was away during its last restart."""
    out = s.run("systemctl", "show", "vaulthalla.service", "-p", "ActiveExitTimestampMonotonic,ActiveEnterTimestampMonotonic",
                check=False).stdout
    t = {k: int(v) for k, _, v in (line.partition("=") for line in out.splitlines()) if v.isdigit()}
    off, on = t.get("ActiveExitTimestampMonotonic", 0), t.get("ActiveEnterTimestampMonotonic", 0)
    return round((on - off) / 1e6, 1) if on > off > 0 else None


def run(*, old: str, build: Path, packages: Path = PACKAGES, scale: float = 1.0, stages: list[str] | None = None,
        worlds: Path | None = None, keep: bool = False, out: Path | None = None) -> tuple[bool, dict]:
    run_id = uuid.uuid4().hex[:6]
    # VHH_WORK=/dev/shm keeps the servers' disks in memory (2 to 4 GB each) for a host whose own disk is slow to flush
    work = Path(os.environ.get("VHH_WORK", "/var/tmp")) / f"vhh_upgrade_{run_id}"
    work.mkdir(mode=0o700)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))   # a stopped drill still takes its servers down
    r = Rehearsal(old=packages / old, common=packages / "common", new=build, scale=scale, work=work, run=run_id,
                  keep_worlds=worlds)
    begin = time.time()
    try:
        base_image([deb for folder in (packages / old, packages / "common", build) for deb in sorted(folder.glob("*.deb"))])
        for name in stages or STAGES:
            r.run_stage(name)
    finally:
        r.close_lab()
        summary = {"run_id": run_id, "from": r.old_version, "to": r.new_version, "scale": scale, "ok": r.report.ok,
                   "seconds": round(time.time() - begin), "checks": r.report.checks, "facts": r.facts}
        path = out or Path(f"/var/tmp/vhh_upgrade_{run_id}.json")
        path.write_text(json.dumps(summary, indent=1, ensure_ascii=False, default=str))
        if os.environ.get("SUDO_UID"):
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", 0)))
        summary["report"] = str(path)
        if not keep:
            shutil.rmtree(work, ignore_errors=True)
    return r.report.ok, summary

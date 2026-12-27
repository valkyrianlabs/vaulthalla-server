"""What the rehearsal's servers hold, as a plan: vaults, folders and files with generated content. Pure and repeatable:
the same scale gives the same plan, and the plan alone says what every file must hold after the upgrade.

`pair()` has the shape of two real linked servers and generated content: a home server with many local vaults and one
large encrypted archive, and a public server whose vaults are published to buckets and mirrored home. The number of
entries is real at scale 1; the bytes are about a thousandth, with files over 5 GB scaled to a few MB, large enough
for multipart uploads. `others()` holds what other installations may have: every sync strategy with every conflict
policy in both storage layouts, and the features a person can turn on. All names are made up.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from vhh.upgrade.agent import blob_hash

MIB = 1 << 20
SHAPE = 1    # raise it when a plan changes: a world seeded from another one is not used again
STRATEGIES = ("cache", "sync", "mirror")
POLICIES = ("keep_local", "keep_remote", "keep_newest", "ask")
EPOCH = 1_750_000_000    # every generated modification time is after this

WORDS = ("amber birch cedar delta ember fjord grove harbor island juniper kestrel lantern meadow north orchard pine quartz "
         "river summit timber umber valley willow yarrow zephyr").split()
ENDINGS = (".txt", ".jpg", ".pdf", ".md", ".csv", ".png", ".log", ".doc", ".zip", ".mp3")


@dataclass
class File:
    path: str
    size: int = 0
    seed: str = ""
    mode: int | None = None
    mtime: int | None = None
    link: str | None = None

    @property
    def sha256(self) -> str:
        return blob_hash(self.seed, self.size)

    def to_task(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass
class Vault:
    server: str
    name: str
    files: list[File] = field(default_factory=list)
    dirs: list[str] = field(default_factory=list)
    policy: str = "keep_both"
    strategy: str | None = None      # None: a local vault
    encrypt: bool = True             # opaque_v1 when True, else transparent
    tier: str | None = None
    mirrored: bool = False           # held by the other server too, over the link
    daily: list[str] = field(default_factory=list)   # files a job rewrites every day
    dir_tiers: dict[str, str] = field(default_factory=dict)   # folder → storage tier of its own
    interval: str | None = None      # sync interval; None keeps the default (5 minutes)

    @property
    def bucket(self) -> str | None:
        return None if self.strategy is None else "vhh-" + self.name.lower().replace(" ", "-").replace("_", "-")

    @property
    def layout(self) -> str:
        return "local" if self.strategy is None else "opaque_v1" if self.encrypt else "transparent"

    @property
    def publishes(self) -> bool:
        """mirror + keep_local: the server's copy is the truth, and an upgrade must not move a byte."""
        return self.strategy == "mirror" and self.policy == "keep_local"

    def key(self) -> str:
        return f"{self.server}/{self.name}"

    # ---- the plan follows what the drill does to the files, so it stays the answer to "what must be there"
    def file(self, path: str) -> File:
        return next(f for f in self.files if f.path == path)

    def write(self, path: str, size: int, seed: str) -> File:
        """The new content of `path`, or a new file."""
        self.files = [f for f in self.files if f.path != path]
        self.files.append(File(path, size, seed))
        return self.files[-1]

    def remove(self, path: str) -> None:
        self.files = [f for f in self.files if f.path != path and not f.path.startswith(path + "/")]
        self.dirs = [d for d in self.dirs if d != path and not d.startswith(path + "/")]

    def move(self, path: str, to: str) -> None:
        for f in self.files:
            if f.path == path or f.path.startswith(path + "/"):
                f.path = to + f.path[len(path):]
        self.dirs = [to + d[len(path):] if d == path or d.startswith(path + "/") else d for d in self.dirs]


def odd_names() -> list[File]:
    """Names and shapes that break software: spaces, Unicode in both normal forms, long paths, empty files, links."""
    deep = "/".join(f"level {n:02d} of a deep folder tree" for n in range(1, 12))
    names = [
        "with space.txt", "  two spaces in front.txt", "trailing dot.", "-starts-with-a-dash", "100% sure?.txt", "a+b & c=d.txt",
        "semi;colon, comma.txt", "quote's and \"double\".txt", "back\\slash.txt", "hash #1.txt", "[brackets] {braces}.txt",
        "Äpfel und Öl.txt", "Cafe\u0301 decomposed.txt", "Café composed.txt", "日本語のファイル.txt", "Привет.txt",
        "🎞️ film.mov",
        "x" * 180 + ".long", "ends with dots...txt", "UPPER.TXT", "upper.txt", f"{deep}/at the bottom.txt",
        "tilde~backup~", "@at.txt", "a:colon.txt", "star*.txt",
    ]
    files = [File(f"/odd names/{n}", size=100 + i, seed=f"odd-{i}", mtime=EPOCH + i * 1000) for i, n in enumerate(names)]
    files += [File(f"/odd names/empty {i}.dat", size=0, seed=f"empty-{i}") for i in range(3)]
    files += [File("/odd names/read only.txt", size=77, seed="ro", mode=0o444),
              File("/odd names/script.sh", size=55, seed="sh", mode=0o755),
              File("/odd names/link to a file", link="with space.txt"),
              File("/odd names/link upwards", link="../"), File("/odd names/broken link", link="nowhere/at all")]
    return files


def tree(rng: random.Random, tag: str, count: int, dirs: int, *, big: int = 0) -> tuple[list[str], list[File]]:
    """`count` files in `dirs` folders up to four deep; `big` of them are large enough for a multipart upload."""
    folders = [""]
    for n in range(dirs):
        parent = folders[rng.randrange(max(0, len(folders) - 40), len(folders))] if rng.random() < 0.7 else ""
        if parent.count("/") >= 4:
            parent = ""
        folders.append(f"{parent}/{rng.choice(WORDS)} {n:04d}")
    files = []
    for n in range(count):
        r = rng.random()
        size = (0 if r < 0.01 else rng.randint(1, 2048) if r < 0.75 else rng.randint(2049, 16384) if r < 0.98
                else rng.randint(16385, 200_000))
        files.append(File(f"{rng.choice(folders)}/{rng.choice(WORDS)}-{n:05d}{rng.choice(ENDINGS)}", size, f"{tag}:{n}",
                          mtime=EPOCH + rng.randrange(40_000_000)))
    for n in range(big):
        files.append(File(f"{rng.choice(folders[:8])}/reel {n:03d}.mov", rng.randint(6 * MIB, 11 * MIB), f"{tag}:big:{n}",
                          mtime=EPOCH + n))
    return folders[1:], files


def shares_of(total: int, parts: int) -> list[int]:
    """Uneven, as real vaults are: a few large ones and a long tail; adds up to `total`."""
    weights = [1 / (n + 1) for n in range(parts)]
    out = [max(1, int(total * w / sum(weights))) for w in weights]
    out[0] += total - sum(out)
    return out


def pair(scale: float = 1.0) -> list[Vault]:
    """The home server and the public server. At scale 1 the home server ends up with about 50,000 files and 5,000
    folders, its copies of the public server's vaults included, and the public one with about 8,000 files."""
    rng = random.Random("vhh-upgrade-pair")

    def n(full: int, least: int) -> int:
        return max(least, round(full * scale))

    vaults = []
    for i, count in enumerate(shares_of(n(41_000, 170), 17)):
        dirs, files = tree(rng, f"home{i}", count, max(1, count // 11))
        v = Vault("home", f"Library {i + 1:02d}", files, dirs, policy="overwrite" if i == 16 else "keep_both")
        if i == 2:
            v.files += odd_names()
        vaults.append(v)
    dirs, files = tree(rng, "archive", n(900, 12), n(60, 3), big=n(52, 3))
    vaults.append(Vault("home", "Archive", files + odd_names(), dirs, "keep_local", "mirror", True, "deep_archive"))

    for i, count in enumerate(shares_of(n(7_600, 60), 10)):
        dirs, files = tree(rng, f"public{i}", count, max(1, count // 12), big=1 if i < 3 else 0)
        v = Vault("public", f"Site {i + 1:02d}", files, dirs, "keep_local", "mirror", False, mirrored=i < 9)
        if i == 1:
            v.daily = [f"/feeds/feed-{k}.json" for k in range(8)]
            v.dirs.append("/feeds")
            v.files += [File(p, 900 + k * 37, f"feed-{k}:day-0") for k, p in enumerate(v.daily)]
        if i == 4:
            v.files += odd_names()
        vaults.append(v)
    for i in range(3):
        dirs, files = tree(rng, f"publocal{i}", n(130, 5), n(10, 1))
        vaults.append(Vault("public", f"Internal {i + 1}", files, dirs))
    return vaults


def others(scale: float = 1.0) -> list[Vault]:
    """One server with everything else: each strategy × policy × layout, and the vaults the features are set up on."""
    rng = random.Random("vhh-upgrade-others")
    count = max(14, round(40 * scale))
    vaults = []
    for strategy in STRATEGIES:
        for policy in POLICIES:
            for encrypt in (True, False):
                name = f"{strategy} {policy.replace('_', ' ')} {'sealed' if encrypt else 'plain'}"
                dirs, files = tree(rng, name, count, 3, big=1 if policy == "keep_local" else 0)
                # The files the drill changes on one or both sides have names of their own.
                files += [File(f"/drift/{side} {k}.txt", 400 + k, f"{name}:{side}:{k}:0")
                          for side in ("same", "local", "remote", "both", "gone here", "gone there") for k in range(2)]
                vaults.append(Vault("others", name, files, dirs + ["/drift"], policy, strategy, encrypt))
    # Files that live only in the bucket need the strategy cache; so do "keep on this server" and the disk limit.
    dirs, files = tree(rng, "freed", count, 3, big=2)
    files += [File(f"/{d}/{w}.txt", 5000 + k, f"freed:{d}:{k}") for d in ("away", "kept", "kept/but not this", "tapes")
              for k, w in enumerate(WORDS[:4])]
    vaults.append(Vault("others", "Freed", files + odd_names(), dirs + ["/away", "/kept", "/kept/but not this", "/tapes"],
                        "ask", "cache", True, "standard_ia", dir_tiers={"/tapes": "deep_archive"}))
    dirs, files = tree(rng, "limited", count, 3, big=3)
    vaults.append(Vault("others", "Limited", files, dirs, "ask", "cache", True))
    dirs, files = tree(rng, "tiers", count, 3, big=1)
    vaults.append(Vault("others", "Tiers", files + [File(f"/tapes/tape {k}.mkv", 30_000 + k, f"tape:{k}") for k in range(4)],
                        dirs + ["/tapes"], "keep_local", "sync", True, dir_tiers={"/tapes": "deep_archive"}))
    dirs, files = tree(rng, "twins", count, 3, big=1)
    vaults.append(Vault("others", "Two buckets", files, dirs, "ask", "sync", True))
    for name in ("Versions", "Shared", "Rules", "Gateway"):
        dirs, files = tree(rng, name, count, 3, big=1 if name == "Shared" else 0)
        extra = {"Rules": ["/open", "/private"], "Shared": ["/album", "/dropbox"]}.get(name, [])
        files += [File(f"{d}/{w}.txt", 300 + k, f"{name}:{d}:{k}") for d in extra if d != "/dropbox"
                  for k, w in enumerate(WORDS[:5])]
        vaults.append(Vault("others", name, files + (odd_names() if name in ("Gateway", "Shared") else []), dirs + extra))
    for v in vaults:
        v.interval = "1d" if v.strategy else None   # the drill asks for the rounds, so what one round does can be told
    return vaults


def expected(vaults: list[Vault]) -> dict[str, dict[str, dict]]:
    """vault key → path → what must be there: the plan's own answer, asked of no server."""
    out = {}
    for v in vaults:
        rows = {}
        for d in v.dirs:
            parts = d.strip("/").split("/")
            for i in range(len(parts)):
                rows["/" + "/".join(parts[:i + 1])] = {"kind": "d"}
        for f in v.files:
            parts = f.path.strip("/").split("/")[:-1]
            for i in range(len(parts)):
                rows.setdefault("/" + "/".join(parts[:i + 1]), {"kind": "d"})
            rows[f.path] = ({"kind": "l", "target": f.link} if f.link is not None
                            else {"kind": "f", "size": f.size, "sha256": f.sha256})
        out[v.key()] = rows
    return out


def summary(vaults: list[Vault]) -> dict:
    out: dict = {}
    for v in vaults:
        s = out.setdefault(v.server, {"vaults": 0, "files": 0, "bytes": 0, "multipart": 0})
        s["vaults"] += 1
        s["files"] += len(v.files)
        s["bytes"] += sum(f.size for f in v.files)
        s["multipart"] += sum(f.size > 5 * MIB for f in v.files)
    return out

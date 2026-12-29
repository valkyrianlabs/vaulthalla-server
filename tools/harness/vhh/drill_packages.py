"""The Proxy Mirror drill (design/sharing/proxy-mirror.md): a server without a public address shares through a linked one that
has it.

    sudo tools/harness/vhh.sh drill packages --build build [--size-mib 256] [--keep] [--out report.json]

Two independent private instances: `home` holds the files, `front` stands behind a private nginx that runs the packaged site
(deploy/nginx/vaulthalla.conf; its ports, certificate and log paths changed, and a second port with HTTP/2). Only home dials
front, as a home server behind a router does. The visitor is a websocket client and curl, and only ever talks to that nginx.

  1. the switches: a link alone hands out nothing; one side asks, the other answers, home learns the addresses;
  2. a package of --size-mib with awkward names is sent through front: its link has front's address, the page answers there;
  3. the whole download over HTTP/1.1 and over HTTP/2 is what home itself gives, byte for byte, and unpacks to the files in
     the vault. Meanwhile front and its nginx are watched: their memory stays flat, nothing is written to disk, nothing of it
     (names, tokens) is in their logs, front's database knows no package;
  4. six visitors at once, one of them slow: still flat;
  5. home is killed in the middle: the visitor's download fails (never a short file that looks complete), front says that home
     is away, and once home is back the download goes on where it broke off and has the right checksum;
  6. switched off on front in the middle of one over HTTP/2: it fails too, and the link leads nowhere until it is on again;
  7. one that asks for a code: home makes it and sends it with its own operator email (a stand-in provider on loopback here),
     the visitor types it in at front;
  8. a sender with an ordinary role may give a gift only home's own address; with the permission to send through a linked server
     it goes through front; when that is taken away, a running download fails, the link stops, and the gift can be moved home, where it
     has a new link;
  9. links to browse a folder and to upload into one, on front's share page: the lists, a page of thumbnails at once, a file, and
     parts of an upload over several connections are home's own, and front's memory and disk stay as they were; home is killed in the
     middle of an upload, front says so, and the upload goes on when it is back; a link that names no limit takes a large file, and
     an upload that is older than a visit and than the clean-up's six hours, and whose visitor was cut off, goes on all the same;
 10. what front's admin sees of all that, and counts; one link ended there stays ended, after a restart too, while another goes on;
     two downloads at once share home's speed limit;
 11. front has a quota for links: a download that has no room is refused before it starts, with the numbers, for a program and for a
     browser; one that had started ends, although it broke off in between; home hears of it;
 12. unlinked: gone for good.

Nothing secret is printed or kept: the drill's directory holds only its report.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import http.server
import json
import os
import pwd
import re
import secrets
import shlex
import shutil
import ssl
import struct
import subprocess
import threading
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

import websockets

import vhh._repo  # noqa: F401  (puts the repo root on sys.path for tools.lab)
from tools.lab.pentest.client import Target as WsTarget
from tools.lab.pentest.client import Ws, ok
from vhh.drill import DrillError, Node, Report
from vhh.drill_peers import _connected, _identity, _json, _link, _live, _pending, _sql, _wait, _window
from vhh.drill_sync import web_account
from vhh.instance import Instance, _free_port

REPO = Path(__file__).resolve().parents[3]
FOLDER = "Filme aus 1994 & mehr"
FILM = "Oma's \"Film\" #1 – 100% & more + less.mkv"
NAMES = [f"{FOLDER}/{FILM}", f"{FOLDER}/日本 旅行 🎄/Größe?.bin", f"{FOLDER}/plain.txt"]
PACKAGE = "Für Oma & Opa: 50% \"mehr\" + 🎁 #2"
MIB = 1024 * 1024
# What the memory of front and of its nginx may grow by while downloads run, however big they are.
FLAT_MIB = 48
PICTURES = 24


def _children(pid: int) -> list[int]:
    return [int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]


def _rss(pids: list[int]) -> int:
    total = 0
    for pid in pids:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                total += int(line.split()[1]) * 1024
    return total


def _written(pids: list[int]) -> int:
    total = 0
    for pid in pids:
        for line in Path(f"/proc/{pid}/io").read_text().splitlines():
            if line.startswith("write_bytes:"):
                total += int(line.split()[1])
    return total


def _size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file() and not f.is_symlink())


class Meter:
    """Memory (sampled) and storage writes of some processes, and the growth of some directories, while a block runs."""

    def __init__(self, pids: dict[str, list[int]], dirs: dict[str, Path]):
        self.pids, self.dirs = pids, dirs
        self.result: dict = {}

    def __enter__(self) -> "Meter":
        self.before = {k: (_rss(p), _written(p)) for k, p in self.pids.items()}
        self.sizes = {k: _size(d) for k, d in self.dirs.items()}
        self.peak = {k: v[0] for k, v in self.before.items()}
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._sample, daemon=True)
        self.thread.start()
        return self

    def _sample(self) -> None:
        while not self.done.wait(0.1):
            for k, p in self.pids.items():
                self.peak[k] = max(self.peak[k], _rss(p))

    def __exit__(self, *exc) -> None:
        self.done.set()
        self.thread.join()
        for k, (rss, written) in self.before.items():
            self.result[k] = {"rss_before_mib": round(rss / MIB, 1), "rss_peak_mib": round(self.peak[k] / MIB, 1),
                              "grew_mib": round((self.peak[k] - rss) / MIB, 1),
                              "storage_writes_kib": (_written(self.pids[k]) - written) // 1024}
        for k, d in self.dirs.items():
            self.result[k] = {"directory_grew_kib": (_size(d) - self.sizes[k]) // 1024}


class Mailbox:
    """A stand-in for home's email provider (Resend's API), on loopback: it keeps what it is given."""

    def __init__(self):
        self.mails: list[dict] = []
        mails = self.mails

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 (the library's name)
                mails.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = b'{"id": "drill"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/emails"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Nginx:
    """The packaged site in front of `front`, on loopback ports of its own."""

    def __init__(self, directory: Path, front: Instance, web_port: int, ports: tuple[int, int]):
        self.dir = directory
        (self.port, self.h2_port), plain = ports, _free_port()
        for d in ("logs", "temp"):
            (directory / d).mkdir(parents=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", str(directory / "key.pem"),
                        "-out", str(directory / "cert.pem")], check=True, capture_output=True)
        site = (REPO / "deploy/nginx/vaulthalla.conf").read_text()
        for old, new in {"listen 80;": f"listen 127.0.0.1:{plain};", "listen [::]:80;": "",
                         "listen 443 ssl;": f"listen 127.0.0.1:{self.port} ssl; listen 127.0.0.1:{self.h2_port} ssl http2;",
                         "listen [::]:443 ssl;": "", "/etc/vaulthalla/tls/local.crt": str(directory / "cert.pem"),
                         "/etc/vaulthalla/tls/local.key": str(directory / "key.pem"), "/var/log/nginx": str(directory / "logs"),
                         "127.0.0.1:36969": f"127.0.0.1:{front.target.ws_port}",
                         "127.0.0.1:36970": f"127.0.0.1:{front.target.http_port}", "127.0.0.1:36968": f"127.0.0.1:{web_port}"}.items():
            if old not in site:
                raise DrillError(f"the packaged nginx site has no {old!r} any more: adapt the drill")
            site = site.replace(old, new)
        temps = "".join(f"{kind}_temp_path {directory}/temp/{kind};\n" for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        (directory / "nginx.conf").write_text(
            f"user www-data;\nworker_processes 2;\ndaemon off;\npid {directory}/nginx.pid;\nerror_log {directory}/logs/error.log;\n"
            f"events {{ worker_connections 512; }}\nhttp {{\ninclude /etc/nginx/mime.types;\n{temps}{site}\n}}\n")
        os.chmod(directory, 0o711)
        self.proc = subprocess.Popen(["nginx", "-c", str(directory / "nginx.conf"), "-p", str(directory)], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=open(directory / "logs/start.log", "wb"))
        _wait("the private nginx", lambda: self.proc.poll() is None and len(_children(self.proc.pid)) >= 2, timeout=15, every=0.2)

    def pids(self) -> list[int]:
        return [self.proc.pid, *_children(self.proc.pid)]

    def base(self, h2: bool = False) -> str:
        return f"https://localhost:{self.h2_port if h2 else self.port}"

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()  # by its own pid
            self.proc.wait(timeout=20)


class World:
    """Home and front, linked, front behind its nginx, whose two addresses it knows; Proxy Mirror still switched off."""

    def __init__(self, build: Path, private: Path, run_id: str, web_port: int = 9, home_config: str = ""):
        self.build, self.private, self.run_id, self.web_port, self.home_config = build, private, run_id, web_port, home_config
        self.admin = pwd.getpwuid(private.stat().st_uid).pw_name
        self.nginx: Nginx | None = None
        self.nodes: list[Node] = []

    def _node(self, tag: str, config: str = "") -> Node:
        # Two daemons on a PostgreSQL that other runs share: a small pool each, which a handful of visitors never fills.
        inst = Instance(self.build, run_id=f"pack{tag}_{self.run_id}", own_tpm=True, device_server=True,
                        config_extra="database: {pool_size: 10}\n" + config)
        inst.start()
        self.nodes.append(Node(inst, self.admin, self.private))
        return self.nodes[-1]

    def __enter__(self) -> "World":
        try:
            ports = _free_port(), _free_port()
            addresses = ", ".join(f'"https://localhost:{port}"' for port in ports)
            self.home = self._node("home", self.home_config)
            self.front = self._node("front", f"sharing: {{public_urls: [{addresses}]}}\n")
            _, port = _identity(self.front)
            self.front_id = _window(self.front)["node_id"]
            code, attempt, text = _link(self.home, f"127.0.0.1:{port}")
            if code or not attempt.get("code"):
                raise DrillError(f"the link attempt failed: {text[-300:]}")
            request = _wait("front's pending request", lambda: _pending(self.front))[0]
            self.home_id = request["node_id"]
            self.front.vh("peer", "approve", request["request_id"], "--code", attempt["code"])
            _wait("the link", lambda: _connected(self.home, self.front_id) and _connected(self.front, self.home_id))
            self.nginx = Nginx(self.private / "nginx", self.front.inst, self.web_port, ports)
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *exc) -> None:
        if self.nginx:
            self.nginx.stop()
        for node in self.nodes:
            node.close()
            node.inst.stop()

    def as_console(self, work, account: tuple[str, str] | None = None):
        """`work(session)` with home's super admin signed in (or `account`: name, password), as the web console is."""
        target = WsTarget("127.0.0.1", ws_port=self.home.inst.target.ws_port, http_port=self.home.inst.target.http_port)
        if not hasattr(self, "_login"):
            self._login = [(self.home.inst.backing / "super_admin_initial_password").read_text().strip(), None]

        async def signed_in():
            async with Ws(target) as session:
                answer = await (session.sign_in(*account) if account else
                                session.sign_in("admin", self._login[0], self._login[1], enroll=True))
                if not ok(answer):
                    raise DrillError(f"home's console sign-in failed: {answer.get('error')}")
                if not account:
                    self._login[1] = session.totp
                return await work(session)

        return asyncio.run(signed_in())

    def switch_on(self) -> None:
        self.front.vh("peer", "proxy-mirror", self.home_id, "--serve", "on")
        self.home.vh("peer", "proxy-mirror", self.front_id, "--allow", "on")
        _wait("home knowing front's addresses", lambda: self.offered() == [self.nginx.base(), self.nginx.base(True)], timeout=30, every=0.3)

    def offered(self) -> list[str]:
        """Front's addresses that home's links can have now."""
        standing = self.standing()
        return standing["addresses"] if standing["peer_serves"] else []

    def standing(self) -> dict:
        return (_live(self.home, self.front_id) or {}).get("proxy_mirror", {"peer_serves": None, "addresses": [], "asks": []})

    def through(self, h2: bool = False) -> dict:
        return {"node_id": self.front_id, "address": self.nginx.base(h2)}

    def fill(self, size_mib: int) -> int:
        """A vault with a folder of awkward names at home, of `size_mib` in all; its id."""
        self.home.vh("vault", "create", "films", "--local")
        vault = int(_sql(self.home, "SELECT id FROM vault WHERE name = 'films' AND deleted_at IS NULL"))
        _wait("home's mount showing the vault", lambda: (self.home.inst.mount / "films").is_dir(), timeout=60)
        shares = [size_mib * MIB * 6 // 10, size_mib * MIB * 4 // 10, 12345]
        for number, (name, size) in enumerate(zip(NAMES, shares)):
            path = f"MNT/films/{name}"
            quoted = shlex.quote(path).replace("MNT", str(self.home.inst.mount))
            self.home.sh(f"mkdir -p \"$(dirname {quoted})\" && openssl enc -aes-128-ctr -K {number:032x} -iv {0:032x} -in /dev/zero "
                         f"2>/dev/null | head -c {size} > {quoted}", timeout=1800)
        _wait("home's files sealed", lambda: _sql(self.home, (
            "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
            f"WHERE e.vault_id = {vault} AND length(f.encryption_iv) = 44")) == str(len(NAMES)) or None, timeout=600)
        return vault

    def entry(self, vault: int, path: str) -> int:
        quoted = path.replace("'", "''")
        return int(_sql(self.home, f"SELECT id FROM fs_entry WHERE vault_id = {vault} AND path = '{quoted}'"))

    def send(self, vault: int, paths: list[str], name: str, **more) -> dict:
        """A package through front; the answer of package.create."""
        payload = {"vault_id": vault, "name": name, "recipient": "Oma", "sender": "Alex", "message": "Viel Spaß! 🎄", "draft": False,
                   "through": self.through(), "picks": [{"entry_id": self.entry(vault, p), "include": True} for p in paths], **more}
        return self.as_console(lambda session: session.must("package.create", payload))

    def set_up_email(self, mailbox: Mailbox) -> None:
        async def work(session):
            for command, payload in (
                    ("email.provider.secret.set", {"provider": "resend", "api_key": "a-stand-in-takes-any"}),
                    ("email.config.update", {"email": {"enabled": True, "provider": "resend", "from": "Home <home@example.com>",
                                                       "base_url": "https://home.invalid", "resend": {"endpoint": mailbox.endpoint()}}})):
                answer = await session.stepped(command, payload)
                if not ok(answer):
                    raise DrillError(f"{command}: {answer.get('error')}")

        self.as_console(work)

    def visit(self, command: str, payload: dict) -> dict:
        """One question of the recipient's page, asked where they come: front's public address."""
        context = ssl.create_default_context(cafile=str(self.nginx.dir / "cert.pem"))

        async def ask():
            async with websockets.connect(f"wss://localhost:{self.nginx.port}/ws/share", ssl=context, open_timeout=15) as conn:
                await conn.send(json.dumps({"command": command, "payload": payload, "requestId": "1", "token": ""}))
                while True:
                    message = json.loads(await asyncio.wait_for(conn.recv(), timeout=90))
                    if message.get("requestId") == "1":
                        return message

        return asyncio.run(ask())

    def on_page(self, link: dict, work):
        """`work(page)` with the share page of `link` open at front: `page.ask` is its websocket, `page.http` its requests."""
        context = ssl.create_default_context(cafile=str(self.nginx.dir / "cert.pem"))

        async def opened():
            async with websockets.connect(f"wss://localhost:{self.nginx.port}/ws/share", ssl=context, open_timeout=15, max_size=None) as conn:
                cookies = "; ".join(c.split(";")[0] for c in conn.response.headers.get_all("Set-Cookie"))
                return await work(Page(self, conn, cookies, link))

        return asyncio.run(opened())

    def share(self, vault: int, path: str, kind: str, role: str, ops: list[str], root: int | None = None, **more) -> dict:
        """A share link through front; the answer of share.link.create."""
        payload = {"vault_id": vault, "root_entry_id": root or self.entry(vault, path), "root_path": path, "target_type": "directory",
                   "link_type": kind, "access_mode": "public", "allowed_ops": ops,
                   "public_role_assignment": {"vault_role_name": role}, "through": self.through(), **more}
        return self.as_console(lambda session: session.must("share.link.create", payload))

    def curl(self, url: str, *extra: str, h2: bool = False) -> list[str]:
        return ["curl", "-sS", "--cacert", str(self.nginx.dir / "cert.pem"), "--http2" if h2 else "--http1.1", *extra, url]

    def answer(self, url: str) -> tuple[int, dict, str]:
        """Status, header and text of a refusal."""
        cp = subprocess.run(self.curl(url, "-i", "-r", "0-99"), capture_output=True, text=True, errors="replace", timeout=90)
        head, _, body = cp.stdout.replace("\r\n", "\n").partition("\n\n")
        lines = head.split("\n")
        return int(lines[0].split()[1]), {k.lower(): v for k, _, v in (line.partition(": ") for line in lines[1:])}, body


class Page:
    """The share page at front, as a browser has it: one websocket and a cookie."""

    def __init__(self, world: World, conn, cookies: str, link: dict):
        self.world, self.conn, self.cookies = world, conn, cookies
        self.token, _, self.via = link["url_path"].removeprefix("/share#").partition(".")
        self.session: str | None = None

    async def ask(self, command: str, payload: dict) -> dict:
        request = secrets.token_hex(8)
        await self.conn.send(json.dumps({"command": command, "payload": payload, "requestId": request, "token": ""}))
        while True:
            message = json.loads(await asyncio.wait_for(self.conn.recv(), timeout=90))
            if message.get("requestId") == request:
                return message

    async def open(self) -> dict:
        answer = await self.ask("share.session.open", {"public_token": self.token, "via": self.via,
                                                       **({"session_token": self.session} if self.session else {})})
        self.session = answer.get("data", {}).get("session_token", self.session)
        return answer

    def http(self, method: str, target: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, dict, bytes]:
        context = ssl.create_default_context(cafile=str(self.world.nginx.dir / "cert.pem"))
        conn = http.client.HTTPSConnection("localhost", self.world.nginx.port, timeout=600, context=context)
        try:
            conn.request(method, target, body=body, headers={"Cookie": self.cookies, **(headers or {})})
            res = conn.getresponse()
            return res.status, {k.lower(): v for k, v in res.getheaders()}, res.read()
        finally:
            conn.close()

    async def many(self, calls: list[tuple]) -> list[tuple[int, dict, bytes]]:
        """Several requests at the same time, each on a connection of its own."""
        with ThreadPoolExecutor(len(calls)) as pool:
            loop = asyncio.get_running_loop()
            return await asyncio.gather(*(loop.run_in_executor(pool, lambda c=c: self.http(*c)) for c in calls))


def _png(size: int, tone: int) -> bytes:
    """A picture of `size` by `size` pixels."""
    rows = b"".join(b"\0" + bytes(v for x in range(size) for v in ((x * 255 // size), (y * 255 // size), tone)) for y in range(size))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


class Download(threading.Thread):
    """curl, hashed as it comes in: nothing of it is kept."""

    def __init__(self, command: list[str]):
        super().__init__(daemon=True)
        self.command, self.bytes, self.sha256, self.code, self.seconds, self.error = command, 0, "", None, 0.0, ""
        self.start()

    def run(self) -> None:
        digest, start = hashlib.sha256(), time.monotonic()
        with subprocess.Popen(self.command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            while chunk := proc.stdout.read(MIB):
                digest.update(chunk)
                self.bytes += len(chunk)
            self.error = proc.stderr.read().decode(errors="replace").strip()
        self.code, self.sha256, self.seconds = proc.returncode, digest.hexdigest(), time.monotonic() - start

    def result(self, timeout: float = 3600) -> "Download":
        self.join(timeout)
        if self.is_alive():
            raise DrillError("a download did not end")
        return self

    def facts(self) -> str:
        rate = self.bytes / MIB / self.seconds if self.seconds else 0
        return f"curl {self.code}, {self.bytes} bytes in {self.seconds:.1f} s ({rate:.0f} MiB/s) {self.error}"


def _sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _unpacked(archive: Path) -> dict[str, str]:
    out = {}
    with zipfile.ZipFile(archive) as z:
        for member in z.infolist():
            if not member.is_dir():
                with z.open(member) as f:
                    out[member.filename] = hashlib.file_digest(f, "sha256").hexdigest()
    return out


def run(build: Path, *, size_mib: int = 256, keep: bool = False, out: Path | None = None) -> tuple[bool, dict]:
    report = Report()
    run_id = time.strftime("%Y%m%dT%H%M%S") + "_" + secrets.token_hex(3)
    owner = pwd.getpwnam(os.environ.get("SUDO_USER") or "coop")
    private = Path(f"/tmp/vhh_packages_{run_id}")
    private.mkdir(mode=0o711)
    os.chown(private, owner.pw_uid, owner.pw_gid)
    out = Path(out) if out else private / "report.json"
    summary: dict = {"run_id": run_id, "report": str(out), "size_mib": size_mib, "measured": {}}

    def say(text: str) -> None:
        print(f"vhh drill packages: {text}", flush=True)

    try:
        say("two daemons, linked, and the packaged nginx in front of one")
        with World(build, private, run_id) as world:
            home, front, nginx = world.home, world.front, world.nginx
            measured = summary["measured"]

            def watched() -> Meter:
                return Meter({"front": [front.inst.proc.pid], "nginx": nginx.pids()},
                             {"front_files": front.inst.run_dir, "nginx_temp": nginx.dir / "temp"})

            def flat(result: dict) -> bool:
                return all(result[k]["grew_mib"] < FLAT_MIB for k in ("front", "nginx"))

            def dry(result: dict) -> bool:
                # Logs and the database's bookkeeping are written, whatever is downloaded: never anything of its size.
                return (result["nginx_temp"]["directory_grew_kib"] == 0 and result["front_files"]["directory_grew_kib"] < 1024
                        and all(result[k]["storage_writes_kib"] < 4096 for k in ("front", "nginx")))

            say("1. the switches")
            def servers() -> list[tuple]:
                answer = world.as_console(lambda session: session.must("share.through.options", {}))
                return [(s["node_id"], s["addresses"], s["problem"]) for s in answer["servers"]]

            report.check("1: a link alone hands out nothing", servers() == [(None, [], None), (world.front_id, [], "off")], json.dumps(servers()))
            refused = home.vh("peer", "proxy-mirror", world.front_id, "--serve", "on", check=False)
            report.check("1: a server without a public address can't hand out links", refused.returncode != 0,
                         (refused.stdout + refused.stderr)[-200:])
            front.vh("peer", "proxy-mirror", world.home_id, "--serve", "on")
            _wait("front's question at home", lambda: world.standing()["asks"] == ["allow"], timeout=30, every=0.3)
            world.switch_on()
            both = [nginx.base(), nginx.base(True)]
            report.check("1: switched on on both, home offers front with its two addresses",
                         servers() == [(None, [], None), (world.front_id, both, None)], json.dumps(servers()))

            say(f"2. {size_mib} MiB of files with awkward names, sent through front")
            vault = world.fill(size_mib)
            made = world.send(vault, [f"/{FOLDER}"], PACKAGE)
            package, link = made["package"], made["link"]
            token, via = _behind(link)
            report.check("2: its link has front's address and says whose it is", link["origin"] == nginx.base() and
                         via == world.home_id, json.dumps({"origin": link["origin"], "via": via}))
            page = world.visit("package.public.open", {"token": token, "via": via})
            shown = page.get("data", {}).get("package", {})
            report.check("2: the page answers at front, with the names as they are",
                         shown.get("name") == PACKAGE and [i["name"] for i in shown.get("items", [])] == [FOLDER]
                         and shown.get("files") == len(NAMES), json.dumps(page, ensure_ascii=False)[:600])
            path = shown.get("download_path", "")
            direct = Download(["curl", "-sS", f"http://127.0.0.1:{home.inst.target.http_port}/download/package?t={token}"]).result()
            measured["direct_from_home"] = direct.facts()

            say("3. the whole download over HTTP/1.1 and HTTP/2, front's memory and disk watched")
            for h2 in (False, True):
                version = "HTTP/2" if h2 else "HTTP/1.1"
                with watched() as meter:
                    got = Download(world.curl(nginx.base(h2) + path, h2=h2)).result()
                measured[version] = {"download": got.facts(), **meter.result}
                report.check(f"3: over {version} it is what home gives, byte for byte",
                             got.code == 0 and got.sha256 == direct.sha256 and got.bytes == direct.bytes > size_mib * MIB, got.facts())
                report.check(f"3: over {version} the memory of front and nginx stays flat", flat(meter.result), json.dumps(meter.result))
                report.check(f"3: over {version} nothing of it is written to disk there", dry(meter.result), json.dumps(meter.result))
            status, header, _ = world.answer(nginx.base() + path)
            report.check("3: a range is one, and the header is front's own", status == 206 and header.get("accept-ranges") == "bytes"
                         and header.get("content-disposition", "").startswith("attachment") and header.get("cache-control") == "no-store"
                         and "filename*=UTF-8''" in header.get("content-disposition", ""), json.dumps(header))
            etag = header.get("etag", "")

            say("4. six visitors at once, one of them slow")
            with watched() as meter:
                many = [Download(world.curl(nginx.base(h2 := bool(i % 2)) + path, h2=h2)) for i in range(5)]
                slow = Download(world.curl(nginx.base() + path, "--limit-rate", "1M", "--max-time", "6"))
                done = [d.result() for d in many]
                slow.result()
            measured["six_at_once"] = {"downloads": [d.facts() for d in done], **meter.result}
            report.check("4: all of them complete", all(d.sha256 == direct.sha256 for d in done), json.dumps([d.facts() for d in done]))
            report.check("4: memory still flat, nothing on disk", flat(meter.result) and dry(meter.result), json.dumps(meter.result))

            say("5. home is killed in the middle, comes back, and the download goes on")
            saved = private / "recipient.zip"
            rate = f"{max(size_mib // 10, 8)}M"
            command = world.curl(nginx.base() + path, "-o", str(saved), "--limit-rate", rate)
            broken = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            _wait("a third of it", lambda: saved.exists() and saved.stat().st_size > size_mib * MIB // 3, timeout=300, every=0.1)
            home.close()
            home.inst.proc.kill()
            _, error = broken.communicate(timeout=120)
            had = saved.stat().st_size
            report.check("5: the visitor's download fails when home goes away", broken.returncode != 0 and had < direct.bytes,
                         f"curl {broken.returncode} after {had} of {direct.bytes} bytes: {error.strip()}")
            _wait("front noticing", lambda: not _connected(front, world.home_id), timeout=60)
            page = world.visit("package.public.open", {"token": token, "via": world.home_id})
            status, header, text = world.answer(nginx.base() + path)
            report.check("5: front says that home is away, on the page and to the download",
                         page.get("data", {}).get("code") == "proxy_away" and status == 503 and header.get("retry-after") == "30"
                         and "another server" in text, json.dumps([page.get("data"), status, text]))
            home.inst.restart(kill=True)
            _wait("the link back", lambda: _connected(front, world.home_id) and _connected(home, world.front_id), timeout=180)
            resumed = subprocess.run(world.curl(nginx.base() + path, "-o", str(saved), "-C", "-", "-H", f"If-Range: {etag}"),
                                     capture_output=True, text=True, timeout=3600)
            report.check("5: it goes on where it broke off, and the checksum is right",
                         resumed.returncode == 0 and _sha256(saved) == direct.sha256,
                         f"curl {resumed.returncode}: {had} + {saved.stat().st_size - had} bytes {resumed.stderr.strip()}")
            names = _unpacked(saved)
            wanted = {n: _sha256_in_vault(home, n) for n in NAMES}
            report.check("5: it unpacks to the files in the vault, names and all", names == wanted, json.dumps(sorted(names), ensure_ascii=False))

            say("6. switched off on front in the middle of one")
            film = world.send(vault, [f"/{NAMES[0]}"], "One film")
            film_token, film_via = _behind(film["link"])
            film_path = world.visit("package.public.open", {"token": film_token, "via": film_via})["data"]["package"]["download_path"]
            running = Download(world.curl(nginx.base(True) + film_path, "--limit-rate", rate, h2=True))
            _wait("it running", lambda: running.bytes > 2 * MIB, timeout=60, every=0.1)
            front.vh("peer", "proxy-mirror", world.home_id, "--serve", "off")
            running.result(120)
            report.check("6: over HTTP/2 it fails too", running.code != 0, running.facts())
            status, _, _ = world.answer(nginx.base() + film_path)
            page = world.visit("package.public.open", {"token": token, "via": world.home_id})
            report.check("6: the links lead nowhere", status == 404 and page.get("data", {}).get("code") == "package_unavailable",
                         json.dumps([status, page.get("data")]))
            _wait("home being told", lambda: not world.offered(), timeout=30, every=0.3)
            again = world.as_console(lambda session: session.send("package.link", {"id": package["id"]}))
            report.check("6: home gives out no link that leads nowhere", again["data"].get("code") == "proxy_unavailable",
                         json.dumps(again["data"].get("code")))
            world.switch_on()
            whole = Download(world.curl(nginx.base(True) + film_path, h2=True)).result()
            report.check("6: on again, the same link works, and one file comes as it is", whole.sha256 == wanted[NAMES[0]], whole.facts())

            say("7. one that asks for a code")
            mailbox = Mailbox()
            try:
                world.set_up_email(mailbox)
                gated = world.send(vault, [f"/{NAMES[2]}"], "For one address", emails=["oma@example.com"])
                ask = dict(zip(("token", "via"), _behind(gated["link"])))
                page = world.visit("package.public.open", ask)["data"]
                locked, _, _ = world.answer(f"{nginx.base()}/download/package?via={world.home_id}&t={ask['token']}")
                report.check("7: front shows and gives nothing before the code", page == {"status": "email_required"} and locked == 404,
                             json.dumps([page, locked]))
                world.visit("package.public.code", {**ask, "email": "somebody@example.com"})
                challenge = world.visit("package.public.code", {**ask, "email": "oma@example.com"})["data"]
                mail = _wait("the email", lambda: mailbox.mails, timeout=30, every=0.2)
                text = mail[0]["text"]
                code = re.search(r"\b(\d{6})\b", text)
                report.check("7: home sent one email, to the address on the list, with a code and no link", len(mail) == 1 and code
                             and "oma@example.com" in mail[0]["to"][0] and "://" not in text + mail[0]["html"], json.dumps(mail)[:800])
                confirm = {**ask, "session_token": challenge["session_token"], "challenge_id": challenge["challenge_id"]}
                wrong = world.visit("package.public.confirm", {**confirm, "code": f"{(int(code[1]) + 1) % 1000000:06}"})["data"]
                right = world.visit("package.public.confirm", {**confirm, "code": code[1]})["data"]
                small = Download(world.curl(nginx.base() + right.get("package", {}).get("download_path", "/download/package"))).result()
                report.check("7: a wrong code is refused, the right one opens it", wrong.get("code") == "package_code_refused"
                             and right.get("status") == "ready" and small.sha256 == wanted[NAMES[2]], json.dumps([wrong, small.facts()]))
            finally:
                mailbox.close()

            say("8. a sender who may not send through front, who may, and who no longer may")
            account = web_account(home)
            flags = ("--allow-files-share-through_server", "--allow-dirs-share-through_server")
            home.vh("role", "vault", "create", "gift_sender", "--from", "power_user", *flags)

            def role(name: str) -> None:
                home.vh("vault", "role", "assign", str(vault), name, "--user", account[0])

            def as_sender(command: str, payload: dict) -> dict:
                return world.as_console(lambda session: session.send(command, payload), account)["data"]

            wrap = {"vault_id": vault, "name": "From somebody else", "draft": False,
                    "picks": [{"entry_id": world.entry(vault, f"/{NAMES[0]}"), "include": True}]}
            def problem() -> str | None:
                servers = as_sender("share.through.options", {"vault_id": vault}).get("servers", [])
                return next((s["problem"] for s in servers if s["node_id"] == world.front_id), "missing")

            role("power_user")
            offered = problem()
            refused = as_sender("package.create", {**wrap, "through": world.through()})
            report.check("8: without the permission the menu says so and home refuses it",
                         offered == "denied" and refused.get("code") == "proxy_denied", json.dumps([offered, refused]))
            own = as_sender("package.create", wrap)
            report.check("8: an ordinary gift is made as ever, with home's own address",
                         own.get("link", {}).get("origin", "none") is None, json.dumps(own.get("link", {}).get("origin", "none")))
            role("gift_sender")
            offered = problem()
            made = as_sender("package.create", {**wrap, "through": world.through()})
            their_token, their_via = _behind(made.get("link", {"url_path": ""}))
            their = {"token": their_token, "via": their_via}
            their_path = world.visit("package.public.open", their)["data"].get("package", {}).get("download_path", "/download/package")
            whole = Download(world.curl(nginx.base() + their_path)).result()
            report.check("8: with it the gift goes through front", offered is None
                         and made.get("link", {}).get("origin") == nginx.base() and whole.sha256 == wanted[NAMES[0]], whole.facts())
            running = Download(world.curl(nginx.base() + their_path, "--limit-rate", rate))
            _wait("it running", lambda: running.bytes > 2 * MIB, timeout=60, every=0.1)
            role("power_user")
            running.result(120)
            report.check("8: taken away, a running download fails", running.code != 0 and running.bytes < whole.bytes, running.facts())
            status, _, _ = world.answer(nginx.base() + their_path)
            page = world.visit("package.public.open", their)
            report.check("8: and the link leads nowhere", status == 404 and page.get("data", {}).get("code") == "package_unavailable",
                         json.dumps([status, page.get("data")]))
            gift = made.get("package", {}).get("id", "")
            seen = as_sender("package.get", {"id": gift}).get("package", {})
            again = as_sender("package.link", {"id": gift})
            report.check("8: its sender is told, and gets no link", seen.get("through", {}).get("problem") == "denied"
                         and again.get("code") == "proxy_denied", json.dumps([seen.get("through"), again.get("code")]))
            moved = as_sender("package.update", {"id": gift, "through": {"node_id": None, "address": None}})
            new_token, new_via = _behind(moved.get("link", {"url_path": ""}))
            at_home = f"http://127.0.0.1:{home.inst.target.http_port}/download/package?t="
            there = Download(["curl", "-sS", at_home + new_token]).result()
            old = Download(["curl", "-sSf", at_home + their_token]).result()
            report.check("8: moved to home's own address it works again, with a new link", moved.get("link", {}).get("origin", "none") is None
                         and moved.get("package", {}).get("through", {}).get("problem") is None and new_via == ""
                         and there.sha256 == wanted[NAMES[0]] and old.code != 0, there.facts())

            say("9. a folder is browsed, and files are uploaded into one, on front's share page")
            pictures = home.inst.mount / "films" / "Bilder"
            home.sh(f"mkdir -p {shlex.quote(str(pictures))} {shlex.quote(str(home.inst.mount / 'films' / 'Eingang'))}")
            for i in range(PICTURES):
                source = private / f"{i}.png"
                source.write_bytes(_png(320, i * 9))
                os.chmod(source, 0o644)
                home.sh(f"cat {source} > {shlex.quote(str(pictures / f'Bild {i}.png'))}")
            _wait("the pictures sealed", lambda: _sql(home, (
                "SELECT count(*) FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                f"WHERE e.vault_id = {vault} AND e.name LIKE 'Bild %' AND length(f.encryption_iv) = 44")) == str(PICTURES) or None, timeout=120)
            browse = world.share(vault, "/", "access", "share_browse_download", ["metadata", "list", "preview", "download"])
            film_at = quote(f"/{NAMES[0]}")

            async def look(page: Page) -> dict:
                seen: dict = {"open": (await page.open())["data"]}
                seen["top"] = (await page.ask("fs.list", {"path": "/"}))["data"]
                seen["folder"] = (await page.ask("fs.list", {"path": f"/{FOLDER}"}))["data"]
                bilder = (await page.ask("fs.list", {"path": "/Bilder"}))["data"]["files"]
                start = time.monotonic()
                seen["thumbs"] = await page.many([("GET", f"/preview?share=1&entry={f['id']}&size=128") for f in bilder])
                seen["seconds"] = time.monotonic() - start
                seen["outside"] = page.http("GET", "/download/content?path=/&vault_id=1")[0]
                seen["film"] = await asyncio.to_thread(lambda: Download(world.curl(
                    f"{nginx.base(True)}/download?share=1&path={film_at}", "-H", f"Cookie: {page.cookies}", h2=True)).result())
                seen["part"] = page.http("GET", f"/download/content?share=1&path={film_at}", None, {"Range": "bytes=1000-1999"})
                return seen

            with watched() as meter:
                seen = world.on_page(browse, look)
            measured["browsing"] = {"film": seen["film"].facts(), "thumbnails": PICTURES, "thumbnails_seconds": round(seen["seconds"], 2), **meter.result}
            names = {f["name"] for f in seen["top"].get("files", [])}
            report.check("9: the page shows home's folder", seen["open"].get("status") == "ready" and names == {FOLDER, "Bilder", "Eingang"}
                         and {f["name"] for f in seen["folder"].get("files", [])} >= {FILM, "plain.txt"}, json.dumps([seen["open"], sorted(names)], ensure_ascii=False)[:800])
            report.check(f"9: {PICTURES} thumbnails at once are pictures", all(s == 200 and h.get("content-type") == "image/jpeg" and b[:2] == b"\xff\xd8"
                                                                                for s, h, b in seen["thumbs"]), json.dumps([[s, h.get("content-type"), len(b)] for s, h, b in seen["thumbs"]][:6]))
            status, header, body = seen["part"]
            report.check("9: a film comes whole, and a piece of it", seen["film"].sha256 == wanted[NAMES[0]] and status == 206 and len(body) == 1000
                         and header.get("content-disposition", "").startswith("inline"), seen["film"].facts() + " " + json.dumps(header))
            report.check("9: nothing but the link's own", seen["outside"] in (401, 403, 404), str(seen["outside"]))
            report.check("9: browsing leaves front's memory flat and its disk alone", flat(meter.result) and dry(meter.result), json.dumps(meter.result))

            sent = private / "sent.bin"
            size = max(size_mib // 2, 32) * MIB
            inbox = world.share(vault, "/Eingang", "upload", "share_upload_dropbox", ["upload"], max_upload_size_bytes=size, max_upload_total_bytes=3 * size)
            subprocess.run(f"openssl enc -aes-128-ctr -K {7:032x} -iv {0:032x} -in /dev/zero 2>/dev/null | head -c {size} > {sent}", shell=True, check=True)

            async def upload(page: Page, kill: bool) -> dict:
                name = "während home ausfiel.bin" if kill else "Film aus 1994.bin"
                seen: dict = {"open": (await page.open())["data"].get("status")}
                status, _, body = page.http("POST", "/upload/sessions?share=1", json.dumps({"files": [
                    {"file_id": "f", "path": f"/{name}", "filename": name, "size_bytes": size, "duplicate_policy": "reject"}]}).encode(),
                    {"Content-Type": "application/json"})
                begun = json.loads(body)
                if status != 201:
                    raise DrillError(f"no upload session: {status} {body[:300]!r}")
                part, at = 8 * MIB, f"/upload/sessions/{begun['upload_id']}"
                data = sent.read_bytes()

                async def send(offsets: list[int]) -> dict[int, tuple]:
                    out = {}
                    for i in range(0, len(offsets), 4):
                        some = offsets[i:i + 4]
                        answers = await page.many([("PUT", f"{at}/files/f?share=1&offset={o}", data[o:o + part], {
                            "Content-Type": "application/octet-stream",
                            "Content-Digest": f"sha-256=:{base64.b64encode(hashlib.sha256(data[o:o + part]).digest()).decode()}:"}) for o in some])
                        out.update(zip(some, answers))
                    return out

                offsets = list(range(0, size, part))
                if kill:
                    await send(offsets[:1])
                    home.close()
                    home.inst.proc.kill()
                    seen["away"] = {o: a[0] for o, a in (await send(offsets[1:2])).items()}
                    seen["list"] = (await page.ask("share.session.open", {"public_token": page.token, "via": page.via}))["data"].get("code")
                    await asyncio.to_thread(home.inst.restart, kill=True)
                    await asyncio.to_thread(_wait, "the link back", lambda: _connected(front, world.home_id) and _connected(home, world.front_id), 180)
                    status, _, body = page.http("GET", f"{at}?share=1")
                    seen["again"] = [status, (await page.open())["data"].get("status")]
                    offsets = offsets[1:]
                start = time.monotonic()
                answers = await send(offsets)
                seen["parts"], seen["seconds"] = sorted({a[0] for a in answers.values()}), round(time.monotonic() - start, 1)
                if seen["parts"] != [200]:
                    seen["refused"] = next(a[2][:300].decode(errors="replace") for a in answers.values() if a[0] != 200)
                for _ in range(120):
                    status, header, body = page.http("POST", f"{at}/finish?share=1", b"{}", {"Content-Type": "application/json"})
                    if status != 202:
                        break
                    await asyncio.sleep(float(header.get("retry-after", 1)))
                seen["finish"] = [status, body[:300].decode(errors="replace") if status != 200 else ""]
                return seen

            with watched() as meter:
                seen = world.on_page(inbox, lambda page: upload(page, False))
            measured["upload"] = {"mib": size // MIB, "seconds": seen["seconds"], **meter.result}
            landed = _wait("the file in the vault", lambda: (home.inst.mount / "films/Eingang/Film aus 1994.bin").is_file() or None, timeout=60)
            report.check(f"9: {size // MIB} MiB uploaded through front lie in the vault as they were sent",
                         bool(landed) and seen["finish"][0] == 200 and _sha256_in_vault(home, "Eingang/Film aus 1994.bin") == _sha256(sent), json.dumps(seen))
            report.check("9: an upload leaves front's memory flat and its disk alone", flat(meter.result) and dry(meter.result), json.dumps(meter.result))
            seen = world.on_page(inbox, lambda page: upload(page, True))
            report.check("9: with home gone the upload stops, and the page says why", set(seen["away"].values()) == {503} and seen["list"] == "proxy_away",
                         json.dumps(seen))
            report.check("9: with home back it goes on, and arrives whole", seen["finish"][0] == 200
                         and _sha256_in_vault(home, "Eingang/während home ausfiel.bin") == _sha256(sent), json.dumps(seen))

            # A film of 90 GB over a home connection: longer than a visit (an hour) and than the clean-up waits (six), and the laptop sleeps.
            open_end = world.share(vault, "/Eingang", "upload", "share_upload_dropbox", ["upload"])
            data, part, name = sent.read_bytes(), 8 * MIB, "Film ohne Grenze.bin"
            share_id = open_end["share"]["id"]

            def put(page: Page, at: str, offset: int) -> int:
                piece = data[offset:offset + part]
                return page.http("PUT", f"{at}/files/f?share=1&offset={offset}", piece, {
                    "Content-Type": "application/octet-stream",
                    "Content-Digest": f"sha-256=:{base64.b64encode(hashlib.sha256(piece).digest()).decode()}:"})[0]

            async def begin(page: Page) -> dict:
                await page.open()
                status, _, body = page.http("POST", "/upload/sessions?share=1", json.dumps({"files": [
                    {"file_id": "f", "path": f"/{name}", "filename": name, "size_bytes": size, "duplicate_policy": "reject"}]}).encode(),
                    {"Content-Type": "application/json"})
                if status != 201:
                    raise DrillError(f"a link without a limit refuses {size // MIB} MiB: {status} {body[:300]!r}")
                at = f"/upload/sessions/{json.loads(body)['upload_id']}"
                first = put(page, at, 0)
                _sql(home, f"UPDATE share_session SET expires_at = now() + interval '15 seconds' WHERE share_id = '{share_id}'")
                _sql(home, f"UPDATE share_upload SET started_at = now() - interval '7 hours' WHERE share_id = '{share_id}'")
                return {"at": at, "page": page, "parts": [first, put(page, at, part)]}

            async def go_on(page: Page, seen: dict) -> dict:
                page.session = seen["page"].session
                out = {"open": (await page.open())["data"].get("status")}
                status, _, body = page.http("GET", f"{seen['at']}?share=1")
                out["kept"] = [status, json.loads(body)["files"][0]["ranges"] if status == 200 else body[:200].decode(errors="replace")]
                out["parts"] = sorted({put(page, seen["at"], o) for o in range(2 * part, size, part)})
                for _ in range(120):
                    status, header, body = page.http("POST", f"{seen['at']}/finish?share=1", b"{}", {"Content-Type": "application/json"})
                    if status != 202:
                        break
                    await asyncio.sleep(float(header.get("retry-after", 1)))
                return out | {"finish": [status, body[:300].decode(errors="replace") if status != 200 else ""]}

            begun = world.on_page(open_end, begin)
            left = int(_sql(home, f"SELECT min(extract(epoch FROM expires_at - now()))::bigint FROM share_session WHERE share_id = '{share_id}'"))
            report.check("9: a link without a limit takes a large file, and every part keeps the visit open for another day",
                         begun["parts"] == [200, 200] and left > 23 * 3600, f"{begun['parts']} {left} s left")
            # The part itself may come back as nginx's 502: front refuses it before it has read it. The page then asks for the status.
            cut_off = [put(begun["page"], begun["at"], 2 * part), begun["page"].http("GET", f"{begun['at']}?share=1")[0]]
            report.check("9: a visitor whose connection broke is told to come in again", cut_off[0] in (401, 502) and cut_off[1] == 401, str(cut_off))
            seen = world.on_page(open_end, lambda page: go_on(page, begun))
            report.check("9: let in again, the upload goes on where it was, hours later, and arrives whole", seen["kept"] == [200, [[0, 2 * part]]]
                         and seen["parts"] == [200] and seen["finish"][0] == 200 and _sha256_in_vault(home, f"Eingang/{name}") == _sha256(sent), json.dumps(seen))
            report.check("9: and home has it down as complete", _sql(home, f"SELECT status FROM share_upload WHERE share_id = '{share_id}'").strip() == "complete")

            say("10. what front's admin sees of it, ends, and home's speed limit")
            made = world.share(vault, f"/{NAMES[0]}", "download", "share_download_only", ["metadata", "download"], target_type="file")
            link_id, link_path = made["share"]["id"], made["url_path"]

            def listed() -> str:
                return front.vh("peer", "proxy-mirror", world.home_id, "--links").stdout

            before = int(_sql(front, "SELECT coalesce(sum(bytes), 0) FROM share_traffic"))
            whole = Download(world.curl(nginx.base() + link_path)).result()
            table = _wait("the download in front's list", lambda: (text if link_id in (text := listed()) else None), timeout=30)
            counted = _wait("it counted", lambda: (n if (n := int(_sql(front, "SELECT sum(bytes) FROM share_traffic")) - before) >= whole.bytes else None), timeout=30)
            report.check("10: front lists what goes through it, with the names it asks home for",
                         all(one["share"]["id"] in table for one in (made, browse, inbox)) and package["name"] in table and package["id"] in table, table[-1500:])
            report.check("10: and counts it, to the byte", counted == whole.bytes and whole.sha256 == wanted[NAMES[0]], f"{counted} of {whole.bytes}")

            running = Download(world.curl(nginx.base() + link_path, "--limit-rate", rate))
            other = Download(world.curl(nginx.base() + path, "--limit-rate", rate))
            _wait("both running", lambda: min(running.bytes, other.bytes) > 2 * MIB, timeout=60, every=0.1)
            start = time.monotonic()
            front.vh("peer", "proxy-mirror", world.home_id, "--stop", link_id)
            running.result(60)
            ended = time.monotonic() - start
            report.check("10: a link ended at front ends its download within seconds, and no other", running.code != 0 and running.bytes < whole.bytes
                         and ended < 10 and other.result().sha256 == direct.sha256, f"{running.facts()} after {ended:.1f} s; {other.facts()}")

            def standing_of() -> str | None:
                return world.as_console(lambda session: session.must("share.link.get", {"id": link_id}))["share"]["through"]["problem"]

            status, _, _ = world.answer(nginx.base() + link_path)
            report.check("10: it leads nowhere, and home says who ended it", status == 404 and _wait("home being told", lambda: standing_of() == "stopped", timeout=30),
                         f"{status} {standing_of()}")
            front.close()
            front.inst.restart(kill=True)
            _wait("the link back", lambda: _connected(front, world.home_id) and _connected(home, world.front_id), timeout=180)
            world.as_console(lambda session: session.must("share.link.update", {"id": link_id, "name": "again"}))
            status, _, _ = world.answer(nginx.base() + link_path)
            report.check("10: it stays ended after a restart, whatever home does", status == 404 and standing_of() == "stopped", str(status))
            front.vh("peer", "proxy-mirror", world.home_id, "--allow-link", link_id)
            again = Download(world.curl(nginx.base() + link_path)).result()
            report.check("10: allowed again, the same link works", again.sha256 == whole.sha256, again.facts())

            limit = max(size_mib // 32, 2)
            home.vh("peer", "proxy-mirror", world.front_id, "--speed", f"{limit}MiB")
            two = [Download(world.curl(nginx.base(h2) + link_path, "--max-time", "18", h2=h2)) for h2 in (False, True)]
            time.sleep(5)
            at, start = sum(d.bytes for d in two), time.monotonic()
            time.sleep(10)
            speed = (sum(d.bytes for d in two) - at) / (time.monotonic() - start) / MIB
            for d in two:
                d.result()
            measured["speed_limit"] = {"limit_mib_s": limit, "two_downloads_mib_s": round(speed, 2)}
            report.check("10: two downloads share home's speed limit, within a tenth", abs(speed - limit) < limit / 10, f"{speed:.2f} of {limit} MiB/s")
            home.vh("peer", "proxy-mirror", world.front_id, "--speed", "off")

            say("11. front's quota: refused before it starts, and what has started ends")
            taken = int(_sql(front, "SELECT sum(bytes) FROM share_traffic"))
            volume = taken // MIB + 1 + whole.bytes // MIB * 3 // 2
            config = front.inst.run_dir / "config.yaml"
            config.write_text(config.read_text().replace("sharing: {", (
                f"sharing: {{enable_max_share_bandwidth: true, max_share_bandwidth_volume: {volume}MiB, max_share_bandwidth_period: 1d, ")))
            front.close()
            front.inst.restart(kill=True)
            _wait("the link back", lambda: _connected(front, world.home_id) and _connected(home, world.front_id), timeout=180)
            saved = private / "quota.bin"
            command = world.curl(nginx.base() + link_path, "-o", str(saved), "--limit-rate", rate)
            broken = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _wait("a third of it", lambda: saved.exists() and saved.stat().st_size > whole.bytes // 3, timeout=300, every=0.1)
            cp = subprocess.run(world.curl(nginx.base() + link_path, "-D", "-"), capture_output=True, text=True, errors="replace", timeout=90)
            head, _, text = cp.stdout.replace("\r\n", "\n").partition("\n\n")
            said = dict(part.split("=") for part in (re.search(r"(?mi)^x-vaulthalla-quota: (.*)$", head) or [None, ""])[1].split("; ") if "=" in part)
            report.check("11: a second that has no room is refused before it starts, with all the numbers", " 503" in head.split("\n")[0]
                         and re.search(r"(?mi)^retry-after: \d+$", head) is not None and int(said.get("needs", 0)) == whole.bytes
                         and int(said.get("volume", 0)) == volume * MIB and 0 < int(said.get("left", 0)) < whole.bytes and "room" in said
                         and said.get("reference", "?") in text and "sharing.max_share_bandwidth_volume" in text, head + "\n" + text)
            question = subprocess.run(world.curl(nginx.base() + link_path, "-I"), capture_output=True, text=True, timeout=90).stdout
            browser = subprocess.run(world.curl(nginx.base() + link_path, "-i", "-H", "Accept: text/html,application/xhtml+xml"), capture_output=True, text=True, timeout=90).stdout
            report.check("11: a question without a body says it too, and a browser is sent to the link's page",
                         said.get("reference", "?") in question and " 303" in browser.split("\n")[0] and "/share#" in browser and world.home_id in browser, browser[:600])
            broken.kill()
            broken.wait()
            had = saved.stat().st_size
            resumed = subprocess.run(world.curl(nginx.base() + link_path, "-o", str(saved), "-C", "-"), capture_output=True, text=True, timeout=600)
            report.check("11: one that had started and broke off goes on to its end", resumed.returncode == 0 and _sha256(saved) == whole.sha256,
                         f"curl {resumed.returncode}: {had} + {saved.stat().st_size - had} of {whole.bytes} {resumed.stderr.strip()}")
            log = front.inst.log_path.read_text(errors="replace") + "".join(f.read_text(errors="replace") for f in front.inst.run_dir.glob("log/*") if f.is_file())
            seen = world.as_console(lambda session: session.must("share.link.get", {"id": link_id}))["share"]["transfers"]
            # One that was running already says nothing about room for whoever was refused.
            report.check("11: the reference is in front's log, and home shows the refusal until another download starts",
                         said.get("reference", "?") in log and (seen["refused"] or {}).get("reference") == said.get("reference"), json.dumps(seen)[:900])
            again = subprocess.run(world.curl(nginx.base() + link_path, "-I"), capture_output=True, text=True, timeout=90).stdout
            report.check("11: the next one is refused, and home hears why", " 503" in again.split("\n")[0] and _wait("home being told", lambda: world.as_console(
                lambda session: session.must("share.link.get", {"id": link_id}))["share"]["transfers"]["refused"], timeout=30)["needs"] == whole.bytes, again[:400])
            table = listed()
            report.check("11: front's list has the quota", "quota" in table.lower(), table[:600])

            say("12. what front knows of it afterwards; unlinked")
            logs = b"".join(f.read_bytes() for f in [front.inst.log_path, *front.inst.run_dir.glob("log/*"), nginx.dir / "logs/access.log"]
                            if f.is_file())
            known = [word for word in (token, browse["public_token"], inbox["public_token"], "Film", "Filme", "Oma", "oma@", "Bild", "Eingang") if word.encode() in logs]
            report.check("12: no name and no token in front's log and access log", not known and b"/download/package" in logs, str(known))
            report.check("12: front's database has no package, no share link and no file",
                         _sql(front, "SELECT (SELECT count(*) FROM share_package) + (SELECT count(*) FROM share_link) + "
                                     "(SELECT count(*) FROM files) + (SELECT count(*) FROM vault WHERE name = 'films')") == "0")
            home.vh("peer", "unlink", world.front_id)
            _wait("front being told", lambda: not _live(front, world.home_id) or None, timeout=30)
            status, _, _ = world.answer(nginx.base() + path)
            report.check("12: unlinked, there is nothing to be had", status == 404, str(status))
            for who, node in (("home", home), ("front", front)):
                report.check(f"12: {who} is healthy at the end", node.inst.alive(), node.inst.log_tail(5))
    except (DrillError, subprocess.SubprocessError, OSError, ValueError) as error:
        report.check("the drill ran to its end", False, f"{type(error).__name__}: {error}"[:1500])
    summary["checks"] = report.checks
    summary["ok"] = report.ok
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    if not keep:
        for entry in private.iterdir():
            if entry != out:
                shutil.rmtree(entry) if entry.is_dir() else entry.unlink()
    return report.ok, summary


def _behind(link: dict) -> tuple[str, str]:
    """What a browser takes from a link: the token, and the server that has the package."""
    token, _, via = link["url_path"].removeprefix("/gift#").partition(".")
    return token, via


def _sha256_in_vault(node: Node, name: str) -> str:
    quoted = shlex.quote(str(node.inst.mount / "films" / name))
    return node.sh(f"sha256sum < {quoted}", timeout=1800).stdout.split()[0]

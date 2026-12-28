"""The rehearsal's servers: whole systems in containers, each on a disk image of its own.

A server is an ext4 image with an Ubuntu system on it, run under systemd by rootful podman on a network without a way
out (`--internal`): it can reach the other server and the drill's fake bucket on this host, and nothing else. That one
disk makes the hard cases plain:

  a full disk        fill the image: apt, PostgreSQL and the vaults share it, as on a real host
  a power cut        shut the file system down without flushing its log (EXT4_IOC_SHUTDOWN), kill the container, mount
                     it again: what was not on the disk is gone, as after a real one
  the same again     copy the image: every interruption starts from the same seeded servers

Nothing on the host is shared but the kernel. The servers see no TPM of the host (the package sets up its own swtpm),
run under an AppArmor profile of their own (upgrade/apparmor.profile says why) and have bounded memory. Everything the
drill makes carries the run's name, and close() removes exactly that.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import struct
import subprocess
import threading
import time
from pathlib import Path

ASSETS = Path(__file__).resolve().parents[2] / "upgrade"
BASE_IMAGE = "localhost/vhh-upgrade-base"
PROFILE = "vhh-upgrade-rehearsal"
PREFIX = "vhh-up-"
CACHE = Path("/var/cache/vhh-upgrade")
AGENT = "/opt/vhh/agent.py"
OWNER, OWNER_UID = "owner", 1000

_EXT4_IOC_SHUTDOWN = 0x8004587D    # _IOR('X', 125, __u32)
_NO_LOG_FLUSH = 2


class MachineError(RuntimeError):
    pass


def sh(*cmd: str, timeout: float = 120, check: bool = True, stdin: str | bytes | None = None,
       text: bool = True) -> subprocess.CompletedProcess:
    cp = subprocess.run([str(c) for c in cmd], capture_output=True, text=text, timeout=timeout, input=stdin)
    if check and cp.returncode != 0:
        tail = (cp.stdout or "")[-800:] + (cp.stderr or "")[-1200:] if text else repr(cp.stderr[-800:])
        raise MachineError(f"{' '.join(str(c) for c in cmd[:4])} … failed ({cp.returncode}): {tail}")
    return cp


# ---------------------------------------------------------------------------------------------------- packages

def deb_field(deb: Path, field: str) -> str:
    return sh("dpkg-deb", "-f", deb, field).stdout.strip()


def packages_in(folder: Path) -> dict[str, Path]:
    return {deb_field(d, "Package"): d for d in sorted(Path(folder).glob("*.deb"))}


def base_image(debs: list[Path]) -> str:
    """Builds the servers' operating system (cached by podman) with everything these packages depend on."""
    wanted: set[str] = set()
    for deb in debs:
        for clause in deb_field(deb, "Depends").split(","):
            name = clause.split("|")[0].split("(")[0].strip()
            if name and not name.startswith(("vaulthalla", "valkyrianlabs", "libpdfium")):
                wanted.add(name)
    sh("podman", "build", "-q", "-t", BASE_IMAGE, "--build-arg", "VH_DEPENDS=" + " ".join(sorted(wanted)), ASSETS,
       timeout=1800)
    return BASE_IMAGE


# ---------------------------------------------------------------------------------------------------- disks

class Disk:
    """One ext4 image, loop-mounted while its server exists."""

    def __init__(self, image: Path, mount: Path):
        self.image, self.mount = Path(image), Path(mount)

    @property
    def mounted(self) -> bool:
        return os.path.ismount(self.mount)

    def create(self, gib: int) -> None:
        self.image.parent.mkdir(parents=True, exist_ok=True)
        with open(self.image, "wb") as f:
            f.truncate(gib << 30)
        sh("mkfs.ext4", "-q", "-F", "-m", "0", "-E", "lazy_itable_init=0,lazy_journal_init=0", self.image)

    def attach(self) -> None:
        self.mount.mkdir(parents=True, exist_ok=True)
        if not self.mounted:
            sh("mount", "-o", "loop", self.image, self.mount)

    def detach(self, timeout: float = 30) -> None:
        end = time.monotonic() + timeout
        while self.mounted:
            cp = sh("umount", self.mount, check=False)
            if cp.returncode != 0:
                if time.monotonic() > end:
                    raise MachineError(f"umount {self.mount}: {cp.stderr.strip()}")
                time.sleep(0.5)

    def cut_power(self) -> None:
        """From here on nothing more reaches this disk, and what was only in memory never will."""
        fd = os.open(self.mount, os.O_RDONLY)
        try:
            fcntl.ioctl(fd, _EXT4_IOC_SHUTDOWN, struct.pack("I", _NO_LOG_FLUSH))
        finally:
            os.close(fd)

    def copy_to(self, image: Path) -> None:
        if self.mounted:
            raise MachineError("a mounted disk is not copied: stop the server first")
        Path(image).parent.mkdir(parents=True, exist_ok=True)
        sh("cp", "--sparse=always", self.image, image, timeout=900)

    def free_bytes(self) -> int:
        s = os.statvfs(self.mount)
        return s.f_bavail * s.f_frsize

    def size_bytes(self) -> int:
        s = os.statvfs(self.mount)
        return s.f_blocks * s.f_frsize

    def used_bytes(self) -> int:
        s = os.statvfs(self.mount)
        return (s.f_blocks - s.f_bfree) * s.f_frsize


# ---------------------------------------------------------------------------------------------------- the lab

class Lab:
    """The run's private network and its servers. close() removes everything the run made on this host."""

    def __init__(self, run: str, work: Path, subnet: int | None = None, prefer: int = 64):
        """`subnet`: the third number of 10.213.x.0/24, for servers that remember each other's addresses. Without one the
        first free from `prefer` on is taken, so that worlds that should run side by side can start from different ones."""
        self.run, self.work, self.subnet, self.prefer = run, Path(work), subnet, prefer
        self.network = f"{PREFIX}{run}"
        self.servers: list[Server] = []
        self.gateway = ""

    def open(self) -> None:
        if os.geteuid() != 0:
            raise MachineError("the rehearsal runs whole servers in containers: use sudo")
        for tool in ("podman", "mkfs.ext4", "apparmor_parser", "dpkg-deb", "dpkg-scanpackages"):
            if not shutil.which(tool):
                raise MachineError(f"{tool} is missing on this host")
        self.sweep()
        self.work.mkdir(parents=True, exist_ok=True, mode=0o700)
        sh("apparmor_parser", "-r", "-T", ASSETS / "apparmor.profile")
        for third in range(self.prefer, 251) if self.subnet is None else (self.subnet,):   # a free private /24
            subnet = f"10.213.{third}.0/24"
            if f"10.213.{third}." in sh("ip", "-4", "addr").stdout:
                continue
            if sh("podman", "network", "create", "--internal", "--disable-dns", "--subnet", subnet, self.network,
                  check=False).returncode == 0:
                self.gateway, self.subnet = f"10.213.{third}.1", third
                break
        else:
            raise MachineError("no free private network for the rehearsal")
        # The bridge gets its address with the first container; the fake bucket has to listen there before that.
        conf = json.loads(sh("podman", "network", "inspect", self.network).stdout)[0]
        self.bridge = conf["network_interface"]
        self.bridge_up()

    def bridge_up(self) -> None:
        """Podman removes an internal network's bridge with its last container and makes a new one without an address."""
        sh("ip", "link", "add", self.bridge, "type", "bridge", check=False)
        sh("ip", "addr", "replace", f"{self.gateway}/24", "dev", self.bridge)
        sh("ip", "link", "set", self.bridge, "up")

    def sweep(self) -> None:
        """What a killed run of the same name left behind: its containers, its disks, its network. By exact name; nothing
        of another run or another project matches."""
        for name in sh("podman", "ps", "-a", "--format", "{{.Names}}").stdout.split():
            if name.startswith(self.network + "-"):
                sh("podman", "rm", "-f", "-t", "2", name, timeout=60)
        root = str(self.work.resolve()) + "/"
        for line in reversed(Path("/proc/self/mountinfo").read_text().splitlines()):
            if line.split()[4].startswith(root):
                sh("umount", line.split()[4], timeout=60)
        for image in (self.work / "mnt").glob("*") if self.work.is_dir() else ():
            (self.work / f"{image.name}.img").unlink(missing_ok=True)
        if self.network in sh("podman", "network", "ls", "--format", "{{.Name}}").stdout.split():
            bridge = json.loads(sh("podman", "network", "inspect", self.network).stdout)[0]["network_interface"]
            sh("podman", "network", "rm", "-f", self.network)
            sh("ip", "link", "del", bridge, check=False)

    def server(self, name: str, address: int, **kw) -> "Server":
        s = Server(self, name, self.gateway.rsplit(".", 1)[0] + f".{address}", **kw)
        self.servers.append(s)
        return s

    def close(self) -> list[str]:
        """What could not be removed (nothing, normally)."""
        left = []
        for s in self.servers:
            try:
                s.remove()
            except (MachineError, subprocess.TimeoutExpired, OSError) as e:
                left.append(f"{s.name}: {e}")
        sh("podman", "network", "rm", "-f", self.network, check=False)
        sh("ip", "link", "del", self.bridge, check=False) if getattr(self, "bridge", "") else None
        others = sh("podman", "ps", "-a", "--format", "{{.Names}}", check=False).stdout.split()
        if not any(n.startswith(PREFIX) for n in others):
            sh("apparmor_parser", "-R", ASSETS / "apparmor.profile", check=False)
        return left


class Shell:
    """Commands inside a server through one `podman exec` that stays open (agent.py, `shell`): the same place, user, groups,
    limits and profile as one of its own. Those cost a quarter of a second to a second each, since podman notes every one in
    its database on this host's disk, and a stage runs hundreds."""

    GONE = 137   # what `podman exec` says when the server stops under a command

    def __init__(self, opening: list[str]):
        self.proc = subprocess.Popen(opening, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.lock = threading.Lock()
        self.asked: dict[int, tuple[threading.Event, dict]] = {}
        self.count = 0
        self.open = True
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self) -> None:
        try:
            for line in self.proc.stdout:
                said = json.loads(line)
                with self.lock:
                    waiting = self.asked.pop(said["id"], None)
                if waiting:
                    waiting[1].update(said)
                    waiting[0].set()
        except ValueError:   # half a line: the server went away in the middle of it
            pass
        with self.lock:
            self.open = False
            left, self.asked = list(self.asked.values()), {}
        for done, _ in left:
            done.set()

    def run(self, cmd: list[str], *, user: str, env: dict, stdin: str | None, timeout: float) -> subprocess.CompletedProcess | None:
        """None: it is closed, and the command was never sent."""
        done, said = threading.Event(), {}
        with self.lock:
            if not self.open:
                return None
            self.count += 1
            number = self.count
            self.asked[number] = (done, said)
            try:
                self.proc.stdin.write(json.dumps({"id": number, "cmd": cmd, "user": user, "env": env, "stdin": stdin,
                                                  "timeout": timeout}) + "\n")
                self.proc.stdin.flush()
            except OSError:
                self.open = False
                self.asked.pop(number, None)
                return None
        if not done.wait(timeout + 10) or said.get("late"):
            with self.lock:
                self.asked.pop(number, None)
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, said.get("code", self.GONE), said.get("out", ""), said.get("err", ""))

    def close(self) -> None:
        with self.lock:
            self.open = False
        self.proc.kill()
        self.proc.wait()


class Server:
    """One rehearsal server. Commands run inside it; its files are also reachable on this host while it is attached."""

    def __init__(self, lab: Lab, name: str, address: str, *, gib: int = 24, memory: str = "3g", cpus: float = 4):
        self.lab, self.name, self.address = lab, name, address
        self.container = f"{PREFIX}{lab.run}-{name}"
        self.disk = Disk(lab.work / f"{name}.img", lab.work / "mnt" / name)
        self.gib, self.memory, self.cpus = gib, memory, cpus
        self.running = False
        self.shell: Shell | None = None

    # ------------------------------------------------------------------ life
    def create(self) -> None:
        """A fresh disk with the operating system on it. The system is written once per base image and size, and copied."""
        image = sh("podman", "image", "inspect", "--format", "{{.Id}}", BASE_IMAGE).stdout.strip()[-16:]
        kept = CACHE / f"os-{image}-{self.gib}g.img"
        CACHE.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(CACHE / "lock", "w") as lock:   # several servers, and several runs, want it at once
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not kept.exists():
                self._write_system()
                self.disk.detach()
                for old in CACHE.glob("os-*"):
                    old.unlink()
                self.disk.copy_to(kept.with_suffix(".part"))
                kept.with_suffix(".part").rename(kept)
            else:
                self.disk.image.parent.mkdir(parents=True, exist_ok=True)
                sh("cp", "--sparse=always", kept, self.disk.image, timeout=300)
        self.disk.attach()
        root = self.disk.mount
        (root / "etc/hostname").write_text(self.name + "\n")
        (root / "opt/vhh").mkdir(parents=True, exist_ok=True)

    def _write_system(self) -> None:
        self.disk.create(self.gib)
        self.disk.attach()
        source = sh("podman", "create", BASE_IMAGE).stdout.strip()
        try:
            export = subprocess.Popen(["podman", "export", source], stdout=subprocess.PIPE)
            cp = subprocess.run(["tar", "-x", "-p", "--numeric-owner", "--xattrs", "-C", str(self.disk.mount)],
                                stdin=export.stdout, capture_output=True, text=True, timeout=600)
            if export.wait() != 0 or cp.returncode != 0:
                raise MachineError(f"{self.name}: could not write the operating system: {cp.stderr[-400:]}")
        finally:
            sh("podman", "rm", "-f", source, check=False)

    def path(self, inside: str) -> Path:
        """A path of the server as this host sees it."""
        return self.disk.mount / inside.lstrip("/")

    def start(self, timeout: float = 90) -> None:
        self.disk.attach()
        shutil.copy(Path(__file__).with_name("agent.py"), self.path(AGENT))
        self.path("/etc/hosts").write_text("".join(f"{ip}\t{name}\n" for ip, name in (
            ("127.0.0.1", "localhost"), ("::1", "ip6-localhost"), (self.lab.gateway, "bucket"),
            *((s.address, s.name) for s in self.lab.servers))))
        sh("podman", "rm", "-f", "-t", "0", self.container, check=False)
        sh("podman", "run", "-d", "--name", self.container, "--hostname", self.name, "--systemd=always",
           "--network", self.lab.network, "--ip", self.address, "--no-hosts", "--device", "/dev/fuse",
           "--cap-add", "SYS_ADMIN", "--security-opt", f"apparmor={PROFILE}", "--shm-size", "256m",
           "--memory", self.memory, "--memory-swap", self.memory, "--cpus", str(self.cpus), "--log-driver", "none",
           "-e", "LANG=en_US.UTF-8", "--rootfs", self.disk.mount, "/sbin/init")
        self.lab.bridge_up()
        self.running = True
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            state = self.run("systemctl", "is-system-running", check=False, timeout=20).stdout.strip()
            if state in ("running", "degraded"):
                self.shell = Shell(["podman", "exec", "-i", "-u", "root", self.container, "python3", AGENT, "shell"])
                return
            time.sleep(0.5)
        raise MachineError(f"{self.name} did not finish booting (state {state!r})")

    def hang_up(self) -> None:
        if self.shell is not None:
            self.shell.close()
            self.shell = None

    def stop(self) -> None:
        """An orderly shutdown."""
        self.hang_up()
        if self.running:
            sh("podman", "stop", "-t", "90", self.container, timeout=150)
            sh("podman", "rm", "-f", self.container, check=False)
            self.running = False

    def complaints(self, lines: int = 40) -> list[str]:
        """The last different warnings and errors of the daemon, for a report to be read without the server."""
        said = self.run("journalctl", "-u", "vaulthalla.service", "--no-pager", "-o", "cat", check=False).stdout.splitlines()
        return list(dict.fromkeys(x[:400] for x in said if re.search(r"\[(warning|error|critical)\]", x)
                                  and "PriceCatalog" not in x))[-lines:]

    def shut_off(self) -> None:
        """Stop and release the disk, so that it can be copied."""
        self.stop()
        self.disk.detach()

    def lose_power(self) -> None:
        """The disk stops first, then every process: nothing gets to tidy up. start() boots what the disk holds."""
        self.disk.cut_power()
        sh("podman", "kill", "-s", "KILL", self.container, check=False)
        self.hang_up()
        sh("podman", "rm", "-f", "-t", "0", self.container, check=False)
        self.running = False
        self.disk.detach()

    def remove(self) -> None:
        self.hang_up()
        sh("podman", "rm", "-f", "-t", "0", self.container, check=False)
        self.running = False
        self.disk.detach()

    # ------------------------------------------------------------------ commands
    def run(self, *cmd: str, user: str = "root", timeout: float = 120, check: bool = True,
            stdin: str | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
        cp = self.shell.run([str(c) for c in cmd], user=user, env=env or {}, stdin=stdin, timeout=timeout) if self.shell else None
        if cp is None:   # still booting, or going down
            flags = ["-i"] if stdin is not None else []
            for k, v in (env or {}).items():
                flags += ["-e", f"{k}={v}"]
            cp = subprocess.run(["podman", "exec", *flags, "-u", user, self.container, *[str(c) for c in cmd]],
                                capture_output=True, text=True, timeout=timeout, input=stdin)
        if check and cp.returncode != 0:
            raise MachineError(f"{self.name}: {' '.join(str(c) for c in cmd[:5])} failed ({cp.returncode}): "
                               f"{(cp.stdout + cp.stderr)[-1200:]}")
        return cp

    def restart(self) -> None:
        """The service again, and ready. Its limit of ten starts in ten minutes is for a daemon that keeps failing, not
        for a drill in a hurry, so the count starts over."""
        self.run("systemctl", "reset-failed", "vaulthalla.service", check=False)
        if self.run("systemctl", "restart", "vaulthalla.service", check=False, timeout=180).returncode != 0:
            raise MachineError(f"{self.name}: the service did not restart: {self.unit()} {self.journal(lines=30)[-3000:]}")
        self.wait_ready()

    def vh(self, *args: str, user: str = OWNER, timeout: float = 300, check: bool = True,
           stdin: str | None = None) -> subprocess.CompletedProcess:
        return self.run("vh", *args, user=user, timeout=timeout, check=check, stdin=stdin,
                        env={"VAULTHALLA_NONINTERACTIVE": "1", "LANG": "en_US.UTF-8"})

    def vh_json(self, *args: str, **kw):
        out = self.vh(*args, "--json", **kw).stdout
        starts = [i for i in (out.find("{"), out.find("[")) if i >= 0]
        if not starts:
            raise MachineError(f"{self.name}: vh {' '.join(args[:3])} printed no JSON: {out[-300:]}")
        return json.JSONDecoder().raw_decode(out[min(starts):])[0]

    def sql(self, query: str, timeout: float = 120) -> str:
        """As PostgreSQL's own administrator, beside the server."""
        return self.run("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", "vaulthalla", user="postgres", stdin=query,
                        timeout=timeout).stdout.strip()

    def agent(self, task: str, *, user: str = "root", timeout: float = 1800, **args):
        """A task of agent.py inside the server; arguments and result are JSON."""
        out = self.run("python3", AGENT, task, user=user, stdin=json.dumps(args), timeout=timeout).stdout
        return json.loads(out)

    def unit(self, name: str = "vaulthalla.service") -> dict:
        out = self.run("systemctl", "show", name, "-p", "ActiveState,SubState,NRestarts,MainPID,Result", check=False).stdout
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def journal(self, unit: str = "vaulthalla.service", lines: int = 200) -> str:
        return self.run("journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "cat", check=False).stdout

    # ------------------------------------------------------------------ packages
    def publish_packages(self, *folders: Path) -> None:
        """An APT repository on the server's own disk, the way a package becomes available to `apt upgrade`."""
        repo = self.path("/srv/apt")
        repo.mkdir(parents=True, exist_ok=True)
        for folder in folders:
            for deb in sorted(Path(folder).glob("*.deb")):
                if not (repo / deb.name).exists():
                    shutil.copy(deb, repo / deb.name)
        index = subprocess.run(["dpkg-scanpackages", "-m", "."], cwd=repo, capture_output=True, text=True, timeout=120)
        if index.returncode != 0:
            raise MachineError(f"dpkg-scanpackages: {index.stderr[-300:]}")
        (repo / "Packages").write_text(index.stdout)
        (self.path("/etc/apt/sources.list.d") / "rehearsal.list").write_text("deb [trusted=yes] file:/srv/apt ./\n")
        if self.running:
            self.run("apt-get", "update", "-q")

    def apt(self, *args: str, timeout: float = 600, check: bool = True) -> subprocess.CompletedProcess:
        return self.run("apt-get", "-y", "-q", *args, timeout=timeout, check=check,
                        env={"DEBIAN_FRONTEND": "noninteractive", "LANG": "en_US.UTF-8"})

    def version(self) -> str:
        return self.run("dpkg-query", "-W", "-f=${Version} ${db:Status-Abbrev}", "vaulthalla", check=False).stdout.strip()

    def wait_ready(self, timeout: float = 120) -> float:
        """Until the daemon answers `vh status`; how long that took."""
        begin = time.monotonic()
        while time.monotonic() - begin < timeout:
            if self.unit().get("ActiveState") == "active" and self.vh("version", check=False, timeout=30).returncode == 0:
                return time.monotonic() - begin
            time.sleep(0.5)
        raise MachineError(f"{self.name}: the daemon does not answer after {timeout:.0f} s: {self.unit()}\n"
                           f"{self.journal(lines=25)}")

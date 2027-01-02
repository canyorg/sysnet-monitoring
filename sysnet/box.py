"""The box: a download is run where it can do no harm, and somebody watches. No Qt.

Linux: bubblewrap builds the box, strace writes down what the program does, sysnet/cell.py plays the internet. What the
program sees: the installed system (read-only), an invented home folder, and a network in which every address answers and
none is real. What it does not see: the user's files, the real network, the screen, other programs.

It is the same technique that Docker and Flatpak use, and it has the same limit: the kernel is shared with the computer.
Windows has no such tools; there, the Windows Sandbox can be opened with the file in it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

from . import cell
from .probe import LINUX, WIN, clean
from .store import is_number

SECONDS, LARGEST, MEMORY = 45, 400_000_000, 1_500
TOOLS = ("bwrap", "strace", "ip")
PATHS = "/usr/bin:/bin:/usr/sbin:/sbin"
ETC = ("/etc/ld.so.cache", "/etc/alternatives", "/etc/ssl", "/etc/pki", "/etc/ca-certificates", "/etc/crypto-policies", "/etc/fonts", "/etc/java", "/etc/localtime")
POINTS = {"shell": 100, "openshell": 100, "ransom": 100, "miner": 90, "steal": 50, "start": 50, "gone": 40, "fetch": 40, "system": 25, "drop": 25, "debug": 20, "door": 20, "address": 15, "root": 10, "sleep": 10}
DOUBT = 50                                                                          # from here on the user is asked
ERRORS = ("tools", "old", "refused", "kind", "large", "failed", "windows", "arch")
WORST = ("shell", "openshell", "ransom", "miner", "steal", "start", "gone", "fetch")


@dataclass
class Seen:
    """What a program did. lines: [[key, detail]]; texts: x_<key>."""
    error: str = ""
    seconds: float = 0.0
    timed: bool = False
    score: int = 0
    lines: list = field(default_factory=list)

    @property
    def odd(self) -> bool:
        return self.score >= DOUBT

    def as_dict(self) -> dict:
        return {"error": self.error, "seconds": self.seconds, "timed": self.timed, "score": self.score, "lines": self.lines}

    def reasons(self) -> list:
        """The serious ones, as signs for the list of reasons"""
        return [["x_" + k, d] for k, d in self.lines if k in WORST] if self.odd else []


def good(d) -> bool:
    """Is this what as_dict() made? It was read from a file."""
    return isinstance(d, dict) and d.get("error") in ("", *ERRORS) and is_number(d.get("seconds")) and isinstance(d.get("timed"), bool) and is_number(d.get("score")) and isinstance(d.get("lines"), list) and \
        len(d["lines"]) < 400 and all(isinstance(x, list) and len(x) == 2 and all(isinstance(y, str) for y in x) for x in d["lines"])


# ------------------------------------------------- what can be run, and how

def command(path: str, name: str) -> list[str]:
    """How this file is started; "{sample}" stands for it. Empty: it is nothing that runs by itself."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return []
    ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if head.startswith(b"\x7fELF"):
        kind = int.from_bytes(head[16:18], "little")
        library = kind == 3 and re.search(r"\.so(\.|$)", name, re.I)
        fits = LINUX and head[4:5] == b"\x02" and int.from_bytes(head[18:20], "little") == {"x86_64": 62, "aarch64": 183}.get(os.uname().machine)
        return ["{sample}"] if kind in (2, 3) and fits and not library else []
    if head.startswith(b"#!"):
        words = head[2:].split(b"\n")[0].decode("utf-8", "replace").split()
        if words and os.path.basename(words[0]) == "env":
            words = words[next((i for i, w in enumerate(words) if i and not w.startswith("-") and "=" not in w), len(words)):]
        tool = shutil.which(os.path.basename(words[0]), path=PATHS) if words else None
        return [tool, *words[1:3], "{sample}"] if tool else []
    if ending == "desktop" and b"[Desktop Entry]" in head:
        m = re.search(r"^Exec\s*=\s*(.+)$", head.decode("utf-8", "replace"), re.M)
        return ["/bin/sh", "-c", re.sub(r"%[a-zA-Z]", "", m[1]).replace("%%", "%").strip()] if m else []
    tool = {"sh": "bash", "bash": "bash", "run": "bash", "py": "python3", "pl": "perl", "rb": "ruby", "js": "node", "jar": "java"}.get(ending)
    found = shutil.which(tool, path=PATHS) if tool else None
    return [] if not found else [found, "-jar", "{sample}"] if ending == "jar" and head.startswith(b"PK") else [found, "{sample}"] if ending != "jar" else []


# ------------------------------------------------- the box

def missing() -> list[str]:
    return [t for t in TOOLS if not shutil.which(t, path=PATHS)]


def old() -> bool:
    """A bubblewrap that cannot limit how much a program writes"""
    try:
        return b"--size" not in subprocess.run(["/usr/bin/bwrap" if os.path.exists("/usr/bin/bwrap") else "bwrap", "--help"], capture_output=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return True


def system() -> list[str]:
    """The installed programs, read-only"""
    out = ["--ro-bind", "/usr", "/usr"]
    for name in ("lib", "lib64", "lib32", "bin", "sbin"):
        if os.path.islink(f"/{name}"):
            out += ["--symlink", os.readlink(f"/{name}"), f"/{name}"]
        elif os.path.isdir(f"/{name}"):
            out += ["--ro-bind", f"/{name}", f"/{name}"]
    if os.path.isdir("/usr/local"):                                                 # the user's own additions are nobody's business
        out += ["--tmpfs", "/usr/local"] if not python().startswith("/usr/local") else []
    return out


def python() -> str:
    for path in ("/usr/bin/python3", "/bin/python3"):
        if os.access(path, os.X_OK):
            return os.path.realpath(path)
    return os.path.realpath(sys.executable)


def fence() -> list[str]:
    """Limits for memory, processor and number of processes, where systemd grants them to the user"""
    run = shutil.which("systemd-run", path=PATHS)
    if not run or not os.environ.get("XDG_RUNTIME_DIR"):
        return []
    cmd = [run, "--user", "--scope", "--quiet", "--collect", "-p", f"MemoryMax={MEMORY}M", "-p", "MemorySwapMax=0", "-p", "TasksMax=500", "-p", "CPUQuota=200%", "--"]
    try:
        return cmd if subprocess.run([*cmd, "true"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL).returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired):
        return []


def outer(sample: str, order: dict) -> list[str]:
    here = str(Path(cell.__file__).resolve())
    etc = [x for p in ETC if os.path.exists(p) for x in ("--ro-bind", p, "/host" + p)]
    return [shutil.which("bwrap", path=PATHS) or "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--uid", "0", "--gid", "0", "--hostname", "box", "--cap-drop", "ALL", "--cap-add", "CAP_NET_ADMIN",
            "--cap-add", "CAP_NET_BIND_SERVICE", "--cap-add", "CAP_SETFCAP", "--clearenv", "--setenv", "PATH", PATHS, "--setenv", "LANG", "C.UTF-8", *system(), *etc, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run", "--size", "1200000000", "--tmpfs", cell.STAGE,
            "--ro-bind", here, "/cell.py", "--ro-bind", sample, "/sample", "--chdir", "/", "--", python(), "-I", "-S", "-B", "/cell.py", "watch", json.dumps(order)]


def raw(path: str, name: str, words: list[str], seconds=SECONDS, cancel: threading.Event | None = None, fenced: list[str] | None = None) -> dict | None:
    """Runs it and returns what cell.py reports, None if the box could not be built"""
    name = re.sub(r"[^\w.+-]", "_", name)[-80:].lstrip("-.") or "sample"
    order = {"name": name, "command": words, "seconds": seconds, "python": python(), "system": system(), "etc": [p for p in ETC if os.path.exists(p)]}
    cmd = [*(fence() if fenced is None else fenced), *outer(path, order)]
    out, end = bytearray(), time.monotonic() + seconds + 40
    try:
        job = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, preexec_fn=lambda: os.nice(10))     # noqa: PLW1509

        def read():
            while part := job.stdout.read(65536):
                if len(out) < 8_000_000:
                    out.extend(part)
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        while job.poll() is None:
            if time.monotonic() > end or cancel and cancel.is_set():
                job.kill()                                                          # the first process of the box dies with it, and so does everything inside
                break
            time.sleep(0.1)
        job.wait()
        reader.join(5)
        job.stdout.close()
        found = json.loads(bytes(out).decode("utf-8", "replace"))
        return found if isinstance(found, dict) and found.get("began") else None
    except (OSError, ValueError):
        return None


_works: str | None = None
_lock = threading.Lock()


def able(again=False) -> str:
    """"" when programs can be run here, otherwise why not. Tried out once with a harmless script; takes a second."""
    global _works
    with _lock:
        if _works is None or again or _works == "tools":
            _works = "windows" if not LINUX else "arch" if os.uname().machine not in cell.DENY else "tools" if missing() else "old" if old() else try_out()
        return _works


def try_out() -> str:
    with tempfile.TemporaryDirectory(prefix="sysnet-box-") as d:
        probe = Path(d) / "probe.sh"
        probe.write_text("#!/bin/sh\necho works\n")
        found = raw(str(probe), "probe.sh", ["/bin/sh", "{sample}"], 10)
        return "" if found and "works" in str(found.get("said")) else "refused"


def run(path: str, name: str = "", seconds=SECONDS, cancel: threading.Event | None = None) -> Seen:
    """Runs a file in the box and says what it did"""
    name = name or os.path.basename(path)
    if state := able():
        return Seen(state)
    words = command(path, name)
    if not words:
        return Seen("kind")
    try:
        if os.path.getsize(path) > LARGEST:
            return Seen("large")
    except OSError:
        return Seen("failed")
    found = raw(path, name, words, seconds, cancel)
    if found and not found.get("started"):
        return Seen("kind")
    try:
        return judge(found) if found else Seen("failed")
    except (KeyError, TypeError, ValueError, AttributeError):
        return Seen("failed")


# ------------------------------------------------- what it means

MINES = re.compile(r'"method"\s*:\s*"(mining\.|login|eth_submit)|stratum', re.I)


def judge(found: dict) -> Seen:
    lines, score = [], 0

    def say(key: str, detail="", points: int | None = None):
        nonlocal score
        if len(lines) < 120:
            lines.append([key, clean(str(detail), 300)])
        score += POINTS.get(key, 0) if points is None else points
    calls = [c for c in found["calls"] if isinstance(c, dict)]

    def where(c):
        return f"{c['name'] or c['address']}:{c['port']}" + ("" if c.get("way") != "udp" else " (UDP)") + (f" ×{c['times']}" if c["times"] > 1 else "")
    shells = [c for c in calls if c.get("shell")]
    for c in shells[:3]:
        say("shell", where(c), POINTS["shell"] if c is shells[0] else 0)
    if not shells and found["shells"] and calls:
        say("shell", f"{where(calls[0])} → {found['shells'][0]}")
    for d in [d for d in found["doors"] if d["shell"]][:3]:
        say("openshell", d["port"])
    if found["papers"] >= 3:
        say("ransom", found["papers"])
    miners = [c for c in calls if MINES.search(str(c.get("said", "")))]
    if miners:
        say("miner", where(miners[0]))
    if found["read"]:
        say("steal", ", ".join(found["read"]))
    if found["start"]:
        say("start", ", ".join(found["start"][:5]))
    if found["second"]:
        say("fetch", "")
    if found["self_gone"]:
        say("gone", "")
    dropped = list(dict.fromkeys(found["dropped"]))
    if dropped and not found["second"]:
        say("drop", ", ".join(dropped[:5]))
    if found["denied"]:
        say("system", ", ".join(found["denied"][:5]))
    if found["root"]:
        say("root", found["root"][0])
    if found["watched"]:
        say("debug")
    if found["slept"] >= 20:
        say("sleep", f"{found['slept']:.0f} s")
    for n, d in enumerate([d for d in found["doors"] if not d["shell"]][:5]):
        say("door", d["port"], None if not n else 0)
    naked = [c for c in calls if not c["name"] and re.fullmatch(r"[\d.]+", c["address"]) and not re.match(r"(10|127|192\.168|169\.254|172\.(1[6-9]|2\d|3[01])|22[4-9]|23\d|255)\.", c["address"])]
    for c in [c for c in calls if not c.get("shell")][:25]:
        say("call", where(c), 0)
    if naked:
        say("address", where(naked[0]))
    for name in found["names"][:10]:
        say("name", name)
    if not calls and not found["names"]:
        say("nonet")
    new = [f for f in found["new"]]
    for f in new[:25]:
        say("new", f"{f['path']} ({f['size']} B)" + (" ▶" if f["runs"] else ""))
    if found["count"] > 25:
        say("more", found["count"] - 25)
    touched = [p for p in found["changed"] + found["lost"] if not found["self_gone"] or not p.startswith(cell.DOWNLOADS + "/")]
    for p in touched[:10]:
        say("changed", p)
    if not new and not touched:
        say("nofiles")
    runs = list(dict.fromkeys(r[1] or r[0] for r in found["runs"]))
    for r in runs[:12]:
        say("runs", r)
    if re.search(r"cannot open display|could not connect to display|no display|\$DISPLAY|XDG_RUNTIME_DIR|wayland|GLFW|failed to initialize gtk|gtk_init|No usable sandbox", str(found["said"]), re.I):
        say("screen")
    return Seen("", float(found["seconds"]), bool(found["timed"]), min(score, 300), lines)


def judge_lines(lines: list) -> Seen:
    """For the tests and the pictures of the guide"""
    return Seen("", 3.0, False, sum(POINTS.get(k, 0) for k, _ in lines), lines)


# ------------------------------------------------- Windows

def windows_sandbox() -> str:
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsSandbox.exe") if WIN else ""
    return path if path and os.path.isfile(path) else ""


def sandbox_file(folder: str) -> str:
    """Settings for the Windows Sandbox: this folder, read-only, and no way out"""
    off = "".join(f"<{x}>Disable</{x}>" for x in ("Networking", "VGpu", "AudioInput", "VideoInput", "PrinterRedirection", "ClipboardRedirection"))
    return f"<Configuration>{off}<ProtectedClient>Enable</ProtectedClient><MappedFolders><MappedFolder><HostFolder>{escape(folder)}</HostFolder>" \
           r"<SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Check</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder></MappedFolders></Configuration>"


def open_sandbox(path: str, name: str, folder: Path) -> bool:
    """Windows: a throw-away Windows with a copy of this file on its desktop"""
    tool = windows_sandbox()
    if not tool:
        return False
    place = Path(folder) / "sandbox"
    shutil.rmtree(place, ignore_errors=True)
    (place / "file").mkdir(parents=True)
    shutil.copyfile(path, place / "file" / (re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "sample"))
    settings = place / "check.wsb"
    settings.write_text(sandbox_file(str(place / "file")), encoding="utf-8")
    subprocess.Popen([tool, str(settings)])
    return True

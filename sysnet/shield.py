"""The protection: new downloads wait in a closed room until they are examined, new programs are looked at as they
appear, and the whole computer can be scanned. No Qt.

Shield.look() is called once a second and only notices things; Shield.work() runs in a thread of its own and examines.
Nothing outside the downloads is touched unless the user has switched on that SysNet may intervene.
"""
from __future__ import annotations

import functools
import itertools
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from . import box, engines, scan, vault
from .ioc import SAFE_PLACE
from .probe import LINUX, WIN, clean
from .scan import BAD, FINE, ODD
from .store import _JsonFile, is_number

UNFINISHED = re.compile(r"\.(part|crdownload|download|partial|opdownload|aria2|!ut|!qb|tmp|temp|filepart)$|^\.|^~\$|^Unconfirmed \d+", re.I)
CHECKING, ASKING, HELD_STATES = "checking", "ask", ("checking", "ask")
RELEASED, LOCKED, LEFT, GONE = "released", "locked", "left", "gone"                 # given back, quarantine, lies where it was, no longer there
STATES = (CHECKING, ASKING, RELEASED, LOCKED, LEFT, GONE)
ROWS, SEEN = 1500, 4000
MANY = 5                                                                            # scanners at VirusTotal that settle it
LARGE = 2_000_000_000                                                               # larger files are examined where they are
OPTIONS = {"downloads": True, "active": True, "usb": True, "trap": True, "weekly": True, "respond": False, "box": False, "ask": True, "hash": False, "programs": True, "documents": False, "days": 90}
# box: are downloaded programs run in the box (box.py) before they are handed out? ask: may VirusTotal get the fingerprint; programs, documents: may the file itself be uploaded when nobody knows it there?


@dataclass
class Result:
    verdict: str = FINE
    why: list = field(default_factory=list)                                         # [[key, detail]]; texts: s_<key>
    report: scan.Report = field(default_factory=scan.Report)
    engine: str = ""                                                                # what the local scanner said: "", "clean", or the name
    opinion: engines.Opinion | None = None
    box: box.Seen | None = None

    @property
    def reasons(self) -> list:
        return [*(self.box.reasons() if self.box else []), *self.why, *self.report.signs][:25]


def decide(report: scan.Report, hits: list[engines.Hit], listed: str, opinion: engines.Opinion | None) -> tuple[str, list]:
    """Who is believed: the scanners; the own analysis may only doubt."""
    why, verdict = [], report.verdict
    if report.verdict == ODD and opinion and opinion.known and opinion.total >= 40 and not opinion.bad and not opinion.odd:
        verdict = FINE                                                              # unusual, but seventy scanners know it and have nothing against it
        why.append(["vt_clears", str(opinion.total)])
    for h in hits:
        unwanted = re.match(r"(PUA|PUP|Win\.Adware|Adware)\b", h.name, re.I)
        why.append(["unwanted" if unwanted else "engine", f"{h.engine}: {h.name}".rstrip(": ")])
        verdict = BAD if not unwanted or verdict == BAD else ODD
    if listed:
        why.append(["listed", listed])
        verdict = BAD
    if opinion and opinion.known and (opinion.bad or opinion.odd):
        why.append(["vt", f"{opinion.bad}/{opinion.total} {opinion.name}".strip()])
        if opinion.bad >= MANY or (opinion.bad >= 2 and any("malicious" in s for s in opinion.sandbox)):
            verdict = BAD
        elif opinion.bad >= 2 and verdict == FINE:
            verdict = ODD
        why += [["sandbox", s] for s in opinion.sandbox[:3]]
    return verdict, why


class Cases(_JsonFile):
    """What was examined, what the user allowed, and when the panel last looked"""

    def __init__(self, folder: Path, clock=time.time):
        super().__init__(Path(folder) / "protection.json", {})
        self._clock, self.lock, self._dirty = clock, threading.RLock(), False
        rows, allowed, seen = self.data.get("rows"), self.data.get("allowed"), self.data.get("seen")
        for r in rows if isinstance(rows, list) else ():
            if isinstance(r, dict) and "box" in r and not box.good(r["box"]):
                del r["box"]
        self.rows: list[dict] = [r for r in rows if isinstance(r, dict) and self.good(r)] if isinstance(rows, list) else []
        self.allowed: dict[str, float] = {k: v for k, v in allowed.items() if is_number(v) and re.fullmatch(r"[0-9a-f]{64}", k)} if isinstance(allowed, dict) else {}
        self.seen: OrderedDict[str, list] = OrderedDict((k, v) for k, v in seen.items() if isinstance(v, list) and len(v) == 2 and all(map(is_number, v))) if isinstance(seen, dict) else OrderedDict()
        self.times = {k: v for k, v in (self.data.get("times") or {}).items() if is_number(v)} if isinstance(self.data.get("times"), dict) else {}
        self.counts = {k: int(v) for k, v in (self.data.get("counts") or {}).items() if is_number(v)} if isinstance(self.data.get("counts"), dict) else {}

    @staticmethod
    def good(r: dict) -> bool:
        return all(isinstance(r.get(k), str) for k in ("id", "name", "home", "place", "sha256", "state", "verdict", "source", "form")) and r["state"] in STATES and r["verdict"] in ("", FINE, ODD, BAD) and \
            bool(re.fullmatch(r"[0-9a-f]{16}", r["id"])) and is_number(r.get("at")) and is_number(r.get("size")) and isinstance(r.get("why"), list) and \
            all(isinstance(w, list) and len(w) == 2 and all(isinstance(x, str) for x in w) for w in r["why"]) and isinstance(r.get("vt", ""), str)

    def add(self, home: str, source: str, place="", size=0) -> dict:
        r = {"id": secrets.token_hex(8), "name": clean(os.path.basename(home), 200), "home": home, "place": place, "sha256": "", "state": CHECKING, "verdict": "", "source": source, "form": "",
             "at": round(self._clock(), 1), "size": size, "why": [], "engine": "", "vt": "", "step": "", "vault": ""}
        with self.lock:
            if len(self.rows) >= ROWS:                                              # the oldest go, but never one whose file still waits
                old = [x for x in self.rows if x["state"] not in HELD_STATES][:200]
                self.rows = [x for x in self.rows if not any(x is o for o in old)]
            self.rows = [*self.rows, r]
            self._dirty = True
        return r

    def put(self, r: dict, **values):
        with self.lock:
            r.update(values)
            self._dirty = True

    def get(self, id: str) -> dict | None:
        with self.lock:
            return next((r for r in self.rows if r["id"] == id), None)

    def listed(self) -> list[dict]:
        with self.lock:
            return [dict(r) for r in reversed(self.rows)]

    def count(self, what: str, n=1):
        with self.lock:
            self.counts[what] = self.counts.get(what, 0) + n
            self._dirty = True

    def knows(self, path: str, size: int, at: float) -> bool:
        """Was this file examined before and is unchanged?"""
        with self.lock:
            return self.seen.get(path) == [size, round(at, 2)]

    def remember(self, path: str, size: int, at: float):
        with self.lock:
            self.seen[path] = [size, round(at, 2)]
            self.seen.move_to_end(path)
            while len(self.seen) > SEEN:
                self.seen.popitem(last=False)
            self._dirty = True

    def save_if(self):
        with self.lock:
            if self._dirty:
                self._dirty = False
                self.data = {"rows": self.rows, "allowed": self.allowed, "seen": self.seen, "times": self.times, "counts": self.counts}
                self.save()


def still_written(path: str) -> bool:
    """Has a program the file open for writing? Only asked for the user's own files."""
    if not LINUX:
        return False                                                                # Windows refuses to move such a file
    import fcntl
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return True
    try:
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        return False
    except OSError as e:
        return e.errno == 11                                                        # others: this file system has no leases
    finally:
        os.close(fd)


def move(source: str, target: str):
    """To a name that must not exist yet, on the same disk"""
    if WIN:
        os.rename(source, target)                                                   # refuses to replace on Windows
        return
    try:
        os.link(source, target, follow_symlinks=False)
    except FileExistsError:
        raise
    except OSError:                                                                 # disks without links
        if os.path.lexists(target):
            raise FileExistsError(target) from None
        os.rename(source, target)
        return
    os.unlink(source)


def system_file(path: str) -> bool:
    if WIN:
        low = path.lower().replace("/", "\\")
        return any(low.startswith(p.lower().rstrip("\\") + "\\") for name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432") if (p := os.environ.get(name)))
    return path.startswith((*SAFE_PLACE, "/boot/", "/etc/", "/sys/", "/proc/"))


def looks_active(path: str, name: str, mode: int) -> bool:
    """Could opening this file start something? By its name, its rights, or its first bytes."""
    ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ending in scan.ACTIVE:
        return True
    try:
        fd = os.open(path, os.O_RDONLY | vault.NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | vault.BINARY)
        with os.fdopen(fd, "rb") as f:
            head = f.read(8)
    except OSError:
        return False
    return head.startswith((b"MZ", b"\x7fELF")) or (bool(mode & 0o111) and not WIN and head.startswith(b"#!"))


class Shield:
    def __init__(self, folder: Path, downloads: str, spots=(), engine=None, known=None, vt=None, clock=time.time, tell=None, analyse=scan.isolated, run=box.run):
        """spots: other folders where new programs are looked at. vt: gives a VirusTotal or None. tell(kind, row): news, from the thread that works."""
        self.folder, self.downloads, self.spots = Path(folder), os.path.realpath(downloads) if downloads else "", [s for s in spots if s]
        self.engine, self.known, self._vt = engine or engines.local(), known or engines.KnownBad(folder, clock=clock), vt or (lambda: None)
        self.cases, self.vault = Cases(folder, clock), vault.Vault(folder, clock)
        self.options = dict(OPTIONS)
        self.cancel, self.scan = threading.Event(), None
        self._clock, self._tell, self._analyse, self._run = clock, tell or (lambda kind, row: None), analyse, run
        self.boxing: set[str] = set()                                               # rows whose file runs in the box because the user asked for it
        self._queue: deque[dict] = deque()
        self._known: dict[str, set] = {}                                            # folder -> (inode, name) that need no look
        self._names: dict[str, int] = {}                                            # downloads at the last look: name -> inode
        self._marks: dict[str, int] = {}                                            # folder -> its time of change
        self.thrifty = False                                                        # a connection that costs money: upload nothing
        self._waiting: dict[str, tuple] = {}                                        # path -> (size, changed, since)
        self._due: dict[str, float] = {}
        self._pids: dict[int, float] = {}
        self._mounts: set | None = None
        self._named: int | None = None
        self._busy = threading.Lock()
        self.trap = Trap(folder, clock)
        self._recover()

    # -- the closed room

    def room(self) -> Path:
        """On the same disk as the downloads, so that a file moves in and out at once and is never half there"""
        room = self.folder / "checking"
        try:
            room.mkdir(parents=True, exist_ok=True)
            if os.stat(room).st_dev != os.stat(self.downloads).st_dev:
                room = Path(self.downloads) / ".sysnet-checking"
                room.mkdir(exist_ok=True)
            if room.is_symlink():
                raise OSError("a link")
            os.chmod(room, 0o700)
        except OSError:
            pass
        return room

    def _recover(self):
        """After a crash or a shutdown in between: whatever still waits in the room is examined again"""
        known = set()
        for r in self.cases.rows:
            if r["state"] == CHECKING:
                if r["place"] and os.path.isfile(r["place"]):
                    self._queue.append(r)
                elif not r["place"] and os.path.isfile(r["home"]):
                    self.cases.put(r, state=LEFT)
                else:
                    self.cases.put(r, state=GONE)
            if r["place"]:
                known.add(os.path.realpath(r["place"]))
        if self.downloads:
            try:
                for place in sorted(self.room().glob("*/*")):                       # the list was lost, the files were not
                    if place.is_file() and not place.is_symlink() and os.path.realpath(place) not in known:
                        r = self.cases.add(os.path.join(self.downloads, place.name), "download", str(place), place.stat().st_size)
                        self._queue.append(r)
            except OSError:
                pass

    def isolate(self, path: str) -> dict | None:
        """Moves a download into the room, without the right to run"""
        try:
            s = os.lstat(path)
            if not stat.S_ISREG(s.st_mode):
                return None
            if s.st_size > LARGE or (not WIN and s.st_uid != os.getuid()):
                return self.cases.add(path, "download", "", s.st_size)
            cell = self.room() / secrets.token_hex(8)
            cell.mkdir(mode=0o700)
            place = str(cell / "".join(c if c.isprintable() else "_" for c in os.path.basename(path)))       # some scanners trip over line breaks
            r = self.cases.add(path, "download", place, s.st_size)
            r["mode"] = stat.S_IMODE(s.st_mode)
            self.cases.save_if()                                                    # first on paper, then the move: nothing can get lost
            try:
                move(path, place)
            except OSError:
                cell.rmdir()
                with self.cases.lock:
                    self.cases.rows = [x for x in self.cases.rows if x is not r]
                return None
            if not WIN:
                os.chmod(place, 0o600)
            return r
        except OSError:
            return None

    def release(self, r: dict, by_hand=False) -> str:
        """Back to where it was downloaded to, under the same name. Returns the new path, "" if that failed."""
        if not r["place"]:
            self.cases.put(r, state=LEFT)
            return r["home"]
        home = Path(r["home"])
        for n in range(100):
            target = home if not n else home.with_name(f"{home.stem} ({n}){home.suffix}")
            try:
                if not WIN and is_number(r.get("mode")):
                    os.chmod(r["place"], int(r["mode"]) & 0o777)
                inode = os.lstat(r["place"]).st_ino
                self._known.setdefault(str(home.parent), set()).add(inode)          # before it arrives: it must not be taken in again
                home.parent.mkdir(parents=True, exist_ok=True)
                move(r["place"], str(target))
            except FileExistsError:
                continue
            except OSError:
                if not os.path.lexists(r["place"]):
                    self.cases.put(r, state=GONE)
                return ""
            try:
                os.rmdir(os.path.dirname(r["place"]))
            except OSError:
                pass
            self.cases.put(r, state=RELEASED, place="", home=str(target), **({"allowed": True} if by_hand else {}))
            return str(target)
        return ""

    def lock_away(self, r: dict) -> str:
        """To the quarantine. Returns the key of an error, or "" """
        path = r["place"] or r["home"]
        if not r["place"] and system_file(path):
            return "system"
        try:
            self.stop_program(path)
            e = self.vault.take(path, "; ".join(f"{k} {d}".strip() for k, d in r["why"][:4]), r["home"], os.path.basename(r["home"]))
        except vault.Refused as x:
            if str(x) == "gone":
                self.cases.put(r, state=GONE)
            return str(x)
        if r["place"]:
            try:
                os.rmdir(os.path.dirname(r["place"]))
            except OSError:
                pass
        self.cases.put(r, state=LOCKED, place="", vault=e["id"])
        self.cases.count("locked")
        return ""

    def allow(self, r: dict):
        """The user vouches for these contents, wherever they turn up"""
        if re.fullmatch(r"[0-9a-f]{64}", r["sha256"]):
            with self.cases.lock:
                self.cases.allowed[r["sha256"]] = self._clock()

    def give(self, id: str) -> str:
        """By hand: the user wants the file"""
        if (r := self.cases.get(id)) and r["state"] in HELD_STATES:
            self.allow(r)
            return self.release(r, True)
        return ""

    def restore(self, vault_id: str) -> str:
        e = self.vault.get(vault_id)
        if not e:
            raise vault.Refused("gone")
        with self.cases.lock:
            self.cases.allowed[e["sha256"]] = self._clock()
        path = self.vault.restore(vault_id)
        try:
            self._known.setdefault(os.path.dirname(path), set()).add(os.lstat(path).st_ino)
        except OSError:
            pass
        with self.cases.lock:
            for r in self.cases.rows:
                if r.get("vault") == vault_id:
                    self.cases.put(r, state=RELEASED, home=path, vault="")
        return path

    def stop_program(self, path: str) -> int:
        """Ends the user's processes that run this file"""
        n, mine = 0, {os.getpid(), os.getppid()}
        for p in psutil.process_iter(["pid"]):
            try:
                exe = os.readlink(f"/proc/{p.pid}/exe") if LINUX else p.exe()
                if p.pid not in mine and exe and os.path.normcase(exe) == os.path.normcase(path) and not system_file(path):
                    p.kill()
                    n += 1
            except (OSError, psutil.Error):
                continue
        return n

    # -- noticing

    def due(self, name: str, every: float) -> bool:
        now = time.monotonic()
        if now < self._due.get(name, 0):
            return False
        self._due[name] = now + every
        return True

    def queue(self, r: dict | None):
        if r:
            self._queue.append(r)

    def busy(self) -> int:
        return len(self._queue) + self._busy.locked()

    def look(self):
        """Once a second"""
        if self.options["downloads"] and self.downloads:
            self.look_at_downloads()
        else:
            self._known.pop(self.downloads, None)
        if self.options["active"]:
            if self.due("spots", 4):
                for spot in self.spots:
                    self.look_at_spot(spot)
            if self.due("programs", 3):
                self.look_at_programs()
        if self.options["usb"] and self.due("disks", 5):
            self.look_at_disks()
        if self.options["trap"] and self.due("trap", 2):
            if hit := self.trap.look():
                self._tell("ransom", hit)

    def fresh(self, folder: str, first: float):
        """New entries of a folder: (entry, stat). At the first look only those that changed after `first`."""
        try:
            mark = os.stat(folder).st_mtime_ns
            if self._marks.get(folder) == mark and not any(os.path.dirname(p) == folder for p in self._waiting) and folder in self._known:
                return                                                              # nothing came or went
            self._marks[folder] = mark if time.time_ns() - mark > 3_000_000_000 else -1                    # some disks count only in seconds
            with os.scandir(folder) as entries:
                found = list(itertools.islice(entries, 20_000))
        except OSError:
            return
        known, begin = self._known.get(folder), False
        if known is None:
            known, begin = self._known.setdefault(folder, set()), True
        here = set()
        for e in found:
            try:
                s = os.lstat(e.path)
            except OSError:
                continue
            here.add(s.st_ino)
            if s.st_ino in known:
                continue
            if begin and max(s.st_mtime, s.st_ctime if not WIN else 0) < first:
                known.add(s.st_ino)
                continue
            yield e, s
        known &= here                                                               # a number may be used again for another file

    def look_at_downloads(self):
        last = self.cases.times.get("downloads", 0) or self._clock()
        wait, names = {}, {}
        for e, s in self.fresh(self.downloads, last):
            known = self._known[self.downloads]
            if self._names.get(e.name, s.st_ino) != s.st_ino and e.path not in self._waiting and stat.S_ISREG(s.st_mode):
                known.add(s.st_ino)                                                 # saved anew by an editor: it stays where it is
                self._names[e.name] = s.st_ino
                self.consider(e.path, "new")
                continue
            if stat.S_ISDIR(s.st_mode):
                if e.name != ".sysnet-checking" and not e.name.startswith("."):
                    self.take_folder(e.path, s, wait, known)
                else:
                    known.add(s.st_ino)
                continue
            if not stat.S_ISREG(s.st_mode):
                known.add(s.st_ino)
                continue
            if UNFINISHED.search(e.name) or not s.st_size or any(os.path.lexists(e.path + x) for x in (".part", ".crdownload", ".aria2")):
                continue
            had = self._waiting.get(e.path)
            if not had or had[:2] != (s.st_size, s.st_mtime):
                wait[e.path] = (s.st_size, s.st_mtime, time.monotonic())
                continue
            if time.monotonic() - had[2] < 2 or still_written(e.path):
                wait[e.path] = had
                continue
            r = self.isolate(e.path)
            if r:
                if not r["place"]:
                    known.add(s.st_ino)
                self.queue(r)
                self._tell("new", dict(r))
            else:
                wait[e.path] = (*had[:2], time.monotonic())                         # still in use: again in a moment
        self._waiting = wait
        if self._marks.get(self.downloads) != self._named:
            self._named = self._marks.get(self.downloads) if self._marks.get(self.downloads) != -1 else None
            try:
                with os.scandir(self.downloads) as entries:
                    names = {e.name: e.inode() for e in itertools.islice(entries, 20_000) if e.path not in wait}
            except OSError:
                pass
            self._names = names
        self.cases.times["downloads"] = self._clock()

    def take_folder(self, path: str, s, wait: dict, known: set):
        """An unpacked archive: stays where it is, what can be started in it is examined once it has come to rest"""
        had = self._waiting.get(path)
        names = []
        for root, folders, files in os.walk(path):
            folders[:] = [f for f in folders if not f.startswith(".git")][:200]
            names += [os.path.join(root, f) for f in files]
            if len(names) > 3000:
                break
        state = (len(names), s.st_mtime)
        if not had or had[:2] != state:
            wait[path] = (*state, time.monotonic())
        elif time.monotonic() - had[2] < 6:
            wait[path] = had
        else:
            known.add(s.st_ino)
            for name in names:
                self.consider(name, "folder")

    def consider(self, path: str, source: str):
        """A file that stays where it is: examined only if it can be started and is not known"""
        try:
            s = os.lstat(path)
            if stat.S_ISREG(s.st_mode) and 0 < s.st_size < LARGE and not self.cases.knows(path, s.st_size, s.st_mtime) and len(self._queue) < 500 and looks_active(path, os.path.basename(path), s.st_mode):
                self.cases.remember(path, s.st_size, s.st_mtime)
                self.queue({"id": "", "home": path, "place": "", "source": source, "size": s.st_size})
        except OSError:
            pass

    def look_at_spot(self, folder: str):
        for e, s in self.fresh(folder, self._clock()):
            if not stat.S_ISREG(s.st_mode) or (not WIN and s.st_uid != os.getuid()):
                self._known[folder].add(s.st_ino)
            elif time.time() - s.st_mtime > 2 or s.st_mtime > time.time() + 60:
                self._known[folder].add(s.st_ino)
                self.consider(e.path, "new")

    def look_at_programs(self):
        """What runs from outside the system folders is examined once"""
        first, alive = not self._pids, {}
        for pid in psutil.pids():
            alive[pid] = self._pids.get(pid, 0.0)
            if pid in self._pids or pid == os.getpid():
                continue
            try:
                exe = os.readlink(f"/proc/{pid}/exe") if LINUX else psutil.Process(pid).exe()
            except (OSError, psutil.Error):
                continue
            if exe and not system_file(exe) and not exe.startswith("/tmp/.mount_") and not exe.endswith(" (deleted)") and os.path.isfile(exe):
                self.consider(exe, "running" if first else "started")
        self._pids = alive

    def look_at_disks(self):
        try:
            now = {p.mountpoint for p in psutil.disk_partitions(all=False) if (p.mountpoint.startswith(("/run/media/", "/media/", "/mnt/usb")) if LINUX else "removable" in p.opts)}
        except (OSError, psutil.Error):
            return
        if self._mounts is not None:
            for place in now - self._mounts:
                self._tell("usb", {"name": clean(os.path.basename(place.rstrip("/\\")) or place, 60), "home": place})
        self._mounts = now

    # -- examining

    def local(self, paths: dict[str, str], cancel=None) -> dict[str, tuple]:
        """path -> (report, hits, name in the list of malware), for several files at once because ClamAV needs half a minute to begin"""
        out = {p: (self._analyse(p, name), [], "") for p, name in paths.items()}
        hits, worked = self.engine.scan(list(paths), cancel) if self.engine.ready() else ([], False)
        for h in hits:
            for p in paths:
                if h.path == p or os.path.realpath(p) == h.path:
                    out[p][1].append(h)
        return {p: (r, found, self.known.find(r.sha256, r.md5, r.sha1)) for p, (r, found, _) in out.items()} | {"": (None, [], "yes" if worked else "")}

    def examine(self, path: str, name: str, known: tuple, worked: bool, cancel=None, step=None) -> Result:
        report, hits, listed = known
        verdict, why = decide(report, hits, listed, None)
        engine = "" if not worked else hits[0].name or hits[0].engine if hits else "clean"
        opinion, vt = None, self._vt() if self.options["ask"] else None
        if vt and report.sha256 and verdict != BAD:
            if step:
                step("vt")
            opinion = vt.ask(report.sha256, cancel)
            if not opinion.known and not opinion.error and not self.thrifty and self.may_upload(path, name, report):
                if step:
                    step("vt_send")
                opinion = vt.send(path, report.sha256, cancel)
            verdict, why = decide(report, hits, listed, opinion)
        return Result(verdict, why, report, engine, opinion)

    def may_upload(self, path: str, name: str, report) -> bool:
        """The file itself, not only its hash. What could be private needs the permission for documents, however odd it looks."""
        return not self.options["hash"] and (self.options["programs"] or self.options["documents"]) and self.options["documents" if scan.personal(path, name, report) else "programs"]

    @functools.cached_property
    def own(self) -> set[str]:
        """SysNet's own files: they hold the very words that the analysis looks for"""
        here = Path(__file__).resolve().parent
        return {h for p in [*here.glob("*.py"), Path(sys.executable) if getattr(sys, "frozen", False) else here / "__init__.py"] if (h := scan.sha256(p))}

    def fine_already(self, sha256: str) -> bool:
        return sha256 in self.cases.allowed or sha256 in self.own

    def work(self, cancel=None) -> int:
        """Examines what waits. Returns how many files."""
        rows = []
        while self._queue and len(rows) < 40:
            rows.append(self._queue.popleft())
        rows = [r for r in rows if os.path.isfile(r["place"] or r["home"]) or (r["id"] and self.cases.put(r, state=GONE))]
        if not rows:
            return 0
        with self._busy:
            paths = {r["place"] or r["home"]: os.path.basename(r["home"]) for r in rows}
            for r in rows:
                r["step"] = "local"
            self._tell("step", {})
            known = self.local(paths, cancel)
            worked = bool(known[""][2])
            for r in rows:
                if r.get("state", CHECKING) != CHECKING:                            # the user decided in the meantime
                    continue
                path = r["place"] or r["home"]
                if self.fine_already(known[path][0].sha256):
                    result = Result(FINE, [["allowed", ""]], known[path][0], "clean")
                else:
                    def step(what, r=r):
                        r["step"] = what
                        self._tell("step", {})
                    result = self.examine(path, paths[path], known[path], worked, cancel, step)
                    if self.options["box"] and r["place"] and result.verdict != BAD and not (cancel and cancel.is_set()) and box.command(path, paths[path]):
                        step("box")
                        result.box = self._run(path, paths[path], cancel=cancel)
                        if result.box.odd:
                            result.verdict = ODD
                if cancel and cancel.is_set() and (result.box or result.opinion and result.opinion.error):
                    self._queue.append(r)
                    continue
                if r.get("state", CHECKING) == CHECKING:
                    self.settle(r, result)
        self.cases.save_if()
        return len(rows)

    def settle(self, r: dict, result: Result):
        """What happens with the file now"""
        self.cases.count("files")
        if not r["id"]:                                                             # not a download
            if result.verdict == FINE or (result.verdict == ODD and r["source"] in ("running", "folder", "new") and result.report.score < 50 and not result.why):
                return
            r = self.cases.add(r["home"], r["source"], "", r["size"])
        o = result.opinion
        self.cases.put(r, sha256=result.report.sha256, verdict=result.verdict, why=[[k, d] for k, d in result.reasons], form=result.report.form, engine=result.engine, step="",
                       vt="" if not o else o.error if o.error else f"{o.bad}/{o.total}" if o.known else "unknown", sent=bool(o and o.sent), **({"box": result.box.as_dict()} if result.box else {}))
        if result.verdict == BAD:
            self.cases.count("bad")
            if r["place"] or self.options["respond"]:
                error = self.lock_away(r)
                if error and r["state"] == CHECKING:
                    self.cases.put(r, state=ASKING, error=error)
            else:
                self.cases.put(r, state=ASKING)
        elif result.verdict == ODD:
            self.cases.put(r, state=ASKING)
        elif not self.release(r):
            self.cases.put(r, state=ASKING if r["state"] == CHECKING else r["state"], error="rights")
        self._tell(result.verdict, dict(r))

    def try_in_box(self, id: str) -> bool:
        """By hand, from a thread: runs the file of a row in the box. What it does there is noted in the row."""
        r = self.cases.get(id)
        path = r and (r["place"] or r["home"])
        if not r or r["verdict"] == BAD or r["state"] == LOCKED or id in self.boxing or not os.path.isfile(path):
            return False
        self.boxing.add(id)
        self._tell("step", {})
        try:
            seen = self._run(path, r["name"], cancel=self.cancel)
            if not self.cancel.is_set():
                old = [w for w in r["why"] if not w[0].startswith("x_")]
                self.cases.put(r, box=seen.as_dict(), why=[*seen.reasons(), *old][:25], **({"verdict": ODD} if seen.odd else {}))
                self.cases.save_if()
        finally:
            self.boxing.discard(id)
            self._tell("step", {})
        return True

    # -- scanning on purpose

    def start_scan(self, mode: str, paths=()) -> "Scan | None":
        if self.scan and self.scan.running:
            return None
        self.scan = Scan(self, mode, list(paths))
        return self.scan

    def close(self):
        self.cancel.set()
        if self.scan:
            self.scan.cancel.set()
        self.cases.save_if()


class Scan:
    """quick: where malware likes to sit, and what runs. full: the whole home folder (Windows: the whole computer). paths: these."""
    MOST = 4000                                                                     # files that the own analysis looks at

    def __init__(self, shield: Shield, mode: str, paths: list[str]):
        self.shield, self.mode, self.paths = shield, mode, paths
        self.cancel, self.running, self.began = threading.Event(), True, time.time()
        self.looked, self.total, self.now, self.found, self.worked, self.step, self.ended = 0, 0, "", [], False, "count", 0.0

    def places(self) -> list[str]:
        if self.paths:
            return self.paths
        if self.mode == "full":
            return [str(Path.home())]
        mine = [self.shield.downloads, *self.shield.spots]
        return [p for p in dict.fromkeys(mine) if p and os.path.isdir(p)]

    def programs(self) -> list[str]:
        out = set()
        for pid in psutil.pids() if self.mode == "quick" else ():
            try:
                exe = os.readlink(f"/proc/{pid}/exe") if LINUX else psutil.Process(pid).exe()
                if exe and os.path.isfile(exe) and not system_file(exe):
                    out.add(exe)
            except (OSError, psutil.Error):
                continue
        return sorted(out)

    def walk(self):
        """Files below the places; not across to other disks, not along links, not into the quarantine"""
        own = os.path.realpath(self.shield.folder)
        for place in self.places():
            if os.path.isfile(place):
                yield place
                continue
            try:
                disk = os.stat(place).st_dev
            except OSError:
                continue
            for root, folders, files in os.walk(place):
                if self.cancel.is_set():
                    return
                try:
                    folders[:] = [f for f in folders if not (p := os.path.join(root, f)).startswith(own) and not os.path.islink(p) and (WIN or os.stat(p).st_dev == disk)]
                except OSError:
                    folders[:] = []
                yield from (os.path.join(root, f) for f in files)

    def seen(self, path: str):
        self.looked, self.now = self.looked + 1, path

    def run(self):
        """Blocks until it is over"""
        try:
            self._run()
        finally:
            self.running, self.ended, self.step = False, time.time(), "done"
            if not self.cancel.is_set():
                self.shield.cases.times[self.mode] = self.ended
            self.shield.cases.count("files", self.looked)
            self.shield.cases.save_if()

    def _run(self):
        s, risky = self.shield, []
        for path in itertools.chain(self.programs(), self.walk()):
            self.total += 1
            self.now = path
            try:
                info = os.lstat(path)
                if stat.S_ISREG(info.st_mode) and 0 < info.st_size < 200_000_000 and len(risky) < self.MOST and self.risky(path, info):
                    risky.append(path)
            except OSError:
                continue
        bad: dict[str, list] = {}
        if s.engine.ready() and not self.cancel.is_set():
            self.step = "engine"
            if WIN and not self.paths:
                hits, self.worked = s.engine.scan([], self.cancel, None, 6 * 3600, kind=1 if self.mode == "quick" else 2)
            else:
                hits, self.worked = s.engine.scan([*self.places(), *self.programs()], self.cancel, self.seen, 12 * 3600, whole=True)
            for h in hits:
                bad.setdefault(h.path, []).append(h)
        self.step, self.looked, self.total = "own", 0, len(risky)
        for path in risky:
            if self.cancel.is_set():
                break
            self.seen(path)
            if path not in bad:
                self.one(path, [])
        for path, hits in bad.items():
            if os.path.isfile(path):
                self.one(path, hits)

    @staticmethod
    def risky(path: str, info) -> bool:
        ending = path.rsplit(".", 1)[-1].lower()
        return ending in scan.ACTIVE - {"py", "js", "so", "pl", "rb", "sh", "bin", "img", "iso", "desktop", "url", "inf", "jar", "deb", "rpm"} or (bool(info.st_mode & 0o111) and not WIN and "/node_modules/" not in path and
                                                                                                                                        "/site-packages/" not in path and not ending == "so")

    def one(self, path: str, hits: list):
        s = self.shield
        report = s._analyse(path, os.path.basename(path))
        verdict, why = decide(report, hits, s.known.find(report.sha256, report.md5, report.sha1), None)
        if verdict == FINE or s.fine_already(report.sha256) or (verdict == ODD and not why and report.score < 60):
            return
        r = {"id": "", "home": path, "place": "", "source": "scan", "size": report.size}
        if any(x["home"] == path and x["state"] == ASKING and x["sha256"] == report.sha256 for x in s.cases.listed()):
            self.found.append(path)
            return                                                                  # asked already
        s.settle(r, Result(verdict, why, report, hits[0].name or hits[0].engine if hits else "clean" if self.worked else ""))
        self.found.append(path)


# ------------------------------------------------- a trap for blackmailers

class Trap:
    """A few worthless documents that nobody touches. A program that encrypts everything meets them as well."""
    NAMES = (".0-sysnet-trap.docx", ".zz-sysnet-trap.xlsx", ".0-sysnet-trap.jpg")
    HEADS = (b"PK\x03\x04\x14\x00\x06\x00", b"PK\x03\x04\x14\x00\x06\x00", b"\xff\xd8\xff\xe0\x00\x10JFIF")

    def __init__(self, folder: Path, clock=time.time):
        self.file, self._clock = _JsonFile(Path(folder) / "traps.json", {}), clock
        self.set = {k: v for k, v in self.file.data.items() if isinstance(v, list) and len(v) == 2 and all(map(is_number, v))}
        self._gone: dict[str, float] = {}

    def lay(self, folders: list[str]):
        """One in each folder, hidden. What the user removed is not put there again."""
        for folder, name, head in zip([f for f in folders if f and os.path.isdir(f)], itertools.cycle(self.NAMES), itertools.cycle(self.HEADS)):
            path = os.path.join(folder, name)
            if path in self.set or os.path.lexists(path):
                continue
            try:
                with open(path, "xb") as f:
                    f.write(head + b"This file belongs to SysNet Monitoring. It is bait for ransomware: when a program changes it, SysNet raises the alarm. You may delete it.\r\n" + secrets.token_bytes(12_000))
                if WIN:
                    import ctypes
                    ctypes.windll.kernel32.SetFileAttributesW(path, 2)
                s = os.lstat(path)
                self.set[path] = [s.st_size, round(s.st_mtime, 2)]
            except OSError:
                continue
        self.save()

    def remove(self):
        for path in list(self.set):
            try:
                s = os.lstat(path)
                if [s.st_size, round(s.st_mtime, 2)] == self.set[path] and os.path.basename(path) in self.NAMES:
                    os.unlink(path)
            except OSError:
                pass
        self.set = {}
        self.save()

    def save(self):
        self.file.data = self.set
        self.file.save()

    def look(self) -> dict | None:
        """Changed contents are an alarm; files that are only gone are one when several vanish within a minute"""
        now, hit = time.monotonic(), ""
        for path, state in self.set.items():
            try:
                s = os.lstat(path)
                if [s.st_size, round(s.st_mtime, 2)] != state:
                    hit = path
            except FileNotFoundError:
                if os.path.isdir(os.path.dirname(path)):
                    self._gone.setdefault(path, now)
            except OSError:
                continue
        together = [p for p, t in self._gone.items() if now - t < 60]
        if not hit and len(together) < 2:
            if old := [p for p, t in self._gone.items() if now - t >= 60]:          # the user tidied up
                for p in old:
                    self._gone.pop(p)
                    self.set.pop(p, None)
                self.save()
            return None
        path = hit or together[0]
        for p in {path, *together}:
            self.set.pop(p, None)
            self._gone.pop(p, None)
        self.save()
        writer = top_writer()
        return {"name": os.path.basename(path), "home": path, **writer}


def top_writer(seconds=0.8) -> dict:
    """Which of the user's programs writes the most right now"""
    def read():
        out = {}
        ours = {os.getpid(), *(p.pid for p in psutil.Process().children(recursive=True))}
        for p in psutil.process_iter(["pid", "name", "create_time"]):
            try:
                if p.pid not in ours:
                    out[p.pid, p.info["create_time"]] = (p.io_counters().write_bytes, p.info["name"])
            except (OSError, psutil.Error, AttributeError):
                continue
        return out
    before = read()
    time.sleep(seconds)
    gain = {k: (v[0] - before.get(k, (0, ""))[0], v[1]) for k, v in read().items()}
    best = max(gain, key=lambda k: gain[k][0], default=None)
    if best is None or gain[best][0] < 200_000:
        return {"pid": 0, "who": "", "mb": 0.0}
    return {"pid": best[0], "created": best[1], "who": clean(gain[best][1] or "", 60), "mb": round(gain[best][0] / seconds / 1e6, 1)}


def usual_spots(desktop="", autostart="") -> list[str]:
    """Where programs appear that nobody installed"""
    home = str(Path.home())
    if WIN:
        roaming, local = os.environ.get("APPDATA", ""), os.environ.get("LOCALAPPDATA", "")
        found = [desktop, tempfile.gettempdir(), roaming, local, os.path.join(roaming, r"Microsoft\Windows\Start Menu\Programs\Startup") if roaming else "", os.environ.get("PUBLIC", ""), os.environ.get("ProgramData", "")]
    else:
        found = [desktop, autostart or f"{home}/.config/autostart", "/tmp", "/var/tmp", "/dev/shm", f"{home}/.local/bin", f"{home}/bin", f"{home}/.config/systemd/user", home]       # nosec B108: read only
    return list(dict.fromkeys(p for p in found if p and os.path.isdir(p)))

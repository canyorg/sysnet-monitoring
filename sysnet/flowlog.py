"""History of connections: when, which program, where to, how long, how much. No Qt.

Kept in one SQLite file on this computer. A connection that opens and closes between two
looks still shows up when this side closed it (the system remembers it for a minute), and
with the full view the firewall counts every connection that begins.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .conns import Link, Snapshot, outward

KEEP_DAYS, MOST = 90, 400_000    # days and connections on record
GAP = 45                         # longer without a look: nobody knows when new ones began
QUIET = 15                       # seconds of silence after which new traffic counts as a sign of life
UDP_END = 90                     # UDP has no end, so silence has to do
OWN = "SysNet Monitoring"
COLUMNS = ("start", "stop", "sure", "app", "guess", "exe", "unit", "proto", "ip", "port", "way", "down", "up", "n", "brief", "beats")


@dataclass
class Entry:
    start: float
    stop: float
    sure: bool                   # was the beginning seen?
    app: str
    proto: str
    ip: str
    port: int
    way: str = ""                # see Flow.beside
    exe: str = ""
    unit: str = ""
    guess: bool = False          # nobody saw the program; another connection to the same place had this one
    down: float | None = None
    up: float | None = None
    n: int = 1                   # connections in this line, more than one only where the firewall just counted them
    brief: bool = False          # over before anybody could look at it
    beats: list = field(default_factory=list)      # seconds after the start at which it spoke again after a silence
    site: str = ""
    id: int = 0

    @property
    def seconds(self) -> float:
        return max(0.0, self.stop - self.start)

    @property
    def total(self) -> float:
        return (self.down or 0) + (self.up or 0)


class FlowLog:
    def __init__(self, folder: Path, clock=time.time, own=lambda port: False):
        self.path, self._clock, self._own = Path(folder) / "connections.db", clock, own
        self._lock = threading.RLock()
        self.live: dict[str, Entry] = {}
        self._busy: dict[str, float] = {}              # key -> last traffic
        self._new: list[Entry] = []                    # not yet in the file
        self._gone: set[str] = set()                   # closed ones that were already booked
        self._owed: dict[tuple, tuple[int, float]] = {}
        self._who: dict[tuple, tuple[str, str, str]] = {}
        self._last, self._tidied = None, 0.0

    # -- writing

    def add(self, snap: Snapshot | None):
        """Books one look at the connections."""
        if not snap:
            return
        with self._lock:
            now = self._clock()
            sure = self._last is not None and 0 < now - self._last <= GAP
            self._last = now
            fresh, waiting, present = Counter(), set(), set()
            for link in snap.links:
                f = link.flow
                if f.app:
                    self._who[f.ip, f.port] = (f.app, f.exe, f.unit)
                if link.waiting:
                    waiting.add((f.ip, f.port))
                present.add(link.key)
                self._udp(link, now, sure) if f.proto == "UDP" else self._tcp(link, now, sure, fresh)
            if len(self._who) > 5000:
                self._who.clear()
            closed = set()
            for key, ip, port, way, ago in snap.closed:
                closed.add(key)
                if key in self._gone:
                    continue
                if key in self.live:
                    self.live[key].stop = max(self.live[key].start, now - ago)
                elif sure:
                    fresh[ip, port] += 1
                    at = now - ago
                    self._new.append(self._brief(at, ip, port, way, 1, own=self._own(_local_port(key))))
            self._gone = closed
            for key in [k for k, e in self.live.items() if k not in present and (e.proto == "TCP" or now - e.stop > UDP_END)]:
                self._finish(key)
            self._unseen(snap, fresh, waiting, now, sure)

    def _entry(self, link: Link, now: float, sure: bool) -> Entry:
        f = link.flow
        e = Entry(now, now, sure, f.app, f.proto, f.ip, f.port, f.beside, f.exe, f.unit, False, link.down, link.up)
        if f.pid and f.pid == os.getpid():
            e.app = OWN
        self._new.append(e)
        self.live[link.key], self._busy[link.key] = e, now
        return e

    def _tcp(self, link: Link, now: float, sure: bool, fresh: Counter):
        e = self.live.get(link.key)
        if not e:
            fresh[link.flow.ip, link.flow.port] += 1
            self._entry(link, now, sure)
            return
        e.stop = now
        if not e.app and link.flow.app:
            e.app, e.exe, e.unit = link.flow.app, link.flow.exe, link.flow.unit
        if link.down is not None and link.down + link.up > e.total:
            self._spoke(link.key, e, now)
            e.down, e.up = max(e.down or 0, link.down), max(e.up or 0, link.up)

    def _udp(self, link: Link, now: float, sure: bool):
        e = self.live.get(link.key)
        if link.down is not None and not link.down + link.up:
            if e and now - e.stop > UDP_END:
                self._finish(link.key)
            return                                     # an open door, but nobody goes through
        if not e:
            self._entry(link, now, sure)
            return
        e.stop = now
        if link.down is not None:
            self._spoke(link.key, e, now)
            e.down, e.up = (e.down or 0) + link.down, (e.up or 0) + link.up

    def _spoke(self, key: str, e: Entry, now: float):
        if now - self._busy[key] >= QUIET and len(e.beats) < 5000:
            e.beats.append(round(now - e.start))
        self._busy[key] = now

    def _finish(self, key: str):
        self.live.pop(key)
        self._busy.pop(key, None)

    def _brief(self, at: float, ip: str, port: int, way: str, n: int, own=False) -> Entry:
        app, exe, unit = (OWN, "", "") if own else self._who.get((ip, port), ("", "", ""))
        return Entry(at, at, True, app, "TCP", ip, port, way, exe, unit, bool(app) and not own, n=n, brief=True)

    def _unseen(self, snap: Snapshot, fresh: Counter, waiting: set, now: float, sure: bool):
        """Connections that the firewall saw begin and nobody saw in a list. One look later at the
        latest every other one must have turned up."""
        for place in {*fresh, *snap.started, *self._owed}:
            seen, begun = fresh[place], snap.started.get(place, 0)
            if place in waiting:
                begun = min(begun, seen)               # it only knocks again
            owed, at = self._owed.pop(place, (0, now))
            owed -= max(0, seen - begun)
            if owed > 0:
                self._new.append(self._brief(at, *place, "" if outward(place[0]) else "lan", owed))
            if sure and begun > seen:
                self._owed[place] = (begun - seen, now)

    def save(self):
        with self._lock:
            entries = self._new + [e for e in self.live.values() if e.id]
            if not entries:
                return
            try:
                with self._open() as db:
                    for e in entries:
                        values = [json.dumps(e.beats) if c == "beats" else int(v) if isinstance(v := getattr(e, c), (bool, float)) else v
                                  for c in COLUMNS]
                        if e.id:
                            db.execute("UPDATE conn SET stop=?, app=?, exe=?, unit=?, down=?, up=?, beats=? WHERE id=?",
                                       [values[COLUMNS.index(c)] for c in ("stop", "app", "exe", "unit", "down", "up", "beats")] + [e.id])
                        else:
                            e.id = db.execute(f"INSERT INTO conn ({','.join(COLUMNS)}) VALUES ({','.join('?' * len(COLUMNS))})", values).lastrowid
                    if self._clock() - self._tidied > 6 * 3600:
                        self._tidied = self._clock()
                        db.execute("DELETE FROM conn WHERE stop < ?", [self._clock() - KEEP_DAYS * 86400])
                        db.execute("DELETE FROM conn WHERE id <= (SELECT max(id) FROM conn) - ?", [MOST])
                self._new.clear()
            except (sqlite3.Error, OSError) as error:
                for e in self._new:
                    e.id = 0                           # nothing of it was kept
                del self._new[:-5000]
                if "not a database" in str(error) or "malformed" in str(error):      # damaged, for example by a crash: begin a new one
                    try:
                        os.replace(self.path, self.path.with_suffix(".broken"))
                        for end in ("-wal", "-shm"):
                            self.path.with_name(self.path.name + end).unlink(missing_ok=True)
                    except OSError:
                        pass

    def _open(self) -> _Db:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
        return _Db(self.path)

    def nameless(self, most=60) -> list[str]:
        """Addresses without a name, the latest first"""
        return [r[0] for r in self._read("SELECT ip FROM conn WHERE site='' AND start > ? GROUP BY +ip ORDER BY max(stop) DESC LIMIT ?",
                                         [self._clock() - 86400, most])]

    def name(self, names: dict[str, str]):
        if names:
            with self._lock:
                try:
                    with self._open() as db:
                        db.executemany("UPDATE conn SET site=? WHERE ip=? AND site=''", [(s, ip) for ip, s in names.items()])
                except (sqlite3.Error, OSError):
                    pass

    def clear(self):
        with self._lock:
            self.live, self._busy, self._new = {}, {}, []
            self._owed, self._last = {}, None
            try:
                self.path.with_suffix(".broken").unlink(missing_ok=True)
                self.path.unlink(missing_ok=True)
                for end in ("-wal", "-shm"):
                    self.path.with_name(self.path.name + end).unlink(missing_ok=True)
            except OSError:                            # Windows, while somebody reads it
                try:
                    with self._open() as db:
                        db.execute("DELETE FROM conn")
                except (sqlite3.Error, OSError):
                    pass

    # -- reading

    def _read(self, sql: str, values=()) -> list[tuple]:
        if not self.path.exists():
            return []
        try:                                           # without the lock: a long look back must not hold up the next look at the connections
            with self._open() as db:
                return db.execute(sql, values).fetchall()
        except (sqlite3.Error, OSError):
            return []

    @staticmethod
    def _where(since: float, text: str) -> tuple[str, list]:
        sql, values = "stop >= ?", [since]
        for word in text.split():
            word = "%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += " AND (" + " OR ".join(rf"{c} LIKE ? ESCAPE '\'" for c in ("app", "site", "ip", "exe", "port")) + ")"
            values += [word] * 5
        return sql, values

    def count(self, since=0.0, text="") -> tuple[int, float, float, float]:
        """(connections, bytes down, bytes up, time of the first)"""
        where, values = self._where(since, text)
        rows = self._read(f"SELECT sum(n), sum(down), sum(up), min(start) FROM conn WHERE {where}", values)
        return tuple(v or 0 for v in rows[0]) if rows else (0, 0, 0, 0)

    def entries(self, since=0.0, text="", most=1000) -> list[Entry]:
        """The latest first. most=0: all"""
        where, values = self._where(since, text)
        names = (*COLUMNS, "site", "id")
        out = []
        for row in self._read(f"SELECT {','.join(names)} FROM conn WHERE {where} ORDER BY {'+' if since else ''}start DESC, id DESC LIMIT ?",
                              [*values, most or -1]):
            v = dict(zip(names, row))
            out.append(Entry(**{**v, "beats": json.loads(v["beats"]) if v["beats"] and v["beats"] != "[]" else [], "sure": bool(v["sure"]), "guess": bool(v["guess"]),
                                "brief": bool(v["brief"])}))
        return out

    def top(self, by: str, since=0.0, text="", most=200) -> list[dict]:
        """by: "site", "ip" or "app". Most connections first; the home network and the way to the VPN server do not count."""
        key = {"site": "CASE WHEN site='' THEN ip ELSE site END", "ip": "+ip", "app": "app"}[by]
        where, values = self._where(since, text)
        names = ("key", "ip", "site", "count", "down", "up", "first", "last", "apps", "ips")
        rows = self._read(f"SELECT {key} AS k, max(ip), max(site), sum(n), sum(down), sum(up), min(start), max(stop), group_concat(DISTINCT app), "
                          f"count(DISTINCT ip) FROM conn WHERE {where} AND way NOT IN ('lan', 'tunnel') AND site <> 'LAN' "
                          "GROUP BY k ORDER BY sum(n) DESC, sum(down) DESC LIMIT ?", [*values, most])
        return [{**dict(zip(names, r)), "down": r[4] or 0, "up": r[5] or 0, "apps": sorted(a for a in (r[8] or "").split(",") if a)} for r in rows]


class _Db:
    """One short visit to the file"""
    TABLE = ("CREATE TABLE IF NOT EXISTS conn (id INTEGER PRIMARY KEY, start INT, stop INT, sure INT, app TEXT, guess INT, exe TEXT, unit TEXT, "
             "proto TEXT, ip TEXT, port INT, way TEXT, down INT, up INT, n INT, brief INT, beats TEXT, site TEXT DEFAULT '')")

    def __init__(self, path: Path):
        self.db = sqlite3.connect(path, timeout=5)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")           # reading and writing at the same time
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.execute(self.TABLE)
            for column in ("start", "stop", "ip"):
                self.db.execute(f"CREATE INDEX IF NOT EXISTS by_{column} ON conn ({column})")
        except sqlite3.Error:
            self.db.close()                            # otherwise Windows keeps the file locked
            raise

    def __enter__(self) -> sqlite3.Connection:
        return self.db

    def __exit__(self, kind, *_):
        try:
            self.db.rollback() if kind else self.db.commit()
        finally:
            self.db.close()


def _local_port(key: str) -> int:
    try:
        return int(key.split(" ")[0].rpartition(":")[2])
    except ValueError:
        return 0


def when(moment: float) -> str:
    """With the offset from UTC, so that other programs need not guess"""
    return datetime.fromtimestamp(moment).astimezone().isoformat(timespec="seconds")


def as_record(e: Entry, site: str = "", country: str = "") -> dict:
    """One line of the JSON file"""
    return {"start": when(e.start), "end": when(e.stop), "seconds": round(e.seconds), "start_seen": e.sure,
            "app": e.app or None, "app_is_a_guess": e.guess, "program": e.exe or None, "service": e.unit.rsplit("/", 1)[-1] or None,
            "protocol": e.proto, "ip": e.ip, "port": e.port, "site": site or e.site or None, "country": country or None,
            "path": {"lan": "home network", "tunnel": "to the VPN server", "bypass": "past the VPN"}.get(e.way),
            "bytes_down": e.down, "bytes_up": e.up, "connections": e.n, "signs_of_life": [when(e.start + b) for b in e.beats]}

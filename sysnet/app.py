"""The floating panel."""
from __future__ import annotations

import html
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
import zipfile
from collections import deque
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path

if sys.platform.startswith("linux") and os.environ.get("DISPLAY"):
    # Native Wayland windows may not stay on top or remember their position,
    # so prefer XWayland and fall back to Wayland if xcb cannot start.
    os.environ.setdefault("QT_QPA_PLATFORM", "xcb;wayland")

import psutil
from PySide6.QtCore import (QLocale, QLockFile, QObject, QPoint, QPointF, QRect, QRectF,
                            QSettings, QSize, QStandardPaths, Qt, QTimer, QUrl, Signal)
from PySide6.QtGui import (QAction, QActionGroup, QColor, QDesktopServices, QFont, QFontMetrics, QGuiApplication, QIcon,
                           QLinearGradient, QPainter, QPainterPath, QPen, QPixmap)
from PySide6.QtNetwork import QNetworkInformation
from PySide6.QtWidgets import (QApplication, QComboBox, QDialog, QFileDialog, QHBoxLayout, QHeaderView, QInputDialog,
                               QLabel, QLineEdit, QMenu,
                               QPushButton, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
                               QTabWidget, QToolTip, QVBoxLayout, QWidget)

from . import (__version__, advice, ai, backup, block, boot, conns, cpulimit, diskhealth, flowlog, engines, forensics, geo, harden, health, heatlog, ioc, lan, net, newip, probe, proclog, programs, respond,
               risk, rules, shield, speed, stats, store, sysinfo, traffic, updates, watch)
from .i18n import LANGUAGES, T
from .qsafe import QMessageBox, plain, popup, retire

HERE = Path(__file__).resolve().parent
W, H, PAD = 312, 168, 12
IP_WIDTH = 120
APP_ROW, LAN_ROW = 6, 10      # lines of the busiest program and of the home network
MORE = 128             # extra height when the details are open
SAMPLE_MS = 500        # traffic reading
FRAME_MS = 66          # wave animation
POINTS = 60            # 30 seconds of history
IP_EVERY = 60          # seconds between public IP checks
RETRY_EVERY = 10       # same, while offline
LOCAL_EVERY = 1.5      # adapter change check (VPN on/off, other Wi-Fi)
STARTUP = 15           # seconds before a new connection without answers counts as offline
DROP_MS = 8000         # a VPN that is back within this time only reconnected
DNS_EVERY = 15
LEAK_EVERY = 600       # DNS leak check; also after every IP change
PING_EVERY = 2
APP_EVERY = 3          # apps and their servers, only while somebody can see them
WIFI_EVERY = 60
SAVE_EVERY_MS = 60_000
TEST_HOURS = 3         # automatic speed test: this often, 0 = never
HOUR_CHOICES = (1, 3, 6, 12, 24)
IOC_EVERY, BEACON_EVERY = 1.0, 900       # seconds: new commands; contacts like a clock
UPDATES_EVERY = 86400
APP_IDLE = 10          # the same while nobody looks: for risky addresses and the traffic report
RISK_PAUSE = 600       # seconds between two notifications about risky addresses
SYSTEM_EVERY = 5       # temperature and battery; faster while the system window is open
SYSTEM_FAST = 1.5
BUSY_EVERY = 30         # which programs are at work
WATCH_EVERY, WATCH_SLOW, WATCH_DEEP = 5, 300 if conns.LINUX else 900, 86400      # USB and camera; autostarts and logins; the whole disk
LAN_EVERY = 900        # seconds between two looks for new devices, only where the user wants it
AI_HOURS = 1           # automatic analysis, once it is switched on
OWN_SETTINGS = ("vpn_alert_on", "risk_alert_on", "browser_log")     # changes that need no password
REMIND = 12            # hours before the same trouble is reported again
SETTLE = 300           # seconds on the same network before it may start
QUIET = 60_000         # bytes/s; the test waits until nobody needs the line
RECHECK = 180          # a slow result is measured again before anyone is told

BG, EDGE = QColor(16, 20, 28, 238), QColor(255, 255, 255, 28)
TEXT, DIM = QColor("#eef2f7"), QColor("#8b97a8")
DOWN, UP, WARN = QColor("#38bdf8"), QColor("#fb923c"), QColor("#f87171")
GOOD, MAYBE = QColor("#4ade80"), QColor("#facc15")
LINE_DOWN, LINE_UP = QColor("#0ea5e9"), QColor("#ea6a12")      # the same hues, darker for the report
BLOCK_FOR = (("min", 15, 900), ("hour", 1, 3600), ("hour", 3, 10800), ("hour", 8, 28800),
             ("day", 1, 86400), ("day", 7, 604800), ("forever", 0, 0))
SHARED = {"Google", "Microsoft"} | conns.HOSTS - {"Amazon AWS", "Google Cloud"}      # one address, many sites

INTERPRETER = re.compile(r"(python|node|perl|ruby|php|java|bash|sh|dash|zsh|electron)[\d.]*")
HELP = "https://github.com/canyorg/sysnet-monitoring/blob/main/README{}.md"

STYLE = """
QMenu, QDialog { background: #161b26; color: #eef2f7; }
QMenu { border: 1px solid #2b3446; padding: 5px; }
QMenu::item { padding: 5px 22px 5px 26px; border-radius: 5px; }
QMenu::item:selected { background: #27324a; }
QMenu::item:disabled { color: #5d6878; }
QMenu::separator { height: 1px; background: #2b3446; margin: 5px 8px; }
QToolTip { background: #161b26; color: #eef2f7; border: 1px solid #2b3446; }
QTabWidget::pane { border: 1px solid #2b3446; }
QTabBar::tab { background: #161b26; color: #8b97a8; padding: 7px 16px; }
QTabBar::tab:selected { color: #eef2f7; border-bottom: 2px solid #38bdf8; }
QTableWidget { background: #10141c; alternate-background-color: #141a25; color: #eef2f7;
               gridline-color: #222a39; border: none; selection-background-color: #27324a; }
QHeaderView::section { background: #161b26; color: #8b97a8; border: none; padding: 6px; }
QLabel { color: #8b97a8; }
QCheckBox { color: #eef2f7; spacing: 7px; }
QCheckBox::indicator, QTableWidget::indicator { width: 13px; height: 13px; border: 1px solid #4b5a78; border-radius: 4px; background: #10141c; }
QCheckBox::indicator:checked, QTableWidget::indicator:checked { background: #38bdf8; border-color: #38bdf8; }
QTextBrowser { background: #10141c; color: #c9d3e0; border: 1px solid #2b3446; padding: 6px; }
QScrollBar:vertical { background: #10141c; width: 10px; }
QScrollBar::handle:vertical { background: #33415f; border-radius: 4px; min-height: 24px; }
QScrollBar:horizontal { background: #10141c; height: 10px; }
QScrollBar::handle:horizontal { background: #33415f; border-radius: 4px; min-width: 24px; }
QSlider::groove:horizontal { background: #2a3242; height: 6px; border-radius: 3px; }
QSlider::sub-page:horizontal { background: #38bdf8; height: 6px; border-radius: 3px; }
QSlider::handle:horizontal { background: #eef2f7; width: 16px; margin: -5px 0; border-radius: 8px; }
QSlider::sub-page:horizontal:disabled { background: #33415f; }
QSlider::handle:horizontal:disabled { background: #5d6878; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QPushButton { background: #27324a; color: #eef2f7; border: none; border-radius: 5px; padding: 6px 14px; }
QPushButton:hover { background: #33415f; }
QPushButton:disabled { color: #5d6878; }
QLineEdit, QComboBox { background: #10141c; color: #eef2f7; border: 1px solid #2b3446; border-radius: 5px;
                       padding: 5px 8px; }
QComboBox QAbstractItemView { background: #161b26; color: #eef2f7; selection-background-color: #27324a; }
"""


def system_language() -> str:
    code = QLocale.system().name()[:2]
    return code if code in LANGUAGES else "en"


# --------------------------------------------------------------- background

def robot() -> QPixmap:
    """SysNet's own sign for the AI"""
    img = QPixmap(64, 64)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(DOWN, 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(QPointF(32, 8), QPointF(32, 18))
    p.drawLine(QPointF(5, 34), QPointF(5, 44))
    p.drawLine(QPointF(59, 34), QPointF(59, 44))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(DOWN)
    p.drawEllipse(QPointF(32, 7), 5, 5)
    p.drawRoundedRect(QRectF(11, 18, 42, 40), 11, 11)
    p.setBrush(QColor(BG.name()))
    p.drawEllipse(QPointF(23, 34), 5.5, 5.5)
    p.drawEllipse(QPointF(41, 34), 5.5, 5.5)
    p.drawRoundedRect(QRectF(23, 46, 18, 5), 2.5, 2.5)
    p.end()
    return img


class Watcher(QObject):
    """Does everything slow on its own thread and reports with signals."""
    ip = Signal(object, object)     # address or None, Geo or None
    dns = Signal(list)
    adapter = Signal(object, object, object)    # name, VPN on?, LAN address
    wifi = Signal(str)
    resolver = Signal(object)                   # Geo of the real DNS resolver

    def __init__(self):
        super().__init__()
        self._wake, self._stop = threading.Event(), threading.Event()
        self._geo = net.GeoLookup()
        self._round = 0          # grows with every network change

    def start(self):
        threading.Thread(target=self._watch, daemon=True).start()

    def refresh(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()

    @staticmethod
    def _look() -> tuple:
        """What identifies the current route. A VPN that reconnects often gets
        the same name and address again, but its adapter has a new number."""
        local = net.local_ip()
        nic = net.active_nic(local)
        try:
            number = socket.if_nametoindex(nic) if nic else 0
        except OSError:
            number = 0
        return local, nic, number

    def _watch(self):
        """Only looks at the adapters, so slow internet can never delay the VPN light."""
        seen = None
        while not self._stop.is_set():
            asked = self._wake.is_set()
            self._wake.clear()
            now = self._look()
            if now != seen or asked:
                seen = now
                self._round += 1
                local, nic, _ = now
                vpn = probe.is_vpn(nic, local)
                self.adapter.emit(nic, vpn, probe.lan_ip(local, vpn))
                threading.Thread(target=self._fetch, args=(self._round, now), daemon=True).start()
            self._wake.wait(LOCAL_EVERY)

    def _fetch(self, my_round: int, look: tuple):
        """Slow questions about one connection. Ends when the network changes."""
        local, start = look[0], time.monotonic()
        last_addr, servers = None, []
        next_ip = next_dns = next_leak = next_wifi = 0.0

        def valid():      # an answer that came over another route is worthless
            return self._round == my_round and not self._stop.is_set() and self._look() == look

        while self._round == my_round and not self._stop.is_set():
            now = time.monotonic()
            if now >= next_dns:
                servers = net.dns_servers(local)
                if valid():
                    self.dns.emit(servers)
                next_dns = now + DNS_EVERY
            if now >= next_ip:
                addr = net.public_ip() if local else None
                place = self._geo(addr) if addr else None
                if not valid():
                    self._stop.wait(0.5)
                    continue
                early = local and not addr and time.monotonic() - start < STARTUP
                if not early:       # a new VPN tunnel needs a moment before it carries data
                    self.ip.emit(addr, place)
                next_ip = time.monotonic() + (IP_EVERY if addr else 2 if early else RETRY_EVERY)
                if addr != last_addr:
                    last_addr, next_leak = addr, 0.0
            if now >= next_leak and last_addr:
                found = probe.real_resolver(servers)
                place = self._geo(found) if found else None
                if valid():
                    self.resolver.emit(place)
                next_leak = time.monotonic() + LEAK_EVERY
            if now >= next_wifi:
                name = probe.wifi_name()
                if valid():
                    self.wifi.emit(name)
                next_wifi = now + WIFI_EVERY
            self._stop.wait(1)


class Meter(QObject):
    """Ping and connections, on a second thread so slow lookups never delay them."""
    ping = Signal(object, int)
    app = Signal(object)

    def __init__(self):
        super().__init__()
        self.online, self.want_app, self.restart = False, False, False
        self.guard = 0           # look every so many seconds while nobody watches, 0 = never
        self.outside = None      # home network address while a VPN is on
        self.nic = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        stats, top, next_app = probe.PingStats(), conns.Connections(), 0.0
        watched = False
        while not self._stop.wait(PING_EVERY):
            if self.restart:
                self.restart, stats = False, probe.PingStats()
            if self.online:
                stats.add(probe.ping())
                if self.restart:     # the network changed during this ping
                    continue
                self.ping.emit(*stats.summary())
            if self.want_app != watched:         # somebody starts or stops looking
                watched, next_app = self.want_app, 0.0
            if not (watched or self.guard):
                top.reset()
                next_app = 0.0
            elif time.monotonic() >= next_app:
                self.app.emit(top.sample(self.outside, self.nic))
                next_app = time.monotonic() + (APP_EVERY if watched else self.guard) - 0.5


class SpeedTest(QObject):
    """Runs one speed test at a time on its own thread."""
    progress = Signal(str, float)       # "down" or "up", Mbps right now
    done = Signal(object, str)          # result or None, name of the error text or ""

    def __init__(self):
        super().__init__()
        self._cancel, self._thread = threading.Event(), None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self):
        if not self.running:
            self._cancel = threading.Event()
            self._thread = threading.Thread(target=self._run, args=(self._cancel,), daemon=True)
            self._thread.start()

    def stop(self):
        self._cancel.set()

    def _run(self, cancel):
        try:
            self.done.emit(speed.run_test(cancel, self.progress.emit, link=probe.link_info), "")
        except speed.Cancelled:
            self.done.emit(None, "")
        except net.RateLimited:
            self.done.emit(None, "limited")
        except speed.Failed:
            self.done.emit(None, "failed")


# ---------------------------------------------------------------- autostart

def launch_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    exe = shutil.which("sysnet", path=str(Path(sys.executable).parent))
    return [exe] if exe else [sys.executable, str(HERE.parent / "run.py")]


class Autostart:
    KEY = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"
    supported = sys.platform == "win32" or sys.platform.startswith("linux")

    @staticmethod
    def _file() -> Path:
        cfg = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
        return Path(cfg) / "autostart" / "sysnet.desktop"

    @classmethod
    def enabled(cls) -> bool:
        if sys.platform == "win32":
            return QSettings(cls.KEY, QSettings.Format.NativeFormat).contains("SysNet")
        return cls._file().exists()

    @classmethod
    def set(cls, on: bool):
        cmd = " ".join(f'"{c}"' for c in launch_command())
        if sys.platform == "win32":
            reg = QSettings(cls.KEY, QSettings.Format.NativeFormat)
            reg.setValue("SysNet", cmd) if on else reg.remove("SysNet")
        elif on:
            cls._file().parent.mkdir(parents=True, exist_ok=True)
            cls._file().write_text("[Desktop Entry]\nType=Application\nName=SysNet Monitoring\n"
                                   f"Exec={cmd}\nIcon={HERE / 'icon.png'}\nTerminal=false\n", encoding="utf-8")
        else:
            cls._file().unlink(missing_ok=True)


# -------------------------------------------------------------------- panel

def ui_font(px: float, bold=False, mono=False) -> QFont:
    f = QFont()
    if mono:
        f.setFamilies(["JetBrains Mono", "Cascadia Mono", "Adwaita Mono", "Source Code Pro",
                       "Consolas", "DejaVu Sans Mono", "monospace"])
        f.setStyleHint(QFont.StyleHint.Monospace)
    f.setPixelSize(round(px))
    f.setWeight(QFont.Weight.DemiBold if bold else QFont.Weight.Normal)
    return f


def timer(parent: QObject, ms: int, once=False) -> QTimer:
    # Setters, not keyword arguments: PySide6 on Python 3.14 can reject those.
    t = QTimer(parent)
    t.setInterval(ms)
    t.setSingleShot(once)
    return t


@lru_cache(maxsize=300)
def flag_picture(code: str) -> QPixmap:
    picture = QPixmap()
    if code:
        try:
            with zipfile.ZipFile(HERE / "flags.zip") as z:
                picture.loadFromData(z.read(f"{code.lower()}.png"))
        except (KeyError, OSError):
            pass
    return picture


def metered() -> bool:
    """True on mobile data and other connections marked as metered."""
    try:
        if not QNetworkInformation.instance():
            QNetworkInformation.loadBackendByFeatures(QNetworkInformation.Feature.Metered)
        info = QNetworkInformation.instance()
        return bool(info and info.isMetered())
    except (AttributeError, RuntimeError):
        return False


class Analyst(QObject):
    """Collects the facts and asks the AI on its own thread, one question at a time."""
    done = Signal(object, str, bool)        # report or None, error, error needs the user
    facts = Signal(str)                     # what would be sent

    def __init__(self, keys: ai.Keys):
        super().__init__()
        self.keys, self.busy = keys, False

    def start(self, known: dict, sources: tuple, provider: str = "", model: str = "", language: str = "English", parts=(), secrets=None):
        """Without a provider the facts are only shown."""
        if not self.busy:
            self.busy = True
            threading.Thread(target=self._run, args=(known, sources, provider, model, language, parts, secrets or {}),
                             daemon=True).start()

    def _run(self, known, sources, provider, model, language, parts, secrets):
        report, error, fatal = None, "", False
        try:
            told = ai.scrub({k: known.pop(k) for k in ("alarms", "file_access", "watch_events", "programs_busy_last_day", "updates") if k in known} | ai.slow_facts(parts), secrets)
            facts = {**known, "system": ai.system_facts(), **told, **ai.connections(*sources)}
            if provider:
                report = ai.ask(provider, self.keys.get(provider), model, facts, language)
        except ai.Failed as e:
            error, fatal = str(e), e.fatal
        except Exception as e:      # an odd system must not leave the window waiting forever
            error = f"{type(e).__name__}: {e}"
        self.busy = False
        try:
            if provider or error:
                self.done.emit(report, error, fatal)
            else:
                self.facts.emit(json.dumps(facts, ensure_ascii=False, indent=1))
        except RuntimeError:        # the app was closed meanwhile
            pass


class SystemWatch(QObject):
    """Processor, battery and memory on a thread of its own"""
    look = Signal(object)
    busy = Signal(object)                  # all processes, now and then

    def __init__(self):
        super().__init__()
        self.name = sysinfo.cpu_name()
        self.fast = False                  # the system window is open
        self._stop, self._wake = threading.Event(), threading.Event()

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def hurry(self, fast: bool):
        self.fast = fast
        if fast:
            self._wake.set()

    def _run(self):
        reader, turn, watch_, due = sysinfo.Reader(cpulimit.top_ghz()), 0, sysinfo.ProcessWatch(), 0.0
        while not self._stop.is_set():
            self._wake.wait(SYSTEM_FAST if self.fast else SYSTEM_EVERY)
            self._wake.clear()
            if self._stop.is_set():
                return
            turn += 1
            try:
                self.look.emit(reader.look(processes=self.fast and (turn % 2 == 0 or turn < 3)))
                if time.monotonic() >= due:
                    due = time.monotonic() + BUSY_EVERY
                    self.busy.emit(watch_.look())
            except (psutil.Error, OSError, ValueError) as e:      # one odd sensor must not end it
                print(f"SysNet system watch: {e}", file=sys.stderr)
            except RuntimeError:
                return


class GuardWatch(QObject):
    """Autostarts, USB, camera, logins and disks on a thread of its own; everything found goes to the panel"""
    found = Signal(str, object)

    def __init__(self, guard: watch.Watch, disks: diskhealth.DiskLog):
        super().__init__()
        self.guard, self.disks, self._stop = guard, disks, threading.Event()

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _run(self):
        slow, disk, g = 0.0, 0.0, self.guard
        while not self._stop.wait(WATCH_EVERY):
            now = time.monotonic()
            jobs = [("eyes", g.look_at_eyes), ("usb", g.look_at_usb)]
            if not slow or now - slow >= WATCH_SLOW:
                deep = time.time() - g.known.data["suid"] >= WATCH_DEEP
                slow = now
                jobs += [("starts", lambda deep=deep: g.look_at_starts(deep)), ("logins", g.look_at_logins), ("save", g.save)]
            if not disk or now - disk >= WATCH_DEEP:
                disk = now
                jobs.append(("disk", diskhealth.drives))
            for name, work in jobs:
                if self._stop.is_set():
                    return
                try:
                    result = work()
                except Exception as e:                     # one odd file or device must not end it
                    print(f"SysNet watch, {name}: {type(e).__name__}: {e}", file=sys.stderr)
                    continue
                try:
                    if result:
                        self.found.emit(name, result)
                except RuntimeError:                       # the panel is gone
                    return


class IocWatch(QObject):
    """Looks for signs of a break-in on a thread of its own"""
    signs = Signal(object)

    def __init__(self, watchman: ioc.Watchman, rhythms=None):
        super().__init__()
        self.watchman, self.rhythms, self._stop = watchman, rhythms, threading.Event()

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _run(self):
        said, due = "", time.monotonic() + 300
        while not self._stop.wait(IOC_EVERY):
            found = []
            try:
                found = self.watchman.look()
                if self.rhythms and time.monotonic() >= due:
                    due = time.monotonic() + BEACON_EVERY
                    found += self.watchman.beacons(self.rhythms())
            except Exception as e:                         # one odd process must not end the watch
                text = f"SysNet signs: {type(e).__name__}: {e}"
                if text != said:
                    said = text
                    print(text, file=sys.stderr)
            try:
                if found:
                    self.signs.emit(found)
            except RuntimeError:
                return


class ShieldWatch(QObject):
    """The protection: one thread notices, one examines, a third one scans when it is asked to"""
    news = Signal(str, object)

    def __init__(self, guard: shield.Shield):
        super().__init__()
        self.shield, self._stop = guard, threading.Event()
        guard._tell = self.tell

    def tell(self, kind: str, row: dict):
        try:
            self.news.emit(kind, row)
        except RuntimeError:
            self._stop.set()

    def start(self):
        for work in (self._look, self._work):
            threading.Thread(target=work, daemon=True).start()

    def stop(self):
        self._stop.set()
        self.shield.close()

    def scan(self, mode: str, paths=()) -> bool:
        if not (job := self.shield.start_scan(mode, paths)):
            return False

        def run():
            try:
                job.run()
            except Exception as e:                         # one odd file must not leave it running for ever
                print(f"SysNet scan: {type(e).__name__}: {e}", file=sys.stderr)
            self.tell("scanned", {"n": len(job.found), "worked": job.worked, "stopped": job.cancel.is_set(), "mode": mode, "looked": job.total})
        threading.Thread(target=run, daemon=True).start()
        return True

    def _try(self, work, said: list):
        try:
            return work()
        except Exception as e:
            text = f"SysNet protection: {type(e).__name__}: {e}"
            if text not in said and len(said) < 20:
                said.append(text)
                print(text, file=sys.stderr)
            return None

    def _look(self):
        said = []
        while not self._stop.wait(1.0):
            self._try(self.shield.look, said)

    def _work(self):
        said, due = [], 0.0
        while not self._stop.wait(0.5):
            self._try(lambda: self.shield.work(self.shield.cancel), said)
            if time.monotonic() >= due:
                due = time.monotonic() + 900
                self._try(self.shield.known.refresh, said)
                self._try(lambda: self.shield.vault.old(self.shield.options["days"]), said)
                self._try(self.shield.cases.save_if, said)


class Panel(QWidget):
    scanner_done = Signal(bool, str)
    backup_done = Signal(object)
    tools_done = Signal(bool, str)
    acted = Signal(object, object)
    report_wanted = Signal(str)     # the button in a notification was pressed
    block_done = Signal(bool, str)
    newip_done = Signal(object, str)
    heat_found = Signal(float, str, float, bool)
    health_done = Signal(object)
    program_found = Signal(object)
    updates_found = Signal(object)
    updates_done = Signal(bool, str)
    lan_done = Signal(object)

    def __init__(self, settings: QSettings, folder: Path, watcher: Watcher | None = None,
                 meter: Meter | None = None, tester: SpeedTest | None = None, systemwatch: SystemWatch | None = None,
                 guard: shield.Shield | None = None):
        super().__init__()
        self.cfg, self.watcher, self.meter = settings, watcher, meter
        T.set(self.cfg.value("language", "", str) or system_language())
        self.history, self.usage = store.History(folder), store.Usage(folder)
        self.speeds, self.tester = store.SpeedLog(folder), tester
        self.test_now: tuple[str, float] | None = None      # direction and speed while testing
        self.test_note = ""
        self.test_context = ("", None)                      # ISP and VPN at the start
        self.test_auto = False
        self.test_hours = self.cfg.value("test_hours", -1, int)
        if self.test_hours < 0:      # up to 1.3 there was only a daily test, on or off
            self.test_hours = TEST_HOURS if self.cfg.value("daily_test", True, bool) else 0
        self.recheck = False
        self.not_before = 0.0                               # next automatic try
        self.report = self.assess_last()
        self._report_window = None
        self.report_wanted.connect(self.open_from_alert)
        self.guard = probe.VpnGuard()
        self.drop_told = False
        self.vpn, self.lan, self.wifi = None, None, ""
        self.ping: tuple[float | None, int] | None = None
        self.resolver, self.tested = None, False
        self.flows: conns.Snapshot | None = None
        self.names = conns.Names()
        self.countries, self.journal = geo.Countries(), forensics.Journal()
        self.traffic_log, self._traffic_window = traffic.TrafficLog(folder), None
        self.flow_log = flowlog.FlowLog(folder, own=net.is_own)
        self._flows_window, self._block_window = None, None
        self.block_busy = False
        self.block_done.connect(self.blocks_changed)
        self.newip_done.connect(self.newip_ran)
        self.newip_busy, self.newip_old, self.newip_error = False, None, ""
        self.fresh_until = self.same_until = 0.0
        self._newip_wait = timer(self, 20_000, once=True)        # for the new address, once the command has ended
        self._newip_wait.timeout.connect(self.newip_over)
        self.ai_icon = self.load_ai_icon(folder)
        self.system: sysinfo.Look | None = None
        self.systemwatch, self._system_window = systemwatch, None
        self.cpu_name = systemwatch.name if systemwatch else ""
        self.heat = sysinfo.HeatGuard(self.cfg.value("heat_limit", sysinfo.LIMIT, int))
        self.long_heat = sysinfo.LongHeat(self.heat.limit)
        self.heat_log, self.load_log, self.memory_log, self.fan_log = (make(folder) for make in (
            heatlog.HeatLog, heatlog.load_log, heatlog.memory_log, heatlog.fan_log))
        self.program_log = proclog.ProgramLog(folder)
        self.records = (self.heat_log, self.load_log, self.memory_log, self.fan_log, self.program_log)
        self.watch, self.disk_log, self.boot_log = watch.Watch(folder), diskhealth.DiskLog(folder), boot.BootLog(folder)
        self.drives: list[diskhealth.Drive] = []
        self.watch.command = " ".join(f'"{c}"' for c in launch_command())
        self._watch_window = self._week_window = self._boost_window = None
        self.boosts = store.Boosts(folder)
        self.battery_test = sysinfo.BatteryTest(folder)
        self.heat_found.connect(self.tell_heat)
        if systemwatch:
            systemwatch.look.connect(self.set_system)
            systemwatch.busy.connect(self.set_busy)
        self.after_root = None                              # what to do once the running root step ended
        self.programs, self.identifier = programs.Programs(folder), programs.Identifier()
        self.tell_new = self.cfg.value("tell_new", True, bool)
        self.program_found.connect(self.tell_program)
        self.health: list[health.Check] = []
        self.health_busy, self.health_at = False, 0.0
        self.health_done.connect(self.set_health)
        self.devices, self.devices_now, self.lan_busy, self.lan_note, self.lan_at = lan.Devices(folder), None, False, "", 0.0
        self._new_router, self._network_question = "", None
        self.lan_done.connect(self.set_devices)
        self._safety_window, self._detail_windows = None, []
        self.kill_on = bool(block.read_options()["kill"])
        self.tray, self.alert_report = None, ""
        self.lists = risk.Lists(folder)
        self.rules = rules.Rules(folder, name=lambda key: T["r_t_" + key])
        self.watchman = ioc.Watchman(folder, lists=self.lists, follower=rules.Follower(folder, self.rules))
        self.watchman.country = self.countries.code
        self.shield = guard or shield.Shield(folder, "", engine=engines.local())       # without folders it watches nothing
        for name, usual in shield.OPTIONS.items():
            self.shield.options[name] = self.cfg.value("shield_" + name, usual, type(usual))
        self.protector: ShieldWatch | None = None
        self.scanner_busy, self.scanner_note, self.vt_key = False, "", ""
        self._vt: engines.VirusTotal | None = None
        self.shield._vt = lambda: self._vt
        self.scanner_done.connect(self.scanner_installed)
        self.acted.connect(self.note_acts)
        self.plans, self._backup_window = backup.Plans(folder), None
        self.backup_done.connect(self.backup_over)
        self.tools_done.connect(self.tools_installed)
        self._tried: dict[tuple, float] = {}                 # program -> when it was last stopped
        self._protect_window, self.hard_before, self.hard_items = None, harden.Before(folder), []
        self.processor = ioc.Processor(self.cfg.value("cpu_limit", ioc.HIGH_CPU, int))
        self._alarm_window, self.busiest = None, ("", 0.0)
        self.waiting: updates.Waiting | None = None
        self.updates_busy, self.installing, self.update_note = False, False, ""
        self.updates_found.connect(self.set_updates)
        self.updates_done.connect(self.updates_installed)
        self.risk_on = self.cfg.value("risk", True, bool)
        self.risk_quiet = 0.0                               # no notification before this moment
        self.risk_told = self._remembered("risk_told")      # address -> when
        self.analyst = Analyst(ai.Keys(folder))
        if guard:
            threading.Thread(target=lambda: self.use_vt_key(self.analyst.keys.get("virustotal")), daemon=True).start()       # the keyring may take its time
        self.analyst.done.connect(self.ai_done)
        self.reports = store.Reports(folder)
        self.reasons, self.applying = store.Reasons(folder), []
        self.folder, self._browser_file, self._browser_window = Path(folder), store.BrowserLog(folder), None
        self.learn_sites()
        self.ai_error, self._ai_window = "", None
        self.ai_told = self._remembered("ai_told")          # problem -> when
        self._history_window = None
        self.addr, self.geo, self.loaded = None, None, False
        self.dns: list[str] = []
        self.nic = None
        self.os_text = net.os_label()
        self.hidden = self.cfg.value("hide_ip", False, bool)
        self.on_top = self.cfg.value("on_top", True, bool)
        self.open = self.cfg.value("details", False, bool)
        self.notify = self.cfg.value("notify_vpn", True, bool)
        self.keep = self.cfg.value("keep_history", True, bool)
        self.traffic = net.Traffic()
        self.down = deque([0.0] * (POINTS + 2), maxlen=POINTS + 2)
        self.up = deque([0.0] * (POINTS + 2), maxlen=POINTS + 2)
        self.peak = 20_000.0
        self.sampled = time.monotonic()
        self.flash_until = 0.0
        self._press: QPoint | None = None

        self.setFixedSize(W, H + (MORE if self.open else 0))
        self.setWindowTitle("SysNet Monitoring")
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setMouseTracking(True)
        self._flags()
        self._restore_position()

        self._saver = timer(self, 400, once=True)
        self._saver.timeout.connect(lambda: self.cfg.setValue("pos", self.pos()))
        self._sampler = timer(self, SAMPLE_MS)
        self._sampler.timeout.connect(self.take_sample)
        self._sampler.start()
        self._frames = timer(self, FRAME_MS)
        self._frames.timeout.connect(self._frame)
        self._frames.start()

        self._usage_saver = timer(self, SAVE_EVERY_MS)
        self._usage_saver.timeout.connect(self.usage.save)
        self._usage_saver.timeout.connect(self.save_records)
        self._usage_saver.timeout.connect(lambda: self.battery_test.save_if(self.keep))
        self._usage_saver.start()

        self._drop = timer(self, DROP_MS, once=True)
        self._drop.timeout.connect(self.vpn_dropped)
        self._daily = timer(self, 30_000)
        self._daily.timeout.connect(self.daily_check)
        self._daily.start()

        self._care = timer(self, 60_000)
        self._care.timeout.connect(self.care)
        self._care.start()

        if tester:
            tester.progress.connect(self.set_test_progress)
            tester.done.connect(self.set_test_result)
        if meter:
            meter.want_app = self.open
            self.set_guard()
            meter.ping.connect(self.set_ping)
            meter.app.connect(self.set_app)
        if watcher:
            watcher.wifi.connect(self.set_wifi)
            watcher.resolver.connect(self.set_resolver)
            watcher.ip.connect(self.set_ip)
            watcher.dns.connect(self.set_dns)
            watcher.adapter.connect(self.set_nic)

    # -- window

    def _flags(self):
        f = Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
        if self.on_top:
            f |= Qt.WindowType.WindowStaysOnTopHint
        self.setWindowFlags(f)

    def _restore_position(self):
        pos = self.cfg.value("pos")
        if isinstance(pos, QPoint):
            r = QRect(pos, self.size())
            for s in QGuiApplication.screens():
                seen = s.availableGeometry().intersected(r)
                if seen.width() > 60 and seen.height() > 40:
                    self.move(pos)
                    return
        a = QGuiApplication.primaryScreen().availableGeometry()
        self.move(a.right() - W - 24, a.top() + 24)

    def moveEvent(self, _):
        if hasattr(self, "_saver"):
            self._saver.start()

    # -- data

    def set_ip(self, addr, geo):
        if self.newip_busy and addr and addr != self.newip_old:
            self.newip_busy, self.fresh_until = False, time.monotonic() + 5
            self._newip_wait.stop()
        self.addr, self.geo, self.loaded = addr, geo, True
        if geo and geo.isp and self.vpn is False:
            self.cfg.setValue("home_isp", geo.isp)   # needed to recognise a leak later
        if addr and self.keep:
            self.history.record(addr, geo, self.vpn)
        self._tooltip()
        self.update()

    def set_dns(self, servers):
        self.dns = self.names.servers = servers
        self._tooltip()
        self.update()

    def _tooltip(self):
        self.setToolTip("" if self.hidden else plain(self.details()))

    def set_nic(self, nic, vpn, lan):
        if (nic, vpn) != (self.nic, self.vpn):      # the old address no longer applies
            self.addr, self.geo, self.loaded = None, None, nic is None
        self.nic, self.vpn, self.lan = nic, vpn, lan
        self.not_before = max(self.not_before, time.monotonic() + SETTLE)
        self.ping, self.resolver, self.tested = None, None, False
        self.names.sites.expire()                   # another DNS may know other addresses
        if self.meter:
            self.meter.online, self.meter.restart = nic is not None, True
            self.meter.outside, self.meter.nic = lan if vpn else None, nic
        if self.test_now:      # half on the VPN and half off it would mean nothing
            self.stop_speed_test()
        event = self.guard.update(vpn)
        if event == "down":
            self._drop.start()
        elif event == "up":
            self._drop.stop()
            if self.drop_told and self.notify:
                self.alert(T["vpn_up"], T["vpn_up_text"])
            self.drop_told = False
        self.update()

    def vpn_dropped(self):
        if self.vpn is None or self.newip_busy:           # offline right now, so nothing leaks: look again later
            self._drop.start()
        elif not self.vpn:
            self.drop_told = True
            self.log_alarm("vpn", ioc.NOTE, T["vpn_down"], T["vpn_down_text"], key="vpn")
            if self.notify and self.kill_on:
                self.alert(T["vpn_cut"], T["vpn_cut_text"])
            elif self.notify:
                self.alert(T["vpn_down"], T["vpn_down_text"])

    def set_wifi(self, name):
        self.wifi = name
        self.update()

    def set_ping(self, ms, loss):
        self.ping = (ms, loss)
        self.update()

    def set_resolver(self, geo):
        self.resolver, self.tested = geo, True
        self.update()

    def set_app(self, flows):
        self.flows = flows
        self.journal.add(flows)
        self.watchman.snapshot = flows
        if self.keep:
            self.traffic_log.add(flows)
            self.flow_log.add(flows)
        self.watch_programs(flows)
        if self._flows_window and self._flows_window.isVisible():
            self._flows_window.fill()
        self.check_risk()
        self.update()

    # -- processor, battery, processes

    def set_system(self, look: sysinfo.Look):
        self.system = look
        self.battery_test.add(look.battery)
        if look.battery:
            look.battery.measured = self.battery_test.capacity
        if self._system_window and self._system_window.isVisible():
            self._system_window.show_look(look)
        if self.keep:
            self.heat_log.add(look.temp)
            self.load_log.add(look.cpu)
            self.memory_log.add(look.memory.percent if look.memory else None)
            self.fan_log.add(look.fan)
            self.disk_log.add(look.disks)
        short, long = self.heat.update(look.temp), self.long_heat.update(look.temp)
        if short or long:
            self.find_heater(look.temp if short else self.long_heat.mean, not short)
        if self.processor.update(look.cpu) and self.tells("cpu"):
            who, cpu = self.busiest
            self.note(ioc.Sign("cpu", ioc.WARN, who or "?", key="cpu", values={"n": T.percent(round(self.processor.mean)), "cpu": T.percent(round(cpu))}))
        for source, value in (("cpu", look.cpu), ("memory", look.memory.percent if look.memory else None), ("temperature", look.temp)):
            if value is not None:
                self.tell_rules(source, f"{value:.0f}{' °C' if source == 'temperature' else '%'} {self.busiest[0]}".strip(), number=value)
        if self.open:
            self.update()

    def set_busy(self, found: list[sysinfo.Process]):
        """All processes, now and then"""
        if self.keep:
            self.program_log.add(found)
        groups, ram = sysinfo.group(found), psutil.virtual_memory()
        self.busiest = sysinfo.busiest(found)
        for s in self.watchman.memory.add(groups, 100 * ram.available / ram.total, ram.total):
            self.note(s)

    def save_records(self):
        for log in self.records:
            log.save()
        self.watchman.save(self.keep)
        self.rules.save_if()
        self.shield.cases.save_if()

    # -- signs of a break-in

    KINDS = {"files": "files", "ram": "ram", "lowram": "ram", "cpu": "cpu", "malware": "virus", "suspect": "virus", "trap": "virus", "rule": "rules"}              # all others: "ioc"

    def set_signs(self, found: list[ioc.Sign]):
        for s in found:
            self.note(s)

    def note(self, s: ioc.Sign):
        """Writes a sign down, and tells about it when it is worth it"""
        from .alarmwindow import reason, title
        if s.hand and s.level == ioc.NOTE and s.kind != "recon" and self.cfg.value("ioc_hand", False, bool):
            s.level = ioc.WARN
        known = s.key in self.watchman.alarms.known
        e = self.watchman.alarms.add(s)
        if not known:
            self.respond_to(s)
        if not e:
            return
        if self.tells(self.KINDS.get(s.kind, "ioc")):
            self.alert(title(e), "\n".join(x for x in (e["what"][:160], reason(e)[:260]) if x), report="protection" if s.kind in ("malware", "suspect") else "alarms")
        if e["level"] == ioc.DANGER and self.ai_on and time.time() - self.ai_last() > 1800:
            self.cfg.remove("ai_last")                   # let the AI have a look at it now
        if self._alarm_window and self._alarm_window.isVisible():
            self._alarm_window.refresh()
        self.update()

    def tell_rules(self, source: str, text: str, **more):
        """For the user's own rules: what other parts of the panel noticed"""
        for s in self.rules.feed(source, text, **more):
            self.note(s)

    def respond_to(self, s: ioc.Sign):
        """Stops what raised the alarm, if the user has switched that on"""
        todo = respond.wanted(s) if self.shield.options["respond"] else set()
        if not todo:
            return
        key, now = (s.pid, s.exe, s.ip), time.monotonic()
        if now - self._tried.get(key, -1e9) < 600:
            return
        self._tried = {k: t for k, t in self._tried.items() if now - t < 600} | {key: now}
        if rules.BLOCK in todo and s.ip and block.supported():
            if not self.names.owner(s.ip) == "LAN" and not self.needed_for_network(s.ip):
                self.root_step("add", s.ip, "86400")
        if todo - {rules.BLOCK}:
            self.carry_out(s)

    def act_on(self, e: dict):
        """By hand, from the alarm window"""
        s = ioc.Sign(e["kind"], e["level"], e["who"], e["what"], key=e["key"], pid=int(e.get("pid") or 0), exe=e.get("exe") or "", act=rules.LOCK)
        self.carry_out(s)

    def carry_out(self, s: ioc.Sign):
        def work():
            try:
                done = respond.intervene(s, self.shield)
            except Exception as e:
                print(f"SysNet response: {type(e).__name__}: {e}", file=sys.stderr)
                return
            try:
                self.acted.emit(s, done)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def note_acts(self, s: ioc.Sign, done: list):
        """What was done comes into the alarm and is told"""
        if not done:
            return
        alarms = self.watchman.alarms
        with alarms._lock:
            for e in reversed(alarms.rows):
                if e["key"] == s.key:
                    e["done"], alarms._dirty = [list(x) for x in done], True
                    break
        good = [T["q_" + what] for what, error in done if not error]
        if good and self.tells(self.KINDS.get(s.kind, "ioc")):
            self.alert(T["q_title"].format(who=s.who or "?"), " ".join(good), report="alarms")
        if self._alarm_window and self._alarm_window.isVisible():
            self._alarm_window.refresh()

    # -- backups

    def care_for_backups(self):
        """Once a minute: is one due, and is this a good moment?"""
        p = self.plans.next()
        for x in self.plans.listed():                       # the disk is missing, or Windows wants a click: said once a day
            if x["on"] and x["error"] in ("unplugged", "click") and time.time() - self.cfg.value("backup_told_" + x["id"], 0.0, float) > 86400:
                self.cfg.setValue("backup_told_" + x["id"], time.time())
                if self.tells("backup"):
                    self.alert(x["name"] or T["bk_menu"], T["bk_e_" + x["error"]].format(detail=x["detail"]), report="backup")
        if not p:
            self.ask_for_a_copy()
            return
        battery = psutil.sensors_battery()
        if battery and battery.power_plugged is False and battery.percent < 40 or p["place"] in (backup.SSH, backup.DRIVE, backup.PROTON) and metered():
            return
        self.start_backup(p["id"])

    def ask_for_a_copy(self):
        """A backup that lies only on this computer dies with it: said every two weeks until there is a second place"""
        if self.plans.summary()[0] == "here" and self.tells("backup") and time.time() - self.cfg.value("backup_copy_told", 0.0, float) > 14 * 86400:
            self.cfg.setValue("backup_copy_told", time.time())
            self.alert(T["bk_copy_title"], T["bk_copy_text"], report="backup")

    def start_backup(self, id: str):
        if self.plans.now:
            return

        def work():
            password = self.analyst.keys.get("backup-" + id)          # the keyring may take its time
            result = self.plans.run(id, password)
            try:
                self.backup_done.emit(result)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()
        QTimer.singleShot(300, self.show_backup_state)

    def backup_over(self, p: dict):
        bad = p.get("error") not in ("", None, "unread", "stopped", "unplugged", "click")
        if bad and time.time() - self.cfg.value("backup_told_" + p["id"], 0.0, float) > 86400:
            self.cfg.setValue("backup_told_" + p["id"], time.time())
            text = T["bk_e_" + p["error"]].format(detail=p["detail"])
            self.log_alarm("backup", ioc.WARN, T["bk_failed"].format(name=p["name"] or T["bk_menu"]), text, key="backup|" + p["id"])
            if self.tells("backup"):
                self.alert(T["bk_failed"].format(name=p["name"] or T["bk_menu"]), text, report="backup")
        elif not bad:
            self.cfg.remove("backup_told_" + p.get("id", ""))
        self.show_backup_state()

    def show_backup_state(self):
        for w in (self._backup_window, self._safety_window):
            if w and w.isVisible():
                w.fill_checks() if w is self._safety_window else w.refresh()

    def tools_installed(self, ok: bool, error: str):
        self.scanner_busy = False
        self.scanner_note = T["bk_installed"] if ok else f"{T['root_failed']}: {error}" if error else T["act_cancelled"]
        if ok:
            self.fit_image()
        self.show_backup_state()

    def save_backup(self, p: dict, password: str | None = None) -> dict | None:
        """Keeps a plan. The password lies in the keyring and never in the list of plans."""
        p = self.plans.put(p)
        if p and password is not None:
            self.analyst.keys.set("backup-" + p["id"], password if p["secret"] else "")
        self.fit_image()
        self.check_health()
        return p

    def drop_backup(self, id: str):
        last_image = (self.plans.get(id) or {}).get("what") == backup.IMAGE and not any(p["what"] == backup.IMAGE for p in self.plans.listed() if p["id"] != id)
        self.plans.remove(id)
        self.analyst.keys.set("backup-" + id, "")
        if last_image and conns.LINUX and (block.read_options()["image"] or block.image_folder().exists()):
            self.root_step("image", "clean", after=lambda ok: self.show_backup_state())
        else:
            self.fit_image()
        self.check_health()

    def fit_image(self):
        """Linux: the root part makes the image; its timer has to match the plan"""
        if not conns.LINUX or not block.supported():
            return
        plans = [x for x in self.plans.listed() if x["what"] == backup.IMAGE and x["on"]]       # one image for all of them, as often as the most eager plan wants it
        now = block.read_options()["image"]
        want = {"every": min((x["every"] for x in plans), key=list(backup.RHYTHMS).index), "home": any(x["home"] for x in plans), "user": os.getuid()} if plans else None
        if now != want and not (want and not shutil.which("rear", path="/usr/sbin:/usr/bin:/sbin")):
            self.root_step("image", *((want["every"], "home" if want["home"] else "nohome", str(want["user"]), *(() if backup.newest_image() or want["every"] == "hand" else ("now",))) if want else ("off",)), after=lambda ok: self.show_backup_state())

    def show_backup(self, tab=0):
        from .backupwindow import BackupWindow
        if not (self._backup_window and self._backup_window.isVisible()):
            retire(self._backup_window)
            self._backup_window = BackupWindow(self, tab)
            self._backup_window.show()
        self._backup_window.tabs.setCurrentIndex(tab)
        self._backup_window.raise_()

    def guards(self) -> list[tuple[str, str, str]]:
        """What protects this computer right now: [(name, "good", "mid", "bad" or "off", in words)], for the head of the security window"""
        s, o = self.shield, self.shield.options
        state, p = self.plans.summary()
        ready = s.engine.ready()
        return [("protection", "off" if not (o["downloads"] or o["active"]) else "good" if ready else "mid", T["gd_on"] + f" ({s.engine.name})" if ready and (o["downloads"] or o["active"]) else T["gd_half"] if o["downloads"] or o["active"] else T["gd_off"]),
                ("respond", "good" if o["respond"] else "off", T["gd_on" if o["respond"] else "gd_off"]),
                ("virustotal", "good" if self.vt_key and o["ask"] else "off", (T["gd_docs"] if o["documents"] else T["gd_nodocs"] if o["programs"] else T["gd_print"]) if self.vt_key and o["ask"] else T["gd_off"]),
                ("backup", {"good": "good", "here": "mid", "late": "mid", "bad": "bad", "off": "off"}[state], T["gd_off"] if state == "off" else T["gd_" + state] + (f", {datetime.fromtimestamp(p['done']):%d.%m. %H:%M}" if p.get("done") else ""))]

    def guard_checks(self) -> list[health.Check]:
        """The same as points of the security score"""
        found = {name: (state, text) for name, state, text in self.guards()}
        points = {"good": health.GOOD, "mid": health.MID, "bad": health.BAD}
        return [health.Check("virus", 10, points.get(found["protection"][0], health.BAD), found["protection"][1], action="" if found["protection"][0] == "good" else "protection"),
                health.Check("backup", 10, points.get(found["backup"][0], health.MID), found["backup"][1], action="" if found["backup"][0] == "good" else "backup")]

    # -- virus protection

    def protect(self, kind: str, row: dict):
        """News from the protection"""
        from .protectwindow import sign_text
        window = self._protect_window if self._protect_window and self._protect_window.isVisible() else None
        if kind in ("bad", "odd"):
            bad, why = kind == "bad", "; ".join(sign_text(*w) for w in row["why"][:3])
            s = ioc.Sign("malware" if bad else "suspect", ioc.DANGER if bad else ioc.WARN, row["name"], row["home"], "T1204", why, f"{kind}|{row['sha256'] or row['home']}", values={"why": why, "state": row["state"]}, exe=row["home"])
            self.note(s)
        elif kind == "fine" and row["source"] == "download" and self.tells("clean") and not (window and window.isActiveWindow()):
            self.alert(T["p_ready"].format(name=row["name"]), T["p_ready_text"], report="protection")
        elif kind == "ransom":
            self.plans.paused = time.time()                  # no good backup is replaced by encrypted files
            self.plans.cancel.set()
            what = f"{row['who']} ({row['mb']} MB/s)" if row["who"] else ""
            self.note(ioc.Sign("trap", ioc.DANGER, row["who"] or "?", row["home"], "T1486", what, f"trap|{row['home']}|{row['pid']}", pid=row["pid"]))
        elif kind == "usb" and self.shield.options["usb"]:
            self.start_scan("paths", [row["home"]])
        elif kind == "scanned" and not row["stopped"]:
            self.cfg.setValue("scan_told", time.time())
            if self.tells("clean") and not window or row["n"]:
                self.alert(T["p_scan_bad"].format(n=row["n"]) if row["n"] else T["p_scan_good" if row["worked"] else "p_scan_half"], T["p_scan_sum"].format(n=f"{row['looked']:n}"), report="scan")
        if window:
            window.refresh(0)
        self.update()

    def start_scan(self, mode: str, paths=()):
        if self.protector:
            self.protector.scan(mode, paths)
        if self._protect_window and self._protect_window.isVisible():
            self._protect_window.refresh(0)

    def scan_due(self) -> bool:
        """Once a week, when the computer has been on for a while and runs on mains power"""
        if not (self.protector and self.shield.options["weekly"]) or self.shield.scan and self.shield.scan.running:
            return False
        last = max(self.shield.cases.times.get("quick", 0), self.shield.cases.times.get("full", 0), self.cfg.value("scan_began", 0.0, float))
        battery = psutil.sensors_battery()
        return not 0 <= time.time() - last < 7 * 86400 and time.time() - psutil.boot_time() > 900 and (not battery or battery.power_plugged is not False)

    def set_protection(self, name: str, value):
        self.cfg.setValue("shield_" + name, value)
        self.shield.options[name] = value
        if name == "trap":
            self.lay_traps()

    def lay_traps(self):
        places = [QStandardPaths.writableLocation(p) for p in (QStandardPaths.StandardLocation.DocumentsLocation, QStandardPaths.StandardLocation.PicturesLocation, QStandardPaths.StandardLocation.DesktopLocation)]
        if self.protector:
            self.shield.trap.lay(places) if self.shield.options["trap"] else self.shield.trap.remove()

    def use_vt_key(self, key: str):
        self.vt_key = key
        self._vt = engines.VirusTotal(key) if key else None

    def set_vt_key(self, key: str):
        self.analyst.keys.set("virustotal", key)
        self.use_vt_key(key)

    def install_scanner(self):
        if self.scanner_busy or QMessageBox.question(self._protect_window, "SysNet Monitoring", T["p_install_ask"]) != QMessageBox.StandardButton.Yes:
            return
        self.scanner_busy, self.scanner_note = True, ""

        def work():
            done = block.ask_root("install", "clamav", timeout=3600)
            try:
                self.scanner_done.emit(*done)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def scanner_installed(self, ok: bool, error: str):
        self.scanner_busy = False
        self.scanner_note = T["p_installed"] if ok else f"{T['root_failed']}: {error}" if error else T["act_cancelled"]

    def show_protection(self, tab=0):
        from .protectwindow import ProtectWindow
        if not (self._protect_window and self._protect_window.isVisible()):
            retire(self._protect_window)
            self._protect_window = ProtectWindow(self, tab)
            self._protect_window.show()
        self._protect_window.tabs.setCurrentIndex(tab)
        self._protect_window.raise_()

    def log_alarm(self, kind: str, level: int, title: str, text: str, attack="", key=""):
        """What other parts of SysNet noticed comes into the same list; they tell about it themselves"""
        self.watchman.alarms.add(ioc.Sign(kind, level, "", "", attack, "", key or f"{kind}|{title}"), title, text)

    def rhythms(self) -> list:
        """Judged regular contacts of the last six hours; on the thread of IocWatch"""
        from .pastview import judged
        return judged(self, self.flow_log.entries(time.time() - 6 * 3600, "", 6000)) if self.keep else []

    def show_alarms(self, tab=0):
        from .alarmwindow import AlarmWindow
        if not (self._alarm_window and self._alarm_window.isVisible()):
            retire(self._alarm_window)
            self._alarm_window = AlarmWindow(self, tab)
            self._alarm_window.show()
        self._alarm_window.tabs.setCurrentIndex(tab)
        self._alarm_window.raise_()

    def set_cpu_limit(self, limit: int):
        self.cfg.setValue("cpu_limit", limit)
        self.processor = ioc.Processor(limit)

    # -- updates

    def look_for_updates(self, by_hand=False):
        if self.updates_busy or self.installing:
            return
        self.updates_busy = True
        if by_hand:
            self.update_note = ""
        self.cfg.setValue("updates_at", time.time())

        def work():
            try:
                found = updates.look()
            except Exception as e:                          # an odd package manager must not end it for good
                print(f"SysNet updates: {type(e).__name__}: {e}", file=sys.stderr)
                found = updates.Waiting()
            try:
                self.updates_found.emit(found)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()
        if self._safety_window:
            self._safety_window.fill_updates()

    def set_updates(self, found: updates.Waiting):
        self.updates_busy, self.waiting = False, found
        told = self.cfg.value("updates_told", 0.0, float)
        if (found.security or found.newer) and self.tells("updates") and not 0 <= time.time() - told < 3 * 86400 and not (self._safety_window and self._safety_window.isVisible()):
            self.cfg.setValue("updates_told", time.time())
            self.alert(T["u_title"] if found.security else T["u_sysnet"].format(v=found.newer), T["u_head"].format(n=len(found.items), s=found.security), report="updates")
        if self._safety_window:
            self._safety_window.fill_updates()
        self.check_health()

    def install_updates(self, what: str, ids: list[str] | None = None):
        """what: "all" or "security" for the system (asks for the password), "flatpak", "winget" with ids"""
        if self.installing or self.updates_busy:
            return
        self.installing, self.update_note = True, ""

        def work():
            try:
                done = updates.install_winget(ids or []) if what == "winget" else updates.install_flatpak() if what == "flatpak" else \
                    block.ask_root("update", *(["security"] if what == "security" else []), timeout=4 * 3600)
            except Exception as e:
                done = False, f"{type(e).__name__}: {e}"
            try:
                self.updates_done.emit(*done)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()
        if self._safety_window:
            self._safety_window.fill_updates()

    def updates_installed(self, ok: bool, error: str):
        self.installing = False
        self.update_note = T["u_done"] if ok else f"{T['u_failed']}: {error}" if error else T["act_cancelled"]
        if ok or error:
            self.look_for_updates()
        elif self._safety_window:
            self._safety_window.fill_updates()

    # -- security watch, disks, weekly summary

    def tells(self, name: str) -> bool:
        return self.cfg.value("tell_" + name, True, bool)

    def set_tell(self, name: str, on: bool):
        self.cfg.setValue("tell_" + name, on)

    def set_found(self, name: str, found):
        """From the thread that watches"""
        if name == "disk":
            self.drives = found
            bad, today = [d for d in found if d.state == diskhealth.BAD], datetime.now().strftime("%Y-%m-%d")
            if bad and self.tells("disk") and self.cfg.value("disk_told", "", str) != today:
                self.cfg.setValue("disk_told", today)
                self.alert(T["k_title"].format(name=bad[0].name), T["k_alarm"], report="disks")
                self.log_alarm("disk", ioc.DANGER, T["k_title"].format(name=bad[0].name), T["k_alarm"])
        if name == "starts":
            for x in found:
                self.tell_rules("start", f"{x['name']} {x['does'] or x['file']}")
                self.log_alarm("start", ioc.DANGER if watch.persist.odd(x) else ioc.WARN, f"{T['w_start_' + x['what']]}: {x['name']}", x["does"] or x["file"], watch.persist.ATTACK.get(x["kind"], ""))
        elif name == "usb":
            for d in found:
                self.tell_rules("usb", f"{d['name']} {' '.join(d['kinds'])}")
                self.log_alarm("usb", ioc.WARN if "keyboard" in d["kinds"] else ioc.NOTE, T["w_usb_title"].format(name=d["name"]), T["w_usb_keys" if "keyboard" in d["kinds"] else "w_usb_text"], "T1200")
        elif name == "logins" and "wrong" in found:
            for x in found["wrong"][:50]:
                self.tell_rules("login", f"{x.way} {x.user} {x.address}", ip=x.address if re.fullmatch(r"[0-9a-fA-F.:]{3,45}", x.address or "") else "")
            self.log_alarm("login", ioc.WARN, T["w_login_title"].format(n=len(found["wrong"])), ", ".join(sorted({x.address or x.user for x in found["wrong"]}))[:300], "T1110", "login|wrong")
        elif name == "logins":
            self.log_alarm("login", ioc.WARN, T["w_entered_title"], T["w_entered_text"].format(user=found["entered"].user, address=found["entered"].address), "T1078")
        if not self.tells(name):
            return
        if name == "starts":
            e, more = found[0], f"\n+{len(found) - 1}" if len(found) > 1 else ""
            self.alert(f"{T['w_start_' + e['what']]}: {e['name']}", f"{e['does'] or e['file']}{more}\n{T['w_start_hint']}", report="starts")
        elif name == "eyes":
            kind, app = found[0]
            self.alert(T["w_eyes_title"].format(app=app, what=T["w_" + kind]), T["w_eyes_text"], report="eyes")
        elif name == "usb":
            d = found[0]
            self.alert(T["w_usb_title"].format(name=d["name"]), T["w_usb_keys" if "keyboard" in d["kinds"] else "w_usb_text"], report="usb")
        elif name == "logins" and "wrong" in found:
            x = found["wrong"][-1]
            way = dict(y.split("=", 1) for y in T["w_ways"].split("|")).get(x.way, x.way)
            self.alert(T["w_login_title"].format(n=len(found["wrong"])), T["w_login_text"].format(way=way, user=x.user, address=x.address), report="logins")
        elif name == "logins":
            x = found["entered"]
            self.alert(T["w_entered_title"], T["w_entered_text"].format(user=x.user, address=x.address), report="logins")

    def show_watch(self, tab=0):
        from .watchwindow import WatchWindow
        if not (self._watch_window and self._watch_window.isVisible()):
            retire(self._watch_window)
            self._watch_window = WatchWindow(self, tab)
            self._watch_window.show()
        self._watch_window.tabs.setCurrentIndex(tab)
        self._watch_window.raise_()

    def show_week(self):
        from .weekwindow import WeekWindow
        retire(self._week_window)
        self._week_window = WeekWindow(self)
        self._week_window.show()
        self._week_window.raise_()

    def show_boost(self):
        from .boostwindow import BoostWindow
        if not (self._boost_window and self._boost_window.isVisible()):
            retire(self._boost_window)
            self._boost_window = BoostWindow(self)
            self._boost_window.show()
        self._boost_window.raise_()

    def week_due(self) -> bool:
        """Once per calendar week, on Monday or the first day after it"""
        week = "{0}-{1}".format(*datetime.now().isocalendar())
        last = self.cfg.value("week_told", "", str)
        if last == week:
            return False
        self.cfg.setValue("week_told", week)
        return bool(last) and self.tells("week")            # not in the very first week, when there is nothing to tell

    def find_heater(self, temp: float, long: bool):
        def work():
            watch = sysinfo.ProcessWatch()
            watch.look()
            time.sleep(2)
            app, cpu = sysinfo.busiest(watch.look())
            try:
                self.heat_found.emit(temp, app, cpu, long)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def tell_heat(self, temp: float, app: str, cpu: float, long=False):
        self.log_alarm("heat", ioc.WARN, T["heat_long" if long else "heat_title"].format(n=round(temp)), f"{app}, {T.percent(round(cpu))}", key="heat")
        if long:
            self.alert(T["heat_long"].format(n=round(temp)), T["heat_long_text"].format(
                m=self.long_heat.MINUTES, limit=self.long_heat.limit, app=app, cpu=T.percent(round(cpu))), report="system")
            return
        self.alert(T["heat_title"].format(n=round(temp)), T["heat_text"].format(app=app, cpu=T.percent(round(cpu))), report="system")

    def set_heat_limit(self, limit: int):
        self.cfg.setValue("heat_limit", limit)
        self.heat, self.long_heat = sysinfo.HeatGuard(limit), sysinfo.LongHeat(limit)

    def system_text(self) -> str:
        k = self.system
        if not k:
            return "—"
        parts = [f"CPU {k.cpu:.0f}%" + (f" {k.temp:.0f}°C" if k.temp is not None else ""), f"RAM {k.memory.percent:.0f}%"]
        if k.battery:
            sign = {"charging": "+", "full": "="}.get(k.battery.state, "")
            parts.append(f"{T['bat']} {k.battery.percent:.0f}%{sign}")
        return " · ".join(parts)

    def system_hot(self) -> bool:
        return bool(self.system and self.system.temp is not None and self.system.temp >= (self.heat.limit or 95))

    def watch_system(self, on: bool):
        if self.systemwatch:
            self.systemwatch.hurry(on)

    def show_system(self, search="", page: int | None = None):
        from .syswindow import SystemWindow
        if not (self._system_window and self._system_window.isVisible()):
            retire(self._system_window)
            self._system_window = SystemWindow(self)
            self._system_window.show()
            self.watch_system(True)
        self._system_window.search.setText(search)
        if search or page is not None:
            self._system_window.tabs.setCurrentIndex(page or 0)
        self._system_window.raise_()

    def end_processes(self, processes: list[sysinfo.Process], force: bool, parent=None):
        """Own ones directly, others through the root helper with the password"""
        denied, errors = [], []
        for p in processes:
            result = "denied" if not p.mine and block.supported() else sysinfo.end(p, force)
            if result == "denied":
                denied.append(p)
            elif result:
                errors.append(f"{p.name}: {result}")
        if denied and not block.supported():
            errors.append(T["proc_denied"].format(name=denied[0].name))
        elif denied:
            pairs = [x for p in denied[:50] if (ticks := sysinfo.start_ticks(p.pid)) for x in (str(p.pid), ticks)]

            def then(ok, error):
                if error and not ok:
                    QMessageBox.warning(parent, "SysNet Monitoring", f"{T['root_failed']}: {error}")
            if pairs and not self.block_busy:
                self.after_root = then
                self.change_blocks("kill-process" if force else "end", *pairs, show=False)
        if errors:
            QMessageBox.warning(parent, "SysNet Monitoring", "\n".join(errors[:5]))
        self.watch_system(bool(self._system_window and self._system_window.isVisible()))

    def show_app(self):
        """The App row: everything about the busiest program online"""
        top = self.flows.top_app() if self.flows else None
        self.show_system(top[0] if top else "")

    # -- another address

    def get_new_ip(self):
        """Runs the user's own command in the background; the watcher then sees the new address."""
        if self.newip_busy:
            return
        self.newip_busy, self.newip_old, self.newip_error = True, self.addr, ""
        self.same_until = 0.0
        self.update()

        def work(own=self.cfg.value("newip_cmd", "", str)):
            result = newip.change(own)
            try:
                self.newip_done.emit(*result)
            except RuntimeError:         # the app was closed meanwhile
                pass
        threading.Thread(target=work, daemon=True).start()

    def newip_ran(self, worked: bool | None, said: str):
        if worked is None:
            self.newip_busy = False
            self.update()
            if self.ask_newip_command():
                self.get_new_ip()
            return
        self.refresh()
        if self.newip_busy:
            self.newip_error = "" if worked else said or "?"
            self._newip_wait.start()

    def newip_over(self):
        """No other address came in time."""
        self._newip_wait.stop()
        self.newip_busy = False
        if self.newip_error:
            self.alert(T["ip_failed"], self.newip_error)
        elif self.addr:
            self.same_until = time.monotonic() + 8
        self.update()

    def ask_newip_command(self) -> bool:
        """True if there is a command now"""
        text, ok = QInputDialog.getText(None, "SysNet Monitoring", T["ip_ask"], QLineEdit.EchoMode.Normal, self.cfg.value("newip_cmd", "", str))
        if ok:
            self.cfg.setValue("newip_cmd", text.strip())
        return ok and bool(text.strip())

    # -- the picture on the AI button

    @staticmethod
    def load_ai_icon(folder) -> QPixmap:
        own = QPixmap(str(Path(folder) / "ai-icon.png"))
        return robot() if own.isNull() else own

    def pick_ai_icon(self):
        file, _ = QFileDialog.getOpenFileName(None, "SysNet Monitoring", str(Path.home()), "PNG, JPG, SVG, WEBP (*.png *.jpg *.jpeg *.svg *.webp)")
        if file:
            self.set_ai_icon(file)

    def set_ai_icon(self, file: str = ""):
        """A picture of the user's own, kept only on this computer; without one the robot"""
        target, picture = self.folder / "ai-icon.png", QPixmap(file) if file else QPixmap()
        if not picture.isNull():
            self.folder.mkdir(parents=True, exist_ok=True)
            picture.scaled(128, 128, Qt.AspectRatioMode.KeepAspectRatioByExpanding, Qt.TransformationMode.SmoothTransformation
                           ).copy(0, 0, 128, 128).save(str(target))
        elif not file:
            target.unlink(missing_ok=True)
        self.ai_icon = self.load_ai_icon(self.folder)
        self.update()

    # -- programs that go online

    def watch_programs(self, flows):
        """Books them, and tells about new ones after the first day."""
        learning = self.programs.learning
        fresh = self.programs.add(flows)
        if fresh:
            def work():
                self.programs.find_packages()
                try:
                    if not learning:
                        self.program_found.emit(fresh)
                except RuntimeError:
                    pass
            threading.Thread(target=work, daemon=True).start()

    def tell_program(self, fresh: list[dict]):
        if not self.tell_new:
            return
        e = fresh[0]
        package = e.get("package")
        where = f"{T['d_package']}: {package}" if package else f"{T['prog_none']}: {e['exe']}" if "package" in e else e.get("exe", "")
        site = " · ".join(x for x in (self.site_text(e["ip"]), e["ip"]) if x)
        more = f"\n+{len(fresh) - 1}" if len(fresh) > 1 else ""
        self.alert(T["prog_title"].format(app=e["name"]), f"→ {site}\n{where}{more}", report="programs")

    def toggle_new(self, on):
        self.tell_new = on
        self.cfg.setValue("tell_new", on)

    def show_details(self, flow):
        from .safetywindow import DetailsWindow
        for w in self._detail_windows:
            if not w.isVisible():
                retire(w)
        self._detail_windows = [w for w in self._detail_windows if w.isVisible()]
        window = DetailsWindow(self, flow)
        self._detail_windows.append(window)
        window.show()
        window.raise_()

    def app_block_actions(self, menu: QMenu, flow, parent) -> list[QAction]:
        out = []
        for unit, n, seconds in BLOCK_FOR:
            a = QAction(duration(unit, n), menu)
            a.triggered.connect(lambda _=False, s=seconds: self.block_app(flow, s, parent))
            out.append(a)
        return out

    def add_app_block(self, menu: QMenu, flow, parent):
        if block.supported() and flow.exe and flow.app:
            sub = menu.addMenu(T["block_app"].format(app=flow.app))
            for a in self.app_block_actions(sub, flow, parent):
                sub.addAction(a)

    def block_app(self, flow, seconds: int, parent=None):
        path = flow.exe.removesuffix(" (deleted)")
        try:
            block.parse_program(path)
        except ValueError:
            QMessageBox.warning(parent, "SysNet Monitoring", T["warn_app_system"].format(app=flow.app))
            return
        words = [T["warn_app"].format(app=flow.app)]
        if flow.system:
            words.append(T["warn_app_system"].format(app=flow.app))
        if INTERPRETER.fullmatch(Path(path).name):
            words.append(T["warn_python"].format(app=Path(path).name))
        if QMessageBox.question(parent, "SysNet Monitoring", "\n\n".join([*words, T["anyway"]])) == QMessageBox.StandardButton.Yes:
            self.change_blocks("add", path, str(seconds))

    # -- full view and kill switch

    def full_view(self) -> bool:
        """Is the root service there and does it answer?"""
        return bool(self.flows and self.flows.full) or block.SOCKET.exists()

    def view_outdated(self) -> bool:
        """After an update the root part may still be the old one."""
        try:
            return (block.read_options()["view"] is not None
                    and block.helper_file().read_bytes() != Path(block.__file__).read_bytes())
        except OSError:
            return False

    def offer_view(self):
        """Once after the installation, and when the root part has to follow an update."""
        if not block.supported() or not Path("/run/systemd/system").is_dir():
            return
        if self.view_outdated():
            if QMessageBox.question(None, "SysNet Monitoring", T["view_update"]) == QMessageBox.StandardButton.Yes:
                self.root_step("view", str(os.getuid()))
        elif block.read_options()["view"] is None and not self.cfg.value("view_asked", False, bool):
            self.cfg.setValue("view_asked", True)
            self.set_view(True)

    def set_view(self, on: bool, parent=None):
        if not on:
            self.root_step("view", "off")
        elif QMessageBox.question(parent, T["view_title"], T["view_ask"]) == QMessageBox.StandardButton.Yes:
            self.root_step("view", str(os.getuid()))

    def set_kill(self, on: bool, parent=None):
        if not on:
            self.root_step("kill", "off")
        elif not self.vpn or not self.nic:
            QMessageBox.information(parent, "SysNet Monitoring", T["kill_first"])
        elif QMessageBox.question(parent, "SysNet Monitoring", f"{T['kill_ask']}\n\n{T['anyway']}") == QMessageBox.StandardButton.Yes:
            self.root_step("kill", self.nic)

    def root_step(self, *args, after=None):
        """Like change_blocks, for everything that is not in the block window. after(ok) comes last."""
        def then(ok, error):
            self.kill_on = bool(block.read_options()["kill"])
            if error and not ok:
                QMessageBox.warning(None, "SysNet Monitoring", f"{T['root_failed']}: {error}")
            if self._flows_window:
                self._flows_window.name_view()
            self.check_health()
            self.refresh()
            if after:
                try:
                    after(ok)
                except RuntimeError:             # its window was closed meanwhile
                    pass
        if not self.block_busy:
            self.after_root = then
            self.change_blocks(*args, show=False)

    # -- security score and home network

    def check_health(self):
        if self.health_busy:
            return
        self.health_busy, self.health_at = True, time.monotonic()
        if self._safety_window:
            self._safety_window.fill_checks()
        day = time.time() - 86400
        bad = sorted({ip for ip, when in self.risk_told.items() if when > day})
        loose = [e["name"] for e in self.programs.entries() if e.get("package") == "" and e.get("last", 0) > day]
        facts = (self.vpn, self.verdict(), bad, loose, (len(self.waiting.items), self.waiting.security) if self.waiting and self.waiting.asked else None, self.guard_checks())

        before = dict(self.hard_before.data)

        def work():
            self.programs.find_packages()
            try:
                found = health.look(*facts)
            except Exception as e:           # one odd system must not end the checks for good
                print(f"SysNet security check: {e}", file=sys.stderr)
                found = []
            try:
                self.hard_items = harden.look(before)
            except Exception as e:
                print(f"SysNet hardening: {e}", file=sys.stderr)
            try:
                self.health_done.emit(found)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def set_health(self, checks):
        self.health_busy, self.health = False, checks or self.health
        if self._safety_window:
            self._safety_window.fill_checks()

    def show_safety(self, tab=0):
        from .safetywindow import SafetyWindow
        if not (self._safety_window and self._safety_window.isVisible()):
            retire(self._safety_window)
            self._safety_window = SafetyWindow(self, tab)
            self._safety_window.show()
            self.check_health()
        self._safety_window.tabs.setCurrentIndex(tab)
        self._safety_window.raise_()

    def fix(self, action: str, parent=None):
        """Buttons of the security window"""
        if action == "firewall_on":
            self.root_step("batch", json.dumps([{"do": "firewall_on"}]))
        elif action == "kill_on":
            self.set_kill(True, parent)
        elif action == "flows":
            self.show_flows()
        elif action == "protection":
            self.show_protection()
        elif action == "backup":
            self.show_backup()
        elif action == "leaktest":
            self.run_leak_test()

    def lan_place(self) -> tuple[str, str] | None:
        """(adapter, own address) in the home network, also while a VPN is on"""
        nic, ip = probe.lan_adapter(net.local_ip(), self.vpn)
        return (nic, ip) if nic and ip else None

    def lan_area(self) -> str:
        place = self.lan_place()
        return str(lan.network(*place) or "") if place else ""

    def show_lan(self):
        """The LAN row: who is in the home network? Looks at once where the user has said that it is his."""
        self.show_safety(2)
        place = self.lan_place() if not self.lan_busy else None
        if not place or (self.devices_now and time.monotonic() - self.lan_at < 60):
            return
        router = lan.neighbours(place[0]).get(lan.gateway(place[0]), "")
        if router and self.devices.watched(router):
            self.look_at_lan(place, router)
            self._safety_window.fill_devices()
        elif not self.devices.decided(router):
            self.scan_lan(self._safety_window)

    def scan_lan(self, parent=None):
        """By hand: asks whether this is really the user's own network."""
        place = self.lan_place()
        area = lan.network(*place) if place else None
        if not area:
            self.lan_note = "lan_public"
        else:
            box = QMessageBox(QMessageBox.Icon.Question, "SysNet Monitoring", T["lan_ask"].format(net=area), QMessageBox.StandardButton.Cancel, parent)
            own = box.addButton(T["lan_own"], QMessageBox.ButtonRole.AcceptRole)
            box.exec()
            yes = box.clickedButton() is own
            box.deleteLater()
            if yes:
                self.look_at_lan(place)
        if self._safety_window:
            self._safety_window.fill_devices()

    def look_at_lan(self, place, router=""):
        """router: only in the network with this router; nobody was asked about any other"""
        if self.lan_busy:
            return
        self.lan_busy, self.lan_note, self.lan_at = True, "", time.monotonic()

        def work():
            try:
                near = lan.neighbours(place[0]).get(lan.gateway(place[0]), "") if router else ""
                found = lan.scan(*place) if near == router else ()
            except OSError:
                found = []
            try:
                self.lan_done.emit(found)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()

    def set_devices(self, found):
        self.lan_busy = False
        if found:
            fresh = self.devices.add(found)
            self.devices_now = found
            if fresh and self.devices.watched(self.devices.network(found)):
                d = fresh[0]
                more = f"\n+{len(fresh) - 1}" if len(fresh) > 1 else ""
                self.alert(T["lan_title"], " · ".join(x for x in (d.name, d.vendor or (T["lan_private"] if d.private else ""), d.ip, d.mac) if x)
                           + more, report="lan")
        elif found != ():
            self.lan_note = "lan_public" if found is None else "lan_empty"
        if self._safety_window:
            self._safety_window.fill_devices()

    def ask_network(self):
        """Watching for new devices is on by default, but only in the user's own network. Asked once per network."""
        place = self.lan_place() if not self.lan_busy else None
        if not place or not lan.network(*place):
            return
        router = lan.neighbours(place[0]).get(lan.gateway(place[0]), "")
        if not router or self.devices.decided(router):
            return
        if router != self._new_router:            # look again in a minute: passing networks are not worth a question
            self._new_router = router
            return
        self.devices.decide(router, False)        # never twice, also when the window is just closed
        box = QMessageBox(QMessageBox.Icon.Question, "SysNet Monitoring", T["lan_yours"].format(name=self.wifi or router),
                          QMessageBox.StandardButton.NoButton)
        own = box.addButton(T["lan_own"], QMessageBox.ButtonRole.AcceptRole)
        box.addButton(T["lan_not_own"], QMessageBox.ButtonRole.RejectRole)
        box.setModal(False)                       # nothing else waits for the answer
        own.clicked.connect(lambda: self.is_my_network(place, router))
        self._network_question = box
        box.show()

    def is_my_network(self, place, router: str):
        self.devices.decide(router, True)
        self.look_at_lan(place, router)

    def watch_lan(self):
        """Looks for new devices where the user asked for it, and only there."""
        if self.lan_busy or not self.devices.any_watched() or time.monotonic() - self.lan_at < LAN_EVERY:
            return
        place = self.lan_place()
        router = lan.neighbours(place[0]).get(lan.gateway(place[0]), "") if place else ""
        if router and self.devices.watched(router):
            self.look_at_lan(place, router)

    # -- risky addresses

    def _remembered(self, key: str) -> dict:
        try:
            data = json.loads(self.cfg.value(key, "{}", str))
            return {str(k): float(v) for k, v in data.items() if 0 <= time.time() - float(v) < 86400}
        except (ValueError, TypeError, AttributeError):
            return {}

    def care(self):
        """Once a minute: keeps the lists fresh and starts the analysis when it is due."""
        if not self.nic:
            return
        if self.risk_on:
            self.lists.refresh()
        self.name_traffic()
        self.programs.save_if(self.keep)
        self.watch.keep = self.keep
        if self.protector:
            self.care_for_backups()
        if self.scan_due():
            self.cfg.setValue("scan_began", time.time())
            self.start_scan("quick")
        if self.week_due():
            from .weekwindow import collect
            notice = collect(self)["notice"]
            self.alert(T["y_ready"], notice[0] if notice else T["y_calm"], report="week")
        self.kill_on = bool(block.read_options()["kill"])
        if time.monotonic() - self.health_at > 6 * 3600 or not self.health_at:
            self.check_health()
        self.shield.thrifty = metered()
        self.ask_network()
        self.watch_lan()
        if not 0 <= time.time() - self.cfg.value("updates_at", 0.0, float) < UPDATES_EVERY and not metered():
            self.look_for_updates()
        if self.ai_due():
            self.start_analysis()

    def name_traffic(self):
        """Finds out the sites while their addresses are fresh."""
        if not self.keep:
            return
        self.flow_log.save()
        nameless = self.traffic_log.nameless()[:60]
        past = self.flow_log.nameless()
        if nameless or past:
            self.names.sites.refresh()
        names = {}
        for ip in {*nameless, *past}:
            site = self.names.site(ip)
            if site and (site not in conns.HOSTS or self.names.sites.ready):
                names[ip] = self.names.domains(ip)[0] if self.names.domains(ip) else site
        for ip in nameless:
            if ip in names:
                self.traffic_log.name(ip, names[ip])
        self.flow_log.name({ip: names[ip] for ip in past if ip in names})
        self.traffic_log.save()

    def rate(self, flow) -> tuple[int | None, list[tuple]]:
        return ai.rate(flow, self.names, self.lists) if self.risk_on else (None, [])

    def check_risk(self):
        """Tells once a day about each address that is known as dangerous."""
        if not self.flows or not self.risk_on or time.monotonic() < self.risk_quiet:
            return
        bad = {}
        for f in self.flows.flows:
            value, reasons = self.lists.score(f.ip, f.port)
            if value and value >= risk.DANGER and time.time() - self.risk_told.get(f.ip, 0) > 86400:
                bad.setdefault(f.ip, (value, f, reasons))
        if not bad:
            return
        value, f, reasons = max(bad.values(), key=lambda b: b[0])
        now = time.time()
        self.risk_told.update(dict.fromkeys(bad, now))
        for v, g, why in bad.values():
            self.log_alarm("risk", ioc.DANGER if v >= 9 else ioc.WARN, f"{T['risk_title']}: {g.app or T['system']} → {g.address} ({v}/10)", self.reason_text(why), "T1071", f"risk|{g.app}|{g.ip}")
        self.cfg.setValue("risk_told", json.dumps(self.risk_told))
        self.risk_quiet = time.monotonic() + RISK_PAUSE
        more = f"\n+{len(bad) - 1}" if len(bad) > 1 else ""
        self.alert(T["risk_title"], f"{f.app or T['system']} → {f.address}  ({value}/10)\n"
                                    f"{self.reason_text(reasons)}{more}", report="flows")
        if self.ai_on and now - self.ai_last() > 1800:
            self.cfg.remove("ai_last")               # let the AI have a look at it now

    @staticmethod
    def reason_text(reasons: list[tuple]) -> str:
        return "\n".join(T[key].format(n=n) for key, n in reasons) or T["r_none"]

    @staticmethod
    def app_name(flow) -> str:
        if not flow.app:
            return T["way_tunnel" if flow.beside == "tunnel" else "nameless"]
        return T["of_system"].format(app=flow.app) if flow.system else flow.app

    def site_text(self, ip: str) -> str:
        name = self.names.site(ip)
        return T["behind"].format(owner=name) if name in conns.HOSTS else name

    def toggle_risk(self, on):
        self.risk_on = on
        self.cfg.setValue("risk", on)
        self.set_guard()
        self.care()

    def set_guard(self):
        if self.meter:
            self.meter.guard = APP_IDLE if self.ai_on or self.risk_on or self.keep else 0

    # -- analysis by an AI, off until the user turns it on

    @property
    def ai_on(self) -> bool:
        return self.cfg.value("ai_on", False, bool)

    @property
    def ai_provider(self) -> str:
        name = self.cfg.value("ai_provider", "claude", str)
        return name if name in ai.PROVIDERS else "claude"

    def set_ai(self, on: bool):
        self.cfg.setValue("ai_on", on)
        self.set_guard()
        self.update()

    def ai_connected(self) -> bool:
        return self.cfg.value(f"ai_key_{self.ai_provider}", False, bool)

    def ai_badge(self) -> tuple[str, QColor]:
        """The small AI button on the panel: invitation, at work, or the last result"""
        if not self.ai_connected():
            return T["ai_badge"], DIM
        if self.analyst.busy:
            return "…", MAYBE
        if self.ai_error:
            return "?", WARN
        if not self.reports.data:
            return T["ai_short"], DOWN
        worst = max((p["severity"] for p in self.reports.data[-1]["problems"]), default=0)
        grade = self.reports.data[-1].get("grade")
        if grade is not None and worst < 5:
            return f"{round(grade)}", GOOD if grade >= 75 else MAYBE if grade >= 50 else WARN
        return (f"{worst}/10", QColor(risk.color(worst))) if worst else ("✓", GOOD)

    def ai_model(self) -> str:
        return self.cfg.value(f"ai_model_{self.ai_provider}", "", str) or ai.PROVIDERS[self.ai_provider]["models"][0]

    def ai_last(self) -> float:
        return self.cfg.value("ai_last", 0.0, float)

    def ai_due(self) -> bool:
        if not (self.ai_on and self.addr) or self.analyst.busy or self.test_now or metered():
            return False
        waited = time.time() - self.ai_last()
        return waited < 0 or waited >= self.cfg.value("ai_hours", AI_HOURS, int) * 3600

    def ai_facts(self) -> dict:
        """The part of the snapshot that the panel knows. No own address, network name or VPN server."""
        def tests(entries):
            return [{k: e.get(k) for k in ("time", "down", "up", "ping", "loaded", "loss", "vpn")} for e in entries]

        last = self.speeds.data[-5:]
        return {"time": datetime.now().isoformat(timespec="minutes"), "vpn": self.vpn,
                "country": self.geo.country if self.geo else None, "provider": self.geo.isp if self.geo else None,
                "dns_test": self.verdict(), "dns_answered_by": self.resolver.isp if self.resolver else None,
                "ping_ms": self.ping[0] if self.ping else None, "packet_loss_percent": self.ping[1] if self.ping else None,
                "speed_tests": tests(last), "usual_download": self.report.usual_down,
                "contract_download": self.cfg.value("expected", 0, int) or None,
                "speed_problems": self.report.problems,
                "sysnet_settings": {"vpn_alert": self.notify, "risk_alert": self.risk_on, "kill_switch": self.kill_on,
                                    "full_view": bool(self.flows and self.flows.full),
                                    "processor_limit_percent": cpulimit.now()},
                "temperature_last_week": self.ai_heat(), "cpu_usage_last_week": self.ai_load(),
                "security_score": health.score(self.health) if self.health else None,
                "security_checks": [{"check": c.key, "state": c.state, "found": c.value} for c in self.health],
                "programs_new_this_week": [
                    {"program": e["name"], "file": forensics.tidy(e.get("exe", "")), "package": e.get("package") or "none known",
                     "first_online_days_ago": round((time.time() - e["first"]) / 86400, 1)}
                    for e in self.programs.entries() if e["first"] > max(time.time() - 7 * 86400, self.programs.data["since"] + programs.LEARN)][:25],
                **self.ai_records(), **self.ai_watch(), "browser_log": self.ai_browser_log(),
                "reported_before": sorted(self.ai_told)}

    def ai_part(self, name: str) -> bool:
        """Who connected an AI before it could see all this is asked first"""
        return self.cfg.value("ai_part_" + name, not self.ai_connected() or self.cfg.value("ai_more", False, bool), bool)

    def offer_ai_more(self):
        if self.ai_connected() and not self.cfg.contains("ai_more"):
            self.cfg.setValue("ai_more", QMessageBox.question(None, "SysNet Monitoring", T["ai_more"]) == QMessageBox.StandardButton.Yes)

    def ai_parts(self) -> tuple[str, ...]:
        return tuple(p for p in ai.PARTS if self.ai_part(p))

    def ai_watch(self) -> dict:
        """Alarms, access and the watch, as far as the user lets the AI see them"""
        from .alarmwindow import title
        out, now = {}, time.time()

        def ago(t):
            return round((now - t) / 60)
        if self.ai_part("alarms"):
            guard = self.watchman
            out["alarms"] = [{"minutes_ago": ago(e["last"]), "first_minutes_ago": ago(e["at"]), "times": e["count"], "level": e["level"], "kind": e["kind"], "title": ai.private(title(e)),
                              "detail": ai.private(e["what"] or e.get("text", ""))[:300], "parents": e["more"][:150], "technique": e["attack"], "typed_by_user": bool(e.get("hand")),
                              "accepted": e["key"] in guard.alarms.known} for e in guard.alarms.listed(now - 7 * 86400)[:120]]
            s = self.shield
            out["virus_protection"] = {"scanner": s.engine.name if s.engine.ready() else None, "signatures_hours_old": round((now - s.engine.signatures()) / 3600) if s.engine.signatures() else None, "virustotal": bool(self.vt_key),
                                       "on": [k for k in ("downloads", "active", "usb", "trap", "weekly", "respond") if s.options[k]], "examined": s.cases.counts.get("files", 0),
                                       "noticed": [{"minutes_ago": ago(r["at"]), "file": ai.private(r["home"]), "state": r["state"], "verdict": r["verdict"], "why": ["; ".join(x) for x in r["why"][:6]], "virustotal": r["vt"]}
                                                   for r in s.cases.listed() if r["verdict"] in ("bad", "odd")][:30]}
            out["own_rules"] = [f"{r['name']} ({r['source']}): {r['hits']} hits" for r in self.rules.listed() if r["on"]][:30]
            out["alarms_complete"] = {"commands": guard.sees_commands, "files": guard.sees_files}
        if self.ai_part("access"):
            out["file_access"] = [{"program": e["app"], "file": e["exe"], "script": e["script"], "opened": e["path"], "kind": e["kind"], "times": round(e["count"]), "minutes_ago": ago(e["last"]),
                                   "unusual": int(e.get("odd") or 0) > 1} for e in self.watchman.access.listed(now - 7 * 86400)[:80]]
            out["watch_events"] = [{"minutes_ago": ago(e["at"]), "kind": e["kind"], "what": e["what"], "name": ai.private(e["name"]), "detail": ai.private(e.get("more", ""))[:160], "new": bool(e.get("new"))}
                                   for e in self.watch.listed("start", "usb", "camera", "mic", "login")[:120] if e["at"] > now - 7 * 86400]
        if self.ai_part("machine"):
            w = self.waiting
            out["updates"] = {"waiting": len(w.items), "for_security": w.security, "names": [u.name for u in w.items if u.security][:30], "newer_sysnet": w.newer or None} if w and w.asked else None
            out["programs_busy_last_day"] = self.ai_busy()
            out["backups"] = [{"what": p["what"], "to": p["place"], "way": p["way"], "encrypted": p["secret"], "every": p["every"], "on": p["on"], "hours_since_last": round((now - p["done"]) / 3600) if p["done"] else None, "problem": p["error"] or None} for p in self.plans.listed()]
            out["hardening"] = {"points": harden.score(self.hard_items), "open": [f"{i.key}: {ai.private(i.value)}"[:160] for i in self.hard_items if i.state == harden.OPEN]} if self.hard_items else None
        return out

    def ai_busy(self) -> list[dict]:
        """Which programs needed most of the processor and the memory"""
        rows = self.program_log.report(time.time() - 86400, time.time())
        top = {r[0] for i in (1, 2) for r in sorted(rows, key=lambda r: -r[i])[:8]}
        return [{"program": n, "cpu_percent": round(cpu, 1), "memory_mb": round(memory / 1e6)} for n, cpu, memory in rows if n in top]

    def ai_heat(self) -> dict | None:
        total, _ = self.heat_log.report(7, 86400)
        return {"average": round(total.mean), "highest": round(total.high), "hours_measured": round(total.seconds / 3600, 1),
                "hours_at_80_or_more": round(sum(total.spent[-2:]) / 3600, 1)} if total.seconds else None

    def ai_load(self) -> dict | None:
        total, _ = self.load_log.report(7, 86400)
        return {"average_percent": round(total.mean), "highest_percent": round(total.high), "hours_measured": round(total.seconds / 3600, 1),
                "hours_at_90_percent_or_more": round(total.spent[-1] / 3600, 1)} if total.seconds else None

    def ai_records(self) -> dict:
        """What the reports say about the last week. Own addresses are left out."""
        def mb(v):
            return round(v / 1e6, 1)

        rows = []
        for ip, r in self.traffic_log.report(7, "ip", self.countries.code)[:70]:
            home = self.names.owner(ip) == "LAN" if ip not in (traffic.OTHER, traffic.REST) else False
            rows.append({"site": "UDP/QUIC or other, cannot be divided" if ip == traffic.OTHER else
                         "many small ones" if ip == traffic.REST else traffic.largest(r.sites)[0],
                         "ip": "home network" if home else ip, "country": traffic.largest(r.countries)[0],
                         "apps": [a or "system service" for a in list(r.apps)[:5]],
                         "received_mb": mb(r.down), "sent_mb": mb(r.up)})
        since = self.traffic_log.since()
        week = stats.select(self.speeds.data, 7)
        return {"traffic_recorded_since": since.date().isoformat() if since else None, "traffic_last_days": rows,
                "network_history": [{k: e.get(k) for k in ("time", "country", "isp", "vpn")}
                                    for e in self.history.data[-25:]],
                "speed_last_days": {key: {k: round(v, 1) if v is not None else None for k, v in s.items()}
                                    for key, s in stats.groups(week)},
                "past_investigations": [
                    {"time": e["time"], "grade": e.get("grade"), "problems": [f"{p['id']} ({p['severity']}/10): {p['title']}" for p in e["problems"]],
                     "changes_made": [f"{a['kind']} {a['target']}".strip() for a in e.get("actions", []) if a.get("done")]}
                    for e in self.reports.data[-5:]],
                "blocked_now": [{"target": b["target"], "minutes_left": round((b["until"] - time.time()) / 60)
                                 if b["until"] else None, "why": self.reasons.get(b["target"])}
                                for b in block.active(block.read_blocks())]}

    # -- the browser's own network log

    @property
    def browser_log(self) -> dict:
        return self._browser_file.data if self._browser_file.data.get("hosts") else {}

    def set_browser_log(self, log: dict | None):
        self._browser_file.set(log, self.keep)
        self.learn_sites()

    def learn_sites(self):
        """The browser knows for certain which website an address belongs to."""
        log, seen = self.browser_log, {}
        if log and 0 <= time.time() - (log.get("end") or 0) / 1000 < 7 * 86400:
            for host, d in log["hosts"].items():
                for ip in d["ips"]:
                    seen.setdefault(ip, []).append(host.removeprefix("www."))
        self.names.sites.learn({ip: list(dict.fromkeys(hosts)) for ip, hosts in seen.items()})

    @staticmethod
    def names_outside(ips: list[str]) -> bool:
        return not ips or any(ipaddress.ip_address(ip).is_global for ip in ips)

    def ai_browser_log(self) -> dict | None:
        """The part for the AI, while it is fresh"""
        log = self.browser_log
        if not log or not 0 <= time.time() - (log.get("end") or 0) / 1000 < 86400:
            return None

        def mb(v):
            return round(v / 1e6, 2)
        names = log["extensions"]
        return {"browser": log["browser"], "minutes": round(((log["end"] or 0) - (log["start"] or 0)) / 60000, 1),
                "secure_dns": log["secure_dns"], "secure_dns_in_use": log["secure_dns_in_use"],
                "hosts": [[h, [ip for ip in d["ips"][:3] if ipaddress.ip_address(ip).is_global], d["requests"], mb(d["down"]),
                           mb(d["up"]), d["quic"], d["plain"], d["pages"][:3],
                           [names.get(e) or e for e in d["extensions"]], list(d["errors"]),
                           max((self.lists.score(ip, 443)[0] or 0 for ip in d["ips"]), default=0)]
                          for h, d in list(log["hosts"].items())[:150]]}

    def show_browser(self):
        from .browserwindow import BrowserWindow
        if not (self._browser_window and self._browser_window.isVisible()):
            retire(self._browser_window)
            self._browser_window = BrowserWindow(self)
            self._browser_window.show()
        self._browser_window.raise_()

    # -- changes proposed by the AI, only after the user approved them

    def action_text(self, a: dict) -> str:
        if a["kind"] == "block":
            hours = a["hours"]
            period = T["forever"] if not hours else duration("day", hours // 24) if hours % 24 == 0 \
                else duration("hour", hours)
            return f"{T['block_ip'].format(ip=a['target'])} · {period}"
        if a["kind"] == "block_app":
            return f"{T['block_app'].format(app=a['target'])} · {duration('hour', a['hours']) if a['hours'] else T['forever']}"
        return T["act_" + a["kind"]].format(ip=a["target"])

    def action_warning(self, a: dict) -> str:
        return self.block_warning(a["target"]) if a["kind"] == "block" else T["warn_app"].format(app=a["target"]) \
            if a["kind"] == "block_app" else ""

    def program_path(self, app: str) -> str:
        """The file of a program that was online, if it may be blocked"""
        for f, _ in self.journal.flows():
            if f.app[:15] == app[:15] and f.exe and not f.system:
                try:
                    return block.parse_program(f.exe.removesuffix(" (deleted)"))
                except ValueError:
                    pass
        return ""

    def root_word(self, a: dict) -> dict:
        """One approved change in the words of the root helper"""
        if a["kind"] == "block_app":
            return {"do": "add", "target": self.program_path(a["target"]), "seconds": a["hours"] * 3600}
        if a["kind"] == "kill_switch_on":
            return {"do": "kill_on", "target": self.nic}
        return {"do": {"block": "add", "unblock": "remove"}.get(a["kind"], a["kind"]), "target": a["target"],
                "seconds": a["hours"] * 3600}

    def apply_actions(self, chosen: list[dict]):
        """One password for all of them; what needs no password is done at once."""
        if self.block_busy or not chosen:
            return
        self.applying = chosen
        steps = [self.root_word(a) for a in chosen if a["kind"] not in OWN_SETTINGS]
        if steps:
            self.change_blocks("batch", json.dumps(steps), show=False)
        else:
            self.blocks_changed(True, "")

    def mark_applied(self, chosen: list[dict]):
        for a in chosen:
            if a["kind"] == "vpn_alert_on":
                self.toggle_notify(True)
            elif a["kind"] == "risk_alert_on":
                self.toggle_risk(True)
            elif a["kind"] == "browser_log":
                self.show_browser()
            elif a["kind"] == "block":
                self.reasons.set(a["target"], a["reason"])
            elif a["kind"] == "block_app":
                self.reasons.set(self.program_path(a["target"]), a["reason"])
            elif a["kind"] == "kill_switch_on":
                self.kill_on = True
            a["done"] = datetime.now().isoformat(timespec="seconds")
        self.reports.save_if(self.keep)

    def start_analysis(self, only_show=False):
        self.lists.refresh()
        self.names.sites.refresh()
        sources = (self.names, self.lists, self.countries, self.journal, self.lan if self.vpn else None, self.nic)
        more = {"parts": self.ai_parts(), "secrets": {k: v for k, v in ((self.addr, "(own address)"), (self.wifi, "(own Wi-Fi)")) if k}}
        if only_show:
            self.analyst.start(self.ai_facts(), sources, **more)
        else:
            self.cfg.setValue("ai_last", time.time())        # also when it fails: no endless tries
            self.analyst.start(self.ai_facts(), sources, self.ai_provider, self.ai_model(),
                               {"en": "English", "tr": "Turkish", "de": "German", "ru": "Russian"}[T.lang], **more)
        if self._ai_window:
            self._ai_window.fill()
        self.update()

    def ai_done(self, report, error, fatal):
        before, self.ai_error = self.ai_error, error
        if report:
            # Never even offered, whatever the answer says: that would cut the internet.
            report["actions"] = [a for a in report.get("actions", [])
                                 if (a["kind"] != "block" or not self.needed_for_network(a["target"]))
                                 and (a["kind"] != "block_app" or self.program_path(a["target"]))]
            self.reports.add(report, self.ai_provider, self.ai_model(), keep=self.keep)
            now = time.time()
            fresh = [p for p in report["problems"] if p["severity"] >= 5 and now - self.ai_told.get(p["id"], 0) > 86400]
            still = {p["id"] for p in report["problems"]}
            self.ai_told = {k: v for k, v in self.ai_told.items() if k in still}      # solved ones may return
            self.ai_told.update({p["id"]: now for p in fresh})
            self.cfg.setValue("ai_told", json.dumps(self.ai_told))
            for p in fresh:
                self.log_alarm("ai", ioc.DANGER if p["severity"] >= 8 else ioc.WARN, p["title"], p["why"], p.get("technique", "")[:20], f"ai|{p['id']}")
            seen = self._ai_window and self._ai_window.isActiveWindow()
            if fresh and not seen:
                more = f"\n+{len(fresh) - 1}" if len(fresh) > 1 else ""
                count = len(report.get("actions", []))
                offer = "\n" + T["ai_offer"].format(n=count) if count else ""
                self.alert(fresh[0]["title"], fresh[0]["why"][:220] + more + offer, report="ai")
        elif fatal and error != before and not (self._ai_window and self._ai_window.isVisible()):
            self.alert(T["ai_failed"], error, report="ai")
        if self._ai_window:
            self._ai_window.fill()
        self.update()

    def show_ai(self):
        from .aiwindow import AiWindow
        if not (self._ai_window and self._ai_window.isVisible()):
            retire(self._ai_window)
            self._ai_window = AiWindow(self)
            self._ai_window.show()
        self._ai_window.raise_()

    def open_from_alert(self, what: str):
        {"report": self.show_report, "flows": self.show_flows, "ai": self.show_ai, "programs": lambda: self.show_safety(1), "updates": lambda: self.show_safety(3), "alarms": self.show_alarms, "protection": self.show_protection, "backup": self.show_backup, "scan": lambda: self.show_protection(1),
         "lan": self.show_lan, "system": self.show_system, "week": self.show_week, "disks": lambda: self.show_system(page=7),
         "starts": self.show_watch, "eyes": lambda: self.show_watch(1), "usb": lambda: self.show_watch(2), "logins": lambda: self.show_watch(3)}[what]()

    def watch_flows(self):
        """Connections are only read while they can be seen."""
        if self.meter:
            window = self._flows_window
            system = self._system_window
            live = bool(system and system.isVisible() and system.tabs.currentWidget() is system.live_page)
            self.meter.want_app = self.open or live or bool(window and window.isVisible())

    def daily_due(self) -> bool:
        try:
            last = datetime.fromisoformat(self.cfg.value("daily_last", "", str))
        except ValueError:
            return True
        hours = (datetime.now() - last).total_seconds() / 3600
        return hours >= self.test_hours or hours < 0      # below 0: the clock was wrong

    def daily_check(self):
        """Starts the automatic test when it is due and disturbs nobody."""
        if (self.test_hours and self.tester and self.addr and self.geo and not self.test_now
                and time.monotonic() >= self.not_before and (self.recheck or self.daily_due())
                and (sum(self.down) + sum(self.up)) / len(self.down) < QUIET and not metered()):
            self.start_speed_test(auto=True)

    def daily_result(self, ok: bool):
        """True: tell the user. A slow first result is measured again."""
        if not ok:
            self.not_before = time.monotonic() + 3600
            return False
        if self.report.problems and not self.recheck:
            self.recheck, self.not_before = True, time.monotonic() + RECHECK
            return False
        self.recheck = False
        now = datetime.now()
        self.cfg.setValue("daily_last", now.isoformat(timespec="seconds"))
        if not self.report.problems:
            self.cfg.remove("told_last")
            return False
        try:
            told = datetime.fromisoformat(self.cfg.value("told_last", "", str))
            if timedelta(0) <= now - told < timedelta(hours=REMIND):
                return False                     # still the same trouble: say it once
        except ValueError:
            pass
        self.cfg.setValue("told_last", now.isoformat(timespec="seconds"))
        return True

    def assess_last(self) -> advice.Report:
        last = self.speeds.last
        if not last:
            return advice.Report()
        past = [e for e in self.speeds.data if e is not last]
        return advice.assess(last, past, self.cfg.value("expected", 0, int))

    def start_speed_test(self, auto=False):
        if self.tester and not self.tester.running and self.nic:
            self.test_auto = auto
            if not auto:
                self.toggle_details(True)
            self.test_now, self.test_note = ("down", 0.0), ""
            self.test_context = (self.geo.isp if self.geo else "", self.vpn)
            self.tester.start()
            self.update()

    def stop_by_hand(self):
        if self.test_auto:       # not wanted now, so wait for the next turn
            self.recheck = False
            self.cfg.setValue("daily_last", datetime.now().isoformat(timespec="seconds"))
        self.stop_speed_test()

    def stop_speed_test(self):
        if self.tester:
            self.tester.stop()

    def set_test_progress(self, kind, mbps):
        self.test_now = (kind, mbps)
        self.update()

    def set_test_result(self, result, error):
        auto, self.test_auto = self.test_auto, False
        self.test_now, self.test_note = None, "" if auto else error
        if result:
            loss = self.ping[1] if self.ping and self.ping[1] < 100 else 0
            self.speeds.record({**result, "loss": loss, "auto": auto}, *self.test_context, keep=self.keep)
            self.report = self.assess_last()
            if self._report_window and self._report_window.isVisible():
                self.show_report()
            if self._history_window:
                self._history_window.fill()
            if self._boost_window:
                self._boost_window.page.fill_effect()
        if auto and (result or error) and self.daily_result(bool(result)):
            self.alert_slow()
        self.update()

    def alert_slow(self):
        r, last = self.report, self.speeds.last
        mbps = f"↓ {speed.human_mbps(last['down'])}  ↑ {speed.human_mbps(last['up'])} {T['mbps']}"
        usual = f"  ({T['usual']}: ↓ {speed.human_mbps(r.usual_down)})" if r.usual_down else ""
        self.alert(T["slow_title" if r.slow else "problem_title"],
                   f"{mbps}{usual}\n{T[r.problems[0]]}", report="report")

    def alert(self, title, text, report=""):
        """report: what the button opens (see open_from_alert), if anything"""
        if self.tray:
            self.alert_report = report
            self.tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Warning)
        elif tool := shutil.which("notify-send"):
            cmd = [tool, "-u", "normal" if report else "critical", "-a", "SysNet Monitoring", "-i", str(HERE / "icon.png")]
            word = T["open_report" if report == "report" else "open_details"]
            button = ["-A", f"open={word}"] if report else []
            threading.Thread(target=self._notify, args=(cmd, button, [title, html.escape(text, False)], report), daemon=True).start()

    def _notify(self, cmd, button, texts, report):
        try:      # with a button, notify-send waits and prints what was pressed
            done = subprocess.run(cmd + button + ["--", *texts], capture_output=True, text=True)
            if button and done.returncode:       # older notify-send without buttons
                subprocess.run(cmd + ["--", *texts], capture_output=True)
            elif done.stdout.strip() == "open":
                self.report_wanted.emit(report)
        except (OSError, RuntimeError):
            pass

    def tray_clicked(self):
        if self.alert_report:
            self.open_from_alert(self.alert_report)

    def show_report(self):
        if not self.speeds.last:                 # an old notification after the history was deleted
            return
        if self._report_window:
            retire(self._report_window)
        self._report_window = ReportWindow(self)
        self._report_window.show()
        self._report_window.raise_()

    def take_sample(self):
        d, u = self.traffic.sample(self.nic)
        self.usage.add(*self.traffic.delta)
        self.add_sample(d, u)

    def add_sample(self, d, u):
        self.down.append(d)
        self.up.append(u)
        self.sampled = time.monotonic()
        self.update()

    def _frame(self):
        target = max(20_000.0, max(self.down), max(self.up))
        self.peak += (target - self.peak) * 0.15
        if self.newip_busy:
            self.update(self.new_rect())
        if (any(self.down) or any(self.up)) and self.isVisible() and not self.isMinimized():   # nothing to animate on a flat line
            self.update(self.wave_rect())

    # -- text

    def ip_text(self) -> str:
        if not self.addr:
            return "—" if not self.loaded else T["kill_cut" if self.kill_on and self.vpn is False else "offline"]
        if self.hidden:
            return "•••.•••.•••.•••"
        return self.addr

    def place_text(self) -> str:
        if not self.loaded:
            return T["wait"]
        if not self.addr:
            return ""
        if not self.geo:
            return T["noloc"]
        return ", ".join(x for x in (self.geo.country, net.short_city(self.geo.city)) if x)

    def ping_text(self) -> str:
        if not self.nic or not self.ping:
            return ""
        ms, loss = self.ping
        if loss == 100:
            return T["noping"]
        text = "—" if ms is None else f"{ms:.0f} ms"
        return f"{text} · {T.percent(loss)}" if loss else text

    def verdict(self) -> str:
        if not self.resolver:
            return "none"
        return probe.leak_verdict(self.vpn, self.resolver.isp, self.geo.isp if self.geo else "",
                                  self.cfg.value("home_isp", "", str))

    def leak_text(self) -> str:
        if not self.resolver:
            return "—" if self.tested or not self.nic else T["testing"]
        who = self.resolver.isp + (f" ({self.resolver.country})" if self.resolver.country else "")
        v = self.verdict()
        return who if v == "info" else f"{T[v]} · {who}"

    def app_text(self) -> str:
        top = self.flows.top_app() if self.flows else None
        if top and top[1] == "conn":
            return f"{top[0] or T['system']} · {top[2]} {T['conns']}"
        value = top[2] if top else 0
        if self.flows and (rest := sum(self.flows.unseen.values())) > max(value, 100_000):
            apps = {f.app for f in self.flows.udp() if f.app}     # nobody counts UDP, but
            who = f"{apps.pop()} (UDP)" if len(apps) == 1 else T["udp"]   # one app leaves no doubt
            return f"{who} · {net.human_rate(rest)}"
        return f"{top[0] or T['system']} · {net.human_rate(value)}" if top else "—"

    def server_text(self, side: str) -> tuple[str, str]:
        """(site, address with port) of the server with the most traffic"""
        if not self.flows:
            return "—", ""
        if self.hidden:
            return "•••", ""
        if not self.flows.rated:
            return T["flow_click"], ""
        f = self.flows.busiest(side)
        if self.flows.unseen.get(side, 0) > max(getattr(f, side) if f else 0, 100_000):
            peers = self.flows.udp()
            if len(peers) != 1:
                return T["udp"], ""
            f = peers[0]
        return (self.site_text(f.ip), f.address) if f else ("—", "")

    def side_risky(self, side: str) -> bool:
        f = self.flows.busiest(side) if self.flows and not self.hidden else None
        return bool(f and (self.rate(f)[0] or 0) >= risk.DANGER)

    def usage_text(self) -> str:
        day, month = self.usage.totals()
        return f"{T['today']} {net.human_size(day)} · {T['month']} {net.human_size(month)}"

    def speed_text(self) -> str:
        if self.test_now:
            kind, mbps = self.test_now
            return f"{'↓' if kind == 'down' else '↑'} {speed.human_mbps(mbps)} {T['mbps']}…"
        if self.test_note:
            return T[self.test_note]
        last = self.speeds.last
        if not last:
            return T["start"]
        when = datetime.fromisoformat(last["time"])
        when = when.strftime("%H:%M" if when.date() == datetime.now().date() else "%d.%m.")
        return (f"↓ {speed.human_mbps(last['down'])}  ↑ {speed.human_mbps(last['up'])} "
                f"{T['mbps']} · {when}")

    def lan_text(self) -> str:
        ip = "•••" if self.hidden and self.lan else self.lan
        return " · ".join(x for x in (ip, self.wifi) if x) or "—"

    def details(self) -> str:
        return "\n".join([f"IP: {self.addr or T['offline']}",
                          f"Location: {self.place_text() or '-'}",
                          f"ISP: {self.geo.isp if self.geo else '-'}",
                          f"DNS: {', '.join(self.dns) or '-'}", f"DNS test: {self.leak_text()}",
                          f"VPN: {'-' if self.vpn is None else 'on' if self.vpn else 'off'}",
                          f"Speed: {self.speed_text()}",
                          f"Ping: {self.ping_text() or '-'}", f"LAN: {self.lan_text()}",
                          f"OS: {self.os_text}"])

    def flag(self) -> QPixmap:
        return flag_picture(self.geo.country if self.geo and self.addr else "")

    # -- drawing

    def wave_rect(self) -> QRect:
        return QRect(1, self.height() - 42, W - 2, 41)

    def ip_rect(self) -> QRect:
        return QRect(PAD, 9, IP_WIDTH, 22)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        shape = QPainterPath()
        shape.addRoundedRect(QRectF(0.5, 0.5, W - 1, self.height() - 1), 12, 12)
        p.fillPath(shape, BG)
        p.save()
        p.setClipPath(shape)
        self._wave(p, self.down, DOWN, -1)
        self._wave(p, self.up, UP, 1)
        p.restore()
        p.setPen(QPen(EDGE, 1))
        p.drawPath(shape)
        if self.wave_rect().contains(e.rect()):      # one step of the animation: the words above stay as they are
            return
        self._header(p)
        self._rows(p)

    def _ip_shape(self) -> tuple[QFont, str]:
        """Font and text of the address, made to fit"""
        text, px, room = self.ip_text(), 16, IP_WIDTH
        while px > 9 and QFontMetrics(ui_font(px, True, True)).horizontalAdvance(text) > room:
            px -= 1
        font = ui_font(px, True, True)
        return font, QFontMetrics(font).elidedText(text, Qt.TextElideMode.ElideMiddle, room)

    def new_rect(self) -> QRect:
        """The button right after the address"""
        font, text = self._ip_shape()
        return QRect(PAD + QFontMetrics(font).horizontalAdvance(text) + 7, 10, 20, 20)

    def _header(self, p):
        font, text = self._ip_shape()
        p.setFont(font)
        p.setPen(WARN if not self.addr and self.loaded else GOOD if time.monotonic() < self.fresh_until else TEXT)
        p.drawText(self.ip_rect(), Qt.AlignmentFlag.AlignVCenter, text)
        self._pill(p, self.new_rect(), MAYBE if self.newip_busy else DOWN, "")
        self._round_arrow(p, QRectF(self.new_rect()).center(), MAYBE if self.newip_busy else DOWN,
                          time.monotonic() * 360 % 360 if self.newip_busy else 0)
        word, color = self.ai_badge()
        r = self.ai_rect()
        self._pill(p, r, color, "")
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        p.drawPixmap(QRectF(r.x() + 4, r.y() + 2.5, 15, 15), self.ai_icon, QRectF(self.ai_icon.rect()))
        p.setFont(ui_font(10, True))
        p.setPen(color if self.ai_connected() else TEXT)
        if r.width() > 23:
            p.drawText(r.adjusted(23, 0, 0, 0), Qt.AlignmentFlag.AlignVCenter, word)

    @staticmethod
    def _round_arrow(p, center: QPointF, color: QColor, turn: float):
        """The usual sign for "again"; it turns while a new address is on its way"""
        p.save()
        p.translate(center)
        p.rotate(turn)
        p.setPen(QPen(color, 1.7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.setBrush(Qt.BrushStyle.NoBrush)
        radius = 5.3                                      # clockwise, open at the right
        shape = QPainterPath()
        shape.arcMoveTo(QRectF(-radius, -radius, 2 * radius, 2 * radius), -22)
        shape.arcTo(QRectF(-radius, -radius, 2 * radius, 2 * radius), -22, -(360 - 22 - 48))
        corner = QPointF(6.3, -1.4)
        shape.lineTo(corner)
        p.drawPath(shape)
        head = QPainterPath(corner + QPointF(0, -4.6))
        head.lineTo(corner)
        head.lineTo(corner + QPointF(-4.6, 0))
        p.drawPath(head)
        p.restore()

    @staticmethod
    def _pill(p, r: QRect, color: QColor, word: str):
        glow = QColor(color)
        glow.setAlpha(38)
        p.setPen(QPen(color, 1))
        p.setBrush(glow)
        p.drawRoundedRect(QRectF(r).adjusted(0.5, 0.5, -0.5, -0.5), 6, 6)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setFont(ui_font(10, True))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, word)

    def place_note(self) -> tuple[str, QColor]:
        """The place, or for a moment what just happened to the address"""
        if time.monotonic() < self.flash_until:
            return T["copied"], DOWN
        if self.newip_busy:
            return T["ip_busy"], MAYBE
        if time.monotonic() < self.same_until:
            return T["ip_same"], MAYBE
        return self.place_text() or "—", TEXT

    def _rows(self, p):
        v = self.verdict()
        tint = {"leak": WARN, "check": MAYBE, "ok": GOOD}.get(v, TEXT)
        rows = [(T["place"], *self.place_note(), 0),
                ("ISP", (self.geo.isp if self.geo else "") or "—", TEXT, 54),
                ("DNS", net.dns_label(self.dns) or "—", WARN if v == "leak" else TEXT, 0),
                (T["os"], self.os_text, TEXT, 18)]
        if self.open:
            rows += [(T["test"], self.leak_text(), tint, 0),
                     (T["speed"], self.speed_text(),
                      DOWN if self.test_now else WARN if self.report.problems else TEXT, 18),
                     (T["app"], self.app_text(), DOWN, 0),
                     *((sign, self.server_text(side), WARN if self.side_risky(side) else color, 0)
                       for sign, side, color in (("↓", "down", DOWN), ("↑", "up", UP))),
                     (T["data"], self.usage_text(), TEXT, 0), (T["lan"], self.lan_text(), TEXT, 0),
                     (T["sys"], self.system_text(), WARN if self.system_hot() else TEXT, 0)]
        font = ui_font(11)
        fm = QFontMetrics(font)
        p.setFont(font)
        gap = max(32, 8 + max(fm.horizontalAdvance(row[0]) for row in rows))
        for i, (k, text, color, reserve) in enumerate(rows):
            y = 36 + i * 16
            p.setPen({"↓": DOWN, "↑": UP}.get(k, DIM))
            p.drawText(QRect(PAD, y, gap, 16), Qt.AlignmentFlag.AlignVCenter, k)
            p.setPen(color)
            room = W - 2 * PAD - gap - reserve
            left = PAD + gap
            if i == 0 and color is TEXT and not (flag := self.flag()).isNull():
                box = QRectF(left, y + 1.5, 18, 13)
                clip = QPainterPath()
                clip.addRoundedRect(box, 2.5, 2.5)
                p.save()
                p.setClipPath(clip)
                p.drawPixmap(box, flag, QRectF(flag.rect()))
                p.restore()
                left, room = left + 24, room - 24
            if self.open and i in (APP_ROW, LAN_ROW):  # buttons: this program, the home network
                font_small = ui_font(10, True)
                text = QFontMetrics(font_small).elidedText(text + "  ›", Qt.TextElideMode.ElideMiddle, room - 14)
                self._pill(p, QRect(left - 1, y + 1, QFontMetrics(font_small).horizontalAdvance(text) + 14, 15), DOWN, text)
                p.setFont(font)
                continue
            if isinstance(text, tuple):       # keep the address readable, shorten the site
                site, address = text
                flag = flag_picture(self.countries.code(conns.split_address(address)[0]))
                if not flag.isNull():
                    p.drawPixmap(QRectF(left, y + 3, 14, 10.5), flag, QRectF(flag.rect()))
                    left, room = left + 19, room - 19
                address = fm.elidedText(address, Qt.TextElideMode.ElideMiddle, room - 40)
                tail = f" · {address}" if site and address else address
                text = fm.elidedText(site, Qt.TextElideMode.ElideRight,
                                     room - fm.horizontalAdvance(tail)) + tail
            p.drawText(QRect(left, y, room, 16), Qt.AlignmentFlag.AlignVCenter,
                       fm.elidedText(text, Qt.TextElideMode.ElideRight, room))
        right = Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight
        if self.vpn is not None:
            color = GOOD if self.vpn else WARN
            r = QRect(W - PAD - 50, 52, 50, 16)
            p.setPen(color)
            p.drawText(r, right, "VPN")
            x = r.right() - fm.horizontalAdvance("VPN") - (12 if self.kill_on else 9)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color)
            p.drawEllipse(QRectF(x, r.center().y() - 2.5, 6, 6))
            p.setBrush(Qt.BrushStyle.NoBrush)
            if self.kill_on:                      # a ring around the dot: the kill switch is on
                p.setPen(QPen(color, 1.2))
                p.drawEllipse(QRectF(x - 2.5, r.center().y() - 5, 11, 11))
        r = self.menu_rect()
        self._pill(p, r, DIM, "")
        p.setPen(QPen(TEXT, 1.3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        for dy in (-3, 0, 3):
            y = r.center().y() + 0.5 + dy
            p.drawLine(QPointF(r.x() + 7, y), QPointF(r.x() + 15, y))
        p.drawText(r.adjusted(20, 0, 0, 0), Qt.AlignmentFlag.AlignVCenter, T["menu"])
        if level := max((e["level"] for e in self.watchman.alarms.unseen()), default=0):          # something new in the list of alarms
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(WARN if level == ioc.DANGER else MAYBE)
            p.drawEllipse(QPointF(r.right() - 1, r.top() + 2), 4, 4)
        c = self.arrow_rect().center()
        dy = -2 if self.open else 2
        p.setPen(QPen(DIM, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPolyline([QPointF(c.x() - 4, c.y() - dy), QPointF(c.x(), c.y() + dy),
                        QPointF(c.x() + 4, c.y() - dy)])

        if self.open:          # play or stop sign of the speed test
            c = QPointF(W - PAD - 6, self.speed_rect().center().y() + 0.5)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(DOWN)
            if self.test_now:
                p.drawRect(QRectF(c.x() - 3.5, c.y() - 3.5, 7, 7))
            else:
                p.drawPolygon([QPointF(c.x() - 3, c.y() - 4.5), QPointF(c.x() + 4.5, c.y()),
                               QPointF(c.x() - 3, c.y() + 4.5)])
            p.setBrush(Qt.BrushStyle.NoBrush)

        font = ui_font(11, True)
        p.setFont(font)
        r = QRect(PAD, self.height() - 66, W - 2 * PAD, 14)
        p.setPen(DOWN)
        p.drawText(r, Qt.AlignmentFlag.AlignVCenter, f"↓ {net.human_rate(self.down[-1])}")
        p.setPen(UP)
        p.drawText(r, right, f"↑ {net.human_rate(self.up[-1])}")
        p.setFont(ui_font(11))
        p.setPen(WARN if self.ping and self.ping[1] >= 5 else DIM)
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, self.ping_text())
        p.setFont(ui_font(9))
        r.translate(0, 12)
        for side, color, word in ((Qt.AlignmentFlag.AlignLeft, DOWN, "download"),
                                  (Qt.AlignmentFlag.AlignRight, UP, "upload")):
            faint = QColor(color)
            faint.setAlpha(190)
            p.setPen(faint)
            p.drawText(r, side | Qt.AlignmentFlag.AlignVCenter, word)
        if self.ping_text():
            p.setPen(DIM)
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, "ping")

    def ai_rect(self) -> QRect:
        """Icon and state of the AI, right of the round arrow"""
        left = self.new_rect().right() + 7
        width = 30 + QFontMetrics(ui_font(10, True)).horizontalAdvance(self.ai_badge()[0])
        if left + width > self.menu_rect().left() - 5:      # wide letters: the icon alone has to do
            width = 23
        return QRect(left, 10, width, 20)

    def menu_rect(self) -> QRect:
        width = QFontMetrics(ui_font(10, True)).horizontalAdvance(T["menu"]) + 27
        return QRect(W - PAD - width, 10, width, 20)

    def arrow_rect(self) -> QRect:
        return QRect(W - PAD - 16, 84, 20, 16)

    def speed_rect(self) -> QRect:
        return QRect(PAD, 116, W - 2 * PAD, 16) if self.open else QRect()

    def flows_rect(self) -> QRect:
        """The ↓ and ↑ rows"""
        return QRect(PAD, 148, W - 2 * PAD, 32) if self.open else QRect()

    def app_rect(self) -> QRect:
        return QRect(PAD, 132, W - 2 * PAD, 16) if self.open else QRect()

    def system_rect(self) -> QRect:
        return QRect(PAD, 212, W - 2 * PAD, 16) if self.open else QRect()

    def lan_rect(self) -> QRect:
        return QRect(PAD, 196, W - 2 * PAD, 16) if self.open else QRect()

    def _wave(self, p, data, color, direction):
        """Incoming grows up from the middle line, outgoing grows down."""
        box = QRectF(self.wave_rect())
        mid, amp = box.center().y(), box.height() / 2 - 3
        step = box.width() / (POINTS - 1)
        phase = min(1.0, (time.monotonic() - self.sampled) * 1000 / SAMPLE_MS)
        # Square root keeps small traffic visible beside a big download.
        pts = [QPointF(box.left() + (i - phase) * step,
                       mid + direction * (1 + amp * min(1.0, (v / self.peak) ** 0.5)))
               for i, v in enumerate(data)]
        line = QPainterPath(pts[0])
        for a, b in zip(pts[1:], pts[2:]):   # curve through the midpoints
            line.quadTo(a, (a + b) / 2)
        line.lineTo(pts[-1])
        area = QPainterPath(line)
        area.lineTo(pts[-1].x(), mid)
        area.lineTo(pts[0].x(), mid)
        area.closeSubpath()
        g = QLinearGradient(0, mid, 0, mid + direction * amp)
        near, far = QColor(color), QColor(color)
        near.setAlpha(30)
        far.setAlpha(150)
        g.setColorAt(0, near)
        g.setColorAt(1, far)
        p.fillPath(area, g)
        p.setPen(QPen(color, 1.4))
        p.drawPath(line)

    # -- mouse

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._press = e.position().toPoint()

    def mouseMoveEvent(self, e):
        pos = e.position().toPoint()
        over = self.menu_rect().contains(pos) or self.lan_rect().contains(pos) or self.app_rect().contains(pos) or self.system_rect().contains(pos) or self.new_rect().contains(pos) or self.ai_rect().contains(pos) or self.flows_rect().contains(pos) or self.speed_rect().contains(pos) or self.arrow_rect().contains(pos) or (self.ip_rect().contains(pos) and self.addr)
        self.setCursor(Qt.CursorShape.PointingHandCursor if over else Qt.CursorShape.ArrowCursor)
        if self._press is not None and (pos - self._press).manhattanLength() > 4:
            start, self._press = self._press, None
            handle = self.windowHandle()
            if not (handle and handle.startSystemMove()):
                self.move(e.globalPosition().toPoint() - start)
                self._press = start

    def mouseReleaseEvent(self, e):
        if self._press is not None and self.new_rect().contains(self._press):
            self.get_new_ip()
        elif self._press is not None and self.ip_rect().contains(self._press):
            self.copy(self.addr)
        elif self._press is not None and self.ai_rect().contains(self._press):
            self.show_ai()
        elif self._press is not None and self.arrow_rect().contains(self._press):
            self.toggle_details(not self.open)
        elif self._press is not None and self.menu_rect().contains(self._press):
            self._press = None
            self.open_menu(self.mapToGlobal(self.menu_rect().bottomLeft() + QPoint(0, 4)))
        elif self._press is not None and self.app_rect().contains(self._press):
            self.show_app()
        elif self._press is not None and self.lan_rect().contains(self._press):
            self.show_lan()
        elif self._press is not None and self.system_rect().contains(self._press):
            self.show_system()
        elif self._press is not None and self.flows_rect().contains(self._press):
            self.show_flows()
        elif self._press is not None and self.speed_rect().contains(self._press):
            self.stop_by_hand() if self.test_now else self.start_speed_test()
        self._press = None

    def copy(self, text):
        if text:
            QGuiApplication.clipboard().setText(text)
            self.flash_until = time.monotonic() + 1.2
            self.update()

    # -- menu

    def contextMenuEvent(self, e):
        self.open_menu(e.globalPos())

    def open_menu(self, pos: QPoint):
        popup(self.build_menu(QMenu(self)), pos)

    def build_menu(self, m: QMenu) -> QMenu:
        m.clear()

        def add(text, slot, checked=None, enabled=True, menu=None):
            a = QAction(text, menu or m)
            a.setEnabled(enabled)
            if checked is not None:
                a.setCheckable(True)
                a.setChecked(checked)
            a.triggered.connect(slot)
            if not menu:
                m.addAction(a)
            return a

        name = ai.PROVIDERS[self.ai_provider]["name"]
        add(T["ai_menu"].format(name=name) if self.ai_connected() else T["ai"], self.show_ai)
        font = QFont(m.font())
        font.setBold(True)
        m.actions()[0].setFont(font)
        points = health.score(self.health) if self.health else None
        add(T["safety"] + ("…" if points is None else f" ({points}/100)…"), lambda: self.show_safety())
        new = len(self.watchman.alarms.unseen())
        add(T["g_menu"] + (f" ({new})…" if new else "…"), lambda: self.show_alarms())
        held = sum(r["state"] == shield.ASKING for r in self.shield.cases.listed())
        add(T["p_menu"] + (f" ({held})…" if held else "…"), lambda: self.show_protection())
        add(T["bk_menu"] + "…", lambda: self.show_backup())
        if watch.SUPPORTED:
            add(T["w_menu"], lambda: self.show_watch())
        add(T["sys_menu"], lambda: self.show_system())
        add(T["lan_open"], self.show_lan)
        m.addSeparator()
        add(T["copy"], lambda: self.copy(self.addr), enabled=bool(self.addr))
        add(T["ip_get"], self.get_new_ip, enabled=not self.newip_busy)
        add(T["copyall"], lambda: self.copy(self.details()))
        add(T["refresh"], self.refresh)
        if self.test_now:
            add(T["speedstop"], self.stop_by_hand)
        else:
            add(T["speedtest"], lambda: self.start_speed_test(), enabled=bool(self.nic))
        add(T["leaktest"], self.run_leak_test)
        add(T["report"], self.show_report, enabled=self.speeds.last is not None)
        add(T["speedreport"], lambda: self.show_history(0))
        add(T["o_menu"], self.show_boost)
        if conns.LINUX:
            add(T["traffic"], self.show_traffic)
        add(T["history"], lambda: self.show_history(1))
        add(T["y_menu"], self.show_week)
        add(T["flows"], self.show_flows)
        add(T["browser"], self.show_browser)
        if block.supported():
            add(T["block"], lambda: self.show_blocks())
            m.addSeparator()
            add(T["view"], lambda on: self.set_view(on), block.read_options()["view"] is not None, not self.block_busy)
            add(T["kill"], lambda on: self.set_kill(on), bool(block.read_options()["kill"]), not self.block_busy)
        m.addSeparator()
        add(T["more"], self.toggle_details, self.open)
        add(T["hide"], self.toggle_hidden, self.hidden)
        add(T["top"], self.toggle_top, self.on_top)
        box = m.addMenu(T["settings"])

        def option(*args, **kwargs):
            box.addAction(add(*args, **kwargs, menu=box))
        option(T["notify"], self.toggle_notify, self.notify)
        sub = box.addMenu(T["daily"])
        group = QActionGroup(sub)
        for hours in (0, *HOUR_CHOICES):
            a = QAction(T["every_h"].format(n=hours) if hours else T["off"], sub)
            a.setCheckable(True)
            a.setChecked(hours == self.test_hours)
            a.triggered.connect(lambda _, h=hours: self.set_test_hours(h))
            group.addAction(a)
            sub.addAction(a)
        sub = box.addMenu(T["heat_menu"])
        group = QActionGroup(sub)
        for limit in sysinfo.LIMITS:
            a = QAction(T["heat_from"].format(n=limit) if limit else T["off"], sub)
            a.setCheckable(True)
            a.setChecked(limit == self.heat.limit)
            a.triggered.connect(lambda _, n=limit: self.set_heat_limit(n))
            group.addAction(a)
            sub.addAction(a)
        sub = box.addMenu(T["cpu_menu"])
        group = QActionGroup(sub)
        for limit in ioc.CPU_LIMITS:
            a = QAction(T["cpu_from"].format(n=T.percent(limit)) if limit else T["off"], sub)
            a.setCheckable(True)
            a.setChecked(limit == self.processor.limit)
            a.triggered.connect(lambda _, n=limit: self.set_cpu_limit(n))
            group.addAction(a)
            sub.addAction(a)
        option(T["risk_menu"], self.toggle_risk, self.risk_on)
        option(T["prog_alert"], self.toggle_new, self.tell_new)
        sub = box.addMenu(T["n_menu"])
        for name in ("virus", "clean", "backup", "rules", "ioc", "files", "ram", "starts", "eyes", "usb", "logins", "disk", "updates", "week"):
            a = QAction(T["n_" + name], sub)
            a.setCheckable(True)
            a.setChecked(self.tells(name))
            a.triggered.connect(lambda on, n=name: self.set_tell(n, on))
            sub.addAction(a)
        option(T["keep"], self.toggle_keep, self.keep)
        if Autostart.supported:
            option(T["auto"], lambda on: Autostart.set(on), Autostart.enabled())
        box.addSeparator()
        option(T["expected"], self.ask_expected)
        option(T["ip_command"], self.ask_newip_command)
        sub = box.addMenu(T["icon_menu"])
        sub.addAction(T["icon_pick"]).triggered.connect(self.pick_ai_icon)
        sub.addAction(T["icon_own"]).triggered.connect(lambda: self.set_ai_icon())
        sub = m.addMenu(T["language"])
        group = QActionGroup(sub)
        for code, name in LANGUAGES.items():
            a = QAction(name, sub)
            a.setCheckable(True)
            a.setChecked(code == T.lang)
            a.triggered.connect(lambda _, c=code: self.set_language(c))
            group.addAction(a)
            sub.addAction(a)
        add(T["help"], lambda: QDesktopServices.openUrl(
            QUrl(HELP.format("" if T.lang == "en" else "." + T.lang))))
        add(T["quit"], QApplication.quit)
        return m

    def set_language(self, code):
        T.set(code)
        self.cfg.setValue("language", code)
        for window in (self._history_window, self._report_window, self._flows_window,
                       self._block_window, self._ai_window, self._traffic_window,
                       self._browser_window, self._safety_window, self._system_window, self._watch_window, self._week_window, self._boost_window, self._alarm_window, self._protect_window, self._backup_window, *self._detail_windows):
            if window:
                window.close()
        self._tooltip()
        self.update()

    def refresh(self):
        if self.watcher:
            self.watcher.refresh()

    def run_leak_test(self):
        self.toggle_details(True)
        self.refresh()

    def toggle_details(self, on):
        if on == self.open:
            return
        self.open = on
        self.cfg.setValue("details", on)
        if self.meter:
            self.watch_flows()
            self.flows = None
        self.setFixedSize(W, H + (MORE if on else 0))
        screen = self.screen().availableGeometry()
        if self.y() + self.height() > screen.bottom():   # opened at the bottom edge
            self.move(self.x(), max(screen.top(), screen.bottom() - self.height()))
        self.update()

    def toggle_notify(self, on):
        self.notify = on
        self.cfg.setValue("notify_vpn", on)

    def on_cleared(self):
        self.report = self.assess_last()
        self.update()

    def set_test_hours(self, hours):
        self.test_hours, self.recheck = hours, False
        self.cfg.setValue("test_hours", hours)

    def ask_expected(self):
        value, ok = QInputDialog.getInt(None, "SysNet Monitoring", T["expected_ask"],
                                        self.cfg.value("expected", 0, int), 0, 100_000, 10)
        if ok:
            self.cfg.setValue("expected", value)
            self.report = self.assess_last()
            self.update()

    def toggle_keep(self, on):
        self.keep = on
        self.cfg.setValue("keep_history", on)
        self.set_guard()

    def show_flows(self):
        if not (self._flows_window and self._flows_window.isVisible()):
            retire(self._flows_window)
            self._flows_window = FlowsWindow(self)
            self._flows_window.show()
            self.watch_flows()
            self.names.sites.refresh()
            if self.risk_on:
                self.lists.refresh()
        self._flows_window.raise_()

    def show_blocks(self, suggestion=""):
        if not (self._block_window and self._block_window.isVisible()):
            retire(self._block_window)
            self._block_window = BlockWindow(self)
            self._block_window.show()
        if suggestion:
            self._block_window.input.setText(suggestion)
        self._block_window.raise_()

    def block_warning(self, target: str) -> str:
        """What else would stop working, or nothing"""
        kind, value = block.parse_target(target)
        if kind != "ip":
            return ""
        area = ipaddress.ip_network(value)
        if self.needed_for_network(value):
            return T["warn_net"].format(ip=value)
        owner = self.names.site(str(area.network_address))
        return T["warn_shared"].format(ip=value, owner=owner) if owner in SHARED else ""

    def needed_for_network(self, value: str) -> bool:
        """Is this the DNS or VPN server in use?"""
        try:
            area = ipaddress.ip_network(value)
        except ValueError:
            return False
        used = [*self.dns, conns.split_address(self.flows.tunnel)[0]
                if self.flows and self.flows.tunnel else ""]
        for ip in used:
            try:
                if ipaddress.ip_address(ip.split("%")[0]) in area:
                    return True
            except ValueError:
                pass
        return False

    def block_target(self, target: str, seconds: int, parent=None):
        try:
            value = block.parse_target(target)[1]
        except ValueError:
            self.block_done.emit(False, T["block_bad"])
            return
        if domains := self.ip_domains(value):
            choice = self.ask_site(value, domains[0], parent)
            if not choice:
                return
            value = choice
        warning = "" if domains else self.block_warning(value)
        if warning and QMessageBox.question(parent, "SysNet Monitoring", f"{warning} {T['anyway']}") != QMessageBox.StandardButton.Yes:
            return
        self.change_blocks("add", value, str(seconds))

    def ip_domains(self, value: str) -> list[str]:
        try:
            return self.names.domains(str(ipaddress.ip_address(value)))
        except ValueError:           # a website or a range
            return []

    @staticmethod
    def ask_site(ip: str, domain: str, parent) -> str:
        """A site has several addresses, so its name works better. The choice, or nothing."""
        box = QMessageBox(QMessageBox.Icon.Question, "SysNet Monitoring", T["site_better"].format(ip=ip, site=domain),
                          QMessageBox.StandardButton.Cancel, parent)
        name = box.addButton(domain, QMessageBox.ButtonRole.AcceptRole)
        only = box.addButton(ip, QMessageBox.ButtonRole.ActionRole)
        box.setDefaultButton(name)
        box.exec()
        return {name: domain, only: ip}.get(box.clickedButton(), "")

    def change_blocks(self, *args, show=True):
        """Asks for the password and works in the background meanwhile."""
        if self.block_busy:
            return
        self.block_busy = True
        if show:
            self.show_blocks()
        if self._block_window:
            self._block_window.fill()

        def work():
            result = block.ask_root(*args)
            try:
                self.block_done.emit(*result)
            except RuntimeError:         # the app was closed meanwhile
                pass
        threading.Thread(target=work, daemon=True).start()

    def blocks_changed(self, ok: bool, error: str):
        self.block_busy = False
        applied, self.applying = self.applying, []
        then, self.after_root = self.after_root, None
        if ok and applied:
            self.mark_applied(applied)
        self.reasons.tidy({b["target"] for b in block.read_blocks()} | {a["path"] for a in block.read_options()["apps"]})
        if self._block_window:
            self._block_window.finished(ok, error)
        if self._ai_window:
            self._ai_window.applied(ok, error, bool(applied))
        if then:
            then(ok, error)

    def show_traffic(self):
        if not (self._traffic_window and self._traffic_window.isVisible()):
            self.name_traffic()
            retire(self._traffic_window)
            self._traffic_window = TrafficWindow(self)
            self._traffic_window.show()
        self._traffic_window.raise_()

    def show_history(self, tab=0):
        retire(self._history_window)
        self._history_window = HistoryWindow(self.history, self.speeds, self.cfg.value("expected", 0, int))
        self._history_window.tabs.setCurrentIndex(tab)
        self._history_window.cleared.connect(self.on_cleared)
        self._history_window.show()

    def toggle_hidden(self, on):
        self.hidden = on
        self.cfg.setValue("hide_ip", on)
        self._tooltip()
        self.update()

    def toggle_top(self, on):
        self.on_top = on
        self.cfg.setValue("on_top", on)
        pos = self.pos()
        self._flags()
        self.move(pos)
        self.show()


class FlowsWindow(QDialog):
    """Live list: which app talks to which server."""

    def __init__(self, panel: Panel):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["flows"].rstrip("…"))
        self.resize(1180, 560)
        self.head = QLabel()
        self.table = HistoryWindow._table(T["flow_cols"], stretch=1)
        for x, key in ((9, "rtt_tip"), (10, "lost_tip")):
            self.table.horizontalHeaderItem(x).setToolTip(plain(T[key]))
            self.table.setColumnHidden(x, not conns.LINUX)           # Windows tells this only to administrators
        self.note = QLabel(T["flow_note"] if conns.LINUX else T["flow_note_win"])
        self.note.setWordWrap(True)
        close = QPushButton(T["close"])
        close.clicked.connect(self.close)
        row = QHBoxLayout()
        row.addWidget(self.note, 1)
        self.paused = False              # the list stands still while its menu is open
        self.rows: list[conns.Flow] = []
        self.view = QPushButton(T["view_button"])
        self.view.setAutoDefault(False)
        self.view.clicked.connect(lambda: panel.set_view(True, self))
        row.addWidget(self.view)
        self.table.cellDoubleClicked.connect(lambda y, _: panel.show_details(self.rows[y]))
        ask = QPushButton(T["ai_ask"])
        ask.setAutoDefault(False)
        ask.clicked.connect(panel.show_ai)
        row.addWidget(ask)
        if block.supported():
            self.note.setText(T["flow_block"] + "\n" + self.note.text())
            blocks = QPushButton(T["block"])
            blocks.setAutoDefault(False)
            blocks.clicked.connect(lambda: panel.show_blocks())
            row.addWidget(blocks)
            self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            self.table.customContextMenuRequested.connect(self.open_menu)
        page = QWidget()
        box = QVBoxLayout(page)
        box.addWidget(self.head)
        box.addWidget(self.table)
        box.addLayout(row)
        from .doorpage import DoorPage
        from .pastview import PastView
        names = T["flow_tabs"].split("|")
        self.tabs, self.past = QTabWidget(), PastView(panel, self)
        self.tabs.addTab(page, names[0])
        self.doors = DoorPage(panel)
        for name, part in zip(names[1:], (*self.past.pages, self.doors)):
            self.tabs.addTab(part, name)
        self.tabs.currentChanged.connect(self.show_tab)
        bottom = QHBoxLayout()
        bottom.addWidget(self.past.bar, 1)
        bottom.addStretch()
        bottom.addWidget(close)
        outer = QVBoxLayout(self)
        outer.addWidget(self.tabs)
        outer.addLayout(bottom)
        self.past.show_page(-1)
        self.name_view()
        self.fill()

    def show_tab(self, i: int):
        doors = self.tabs.widget(i) is self.doors
        self.past.show_page(-1 if doors else i - 1)
        self.doors.watch(doors)

    def name_view(self):
        on = self.panel.full_view()
        self.view.setVisible(block.supported() and not on)
        if block.supported():
            self.note.setText(T["view_on" if on else "view_off"] + " " + T["flow_block"] + "\n" + T["flow_note"])

    def closeEvent(self, e):
        super().closeEvent(e)
        self.past.stop()
        self.doors.watch(False)
        QTimer.singleShot(0, self.panel.watch_flows)      # after the window is hidden

    def open_menu(self, pos):
        y = self.table.rowAt(pos.y())
        if y >= 0:
            self.paused = True
            popup(self.build_menu(self.table.item(y, 3).text(), self.rows[y]), self.table.viewport().mapToGlobal(pos))
            self.paused = False

    def build_menu(self, ip: str, flow: conns.Flow | None = None) -> QMenu:
        m = QMenu(self)
        if flow:
            m.addAction(T["what"]).triggered.connect(lambda: self.panel.show_details(flow))
        m.addAction(T["copy"]).triggered.connect(lambda: self.panel.copy(ip))
        sub = m.addMenu(T["block_ip"].format(ip=ip))
        for unit, n, seconds in BLOCK_FOR:
            sub.addAction(duration(unit, n)).triggered.connect(
                lambda _=False, s=seconds: self.panel.block_target(ip, s, self))
        sites = self.panel.names.domains(ip)
        for site in sites[:3]:
            sub = m.addMenu(T["block_ip"].format(ip=site))
            for unit, n, seconds in BLOCK_FOR:
                sub.addAction(duration(unit, n)).triggered.connect(
                    lambda _=False, d=site, s=seconds: self.panel.block_target(d, s, self))
        if flow:
            self.panel.add_app_block(m, flow, self)
        owner = self.panel.names.owner(ip)
        m.addAction(T["block_site"]).triggered.connect(
            lambda: self.panel.show_blocks(sites[0] if sites else owner if "." in owner else ""))
        return m

    def fill(self):
        snap = self.panel.flows
        if self.paused:
            return
        if not snap:
            self.head.setText(T["wait"])
            return
        code = self.panel.countries.code(conns.split_address(snap.tunnel)[0]) if snap.tunnel else ""
        place = f" ({self.panel.countries.name(code, T.lang)})" if code else ""
        tunnel = f"   ·   {T['tunnel']}: {snap.tunnel}{place}" if snap.tunnel else ""
        self.head.setText(f"{len(snap.flows)} {T['conns']}{tunnel}")

        def rate(v):
            return "—" if v is None else net.human_rate(v)

        rows, notes = [], []
        self.panel.names.sites.refresh()
        rated = [(f, *self.panel.rate(f)) for f in snap.flows]
        rated.sort(key=lambda r: -(r[1] if (r[1] or 0) >= risk.DANGER else 0))       # dangerous ones first
        rated += [(f, *self.panel.rate(f)) for f in snap.beside]
        self.rows = [f for f, _, _ in rated]
        for f, value, reasons in rated:
            site, host = self.panel.site_text(f.ip), self.panel.names.host(f.ip)
            if self.panel.names.domains(f.ip):
                host = self.panel.names.owner(f.ip)
            full = f"{site}  ({host})" if host and host != site else site
            notes.append((value, self.panel.reason_text(reasons) if value else T["r_unrated"]))
            port = f"{f.port} · {f.service}" if f.service else str(f.port)
            if f.beside:
                full = " · ".join(x for x in (T["way_" + f.beside] if f.app or f.beside != "tunnel" else "", full) if x and x != "LAN")
            rows.append([self.panel.app_name(f), full or "—", f"● {value}/10" if value else "—", f.ip,
                         self.panel.countries.name(self.panel.countries.code(f.ip), T.lang) or "—", port, f.proto, rate(f.down), rate(f.up),
                         "—" if f.rtt is None else f"{f.rtt:.0f} ms" if f.rtt >= 1 else "< 1 ms", "—" if f.lost is None else T.percent(round(f.lost)) if f.lost >= 1 or not f.again else "< " + T.percent(1)])
        HistoryWindow._rows(self.table, rows)
        for y in range(len(rows)):
            self.table.item(y, 7).setForeground(DOWN)
            self.table.item(y, 8).setForeground(UP)
            slow, lost = self.rows[y].rtt or 0, self.rows[y].lost or 0
            self.table.item(y, 9).setForeground(WARN if slow >= 300 else MAYBE if slow >= 150 else TEXT)
            self.table.item(y, 10).setForeground(WARN if lost >= 5 else MAYBE if lost >= 2 else TEXT)
            flag = flag_picture(self.panel.countries.code(rows[y][3]))
            if not flag.isNull():
                self.table.item(y, 4).setIcon(QIcon(flag))
            f = self.rows[y]
            self.table.item(y, 0).setToolTip(plain("\n".join(x for x in (f.exe, f.unit.rsplit("/", 1)[-1], f.user if not f.user.isdigit() else "") if x)))
            if f.beside:
                self.table.item(y, 1).setForeground(MAYBE if f.beside == "bypass" else DIM)
            value, note = notes[y]
            self.table.item(y, 2).setToolTip(note)
            if value:
                self.table.item(y, 2).setForeground(QColor(risk.color(value)))
            if value and value >= risk.DANGER:
                for x in (0, 1, 3, 4, 5, 6):
                    self.table.item(y, x).setForeground(WARN)


def duration(unit: str, n: int) -> str:
    return T[unit].format(n=n)


def time_left(until: float | None) -> str:
    if until is None:
        return "—"
    minutes = max(0, math.ceil((until - time.time()) / 60))
    if minutes < 60:
        return duration("min", minutes)
    if minutes < 48 * 60:
        return f"{duration('hour', minutes // 60)} {duration('min', minutes % 60)}"
    return f"{duration('day', minutes // 1440)} {duration('hour', minutes % 1440 // 60)}"


class BlockWindow(QDialog):
    """Blocks an address or a website and lists what is blocked."""

    def __init__(self, panel: Panel):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["block"].rstrip("…"))
        self.resize(820, 420)
        self.input = QLineEdit()
        self.input.setPlaceholderText(T["block_hint"])
        self.period = QComboBox()
        for unit, n, seconds in BLOCK_FOR:
            self.period.addItem(duration(unit, n), seconds)
        self.period.setCurrentIndex(1)
        self.go = QPushButton(T["block_go"])
        self.go.clicked.connect(self.add)
        self.input.returnPressed.connect(self.add)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.table = HistoryWindow._table(T["block_cols"], stretch=4)
        note = QLabel(T["block_note"])
        note.setWordWrap(True)
        self.lift, self.lift_all = QPushButton(T["unblock"]), QPushButton(T["unblock_all"])
        self.lift.clicked.connect(self.remove)
        self.lift_all.clicked.connect(lambda: panel.change_blocks("clear"))
        close = QPushButton(T["close"])
        close.clicked.connect(self.close)
        for button in (self.go, self.lift, self.lift_all, close):
            button.setAutoDefault(False)
        top, bottom = QHBoxLayout(), QHBoxLayout()
        for widget in (self.input, self.period, self.go):
            top.addWidget(widget, 1 if widget is self.input else 0)
        for widget in (self.lift, self.lift_all):
            bottom.addWidget(widget)
        bottom.addStretch()
        bottom.addWidget(close)
        box = QVBoxLayout(self)
        box.addLayout(top)
        box.addWidget(self.status)
        box.addWidget(self.table)
        box.addWidget(note)
        box.addLayout(bottom)
        self.input.textChanged.connect(self.name_button)
        self.table.itemSelectionChanged.connect(self.name_button)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        self.shown = None
        self._tick = timer(self, 5000)
        self._tick.timeout.connect(self.fill)
        self._tick.start()
        self.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def say(self, text: str, color: QColor = DIM):
        self.status.setStyleSheet(f"color: {color.name()}")
        self.status.setText(text)

    def selected(self) -> list[str]:
        return [self.shown[i.row()][0] for i in self.table.selectionModel().selectedRows()] if self.shown else []

    def name_button(self):
        """With a row selected and nothing typed, the same button changes the time of that row."""
        change = not self.input.text().strip() and self.selected()
        self.go.setText(T["block_change"] if change else T["block_go"])

    def add(self):
        if self.panel.block_busy:
            return
        if self.input.text().strip():
            self.panel.block_target(self.input.text(), self.period.currentData(), self)
        elif self.selected():
            self.set_time(self.period.currentData())
        else:
            self.say(T["block_empty"], MAYBE)

    def set_time(self, seconds: int):
        if targets := self.selected():
            self.panel.change_blocks("add", *targets, str(seconds))

    def build_menu(self) -> QMenu:
        m = QMenu(self)
        sub = m.addMenu(T["block_change"])
        for unit, n, seconds in BLOCK_FOR:
            sub.addAction(duration(unit, n)).triggered.connect(lambda _=False, s=seconds: self.set_time(s))
        m.addAction(T["unblock"]).triggered.connect(self.remove)
        return m

    def open_menu(self, pos):
        if self.table.rowAt(pos.y()) >= 0 and self.selected() and not self.panel.block_busy:
            popup(self.build_menu(), self.table.viewport().mapToGlobal(pos))

    def remove(self):
        if targets := self.selected():
            self.panel.change_blocks("remove", *targets)

    def finished(self, ok: bool, error: str):
        if ok:
            self.input.clear()
        self.fill()
        self.say("" if ok or not error else error, WARN)

    def fill(self):
        busy = self.panel.block_busy
        blocks = block.active(block.read_blocks()) + block.active(
            [{"kind": "app", "target": a["path"], "until": a["until"]} for a in block.read_options()["apps"]])
        rows = [[b["target"], T["program"] if b["kind"] == "app" else "IP" if b["kind"] == "ip" else T["site"],
                 datetime.fromtimestamp(b["until"]).strftime("%d.%m. %H:%M") if b["until"] else T["forever"],
                 time_left(b["until"]),
                 "AI: " + self.panel.reasons.get(b["target"]) if self.panel.reasons.get(b["target"]) else "—"] for b in blocks]
        if rows != self.shown:
            chosen = {self.shown[i.row()][0] for i in self.table.selectionModel().selectedRows()} \
                if self.shown else set()
            self.shown = rows
            HistoryWindow._rows(self.table, rows)
            for y, row in enumerate(rows):
                self.table.item(y, 4).setToolTip(f"<p>{html.escape(row[4])}</p>" if len(row[4]) > 1 else "")
                flag = flag_picture(self.panel.countries.code(row[0]))
                if not flag.isNull():
                    self.table.item(y, 0).setIcon(QIcon(flag))
            self.table.clearSelection()
            self.table.setSelectionMode(QTableWidget.SelectionMode.MultiSelection)
            for y, row in enumerate(rows):
                if row[0] in chosen:
                    self.table.selectRow(y)
            self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        for widget in (self.go, self.input):
            widget.setEnabled(not busy)
        for widget in (self.lift, self.lift_all):
            widget.setEnabled(not busy and bool(rows))
        if busy:
            self.say(T["block_wait"], MAYBE)


class NumberItem(QTableWidgetItem):
    """Shows '1.2 MB' and sorts by the number behind it"""

    def __init__(self, text: str, value: float):
        super().__init__(text)
        self.value = value
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other):
        return self.value < getattr(other, "value", 0)


class TrafficWindow(QDialog):
    """How much went to which site, address, app or country"""

    def __init__(self, panel: Panel):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["traffic"].rstrip("…"))
        self.resize(980, 600)
        self.period, self.by, self.search = QComboBox(), QComboBox(), QLineEdit()
        for key, days in (("today_only", 1), ("last_week", 7), ("last_month", 30), ("all_time", 0)):
            self.period.addItem(T[key], days)
        for key in ("site", "ip", "app", "country"):
            self.by.addItem(T["by_" + key], key)
        self.search.setPlaceholderText(T["search"])
        self.head = QLabel()
        self.table = HistoryWindow._table(T["traffic_cols"], stretch=0)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        note = QLabel(T["traffic_note"])
        note.setWordWrap(True)
        copy, save, clear, close = (QPushButton(T[k]) for k in ("copyreport", "save_csv", "clear", "close"))
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.text()))
        save.clicked.connect(self.save)
        clear.clicked.connect(self.clear)
        close.clicked.connect(self.close)
        top, bottom = QHBoxLayout(), QHBoxLayout()
        for widget in (self.period, self.by):
            top.addWidget(widget)
        top.addWidget(self.search, 1)
        for button in (copy, save, clear, close):
            button.setAutoDefault(False)
        for button in (copy, save):
            top.addWidget(button)
        bottom.addWidget(clear)
        bottom.addStretch()
        bottom.addWidget(close)
        box = QVBoxLayout(self)
        box.addLayout(top)
        box.addWidget(self.head)
        box.addWidget(self.table)
        box.addWidget(note)
        box.addLayout(bottom)
        self.rows: list[tuple[str, traffic.Row]] = []
        self.period.currentIndexChanged.connect(self.fill)
        self.by.currentIndexChanged.connect(self.fill)
        self.search.textChanged.connect(self.fill)
        self._tick = timer(self, 15_000)
        self._tick.timeout.connect(self.refresh)
        self._tick.start()
        panel.countries.load()
        self.table.sortByColumn(6, Qt.SortOrder.DescendingOrder)
        self.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def refresh(self):
        self.panel.name_traffic()
        self.fill()

    def word(self, column: str, value: str) -> str:
        """One cell: names that only the program knows become readable"""
        if value in (traffic.OTHER, traffic.REST):
            return T["udp" if value == traffic.OTHER else "traffic_rest"]
        if column == "countries":
            return self.panel.countries.name(value, T.lang) if value else "—"
        if column == "sites" and value in conns.HOSTS:
            return T["behind"].format(owner=value)
        return value or "—"

    def cells(self, row: traffic.Row) -> list[str]:
        out = []
        for column in ("sites", "ips", "apps", "countries"):
            name, more = traffic.largest(getattr(row, column))
            if column == "apps" and not name:
                name = "" if traffic.OTHER in row.sites else T["system"]
            out.append(self.word(column, name) + (f"  +{more}" if more else ""))
        return out

    def fill(self):
        by = self.by.currentData()
        rows = self.panel.traffic_log.report(self.period.currentData(), by, self.panel.countries.code)
        wanted = self.search.text().strip().lower()
        if wanted:
            def fits(row):
                words = [self.word(c, v) for c in ("sites", "ips", "apps", "countries") for v in getattr(row, c)]
                return any(wanted in w.lower() for w in words)
            rows = [r for r in rows if fits(r[1])]
        self.rows = rows
        order = self.table.horizontalHeader()
        column, direction = order.sortIndicatorSection(), order.sortIndicatorOrder()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        for y, (_, row) in enumerate(rows):
            for x, text in enumerate(self.cells(row)):
                self.table.setItem(y, x, QTableWidgetItem(text))
            for x, (value, color) in enumerate(((row.down, DOWN), (row.up, UP), (row.total, TEXT)), 4):
                item = NumberItem(net.human_size(value), value)
                item.setForeground(color)
                self.table.setItem(y, x, item)
            self.table.item(y, 0).setData(Qt.ItemDataRole.UserRole, y)
            for x, column_name in ((0, "sites"), (1, "ips"), (2, "apps"), (3, "countries")):
                values = getattr(row, column_name)
                if len(values) > 1:
                    top = sorted(values.items(), key=lambda v: -v[1])[:15]
                    self.table.item(y, x).setToolTip(plain("\n".join(
                        f"{self.word(column_name, k)}: {net.human_size(v)}" for k, v in top)))
            flag = flag_picture(traffic.largest(row.countries)[0])
            if not flag.isNull():
                self.table.item(y, 3).setIcon(QIcon(flag))
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(column, direction)
        down, up = sum(r.down for _, r in rows), sum(r.up for _, r in rows)
        since = self.panel.traffic_log.since()
        self.head.setText(f"{T['traffic_total']}:  ↓ {net.human_size(down)}   ↑ {net.human_size(up)}"
                          + (f"   ·   {T['traffic_since'].format(day=since.strftime('%d.%m.%Y'))}" if since else "")
                          if rows else T["traffic_empty"] if self.panel.keep else T["traffic_off"])

    def row_at(self, y: int) -> traffic.Row:
        return self.rows[self.table.item(y, 0).data(Qt.ItemDataRole.UserRole)][1]

    def build_menu(self, row: traffic.Row) -> QMenu:
        m = QMenu(self)
        ip, site = traffic.largest(row.ips)[0], traffic.largest(row.sites)[0]
        if ip:
            m.addAction(T["copy"]).triggered.connect(lambda: self.panel.copy(ip))
        targets = [t for t in (site if "." in site else "", ip) if t] if block.supported() else []
        for target in targets:
            sub = m.addMenu(T["block_ip"].format(ip=target))
            for unit, n, seconds in BLOCK_FOR:
                sub.addAction(duration(unit, n)).triggered.connect(
                    lambda _=False, t=target, s=seconds: self.panel.block_target(t, s, self))
        return m

    def open_menu(self, pos):
        y = self.table.rowAt(pos.y())
        if y >= 0 and self.by.currentData() in ("site", "ip"):
            self._tick.stop()
            m = self.build_menu(self.row_at(y))
            if m.actions():
                popup(m, self.table.viewport().mapToGlobal(pos))
            self._tick.start()

    def text(self) -> str:
        names = T["traffic_cols"].split("|")
        lines = [f"SysNet Monitoring — {T['traffic'].rstrip('…')} ({self.period.currentText()}, {self.by.currentText()})",
                 self.head.text(), "", "\t".join(names)]
        lines += ["\t".join(self.table.item(y, x).text() for x in range(len(names)))
                  for y in range(self.table.rowCount())]
        return "\n".join(lines)

    def save(self):
        path, _ = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(Path.home() / "sysnet-traffic.csv"), "CSV (*.csv)")
        if path:
            try:
                Path(path).write_text(traffic.to_csv(self.rows), encoding="utf-8")
            except OSError as e:
                QMessageBox.warning(self, "SysNet Monitoring", str(e))

    def clear(self):
        if QMessageBox.question(self, "SysNet Monitoring", T["traffic_clear"]) == QMessageBox.StandardButton.Yes:
            self.panel.traffic_log.clear()
            self.fill()


class SpeedChart(QWidget):
    """Download and upload of every test over time; the mouse shows single tests."""
    LEFT, RIGHT, TOP, BOTTOM = 44, 14, 28, 24

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(200)
        self.setMouseTracking(True)
        self.entries, self.expected, self.at = [], 0, None

    def show_entries(self, entries: list[dict], expected: int):
        self.entries, self.expected, self.at = entries, expected, None
        self.times = [stats.when(e).timestamp() for e in entries]
        self.update()

    def scale(self):
        box = QRectF(self.LEFT, self.TOP, self.width() - self.LEFT - self.RIGHT,
                     self.height() - self.TOP - self.BOTTOM)
        first, last = self.times[0], self.times[-1]
        if last - first < 3600:                  # one test, or a few in a row: put them in the middle
            first, last = first - 1800, last + 1800
        top = max([self.expected] + [max(e["down"], e["up"]) for e in self.entries] + [1]) * 1.08
        step = 10 ** math.floor(math.log10(top / 4))
        step *= next(k for k in (1, 2, 5, 10) if top / 4 <= step * k)
        top = math.ceil(top / step) * step
        return (box, first, last, step, top,
                lambda t: box.left() + (t - first) / (last - first) * box.width(),
                lambda v: box.bottom() - v / top * box.height())

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor("#10141c"))
        p.setFont(ui_font(11))
        if not self.entries:
            p.setPen(DIM)
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, T["empty"])
            return
        box, first, last, step, top, x, y = self.scale()
        fm = QFontMetrics(p.font())
        grid = QColor("#222a39")
        value = 0
        while value <= top + step / 2:
            p.setPen(QPen(grid, 1))
            p.drawLine(QPointF(box.left(), y(value)), QPointF(box.right(), y(value)))
            p.setPen(DIM)
            p.drawText(QRectF(0, y(value) - 8, self.LEFT - 8, 16),
                       Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{value:g}")
            value += step
        ticks = max(2, int(box.width() // 110))
        shape = "%H:%M" if last - first < 36 * 3600 else "%d.%m. %H:%M" if last - first < 4 * 86400 else "%d.%m."
        marks = [first + (last - first) * i / ticks for i in range(ticks + 1)]
        if last - first >= 4 * 86400:            # one mark at the start of a day, not somewhere in it
            day = datetime.fromtimestamp(first).replace(hour=0, minute=0, second=0, microsecond=0)
            apart = math.ceil((last - first) / 86400 / ticks)
            days = range(1, int((last - first) / 86400) + 2, apart)
            marks = [t for t in ((day + timedelta(days=n)).timestamp() for n in days) if t <= last]
        for t in marks:
            text = datetime.fromtimestamp(t).strftime(shape)
            w = fm.horizontalAdvance(text)
            left = min(max(x(t) - w / 2, 0), self.width() - w - 2)
            p.drawText(QPointF(left, self.height() - 7), text)
        legend = box.left()
        for color, word in ((LINE_DOWN, T["down"]), (LINE_UP, T["up"])):
            p.setPen(QPen(color, 2))
            p.drawLine(QPointF(legend, 14), QPointF(legend + 16, 14))
            p.setPen(TEXT)
            p.drawText(QPointF(legend + 22, 18), word)
            legend += 22 + fm.horizontalAdvance(word) + 20
        p.setPen(DIM)
        p.drawText(QPointF(legend, 18), T["mbps"])
        if self.expected:
            p.setPen(QPen(DIM, 1, Qt.PenStyle.DashLine))
            p.drawLine(QPointF(box.left(), y(self.expected)), QPointF(box.right(), y(self.expected)))
            word = T["contract"]
            p.drawText(QPointF(box.right() - fm.horizontalAdvance(word), y(self.expected) - 4), word)
        gaps = sorted(b - a for a, b in zip(self.times, self.times[1:]))
        gap = max(4 * gaps[len(gaps) // 2], 6 * 3600) if gaps else 0       # computer was off: no line
        for key, color in (("up", LINE_UP), ("down", LINE_DOWN)):
            line = QPainterPath()
            for i, (t, e) in enumerate(zip(self.times, self.entries)):
                point = QPointF(x(t), y(e[key]))
                line.lineTo(point) if i and t - self.times[i - 1] <= gap else line.moveTo(point)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(color, 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            p.drawPath(line)
            size = 4 if len(self.entries) <= 60 else 1.5
            p.setPen(QPen(QColor("#10141c"), 1) if size == 4 else Qt.PenStyle.NoPen)
            p.setBrush(color)
            for t, e in zip(self.times, self.entries):
                p.drawEllipse(QPointF(x(t), y(e[key])), size, size)
        if self.at is not None:
            p.setPen(QPen(DIM, 1))
            p.drawLine(QPointF(x(self.times[self.at]), box.top()), QPointF(x(self.times[self.at]), box.bottom()))

    def mouseMoveEvent(self, e):
        if not self.entries:
            return
        x = self.scale()[5]
        self.at = min(range(len(self.times)), key=lambda i: abs(x(self.times[i]) - e.position().x()))
        self.update()
        QToolTip.showText(e.globalPosition().toPoint(), plain(self.tip(self.entries[self.at])), self)

    def leaveEvent(self, _):
        self.at = None
        self.update()

    @staticmethod
    def tip(e: dict) -> str:
        ping = "" if e.get("ping") is None else f"\nPing {e['ping']:.0f} ms"
        return (f"{stats.when(e):%d.%m.%Y %H:%M}\n↓ {speed.human_mbps(e['down'])}  "
                f"↑ {speed.human_mbps(e['up'])} {T['mbps']}{ping}\n"
                f"{e.get('isp') or '—'}{' · VPN' if e.get('vpn') else ''}")


class SpeedReport(QWidget):
    """Earlier speeds: chart, averages, VPN and time of day"""

    def __init__(self, speeds: store.SpeedLog, expected: int):
        super().__init__()
        self.speeds, self.expected = speeds, expected
        self.period, self.vpn = QComboBox(), QComboBox()
        for key, days in (("last_day", 1), ("last_week", 7), ("last_month", 30), ("all_time", 0)):
            self.period.addItem(T[key], days)
        self.period.setCurrentIndex(1)
        for key, value in (("vpn_any", None), ("vpn_on", True), ("vpn_off", False)):
            self.vpn.addItem(T[key], value)
        self.chart = SpeedChart()
        self.head = QLabel()
        self.table = HistoryWindow._table(T["stat_cols"], stretch=0)
        copy, save = QPushButton(T["copyreport"]), QPushButton(T["save_csv"])
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.text()))
        save.clicked.connect(self.save)
        top = QHBoxLayout()
        top.addWidget(self.period)
        top.addWidget(self.vpn)
        top.addStretch()
        for button in (copy, save):
            button.setAutoDefault(False)
            top.addWidget(button)
        box = QVBoxLayout(self)
        box.addLayout(top)
        self.table.setFixedHeight(8 * self.table.verticalHeader().defaultSectionSize() + 4)      # all rows
        box.addWidget(self.chart, 1)
        box.addWidget(self.head)
        box.addWidget(self.table)
        self.period.currentIndexChanged.connect(self.fill)
        self.vpn.currentIndexChanged.connect(self.fill)
        self.fill()

    def fill(self):
        self.entries = stats.select(self.speeds.data, self.period.currentData(), self.vpn.currentData())
        self.chart.show_entries(self.entries, self.expected)

        def mbps(v):
            return "—" if v is None else speed.human_mbps(v)

        def ms(v):
            return "—" if v is None else f"{v:.0f} ms"

        self.rows = [[T[key], str(s["n"]), mbps(s["down"]), mbps(s["low"]), mbps(s["high"]), mbps(s["up"]),
                      ms(s["ping"]), ms(s["loaded"])] for key, s in stats.groups(self.entries)]
        HistoryWindow._rows(self.table, self.rows)
        slow = stats.slow_count(self.entries, self.expected)
        self.head.setText(T["slow_tests"].format(n=len(self.entries), slow=slow) if self.entries else "")

    def text(self) -> str:
        names = T["stat_cols"].split("|")
        lines = [f"SysNet Monitoring — {T['speedreport'].rstrip('…')} ({self.period.currentText()}, "
                 f"{self.vpn.currentText()}), {T['mbps']}", self.head.text(), ""]
        for row in self.rows:
            lines.append(f"{row[0]}: " + ", ".join(f"{n} {v}" for n, v in zip(names[1:], row[1:])))
        return "\n".join(lines)

    def save(self):
        path, _ = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(Path.home() / "sysnet-speed.csv"), "CSV (*.csv)")
        if path:
            try:
                Path(path).write_text(stats.to_csv(self.entries), encoding="utf-8")
            except OSError as e:
                QMessageBox.warning(self, "SysNet Monitoring", str(e))


class HistoryWindow(QDialog):
    cleared = Signal()

    def __init__(self, history: store.History, speeds: store.SpeedLog, expected: int = 0):
        super().__init__()
        self.history, self.speeds = history, speeds
        self.setWindowTitle("SysNet Monitoring — " + T["history"].rstrip("…"))
        self.resize(840, 620)
        self.summary = QLabel()
        self.speed_table = self._table(T["speed_cols"], stretch=5)
        self.ip_table = self._table(T["ip_cols"], stretch=3)
        page = QWidget()
        inner = QVBoxLayout(page)
        inner.addWidget(self.summary)
        inner.addWidget(self.speed_table)
        self.tabs = QTabWidget()
        self.speed_report = SpeedReport(speeds, expected)
        self.tabs.addTab(self.speed_report, T["speedreport"].rstrip("…"))
        self.tabs.addTab(page, T["tab_speed"])
        self.tabs.addTab(self.ip_table, T["tab_ip"])
        clear, close = QPushButton(T["clear"]), QPushButton(T["close"])
        clear.clicked.connect(self.clear)
        close.clicked.connect(self.close)
        for button in (clear, close):
            button.setAutoDefault(False)
        row = QHBoxLayout()
        row.addWidget(clear)
        row.addStretch()
        row.addWidget(close)
        box = QVBoxLayout(self)
        box.addWidget(self.tabs)
        box.addLayout(row)
        clear.hide()                 # the report itself has nothing to delete
        self.tabs.currentChanged.connect(lambda i: clear.setVisible(i > 0))
        self.fill()

    @staticmethod
    def _table(columns: str, stretch: int) -> QTableWidget:
        names = columns.split("|")
        t = QTableWidget(0, len(names))
        t.setHorizontalHeaderLabels(names)
        t.setAlternatingRowColors(True)
        t.setShowGrid(False)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.verticalHeader().hide()
        t.setIconSize(QSize(18, 14))
        head = t.horizontalHeader()
        head.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        head.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        head.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        return t

    @staticmethod
    def still(table: QTableWidget):
        """Column widths are measured once, when everything is in. Otherwise every single flag and colour measures all rows again, and a thousand of them stop the window for a minute."""
        if table.property("still"):
            return
        head = table.horizontalHeader()
        modes = [head.sectionResizeMode(x) for x in range(table.columnCount())]

        def done():
            for x, mode in enumerate(modes):
                head.setSectionResizeMode(x, mode)
            table.setUpdatesEnabled(True)
            table.setProperty("still", False)

        table.setProperty("still", True)
        table.setUpdatesEnabled(False)
        head.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        QTimer.singleShot(0, table, done)

    @staticmethod
    def _rows(table: QTableWidget, rows: list[list[str]]):
        HistoryWindow.still(table)
        table.setRowCount(len(rows))
        for y, row in enumerate(rows):
            for x, text in enumerate(row):
                table.setItem(y, x, QTableWidgetItem(text))

    def fill(self):
        def when(e):
            return datetime.fromisoformat(e["time"]).strftime("%d.%m.%Y %H:%M")

        def ms(v):
            return "—" if v is None else f"{v:.0f} ms"

        def tick(e):
            return "✓" if e.get("vpn") else ""

        def mbps(v):
            return f"{speed.human_mbps(v)} {T['mbps']}"

        self._rows(self.speed_table, [
            [when(e), "↓ " + mbps(e["down"]), "↑ " + mbps(e["up"]), ms(e.get("ping")),
             ms(e.get("loaded")), e.get("isp", ""), tick(e), "✓" if e.get("auto") else ""] for e in reversed(self.speeds.data)])
        self._rows(self.ip_table, [
            [when(e), e["ip"], ", ".join(x for x in (e.get("country"), e.get("city")) if x),
             e.get("isp", ""), tick(e)] for e in reversed(self.history.data)])
        self.speed_report.fill()
        n, down, up = self.speeds.average()
        self.summary.setText(f"{T['average'].format(n=n)}:  ↓ {mbps(down)}   ↑ {mbps(up)}" if n else T["empty"])

    def clear(self):
        (self.speeds if self.tabs.currentIndex() < 2 else self.history).clear()
        self.cleared.emit()
        self.fill()


def report_facts(entry: dict, r: advice.Report, expected: int) -> list[tuple[str, str]]:
    def mbps(v):
        return f"{speed.human_mbps(v)} {T['mbps']}"

    def line(value, usual, contract=0):
        extra = [f"{T['usual']}: {mbps(usual)}"] if usual else []
        extra += [f"{T['contract']}: {mbps(contract)}"] if contract else []
        return mbps(value) + (f"   ({', '.join(extra)})" if extra else "")

    rows = [(T["down"], line(entry["down"], r.usual_down, expected)), (T["up"], line(entry["up"], r.usual_up))]
    for key, name in (("ping", "Ping"), ("loaded", T["under_load"])):
        if entry.get(key) is not None:
            rows.append((name, f"{entry[key]:.0f} ms"))
    if entry.get("loss"):
        rows.append((T["loss"], T.percent(entry["loss"])))
    link = entry.get("link") or {}
    if link:
        parts = ["Wi-Fi" if link["kind"] == "wifi" else T["cable"]]
        if link.get("ghz"):
            parts.append(f"{link['ghz']} GHz")
        if link.get("signal"):
            parts.append(link["signal"])
        if link.get("mbps"):
            parts.append(mbps(link["mbps"]))
        if link.get("powersave"):
            parts.append(T["ps_on"])
        rows.append((T["lan"], " · ".join(parts)))
    rows.append(("ISP", (entry.get("isp") or "—") + (" · VPN" if entry.get("vpn") else "")))
    return rows


class ReportWindow(QDialog):
    def __init__(self, panel: Panel):
        super().__init__()
        entry, r = panel.speeds.last, panel.report
        self.setWindowTitle("SysNet Monitoring — " + T["report"].rstrip("…"))
        self.setMinimumWidth(540)
        title = T["good_title" if not r.problems else "slow_title" if r.slow else "problem_title"]
        when = datetime.fromisoformat(entry["time"]).strftime("%d.%m.%Y %H:%M")
        rows = report_facts(entry, r, panel.cfg.value("expected", 0, int))
        lines, plain = [], [f"SysNet Monitoring — {title}", when, ""]
        color = (WARN if r.problems else GOOD).name()
        lines.append(f'<p style="font-size:17px; font-weight:600; color:{color}">{title}</p><p>{when}</p><table>')
        for name, value in rows:
            lines.append(f'<tr><td style="padding:2px 18px 2px 0">{html.escape(name)}</td>'
                         f'<td style="color:#eef2f7">{html.escape(value)}</td></tr>')
            plain.append(f"{name}: {value}")
        lines.append("</table>")
        if r.problems:
            lines.append(f'<p style="font-weight:600; color:#eef2f7">{T["found"]}</p><ul>')
            lines += [f"<li>{T[k]}</li>" for k in r.problems]
            lines.append(f'</ul><p style="font-weight:600; color:#eef2f7">{T["try"]}</p><ol>')
            plain += ["", T["found"] + ":"] + [f"- {T[k]}" for k in r.problems] + ["", T["try"] + ":"]
            for i, k in enumerate(r.tips, 1):
                lines.append(f'<li style="margin-bottom:5px">{T[k]}</li>')
                plain.append(f"{i}. {T[k]}")
            lines.append("</ol>")
        self.text = "\n".join(plain)
        label = QLabel("".join(lines))
        label.setTextFormat(Qt.TextFormat.RichText)
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        copy, again, close = QPushButton(T["copyreport"]), QPushButton(T["again"]), QPushButton(T["close"])
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.text))
        again.clicked.connect(lambda: panel.start_speed_test())
        close.clicked.connect(self.close)
        row = QHBoxLayout()
        row.addWidget(copy)
        faster = QPushButton(T["o_menu"])
        faster.clicked.connect(lambda: panel.show_boost())
        row.addWidget(faster)
        row.addStretch()
        row.addWidget(again)
        row.addWidget(close)
        box = QVBoxLayout(self)
        box.addWidget(label)
        box.addStretch()
        box.addLayout(row)


def speed_test_in_terminal() -> int:
    """sysnet --speed-test"""
    try:
        r = speed.run_test(threading.Event())
    except (speed.Failed, net.RateLimited) as e:
        print(f"Speed test failed: {e or 'server busy'}", file=sys.stderr)
        return 1
    print(f"Download: {r['down']} Mbps\nUpload: {r['up']} Mbps\n"
          f"Ping: {r['ping']} ms\nPing under load: {r['loaded']} ms")
    return 0


def private(path: Path, mode=0o700):
    """For this user only: the folder tells which sites and programs somebody uses."""
    try:
        if mode == 0o700:
            path.mkdir(parents=True, exist_ok=True)
        elif not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch(mode)
        os.chmod(path, mode)
    except OSError as e:
        print(f"SysNet: {path}: {e}", file=sys.stderr)


def record_errors(path: Path, most=200_000):
    """An error in one place must not end the program, but it should be possible to look it up."""
    def write(kind, error, trace, *_):
        text = "".join(traceback.format_exception(kind, error, trace))
        if sys.stderr:
            sys.stderr.write(text)
        try:
            old = path.read_text(encoding="utf-8", errors="replace")[-most:] if path.exists() else ""
            if text in old:                       # the same one again and again says nothing new
                return
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                f.write(f"{old}{datetime.now():%Y-%m-%d %H:%M:%S}  SysNet {__version__}\n{text}\n")
        except OSError:
            pass
    sys.excepthook = write
    threading.excepthook = lambda a: write(a.exc_type, a.exc_value, a.exc_traceback)


def main() -> int:
    if "--speed-test" in sys.argv:
        return speed_test_in_terminal()
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    app.setApplicationName("SysNet Monitoring")
    app.setDesktopFileName("sysnet")
    app.setWindowIcon(QIcon(str(HERE / "icon.png")))
    app.setQuitOnLastWindowClosed(False)
    folder = Path(QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.GenericDataLocation)) / "sysnet-data"
    private(folder)
    record_errors(folder / "errors.log")
    lock = QLockFile(str(folder / "running.lock"))        # not in the common /tmp, where anybody could put one in the way
    if not lock.tryLock(100):
        # An older copy may still run after an update; do not fail silently.
        print("SysNet is already running. Quit it first (right-click, Quit).", file=sys.stderr)
        return 0
    cfg = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, "sysnet", "sysnet")
    private(Path(cfg.fileName()), 0o600)
    watcher, meter, tester, systemwatch = Watcher(), Meter(), SpeedTest(), SystemWatch()
    places = {name: QStandardPaths.writableLocation(getattr(QStandardPaths.StandardLocation, name + "Location")) for name in ("Download", "Desktop")}
    guard = shield.Shield(folder, places["Download"] if os.path.isdir(places["Download"]) and os.path.realpath(places["Download"]) != os.path.realpath(Path.home()) else "", shield.usual_spots(places["Desktop"]))
    panel = Panel(cfg, folder, watcher, meter, tester, systemwatch, guard)
    panel.show()
    if sys.platform == "win32" and QSystemTrayIcon.isSystemTrayAvailable():
        tray_menu = QMenu()          # Windows shows notifications through a tray icon
        tray_menu.aboutToShow.connect(lambda: panel.build_menu(tray_menu))
        panel.build_menu(tray_menu)
        panel.tray = QSystemTrayIcon(app.windowIcon(), app)
        panel.tray.setToolTip("SysNet Monitoring")
        panel.tray.setContextMenu(tray_menu)
        panel.tray.messageClicked.connect(panel.tray_clicked)
        panel.tray.show()
    watcher.start()
    meter.start()
    systemwatch.start()
    app.aboutToQuit.connect(systemwatch.stop)
    QTimer.singleShot(5000, panel.care)
    app.aboutToQuit.connect(watcher.stop)
    app.aboutToQuit.connect(meter.stop)
    app.aboutToQuit.connect(tester.stop)
    app.aboutToQuit.connect(panel.usage.save)
    app.aboutToQuit.connect(panel.traffic_log.save)
    app.aboutToQuit.connect(lambda: panel.flow_log.save() if panel.keep else None)
    app.aboutToQuit.connect(panel.save_records)
    panel.protector = ShieldWatch(panel.shield)
    panel.protector.news.connect(panel.protect)
    panel.protector.start()
    app.aboutToQuit.connect(panel.protector.stop)
    app.aboutToQuit.connect(panel.plans.cancel.set)
    if "--smoke-test" not in sys.argv:
        panel.lay_traps()
    guard = GuardWatch(panel.watch, panel.disk_log)
    guard.found.connect(panel.set_found)
    guard.start()
    app.aboutToQuit.connect(guard.stop)
    signs = IocWatch(panel.watchman, panel.rhythms)
    signs.signs.connect(panel.set_signs)
    signs.start()
    app.aboutToQuit.connect(signs.stop)
    app.aboutToQuit.connect(panel.watch.save)
    app.aboutToQuit.connect(lambda: panel.battery_test.save_if(panel.keep))
    app.aboutToQuit.connect(lambda: panel.programs.save_if(panel.keep))
    if "--smoke-test" in sys.argv:
        panel.test_hours = 0
    elif Autostart.supported and not cfg.value("autostart_asked", False, bool):
        cfg.setValue("autostart_asked", True)     # on by default, once; the menu turns it off
        if len(launch_command()) == 1:            # not when run from the source folder
            Autostart.set(True)
    if "--smoke-test" not in sys.argv:
        QTimer.singleShot(1500, lambda: (panel.offer_view(), panel.offer_ai_more()))
    if "--smoke-test" in sys.argv:   # used by CI: start, run briefly, exit
        def finish():
            panel.countries.load()
            country = panel.countries.code("8.8.8.8")
            panel.flow_log.save()
            print(panel.details() + f"\nCountry table: {country or 'missing'}\nHistory: {panel.flow_log.count()[0]} connections")
            app.exit(0 if country and not flag_picture(country).isNull() else 1)
        QTimer.singleShot(8000, finish)
    for name in ("SIGTERM", "SIGHUP", "SIGINT"):             # logging out: save first
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: app.quit())
    code = app.exec()
    cfg.sync()
    return code


if __name__ == "__main__":
    sys.exit(main())

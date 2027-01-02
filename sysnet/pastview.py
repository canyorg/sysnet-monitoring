"""The pages of the connections window that look back: history, most contacted, regular contacts."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QIcon, QPainter
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QSplitter, QTableWidget, QVBoxLayout, QWidget)

from . import app as A
from . import beacon, block, conns, flowlog, net
from .flowlog import Entry
from .i18n import T
from .qsafe import QMessageBox, plain, popup

MOST, SHOWN = 1000, 500      # rows of the history and of the regular contacts on the screen
LOOK_BACK = 120_000          # connections that are searched for a rhythm
PERIODS = (("last_hour", 3600), ("last_day", 86400), ("last_week", 7 * 86400), ("last_month", 30 * 86400), ("all_time", 0))
LABEL = {"bad": A.WARN, "odd": A.MAYBE, "fine": A.GOOD}


def span(seconds: float) -> str:
    """42 s, 12 min, 3 h 20 min, 2 d 4 h"""
    s = round(seconds)
    if s < 90:
        return f"{s} {T['u_s']}"
    minutes = round(s / 60)
    if minutes < 90:
        return f"{minutes} {T['u_min']}"
    big, small, one, two = (minutes // 60, minutes % 60, "u_h", "u_min") if minutes < 2880 else (minutes // 1440, minutes % 1440 // 60, "u_d", "u_h")
    return f"{big} {T[one]}" + (f" {small} {T[two]}" if small else "")


def moment(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%d.%m.%Y %H:%M:%S")


class Strip(QWidget):
    """The last contacts as marks on a line, so that the eye sees the rhythm"""
    SHOWN = 60

    def __init__(self):
        super().__init__()
        self.times: list[float] = []
        self.color = A.DOWN
        self.setFixedHeight(54)

    def show_times(self, times: list[float], color: QColor):
        self.times, self.color = times[-self.SHOWN:], color
        self.update()

    def paintEvent(self, _):
        if len(self.times) < 2:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        first, last = self.times[0], self.times[-1]
        left, wide = 6.0, self.width() - 12.0
        p.setPen(A.EDGE)
        p.drawLine(int(left), 30, int(left + wide), 30)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self.color)
        for t in self.times:
            p.drawRoundedRect(QRectF(left + wide * (t - first) / max(1, last - first) - 1, 8, 2, 22), 1, 1)
        p.setPen(A.DIM)
        p.setFont(A.ui_font(10))
        box = QRectF(left, 34, wide, 16)
        p.drawText(box, Qt.AlignmentFlag.AlignLeft, moment(first))
        p.drawText(box, Qt.AlignmentFlag.AlignRight, moment(last))


class Mail(QObject):
    """Carries what a thread has read to the window"""
    ready = Signal(object)


class PastView:
    def __init__(self, panel: A.Panel, window: A.FlowsWindow):
        self.panel, self.window, self.page, self.slow = panel, window, -1, False
        self.entries: list[Entry] = []
        self.found: list[beacon.Rhythm] = []
        self.counted, self.busy, self.wanted = (0, 0, 0, 0), False, (-1, 0.0, "")
        self.mail = Mail()
        self.mail.ready.connect(self.arrived)
        self.busy_sign = A.timer(window, 250, once=True)         # shorter waits need no word
        self.busy_sign.timeout.connect(self.say_busy)
        self.bar = QWidget()
        self.period, self.search = QComboBox(), QLineEdit()
        for key, seconds in PERIODS:
            self.period.addItem(T[key], seconds)
        self.period.setCurrentIndex(1)
        self.search.setPlaceholderText(T["past_search"])
        self.search.setClearButtonEnabled(True)
        self.save_button, self.clear_button = QPushButton(T["save_json"]), QPushButton(T["past_delete"])
        self.save_button.clicked.connect(self.save)
        self.clear_button.clicked.connect(self.clear)
        row = QHBoxLayout(self.bar)
        row.setContentsMargins(0, 0, 0, 0)
        for b in (self.save_button, self.clear_button):
            b.setAutoDefault(False)
        row.addWidget(self.period)
        row.addWidget(self.search, 1)
        row.addWidget(self.save_button)
        row.addWidget(self.clear_button)
        self.pages = [self._history(), self._top(), self._regular()]
        self.period.currentIndexChanged.connect(self.fill)
        self._typing = A.timer(window, 300, once=True)
        self._typing.timeout.connect(self.fill)
        self.search.textChanged.connect(lambda: self._typing.start())
        self._tick = A.timer(window, 15_000)
        self._tick.timeout.connect(self.refresh)

    # -- pages

    def _page(self, *parts, note: str) -> tuple[QWidget, QLabel]:
        page, head, foot = QWidget(), QLabel(), QLabel(note)
        head.setWordWrap(True)
        foot.setWordWrap(True)
        box = QVBoxLayout(page)
        box.addWidget(head)
        for part in parts:
            box.addWidget(part, 0 if isinstance(part, (QLabel, Strip)) else 1)
        box.addWidget(foot)
        return page, head

    def _table(self, columns: str, stretch: int, menu) -> QTableWidget:
        table = A.HistoryWindow._table(T[columns], stretch)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

        def opened(pos):
            y = table.rowAt(pos.y())
            flow = menu(table, y) if y >= 0 else None
            if flow:
                self._tick.stop()
                popup(self.menu_for(flow), table.viewport().mapToGlobal(pos))
                self._tick.start()
        table.customContextMenuRequested.connect(opened)
        return table

    def menu_for(self, flow: conns.Flow):
        if block.supported():
            return self.window.build_menu(flow.ip, flow)
        m = A.QMenu(self.window)
        m.addAction(T["what"]).triggered.connect(lambda: self.panel.show_details(flow))
        m.addAction(T["copy"]).triggered.connect(lambda: self.panel.copy(flow.ip))
        return m

    def _history(self) -> QWidget:
        self.table = self._table("past_cols", 3, lambda t, y: flow_of(self.entries[y]))
        self.table.cellDoubleClicked.connect(lambda y, _: self.panel.show_details(flow_of(self.entries[y])))
        note = T["past_note"] + ("" if self.panel.full_view() or not block.supported() else " " + T["past_short"])
        page, self.head = self._page(self.table, note=note)
        return page

    def _top(self) -> QWidget:
        def flow(table, y):
            ip = table.item(y, 0).data(Qt.ItemDataRole.UserRole)[1]
            return conns.Flow("", "TCP", ip, 443)
        self.sites, self.ips = self._table("top_site_cols", 0, flow), self._table("top_ip_cols", 1, flow)
        both = QSplitter(Qt.Orientation.Horizontal)
        for name, table in (("top_sites", self.sites), ("top_ips", self.ips)):
            table.cellDoubleClicked.connect(lambda y, _, t=table: self.show_history_of(t.item(y, 0).data(Qt.ItemDataRole.UserRole)[0]))
            table.horizontalHeader().setSortIndicatorShown(True)
            side, box = QWidget(), QVBoxLayout()
            box.setContentsMargins(0, 0, 0, 0)
            box.addWidget(QLabel(f"<b>{T[name]}</b>"))
            box.addWidget(table)
            side.setLayout(box)
            both.addWidget(side)
        both.setSizes([420, 600])
        page, self.top_head = self._page(both, note=T["top_note"])
        return page

    def _regular(self) -> QWidget:
        self.beacons = self._table("beacon_cols", 2, lambda t, y: flow_of(self.found[y].entry))
        self.beacons.cellDoubleClicked.connect(lambda y, _: self.panel.show_details(flow_of(self.found[y].entry)))
        self.beacons.itemSelectionChanged.connect(self.show_rhythm)
        self.why, self.strip = QLabel(), Strip()
        self.why.setWordWrap(True)
        self.why.setMinimumHeight(56)
        self.why.setAlignment(Qt.AlignmentFlag.AlignTop)
        page, self.beacon_head = self._page(self.beacons, self.strip, self.why, note=T["beacon_note"])
        return page

    # -- filling

    def show_page(self, i: int):
        self.page = i
        self.bar.setVisible(i >= 0)
        if i >= 0:
            self._tick.start()
            self.panel.name_traffic()
            self.fill()
        else:
            self._tick.stop()

    def stop(self):
        self._tick.stop()
        self._typing.stop()
        self.busy_sign.stop()

    def refresh(self):
        """Only while nobody reads further down or has chosen a row"""
        if self.slow or self.busy:
            return
        table = (self.table, self.sites, self.beacons)[self.page]
        if table.verticalScrollBar().value() == 0 and not table.selectionModel().hasSelection():
            self.fill()

    def since(self) -> float:
        seconds = self.period.currentData()
        return time.time() - seconds if seconds else 0.0

    def text(self) -> str:
        return self.search.text().strip()

    def fill(self):
        """Reads on a thread of its own, because months of history take seconds. Meanwhile the window stays alive, and only the last question counts."""
        if self.page < 0:
            return
        self.wanted = (self.page, self.since(), self.text())
        if self.busy:
            return
        self.busy, question = True, self.wanted
        self.busy_sign.start()
        begin = time.monotonic()

        def run():
            try:
                if self.panel.keep:
                    self.panel.flow_log.save()
                page, since, text = question
                answer = ((self.read_history, self.read_top, self.read_regular)[page](since, text), self.panel.flow_log.count(since, text))
            except Exception as e:                     # the window must not wait for ever
                print(f"SysNet: {type(e).__name__}: {e}")
                answer = None
            try:
                self.mail.ready.emit((question, answer, time.monotonic() - begin))
            except RuntimeError:                       # the window was closed meanwhile
                pass
        threading.Thread(target=run, daemon=True).start()

    def arrived(self, result):
        question, answer, took = result
        self.busy, self.slow = False, took > 1         # months of history: not again and again by itself
        self.busy_sign.stop()
        if question[0] != self.wanted[0] or question[2] != self.wanted[2] or abs(question[1] - self.wanted[1]) > 60:
            self.fill()                                # something else was asked meanwhile
        elif answer and self.page == question[0]:
            self.counted = answer[1]
            (self.fill_history, self.fill_top, self.fill_regular)[self.page](answer[0])

    def say_busy(self):
        (self.head, self.top_head, self.beacon_head)[max(0, self.page)].setText(T["wait"])

    def read_history(self, since: float, text: str) -> list[Entry]:
        return self.panel.flow_log.entries(since, text, MOST)

    def read_top(self, since: float, text: str) -> dict[str, list[dict]]:
        return {by: self.panel.flow_log.top(by, since, text) for by in ("site", "ip")}

    def read_regular(self, since: float, text: str) -> list[beacon.Rhythm]:
        return self.analyse(self.panel.flow_log.entries(since, text, LOOK_BACK))

    def empty(self) -> str:
        return T["past_empty"] if self.panel.keep else T["traffic_off"]

    def site_word(self, site: str) -> str:
        return T["behind"].format(owner=site) if site in conns.HOSTS else site or "—"

    def app_word(self, e: Entry) -> str:
        return self.panel.app_name(flow_of(e)) + (" ?" if e.guess else "") if e.app or e.way == "tunnel" else T["nameless"]

    def country(self, ip: str) -> str:
        return self.panel.countries.name(self.panel.countries.code(ip), T.lang) or "—"

    def totals(self, more="") -> str:
        n, down, up, first = self.counted
        return T["past_head"].format(n=f"{n:n}", down=net.human_size(down), up=net.human_size(up), day=moment(first)) + more if n else self.empty()

    def flags(self, table: QTableWidget, column: int, ips: list[str]):
        for y, ip in enumerate(ips):
            flag = A.flag_picture(self.panel.countries.code(ip))
            if not flag.isNull():
                table.item(y, column).setIcon(QIcon(flag))

    def fill_history(self, entries: list[Entry]):
        self.entries = entries
        rows = []
        for e in self.entries:
            port = f"{e.port} · {e.proto}"
            site = self.site_word(e.site) if e.way != "lan" else T["way_lan"]
            size = [net.human_size(v) if v is not None else "—" for v in (e.down, e.up)]
            rows.append([("" if e.sure else "< ") + moment(e.start), T["past_brief"] + (f" × {e.n}" if e.n > 1 else "") if e.brief else span(e.seconds),
                         self.app_word(e), site, e.ip, self.country(e.ip), port, *size])
        A.HistoryWindow._rows(self.table, rows)
        self.flags(self.table, 5, [e.ip for e in self.entries])
        for y, e in enumerate(self.entries):
            self.table.item(y, 7).setForeground(A.DOWN)
            self.table.item(y, 8).setForeground(A.UP)
            if e.exe:
                self.table.item(y, 2).setToolTip(plain(e.exe))
            if e.way == "bypass":
                self.table.item(y, 3).setForeground(A.MAYBE)
                self.table.item(y, 3).setToolTip(T["way_bypass"])
        self.head.setText(self.totals("\n" + T["past_part"].format(n=MOST) if len(rows) == MOST else ""))

    def fill_top(self, found: dict[str, list[dict]]):
        for by, table in (("site", self.sites), ("ip", self.ips)):
            rows = found[by]
            header = table.horizontalHeader()
            column, way = header.sortIndicatorSection(), header.sortIndicatorOrder()
            table.setSortingEnabled(False)
            texts = []
            for r in rows:
                last = datetime.fromtimestamp(r["last"]).strftime("%d.%m. %H:%M")
                ends = [f"{r['count']:n}", net.human_size(r["down"] + r["up"]), last]
                texts.append([self.site_word(r["key"]), *ends] if by == "site" else [r["ip"], self.site_word(r["site"]), self.country(r["ip"]), *ends])
            A.HistoryWindow._rows(table, texts)
            first = 1 if by == "site" else 3
            for y, r in enumerate(rows):
                for x, value in enumerate((r["count"], r["down"] + r["up"], r["last"]), first):
                    table.setItem(y, x, A.NumberItem(texts[y][x], value))
                table.item(y, 0).setData(Qt.ItemDataRole.UserRole, (r["key"], r["ip"]))
                table.item(y, 0).setToolTip(plain("\n".join([", ".join(r["apps"]) or T["nameless"], f"↓ {net.human_size(r['down'])}   ↑ {net.human_size(r['up'])}"])))
            if by == "ip":
                self.flags(table, 2, [r["ip"] for r in rows])
            table.setSortingEnabled(True)
            table.sortByColumn(*(column, way) if 0 < column < len(texts[0] if texts else ()) else (first, Qt.SortOrder.DescendingOrder))
        self.top_head.setText(self.totals())

    def show_history_of(self, target: str):
        self.search.setText(target)
        self._typing.stop()
        self.window.tabs.setCurrentIndex(1)

    def analyse(self, entries: list[Entry]) -> list[beacon.Rhythm]:
        return judged(self.panel, entries)

    def fill_regular(self, found: list[beacon.Rhythm]):
        self.found, every = found[:SHOWN], found
        rows = [["● " + T["b_" + r.verdict], self.app_word(r.entry), self.site_word(r.entry.site), r.entry.ip + (f"  +{len(r.ips) - 1}" if len(r.ips) > 1 else ""),
                 f"{r.port} · {r.proto}", span(r.interval), T.percent(round(100 * r.steady)), f"{len(r.times):n}", T["b_open" if r.open else "b_fresh"]] for r in self.found]
        A.HistoryWindow._rows(self.beacons, rows)
        for y, r in enumerate(self.found):
            self.beacons.item(y, 0).setForeground(LABEL[r.verdict])
        bad, n = sum(r.verdict == beacon.BAD for r in every), self.counted[0]
        self.beacon_head.setText(T["beacon_head"].format(n=len(every), bad=bad) if rows else T["beacon_none"] if n else self.empty())
        self.show_rhythm()

    def show_rhythm(self):
        chosen = self.beacons.selectionModel().selectedRows()
        r = self.found[chosen[0].row()] if chosen and chosen[0].row() < len(self.found) else self.found[0] if self.found else None
        self.strip.setVisible(bool(r))
        self.why.setVisible(bool(r))
        if not r:
            return
        self.strip.show_times(r.times, LABEL[r.verdict])
        words = [T["beacon_every"].format(interval=span(r.interval), spread=span(r.spread), n=f"{len(r.times):n}", first=moment(r.times[0]), last=moment(r.times[-1])),
                 " ".join(T[w] for w in r.why)]
        if r.verdict != beacon.FINE:
            words.append(T["b_todo"])
        self.why.setText(plain("\n".join([f"{self.app_word(r.entry)} → " + (f"{self.site_word(r.entry.site)} ({r.entry.ip}:{r.port})" if r.entry.site else f"{r.entry.ip}:{r.port}"), *words])))

    # -- file

    def report(self) -> dict:
        """Everything of the chosen period and search as plain data"""
        log, since, text = self.panel.flow_log, self.since(), self.text()
        entries = log.entries(since, text, 0)
        code = self.panel.countries.code

        def name(site):
            return None if not site else f"unknown ({site})" if site in conns.HOSTS else site

        def top(by):
            return [{**({"site": name(r["site"])} if by == "site" else {"ip": r["ip"], "site": name(r["site"]), "country": code(r["ip"]) or None}),
                     "connections": r["count"], "bytes_down": r["down"], "bytes_up": r["up"], "first": flowlog.when(r["first"]), "last": flowlog.when(r["last"]),
                     "apps": r["apps"]} for r in log.top(by, since, text) if by == "ip" or r["site"]]
        return {"tool": "SysNet Monitoring", "exported": flowlog.when(time.time()), "from": flowlog.when(since) if since else None, "search": text or None,
                "connections": [flowlog.as_record(e, name(e.site) or "", code(e.ip)) for e in reversed(entries)],
                "top_sites": top("site"), "top_ips": top("ip"),
                "regular_contacts": [{
                    "assessment": {"bad": "suspicious", "odd": "have a look", "fine": "probably normal"}[r.verdict], "reasons": [T.english(w) for w in r.why],
                    "app": r.entry.app or None, "program": r.entry.exe or None, "site": name(r.entry.site), "ips": sorted(r.ips), "port": r.port, "protocol": r.proto,
                    "kind": "signal in an open connection" if r.open else "new connection", "interval_seconds": round(r.interval, 1),
                    "spread_seconds": round(r.spread, 1), "steady_share": round(r.steady, 2), "times": [flowlog.when(t) for t in r.times]} for r in self.analyse(entries)]}

    def save(self):
        start = Path.home() / f"sysnet-connections-{datetime.now():%Y-%m-%d}.json"
        path, _ = QFileDialog.getSaveFileName(self.window, "SysNet Monitoring", str(start), "JSON (*.json)")
        if not path:
            return
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            if self.panel.keep:
                self.panel.flow_log.save()
            data = self.report()
            Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            note, icon = T["json_done"].format(n=len(data["connections"]), path=path), QMessageBox.Icon.Information
        except OSError as e:
            note, icon = str(e), QMessageBox.Icon.Warning
        finally:
            QGuiApplication.restoreOverrideCursor()
        QMessageBox(icon, "SysNet Monitoring", note, QMessageBox.StandardButton.Ok, self.window).exec()

    def clear(self):
        if QMessageBox.question(self.window, "SysNet Monitoring", T["past_clear"]) == QMessageBox.StandardButton.Yes:
            self.panel.flow_log.clear()
            self.fill()


def judged(panel: A.Panel, entries: list[Entry]) -> list[beacon.Rhythm]:
    """Regular contacts, and how suspicious each one is"""
    packages = {e["exe"]: e["package"] for e in panel.programs.entries() if e.get("exe") and "package" in e}
    out = []
    for r in beacon.find(entries):
        value = panel.rate(flow_of(r.entry))[0]
        known = bool(r.entry.site) and r.entry.site not in conns.HOSTS
        out.append(beacon.judge(r, value, packages.get(r.entry.exe), known))
    return sorted(out, key=beacon.order)


def flow_of(e: Entry) -> conns.Flow:
    return conns.Flow(e.app, e.proto, e.ip, e.port, None, None, exe=e.exe, unit=e.unit, beside=e.way)

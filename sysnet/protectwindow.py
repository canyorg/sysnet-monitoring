"""Window "Virus protection": downloads in the closed room, scans, quarantine, and what the protection may do"""
from __future__ import annotations

import html
import os
import threading
import time

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QScrollArea, QSplitter, QTableWidget, QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from . import app as A
from . import block, engines, shield, vault
from . import box as crate
from .alarmwindow import when
from .i18n import T, TEXTS
from .machinepages import Background, heading
from .powerpage import button
from .probe import WIN
from .qsafe import QMessageBox, plain
from .scan import BAD, ODD

GREEN, YELLOW, RED, GREY = A.GOOD, A.MAYBE, A.WARN, A.DIM
VERDICT = {BAD: RED, ODD: YELLOW}
AGES = (0, 30, 90, 365)


def state_of(r: dict) -> tuple[str, object]:
    """What a file's row says, and its colour"""
    s = r["state"]
    if s == shield.CHECKING:
        return T["p_step_" + (r.get("step") or "wait")], YELLOW
    if s == shield.ASKING:
        return T["p_ask_bad" if r["verdict"] == BAD else "p_ask"], RED if r["verdict"] == BAD else YELLOW
    return T["p_" + s], {shield.RELEASED: GREEN, shield.LOCKED: RED, shield.LEFT: GREEN}.get(s, GREY)


def sign_text(key: str, detail: str) -> str:
    name = T["s_" + key] if "s_" + key in TEXTS else T[key] if key.startswith("x_") and key in TEXTS else key
    return f"{name}: {detail}" if detail else name


def opinion(r: dict) -> str:
    vt = r.get("vt") or ""
    return "" if not vt else T["vt_" + vt] if "vt_" + vt in TEXTS else vt


def tell_box(b: dict) -> str:
    """What the program did in the box"""
    if b["error"]:
        return f"<p style='color:{YELLOW.name()}'>{html.escape(T['x_e_' + b['error']])}</p>"
    rows = []
    for key, detail in b["lines"]:
        color = RED if key in crate.WORST and b["score"] >= crate.DOUBT else YELLOW if crate.POINTS.get(key, 0) >= 10 else A.TEXT
        text = T["x_" + key] if "x_" + key in TEXTS else key
        rows.append(f"<li><span style='color:{color.name()}'>{html.escape(text)}</span>{': ' + html.escape(detail) if detail else ''}</li>")
    calm = "" if any(crate.POINTS.get(k, 0) >= 10 for k, _ in b["lines"]) else f"<p style='color:{GREY.name()}'>{html.escape(T['x_calm'])}</p>"
    lasted = T["x_timed" if b["timed"] else "x_time"].format(n=f"{b['seconds']:.0f}" if b["seconds"] >= 1 else "<1")
    return f"<p style='font-weight:600; color:{A.TEXT.name()}'>{html.escape(T['x_head'])}</p><p>{html.escape(lasted)}</p><ul>{''.join(rows)}</ul>{calm}"


def describe(r: dict, boxing=False) -> str:
    def row(name, value):
        return f"<tr><td style='color:{GREY.name()}; padding-right:16px'>{html.escape(name)}</td><td>{html.escape(value)}</td></tr>" if value else ""
    text, color = state_of(r)
    out = [f"<p style='font-size:15px; font-weight:600; color:{A.TEXT.name()}'>{html.escape(r['name'])}</p>", f"<p style='color:{color.name()}'>{html.escape(text)}</p>"]
    if r["why"]:
        if other := [w for w in r["why"] if not (r.get("box") and w[0].startswith("x_"))]:      # those stand below, with everything else from the sandbox
            out.append("<ul>" + "".join(f"<li>{html.escape(sign_text(*w))}</li>" for w in other) + "</ul>")
    elif r["state"] != shield.CHECKING:
        out.append(f"<p>{html.escape(T['p_nothing'])}</p>")
    if boxing:
        out.append(f"<p style='color:{YELLOW.name()}'>{html.escape(T['x_running'].format(n=crate.SECONDS))}</p>")
    elif r.get("box"):
        out.append(tell_box(r["box"]))
    engine = r.get("engine", "")
    out.append("<table cellspacing='3'>" + row(T["p_engine"], T["p_clean"] if engine == "clean" else engine or T["p_no_engine"]) + row("VirusTotal", opinion(r) + (f" · {T['p_sent']}" if r.get("sent") else "")) +
               row(T["p_kind"], r["form"]) + row(T["p_size"], amount(r["size"])) + row(T["p_place"], r["home"]) + row("SHA-256", r["sha256"]) + "</table>")
    if r.get("error") and "v_" + r["error"] in TEXTS:
        out.append(f"<p style='color:{YELLOW.name()}'>{html.escape(T['v_' + r['error']])}</p>")
    return "".join(out)


def amount(n: float) -> str:
    return f"{n:.0f} B" if n < 1000 else f"{n / 1e3:.1f} KB" if n < 1e6 else f"{n / 1e6:.1f} MB" if n < 1e9 else f"{n / 1e9:.2f} GB"


def label(text="", color="", wrap=True) -> QLabel:
    out = QLabel(text)
    out.setWordWrap(wrap)
    out.setTextFormat(Qt.TextFormat.PlainText)
    if color:
        out.setStyleSheet(f"color: {color};")
    return out


def chosen(table: QTableWidget, items: list):
    rows = table.selectionModel().selectedRows()
    return items[rows[0].row()] if rows and rows[0].row() < len(items) else None


class FilePage(Background):
    """What was examined: downloads first, then everything else that was noticed"""

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items, self._rows = panel, [], None
        self.head, self.sub = label(), label("", "#c9d3e0")
        self.get = button(T["p_install"], panel.install_scanner)
        self.view = QComboBox()
        self.view.addItems(T["p_views"].split("|"))
        self.view.currentIndexChanged.connect(self.refresh)
        self.table = A.HistoryWindow._table(T["p_cols"], stretch=1)
        self.table.itemSelectionChanged.connect(self.explain)
        self.text = QTextBrowser()
        self.text.setOpenLinks(False)
        self.give, self.lock, self.again = button(T["p_give"], self.do_give), button(T["p_lock"], self.do_lock), button(T["p_again"], self.do_again)
        self.web, self.folder = button(T["p_web"], self.open_web), button(T["p_folder"], self.open_folder)
        self.box = button(T["x_try_win" if WIN else "x_try"], self.do_box)
        self.box.setVisible(not WIN or bool(crate.windows_sandbox()))
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.text)
        split.setSizes([300, 250])
        box, top, row, low = QVBoxLayout(self), QHBoxLayout(), QHBoxLayout(), QHBoxLayout()
        box.addWidget(label(T["p_note"]))
        top.addWidget(self.head, 1)
        top.addWidget(self.get)
        box.addLayout(top)
        box.addWidget(self.sub)
        row.addWidget(self.view)
        row.addStretch()
        box.addLayout(row)
        box.addWidget(split, 1)
        for w in (self.give, self.lock, self.again, self.box, self.web):
            low.addWidget(w)
        low.addStretch()
        low.addWidget(self.folder)
        box.addLayout(low)

    def refresh(self, *_):
        s, p = self.panel.shield, self.panel
        ready, waiting = s.engine.ready(), [r for r in s.cases.listed() if r["state"] == shield.ASKING]
        bad = any(r["verdict"] == BAD for r in waiting)
        on = s.options["downloads"] or s.options["active"]
        if waiting:
            text, color = T["p_head_ask"].format(n=len(waiting)), RED if bad else YELLOW
        elif not on:
            text, color = T["p_head_off"], GREY
        elif p.scanner_busy:
            text, color = p.scanner_note or T["p_installing"], YELLOW
        elif not ready:
            text, color = T["p_head_engine_win" if WIN else "p_head_engine_wait" if s.engine.tool else "p_head_engine"], YELLOW
        else:
            text, color = T["p_head_good"], GREEN
        self.head.setText(text)
        self.head.setStyleSheet(f"color: {color.name()}; font-size: 15px; font-weight: 600;")
        self.get.setVisible(not WIN and not s.engine.tool and not p.scanner_busy and block.supported())
        parts = [s.engine.name + (f" ({T['p_sigs'].format(when=when(s.engine.signatures()))})" if s.engine.signatures() else "") if ready else "", T["p_list"].format(n=len(s.known.names)) if s.known.names else "",
                 T["p_vt_on"] if p.vt_key else T["p_vt_off"], T["p_counts"].format(n=s.cases.counts.get("files", 0), bad=s.cases.counts.get("bad", 0))]
        self.sub.setText("  ·  ".join(x for x in parts if x) + (f"\n{p.scanner_note}" if p.scanner_note and not p.scanner_busy else ""))
        view = self.view.currentIndex()
        found = [r for r in s.cases.listed() if view == 0 or (view == 1 and r["source"] == "download") or (view == 2 and r["verdict"] in (BAD, ODD))][:500]
        found.sort(key=lambda r: r["state"] not in shield.HELD_STATES)
        rows = [[when(r["at"]), r["name"], "● " + state_of(r)[0], T["p_from_" + r["source"]], opinion(r)] for r in found]
        old = chosen(self.table, self.items)
        if rows != self._rows:
            self._rows, self.items = rows, found
            self.table.blockSignals(True)
            A.HistoryWindow._rows(self.table, rows)
            for y, r in enumerate(found):
                self.table.item(y, 2).setForeground(state_of(r)[1])
                self.table.item(y, 1).setToolTip(plain(r["home"]))
            self.table.blockSignals(False)
            ids = [r["id"] for r in found]
            if found:
                self.table.selectRow(ids.index(old["id"]) if old and old["id"] in ids else 0)
        self.items = found
        self.explain()

    def explain(self):
        r = chosen(self.table, self.items)
        place = self.text.verticalScrollBar().value()
        self.text.setHtml(describe(r, r["id"] in self.panel.shield.boxing) if r else "")
        self.text.verticalScrollBar().setValue(place)
        held = bool(r) and r["state"] in shield.HELD_STATES
        self.give.setEnabled(held)
        self.give.setText(T["p_give" if not r or r["place"] else "p_keep"])
        self.lock.setEnabled(bool(r) and r["state"] in (shield.ASKING, shield.RELEASED, shield.LEFT) and not (r["state"] != shield.ASKING and not os.path.isfile(r["home"])))
        self.again.setEnabled(bool(r) and r["state"] in (shield.ASKING, shield.RELEASED, shield.LEFT))
        self.web.setEnabled(bool(r) and bool(r["sha256"]))
        self.box.setEnabled(bool(r) and r["verdict"] != BAD and r["state"] in (shield.ASKING, shield.RELEASED, shield.LEFT) and not self.panel.shield.boxing and os.path.isfile(r["place"] or r["home"]))

    def do_give(self):
        r = chosen(self.table, self.items)
        if not r:
            return
        if r["verdict"] == BAD and QMessageBox.question(self, "SysNet Monitoring", T["p_give_ask"].format(name=r["name"])) != QMessageBox.StandardButton.Yes:
            return
        if not self.panel.shield.give(r["id"]):
            QMessageBox.warning(self, "SysNet Monitoring", T["v_rights"])
        self.panel.shield.cases.save_if()
        self.refresh()

    def do_lock(self):
        r = chosen(self.table, self.items)
        row = self.panel.shield.cases.get(r["id"]) if r else None
        if row and (error := self.panel.shield.lock_away(row)):
            QMessageBox.warning(self, "SysNet Monitoring", T["v_" + error] if "v_" + error in TEXTS else error)
        self.panel.shield.cases.save_if()
        self.refresh()

    def do_again(self):
        r = chosen(self.table, self.items)
        row = self.panel.shield.cases.get(r["id"]) if r else None
        if row and os.path.isfile(row["place"] or row["home"]):
            self.panel.shield.cases.put(row, state=shield.CHECKING, step="")
            self.panel.shield.queue(row)
        self.refresh()

    def do_box(self):
        r, guard = chosen(self.table, self.items), self.panel.shield
        if not r:
            return
        if WIN:
            if QMessageBox.question(self, "SysNet Monitoring", T["x_sandbox_ask"].format(name=r["name"])) == QMessageBox.StandardButton.Yes:
                crate.open_sandbox(r["place"] or r["home"], r["name"], guard.folder)
            return
        if not guard.options["box"] and QMessageBox.question(self, "SysNet Monitoring", T["x_ask"].format(name=r["name"])) != QMessageBox.StandardButton.Yes:
            return
        self.box.setEnabled(False)
        threading.Thread(target=guard.try_in_box, args=(r["id"],), daemon=True).start()

    def open_web(self):
        if r := chosen(self.table, self.items):
            QDesktopServices.openUrl(A.QUrl(f"https://www.virustotal.com/gui/file/{r['sha256']}"))

    def open_folder(self):
        QDesktopServices.openUrl(A.QUrl.fromLocalFile(self.panel.shield.downloads))


class ScanPage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel = panel
        self.quick, self.full, self.own = button(T["p_quick"], lambda: panel.start_scan("quick")), button(T["p_whole"], lambda: panel.start_scan("full")), button(T["p_own"], self.pick)
        self.one, self.halt = button(T["p_file"], self.pick_file), button(T["p_halt"], self.stop)
        self.head, self.now, self.last = label(), label("", "#c9d3e0"), label("", "#c9d3e0")
        self.now.setWordWrap(False)
        self.now.setMaximumWidth(880)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(10)
        self.bar.setStyleSheet("QProgressBar { background: #2a3242; border: none; border-radius: 5px; } QProgressBar::chunk { background: #38bdf8; border-radius: 5px; }")
        self.table = A.HistoryWindow._table(T["p_found_cols"], stretch=1)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(label(T["p_scan_note"]))
        for w in (self.quick, self.full, self.own, self.one, self.halt):
            row.addWidget(w)
        row.addStretch()
        box.addLayout(row)
        for w in (self.head, self.bar, self.now, self.last, heading("p_found")):
            box.addWidget(w)
        box.addWidget(self.table, 1)

    def pick(self):
        if path := QFileDialog.getExistingDirectory(self, T["p_own"], self.panel.shield.downloads):
            self.panel.start_scan("paths", [path])

    def pick_file(self):
        if path := QFileDialog.getOpenFileName(self, T["p_file"], self.panel.shield.downloads)[0]:
            self.panel.start_scan("paths", [path])

    def stop(self):
        if self.panel.shield.scan:
            self.panel.shield.scan.cancel.set()
        self.refresh()

    def refresh(self):
        s = self.panel.shield
        x, times = s.scan, s.cases.times
        running = bool(x and x.running)
        for w in (self.quick, self.full, self.own, self.one):
            w.setEnabled(not running)
        self.halt.setEnabled(running and not x.cancel.is_set())
        self.bar.setVisible(running)
        if running:
            self.head.setText(T["p_scan_" + x.step].format(n=f"{x.looked:n}", all=f"{x.total:n}"))
            known = x.step in ("engine", "own") and x.total and not (WIN and x.step == "engine" and not x.paths)
            self.bar.setRange(0, x.total if known else 0)
            self.bar.setValue(min(x.looked, x.total) if known else 0)
            self.now.setText(self.now.fontMetrics().elidedText(x.now, Qt.TextElideMode.ElideMiddle, 860))
        else:
            self.now.setText("")
            if not x:
                self.head.setText(T["p_scan_none"])
            elif x.cancel.is_set():
                self.head.setText(T["p_scan_stopped"])
            else:
                self.head.setText(T["p_scan_bad"].format(n=len(x.found)) if x.found else T["p_scan_good" if x.worked else "p_scan_half"])
        color = A.TEXT if running or not x or x.cancel.is_set() else RED if x.found else GREEN if x.worked else YELLOW
        self.head.setStyleSheet(f"color: {color.name()}; font-size: 14px; font-weight: 600;")
        self.last.setText("  ·  ".join(f"{T[name]}: {when(times[k]) if times.get(k) else '—'}" for k, name in (("quick", "p_quick"), ("full", "p_whole"))))
        found = [r for r in s.cases.listed() if r["source"] in ("scan", "usb")][:200]
        A.HistoryWindow._rows(self.table, [[when(r["at"]), r["home"], "● " + state_of(r)[0], sign_text(*r["why"][0]) if r["why"] else ""] for r in found])
        for y, r in enumerate(found):
            self.table.item(y, 2).setForeground(state_of(r)[1])


class VaultPage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.items = panel, []
        self.table = A.HistoryWindow._table(T["p_vault_cols"], stretch=2)
        self.table.itemSelectionChanged.connect(self.name)
        self.head = label("", A.TEXT.name())
        self.back, self.gone, self.all = button(T["p_restore"], self.restore), button(T["p_delete"], self.delete), button(T["p_delete_all"], self.delete_all)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(label(T["p_vault_note"]))
        box.addWidget(self.head)
        box.addWidget(self.table, 1)
        for w in (self.back, self.gone):
            row.addWidget(w)
        row.addStretch()
        row.addWidget(self.all)
        box.addLayout(row)

    def refresh(self):
        found = self.panel.shield.vault.listed()
        if found != self.items or not self.head.text():
            self.items = found
            A.HistoryWindow._rows(self.table, [[when(e["at"]), e["name"], e["path"], amount(e["size"]), e["why"][:160]] for e in found])
            self.head.setText(T["p_vault_n"].format(n=len(found)) if found else T["p_vault_empty"])
        self.name()

    def name(self):
        one = bool(chosen(self.table, self.items))
        self.back.setEnabled(one)
        self.gone.setEnabled(one)
        self.all.setEnabled(bool(self.items))

    def restore(self):
        e = chosen(self.table, self.items)
        if e and QMessageBox.question(self, "SysNet Monitoring", T["p_restore_ask"].format(name=e["name"])) == QMessageBox.StandardButton.Yes:
            try:
                self.panel.shield.restore(e["id"])
            except vault.Refused as x:
                QMessageBox.warning(self, "SysNet Monitoring", T["v_" + str(x)])
            self.panel.shield.cases.save_if()
            self.refresh()

    def delete(self):
        e = chosen(self.table, self.items)
        if e and QMessageBox.question(self, "SysNet Monitoring", T["p_delete_ask"].format(name=e["name"])) == QMessageBox.StandardButton.Yes:
            self.panel.shield.vault.delete(e["id"])
            self.refresh()

    def delete_all(self):
        if QMessageBox.question(self, "SysNet Monitoring", T["p_delete_all_ask"].format(n=len(self.items))) == QMessageBox.StandardButton.Yes:
            for e in self.items:
                self.panel.shield.vault.delete(e["id"])
            self.refresh()


class ChoicePage(Background):
    """Switches, the key for VirusTotal, and what is allowed"""
    SWITCHES = ("downloads", "active", "usb", "trap", "weekly")

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, options, self.works = panel, panel.shield.options, None
        box = QVBoxLayout(self)
        box.setContentsMargins(9, 9, 18, 9)
        self.ticks = {}

        def tick(key):
            t = self.ticks[key] = QCheckBox(T["p_o_" + key])
            t.setStyleSheet("font-weight: 600;")
            t.setChecked(options[key])
            t.toggled.connect(lambda on, k=key: self.set(k, on))
            box.addWidget(t)
            box.addWidget(label(T["p_o_" + key + "_why"]))
        for key in self.SWITCHES:
            tick(key)
        box.addSpacing(6)
        box.addWidget(heading("p_respond"))
        tick("respond")
        box.addSpacing(6)
        if not WIN:
            box.addWidget(heading("p_box"))
            tick("box")
            row = QHBoxLayout()
            self.box_state, self.box_get = label(), button(T["p_box_get"], self.get_box)
            self.box_get.hide()
            row.addWidget(self.box_state, 1)
            row.addWidget(self.box_get)
            box.addLayout(row)
            box.addSpacing(6)
        box.addWidget(heading("p_vt"))
        box.addWidget(label(T["p_vt_why"]))
        row = QHBoxLayout()
        self.key, self.save, self.site = QLineEdit(), button(T["p_vt_save"], self.set_key), button(T["p_vt_get"], lambda: QDesktopServices.openUrl(A.QUrl("https://www.virustotal.com/gui/my-apikey")))
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText(T["p_vt_has" if panel.vt_key else "p_vt_key"])
        self.key.returnPressed.connect(self.set_key)
        for w in (self.key, self.save, self.site):
            row.addWidget(w, 1 if w is self.key else 0)
        box.addLayout(row)
        self.said = label()
        box.addWidget(self.said)
        for key in ("ask", "hash", "programs", "documents"):
            tick(key)
        for key in ("ask", "hash"):
            self.ticks[key].toggled.connect(self.name_uploads)
        self.name_uploads()
        row, self.days = QHBoxLayout(), QComboBox()
        for n in AGES:
            self.days.addItem(T["p_days"].format(n=n) if n else T["p_days_never"], n)
        self.days.setCurrentIndex(max(0, self.days.findData(options["days"])))
        self.days.currentIndexChanged.connect(lambda *_: self.set("days", self.days.currentData()))
        row.addWidget(label(T["p_days_label"], A.TEXT.name(), False))
        row.addWidget(self.days)
        row.addStretch()
        self.forget = button("", self.forget_allowed)
        row.addWidget(self.forget)
        box.addLayout(row)
        box.addStretch()

    def name_uploads(self, *_):
        asked = self.ticks["ask"].isChecked()
        self.ticks["hash"].setEnabled(asked)
        for key in ("programs", "documents"):
            self.ticks[key].setEnabled(asked and not self.ticks["hash"].isChecked())

    def refresh(self):
        n = len(self.panel.shield.cases.allowed)
        self.forget.setText(T["p_allowed"].format(n=n))
        self.forget.setEnabled(bool(n))
        if not WIN:
            self.name_box()

    def name_box(self):
        """Can programs be run in the box here?"""
        need, on = crate.missing(), self.panel.shield.options["box"]
        if self.panel.scanner_busy:
            state = T["bk_installing"]
        elif need:
            state, self.works = T["x_e_tools"], None
        elif self.works is None:
            state = T["wait"] if on else ""
            if on:
                self.ask(lambda: ("box", crate.able()))
        else:
            state = T["x_e_" + self.works] if self.works else T["p_box_ready"]
        self.box_state.setText(state)
        self.box_state.setVisible(bool(state))
        self.box_state.setStyleSheet(f"color: {(YELLOW if need or self.works else GREEN).name()};")
        self.box_get.setVisible(bool(need) and not self.panel.scanner_busy and block.supported())

    def get_box(self):
        panel = self.panel
        panel.scanner_busy, panel.scanner_note = True, T["bk_installing"]

        def work():
            done = block.ask_root("install", "box", timeout=3600)
            try:
                panel.tools_done.emit(*done)
            except RuntimeError:
                pass
        threading.Thread(target=work, daemon=True).start()
        self.refresh()

    def set(self, key, value):
        ask = {"respond": "p_respond_ask", "documents": "p_documents_ask", "box": "p_box_ask"}.get(key)
        if ask and value and QMessageBox.question(self, "SysNet Monitoring", T[ask]) != QMessageBox.StandardButton.Yes:
            self.ticks[key].blockSignals(True)
            self.ticks[key].setChecked(False)
            self.ticks[key].blockSignals(False)
            return
        self.panel.set_protection(key, value)
        self.refresh()

    def set_key(self):
        key = self.key.text().strip()
        self.key.clear()
        if not key:
            if self.panel.vt_key and QMessageBox.question(self, "SysNet Monitoring", T["p_vt_remove"]) == QMessageBox.StandardButton.Yes:
                self.panel.set_vt_key("")
                self.key.setPlaceholderText(T["p_vt_key"])
                self.said.setText("")
            return
        self.said.setText(T["wait"])

        def work():                                     # does it work? Asked with the fingerprint of the harmless test file
            o = engines.VirusTotal(key).ask("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f") if key.isascii() and key.isprintable() and len(key) < 200 else engines.Opinion(error="key")
            return key, o
        self.ask(work)

    def show_result(self, result):
        if result and result[0] == "box":
            self.works = result[1]
            self.name_box()
            return
        if not result:
            self.said.setText(T["vt_offline"])
            return
        key, o = result
        if o.error == "key":
            self.said.setText(T["vt_key"])
            return
        self.panel.set_vt_key(key)
        self.key.setPlaceholderText(T["p_vt_has"])
        self.said.setText(T["p_vt_works"] if o.known else T["vt_" + o.error] if o.error else T["p_vt_works"])

    def forget_allowed(self):
        with self.panel.shield.cases.lock:
            self.panel.shield.cases.allowed.clear()
        self.refresh()


class ProtectWindow(QDialog):
    def __init__(self, panel: A.Panel, tab: int = 0):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["p_menu"].rstrip("…"))
        self.resize(980, 760)
        self.tabs = QTabWidget()
        self.files, self.scans, self.vault, self.choice = self.pages = FilePage(panel), ScanPage(panel), VaultPage(panel), ChoicePage(panel)
        scroll = self.scroll = QScrollArea()                                                      # the settings are longer than a small screen
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.choice.setObjectName("choice")
        self.choice.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.choice.setStyleSheet("#choice { background: #161b26; }")
        scroll.setWidget(self.choice)
        for name, page in zip(T["p_tabs"].split("|"), (*self.pages[:3], scroll)):
            self.tabs.addTab(page, name)
        self.tabs.setCurrentIndex(tab)
        self.tabs.currentChanged.connect(self.refresh)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.tabs)
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)
        self._tick = A.timer(self, 1000)
        self._tick.timeout.connect(self.refresh)
        self._tick.start()
        self._last = 0.0
        self.refresh()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

    def refresh(self, *_):
        page = self.pages[self.tabs.currentIndex()]
        if page is not self.files or self.panel.shield.busy() or time.monotonic() - self._last > 3 or _:
            self._last = time.monotonic()
            page.refresh()

    def point(self, key: str):
        """Scrolls to this setting"""
        tick = self.choice.ticks.get(key)
        if tick:
            QTimer.singleShot(0, self, lambda: self.scroll.verticalScrollBar().setValue(max(0, tick.y() - 130)))

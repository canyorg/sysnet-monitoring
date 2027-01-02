"""The page "Open ports" of the connections window: which program waits behind which port, and how to close it"""
from __future__ import annotations

import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from . import app as A
from . import block, doors
from .i18n import T
from .machinepages import Background
from .probe import clean
from .qsafe import QMessageBox, plain, popup

EVERY = 5_000
REMOTE = {"tcp/22": "SSH", "tcp/3389": "RDP", "tcp/5900": "VNC"}      # who works here from afar would lock himself out


def user_name(user: str) -> str:
    """Without the full view Linux tells only the number"""
    if user.isdecimal():
        try:
            import pwd
            return pwd.getpwuid(int(user)).pw_name
        except (ImportError, KeyError, OverflowError):
            pass
    return user


def button(text: str, work, danger=False) -> QPushButton:
    b = QPushButton(text)
    b.setAutoDefault(False)
    b.clicked.connect(lambda *_: work())
    if danger:
        b.setStyleSheet("QPushButton { background: #5b2530; } QPushButton:hover { background: #7a3040; } QPushButton:disabled { background: #27324a; }")
    return b


class DoorPage(Background):
    done = Signal(bool, str)

    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.found, self.paused, self.busy_closing, self.ended = panel, [], False, False, None
        self.head, self.note, self.who = QLabel(T["wait"]), QLabel(), QLabel(T["d_pick"])
        for w in (self.head, self.note, self.who):
            w.setTextFormat(Qt.TextFormat.PlainText)
            w.setWordWrap(True)
        self.table = A.HistoryWindow._table(T["d_cols"], stretch=2)
        self.table.cellDoubleClicked.connect(lambda y, _: panel.show_details(self.found[y].flow))
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        self.table.itemSelectionChanged.connect(self.name)
        self.who.setStyleSheet("color: #c9d3e0;")
        self.view = button(T["d_view"], lambda: panel.set_view(True, self))
        self.shut = button(T["d_close"], self.turn, danger=True)
        self.stop = button(T["d_end"], self.end)
        self.what = button(T["what"], lambda: self.chosen() and panel.show_details(self.chosen().flow))
        self.done.connect(self.closed)
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.head)
        box.addWidget(self.table, 1)
        row.addWidget(self.who, 1)
        for w in (self.view, self.what, self.stop, self.shut):
            row.addWidget(w)
        box.addLayout(row)
        box.addWidget(self.note)
        self._tick = A.timer(self, EVERY)
        self._tick.timeout.connect(self.refresh)

    def watch(self, on: bool):
        if on:
            self._tick.start()
            self.refresh()
        else:
            self._tick.stop()

    def refresh(self):
        if not self.paused:
            self.ask(doors.look)

    def show_result(self, result):
        if self.paused:
            return
        self.found, left_out = result or ([], 0)
        chosen, seen = self.table.currentRow(), self.table.verticalScrollBar().value()
        outside, shut = [d for d in self.found if d.reach == doors.NETWORK and not d.shut], sorted({d.key for d in self.found if d.shut})
        naked = sorted({d.service for d in self.found if d.naked})
        text = T["d_head"].format(n=len(outside), m=sum(d.reach == doors.SELF for d in self.found)) + (T["d_shut_n"].format(n=len(shut)) if shut else "") if self.found else T["d_none"]
        if self.ended and self.ended[0] in {(d.key, d.app) for d in self.found}:
            text += "\n" + T["d_again"].format(app=clean(self.ended[1]), port=self.ended[0][0])
        self.head.setText(text + ("\n" + T["d_naked"].format(names=", ".join(naked)) if naked else ""))
        self.head.setStyleSheet(f"color: {(A.WARN if naked else A.TEXT).name()};")
        self.note.setText(T["d_note"].format(n=left_out))
        A.HistoryWindow._rows(self.table, [[f"{d.port} · {d.proto}", clean(self.panel.app_name(d.flow)) if d.app or not d.shut else T["d_nobody"], d.service or "—", T["d_shut" if d.shut else "d_" + d.reach],
                                            ", ".join(d.addresses[:3] or ["—"]) + (" …" if len(d.addresses) > 3 else ""), clean(user_name(d.user)) if d.user else ""] for d in self.found])
        for y, d in enumerate(self.found):
            self.table.item(y, 3).setForeground(A.DOWN if d.shut else A.WARN if d.naked else A.MAYBE if d.reach == doors.NETWORK else A.GOOD)
            if d.exe:
                self.table.item(y, 1).setToolTip(plain(d.exe))
        if 0 <= chosen < len(self.found):
            self.table.setCurrentCell(chosen, 0)
        self.table.verticalScrollBar().setValue(seen)
        self.name()

    def chosen(self) -> doors.Door | None:
        y = self.table.currentRow()
        return self.found[y] if 0 <= y < len(self.found) and self.table.selectedItems() else None

    def name(self):
        """What can be done with the chosen port"""
        d = self.chosen()
        blind = doors.LINUX and not self.panel.full_view()
        self.view.setVisible(blind and any(not d.pid and not d.shut for d in self.found))
        self.shut.setText(T["d_reopen" if d and d.shut else "d_close"])
        self.shut.setEnabled(bool(d and (d.shut or d.reach == doors.NETWORK and doors.closable(d.key)) and not self.busy_closing and not self.panel.block_busy))
        self.stop.setEnabled(bool(d and d.pid))
        self.what.setEnabled(bool(d and d.app))
        if not d:
            text = T["d_pick"]
        else:
            unit = d.unit.rsplit("/", 1)[-1]
            text = " · ".join(clean(x) for x in (f"{d.port}/{d.proto}", self.panel.app_name(d.flow) if d.app else "", f"PID {d.pid}" if d.pid else "", d.exe, unit if unit.endswith(".service") else "") if x)
            text += "\n" + T["d_is_shut" if d.shut else "d_is_self" if d.reach == doors.SELF else "d_is_needed" if not doors.closable(d.key) else "d_is_open"]
        self.who.setText(text)

    # -- closing

    def turn(self):
        """Closes the port to others, or opens it again"""
        d = self.chosen()
        if not d or self.busy_closing:
            return
        close = not d.shut
        words = [T["d_close_ask" if close else "d_reopen_ask"].format(port=f"{d.port}/{d.proto}", app=clean(self.panel.app_name(d.flow)) if d.app else "—")]
        if close and d.key in REMOTE:
            words.append(T["d_close_far"].format(name=REMOTE[d.key]))
        if doors.WIN and close and not doors.firewall_on():
            words.append(T["d_close_win"])
        self.paused = True
        yes = QMessageBox.question(self, "SysNet Monitoring", "\n\n".join(words)) == QMessageBox.StandardButton.Yes
        self.paused = False
        if not yes:
            return
        self.busy_closing = True
        self.name()
        if block.supported():
            if self.panel.block_busy:
                self.closed(False, "")
            else:
                self.panel.root_step("port", "close" if close else "open", d.key, after=lambda ok: self.closed(ok, ""))
            return

        def work():
            result = doors.set_windows([d.key], close)
            try:
                self.done.emit(*result)
            except RuntimeError:                         # the window was closed meanwhile
                pass
        threading.Thread(target=work, daemon=True).start()

    def closed(self, ok: bool, error: str):
        self.busy_closing = False
        if error:
            QMessageBox.warning(self, "SysNet Monitoring", error)
        self.refresh()
        self.name()

    def end(self):
        """Ends the program that waits there"""
        d = self.chosen()
        p = doors.holder(d) if d else None
        if not p:
            self.refresh()
            return
        unit = d.unit.rsplit("/", 1)[-1]
        words = [T["d_end_ask"].format(app=clean(p.name), port=f"{d.port}/{d.proto}")]
        if unit.endswith(".service") and not p.mine or p.pid == 4 and doors.WIN or p.name.lower() == "svchost.exe":
            words.append(T["d_end_service"])
        if not p.mine and block.supported():
            words.append(T["proc_root"])
        self.paused = True
        yes = QMessageBox.question(self, "SysNet Monitoring", "\n\n".join(words)) == QMessageBox.StandardButton.Yes
        self.paused = False
        if yes:
            self.ended = None
            self.panel.end_processes([p], False, self)
            A.QTimer.singleShot(4000, self, lambda: self.look_after((d.key, d.app), p.name))

    def look_after(self, key: tuple, name: str):
        """Is it back? Services are often started again at once."""
        self.ended = key, name
        self.refresh()

    def build_menu(self, d: doors.Door):
        m = A.QMenu(self)
        for b, work in ((self.shut, self.turn), (self.stop, self.end), (self.what, self.what.click)):
            a = m.addAction(b.text())
            a.setEnabled(b.isEnabled())
            a.triggered.connect(lambda *_, w=work: w())
        m.addSeparator()
        self.panel.add_app_block(m, d.flow, self)
        return m

    def open_menu(self, pos):
        y = self.table.rowAt(pos.y())
        if y >= 0:
            self.table.setCurrentCell(y, 0)
            self.paused = True                        # the list stands still while its menu is open
            popup(self.build_menu(self.found[y]), self.table.viewport().mapToGlobal(pos))
            self.paused = False

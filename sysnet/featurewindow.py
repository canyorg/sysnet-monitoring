"""The window "All features": every function of SysNet on one page, with what it does, and a search"""
from __future__ import annotations

from PySide6.QtCore import QPoint, QRectF, QSize, Qt, QTimer
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QMenu, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget

from . import app as A
from . import features
from .i18n import T
from .qsafe import plain, popup

COLUMNS = 3


class Card(QPushButton):
    """One feature: its name, what it does, and for a switch whether it is on"""

    def __init__(self, f: features.Feature, work):
        super().__init__()
        self.feature = f
        self.setAutoDefault(False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        size = QSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        size.setHeightForWidth(True)
        self.setSizePolicy(size)
        self.setStyleSheet("Card { background: #1b2230; border: 1px solid #263045; border-radius: 8px; padding: 0; text-align: left; }"
                           "Card:hover, Card:focus { background: #222c3f; border-color: " + features.COLORS[f.section] + "; outline: none; }")
        self.name, self.text = QLabel(f.title), QLabel(f.what)
        box = QVBoxLayout(self)
        box.setContentsMargins(14, 9, 12, 10)
        box.setSpacing(3)
        for w in (self.name, self.text):
            w.setTextFormat(Qt.TextFormat.PlainText)
            w.setWordWrap(True)
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            box.addWidget(w)
        box.addStretch()
        self.clicked.connect(lambda *_: work(self))
        self.show_state(f)

    def show_state(self, f: features.Feature):
        self.feature = f
        self.setEnabled(f.usable)
        self.name.setText(f.title + (f"  ({f.note})" if f.note else ""))
        self.name.setStyleSheet(f"color: {'#eef2f7' if f.usable else '#5d6878'}; font-size: 13px; font-weight: 600;")
        self.name.setContentsMargins(0, 0, 38 if f.on is not None else 16 if f.choices else 0, 0)
        self.text.setStyleSheet(f"color: {'#9aa6b8' if f.usable else '#5d6878'}; font-size: 11px;")
        self.setAccessibleName(f.title)
        self.setAccessibleDescription(f.what + ("" if f.on is None else " " + T["on" if f.on else "off"]))
        self.update()

    def sizeHint(self):
        return QSize(260, self.heightForWidth(260))

    def minimumSizeHint(self):
        return QSize(150, 50)                                  # the columns share the width, however long a text is

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self.layout().heightForWidth(width)

    def paintEvent(self, e):
        super().paintEvent(e)
        f, p = self.feature, QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(features.COLORS[f.section]))
        p.drawRoundedRect(QRectF(0, 10, 3, self.height() - 20), 1.5, 1.5)
        if f.on is not None:
            r = QRectF(self.width() - 44, 11, 30, 16)
            p.setBrush(QColor("#38bdf8" if f.on else "#33415f"))
            p.drawRoundedRect(r, 8, 8)
            p.setBrush(QColor("#eef2f7"))
            p.drawEllipse(QRectF(r.right() - 14 if f.on else r.left() + 2, r.top() + 2, 12, 12))
        elif f.choices:
            p.setPen(QColor("#8b97a8"))
            p.drawText(QRectF(self.width() - 26, 8, 14, 18), Qt.AlignmentFlag.AlignCenter, "▾")
        p.end()


class FeatureWindow(QDialog):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["fw_title"])
        self.resize(1040, 760)
        self.search = QLineEdit()
        self.search.setPlaceholderText(T["fw_search"])
        self.search.setClearButtonEnabled(True)
        self.search.setMaxLength(100)
        self.search.setStyleSheet("font-size: 14px; padding: 9px 12px;")
        self.search.textChanged.connect(self.sift)
        self.search.returnPressed.connect(self.first)
        self.page = QWidget()
        self.page.setObjectName("features")
        self.page.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.page.setStyleSheet("#features { background: #161b26; }")
        inside = QVBoxLayout(self.page)
        inside.setContentsMargins(2, 2, 12, 12)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nothing = QLabel()
        self.nothing.setTextFormat(Qt.TextFormat.PlainText)
        self.nothing.setWordWrap(True)
        self.nothing.hide()
        inside.addWidget(self.nothing)
        side = QVBoxLayout()
        side.setSpacing(4)
        self.cards: dict[str, Card] = {}
        self.pinned: list[Card] = []
        self.heads, self.grids = {}, {}
        found = features.all_of(panel)
        self.top, self.first_row = QLabel(T["fw_first"]), QGridLayout()
        self.top.setStyleSheet("color: #eef2f7; font-size: 15px; font-weight: 700; padding-top: 4px;")
        self.first_row.setSpacing(8)
        inside.addWidget(self.top)
        inside.addLayout(self.first_row)
        for n, key in enumerate(features.FIRST):
            f = next(f for f in found if f.key == key)
            self.pinned.append(Card(f, self.open))
            self.first_row.addWidget(self.pinned[-1], n // COLUMNS, n % COLUMNS)
            self.first_row.setColumnStretch(n % COLUMNS, 1)
        for s in features.SECTIONS:
            jump = QPushButton(T["fs_" + s])
            jump.setAutoDefault(False)
            jump.setStyleSheet(f"QPushButton {{ text-align: left; background: transparent; border-left: 3px solid {features.COLORS[s]}; border-radius: 0; padding: 9px 12px; }} QPushButton:hover {{ background: #222c3f; }}")
            jump.clicked.connect(lambda *_, x=s: self.jump(x))
            side.addWidget(jump)
            head = self.heads[s] = QLabel(T["fs_" + s])
            head.setStyleSheet("color: #eef2f7; font-size: 15px; font-weight: 700; padding-top: 10px;")
            grid = self.grids[s] = QGridLayout()
            grid.setSpacing(8)
            for x in range(COLUMNS):
                grid.setColumnStretch(x, 1)
            inside.addWidget(head)
            inside.addLayout(grid)
            for f in found:
                if f.section == s:
                    self.add(f)
        side.addStretch()
        inside.addStretch()
        self.scroll.setWidget(self.page)
        hint = QLabel(T["fw_hint"])
        hint.setWordWrap(True)
        body, box, row = QHBoxLayout(), QVBoxLayout(self), QHBoxLayout()
        body.addLayout(side)
        body.addWidget(self.scroll, 1)
        close = QPushButton(T["close"])
        close.setAutoDefault(False)
        close.clicked.connect(self.close)
        row.addWidget(hint, 1)
        row.addWidget(close)
        box.addWidget(self.search)
        box.addLayout(body, 1)
        box.addLayout(row)
        self._tick = A.timer(self, 2000)
        self._tick.timeout.connect(self.refresh)
        self._tick.start()
        self.sift()
        self.search.setFocus()

    def add(self, f: features.Feature):
        self.cards[f.key] = Card(f, self.open)

    def open(self, card: Card):
        f = card.feature
        if f.choices:
            menu = QMenu(self)
            for text, chosen, work in f.choices():
                a = menu.addAction(plain(text) if "<" in text else text)
                if f.key != "icon":
                    a.setCheckable(True)
                    a.setChecked(chosen)
                a.triggered.connect(lambda *_, w=work: w())
            popup(menu, card.mapToGlobal(QPoint(12, card.height())))
        elif f.on is not None:
            f.run(not f.on)
        else:
            f.run()
        QTimer.singleShot(0, self, self.refresh)                # its own window may be gone after another language

    def refresh(self):
        found = {f.key: f for f in features.all_of(self.panel)}
        if set(found) != set(self.cards):                       # a speed test began or ended
            for key in set(self.cards) - set(found):
                card = self.cards.pop(key)
                card.hide()
                card.deleteLater()
            for key in set(found) - set(self.cards):
                self.add(found[key])
            self.cards = {key: self.cards[key] for key in found}
            self.sift()
        for card in (*self.cards.values(), *self.pinned):
            old, new = card.feature, found[card.feature.key]
            if (old.on, old.usable, old.note) != (new.on, new.usable, new.note):
                card.show_state(new)
            else:
                card.feature = new

    def sift(self, *_):
        words, hits = self.search.text(), 0
        self.page.setUpdatesEnabled(False)
        for w in (self.top, *self.pinned):
            w.setVisible(not words.strip())
        for s in features.SECTIONS:
            grid, n = self.grids[s], 0
            while grid.count():
                grid.takeAt(0)
            for card in self.cards.values():
                if card.feature.section == s:
                    if fit := features.fits(card.feature, words):
                        grid.addWidget(card, n // COLUMNS, n % COLUMNS)
                        n += 1
                    card.setVisible(fit)
            self.heads[s].setVisible(bool(n))
            hits += n
        self.nothing.setVisible(not hits)
        self.nothing.setText(T["fw_nothing"].format(words=words.strip()[:60]))
        self.page.setUpdatesEnabled(True)
        self.scroll.verticalScrollBar().setValue(0)

    def first(self):
        """Enter opens the first one found"""
        if self.search.text().strip():
            words = self.search.text()
            card = next((c for s in features.SECTIONS for c in self.cards.values() if c.feature.section == s and c.isEnabled() and features.fits(c.feature, words)), None)
            if card:
                self.open(card)

    def jump(self, section: str):
        self.search.clear()
        QTimer.singleShot(0, self, lambda: self.scroll.verticalScrollBar().setValue(max(0, self.heads[section].y() - 4)))

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)

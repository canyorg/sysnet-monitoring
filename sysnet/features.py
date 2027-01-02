"""Everything SysNet can do, in one list. The menu and the window "All features" are both made of it, so nothing can hide."""
from __future__ import annotations

import unicodedata
from collections.abc import Callable
from dataclasses import dataclass

from . import block, conns, health, ioc, shield, sysinfo, watch
from .i18n import LANGUAGES, T, TEXTS

SECTIONS = ("net", "safe", "back", "sys", "rep", "set")
COLORS = {"net": "#38bdf8", "safe": "#4ade80", "back": "#a78bfa", "sys": "#fb923c", "rep": "#facc15", "set": "#8b97a8"}
FIRST = ("ports", "image", "snaps", "virus", "score", "processes")           # shown once more at the top: what people look for most
TELLS = ("virus", "clean", "backup", "rules", "ioc", "files", "ram", "starts", "eyes", "usb", "logins", "disk", "updates", "week")


@dataclass
class Feature:
    key: str                                  # its texts: f_<key>, "name|what it does|other words for the search"
    section: str
    run: Callable | None = None               # with a switch: gets the new state
    on: bool | None = None                    # a switch, and how it stands
    usable: bool = True
    choices: Callable[[], list] | None = None      # [(text, is it chosen?, work)]: opens a small menu
    note: str = ""                            # news, such as the number of new alarms

    @property
    def title(self) -> str:
        return T["f_" + self.key].split("|")[0]

    @property
    def what(self) -> str:
        return T["f_" + self.key].split("|")[1]


def fold(text: str) -> str:
    """Found with and without accents, also İ, ı and ß"""
    return "".join(c for c in unicodedata.normalize("NFKD", text.replace("ı", "i").replace("İ", "i").casefold()) if not unicodedata.combining(c))


def fits(f: Feature, words: str) -> bool:
    """Every word is in its name, its description or its other words. English always helps."""
    names = TEXTS["f_" + f.key]
    text = fold(" ".join((T["f_" + f.key], names[0], T["fs_" + f.section], TEXTS["fs_" + f.section][0])))
    return all(w in text for w in fold(words).split())


def all_of(p) -> list[Feature]:
    """p: the panel. In the order in which they are shown."""
    linux, root, options = conns.LINUX, block.supported(), block.read_options()
    held = sum(r["state"] == shield.ASKING for r in p.shield.cases.listed())
    new, score = len(p.watchman.alarms.unseen()), health.score(p.health) if p.health else None
    idle = not p.block_busy

    def choice(now, options_, name, work):
        return lambda: [(name(n), n == now(), lambda n=n: work(n)) for n in options_]
    from .app import HOUR_CHOICES, Autostart
    out = [
        Feature("flows", "net", lambda: p.show_flows(0)),
        Feature("ports", "net", p.show_ports),
        Feature("block", "net", lambda: p.show_blocks()) if root else None,
        Feature("lan", "net", p.show_lan),
        Feature("past", "net", lambda: p.show_flows(1)),
        Feature("most", "net", lambda: p.show_flows(2)),
        Feature("regular", "net", lambda: p.show_flows(3)),
        Feature("speed_stop", "net", p.stop_by_hand) if p.test_now else Feature("speed", "net", lambda: p.start_speed_test(), usable=bool(p.nic)),
        Feature("boost", "net", p.show_boost),
        Feature("newip", "net", p.get_new_ip, usable=not p.newip_busy),
        Feature("copy", "net", lambda: p.copy(p.addr), usable=bool(p.addr)),
        Feature("copyall", "net", lambda: p.copy(p.details())),
        Feature("leak", "net", p.run_leak_test),
        Feature("browser", "net", p.show_browser),
        Feature("kill", "net", lambda on: p.set_kill(on), bool(options["kill"]), idle) if root else None,
        Feature("view", "net", lambda on: p.set_view(on), options["view"] is not None, idle) if root else None,

        Feature("score", "safe", lambda: p.show_safety(0), note="" if score is None else f"{score}/100"),
        Feature("alarms", "safe", lambda: p.show_alarms(0), note=str(new or "")),
        Feature("virus", "safe", lambda: p.show_protection(0), note=str(held or "")),
        Feature("scan", "safe", lambda: p.show_protection(1)),
        Feature("vault", "safe", lambda: p.show_protection(2)),
        Feature("vt", "safe", lambda: p.show_protection(3, "hash")),
        Feature("box", "safe", lambda: p.show_protection(3, "box")) if linux else None,
        Feature("harden", "safe", lambda: p.show_safety(4)),
        Feature("updates", "safe", lambda: p.show_safety(3)),
        Feature("online", "safe", lambda: p.show_safety(1)),
        *((Feature("starts", "safe", lambda: p.show_watch(0)), Feature("eyes", "safe", lambda: p.show_watch(1)), Feature("usb", "safe", lambda: p.show_watch(2)),
           Feature("logins", "safe", lambda: p.show_watch(3))) if watch.SUPPORTED else ()),
        Feature("access", "safe", lambda: p.show_alarms(1)),
        Feature("log", "safe", lambda: p.show_alarms(2)),
        Feature("rules", "safe", lambda: p.show_alarms(3)),

        Feature("image", "back", p.show_image),
        Feature("snaps", "back", lambda: p.show_backup(2)),
        Feature("files", "back", lambda: p.show_backup(0)),
        Feature("restore", "back", lambda: p.show_backup(1)),

        *(Feature(key, "sys", lambda n=n: p.show_system(page=n)) for n, key in enumerate(("processes", "live", "heat", "cpu", "ram", "fan", "power", "disks", "boot", "find"))),

        Feature("week", "rep", p.show_week),
        Feature("report", "rep", p.show_report, usable=p.speeds.last is not None),
        Feature("speeds", "rep", lambda: p.show_history(0)),
        Feature("traffic", "rep", p.show_traffic) if linux else None,
        Feature("history", "rep", lambda: p.show_history(1)),
        Feature("ai", "rep", p.show_ai),

        Feature("language", "set", choices=choice(lambda: T.lang, LANGUAGES, LANGUAGES.get, p.set_language)),
        Feature("tells", "set", choices=lambda: [(T["n_" + n], p.tells(n), lambda n=n: p.set_tell(n, not p.tells(n))) for n in TELLS]),
        Feature("daily", "set", choices=choice(lambda: p.test_hours, (0, *HOUR_CHOICES), lambda n: T["every_h"].format(n=n) if n else T["off"], p.set_test_hours)),
        Feature("heat_alarm", "set", choices=choice(lambda: p.heat.limit, sysinfo.LIMITS, lambda n: T["heat_from"].format(n=n) if n else T["off"], p.set_heat_limit)),
        Feature("cpu_alarm", "set", choices=choice(lambda: p.processor.limit, ioc.CPU_LIMITS, lambda n: T["cpu_from"].format(n=T.percent(n)) if n else T["off"], p.set_cpu_limit)),
        Feature("vpn_alarm", "set", p.toggle_notify, p.notify),
        Feature("risk", "set", p.toggle_risk, p.risk_on),
        Feature("new_programs", "set", p.toggle_new, p.tell_new),
        Feature("auto", "set", lambda on: Autostart.set(on), Autostart.enabled()) if Autostart.supported else None,
        Feature("keep", "set", p.toggle_keep, p.keep),
        Feature("more", "set", p.toggle_details, p.open),
        Feature("hide", "set", p.toggle_hidden, p.hidden),
        Feature("top", "set", p.toggle_top, p.on_top),
        Feature("contract", "set", p.ask_expected),
        Feature("ip_command", "set", p.ask_newip_command),
        Feature("icon", "set", choices=lambda: [(T["icon_pick"], False, p.pick_ai_icon), (T["icon_own"], False, lambda: p.set_ai_icon())]),
        Feature("help", "set", p.show_help),
        Feature("quit", "set", p.leave),
    ]
    return [f for f in out if f]


def put_in(menu, f: Feature):
    """One line of a menu, or a menu of its own below it"""
    from PySide6.QtGui import QAction, QActionGroup
    if f.choices:
        sub, found = menu.addMenu(f.title), f.choices()
        group = QActionGroup(sub) if sum(c[1] for c in found) == 1 and f.key != "tells" else None
        for text, chosen, work in found:
            a = QAction(text, sub)
            if f.key != "icon":
                a.setCheckable(True)
                a.setChecked(chosen)
            a.triggered.connect(lambda *_, w=work: w())
            if group:
                group.addAction(a)
            sub.addAction(a)
        return sub
    a = QAction(f.title + (f" ({f.note})" if f.note else ""), menu)
    a.setEnabled(f.usable)
    a.setToolTip(f.what)
    if f.on is not None:
        a.setCheckable(True)
        a.setChecked(f.on)
        a.triggered.connect(lambda on=False, w=f.run: w(on))
    else:
        a.triggered.connect(lambda *_, w=f.run: w())
    menu.addAction(a)
    return a

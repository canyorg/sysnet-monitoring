import os
import threading
import time
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QMenu  # noqa: E402
from test_app import make, qt  # noqa: E402

from sysnet import app as A  # noqa: E402
from sysnet import backup, block, doorpage, doors, features, health, sysinfo  # noqa: E402
from sysnet.featurewindow import FeatureWindow  # noqa: E402
from sysnet.i18n import LANGUAGES, TEXTS, T  # noqa: E402


@pytest.fixture(autouse=True)
def english():
    yield
    T.set("en")


def test_every_feature_has_a_name_and_says_what_it_does(tmp_path):
    found = features.all_of(make(tmp_path))
    keys = [f.key for f in found]
    assert len(keys) == len(set(keys)) > 55 and {f.section for f in found} == set(features.SECTIONS)
    for f in found:
        for text in TEXTS["f_" + f.key]:
            parts = text.split("|")
            assert len(parts) == 3 and all(p.strip() for p in parts) and len(parts[0]) < 45 and len(parts[1]) < 105, text
        assert f.run or f.choices, f.key


def test_what_people_look_for_is_found(tmp_path):
    found = features.all_of(make(tmp_path))

    def first(words):
        return [f.key for f in found if features.fits(f, words)]
    for lang, words, key in (("tr", "sistem yedeği", "image"), ("tr", "SİSTEM YEDEGI", "image"), ("tr", "imaj", "image"), ("tr", "açık port", "ports"), ("tr", "acik port", "ports"), ("tr", "portu kapat", "ports"),
                             ("tr", "hash", "vt"), ("tr", "sıcaklık", "heat"), ("tr", "SICAKLIK", "heat"), ("tr", "kamera", "eyes"), ("tr", "backup", "files"), ("tr", "pil", "power"), ("de", "backup", "files"), ("de", "offene ports", "ports"),
                             ("de", "Lüfter", "fan"), ("de", "lufter", "fan"), ("ru", "порт", "ports"), ("ru", "копия", "files"), ("en", "close port", "ports"), ("en", "iso", "image"), ("en", "kill switch", "kill")):
        T.set(lang)
        if (key, doors.LINUX) != ("kill", False):
            assert key in first(words), (lang, words, first(words))
    assert not first("xyzzy") and len(first("")) == len(found)


def test_every_feature_opens(tmp_path, monkeypatch):
    """Each one is really run: a window, a page of it, a switch"""
    w = make(tmp_path)
    w.addr = "203.0.113.1"
    w.nic = "wlan0"
    told = []
    for name in ("start_speed_test", "get_new_ip", "run_leak_test", "show_browser", "set_kill", "set_view", "show_report", "show_help", "leave", "ask_expected", "ask_newip_command", "pick_ai_icon", "look_at_lan", "scan_lan", "check_health", "look_for_updates"):
        monkeypatch.setattr(w, name, lambda *a, n=name, **k: told.append(n))
    monkeypatch.setattr(A.Autostart, "set", lambda on: told.append("autostart"))
    from sysnet import backupwindow
    monkeypatch.setattr(backupwindow.PlanPage, "ask", lambda self, p: told.append(("plan", p["what"])))
    for f in features.all_of(w):
        if f.choices:
            rows = f.choices()
            assert rows and all(text and callable(work) for text, _, work in rows), f.key
            assert sum(c for _, c, _ in rows) == 1 or f.key in ("tells", "icon"), f.key
        elif f.on is not None:
            f.run(not f.on)
            f.run(f.on)
        elif f.usable:
            f.run()
        for _ in range(3):
            qt.processEvents()
    assert ("plan", backup.IMAGE) in told and {"start_speed_test", "get_new_ip", "run_leak_test", "show_browser", "show_help", "leave"} <= {t for t in told if isinstance(t, str)}
    assert w._flows_window.isVisible() and w._backup_window.isVisible() and w._protect_window.isVisible() and w._alarm_window.isVisible()
    w.show_ports()
    assert w._flows_window.tabs.currentWidget() is w._flows_window.doors and w._flows_window.tabs.tabText(A.FlowsWindow.DOORS) == "Open ports"
    w.plans.put(backup.tidy({"what": backup.IMAGE, "place": backup.HERE if doors.LINUX else backup.USB, "name": "mine"}))
    told.clear()
    w._backup_window.close()
    w.show_image()
    qt.processEvents()
    assert not told and w._backup_window.plans.table.selectedItems()                    # the plan there is, not a second one


def test_window_search_and_switches(tmp_path, monkeypatch):
    w = make(tmp_path)
    opened = []
    monkeypatch.setattr(w, "show_image", lambda: opened.append("image"))
    monkeypatch.setattr(w, "set_kill", lambda on: opened.append(("kill", on)))
    for lang in LANGUAGES:
        T.set(lang)
        f = FeatureWindow(w)
        f.show()
        qt.processEvents()
        f.grab()
        assert len(f.pinned) == len(features.FIRST) and max(c.geometry().right() for c in f.cards.values()) < f.scroll.viewport().width()
        for card in (*f.cards.values(), *f.pinned):
            assert not card.isHidden() and card.name.text()
            need = card.layout().heightForWidth(card.width())
            assert card.height() >= need, (lang, card.feature.key, card.height(), need)              # no text is cut off
        f.close()
    T.set("tr")
    w.show_features()
    f = w._feature_window
    f.search.setText("sistem yedeği")
    assert not f.cards["image"].isHidden() and f.cards["fan"].isHidden() and f.pinned[0].isHidden() and f.heads["sys"].isHidden()
    f.search.returnPressed.emit()
    assert opened == ["image"]
    f.search.setText("qqq")
    assert not f.nothing.isHidden() and all(c.isHidden() for c in f.cards.values())
    f.jump("sys")
    for _ in range(5):
        qt.processEvents()
    assert f.search.text() == "" and not f.cards["fan"].isHidden() and f.scroll.verticalScrollBar().value() > 100
    before = w.hidden
    f.cards["hide"].click()
    qt.processEvents()
    assert w.hidden is not before and f.cards["hide"].feature.on is w.hidden
    w.test_now = ("down", 1.0)
    f.refresh()
    assert "speed_stop" in f.cards and "speed" not in f.cards
    w.test_now = None
    f.refresh()
    assert "speed" in f.cards and list(f.cards) == [x.key for x in features.all_of(w)]
    w.set_language("de")
    assert w._feature_window.isVisible() and w._feature_window.windowTitle().endswith("Alle Funktionen")


def test_menu_holds_every_feature(tmp_path):
    w = make(tmp_path)

    def texts(menu):
        return {a.text() for a in menu.actions()} | {t for a in menu.actions() if a.menu() for t in texts(a.menu())}
    seen = texts(w.build_menu(QMenu()))
    assert {f.title for f in features.all_of(w)} <= {t.split(" (")[0] if t.endswith("/100)") else t for t in seen}


# --------------------------------------------------------------- closing ports

def test_rules_for_closed_ports(tmp_path, monkeypatch):
    text = block.port_rules(["udp/53", "tcp/8080", "tcp/22"])
    assert "tcp dport { 22, 8080 } reject with tcp reset" in text and "udp dport { 53 } reject" in text
    assert text.index('iifname "lo" accept') < text.index("ct direction reply accept") < text.index("tcp dport")
    assert "chain" not in block.port_rules([]) and " drop" in block.port_rules(["tcp/1"], answer=False)
    for good in ("tcp/1", "udp/65535", "tcp/68"):
        assert block.parse_port(good) == good
    for bad in ("tcp/0", "tcp/65536", "tcp/080", "tcp/99999", "udp/68", "udp/546", "TCP/22", "tcp/22 ", "tcp/22\n", "tcp/22; flush ruleset", "icmp/1", "tcp/-1", "", "tcp/٢٢"):
        with pytest.raises(ValueError):
            block.parse_port(bad)
    file = tmp_path / "o.json"
    file.write_text('{"ports": ["tcp/80", "tcp/80", "udp/9"]}')
    assert block.read_options(file)["ports"] == ["tcp/80", "udp/9"]
    for broken in ('{"ports": ["tcp/80 accept"]}', '{"ports": [7]}', '{"ports": 7}', '{"ports": {"a": 1}}'):
        file.write_text(broken)
        assert block.read_options(file)["ports"] == []


@pytest.mark.skipif(not doors.LINUX, reason="Linux only")
def test_ports_are_closed_opened_and_come_back_after_a_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    calls, table = [], [False]

    def tool(*cmd, text=None, check=True):
        calls.append((cmd, text))
        if cmd[:2] == ("nft", "-f") and "sysnet_ports" in text:
            table[0] = "chain closed" in text
        if cmd[:3] == ("nft", "list", "table"):
            return table[0] if cmd[-1] == "sysnet_ports" else True
        return True
    monkeypatch.setattr(block, "tool", tool)
    monkeypatch.setattr(block, "output", lambda *a: "")
    monkeypatch.setattr(block.shutil, "which", lambda *a, **k: "/usr/sbin/nft")
    (tmp_path / "etc/systemd/system").mkdir(parents=True)
    service = tmp_path / "etc/systemd/system/sysnet-block.service"
    block.command(["port", "close", "tcp/8080", "udp/5353"])
    assert block.read_options()["ports"] == ["tcp/8080", "udp/5353"] and table[0] and service.exists()
    table[0] = False                                                       # after a restart
    block.command(["apply"])
    assert table[0] and block.read_options()["ports"]
    block.command(["port", "open", "tcp/8080"])
    assert block.read_options()["ports"] == ["udp/5353"] and table[0]
    for bad in (["port", "close"], ["port", "close", "tcp/0"], ["port", "x", "tcp/1"], ["port", "close", "udp/68"]):
        with pytest.raises((block.Failed, ValueError)):
            block.command(bad)
    with pytest.raises(block.Failed):
        block.command(["port", "close", *(f"tcp/{n}" for n in range(1, 502))])
    block.command(["reset"])
    assert not table[0] and not block.options_file().exists() and not service.exists()


@pytest.mark.skipif(not doors.LINUX, reason="Linux only")
def test_a_failed_firewall_leaves_nothing_half_done(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)

    def tool(*cmd, text=None, check=True):
        if text and "chain closed" in text:
            raise block.Failed("nft: no such kernel module")
        return True
    monkeypatch.setattr(block, "tool", tool)
    monkeypatch.setattr(block.shutil, "which", lambda *a, **k: "/usr/sbin/nft")
    with pytest.raises(block.Failed):
        block.command(["port", "close", "tcp/8080"])
    assert block.read_options()["ports"] == []


def test_windows_rules():
    text = doors.windows_text(["tcp/8080", "udp/53"], True)
    assert text.count("New-NetFirewallRule") == 2 and "-Action Block -Protocol TCP -LocalPort 8080" in text and "Remove-NetFirewallRule" in text
    assert "New-" not in doors.windows_text(["tcp/8080"], False)
    for bad in ("tcp/80'; calc; '", "tcp/1,2", "any/1"):
        with pytest.raises(ValueError):
            doors.windows_text([bad], True)


def test_refused_on_windows_is_not_done(monkeypatch):
    """The user says no when Windows asks: nothing was done, and nothing may claim so"""
    import ctypes

    from sysnet import harden
    monkeypatch.setattr(harden, "_system", lambda: "C:/Windows/System32")
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(shell32=SimpleNamespace(ShellExecuteExW=lambda info: 0)), raising=False)
    assert harden.elevated("exit 0") is None and doors.set_windows(["tcp/1"], True) == (False, "")


def test_closed_ports_in_the_list(monkeypatch):
    monkeypatch.setattr(doors, "closed", lambda: {"tcp/6379", "tcp/9999", "udp/40000"})
    D = doors.Door
    monkeypatch.setattr(doors, "from_psutil", lambda: [D("TCP", 6379, "redis", 5, reach="network", addresses=["0.0.0.0"]), D("UDP", 50000, "x"), D("UDP", 40000, "y", reach="network"), D("TCP", 22, "sshd", 9, reach="network")])
    monkeypatch.setattr(doors, "LINUX", False)
    found, left_out = doors.look()
    assert [(d.port, d.shut, d.app) for d in found] == [(22, False, "sshd"), (6379, True, "redis"), (9999, True, ""), (40000, True, "y")] and left_out == 1
    assert not found[1].naked                                                            # closed: no reason for a warning


def test_ports_page_closes_opens_and_ends(tmp_path, monkeypatch):
    w = make(tmp_path)
    page = doorpage.DoorPage(w)
    page.ask = lambda work: None
    D, asked, steps, ended = doors.Door, [], [], []
    rows = [D("TCP", 22, "sshd", os.getpid(), "root", "/usr/sbin/sshd", "/system.slice/sshd.service", ["0.0.0.0"], "network"), D("TCP", 631, "cupsd", 2, addresses=["127.0.0.1"]),
            D("UDP", 68, "dhclient", 3, addresses=["0.0.0.0"], reach="network"), D("TCP", 9, reach="network", shut=True), D("TCP", 8000, addresses=["0.0.0.0"], reach="network")]
    page.show_result((rows, 0))
    assert not page.shut.isEnabled() and not page.stop.isEnabled() and page.who.text() == T["d_pick"]
    assert "closed by you: 1" in page.head.text() and page.table.item(3, 1).text() == T["d_nobody"]
    for y, can_close, can_end in ((0, True, True), (1, False, True), (2, False, True), (3, True, False), (4, True, False)):
        page.table.setCurrentCell(y, 0)
        assert (page.shut.isEnabled(), page.stop.isEnabled()) == (can_close, can_end), y
        assert page.build_menu(rows[y]).actions()[0].isEnabled() == can_close
    assert page.who.text().startswith("8000/TCP") and not page.what.isEnabled()
    page.table.setCurrentCell(0, 0)
    assert "/usr/sbin/sshd" in page.who.text() and "sshd.service" in page.who.text() and f"PID {os.getpid()}" in page.who.text()
    yes = [A.QMessageBox.StandardButton.No]
    monkeypatch.setattr(doorpage.QMessageBox, "question", lambda parent, title, text, *a: asked.append(text) or yes[0])
    if doors.LINUX:
        monkeypatch.setattr(w, "root_step", lambda *args, after=None: (steps.append(args), after(True)))
    else:
        monkeypatch.setattr(doors, "set_windows", lambda keys, close: (steps.append(("port", "close" if close else "open", *keys)), (True, ""))[1])

    def wait(n):
        end = time.time() + 5
        while len(steps) < n and time.time() < end or threading.active_count() > 60:
            qt.processEvents()
        qt.processEvents()
    page.turn()
    assert not steps and "SSH" in asked[-1] and "22/TCP" in asked[-1]                       # a no is a no, and he was warned
    yes[0] = A.QMessageBox.StandardButton.Yes
    page.turn()
    wait(1)
    page.busy_closing = False
    page.table.setCurrentCell(3, 0)
    assert page.shut.text() == T["d_reopen"]
    page.turn()
    wait(2)
    assert steps == [("port", "close", "tcp/22"), ("port", "open", "tcp/9")]
    monkeypatch.setattr(w, "end_processes", lambda found, force, parent: ended.append((found[0].pid, force)))
    page.table.setCurrentCell(0, 0)
    page.end()
    assert ended == [(os.getpid(), False)] and isinstance(doors.holder(rows[0]), sysinfo.Process)
    page.look_after((rows[0].key, "sshd"), "sshd")
    page.show_result((rows, 0))
    assert "again" in page.head.text()
    page.show_result((rows[1:], 0))
    assert "again" not in page.head.text()


@pytest.mark.skipif(not doors.LINUX, reason="Linux only")
def test_closed_ports_do_not_lower_the_score(monkeypatch):
    line = 'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=7,fd=3))\n'
    monkeypatch.setattr(health, "run", lambda *cmd, **k: line if cmd[0] == "ss" else "")
    shut = {"ports": []}
    monkeypatch.setattr(block, "read_options", lambda *a: {**block.NOTHING, **shut})
    find = lambda: next(c for c in health.linux_checks() if c.key == "ports")      # noqa: E731
    assert find().state == health.MID and find().action == "ports"
    shut["ports"] = ["tcp/8080"]
    assert find().state == health.GOOD

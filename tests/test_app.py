import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import json
import time
from datetime import datetime, timedelta

from PySide6.QtCore import QEvent, QPointF, QSettings, Qt
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QApplication, QMenu, QMessageBox

from sysnet import app as A
from sysnet.i18n import LANGUAGES, T
from sysnet.net import Geo
from sysnet.sites import SiteMap

qt = QApplication.instance() or QApplication([])


def make(tmp_path):
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path)
    w.names = A.conns.Names(lambda ip: "", lambda ip, servers: "", SiteMap(names=[]))     # no real lookups
    w.lists = w.watchman.lists = A.risk.Lists(tmp_path, get=lambda *a: "")
    w.cfg.setValue("updates_at", time.time())                                              # does not ask the package manager
    return w


def name(key: str) -> str:
    return T["f_" + key].split("|")[0]


def test_every_language_draws_and_is_remembered(tmp_path):
    w = make(tmp_path)
    w.set_nic("wlan0", True, "192.168.1.2")
    w.set_ip("203.0.113.1", Geo("DE", "Munich", "X"))
    w.set_ping(20, 5)
    w.toggle_details(True)
    for code in LANGUAGES:
        w.set_language(code)
        w.grab()
        menu = w.build_menu(QMenu())
        assert menu.actions()[0].text() == T["fw_menu"] and [a.text() for a in menu.actions() if a.menu()][:5] == [T["fs_" + s] for s in ("net", "safe", "back", "sys", "rep")]
        w.show_history()
        w._history_window.grab()
        assert make(tmp_path).cfg.value("language") == code
    T.set("en")


def test_menu_switches_language(tmp_path):
    w = make(tmp_path)
    menu = w.build_menu(QMenu())
    sub = next(a.menu() for a in menu.actions() if a.text() == name("language"))
    sub.actions()[2].trigger()
    assert T.lang == "de" and w.cfg.value("language") == "de"
    T.set("en")


def test_speed_result_is_shown_and_kept_only_if_wanted(tmp_path):
    w = make(tmp_path)
    result = {"down": 93.4, "up": 40.0, "ping": 9, "loaded": 30}
    w.set_test_progress("up", 12)
    assert w.speed_text().startswith("↑ 12.0")
    w.set_test_result(result, "")
    assert "93.4" in w.speed_text() and len(w.speeds.data) == 1
    w.toggle_keep(False)
    w.set_test_result({**result, "down": 50.0}, "")
    assert "50.0" in w.speed_text() and len(w.speeds.data) == 1
    w.set_test_result(None, "failed")
    assert w.speed_text() == T["failed"]


class FakeTester:
    running = False
    starts = 0

    def start(self):
        self.starts += 1

    def stop(self):
        pass

    class _Signal:
        def connect(self, f):
            pass
    progress = done = _Signal()


GOOD = {"down": 93.4, "up": 40.0, "ping": 9, "loaded": 30}
BAD = {"down": 2.3, "up": 3.6, "ping": 19, "loaded": 754}


def daily(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "metered", lambda: False)
    w = make(tmp_path)
    w.tester, w.said = FakeTester(), []
    w.alert = lambda *a, **k: w.said.append(a)
    w.set_nic("wlan0", False, "192.168.1.2")
    w.set_ip("203.0.113.1", Geo("DE", "Munich", "X"))
    return w


def test_daily_test_waits_for_a_settled_quiet_unmetered_line(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.daily_check()
    assert w.tester.starts == 0                      # just connected
    w.not_before = 0
    w.down.extend([5e6] * 62)
    w.daily_check()
    assert w.tester.starts == 0                      # somebody is downloading
    w.down.extend([0] * 62)
    monkeypatch.setattr(A, "metered", lambda: True)
    w.daily_check()
    assert w.tester.starts == 0                      # mobile data
    monkeypatch.setattr(A, "metered", lambda: False)
    w.daily_check()
    assert w.tester.starts == 1 and not w.open       # quiet: the panel does not unfold
    w.set_test_result(GOOD, "")
    assert w.said == [] and w.speeds.last["auto"]    # good: kept, nobody disturbed
    w.not_before = 0
    w.daily_check()
    assert w.tester.starts == 1                      # done for now
    again = daily(tmp_path, monkeypatch)
    again.not_before = 0
    again.daily_check()
    assert again.tester.starts == 0                  # also after a restart


def test_slow_result_is_confirmed_before_the_alert(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.not_before = 0
    w.daily_check()
    w.set_test_result(BAD, "")
    assert w.said == [] and w.recheck and w.not_before > time.monotonic() + 100
    w.not_before = 0
    w.daily_check()
    assert w.tester.starts == 2
    w.set_test_result(BAD, "")
    assert len(w.said) == 1 and w.said[0][0] == T["slow_title"] and not w.daily_due()
    for code in LANGUAGES:
        w.set_language(code)
        w.show_report()
        assert T["t_other"] in w._report_window.text
        w._report_window.grab()
    T.set("en")


def test_daily_failure_retries_and_switch_off(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.not_before = 0
    w.daily_check()
    w.set_test_result(None, "failed")
    assert w.said == [] and w.test_note == "" and w.daily_due() and w.not_before > time.monotonic()
    w.set_test_hours(0)
    w.not_before = 0
    w.daily_check()
    assert w.tester.starts == 1


def test_manual_test_never_alerts(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.start_speed_test()
    w.set_test_result(BAD, "")
    assert w.said == [] and w.open and w.report.slow
    w._history_window = None
    w.show_history()
    w._history_window.clear()
    assert not w.report.problems


def test_vpn_reconnect_is_quiet_but_a_real_drop_is_not(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.set_nic("nordlynx", True, "192.168.1.2")
    w.set_nic("wlan0", False, "192.168.1.2")
    assert w.said == [] and w._drop.isActive() and w.vpn is False    # the light is red at once
    w.set_nic("nordtun", True, "192.168.1.2")
    assert w.said == [] and not w._drop.isActive()                   # only reconnected
    w.set_nic("wlan0", False, "192.168.1.2")
    w.vpn_dropped()
    assert [x[0] for x in w.said] == [T["vpn_down"]]
    w.set_nic("nordtun", True, "192.168.1.2")
    assert [x[0] for x in w.said] == [T["vpn_down"], T["vpn_up"]]


def test_drop_while_offline_waits(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.set_nic("nordlynx", True, None)
    w.set_nic("wlan0", False, None)
    w.set_nic(None, None, None)
    w.vpn_dropped()
    assert w.said == [] and w._drop.isActive()


def test_old_address_disappears_when_the_network_changes(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.set_nic("nordlynx", True, "192.168.1.2")
    assert w.addr is None and w.place_text() == T["wait"]
    w.set_ip("203.0.113.9", Geo("DE", "X", "VPN Ltd"))
    w.set_nic("nordlynx", True, "192.168.1.2")                       # refreshed by hand
    assert w.addr == "203.0.113.9"


def test_watcher_sees_vpn_while_lookups_hang(monkeypatch):
    now = {"nic": "nordlynx", "number": 7}
    ips = {"nordlynx": "10.5.0.2", "wlan0": "192.168.0.114"}
    monkeypatch.setattr(A, "LOCAL_EVERY", 0.05)
    monkeypatch.setattr(A.net, "local_ip", lambda: ips[now["nic"]])
    monkeypatch.setattr(A.net, "active_nic", lambda ip: now["nic"])
    monkeypatch.setattr(A.socket, "if_nametoindex", lambda n: now["number"])
    monkeypatch.setattr(A.probe, "is_vpn", lambda n, ip=None: n != "wlan0")
    monkeypatch.setattr(A.probe, "lan_ip", lambda *a: None)
    monkeypatch.setattr(A.probe, "wifi_name", lambda: "")
    monkeypatch.setattr(A.probe, "real_resolver", lambda s: None)
    monkeypatch.setattr(A.net, "dns_servers", lambda ip: [])
    monkeypatch.setattr(A.net.GeoLookup, "__call__", lambda self, ip: Geo("DE", "X", ip))

    def public_ip():
        if now["nic"] == "wlan0":
            time.sleep(1.5)          # hangs, and is answered over the next route
        return f"203.0.113.{now['number']}"
    monkeypatch.setattr(A.net, "public_ip", public_ip)
    w, seen, ips_seen = A.Watcher(), [], []
    w.adapter.connect(lambda nic, vpn, lan: seen.append(vpn))
    w.ip.connect(lambda ip, geo: ips_seen.append(ip))

    def spin(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            qt.processEvents()
            time.sleep(0.01)
    w.start()
    spin(0.4)
    now.update(nic="wlan0", number=2)
    spin(0.3)
    now.update(nic="nordlynx", number=8)        # same name and address, new adapter
    spin(0.3)
    assert seen == [True, False, True]          # although the lookup still hangs
    spin(1.6)
    assert ips_seen == ["203.0.113.7", "203.0.113.8"]
    now.update(number=9)                        # another server in the same tunnel setup
    spin(0.4)
    assert ips_seen[-1] == "203.0.113.9"
    w.stop()


def test_connections_in_panel_and_window(tmp_path, monkeypatch):
    from sysnet.conns import Flow, Snapshot
    w = daily(tmp_path, monkeypatch)
    w.names.site = lambda ip: {"142.250.1.1": "Google"}.get(ip, "")
    w.toggle_details(True)
    w.set_app(Snapshot([Flow("firefox", "TCP", "142.250.1.1", 443, 9000, 10),
                        Flow("", "TCP", "9.9.9.9", 22, 5, 700)], "187.0.0.1:443", True))
    assert w.server_text("down") == ("Google", "142.250.1.1:443")
    assert w.server_text("up") == ("", "9.9.9.9:22")
    assert w.app_text().startswith("firefox")
    for code in LANGUAGES:
        w.set_language(code)
        w.show_flows()
        assert w._flows_window.table.item(0, 5).text() == "443 · HTTPS"
        assert "187.0.0.1:443" in w._flows_window.head.text()
        w.grab()
        w._flows_window.grab()
    T.set("en")
    w.flows.unseen = {"down": 5e6, "up": 0}         # a big QUIC download that ss cannot see
    assert w.server_text("down")[0] == T["udp"] and w.app_text().startswith(T["udp"])
    w.flows.flows.append(Flow("chrome", "UDP", "142.250.1.1", 443, None, None))
    assert w.server_text("down")[1] == "142.250.1.1:443" and w.app_text().startswith("chrome (UDP)")
    w.toggle_hidden(True)
    assert w.server_text("down") == ("•••", "")     # hidden before sharing the screen
    w.set_app(Snapshot([Flow("chrome", "TCP", "142.250.1.1", 443, None, None)], "", False))
    w.toggle_hidden(False)
    assert w.server_text("up") == (T["flow_click"], "") and "1" in w.app_text()


def test_connections_are_read_only_while_visible(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)

    class M:
        want_app = False
    w.meter = M()
    w.show_flows()
    assert w.meter.want_app
    w._flows_window.close()
    qt.processEvents()
    assert not w.meter.want_app
    w.toggle_details(True)
    assert w.meter.want_app


def test_automatic_test_every_three_hours_and_old_setting(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    assert w.test_hours == 3
    ago = lambda h: (datetime.now() - timedelta(hours=h)).isoformat(timespec="seconds")
    w.cfg.setValue("daily_last", ago(2.9))
    assert not w.daily_due()
    w.cfg.setValue("daily_last", ago(3.1))
    assert w.daily_due()
    menu = w.build_menu(QMenu())
    box = next(a.menu() for a in menu.actions() if a.text() == T["settings"])
    sub = next(a.menu() for a in box.actions() if a.text() == name("daily"))
    assert [a.isChecked() for a in sub.actions()] == [False, False, True, False, False, False]
    w.cfg.remove("test_hours")
    w.cfg.setValue("daily_test", False)            # switched off in an older version: stays off
    assert make(tmp_path).test_hours == 0


def test_the_same_trouble_is_reported_once(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)

    def bad_round():
        for _ in range(2):                         # slow results are measured twice
            w.test_auto = True
            w.set_test_result(BAD, "")
    bad_round()
    bad_round()
    assert len(w.said) == 1
    w.cfg.setValue("told_last", (datetime.now() - timedelta(hours=13)).isoformat())
    bad_round()
    assert len(w.said) == 2
    w.test_auto = True
    w.set_test_result(GOOD, "")                    # fine again, so the next trouble is news
    bad_round()
    assert len(w.said) == 3


def test_speed_report(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    now = datetime.now()
    w.show_history(0)
    w._history_window.grab()                       # no tests yet
    for i in range(40):
        w.speeds.record({**GOOD, "down": 90 - i % 8 * 5}, "X", i % 2, now - timedelta(hours=3 * (40 - i)))
    for code in LANGUAGES:
        w.set_language(code)
        w.show_history(0)
        report = w._history_window.speed_report
        report.period.setCurrentIndex(3)
        assert report.rows[0][:2] == [T["all_tests"], "40"] and T["evening"] in report.text()
        report.vpn.setCurrentIndex(1)
        assert report.rows[0][1] == "20"
        report.chart.at = 3
        w._history_window.grab()
    report.period.setCurrentIndex(0)
    assert 3 <= len(report.entries) <= 4
    T.set("en")


def test_blocking_from_the_connections_list(tmp_path, monkeypatch):
    if not A.block.supported():
        return
    monkeypatch.setattr(A.block, "ROOT", tmp_path)
    asked = []

    def fake_root(*args):
        asked.append(args)
        if args[0] == "add":
            A.block.set_state([{"kind": "ip", "target": args[1],
                                 "until": time.time() + int(args[2]) if int(args[2]) else None}])
        else:
            A.block.state_file().unlink()
        return True, ""

    def settle():
        end = time.monotonic() + 5
        while w.block_busy and time.monotonic() < end:
            qt.processEvents()
        assert not w.block_busy
    monkeypatch.setattr(A.block, "ask_root", fake_root)
    questions, answer = [], [QMessageBox.StandardButton.No]
    monkeypatch.setattr(A.QMessageBox, "question", lambda *a: questions.append(a[2]) or answer[0])
    w = daily(tmp_path, monkeypatch)
    w.names.owner = lambda ip: {"104.16.1.1": "Cloudflare"}.get(ip, "example.com")
    w.set_dns(["10.0.0.1"])
    w.show_flows()
    menu = w._flows_window.build_menu("198.51.100.7")
    menu.actions()[1].menu().actions()[0].trigger()
    settle()
    assert asked == [("add", "198.51.100.7", "900")] and not questions
    assert w._block_window.table.item(0, 0).text() == "198.51.100.7"
    assert w._block_window.table.item(0, 3).text() == "15 min"
    w.block_target("104.16.1.1", 0)                # shared by many sites: asks, and No means no
    w.block_target("10.0.0.0/24", 0)               # contains the DNS server
    assert len(questions) == 2 and len(asked) == 1
    w.block_target("127.0.0.1", 0)
    assert w._block_window.status.text() == T["block_bad"] and len(asked) == 1
    for code in LANGUAGES:
        w.set_language(code)
        w.show_blocks("example.com")
        w._block_window.grab()
    T.set("en")
    win = w._block_window
    win.input.clear()
    assert win.go.text() == T["block_go"]
    win.add()
    assert win.status.text() == T["block_empty"]
    win.table.selectRow(0)                         # the same button now changes the time
    assert win.go.text() == T["block_change"]
    win.period.setCurrentIndex(len(A.BLOCK_FOR) - 1)
    win.go.click()
    settle()
    assert asked[-1] == ("add", "198.51.100.7", "0") and len(questions) == 2
    w._block_window.table.selectRow(0)
    assert T["block_change"] == w._block_window.build_menu().actions()[0].text()
    w._block_window.build_menu().actions()[0].menu().actions()[1].trigger()
    settle()
    assert asked[-1] == ("add", "198.51.100.7", "3600")
    w._block_window.input.setText("example.org")
    assert w._block_window.go.text() == T["block_go"]       # typing means a new block
    w._block_window.table.selectRow(0)
    w._block_window.remove()
    settle()
    assert asked[-1] == ("remove", "198.51.100.7") and w._block_window.table.rowCount() == 0


IPSUM = "# head\n203.0.114.9\t8\n104.16.9.9\t1\n"


def rated(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.lists = A.risk.Lists(tmp_path, get=lambda host, path: IPSUM if "ipsum" in path else '{"cidr":"5.5.0.0/16"}')
    w.lists.refresh(wait=True)
    return w


def test_risky_address_is_red_and_reported_once(tmp_path, monkeypatch):
    from sysnet.conns import Flow, Snapshot
    w = rated(tmp_path, monkeypatch)
    w.toggle_details(True)
    w.show_flows()
    snap = Snapshot([Flow("brave", "TCP", "104.16.9.9", 443, 9000, 10), Flow("evil", "TCP", "203.0.114.9", 4444, 5, 9),
                     Flow("brave", "TCP", "198.18.2.14", 443, 1, 1)], "", True)
    w.set_app(snap)
    table = w._flows_window.table
    assert [table.item(y, 2).text() for y in range(3)] == ["● 10/10", "● 4/10", "—"]      # the bad one first
    assert table.item(0, 3).foreground().color() == A.WARN and table.item(0, 2).toolTip().startswith("On 8 public")
    assert table.item(2, 1).text() == "VPN/proxy" and "Cloudflare" in table.item(1, 1).text()
    assert len(w.said) == 1 and "203.0.114.9:4444" in w.said[0][1]
    w.risk_quiet = 0
    w.set_app(snap)
    assert len(w.said) == 1 and "203.0.114.9" in make(tmp_path).risk_told      # also after a restart
    assert not w.side_risky("down") and w.grab()
    w.toggle_risk(False)
    w.risk_told, w.risk_quiet = {}, 0
    w.set_app(snap)
    assert len(w.said) == 1 and table.item(0, 2).text() == "—"


def test_website_name_is_offered_when_blocking_its_address(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.names.sites = SiteMap(names=["www.chat.example", "api.chat.example"], resolve=lambda n: ["104.18.32.47", "0.0.0.0"])
    w.names.sites.refresh(wait=True)
    assert w.site_text("104.18.32.47") == "chat.example, api.chat.example"
    assert w.site_text("104.18.32.48") == T["behind"].format(owner="Cloudflare")
    asked, sent = [], []
    monkeypatch.setattr(w, "change_blocks", lambda *a: sent.append(a))
    monkeypatch.setattr(A.Panel, "ask_site", staticmethod(lambda ip, site, parent: asked.append((ip, site)) or answer))
    for answer in ("chat.example", "104.18.32.47", ""):
        w.block_target("104.18.32.47", 60)
    assert asked[0] == ("104.18.32.47", "chat.example")
    assert sent == [("add", "chat.example", "60"), ("add", "104.18.32.47", "60")]
    if A.block.supported():
        w.show_flows()
        texts = [a.text() for a in w._flows_window.build_menu("104.18.32.47").actions()]
        assert T["block_ip"].format(ip="chat.example") in texts


REPORT = {"summary": "One <b>problem</b>.", "problems": [
    {"id": "open-port", "title": "Port 23 is open", "severity": 7, "why": "telnet <script>", "evidence": "open_ports: 23",
     "fix": ["Turn it off"], "confidence": "high", "technique": "T1021", "verify": ["ss -tln"]},
    {"id": "small", "title": "Small thing", "severity": 2, "why": "x", "evidence": "", "fix": []}],
    "reviewed": [{"app": "<i>x", "destination": "Google", "verdict": "suspicious", "note": "n"},
                 {"app": "y", "destination": "Z", "verdict": "odd", "note": "n"}], "tokens": [12345, 678]}


def test_ai_is_off_until_switched_on_and_reports(tmp_path, monkeypatch):
    from sysnet import ai
    w = rated(tmp_path, monkeypatch)
    w.geo = Geo("DE", "Munich", "HomeNet")
    w.set_wifi("SecretWifi")
    w.analyst.keys.tool = None
    calls = []

    def fake(known, sources, provider="", model="", language="", **_):
        calls.append((known, provider, model, language))
    monkeypatch.setattr(w.analyst, "start", fake)
    w.care()
    assert not w.ai_on and calls == []                       # default: nothing is sent
    w.show_ai()
    win = w._ai_window
    win.on.click()
    assert not w.ai_on and not win.on.isChecked()            # impossible without a key
    win.analyse()
    assert calls == []
    win.key.setText("sk-test")
    win.save.click()
    w.cfg.sync()
    assert w.analyst.keys.get("claude") == "sk-test" and "sk-test" not in (tmp_path / "x.ini").read_text()
    w.care()
    assert calls == []                                       # a key alone does not switch it on
    win.on.click()
    assert w.ai_badge()[0] == "AI"
    w.care()
    w.care()
    assert len(calls) == 1 and calls[0][1:] == ("claude", "claude-haiku-5-5", "English")
    sent = json.dumps(calls[0][0])
    assert not [x for x in ("203.0.113.1", "192.168.1.2", "SecretWifi", "sk-test") if x in sent]
    w.ai_done(json.loads(json.dumps(REPORT)), "", False)
    assert w.said[-1][0] == "Port 23 is open" and len(w.said) == 1 and w.ai_badge()[0] == "7/10"
    w.ai_done(json.loads(json.dumps(REPORT)), "", False)
    assert len(w.said) == 1 and w.ai_facts()["reported_before"] == ["open-port"]
    w.ai_done({"summary": "ok", "problems": []}, "", False)
    w.ai_done(json.loads(json.dumps(REPORT)), "", False)     # solved and back again: news
    assert len(w.said) == 2 and len(w.reports.data) == 4
    for code in LANGUAGES:
        w.set_language(code)
        w.show_ai()
        w._ai_window.grab()
        page = w._ai_window.view.toPlainText()
        assert "<i>x" in page and T["ai_suspicious"] in page and T["ai_unclear"] in page and "12 345" in page
        assert T["ai_high"] in page and "T1021" in page and T["ai_verify"] in page
        w.grab()
        assert "<script>" in w._ai_window.view.toPlainText() and "<b>" in w._ai_window.view.toPlainText()
    T.set("en")
    w.show_ai()
    w._ai_window.provider.setCurrentIndex(1)                 # no key for ChatGPT: off again
    assert not w.ai_on and w.ai_model() == ai.PROVIDERS["openai"]["models"][0]
    w._ai_window.close()
    w.ai_done(None, "ChatGPT 401: bad key", True)
    w.ai_done(None, "ChatGPT 401: bad key", True)
    assert [s[0] for s in w.said].count(T["ai_failed"]) == 1


def test_analyst_thread(tmp_path, monkeypatch):
    from sysnet import ai
    a = A.Analyst(ai.Keys(tmp_path))
    a.keys.tool = None
    a.keys.set("openai", "k")
    monkeypatch.setattr(ai, "system_facts", lambda: {"os": "x"})
    monkeypatch.setattr(ai, "connections", lambda *s: {"connections": []})
    monkeypatch.setattr(ai, "post", lambda *p: (429, '{"error": {"message": "slow down, k"}}'))
    got = []
    a.done.connect(lambda *x: got.append(x))
    a.facts.connect(got.append)

    def wait(n):
        end = time.monotonic() + 5
        while len(got) < n and time.monotonic() < end:
            qt.processEvents()
        assert len(got) == n and not a.busy
    a.start({"vpn": True}, ())
    wait(1)
    assert json.loads(got[0]) == {"vpn": True, "system": {"os": "x"}, "connections": []}
    a.start({}, (), "openai", "m")
    wait(2)
    assert got[1][0] is None and "429" in got[1][1] and got[1][2] is False


def test_ai_button_on_the_panel_and_flags(tmp_path, monkeypatch):
    from sysnet.conns import Flow, Snapshot
    w = daily(tmp_path, monkeypatch)
    w.countries.load()
    opened = []
    w.show_ai = lambda: opened.append(1)
    spot = QPointF(w.ai_rect().center())
    for kind, handler in ((QEvent.Type.MouseButtonPress, w.mousePressEvent), (QEvent.Type.MouseButtonRelease, w.mouseReleaseEvent)):
        handler(QMouseEvent(kind, spot, spot, Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton,
                            Qt.KeyboardModifier.NoModifier))
    assert opened == [1] and not w.ai_rect().intersects(w.arrow_rect()) and w.ai_badge()[0] == T["ai_badge"]
    w.toggle_details(True)
    w.show_flows()
    w.set_app(Snapshot([Flow("a", "TCP", "78.135.79.1", 443, 5, 9), Flow("b", "TCP", "192.168.0.9", 443, 1, 1)],
                       "187.40.49.46:443", True))
    table = w._flows_window.table
    assert table.item(0, 4).text() == "Türkiye" and not table.item(0, 4).icon().isNull()
    assert table.item(1, 4).text() == "—" and "(Germany)" in w._flows_window.head.text()
    w.grab()
    assert len(w.journal.rows) == 2


def test_traffic_report_window(tmp_path, monkeypatch):
    if not A.conns.LINUX:                  # the report needs the counters of Linux
        return
    from sysnet.conns import Flow, Snapshot
    w = daily(tmp_path, monkeypatch)
    w.names.sites = SiteMap(names=["chatgpt.com"], resolve=lambda n: ["104.18.32.47", "172.64.155.209"])
    w.names.sites.refresh(wait=True)
    w.show_traffic()
    assert w._traffic_window.head.text() == T["traffic_empty"]
    flows = [Flow("brave", "TCP", "104.18.32.47", 443, 1e6, 2e5), Flow("brave", "TCP", "172.64.155.209", 443, 1e6, 0),
             Flow("curl", "TCP", "78.135.79.1", 443, 10, 9e5), Flow("", "TCP", "104.16.9.9", 443, 1e5, 0),
             Flow("brave", "UDP", "142.250.1.1", 443, None, None)]
    w.set_app(Snapshot(flows, "", True, 10, {"down": 5e6, "up": 0}))
    w.care()
    for code in LANGUAGES:
        w.set_language(code)
        w.show_traffic()
        t = w._traffic_window.table
        w._traffic_window.grab()
    w.set_language("en")
    w.show_traffic()
    win = w._traffic_window
    t = win.table

    def column(x):
        return [t.item(y, x).text() for y in range(t.rowCount())]
    assert column(0)[:2] == [T["udp"], "chatgpt.com"] and T["behind"].format(owner="Cloudflare") in column(0)
    y = column(0).index("chatgpt.com")
    assert [t.item(y, x).text() for x in (4, 5, 6)] == ["20.0 MB", "2.0 MB", "22.0 MB"] and "+1" in t.item(y, 1).text()
    assert "172.64.155.209" in t.item(y, 1).toolTip() and T["system"] in column(2)
    t.sortByColumn(5, A.Qt.SortOrder.DescendingOrder)               # who gets most of my data?
    assert t.item(0, 1).text() == "78.135.79.1" and t.item(0, 3).text() == "Türkiye"
    win.fill()
    assert t.item(0, 1).text() == "78.135.79.1"                     # the order survives a refresh
    if A.block.supported():
        texts = [a.text() for a in win.build_menu(win.row_at(column(0).index("chatgpt.com"))).actions()]
        assert T["block_ip"].format(ip="chatgpt.com") in texts
    win.search.setText("türk")
    assert t.rowCount() == 1 and "78.135.79.1" in win.text()
    win.search.clear()
    for k, n in ((1, 5), (2, 3), (3, 3)):                           # by IP, app, country
        win.by.setCurrentIndex(k)
        assert t.rowCount() == n, k
    monkeypatch.setattr(A.QMessageBox, "question", lambda *a: QMessageBox.StandardButton.Yes)
    win.clear()
    assert t.rowCount() == 0
    w.toggle_keep(False)
    w.set_app(Snapshot(flows, "", True, 10, {}))
    win.fill()
    assert t.rowCount() == 0 and win.head.text() == T["traffic_off"]


def test_ai_changes_need_approval_and_explain_themselves(tmp_path, monkeypatch):
    from sysnet.conns import Flow, Snapshot
    if not A.block.supported():
        return
    monkeypatch.setattr(A.block, "ROOT", tmp_path)
    w = daily(tmp_path, monkeypatch)
    w.set_dns(["9.9.9.9"])
    w.notify = False
    w.set_app(Snapshot([Flow("evil", "TCP", "5.6.7.8", 443, 10.0, 9e5)], "", True, 10))
    w.speeds.record(GOOD, "X", True)
    w.history.record("203.0.113.1", Geo("DE", "Munich", "HomeNet"), False)
    facts = w.ai_facts()
    assert facts["traffic_last_days"][0]["sent_mb"] == 9.0 and facts["speed_last_days"]["all_tests"]["n"] == 1
    assert facts["network_history"][0]["isp"] == "X" and "203.0.113.1" not in json.dumps(facts)
    asked = []

    def fake_root(*args):
        asked.append(args)
        if refuse:
            return False, ""
        A.block.set_state([{"kind": "ip", "target": s["target"], "until": None}
                           for s in json.loads(args[1]) if s["do"] == "add"])
        return True, ""
    monkeypatch.setattr(A.block, "ask_root", fake_root)

    def settle():
        end = time.monotonic() + 5
        while w.block_busy and time.monotonic() < end:
            qt.processEvents()

    def act(kind, target="", risk=0, confidence="medium"):
        return {"kind": kind, "target": target, "hours": 24 if target else 0, "reason": f"Because of <b>{kind}</b> {target}",
                "confidence": confidence, "risk": risk, "done": ""}
    report = {"summary": "s", "history": "Mostly evil traffic.", "problems": REPORT["problems"], "reviewed": [], "actions": [
        act("block", "5.6.7.8", 9), act("block", "6.6.6.6"), act("block", "9.9.9.9", 9, "high"), act("vpn_alert_on")]}
    w.ai_done(report, "", False)
    assert "3" in w.said[-1][1] and asked == [] and not w.notify         # only offered, nothing done
    w.show_ai()
    win = w._ai_window
    assert win.plan.rowCount() == 3                                      # the DNS server is not even offered
    states = [win.plan.item(y, 0).checkState() == A.Qt.CheckState.Checked for y in range(3)]
    assert states == [True, False, True] and "Mostly evil" in win.view.toPlainText()
    refuse = True
    win.apply.click()
    settle()
    assert len(asked) == 1 and win.status.text() == T["act_cancelled"] and not w.reports.data[-1]["actions"][0]["done"]
    assert not w.notify                                                  # "nothing was changed" is true
    refuse = False
    win.apply.click()
    settle()
    assert json.loads(asked[-1][1]) == [{"do": "add", "target": "5.6.7.8", "seconds": 86400}]
    done = [bool(a["done"]) for a in w.reports.data[-1]["actions"]]
    assert done == [True, False, True] and w.notify and win.status.text() == T["act_ok"]
    assert "✓" in win.plan.item(0, 0).text() and A.store.Reports(tmp_path).data[-1]["actions"][0]["done"]
    w.show_blocks()
    assert w._block_window.table.item(0, 4).text().startswith("AI: Because of <b>block")
    assert "&lt;b&gt;" in w._block_window.table.item(0, 4).toolTip()
    assert w.ai_facts()["past_investigations"][-1]["changes_made"] == ["block 5.6.7.8", "vpn_alert_on"]
    for code in LANGUAGES:
        w.set_language(code)
        w.show_ai()
        w._ai_window.grab()
    w.set_language("en")
    A.block.state_file().unlink()
    w.blocks_changed(True, "")
    assert w.reasons.data == {}                                          # forgotten together with the block


def test_browser_log_window_names_and_ai(tmp_path, monkeypatch):
    from sysnet import netlog
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    from test_netlog import EVENTS, write
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    from sysnet import browserwindow as B
    monkeypatch.setattr(B.QStandardPaths, "writableLocation", lambda *a: str(downloads))
    monkeypatch.setattr(netlog, "installed", lambda: [])
    w = rated(tmp_path, monkeypatch)
    w.vpn = True
    assert w.ai_facts()["browser_log"] is None
    w.show_browser()
    win = w._browser_window
    assert win.table.rowCount() == 0 and not win.save.isEnabled()

    def settle():
        end = time.monotonic() + 5
        while win.busy and time.monotonic() < end:
            qt.processEvents()
    (downloads / "broken.json").write_text("x")
    win.read(downloads / "broken.json")
    settle()
    assert win.status.text() == T["log_bad"]
    file = write(downloads / "chrome-net-export-log.json", *EVENTS)
    shift = int(time.time() * 1000) - 1_790_000_000_000 - 60_000
    file.write_text(file.read_text().replace("1790000000000", str(1_790_000_000_000 + shift)))
    os.utime(file, (time.time() + 5,) * 2)
    win.look()                                              # found in the downloads by itself
    settle()
    assert win.status.text() == T["log_ready"] and win.table.rowCount() == 4 and file.exists()
    assert "chat.example" in w.names.site("104.18.32.47") and "collect.example" in win.facts.text()
    facts = w.ai_facts()["browser_log"]
    assert facts["hosts"][0][0] == "chat.example" and "SECRET" not in json.dumps(facts)
    again = make(tmp_path)
    again.learn_sites()
    assert again.names.site("104.18.32.47") == "chat.example"                # still known after a restart
    win.search.setText("video")
    assert win.table.rowCount() == 1 and B.to_csv(w.browser_log).count("\n") == 5
    for code in LANGUAGES:
        w.set_language(code)
        w.show_browser()
        w._browser_window.grab()
    w.set_language("en")
    w.show_browser()
    if A.block.supported():
        assert len(w._browser_window.build_menu("chat.example").actions()) == 2
    w._browser_window.forget()
    assert w.browser_log == {} and "chat.example" not in w.names.site("104.18.32.47")
    from sysnet import ai
    ask = {"kind": "browser_log", "target": "", "hours": 0, "reason": "r", "confidence": "high"}
    assert ai.allowed_actions([ask], {"browser_log": None}) and not ai.allowed_actions([ask], {"browser_log": facts})
    opened = []
    w.show_browser = lambda: opened.append(1)
    w.apply_actions([{**ask, "done": "", "risk": 0}])
    assert opened == [1]                                     # approving it only opens the window


def test_details_and_app_block(tmp_path, monkeypatch):
    from sysnet import programs
    w, asked = make(tmp_path), []
    monkeypatch.setattr(A.block, "supported", lambda: True)
    monkeypatch.setattr(A.block, "ask_root", lambda *a: (asked.append(a), (True, ""))[1])
    monkeypatch.setattr(A.QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(A.QMessageBox, "warning", lambda *a, **k: asked.append("refused"))
    flow = A.conns.Flow("nordvpnd", "TCP", "104.16.0.1", 443, 0.0, 0.0, 4321, "/usr/sbin/nordvpnd", "root",
                        "/system.slice/nordvpnd.service")
    w.identifier = programs.Identifier(lambda *a: {"app": "nordvpnd", "package": "nordvpn", "maker": "NordVPN", "description": "NordVPN Daemon",
                                                   "service": "nordvpnd.service", "exe": "/usr/sbin/nordvpnd"})
    side = A.conns.Flow("x", "TCP", "9.9.9.9", 443, beside="bypass")
    w.set_app(A.conns.Snapshot(flows=[flow], beside=[side], rated=True, seconds=2, full=True))
    w.show_flows()
    t = w._flows_window.table
    assert "nordvpnd" in t.item(0, 0).text() and "root" in t.item(0, 0).toolTip() and T["way_bypass"] in t.item(1, 1).text()
    assert not w._flows_window.view.isVisible()
    assert any(T["block_app"].format(app="nordvpnd") == a.text() for a in w._flows_window.build_menu(flow.ip, flow).actions())
    w.show_details(flow)
    d = w._detail_windows[0]
    end = time.time() + 5
    while not d.facts and time.time() < end:
        time.sleep(0.01)
        d.fill()
    assert "NordVPN Daemon" in d.text.text() and T["v_package"].format(package="nordvpn") in d.text.text()
    w.block_app(flow, 900)
    while w.block_busy and time.time() < end:
        qt.processEvents()
    assert asked == [("add", "/usr/sbin/nordvpnd", "900")]
    w.block_app(A.conns.Flow("systemd", "TCP", "1.1.1.1", 1, exe="/usr/lib/systemd/systemd"), 0)
    assert asked[-1] == "refused"


def test_kill_switch_needs_a_vpn(tmp_path, monkeypatch):
    w, asked, told = make(tmp_path), [], []
    monkeypatch.setattr(A.QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(A.QMessageBox, "information", lambda *a, **k: told.append(a[2]))
    monkeypatch.setattr(w, "root_step", lambda *a: asked.append(a))
    w.set_kill(True)
    assert told == [T["kill_first"]] and not asked
    w.set_nic("nordlynx", True, "192.168.1.2")
    w.set_kill(True)
    w.set_kill(False)
    assert asked == [("kill", "nordlynx"), ("kill", "off")]
    w.kill_on, w.alerts = True, []
    monkeypatch.setattr(w, "alert", lambda title, *a, **k: w.alerts.append(title))
    w.vpn = False
    w.vpn_dropped()
    assert w.alerts == [T["vpn_cut"]]
    w.loaded, w.addr = True, None
    assert w.ip_text() == T["kill_cut"]
    w.grab()


def test_security_window_in_every_language(tmp_path, monkeypatch):
    from sysnet import health, lan
    w = make(tmp_path)
    monkeypatch.setattr(w, "check_health", lambda: None)
    checks = [health.Check(k, 10, s, "4", "cmd" if s == "bad" else "", "kill_on" if s == "bad" else "")
              for k, s in (("kill", "bad"), ("updates", "mid"), ("disk", "good"), ("boot", "unknown"))]
    w.set_health(checks)
    w.programs.add(A.conns.Snapshot(flows=[A.conns.Flow("curl", "TCP", "1.1.1.1", 443, exe="/usr/bin/curl")], rated=True, seconds=1))
    phone = lan.Device("d2:00:00:00:00:02", "192.168.0.7", private=True)
    w.set_devices([lan.Device("aa:00:00:00:00:01", "192.168.0.1", kind="router")])
    w.devices.watch("aa:00:00:00:00:01", True)
    alerts = []
    monkeypatch.setattr(w, "alert", lambda title, text, report="": alerts.append((title, report)))
    w.set_devices([lan.Device("aa:00:00:00:00:01", "192.168.0.1", kind="router"), phone])
    assert alerts == [(T["lan_title"], "lan")]
    for code in LANGUAGES:
        w.set_language(code)
        w.show_safety(2)
        s = w._safety_window
        s.grab()
        assert "50" in s.number.text() and s.table.rowCount() == 4 and not s.fix.isHidden()
        assert s.lan_table.item(1, 6).text() == T["lan_new"] and s.watch.isChecked()
        assert s.programs.item(0, 0).text() == "curl"
        menu = w.build_menu(QMenu())
        assert any(a.menu() and "(50/100)" in a.text() for a in menu.actions())
    s.lan_table.selectRow(1)
    s.do_trust()
    assert s.lan_table.item(1, 6).text() == T["lan_known"]
    s.program_flow(0)
    T.set("en")


def test_new_program_is_reported(tmp_path, monkeypatch):
    w, told = make(tmp_path), []
    monkeypatch.setattr(w, "alert", lambda title, text, report="": told.append((title, text, report)))
    e = {"name": "updater", "ip": "203.0.113.9", "port": 4444, "exe": "/home/x/.cache/updater", "package": ""}
    w.tell_program([e])
    w.toggle_new(False)
    w.tell_program([e])
    assert len(told) == 1 and "updater" in told[0][0] and "/.cache/updater" in told[0][1] and told[0][2] == "programs"


def test_ai_may_only_block_known_programs(tmp_path):
    from sysnet import ai
    facts = {"vpn": True, "sysnet_settings": {"kill_switch": False}, "programs": {"updater": [{"program": "~/x"}], "nordvpnd": [{"service": "n"}]}}
    want = [{"kind": k, "target": t, "hours": 2, "reason": "r", "confidence": "high"} for k, t in
            (("block_app", "updater"), ("block_app", "nordvpnd"), ("block_app", "other"), ("kill_switch_on", "evil"))]
    got = ai.allowed_actions(want, facts)
    assert [(a["kind"], a["target"], a["hours"]) for a in got] == ([("block_app", "updater", 2), ("kill_switch_on", "", 0)] if ai.LINUX else [])
    w = make(tmp_path)
    w.nic = "nordlynx"
    w.journal.add(A.conns.Snapshot(flows=[A.conns.Flow("updater", "TCP", "1.1.1.1", 1, exe="/opt/updater", unit="/user.slice/a.scope")]))
    for a in got:
        assert w.action_text(a)
    if got:
        assert [w.root_word(a) for a in got] == [{"do": "add", "target": "/opt/updater", "seconds": 7200}, {"do": "kill_on", "target": "nordlynx"}]


def test_new_ip_button(tmp_path, monkeypatch):
    w, told, answer = make(tmp_path), [], [(True, "Connected")]
    monkeypatch.setattr(A.newip, "change", lambda own="": (told.append(own), answer[0])[1])
    monkeypatch.setattr(w, "alert", lambda *a, **k: told.append(a))
    w.loaded = True
    w.set_ip("203.0.113.1", Geo("DE", "Munich", "X"))

    def click():
        spot = QPointF(w.new_rect().center())
        for kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
            qt.sendEvent(w, QMouseEvent(kind, spot, spot, Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier))
        end = time.time() + 5
        while w.newip_busy and not w._newip_wait.isActive() and time.time() < end:
            qt.processEvents()
    click()
    assert w.newip_busy and w.place_note()[0] == T["ip_busy"]
    w.set_ip("203.0.113.1", None)                      # still the old one
    assert w.newip_busy
    w.set_ip("203.0.113.2", Geo("SE", "Oslo", "Y"))
    assert not w.newip_busy and not w._newip_wait.isActive() and w.fresh_until > time.monotonic()
    click()
    w.newip_over()
    assert w.place_note()[0] == T["ip_same"] and told == ["", ""]
    answer[0] = (False, "sudo: a terminal is required")
    click()
    w.newip_over()
    assert told[-1] == (T["ip_failed"], "sudo: a terminal is required")
    answer[0] = (None, "")
    monkeypatch.setattr(A.QInputDialog, "getText", lambda *a: ("", False))
    click()
    assert not w.newip_busy


def test_header_fits_in_every_language(tmp_path):
    w = make(tmp_path)
    w.loaded = True
    w.set_ip("255.255.255.255", Geo("DE", "Munich", "X"))
    for code in LANGUAGES:
        w.set_language(code)
        assert w.ip_rect().left() < w.new_rect().left() and w.new_rect().right() < w.ai_rect().left(), code
        assert w.ai_rect().right() + 2 < w.menu_rect().left() and w.menu_rect().right() < A.W - 8, code
        img = w.grab().toImage()
        colors = {img.pixelColor(x, y).name() for x in range(A.PAD, A.W - A.PAD) for y in range(10, 90, 3)}
        assert len(colors) > 50                        # something is really drawn
    T.set("en")


def test_own_picture_on_the_ai_button(tmp_path):
    w = make(tmp_path)
    robot = w.ai_icon.toImage()
    picture = A.QPixmap(300, 200)
    picture.fill(A.QColor("#123456"))
    picture.save(str(tmp_path / "mine.png"))
    w.set_ai_icon(str(tmp_path / "mine.png"))
    assert w.ai_icon.toImage().pixelColor(5, 5).name() == "#123456" and make(tmp_path).ai_icon.width() == 128
    w.set_ai_icon(str(tmp_path / "missing.png"))       # not a picture: nothing changes
    assert w.ai_icon.width() == 128
    w.set_ai_icon()
    assert w.ai_icon.toImage() == robot


def test_system_window(tmp_path, monkeypatch):
    from sysnet.sysinfo import Battery, Disk, Look, Process
    from collections import namedtuple
    M = namedtuple("M", "total available percent used free")
    w, asked, ended = make(tmp_path), [], []
    monkeypatch.setattr(A.block, "supported", lambda: True)
    monkeypatch.setattr(A.block, "ask_root", lambda *a: (asked.append(a), (True, ""))[1])
    monkeypatch.setattr(A.sysinfo, "end", lambda p, force: (ended.append((p.pid, force)), "")[1])
    monkeypatch.setattr(A.sysinfo, "start_ticks", lambda pid: "77")
    monkeypatch.setattr(A.QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    p = [Process(10, "brave", "cy", 6, 5e8, 20, "sleeping", 1.0, mine=True), Process(11, "brave", "cy", 3, 2e8, 9, "running", 2.0, mine=True),
         Process(9, "nordvpnd", "root", 0.5, 1e8, 30, "sleeping", 3.0), Process(12, "ptyxis", "cy", 7, 1e8, 5, "sleeping", 4.0, mine=True)]
    look = Look(15, [14.0] * 8, 65.0, [64.0] * 8, 3.4, (2.1, 2.3, 2.4), M(16e9, 8e9, 50.0, 8e9, 1e9), M(8e9, 7e9, 10.0, 1e9, 7e9),
                [Disk("/", 500 * 10**9, 200 * 10**9, 300 * 10**9)], Battery(82, "discharging", 3.4, 9.1, 86.0, 44.0, 51.0, 312), p)
    w.toggle_details(True)
    w.set_system(look)
    assert "CPU 15% 65°C" in w.system_text() and "82%" in w.system_text()
    for code in LANGUAGES:
        w.set_language(code)
        w.show_system()
        s = w._system_window
        s.view.resize(960, 290)
        s.grab()
        assert s.table.item(0, 0).text() == "brave  ×2" and "86" in s.view.battery_lines()[1][0]
        assert T["b_left"].split("{")[0].strip() in s.view.battery_lines()[0][0]
    s.table.selectRow(0)
    w.set_system(look)                                     # the selection survives an update
    s.end(False)
    assert ended == [(10, False), (11, False)] and not asked
    s.by_program.setChecked(False)
    assert s.table.rowCount() == 4 and s.table.item(0, 0).text() == "ptyxis"
    s.search.setText("nord")
    s.table.selectRow(0)
    assert s.build_menu().actions()
    s.end(True)
    end = time.time() + 5
    while w.block_busy and time.time() < end:
        qt.processEvents()
    assert asked == [("kill-process", "9", "77")]
    w.set_app(A.conns.Snapshot(flows=[A.conns.Flow("brave", "TCP", "1.1.1.1", 443, 5e5, 1.0)], rated=True, seconds=2))
    spot = QPointF(w.app_rect().center())
    for kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
        qt.sendEvent(w, QMouseEvent(kind, spot, spot, Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier))
    assert s.search.text() == "brave" and s.table.rowCount() == 2
    w.grab()
    T.set("en")


def test_heat_alarm(tmp_path, monkeypatch):
    w, told = make(tmp_path), []
    monkeypatch.setattr(w, "alert", lambda title, text, report="": told.append((title, text, report)))
    w.tell_heat(82.2, "brave", 40, True)
    assert "82" in told[0][0] and "10" in told[0][1] and "80" in told.pop()[1]
    w.tell_heat(94.4, "brave", 81.6)
    assert "94" in told[0][0] and "brave" in told[0][1] and "82" in told[0][1] and told[0][2] == "system"
    w.set_heat_limit(80)
    assert make(tmp_path).heat.limit == 80
    menu = w.build_menu(QMenu())
    box = next(a.menu() for a in menu.actions() if a.text() == T["settings"])
    sub = next(a.menu() for a in box.actions() if a.text() == name("heat_alarm"))
    assert [a.isChecked() for a in sub.actions()] == [False, False, True, False, False, False]


def test_rows_are_where_the_mouse_expects_them(tmp_path):
    w = make(tmp_path)
    w.toggle_details(True)
    assert w.app_rect().top() == 36 + A.APP_ROW * 16 and w.system_rect().top() == 36 + 11 * 16
    assert w.system_rect().bottom() < w.height() - 66


def test_menu_button(tmp_path, monkeypatch):
    w, opened = make(tmp_path), []
    monkeypatch.setattr(w, "show_features", lambda: opened.append("all"))
    for code in LANGUAGES:
        w.set_language(code)
        r = w.menu_rect()
        assert not any(r.intersects(x) for x in (w.arrow_rect(), w.ai_rect(), w.new_rect(), w.ip_rect())) and r.left() > A.W / 2
        w.grab()
    T.set("en")
    spot = QPointF(w.menu_rect().center())
    for kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
        qt.sendEvent(w, QMouseEvent(kind, spot, spot, Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier))
    assert opened == ["all"]


def test_temperature_report(tmp_path):
    w = make(tmp_path)
    now = time.time()
    w.show_system()
    r = w._system_window.report
    assert r.verdict.text() == T["t_empty"]
    clock = [now - 3 * 3600]
    w.heat_log._clock = lambda: clock[0]
    while clock[0] < now - 5:
        clock[0] += 5
        w.heat_log.add(62 if clock[0] % 3600 < 1800 else 84)
    for code in LANGUAGES:
        w.set_language(code)
        w.show_system()
        r = w._system_window.report
        w._system_window.tabs.setCurrentIndex(2)
        for i in range(4):
            r.period.setCurrentIndex(i)
            r.resize(900, 420)
            r.grab()
            assert "84 °C" in r.facts.text() and r.verdict.text() == T["t_toohot"] and r.chart.parts
    w.show_system("brave")
    assert w._system_window.tabs.currentIndex() == 0
    assert w.ai_heat()["highest"] == 84
    T.set("en")


def test_asks_once_whether_a_network_is_the_users(tmp_path, monkeypatch):
    w, asked, looked = make(tmp_path), [], []
    monkeypatch.setattr(w, "lan_place", lambda: ("wlan0", "192.168.0.5"))
    monkeypatch.setattr(A.lan, "gateway", lambda nic="": "192.168.0.1")
    monkeypatch.setattr(A.lan, "neighbours", lambda nic: {"192.168.0.1": router[0]})
    monkeypatch.setattr(w, "look_at_lan", lambda *a: looked.append(a))
    monkeypatch.setattr(A.QMessageBox, "show", lambda box: (asked.append(box), next(
        b for b in box.buttons() if b.text() == T["lan_own" if yes else "lan_not_own"]).click()))
    router, yes = ["aa:1"], True
    for _ in range(4):
        w.ask_network()
    assert len(asked) == 1 and looked and w.devices.watched("aa:1")
    router[0], yes = "bb:2", False
    for _ in range(4):
        w.ask_network()
    assert len(asked) == 2 and len(looked) == 1 and not w.devices.watched("bb:2") and w.devices.watched("aa:1")


def test_battery_that_cannot_be_right(tmp_path):
    from sysnet.sysinfo import Battery, Look
    from sysnet.syswindow import Overview
    v = Overview("x")
    v.look = Look(battery=Battery(99, "full", health=100.0, full_wh=51, new_wh=51, cycles=1242))
    lines = [t for t, _ in v.battery_lines()]
    assert T["b_unsure"] in lines[1] and "1242" in lines[1] and "100" in lines[2]
    v.look.battery.measured = 33
    lines = v.battery_lines()
    assert "65" in lines[1][0] and T["b_measured"] in lines[1][0] and "33" in lines[2][0] and lines[1][1] == A.MAYBE


def settle(past):
    end = time.time() + 20
    while past.busy and time.time() < end:
        qt.processEvents()
        time.sleep(0.005)
    assert not past.busy


def test_history_top_beacons_and_json(tmp_path, monkeypatch):
    from sysnet.flowlog import Entry
    w = make(tmp_path)
    now = time.time()
    log = w.flow_log
    log._new = [Entry(now - 60 * i, now - 60 * i, True, "evil", "TCP", "203.0.114.9", 4444, exe="/tmp/evil", brief=True) for i in range(1, 40)]
    log._new += [Entry(now - 700, now - 100, False, "brave", "TCP", "142.250.1.1", 443, exe="/usr/bin/brave", down=5000, up=70),
                 Entry(now - 9e5, now - 9e5, True, "old", "TCP", "9.9.9.9", 443, down=1, up=1)]
    log.save()
    log.name({"142.250.1.1": "google.com"})
    w.programs.data["seen"]["/tmp/evil"] = {"name": "evil", "exe": "/tmp/evil", "package": "", "first": now, "last": now}
    for code in LANGUAGES:
        T.set(code)
        w.show_flows()
        f = w._flows_window
        assert f.tabs.count() == 5 and f.past.bar.isHidden()
        f.tabs.setCurrentIndex(1)
        settle(f.past)
        assert not f.past.bar.isHidden() and f.past.table.rowCount() == 40
        f.past.period.setCurrentIndex(4)
        settle(f.past)
        assert f.past.table.rowCount() == 41 and any(f.past.table.item(y, 0).text().startswith("< ") for y in range(41))
        f.tabs.setCurrentIndex(2)
        settle(f.past)
        assert f.past.sites.item(0, 0).text() == "203.0.114.9" and f.past.sites.item(0, 1).text() == "39"
        assert f.past.ips.item(1, 0).text() in ("142.250.1.1", "9.9.9.9")
        f.tabs.setCurrentIndex(3)
        settle(f.past)
        assert f.past.beacons.rowCount() == 1 and T["b_bad"] in f.past.beacons.item(0, 0).text()
        assert T["b_loose"] in f.past.why.text() and "60" in f.past.why.text()
        f.grab()
        f.past.show_history_of("google.com")
        settle(f.past)
        assert f.tabs.currentIndex() == 1 and f.past.table.rowCount() == 1
        f.close()
    T.set("en")
    w.show_flows()
    past = w._flows_window.past
    w._flows_window.tabs.setCurrentIndex(1)
    settle(past)
    path = tmp_path / "out.json"
    monkeypatch.setattr(A.QMessageBox, "exec", lambda self: None)
    import sysnet.pastview as P
    monkeypatch.setattr(P.QFileDialog, "getSaveFileName", lambda *a: (str(path), ""))
    past.save()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data["connections"]) == 40 and data["top_sites"][0]["site"] == "google.com" and data["top_ips"][0]["ip"] == "203.0.114.9"
    assert data["regular_contacts"][0]["assessment"] == "suspicious" and data["regular_contacts"][0]["interval_seconds"] == 60
    monkeypatch.setattr(P.QMessageBox, "question", lambda *a: P.QMessageBox.StandardButton.Yes)
    past.clear()
    settle(past)
    assert past.table.rowCount() == 0 and past.head.text() == T["past_empty"]
    w._flows_window.close()


def test_a_long_history_does_not_stop_the_window(tmp_path, monkeypatch):
    """Three months of connections take seconds to read: the window goes on, and only the last question is answered"""
    w = make(tmp_path)
    asked = []

    def slow(by, since=0.0, text="", most=200):
        asked.append((by, text))
        time.sleep(0.4)
        return [{"key": text or "a.com", "ip": "1.1.1.1", "site": "a.com", "count": 1, "down": 1, "up": 1, "first": 1, "last": 2, "apps": [], "ips": 1}]
    monkeypatch.setattr(w.flow_log, "top", slow)
    w.show_flows()
    f = w._flows_window
    begin = time.time()
    f.tabs.setCurrentIndex(2)
    assert time.time() - begin < 0.3 and f.past.busy
    f.past.search.setText("b.org")
    f.past.fill()
    assert time.time() - begin < 0.35
    while not f.past.top_head.text() and time.time() - begin < 5:
        qt.processEvents()
    assert f.past.top_head.text() == T["wait"]
    settle(f.past)
    assert f.past.sites.item(0, 0).text() == "b.org" and len(asked) == 4
    f.tabs.setCurrentIndex(2)
    f.past.fill()
    f.close()                                                                    # while the answer is on its way
    settle(f.past)


def test_history_is_only_kept_if_wanted(tmp_path):
    w = make(tmp_path)
    flow = A.conns.Flow("a", "TCP", "1.1.1.1", 443)
    snap = A.conns.Snapshot(flows=[flow], links=[A.conns.Link("1.0.0.1:5 1.1.1.1:443", flow, 1, 1)], rated=True, seconds=2)
    w.toggle_keep(False)
    w.set_app(snap)
    w.name_traffic()
    assert not w.flow_log.path.exists()
    w.toggle_keep(True)
    w.set_app(snap)
    w.name_traffic()
    assert w.flow_log.count()[0] == 1


def test_a_click_on_lan_shows_the_devices(tmp_path, monkeypatch):
    from sysnet import lan
    w = make(tmp_path)
    looked, asked = [], []
    monkeypatch.setattr(w, "lan_place", lambda: ("wlan0", "192.168.0.5"))
    monkeypatch.setattr(w, "look_at_lan", lambda place, router="": looked.append(router))
    monkeypatch.setattr(w, "scan_lan", lambda parent=None: asked.append(1))
    monkeypatch.setattr(w, "check_health", lambda: None)
    monkeypatch.setattr(A.lan, "gateway", lambda nic="": "192.168.0.1")
    monkeypatch.setattr(A.lan, "neighbours", lambda nic: {"192.168.0.1": "aa:00:00:00:00:01"})
    w.toggle_details(True)
    w.set_nic("wlan0", False, "192.168.0.5")
    for kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
        spot = QPointF(w.lan_rect().center())
        qt.sendEvent(w, QMouseEvent(kind, spot, spot, Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier))
    assert asked == [1] and not looked                       # a network that nobody has claimed yet
    w.devices.decide("aa:00:00:00:00:01", False)
    w.show_lan()
    assert asked == [1] and not looked                       # not his network: the button is there, but nothing starts by itself
    w.devices.decide("aa:00:00:00:00:01", True)
    w.show_lan()
    assert looked == ["aa:00:00:00:00:01"]
    w.set_devices([lan.Device("aa:00:00:00:00:01", "192.168.0.1", kind="router", system="FRITZ!OS", certain=True, signs=["TTL 64"]),
                   lan.Device("d2:00:00:00:00:02", "192.168.0.7", private=True, system="os_phone")])
    t = w._safety_window.lan_table
    assert t.item(0, 2).text() == "FRITZ!OS" and "TTL 64" in t.item(0, 2).toolTip()
    assert t.item(1, 1).text() == "192.168.0.7" and t.item(1, 2).text() == T["os_likely"].format(os=T["os_phone"])
    w._safety_window.close()

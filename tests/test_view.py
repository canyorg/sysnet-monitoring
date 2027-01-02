"""Names behind connections, new programs, security checks, home network"""
import json
import struct
import sys
import time
from pathlib import Path

import pytest

from sysnet import block, conns, health, lan, programs
from sysnet.conns import Flow, Snapshot

NORD = ('ESTAB 0 0 10.8.0.2:50000 104.16.0.1:443 {}timer:(keepalive,11sec,0) ino:1001 sk:1a '
        'cgroup:/system.slice/nordvpnd.service <-> cubic bytes_acked:{} bytes_received:0\n')
WHO = 'users:(("nordvpnd",pid=4321,fd=37)) '


def looks(*texts, outside=None, wire=None, views=(None, None)):
    now = [0.0]
    c = conns.Connections(clock=lambda: now[0])
    for (tcp, udp), w, view in zip(texts, wire or (None, None), views):
        snap = c._linux(tcp, udp, outside, w, view)
        now[0] += 2
    return snap


def test_a_service_is_named_without_root():
    s = looks((NORD.format("", 0), ""), (NORD.format("", 800), ""))
    f = s.flows[0]
    assert (f.app, f.up, f.system, f.user, s.full) == ("nordvpnd", 400, True, "0", False)


def test_full_view_adds_file_and_user():
    view = {"counts": {}, "processes": {"4321": {"exe": "/usr/sbin/nordvpnd", "user": "root", "unit": "/system.slice/nordvpnd.service"}}}
    s = looks((NORD.format(WHO, 0), ""), (NORD.format(WHO, 0), ""), views=(view, view))
    assert (s.flows[0].exe, s.flows[0].user, s.flows[0].pid, s.full) == ("/usr/sbin/nordvpnd", "root", 4321, True)


@pytest.mark.parametrize("group,name", [
    ("/system.slice/nordvpnd.service", "nordvpnd"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-brave\\x2dbrowser-4711.scope", "brave-browser"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-org.mozilla.firefox-99.scope", "org.mozilla.firefox"),
    ("/user.slice/user-1000.slice/session-3.scope", ""), ("/system.slice/system-getty.slice/getty@tty1.service", "getty"),
    ("/", ""), ("unreachable:52", "")])
def test_unit_names(group, name):
    assert conns.unit_name(group) == name


def test_udp_is_counted_per_address_and_the_tunnel_stays_outside():
    udp = ('ESTAB 0 0 10.8.0.2:6000 142.250.1.1:443 users:(("brave",pid=5,fd=5)) uid:1000 ino:1 sk:1 cgroup:/user.slice/x.scope <->\n')
    tcp = ('ESTAB 0 0 192.168.0.5:5001 192.168.0.1:80 users:(("curl",pid=7,fd=5)) uid:1000 ino:2 sk:2 cgroup:/user.slice/x.scope <-> bytes_received:{0}\n'
           'ESTAB 0 0 192.168.0.5:5002 9.9.9.9:443 users:(("leaky",pid=8,fd=5)) uid:1000 ino:3 sk:3 cgroup:/user.slice/x.scope <-> bytes_acked:{0}\n')
    a = {"counts": {"nordlynx 142.250.1.1 443": [100, 100], "wlan0 185.1.2.3 51820": [0, 0]}, "processes": {}}
    b = {"counts": {"nordlynx 142.250.1.1 443": [2_000_100, 60_100], "nordlynx 1.2.3.4 9000": [400, 0],
                    "wlan0 185.1.2.3 51820": [2_200_000, 80_000], "nordlynx 224.0.0.251 5353": [0, 90]}, "processes": {}}
    s = looks((tcp.format(0), udp), (tcp.format(600), udp), outside="192.168.0.5",
              wire=(("nordlynx", 0, 0), ("nordlynx", 2_100_000, 70_000)), views=(a, b))
    assert [(f.app, f.ip, f.down, f.up) for f in s.flows] == [("brave", "142.250.1.1", 1e6, 3e4), ("", "1.2.3.4", 200, 0)]
    assert s.tunnel == "185.1.2.3:51820" and s.unseen == {"down": 49_800, "up": 5_000}
    assert [(f.app, f.beside) for f in s.beside] == [("leaky", "bypass"), ("", "tunnel"), ("curl", "lan")]


def test_udp_lines_have_no_state():
    line = '0      0      10.8.0.2:35074 142.250.1.1:443 users:(("brave",pid=5,fd=4)) uid:1000 ino:1 sk:2 cgroup:/x.scope <->\n'
    s = looks(("", line), ("", line))
    assert [(f.app, f.proto, f.address) for f in s.flows] == [("brave", "UDP", "142.250.1.1:443")]


def test_blocked_programs_and_options_are_checked_again(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    assert block.read_options() == {"view": None, "kill": [], "apps": [], "cpu": None, "auto": None, "charge": None, "off": [], "net": {}, "hard": {}, "image": None, "snap": False, "ports": []}
    for bad in ("relative", "/usr/lib/systemd/systemd", "/usr/bin/NetworkManager", "/a/../b", '/x"y', "/x\ny", "/usr/bin/pkexec"):
        with pytest.raises(ValueError):
            block.parse_program(bad)
    assert block.parse_program("/opt/My App/app") == "/opt/My App/app"
    block.options_file().parent.mkdir(parents=True)
    block.options_file().write_text(json.dumps({"view": 1000, "kill": ["nordlynx", 'x" accept'], "apps": [{"path": "/opt/x", "until": None}]}))
    assert block.read_options() == {"view": 1000, "kill": ["nordlynx"], "apps": [{"path": "/opt/x", "until": None}], "cpu": None, "auto": None, "charge": None, "off": [], "net": {}, "hard": {}, "image": None, "snap": False, "ports": []}


def test_kill_switch_rules():
    rules = block.kill_rules(["nordlynx"])
    order = [rules.index(x) for x in ('oifname "lo" accept', 'oifname "nordlynx" accept', "meta skuid 0 accept",
                                      "dport { 53, 853 } reject", "192.168.0.0/16", "reject with tcp reset")]
    assert order == sorted(order)
    assert "chain" not in block.kill_rules([])


def test_view_is_silent_when_off(monkeypatch, tmp_path):
    monkeypatch.setattr(block, "SOCKET", tmp_path / "none")
    assert conns.ask_full_view() is None


def snap(*flows):
    return Snapshot(flows=list(flows), rated=True, seconds=2)


def test_new_programs_are_told_once(tmp_path):
    now = [1000.0]
    p = programs.Programs(tmp_path, lambda: now[0])
    old = Flow("brave", "TCP", "1.1.1.1", 443, exe="/opt/brave-1.2/brave")
    assert p.learning and len(p.add(snap(old))) == 1
    now[0] += 90_000
    assert not p.learning
    assert p.add(snap(old, Flow("brave", "TCP", "1.1.1.1", 443, exe="/opt/brave-1.3/brave"), Flow("", "TCP", "1.1.1.1", 1))) == []
    fresh = p.add(snap(Flow("brave", "TCP", "6.6.6.6", 4444, exe="/tmp/brave")))        # same name, other place
    assert [e["exe"] for e in fresh] == ["/tmp/brave"]
    p.save_if(True)
    again = programs.Programs(tmp_path, lambda: now[0])
    assert not again.learning and again.add(snap(old)) == []


def test_switching_the_full_view_on_does_not_make_programs_new(tmp_path):
    p = programs.Programs(tmp_path)
    assert p.add(snap(Flow("systemd-resolved", "UDP", "1.1.1.1", 53, unit="/system.slice/systemd-resolved.service")))
    assert not p.add(snap(Flow("systemd-resolve", "UDP", "1.1.1.1", 53, exe="/usr/lib/systemd/systemd-resolved")))
    assert not p.add(snap(Flow("systemd-resolved", "UDP", "1.1.1.1", 53)))
    assert len(p.entries()) == 1 and p.entries()[0]["exe"]


def test_identifier_answers_later_and_survives_errors():
    def work(app, exe, unit, pid, user):
        if app == "bad":
            raise RuntimeError("x")
        return {"app": app}
    i = programs.Identifier(work)
    for name in ("good", "bad"):
        f = Flow(name, "TCP", "1.1.1.1", 1)
        i.ask(f)
        end = time.time() + 5
        while i.ask(f) is None and time.time() < end:
            time.sleep(0.01)
        assert i.ask(f)["app"] == name


def test_score():
    C = health.Check
    assert health.score([]) is None and health.score([C("a", 10, "unknown")]) is None
    assert health.score([C("a", 10, "good"), C("b", 10, "mid"), C("c", 90, "unknown")]) == 75
    assert health.score([C("a", 90, "good"), C("danger", 5, "bad")]) == 50          # never green with malware contact


def test_checks_read_the_system(tmp_path):
    tree = {"blockdevices": [{"type": "disk", "mountpoints": [None], "children": [
        {"type": "part", "mountpoints": ["/boot"]}, {"type": "part", "mountpoints": [None], "children": [
            {"type": "crypt", "mountpoints": ["/home", "/"]}]}]}]}
    assert health.encrypted(json.dumps(tree)) is True
    tree["blockdevices"][0]["children"][1]["children"][0]["type"] = "lvm"
    assert health.encrypted(json.dumps(tree)) is False and health.encrypted("") is None
    assert [health.wifi(t).state for t in ("yes:WPA2 WPA3\nno:", "yes:WPA1 WPA2", "yes:", "yes:WEP", "no:WPA2")] == \
        ["good", "mid", "bad", "bad", "unknown"]
    for name, age in (("6.17.8", 100), ("6.18.1", 0)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "vmlinuz").touch()
        import os
        os.utime(tmp_path / name, (time.time() - age, time.time() - age))
    assert health.reboot(tmp_path, "6.17.8").state == "mid" and health.reboot(tmp_path, "6.18.1").state == "good"
    assert health.reboot(tmp_path, "other").state == "unknown"


def test_every_check_has_its_texts():
    from sysnet.i18n import TEXTS
    import re
    keys = set(re.findall(r'(?:Check|yes_no)\("(\w+)"', Path(health.__file__).read_text()))
    assert len(keys) > 14
    for k in keys:
        assert f"h_{k}" in TEXTS and f"h_{k}_how" in TEXTS


def test_health_runs_here():
    assert health.look(True, "ok", [], [])


def test_devices(tmp_path):
    router, phone, tv = (lan.Device("aa:00:00:00:00:01", "192.168.0.1", kind="router"), lan.Device("d2:00:00:00:00:02", "192.168.0.7"),
                         lan.Device("a8:00:00:00:00:03", "192.168.0.9"))
    d = lan.Devices(tmp_path)
    assert d.add([router, phone]) == [] and d.watched(router.mac)       # on by default
    assert d.add([router, phone, tv]) == [tv] and d.add([router, tv]) == []
    d.watch(router.mac, False)
    d.watch(router.mac, True)
    d = lan.Devices(tmp_path)
    assert d.watched(router.mac) and d.any_watched() and not d.known(router.mac)[tv.mac]["ok"]
    d.trust(router.mac, tv.mac)
    assert d.known(router.mac)[tv.mac]["ok"]
    assert d.add([phone]) == []                                # without a router nobody knows which network this is
    assert lan.is_private(phone.mac) and not lan.is_private(tv.mac)


def test_only_private_networks_are_asked():
    assert lan.network("x", "8.8.8.8") is None and lan.network("x", "bad") is None
    assert str(lan.network("x", "192.168.4.7")) == "192.168.4.0/24"


def test_lan_parsers(tmp_path):
    arp = "  192.168.0.1   aa-bb-cc-dd-ee-ff   dynamisch\n  224.0.0.22  01-00-5e-00-00-16  statisch\n  192.168.0.255  ff-ff-ff-ff-ff-ff  s\n"
    assert lan.parse_arp(arp) == {"192.168.0.1": "aa:bb:cc:dd:ee:ff"}
    question = b"\x011\x010\x03168\x03192\x07in-addr\x04arpa\0" + struct.pack("!2H", 12, 1)
    answer = b"\xc0\x0c" + struct.pack("!2HIH", 12, 1, 60, 12) + b"\x05phone\x04home\0"
    reply = struct.pack("!6H", 7, 0x8180, 1, 1, 0, 0) + question + answer
    assert lan.parse_ptr(reply, 7) == "phone" and lan.parse_ptr(reply, 8) == "" and lan.parse_ptr(reply[:40], 7) == ""
    loop = struct.pack("!6H", 7, 0x8180, 0, 1, 0, 0) + b"\0" + struct.pack("!2HIH", 12, 1, 60, 2) + b"\xc0\x17"
    assert isinstance(lan.parse_ptr(loop, 7), str)
    oui = tmp_path / "oui.txt"
    oui.write_text("AA-BB-CC   (hex)\t\tFritz\nAABBCC     (base 16)\t\tAVM GmbH\n")
    assert lan.vendors({"aa:bb:cc:dd:ee:ff", "11:22:33:00:00:00"}, (str(oui),)) == {"aa:bb:cc:dd:ee:ff": "AVM GmbH", "11:22:33:00:00:00": ""}


@pytest.mark.skipif(sys.platform == "win32", reason="Linux only")
def test_warden_knows_children_of_blocked_programs(tmp_path):
    import os
    import subprocess
    w = block.Warden(tmp_path)
    p = subprocess.Popen(["sleep", "5"])
    try:
        me = os.readlink("/proc/self/exe")
        assert w.belongs(p.pid, {me}) and not w.belongs(p.pid, {"/nowhere"})
    finally:
        p.kill()
        p.wait()

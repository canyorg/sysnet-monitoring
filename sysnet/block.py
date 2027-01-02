#!/usr/bin/python3
"""The part of SysNet that needs root on Linux: blocks, kill switch and full view.

This file has two sides. The panel imports it to check input and read the list.
The same file is started as root (pkexec asks for the password) to change
the firewall, so it uses nothing but the standard library.

- IP addresses: an own nftables table, "inet sysnet". Other rules stay untouched.
- Websites: a marked section in /etc/hosts.
- A systemd timer ends blocks on time, also when SysNet is closed, and sets
  them again after a restart. When the last block goes, all of this is removed.
- Programs: moved into a control group of their own that the firewall refuses.
- Kill switch: only the VPN, the home network and the VPN's own service get out.
- Internet: a few settings of the kernel and of Wi-Fi. What was there before is written down and comes back.
- Full view: a small service that tells one user which program or service owns
  each connection, which commands look like those of an intruder, and who opens the
  files with passwords and keys. It only answers; it takes no orders. Orders need the password.
"""
from __future__ import annotations

import ipaddress
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import OrderedDict, deque
from pathlib import Path

ROOT = Path("/")            # tests use another folder
BEGIN, END = "# SysNet blocks: begin", "# SysNet blocks: end"
NEVER = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3",
                                           "::/127", "ff00::/8")]
LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
LONGEST = 366 * 86400

SERVICE = """[Unit]
Description=SysNet: end or restore blocked addresses
Wants=network-pre.target
Before=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block apply
LogLevelMax=notice

[Install]
WantedBy=multi-user.target
"""
TIMER = """[Unit]
Description=SysNet: check blocked addresses every minute

[Timer]
OnBootSec=5
OnUnitActiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
"""


def state_file() -> Path:
    return ROOT / "var/lib/sysnet/blocks.json"


def helper_file() -> Path:
    return ROOT / "usr/local/libexec/sysnet-block"


VIEW_SERVICE = """[Unit]
Description=SysNet: names of programs and services behind connections
After=network-pre.target

[Service]
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block serve
# Only the service itself is told to stop. Otherwise the nft that cleans up at the end would be stopped too.
KillMode=mixed
Restart=on-failure
RestartSec=5
LogLevelMax=notice
UMask=0022
RuntimeDirectory=sysnet
# Root, but only with the few rights it needs: firewall, looking at processes, holding a blocked program.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
"""
POWER_SERVICE = """[Unit]
Description=SysNet: processor limit on battery, when plugged in and when hot

[Service]
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block power
Restart=on-failure
RestartSec=10
LogLevelMax=notice
UMask=0022
# Root only to write one file in /sys; it needs no network and no other right.
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=none
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
"""
SOCKET = Path("/run/sysnet/view.sock")
GROUP = "sysnet-blocked"                    # control group of blocked programs
FREE = "sysnet-free"                        # for programs whose own group is gone when the block ends
# Without these the computer could not go online again, or not start properly.
NEEDED = re.compile(r"/usr/(lib|lib64|libexec)/systemd/|/(systemd|init|NetworkManager|dbus-daemon|dbus-broker|"
                    r"dbus-broker-launch|pkexec|polkitd|sudo)$")
ADAPTER = re.compile(r"[A-Za-z0-9_.-]{1,15}")
NOTHING = {"view": None, "kill": [], "apps": [], "cpu": None, "auto": None, "charge": None, "off": [], "net": {}, "hard": {}, "image": None, "snap": False, "ports": []}
PORT = re.compile(r"(tcp|udp)/([1-9][0-9]{0,4})")
NEEDED_PORTS = ("udp/68", "udp/546")       # through these the computer gets its address
MOST_PORTS = 500
# Settings for a faster internet. "net" holds each one that is on, together with what was there before.
TUNING = ("wifi", "buffers", "bbr", "mtu")
# Settings of the kernel that make an attack harder: {group: {file below /proc/sys: (value to set, values that are good as they are)}}
HARD = {"secrets": {"kernel/kptr_restrict": ("1", "12"), "kernel/dmesg_restrict": ("1", "1"), "kernel/perf_event_paranoid": ("2", "234")},
        "bpf": {"kernel/unprivileged_bpf_disabled": ("2", "12"), "net/core/bpf_jit_harden": ("1", "12")},
        "trace": {"kernel/yama/ptrace_scope": ("1", "123")},
        "files": {"fs/protected_symlinks": ("1", "1"), "fs/protected_hardlinks": ("1", "1"), "fs/protected_fifos": ("1", "12"), "fs/protected_regular": ("1", "12"), "fs/suid_dumpable": ("0", "02")},
        "routes": {f"net/{v}/conf/{area}/{name}": ("0", "0") for area in ("all", "default") for v, name in
                   (("ipv4", "accept_redirects"), ("ipv4", "secure_redirects"), ("ipv4", "send_redirects"), ("ipv4", "accept_source_route"), ("ipv6", "accept_redirects"), ("ipv6", "accept_source_route"))},
        "spoof": {"net/ipv4/conf/all/rp_filter": ("2", "12"), "net/ipv4/conf/default/rp_filter": ("2", "12"), "net/ipv4/tcp_syncookies": ("1", "12"), "net/ipv4/icmp_echo_ignore_broadcasts": ("1", "1"),
                  "net/ipv4/icmp_ignore_bogus_error_responses": ("1", "1")}}
BUFFERS = {"core/rmem_max": 7_500_000, "ipv4/tcp_rmem": 33_554_432, "ipv4/tcp_wmem": 16_777_216}      # bytes, only ever raised
WIFI_TEXT = b"# written by SysNet, delete this file to undo\n[connection]\nwifi.powersave = 2\n"
LEAST_CHARGE = 50                           # percent; the battery stops charging at 50 to 95
HOT, COOL = 90, 75                          # °C: from here the lower limit counts, and up to there it stays
# What may be switched off at the start. None of it is needed to work, to log in or to go online.
OPTIONAL = ("NetworkManager-wait-online.service", "ModemManager.service", "cups.service", "avahi-daemon.service", "bluetooth.service",
            "abrtd.service", "abrt-journal-core.service", "docker.service", "libvirtd.service", "switcheroo-control.service",
            "plocate-updatedb.timer", "dnf-makecache.timer", "fwupd-refresh.timer")
SLOWEST = 20                                # percent; below that a computer can hardly be used


def options_file() -> Path:
    return ROOT / "var/lib/sysnet/options.json"


def parse_program(path: str) -> str:
    """A program file that may be blocked. ValueError otherwise."""
    if not re.fullmatch(r"/[^\x00-\x1f\"\\]{1,250}", path) or ".." in path.split("/") or NEEDED.search(path):
        raise ValueError(path)
    return path


def parse_port(text: str) -> str:
    """A port that may be closed, such as tcp/8080. ValueError otherwise."""
    m = PORT.fullmatch(text)
    if not m or int(m[2]) > 65535 or text in NEEDED_PORTS:
        raise ValueError(text)
    return text


def is_auto(x) -> bool:
    return isinstance(x, dict) and all(type(x.get(k)) is int and SLOWEST <= x[k] <= 100 for k in ("battery", "plugged", "hot"))


def is_before(name: str, x) -> bool:
    """Could this be the value that a setting had before?"""
    if name == "buffers":
        return isinstance(x, dict) and all(k in BUFFERS and isinstance(v, str) and re.fullmatch(r"[0-9]{1,10}( [0-9]{1,10}){0,2}", v) for k, v in x.items())
    return isinstance(x, str) and bool(re.fullmatch({"wifi": "on|off", "bbr": "[a-z0-9_-]{1,15}", "mtu": "[012]"}[name], x))


def is_image(x) -> bool:
    return isinstance(x, dict) and x.get("every") in EVERY and type(x.get("home")) is bool and type(x.get("user")) is int and 0 <= x["user"] < 2**32 - 1


def is_hard(group: str, x) -> bool:
    return isinstance(x, dict) and all(k in HARD[group] and isinstance(v, str) and re.fullmatch(r"-?[0-9]", v) for k, v in x.items())


def read_options(file: Path | None = None) -> dict:
    """{"view": user id or None, "kill": adapters or [], "apps": [{"path", "until"}],
    "cpu": highest speed of the processor in percent or None, "auto": {"battery", "plugged", "hot"} in its place or None,
    "charge": where the battery stops charging or None, "off": services not started,
    "net": {setting for the internet: what was there before}, "hard": {group: {file: value before}},
    "image": {"every": how often an image of the system is made, "home": with the users' files?, "user": who gets it} or None,
    "snap": is the system remembered every day?, "ports": closed to everybody else, such as "tcp/8080"}, each part checked again"""
    try:
        raw = json.loads((file or options_file()).read_text(encoding="utf-8"))
        view = raw.get("view")
        return {"view": int(view) if view is not None else None,
                "kill": [a for a in raw.get("kill", []) if ADAPTER.fullmatch(str(a))],
                "apps": [{"path": parse_program(a["path"]), "until": None if a["until"] is None else float(a["until"])}
                         for a in raw.get("apps", [])],
                "cpu": cpu if type(cpu := raw.get("cpu")) is int and SLOWEST <= cpu < 100 else None,
                "auto": {k: auto[k] for k in ("battery", "plugged", "hot")} if is_auto(auto := raw.get("auto")) else None,
                "charge": stop if type(stop := raw.get("charge")) is int and LEAST_CHARGE <= stop <= 95 else None,
                "off": [n for n in raw.get("off") or [] if n in OPTIONAL],
                "net": {n: raw["net"][n] for n in TUNING if n in (raw.get("net") or {}) and is_before(n, raw["net"][n])},
                "hard": {g: raw["hard"][g] for g in HARD if g in (raw.get("hard") or {}) and is_hard(g, raw["hard"][g])},
                "image": {k: image[k] for k in ("every", "home", "user")} if is_image(image := raw.get("image")) else None,
                "snap": raw.get("snap") is True,
                "ports": sorted({parse_port(p) for p in raw.get("ports") or []})[:MOST_PORTS]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return dict(NOTHING)


def parse_target(text: str) -> tuple[str, str]:
    """("ip" or "site", value in one fixed spelling). ValueError if it cannot be blocked."""
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip().lower())
    host = re.split(r"[/?#]", s)[0]
    m = re.fullmatch(r"\[([0-9a-f:.]+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+", host)
    host = (m[1] or m[2]) if m else host
    is_range = re.fullmatch(r"[0-9a-f:.]+/\d+", s)
    try:
        net = ipaddress.ip_network(s if is_range else host, strict=False)
    except ValueError:
        if is_range:
            raise
    else:
        mapped = getattr(net.network_address, "ipv4_mapped", None)
        if mapped and net.prefixlen == 128:
            net = ipaddress.ip_network(mapped)
        if net.prefixlen < (8 if net.version == 4 else 16) or any(
                n.version == net.version and n.overlaps(net) for n in NEVER):
            raise ValueError(text)
        single = net.prefixlen == net.max_prefixlen
        return "ip", str(net.network_address) if single else str(net)
    host = re.sub(r":\d+$", "", host).rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(text) from None
    host = host.removeprefix("www.")
    labels = host.split(".")
    if (len(host) > 250 or len(labels) < 2 or labels[-1].isdigit() or labels[-1] == "localhost"
            or not all(LABEL.fullmatch(x) for x in labels)):
        raise ValueError(text)
    return "site", host


OWNER = re.compile(r'\("(.{0,15})",pid=(\d+),fd=(\d+)\)', re.S)


def tidy_ss(text: str) -> str:
    """Output of ss in which program names cannot pretend to be anything else.

    A program chooses its name freely, 15 characters, also with quotes and line breaks. So
    'x",pid=1,fd=1' would pass as process 1, and a line break would hide the program. The longest
    match is always the real one, because the next entry is more than 15 characters away.
    """
    def entry(m) -> str:
        name = "".join(c if c.isprintable() and c != '"' else "?" for c in m[1])
        return f'("{name}",pid={m[2]},fd={m[3]})'
    return OWNER.sub(entry, text)


def exe_of(pid: int) -> str:
    """The program file of a process. A process in a container, or one that hides behind the name of
    a known program, runs another file than the one at this place; then the path says so."""
    link = f"/proc/{pid}/exe"
    path = os.readlink(link)
    if path.endswith(" (deleted)") or not path.startswith("/"):
        return path
    try:
        mine = os.stat(link)                          # fails when the process has just ended: then nobody can tell any more
    except PermissionError:
        return path
    try:
        there = os.stat(path)
        same = (mine.st_dev, mine.st_ino) == (there.st_dev, there.st_ino)
    except PermissionError:
        return path
    except OSError:
        same = False
    if same:
        return path
    try:
        inside = os.path.exists(f"/proc/{pid}/root/.flatpak-info")
    except OSError:
        inside = False
    return path + (FLATPAK if inside else OTHER)


FLATPAK, OTHER = " (flatpak)", " (other file)"


def is_program(target: str) -> bool:
    return target.startswith("/")


def active(blocks: list[dict], now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    return [b for b in blocks if b["until"] is None or b["until"] > now]


def read_blocks(file: Path | None = None) -> list[dict]:
    """The current list. Everyone may read it, and each entry is checked again."""
    try:
        data = json.loads((file or state_file()).read_text(encoding="utf-8"))
        out = []
        for b in data:
            kind, target = parse_target(b["target"])
            until = None if b["until"] is None else float(b["until"])
            out.append({"kind": kind, "target": target, "until": until})
        return out
    except (OSError, ValueError, TypeError, KeyError):
        return []


# ------------------------------------------------------------ the panel's side

def supported() -> bool:
    return sys.platform.startswith("linux")


def ask_root(*args: str, timeout=300) -> tuple[bool, str]:
    """Runs this file as root. (done, error text); no text when the user cancelled."""
    # not from the user's own folders, where something else could wait for the password
    tool = next((t for name in ("pkexec", "run0") if (t := shutil.which(name, path="/usr/bin:/bin:/usr/sbin:/sbin:/run/wrappers/bin"))), None)
    if not tool:
        return False, "pkexec is missing (package: polkit)"
    mine = Path(__file__).resolve()
    try:       # prefer the copy that only root can change
        if helper_file().read_bytes() == mine.read_bytes():
            mine = helper_file()
    except OSError:
        pass
    try:
        p = subprocess.run([tool, "/usr/bin/python3", "-I", str(mine), *args],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    if p.returncode == 126:              # password window closed
        return False, ""
    lines = p.stderr.strip().splitlines()
    return p.returncode == 0, lines[-1] if lines else f"error {p.returncode}"


# ------------------------------------------------------------- the root's side

class Failed(Exception):
    pass


def tool(*cmd: str, text: str | None = None, check=True) -> bool:
    try:
        p = subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Failed(f"{cmd[0]}: {e}") from None
    if check and p.returncode:
        raise Failed(f"{cmd[0]}: {(p.stderr.strip().splitlines() or ['failed'])[0]}")
    return p.returncode == 0


def rules(ips: list[str]) -> str:
    """Input for nft; the whole text takes effect at once or not at all."""
    out, into = [], []
    for ip in ips:
        family = "ip6" if ":" in ip else "ip"
        out += [f"    {family} daddr {ip} meta l4proto tcp reject with tcp reset",
                f"    {family} daddr {ip} reject"]
        # our own "refused" answers come in through lo and must reach the app
        into.append(f'    iifname != "lo" {family} saddr {ip} drop')
    text = "table inet sysnet\ndelete table inet sysnet\n"
    if ips:
        text += ("table inet sysnet {\n  chain output {\n    type filter hook output priority 0;\n"
                 + "\n".join(out) + "\n  }\n  chain input {\n    type filter hook input priority 0;\n"
                 + "\n".join(into) + "\n  }\n}\n")
    return text


def hosts_text(old: str, sites: list[str]) -> str:
    """/etc/hosts with our section replaced; every other line stays as it is."""
    text = re.sub(rf"(?ms)^{BEGIN}$.*?^{END}$\n?", "", old)
    if not sites:
        return text
    if text and not text.endswith("\n"):
        text += "\n"
    lines = [f"{ip} {s} www.{s} m.{s}" for s in sites for ip in ("0.0.0.0", "::")]
    return text + "\n".join([BEGIN, *lines, END]) + "\n"


def put(path: Path, data: bytes, mode: int):
    """Replaces a file at once, readable for everyone, writable for root."""
    try:
        if path.read_bytes() == data:
            return
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = path.with_name(path.name + ".new")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())               # a power cut must not leave an empty file
    tmp.chmod(mode)
    os.replace(tmp, path)


def set_firewall(blocks: list[dict]):
    ips = [b["target"] for b in blocks if b["kind"] == "ip"]
    if ips or shutil.which("nft"):
        tool("nft", "-f", "-", text=rules(ips))


def set_hosts(blocks: list[dict]):
    path = ROOT / "etc/hosts"
    old = path.read_bytes().decode("utf-8", "surrogateescape") if path.exists() else ""
    new = hosts_text(old, [b["target"] for b in blocks if b["kind"] == "site"])
    if new != old:
        # Written in place: keeps owner, rights and the SELinux label. Shortened last, so it is never empty.
        with open(path, "r+b" if path.exists() else "wb") as f:
            f.write(new.encode("utf-8", "surrogateescape"))
            f.truncate()
            f.flush()
            os.fsync(f.fileno())


def set_timer(on: bool):
    units = ROOT / "etc/systemd/system"
    options = read_options()
    if on or options["kill"] or options["apps"] or options["cpu"] or options["charge"] or options["net"] or options["hard"] or options["ports"]:
        put(helper_file(), Path(__file__).read_bytes(), 0o755)
        put(units / "sysnet-block.service", SERVICE.encode(), 0o644)
        put(units / "sysnet-block.timer", TIMER.encode(), 0o644)
        tool("systemctl", "daemon-reload")
        tool("systemctl", "enable", "--now", "sysnet-block.timer")
        tool("systemctl", "enable", "sysnet-block.service")          # at the start, before the network
    elif (units / "sysnet-block.timer").exists():
        tool("systemctl", "disable", "--now", "sysnet-block.timer", check=False)
        tool("systemctl", "disable", "sysnet-block.service", check=False)
        for name in ("sysnet-block.timer", "sysnet-block.service"):
            (units / name).unlink(missing_ok=True)
        tool("systemctl", "daemon-reload", check=False)


def set_state(blocks: list[dict]):
    if blocks:
        put(state_file(), json.dumps(blocks).encode(), 0o644)
    else:
        state_file().unlink(missing_ok=True)
        if not options_file().exists():
            helper_file().unlink(missing_ok=True)
        if state_file().parent.is_dir() and not any(state_file().parent.iterdir()):
            state_file().parent.rmdir()


def change(old: list[dict], new: list[dict]):
    """All steps, or back to how it was."""
    steps = (lambda b: set_firewall(b), lambda b: set_hosts(b),
             lambda b: set_timer(bool(b)), lambda b: set_state(b))
    try:
        for step in steps:
            step(new)
    except (Failed, OSError) as e:
        for step in steps:
            try:
                step(active(old))
            except (Failed, OSError):
                pass
        raise Failed(str(e)) from None


KILL_LAN = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255"
TUNNELS = ("tun", "tap", "wg", "nordlynx", "nordtun", "ppp", "proton", "mullvad", "wt")


def kill_rules(adapters: list[str]) -> str:
    """While this is on, a program of the user reaches the internet through the VPN or not at all.

    System services and marked packets stay allowed, because the VPN itself is made of them.
    DNS to the home network is refused: it would tell the router every website.
    """
    text = "table inet sysnet_kill\ndelete table inet sysnet_kill\n"
    if not adapters:
        return text
    names = [f'    oifname "{a}" accept' for a in dict.fromkeys(adapters)] + [f'    oifname "{t}*" accept' for t in TUNNELS]
    return text + "\n".join([
        "table inet sysnet_kill {", "  chain output {", "    type filter hook output priority 10;",
        '    oifname "lo" accept', *names, "    meta skuid 0 accept", "    meta mark != 0 accept",
        "    meta l4proto { tcp, udp } th dport { 53, 853 } reject",
        "    meta skuid 1-999 accept",             # system accounts: openvpn runs as one
        "    meta l4proto ipv6-icmp accept", f"    ip daddr {{ {KILL_LAN} }} accept",
        "    ip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept", "    meta l4proto tcp reject with tcp reset",
        "    reject", "  }", "}"]) + "\n"


def app_rules(on: bool) -> str:
    text = "table inet sysnet_apps\ndelete table inet sysnet_apps\n"
    if on:
        text += ("table inet sysnet_apps {\n  chain output {\n    type filter hook output priority 0;\n"
                 '    oifname "lo" accept\n'
                 f'    socket cgroupv2 level 1 "{GROUP}" meta l4proto tcp reject with tcp reset\n'
                 f'    socket cgroupv2 level 1 "{GROUP}" reject\n  }}\n}}\n')
    return text


def port_rules(ports: list[str], answer=True) -> str:
    """Nobody else reaches these ports, whoever listens there. This computer itself still does, through lo.

    It stands before the redirects of Docker and Podman, which the input chain never sees, and only looks at what is
    meant for this computer. Answers to own questions pass, also when they come back to a port of that number.
    """
    text = "table inet sysnet_ports\ndelete table inet sysnet_ports\n"
    if not ports:
        return text
    out = ["table inet sysnet_ports {", "  chain closed {", "    type filter hook prerouting priority -110;", '    iifname "lo" accept', "    ct direction reply accept",
           "    fib daddr type != { local, broadcast, multicast, anycast } accept"]
    for proto in ("tcp", "udp"):
        if numbers := sorted(int(p[4:]) for p in ports if p.startswith(proto)):
            end = (" reject with tcp reset" if proto == "tcp" else " reject") if answer else " drop"
            out.append(f"    {proto} dport {{ {', '.join(map(str, numbers))} }}{end}")
    return text + "\n".join([*out, "  }", "}"]) + "\n"


def set_ports(ports: list[str]):
    try:
        tool("nft", "-f", "-", text=port_rules(ports))
    except Failed:                                # before Linux 5.9 this place can only drop
        if not ports:
            raise
        tool("nft", "-f", "-", text=port_rules(ports, answer=False))


def check_apps(groups=Path("/sys/fs/cgroup")):
    """Can this kernel block programs? Better an error now than a block that does nothing."""
    if not (groups / "cgroup.controllers").exists():
        raise Failed("blocking programs needs cgroup v2")
    made = not (groups / GROUP).exists()
    try:
        (groups / GROUP).mkdir(exist_ok=True)
        tool("nft", "--check", "-f", "-", text=app_rules(True))
    except Failed as e:
        raise Failed(f"this kernel cannot block programs, the module nft_socket is missing ({e})") from None
    finally:
        if made:
            try:
                (groups / GROUP).rmdir()
            except OSError:
                pass


def set_apps(new: list[dict], replace: set[str]):
    """Adds these blocked programs and drops the ones to replace."""
    options = read_options()
    apps = [a for a in active(options["apps"]) if a["path"] not in replace] + new
    if new or apps != options["apps"]:
        set_options(options, {**options, "apps": apps})


def set_options(old: dict, new: dict):
    """Everything besides the blocked addresses; all of it or back to how it was."""
    units = ROOT / "etc/systemd/system"
    other = old != new and all(old[k] == new[k] for k in ("view", "apps", "kill"))      # no matter of the view service

    def carry_out(o: dict):
        serve = o["view"] is not None or bool(o["apps"])
        try:
            same = helper_file().read_bytes() == Path(__file__).read_bytes()
        except OSError:
            same = False
        if o["apps"]:
            check_apps()
        if o["kill"] or shutil.which("nft"):
            tool("nft", "-f", "-", text=kill_rules(o["kill"]))
        if old["ports"] != new["ports"] and (o["ports"] or shutil.which("nft")):
            set_ports(o["ports"])
        if (old["cpu"], old["auto"]) != (new["cpu"], new["auto"]):
            able = any(cpu_files())
            if not able and (o["cpu"] or o["auto"]):
                raise Failed(NO_LIMIT)
            if o["auto"] is None:
                set_power(False)
                if able:                              # not in another computer with the same disk
                    set_cpu(o["cpu"] or 100)
        if old["charge"] != new["charge"] and (o["charge"] or charge_files()):
            set_charge(o["charge"] or 100)
        for name in TUNING if old["net"] != new["net"] else ():
            if name in o["net"]:
                net_on(name)
            elif name in old["net"] or name in new["net"]:
                net_off(name, {**new["net"], **old["net"]}[name])
        for group in HARD if old["hard"] != new["hard"] else ():
            if group in o["hard"]:
                hard_on(group)
            elif group in old["hard"] or group in new["hard"]:
                hard_off(group, {**new["hard"], **old["hard"]}[group])
        if old["image"] != new["image"]:
            set_image(o["image"])
        if old["snap"] != new["snap"]:
            set_snap(o["snap"])
        for name in sorted({*old["off"], *new["off"]} if old["off"] != new["off"] else ()):
            tool("systemctl", "disable" if name in o["off"] else "enable", name, check=name in o["off"])      # it may be uninstalled by now
        if any(o[k] for k in o if k != "view") or o["view"] is not None:
            put(helper_file(), Path(__file__).read_bytes(), 0o755)
            put(options_file(), json.dumps(o).encode(), 0o644)
        else:
            options_file().unlink(missing_ok=True)
        blocks = active(read_blocks())
        set_timer(bool(blocks))
        if o["auto"] and not (same and old["auto"] == new["auto"]):
            set_power(True)
        if serve and other and same and (units / "sysnet-view.service").exists():
            pass                                  # the service has nothing to do with it and keeps running
        elif serve:
            put(helper_file(), Path(__file__).read_bytes(), 0o755)
            put(units / "sysnet-view.service", VIEW_SERVICE.encode(), 0o644)
            tool("systemctl", "daemon-reload")
            tool("systemctl", "enable", "sysnet-view.service")
            tool("systemctl", "restart", "sysnet-view.service")
        elif (units / "sysnet-view.service").exists():
            tool("systemctl", "disable", "--now", "sysnet-view.service", check=False)
            for table in ("sysnet_count", "sysnet_apps"):       # gone already, unless the service ended the hard way
                output("nft", "delete", "table", "inet", table)
            (units / "sysnet-view.service").unlink(missing_ok=True)
            tool("systemctl", "daemon-reload", check=False)
        set_state(blocks)                       # also removes this file when nothing is left
    try:
        carry_out(new)
    except (Failed, OSError) as e:
        try:
            carry_out(old)
        except (Failed, OSError):
            pass
        raise Failed(str(e)) from None


def knob(name: str) -> Path:
    return ROOT / "proc/sys/net" / name


def turn(name: str, value: str):
    """Writes one setting of the kernel, if it is another one now"""
    try:
        if knob(name).read_text().split() != value.split():
            knob(name).write_text(value)
    except OSError as e:
        raise Failed(f"net/{name}: {e.strerror}") from None


def raised(name: str, now: str) -> str:
    """This buffer setting with a higher upper end; the other numbers stay"""
    parts = now.split()
    return " ".join([*parts[:-1], str(max(int(parts[-1]), BUFFERS[name]))])


def wifi_file() -> Path:
    return ROOT / "etc/NetworkManager/conf.d/wifi-powersave-off.conf"


def wifi_kept(by_hand=True) -> bool:
    """Is our file there? by_hand: also the one from the command that older versions showed"""
    try:
        text = wifi_file().read_bytes()
    except OSError:
        return False
    return text == WIFI_TEXT or (by_hand and text == WIFI_TEXT.split(b"\n", 1)[1])


def wifi_adapters() -> list[str]:
    return [p.parent.name for p in sorted((ROOT / "sys/class/net").glob("*/wireless")) if ADAPTER.fullmatch(p.parent.name) and p.parent.name[0] != "-"]


def wifi_saves(nic: str) -> bool | None:
    m = re.search(r"Power save: (on|off)", output("iw", "dev", nic, "get", "power_save"))
    return m[1] == "on" if m else None


def net_before(name: str) -> str | dict:
    """What is there now, to come back to it later"""
    try:
        if name == "wifi":
            return "off" if {wifi_saves(n) for n in wifi_adapters()} == {False} else "on"
        if name == "buffers":
            return {n: " ".join(knob(n).read_text().split()) for n in BUFFERS}
        return knob("ipv4/tcp_congestion_control" if name == "bbr" else "ipv4/tcp_mtu_probing").read_text().strip()
    except OSError as e:
        raise Failed(f"{name}: {e.strerror}") from None


def net_on(name: str):
    if name == "wifi":                            # for now with iw, for later with a NetworkManager setting; the connection stays up
        put(wifi_file(), WIFI_TEXT, 0o644)
        if shutil.which("nmcli"):
            tool("nmcli", "general", "reload", "conf", check=False)
        for nic in wifi_adapters() if shutil.which("iw") else ():
            tool("iw", "dev", nic, "set", "power_save", "off", check=False)      # it may be switched off right now
    elif name == "buffers":
        for n in BUFFERS:
            turn(n, raised(n, knob(n).read_text()))
    elif name == "bbr":
        if "bbr" not in knob("ipv4/tcp_available_congestion_control").read_text().split():
            tool("modprobe", "tcp_bbr", check=False)
        turn("ipv4/tcp_congestion_control", "bbr")
    else:
        turn("ipv4/tcp_mtu_probing", "1")


def net_off(name: str, before: str | dict):
    """Back to what was there, but only where our value still stands"""
    if name == "wifi":
        if wifi_kept():
            wifi_file().unlink()
        if shutil.which("nmcli"):
            tool("nmcli", "general", "reload", "conf", check=False)
        for nic in wifi_adapters() if before == "on" and shutil.which("iw") else ():
            tool("iw", "dev", nic, "set", "power_save", "on", check=False)
        return
    values = before if name == "buffers" else {"ipv4/tcp_congestion_control" if name == "bbr" else "ipv4/tcp_mtu_probing": before}
    for n, value in values.items():
        ours = raised(n, value) if name == "buffers" else "bbr" if name == "bbr" else "1"
        if knob(n).exists() and knob(n).read_text().split() == ours.split():
            turn(n, value)


def net_again(names):
    """After a start everything in the kernel is new; the energy saving of Wi-Fi can also return after sleeping"""
    for name in names:
        try:
            if name != "wifi":
                net_on(name)
            elif shutil.which("iw"):
                for nic in wifi_adapters():
                    if wifi_saves(nic):
                        tool("iw", "dev", nic, "set", "power_save", "off", check=False)
        except (Failed, OSError, ValueError) as e:     # the blocked addresses matter more
            print(e, file=sys.stderr)


def set_net(names: list[str]):
    """Exactly these settings are on"""
    if len(set(names)) != len(names) or not set(names) <= set(TUNING):
        raise Failed("unknown setting")
    options = read_options()
    if "wifi" not in options["net"] and wifi_kept():        # from an older version
        options["net"] = {**options["net"], "wifi": "on"}
    new = {n: options["net"][n] if n in options["net"] else net_before(n) for n in TUNING if n in names}
    set_options(options, {**options, "net": new})


def hard_now(name: str) -> str:
    """One setting of the kernel, "" when this kernel does not have it"""
    try:
        return (ROOT / "proc/sys" / name).read_text().strip()
    except OSError:
        return ""


def hard_on(group: str):
    for name, (value, good) in HARD[group].items():
        now = hard_now(name)
        if now and now not in good:                # a stricter one stays
            try:
                (ROOT / "proc/sys" / name).write_text(value)
            except OSError as e:
                raise Failed(f"{name}: {e.strerror}") from None


def hard_off(group: str, before: dict):
    """Back to what was there, but only where our value still stands"""
    for name, value in before.items():
        if hard_now(name) == HARD[group][name][0] != value:
            try:
                (ROOT / "proc/sys" / name).write_text(value)
            except OSError as e:
                raise Failed(f"{name}: {e.strerror}") from None


def set_hard(groups: list[str]):
    """Exactly these groups are on"""
    if len(set(groups)) != len(groups) or not set(groups) <= set(HARD):
        raise Failed("unknown setting")
    options = read_options()
    new = {g: options["hard"][g] if g in options["hard"] else {n: now for n, (_, good) in HARD[g].items() if re.fullmatch(r"-?[0-9]", now := hard_now(n)) and now not in good} for g in HARD if g in groups}
    set_options(options, {**options, "hard": new})


# ---------------------------------------------- an image of the whole system

SNAPS = "sysnet-snapshots"
EVERY = {"daily": "*-*-* 12:30:00", "weekly": "Sun *-*-* 12:30:00", "monthly": "*-*-01 12:30:00", "hand": ""}      # hand: only when the user asks for one
IMAGE_SERVICE = """[Unit]
Description=SysNet Monitoring: a bootable image of this system

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block image-run
Nice=15
IOSchedulingClass=idle
TimeoutStartSec=infinity
"""
IMAGE_TIMER = """[Unit]
Description=SysNet Monitoring: make the image of this system regularly

[Timer]
OnCalendar={when}
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
"""


def image_folder() -> Path:
    return ROOT / "var/lib/sysnet-image"


def set_image(o: dict | None):
    """The timer that makes an image, or nothing of it any more"""
    units = ROOT / "etc/systemd/system"
    if o:
        put(helper_file(), Path(__file__).read_bytes(), 0o755)
        put(units / "sysnet-image.service", IMAGE_SERVICE.encode(), 0o644)
        if not EVERY[o["every"]]:
            if (units / "sysnet-image.timer").exists():
                tool("systemctl", "disable", "--now", "sysnet-image.timer", check=False)
                (units / "sysnet-image.timer").unlink(missing_ok=True)
            tool("systemctl", "daemon-reload")
            return
        put(units / "sysnet-image.timer", IMAGE_TIMER.format(when=EVERY[o["every"]]).encode(), 0o644)
        tool("systemctl", "daemon-reload")
        tool("systemctl", "enable", "--now", "sysnet-image.timer")
        tool("systemctl", "restart", "sysnet-image.timer")
    elif (units / "sysnet-image.service").exists():
        tool("systemctl", "disable", "--now", "sysnet-image.timer", check=False)
        tool("systemctl", "stop", "sysnet-image.service", check=False)
        for name in ("sysnet-image.timer", "sysnet-image.service"):
            (units / name).unlink(missing_ok=True)
        tool("systemctl", "daemon-reload", check=False)
        shutil.rmtree(image_folder() / "work", ignore_errors=True)            # half an image; the finished one stays, it may be the only backup


def drop_image():
    """Deletes the finished image as well"""
    if image_folder().is_dir() and not image_folder().is_symlink():
        shutil.rmtree(image_folder(), ignore_errors=True)


def mounts(text: str | None = None) -> list[tuple[str, str, str]]:
    """(where, file system, device) of everything that is mounted"""
    out = []
    for line in (text if text is not None else Path("/proc/self/mountinfo").read_text(errors="replace")).splitlines():
        f = line.split(" ")
        try:
            i = f.index("-")
            out.append((re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), f[4]), f[i + 1], f[i + 2]))
        except (ValueError, IndexError):
            continue
    return out


def mounted_volumes(mountinfo: str | None = None) -> tuple:
    """Names of the btrfs volumes that are in use: root, home and so on"""
    out = set()
    for line in (mountinfo if mountinfo is not None else Path("/proc/self/mountinfo").read_text(errors="replace")).splitlines():
        f = line.split(" ")
        if "-" in f[6:] and f[f.index("-", 6) + 1] == "btrfs" and f[3].strip("/") and not f[4].startswith("/run/"):
            out.add(f[3].strip("/"))
    return tuple(sorted(out))


def image_config(o: dict, work: Path, host: str, mounted: list[tuple[str, str, str]], shim: str = "", volumes: tuple = ()) -> str:
    """What Relax-and-Recover is told: one ISO that starts by itself and holds the whole system"""
    root = next((d for w, _, d in mounted if w == "/"), "")
    # with btrfs, /home is a volume of its own on the same disk, and tar would stop at its edge
    inside = [w for w, kind, d in mounted if kind == "btrfs" and d == root and w != "/" and re.fullmatch(r"/[\w./@-]+", w) and not w.startswith(("/var/lib/docker", "/var/lib/containers", "/.snapshots"))]
    leave = [str(image_folder()), "/var/tmp", "/tmp", "/var/cache/dnf", "/var/cache/libdnf5", "/var/cache/apt/archives", "/var/lib/systemd/coredump", "/home/*/.cache", "/swapfile", "/swap.img", *(() if o["home"] else ("/home",))]

    def listed(paths):
        return " ".join("'" + p.rstrip("/") + "/*'" for p in paths)
    lines = ["OUTPUT=ISO", "OUTPUT_URL=null", "BACKUP=NETFS", "BACKUP_URL=iso:///backup", f"ISO_DIR='{work}/iso'", f"ISO_PREFIX='system-{host}'", "ISO_FILE_SIZE_LIMIT=0",
             f"BACKUP_PROG_EXCLUDE+=( {listed(leave)} '/swapfile' '/swap.img' '/boot/loader/entries/*-0-sysnet-*.conf' )", f"BACKUP_PROG_INCLUDE+=( {listed(w for w in inside if o['home'] or w != '/home')} )", "USER_INPUT_TIMEOUT=30"]
    if names := [n for n in volumes if re.fullmatch(r"[\w@./-]+", n)]:
        # To Relax-and-Recover a volume that began as a snapshot is not worth keeping. After going back in time the whole
        # system is one, and the image would not start. So it is told that these are ordinary volumes, and that the old days are none.
        known = "|".join(n.replace(".", "[.]") for n in names)
        lines += ["btrfs() {", '  case "$1 $2 $3 $4 " in', f"""    "subvolume list -as "*|"subvolume list -a -s "*|"subvolume list -s "*) command btrfs "$@" | grep -Ev ' path (<FS_TREE>/)?({known})$' ;;""",
                  f"""    "subvolume list "*) command btrfs "$@" | grep -Fv '{SNAPS}' ;;""", '    *) command btrfs "$@" ;;', "  esac", "}"]
    if shim:
        lines.append(f"SECURE_BOOT_BOOTLOADER='{shim}'")
    return "\n".join(lines) + "\n"


def system_size(places: list[str]) -> int:
    """Bytes on these disks without the users' files. The disk itself cannot say that: /home is often on the same one."""
    out = [f"--exclude={p}" for p in ("/home", str(image_folder()), "/var/tmp", "/tmp", "/swapfile", "/swap.img")]
    r = subprocess.run(["du", "-scx", "--block-size=1", *out, *places], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
    try:                                          # files that vanish meanwhile make du complain, the sum is there all the same
        return int(r.stdout.splitlines()[-1].split()[0])
    except (IndexError, ValueError):
        raise Failed("du: " + (r.stderr.strip().splitlines() or ["no answer"])[-1][:200]) from None


def image_state(**what):
    put(image_folder() / "state.json", json.dumps({"at": round(time.time()), **what}).encode(), 0o644)


def image_run() -> int:
    """Makes the image and hands it to the user. Everything is built where only root can write; the user gets the finished file."""
    o = read_options()["image"]
    if not o:
        return 0
    base = image_folder()
    work, out = base / "work", base / "out"
    own_volume(base)
    try:
        if not shutil.which("rear"):
            raise Failed("rear is missing")
        mounted = mounts()
        root = next((d for w, _, d in mounted if w == "/"), "")
        places = {os.stat(w).st_dev: w for w, kind, d in mounted if (w in ("/", "/boot", "/boot/efi") or w == "/home" and o["home"]) and not (kind == "btrfs" and d == root and w != "/")}
        used = sum((s := os.statvfs(w)).f_frsize * (s.f_blocks - s.f_bfree) for w in places.values()) if o["home"] else system_size([w for w in places.values()])
        free = min((s := os.statvfs(p)).f_frsize * s.f_bavail for p in (base, "/var/tmp"))
        need = int(used * 1.1)                       # packed to about half, and for a moment it is there twice
        image_state(state="running", used=used)
        if free < need:
            image_state(state="space", need=need, free=free)
            return 1
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(mode=0o700)
        (work / "iso").mkdir()
        (work / "conf").mkdir()
        host = re.sub(r"[^A-Za-z0-9-]", "", os.uname().nodename.split(".")[0])[:30] or "computer"
        shim = next((str(p) for p in sorted(Path("/boot/efi/EFI").glob("*/shimx64.efi")) if re.fullmatch(r"[\w./-]+", str(p))), "") if Path("/sys/firmware/efi").is_dir() else ""
        (work / "conf" / "local.conf").write_text(image_config(o, work, host, mounted, shim, mounted_volumes()))
        p = subprocess.run(["rear", "-c", str(work / "conf"), "mkbackup"], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL)
        made = sorted((work / "iso").glob("*.iso"))
        if p.returncode or not made:
            lines = [x for x in (p.stderr + "\n" + p.stdout).splitlines() if "ERROR" in x] or (p.stderr or p.stdout).strip().splitlines()[-1:]
            raise Failed((lines or ["rear failed"])[0][:300])
        if out.is_symlink() or not out.is_dir():
            out.unlink(missing_ok=True)
            out.mkdir(mode=0o700)
        os.chown(out, o["user"], -1)
        os.chmod(out, 0o700)
        os.chown(made[0], o["user"], -1)
        os.chmod(made[0], 0o600)
        size = made[0].stat().st_size
        for old in out.iterdir():
            if not old.is_dir() or old.is_symlink():
                old.unlink()
        name = f"system-{host}-{time.strftime('%Y-%m-%d')}.iso"
        os.rename(made[0], out / name)
        image_state(state="done", name=name, size=size)
        return 0
    except (Failed, OSError, subprocess.SubprocessError) as e:
        image_state(state="failed", error=str(e)[:300])
        print(e, file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------- back to the system of an earlier day
#
# With btrfs the whole system lies in one "volume", and a snapshot of a volume takes a second and no space at first.
# Every day one is made and put aside, where only root can reach it. Going back: the volume of today is put aside as
# well, and a copy of the old one takes its place at the next start. /home is a volume of its own and stays as it is.

SNAP_ID = re.compile(r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d")
SNAP_KEEP = {"daily": 7, "weekly": 4, "monthly": 3}
SNAP_MARGIN = 20 * 10**9                          # bytes that have to stay free; on small disks a tenth
SNAP_SERVICE = """[Unit]
Description=SysNet Monitoring: remember the system of today

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/libexec/sysnet-block snap run
Nice=10
"""
SNAP_TIMER = """[Unit]
Description=SysNet Monitoring: remember the system once a day

[Timer]
OnCalendar=*-*-* 12:00:00
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
"""


def snap_file() -> Path:
    return ROOT / "var/lib/sysnet/snapshots.json"


def boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def root_volume(mountinfo: str | None = None, fstab: str | None = None) -> tuple[str, str, str]:
    """(device, volume that the system starts from, volume that it runs from). Failed when this system cannot go back."""
    device = runs = starts = ""
    for line in (mountinfo if mountinfo is not None else Path("/proc/self/mountinfo").read_text(errors="replace")).splitlines():
        f = line.split(" ")
        if len(f) > 9 and f[4] == "/" and "-" in f and f[f.index("-") + 1] == "btrfs":
            device, runs = f[f.index("-") + 2], f[3].strip("/")
    if not device:
        raise Failed("this needs a system on btrfs, as Fedora sets it up")
    for line in (fstab if fstab is not None else Path("/etc/fstab").read_text(errors="replace")).splitlines():
        f = line.split()
        if len(f) > 3 and not f[0].startswith("#") and f[1] == "/" and (m := re.search(r"(?:^|,)subvol=/?([^,]+)", f[3])):
            starts = m[1].strip("/")
    starts = starts or runs
    if ".snapshots" in runs or not re.fullmatch(r"[\w@.-]+", starts) or starts in (".", "..", SNAPS):
        raise Failed("the volumes of this system are set up differently (" + (runs or "none")[:80] + ")")
    return device, starts, runs


def boot_apart() -> bool:
    """Is /boot somewhere else than the system? Then the kernels do not go back by themselves."""
    return any(w == "/boot" for w, _, _ in mounts())


def snap_able() -> str:
    """"" when this system can go back, otherwise why not"""
    try:
        root_volume()
    except (Failed, OSError) as e:
        return str(e)
    if not shutil.which("btrfs", path="/usr/sbin:/usr/bin:/sbin"):
        return "btrfs-progs is missing"
    if boot_apart() and not shutil.which("grubby", path="/usr/sbin:/usr/bin:/sbin"):
        return "/boot is on a partition of its own, and grubby is missing"
    return ""


class Top:
    """The top of the disk, where all volumes lie side by side; mounted only while it is needed, and only for root"""

    def __init__(self):
        self.device, self.starts, self.runs = root_volume()
        self.at = Path("/run/sysnet-top")

    def __enter__(self):
        self.at.mkdir(mode=0o700, exist_ok=True)
        tool("mount", "-t", "btrfs", "-o", "subvolid=5", self.device, str(self.at))
        self.base = self.at / SNAPS
        try:
            self.base.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.base, 0o700)
        except OSError:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        tool("umount", str(self.at), check=False) or tool("umount", "-l", str(self.at), check=False)

    def rows(self) -> list[dict]:
        try:
            raw = json.loads((self.base / "list.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = []
        known = {r["id"]: r for r in raw if isinstance(r, dict) and SNAP_ID.fullmatch(str(r.get("id")))} if isinstance(raw, list) else {}
        out = []
        for p in self.base.iterdir():             # what is really there counts
            if SNAP_ID.fullmatch(p.name) and is_volume(p) and (p / "usr").is_dir() and (p / "etc").is_dir():
                r = known.get(p.name, {})
                out.append({"id": p.name, "at": int(time.mktime(time.strptime(p.name, "%Y-%m-%d_%H-%M-%S"))), "why": r.get("why") if r.get("why") in ("auto", "hand", "update", "back") else "hand",
                            "kernel": r["kernel"] if re.fullmatch(r"[\w.+~-]{1,100}", str(r.get("kernel") or "")) else ""})
        return sorted(out, key=lambda r: r["id"], reverse=True)

    def write(self, rows: list[dict], state="", pending=""):
        put(self.base / "list.json", json.dumps(rows).encode(), 0o600)
        put(snap_file(), json.dumps({"at": round(time.time()), "rows": rows, "state": state, "pending": pending, "boot": boot_id() if pending else "", "runs": self.runs, "starts": self.starts}).encode(), 0o644)

    def free(self) -> tuple[int, int]:
        """(free bytes, bytes that have to stay free)"""
        s = os.statvfs(self.at)
        return s.f_bavail * s.f_frsize, min(SNAP_MARGIN, s.f_blocks * s.f_frsize // 10)


def is_volume(p: Path) -> bool:
    try:
        return not p.is_symlink() and p.is_dir() and p.stat().st_ino == 256
    except OSError:
        return False


def volumes_in(top: Path, volume: Path) -> list[str]:
    """Paths of the volumes inside this one"""
    out = subprocess.run(["btrfs", "subvolume", "list", "-o", str(volume)], capture_output=True, text=True, errors="replace").stdout
    here = str(volume.relative_to(top)) + "/"
    return sorted(p.removeprefix(here) for line in out.splitlines() if (p := line.partition(" path ")[2]).startswith(here))


def drop_volume(top: Path, volume: Path):
    for inner in volumes_in(top, volume):
        drop_volume(top, volume / inner)
    tool("btrfs", "subvolume", "delete", str(volume))


def snap_stay(rows: list[dict]) -> set[str]:
    """Which ones stay: of the daily ones the newest of 7 days, 4 weeks and 3 months, and the last 3 from before an update and from before going back; those made by hand until they are deleted"""
    stay, auto = {r["id"] for r in rows if r["why"] == "hand"}, sorted((r for r in rows if r["why"] == "auto"), key=lambda r: r["at"], reverse=True)
    for name, shape in (("daily", "%Y-%m-%d"), ("weekly", "%G-%V"), ("monthly", "%Y-%m")):
        seen: dict[str, str] = {}
        for r in auto:
            seen.setdefault(time.strftime(shape, time.localtime(r["at"])), r["id"])
        stay |= set(list(seen.values())[:SNAP_KEEP[name]])
    for why in ("update", "back"):
        stay |= {r["id"] for r in sorted((r for r in rows if r["why"] == why), key=lambda r: r["at"], reverse=True)[:3]}
    return stay


def boot_files(kernel: str, folder: Path) -> list[Path]:
    return [p for p in folder.iterdir() if p.is_file() and kernel in p.name] if kernel and folder.is_dir() else []


def boot_entry(kernel: str) -> Path | None:
    """What the start menu knows about this kernel"""
    for p in sorted((ROOT / "boot/loader/entries").glob("*.conf")):
        if re.search(rf"^linux\s+\S*vmlinuz-{re.escape(kernel)}\s*$", p.read_text(errors="replace"), re.M) and "sysnet" not in p.name:
            return p
    return None


def keep_kernel(top: Top, kernel: str):
    """The kernel that fits a snapshot is deleted from /boot after a few updates, so a copy is kept beside the snapshots"""
    if not kernel or not boot_apart():
        return
    there = top.base / "boot" / kernel
    there.mkdir(parents=True, exist_ok=True, mode=0o700)
    for p in [*boot_files(kernel, ROOT / "boot"), *([e] if (e := boot_entry(kernel)) else [])]:
        copy = there / p.name
        if not copy.exists() or copy.stat().st_size != p.stat().st_size or copy.stat().st_mtime < p.stat().st_mtime:
            shutil.copy2(p, copy)


def bring_kernel(top: Top, kernel: str):
    """Puts the kernel back into /boot if it is gone"""
    there, boot = top.base / "boot" / kernel, ROOT / "boot"
    if (boot / f"vmlinuz-{kernel}").exists() and boot_entry(kernel):
        return
    files = [p for p in there.iterdir()] if kernel and there.is_dir() else []
    if not any(p.name == f"vmlinuz-{kernel}" for p in files) or not any(p.name.endswith(".conf") for p in files):
        raise Failed(f"the kernel {kernel or '?'} of that day is not there any more")
    missing = [p for p in files if not (boot / ("loader/entries" if p.name.endswith(".conf") else "") / p.name).exists()]
    s = os.statvfs(boot)
    if s.f_bavail * s.f_frsize < sum(p.stat().st_size for p in missing) + 20 * 10**6:
        raise Failed("there is too little space in /boot for the kernel of that day")
    for p in missing:
        shutil.copy2(p, boot / ("loader/entries" if p.name.endswith(".conf") else "") / p.name)
    tool("restorecon", "-R", str(boot), check=False) if shutil.which("restorecon") else None


def menu_entries(top: Top, rows: list[dict]):
    """For the day when the system does not start: the newest, last week's and last month's in the start menu, each with a volume that can be written to"""
    folder, now = ROOT / "boot/loader/entries", time.time()
    picked: list[dict] = []
    for days in (0, 6.5, 27):
        r = next((r for r in rows if r["why"] in ("auto", "hand", "update") and (not days or now - r["at"] >= days * 86400)), None)
        if r and r not in picked:
            picked.append(r)
    wanted = {}
    for r in picked if folder.is_dir() else []:
        entry = boot_entry(r["kernel"]) if r["kernel"] else None
        if not entry or not (ROOT / "boot" / f"vmlinuz-{r['kernel']}").exists():
            continue
        text, n = re.subn(rf"(rootflags=(?:[^\s,]+,)*subvol=)/?{re.escape(top.starts)}(?=[\s,]|$)", rf"\g<1>{SNAPS}/start-{r['id']}", entry.read_text(errors="replace"), flags=re.M)
        if n:
            text = re.sub(r"^title\s.*$", "title SysNet: system of " + r["id"][:16].replace("_", " ").replace("-", ":").replace(":", "-", 2), text, flags=re.M)
            text = re.sub(r"^version\s.*$", "version 0-sysnet", text, flags=re.M)
            machine = entry.name.partition("-")[0]
            wanted[f"{machine}-0-sysnet-{r['id']}.conf"] = (r["id"], text)      # sorts below all real kernels, so it never becomes the one that starts by itself
    keep = {f"start-{i}" for i, _ in wanted.values()}
    for p in folder.glob("*-0-sysnet-*.conf") if folder.is_dir() else []:
        if p.name not in wanted:
            p.unlink()
    for p in top.base.glob("start-*"):
        if p.name not in keep and is_volume(p) and top.runs != f"{SNAPS}/{p.name}":
            drop_volume(top.at, p)
    for name, (i, text) in wanted.items():
        if not (top.base / f"start-{i}").exists():
            tool("btrfs", "subvolume", "snapshot", str(top.base / i), str(top.base / f"start-{i}"))
        put(folder / name, text.encode(), 0o644)


def snap_tidy(top: Top, rows: list[dict], stay: set[str]) -> list[dict]:
    left = []
    for r in rows:
        if r["id"] in stay or top.runs == f"{SNAPS}/{r['id']}":
            left.append(r)
        else:
            drop_volume(top.at, top.base / r["id"])
    for p in (top.base / "boot").iterdir() if (top.base / "boot").is_dir() else ():
        if p.name not in {r["kernel"] for r in left}:
            shutil.rmtree(p, ignore_errors=True)
    return left


def make_room(top: Top, rows: list[dict]) -> tuple[list[dict], bool]:
    """Old ones go when the disk gets full; the newest stays"""
    while True:
        free, least = top.free()
        if free >= least:
            return rows, True
        old = [r for r in rows[1:] if top.runs != f"{SNAPS}/{r['id']}"]
        if not old:
            return rows, False
        rows = snap_tidy(top, rows, {r["id"] for r in rows} - {old[-1]["id"]})
        menu_entries(top, rows)                   # its writable copy would hold the space as well
        try:
            subprocess.run(["btrfs", "filesystem", "sync", str(top.at)], capture_output=True, timeout=300)
            subprocess.run(["btrfs", "subvolume", "sync", "-s", "1", str(top.at)], capture_output=True, timeout=900)       # the space comes back only after a while
        except subprocess.TimeoutExpired:
            return rows, False


def snapshot(why: str):
    with Top() as top:
        rows = top.rows()
        if top.runs != top.starts:                # started from an old one, or about to go back: today's system is not the one that runs
            top.write(rows, "elsewhere")
            if why != "auto":
                raise Failed("please restart first")
            return
        rows, room = make_room(top, rows)
        if not room:
            top.write(rows, "space")
            if why == "hand":
                raise Failed("the disk is too full")
            return
        i = time.strftime("%Y-%m-%d_%H-%M-%S")
        if (top.base / i).exists():
            return
        tool("btrfs", "subvolume", "snapshot", "-r", str(top.at / top.starts), str(top.base / i))
        kernel = os.uname().release
        if not (top.base / i / "usr/lib/modules" / kernel).is_dir():
            kernel = ""
        keep_kernel(top, kernel)
        rows = [{"id": i, "at": round(time.time()), "why": why, "kernel": kernel}, *rows]
        rows = snap_tidy(top, rows, snap_stay(rows) | {i})
        top.write(rows)
        menu_entries(top, rows)


def go_back(i: str):
    """The system of that day starts next time. The one of today is put aside, so this can be undone the same way."""
    with Top() as top:
        rows = top.rows()
        row = next((r for r in rows if r["id"] == i), None)
        if not row:
            raise Failed("this one is not there any more")
        apart, now, old = boot_apart(), time.strftime("%Y-%m-%d_%H-%M-%S"), top.at / top.starts
        if (top.base / now).exists():
            raise Failed("please wait a second")
        if apart:
            bring_kernel(top, row["kernel"])
        today = os.uname().release if top.runs == top.starts else next((r["kernel"] for r in rows if r["kernel"]), "")
        keep_kernel(top, today)
        aside, before = top.base / now, output("grubby", "--default-kernel").strip() if apart else ""
        if apart:
            tool("grubby", "--set-default", f"/boot/vmlinuz-{row['kernel']}")
        try:
            os.rename(old, aside)
            try:
                tool("btrfs", "subvolume", "snapshot", str(top.base / i), str(old))
            except Failed:
                os.rename(aside, old)
                raise
        except (Failed, OSError):
            if before:
                tool("grubby", "--set-default", before, check=False)
            raise
        for inner in volumes_in(top.at, aside):   # volumes inside the system, such as the images of SysNet, belong to both days
            new = old / inner
            if not new.parent.is_dir():
                continue
            try:
                if new.is_dir():
                    new.rmdir()                   # a snapshot holds an empty folder in their place
                os.rename(aside / inner, new)
            except OSError:
                new.mkdir(exist_ok=True)
        rows = [{"id": now, "at": round(time.time()), "why": "back", "kernel": today}, *rows]
        top.write(rows, "", i)
        shutil.copy2(snap_file(), old / "var/lib/sysnet/snapshots.json") if (old / "var/lib/sysnet").is_dir() else None
        menu_entries(top, rows)
        os.sync()


def drop_snap(i: str):
    with Top() as top:
        rows = top.rows()
        if top.runs == f"{SNAPS}/{i}" or not any(r["id"] == i for r in rows):
            raise Failed("this one is in use" if top.runs == f"{SNAPS}/{i}" else "this one is not there any more")
        rows = snap_tidy(top, rows, {r["id"] for r in rows} - {i})
        top.write(rows)
        menu_entries(top, rows)


def drop_snaps():
    """All of them, and every trace"""
    try:
        root_volume()
    except (Failed, OSError):
        return
    if not shutil.which("btrfs"):
        return
    with Top() as top:
        rows = snap_tidy(top, top.rows(), set())
        menu_entries(top, [])
        if rows:
            top.write(rows)
            return
        shutil.rmtree(top.base / "boot", ignore_errors=True)
        (top.base / "list.json").unlink(missing_ok=True)
        try:
            top.base.rmdir()
        except OSError:
            pass
    snap_file().unlink(missing_ok=True)


def set_snap(on: bool):
    units = ROOT / "etc/systemd/system"
    if on:
        if why := snap_able():
            raise Failed(why)
        put(helper_file(), Path(__file__).read_bytes(), 0o755)
        put(units / "sysnet-snapshot.service", SNAP_SERVICE.encode(), 0o644)
        put(units / "sysnet-snapshot.timer", SNAP_TIMER.encode(), 0o644)
        tool("systemctl", "daemon-reload")
        tool("systemctl", "enable", "--now", "sysnet-snapshot.timer")
    elif (units / "sysnet-snapshot.timer").exists():
        tool("systemctl", "disable", "--now", "sysnet-snapshot.timer", check=False)
        for name in ("sysnet-snapshot.timer", "sysnet-snapshot.service"):
            (units / name).unlink(missing_ok=True)
        tool("systemctl", "daemon-reload", check=False)


def own_volume(path: Path):
    """A folder that no snapshot remembers: a deleted image would take its space for months otherwise"""
    def plain():
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
    try:
        kind = next((k for w, k, _ in sorted(mounts(), key=lambda m: -len(m[0])) if str(path).startswith(w.rstrip("/") + "/")), "")
    except OSError:
        kind = ""
    if kind != "btrfs" or not shutil.which("btrfs") or is_volume(path):
        return plain()
    fresh = path.with_name(path.name + ".new")
    if is_volume(fresh):
        shutil.rmtree(fresh, ignore_errors=True)
    if not tool("btrfs", "subvolume", "create", str(fresh), check=False):
        return plain()
    os.chmod(fresh, 0o755)
    if path.is_dir():
        if subprocess.run(["cp", "-a", "--reflink=auto", f"{path}/.", str(fresh)], capture_output=True).returncode:
            shutil.rmtree(fresh, ignore_errors=True)
            return
        shutil.rmtree(path)
    os.rename(fresh, path)


NO_LIMIT = "the speed of this processor cannot be limited here"


def cpu_files() -> tuple[Path | None, list[Path]]:
    """(the one file of Intel's driver, or the folders of the general way)"""
    base = ROOT / "sys/devices/system/cpu"
    one = base / "intel_pstate/max_perf_pct"
    try:
        int(one.read_text())                      # there, but not readable while another driver is at work
        return one, []
    except (OSError, ValueError):
        return None, sorted(p for p in base.glob("cpufreq/policy*") if (p / "scaling_max_freq").exists() and (p / "cpuinfo_max_freq").exists())


def cpu_now() -> int | None:
    """Highest speed the processor may use right now, in percent of what it can. None: cannot be set here."""
    one, several = cpu_files()
    try:
        if one:
            return int(one.read_text())
        return min((round(100 * int((p / "scaling_max_freq").read_text()) / int((p / "cpuinfo_max_freq").read_text())) for p in several), default=None)
    except (OSError, ValueError, ZeroDivisionError):
        return None


def set_cpu(percent: int):
    """What 'echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct' does, and the same for other processors"""
    one, several = cpu_files()
    if one:
        one.write_text(str(percent))
    elif several:
        for p in several:
            top = int((p / "cpuinfo_max_freq").read_text())
            try:
                least = int((p / "cpuinfo_min_freq").read_text())
            except (OSError, ValueError):
                least = 0
            (p / "scaling_max_freq").write_text(str(max(least, top * percent // 100)))
    else:
        raise Failed(NO_LIMIT)


def charge_files() -> list[Path]:
    """The batteries of the laptop that can stop earlier"""
    return sorted(p for p in (ROOT / "sys/class/power_supply").glob("BAT*") if (p / "charge_control_end_threshold").exists())


def charge_now() -> int | None:
    """Where charging stops right now; None: cannot be set here"""
    try:
        return max((int((p / "charge_control_end_threshold").read_text()) for p in charge_files()), default=None)
    except (OSError, ValueError):
        return None


def set_charge(stop: int):
    batteries = charge_files()
    if not batteries:
        raise Failed("this laptop cannot stop charging earlier")
    for p in batteries:
        start = p / "charge_control_start_threshold"
        if start.exists():                        # it must never be above the end, so it goes down first
            try:
                start.write_text("0")
            except OSError:
                pass
        (p / "charge_control_end_threshold").write_text(str(stop))
        if start.exists():
            try:
                start.write_text(str(stop - 5 if stop < 100 else 0))      # charging begins again a little lower
            except OSError:
                pass


def plugged_in() -> bool:
    found, draining = [], False
    for p in (ROOT / "sys/class/power_supply").glob("*"):
        try:
            kind = (p / "type").read_text().strip()
            if (p / "scope").exists() and (p / "scope").read_text().strip() == "Device":
                continue                          # a mouse or a headset
            if kind == "Battery":
                draining |= (p / "status").read_text().strip() == "Discharging"
            else:
                found.append((p / "online").read_text().strip() == "1")
        except OSError:
            continue
    return any(found) if found else not draining


def cpu_heat() -> float | None:
    for p in sorted((ROOT / "sys/class/hwmon").glob("hwmon*")):
        try:
            if (p / "name").read_text().strip() in ("coretemp", "k10temp", "zenpower"):
                return int((p / "temp1_input").read_text()) / 1000
        except (OSError, ValueError):
            continue
    return None


class Profile:
    """Which limit counts now? Heat wins; it must have lasted a moment, and the computer must really cool down again."""
    LASTED, AT_LEAST = 2, 60                      # looks, seconds

    def __init__(self, auto: dict):
        self.auto, self.looks, self.since = auto, 0, None

    def target(self, plugged: bool, heat: float | None, now: float) -> int:
        self.looks = self.looks + 1 if heat is not None and heat >= HOT else 0
        if self.looks >= self.LASTED:
            self.since = now if self.since is None else self.since
        elif self.since is not None and now - self.since >= self.AT_LEAST and (heat is None or heat <= COOL):
            self.since = None
        usual = self.auto["plugged" if plugged else "battery"]
        return min(usual, self.auto["hot"]) if self.since is not None else usual


def set_power(on: bool):
    unit = ROOT / "etc/systemd/system/sysnet-power.service"
    if on:
        put(helper_file(), Path(__file__).read_bytes(), 0o755)
        put(unit, POWER_SERVICE.encode(), 0o644)
        tool("systemctl", "daemon-reload")
        tool("systemctl", "enable", "sysnet-power.service")
        tool("systemctl", "restart", "sysnet-power.service")
    elif unit.exists():
        tool("systemctl", "disable", "--now", "sysnet-power.service", check=False)
        unit.unlink(missing_ok=True)
        tool("systemctl", "daemon-reload", check=False)


def power() -> int:
    """Runs as a service while the automatic limit is on."""
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    auto = read_options()["auto"]
    if not auto:
        return 0
    profile, last = Profile(auto), None
    while True:
        want, now = profile.target(plugged_in(), cpu_heat(), time.monotonic()), cpu_now()
        if want != last or (now is not None and abs(now - want) > 2):       # other programs may change it too
            try:
                set_cpu(want)
                last = want
            except (Failed, OSError) as e:
                print(e, file=sys.stderr)
                return 1
        time.sleep(3)


def firewall_on():
    """Starts the firewall that is installed; it then refuses connections from outside."""
    if shutil.which("firewall-cmd"):
        tool("systemctl", "enable", "--now", "firewalld")
    elif shutil.which("ufw"):
        tool("ufw", "--force", "enable")
    else:
        raise Failed("no firewall is installed (firewalld or ufw)")


def end_process(pid: int, ticks: str, force: bool):
    """Ends a process of the system or another user, if it still is the one that was meant."""
    import signal
    base = Path("/proc") / str(pid)
    try:
        handle = os.pidfd_open(pid)                   # from here on the number cannot pass to another process
    except (OSError, ValueError, OverflowError):
        raise Failed("this process is gone") from None
    try:
        now = (base / "stat").read_text(errors="replace").rsplit(")", 1)[1].split()[19]
        exe = os.readlink(base / "exe").removesuffix(" (deleted)")               # kernel threads have none
    except (OSError, IndexError):
        os.close(handle)
        raise Failed("this process is gone or belongs to the kernel") from None
    try:
        if now != ticks:
            raise Failed("this process is gone")
        if pid < 2 or NEEDED.search(exe):
            raise Failed(f"the computer needs {exe}")
        signal.pidfd_send_signal(handle, signal.SIGKILL if force else signal.SIGTERM)
    except ProcessLookupError:
        pass
    finally:
        os.close(handle)


def wifi_powersave_off():
    set_net([*(n for n in read_options()["net"] if n != "wifi"), "wifi"])


FIXES = {"firewall_on": firewall_on, "wifi_powersave_off": wifi_powersave_off}


def batch(old: list[dict], blocks: list[dict], steps: list[dict]):
    """Several approved changes with one password. Every step is checked again here."""
    if not isinstance(steps, list) or len(steps) > 50:
        raise Failed("bad list of changes")
    fixes, touched, before = [], False, active(read_options()["apps"])
    apps, kill = {a["path"]: a for a in before}, []
    for s in steps:
        if s["do"] in FIXES:
            fixes.append(s["do"])
            continue
        if s["do"] == "kill_on":
            if not ADAPTER.fullmatch(str(s["target"])):
                raise Failed("bad adapter name")
            kill = [s["target"]]
            continue
        if s["do"] in ("add", "remove") and is_program(str(s["target"])):
            seconds = int(s.get("seconds", 0))
            if not 0 <= seconds <= LONGEST:
                raise Failed("bad time")
            path = parse_program(s["target"])
            apps.pop(path, None)
            if s["do"] == "add":
                apps[path] = {"path": path, "until": time.time() + seconds if seconds else None}
            continue
        kind, target = parse_target(s["target"])
        blocks = [b for b in blocks if b["target"] != target]
        touched = True
        if s["do"] == "add":
            seconds = int(s["seconds"])
            if not 0 <= seconds <= LONGEST:
                raise Failed("bad time")
            blocks.append({"kind": kind, "target": target, "until": time.time() + seconds if seconds else None})
        elif s["do"] != "remove":
            raise Failed("unknown change")
    if touched:
        change(old, blocks)
    if list(apps.values()) != before:
        set_apps(list(apps.values()), {a["path"] for a in before})
    if kill:
        options = read_options()
        set_options(options, {**options, "kill": kill})
    errors = []
    for name in dict.fromkeys(fixes):
        try:
            FIXES[name]()
        except (Failed, OSError) as e:
            errors.append(f"{name}: {e}")
    if errors:
        raise Failed("; ".join(errors))


def command(args: list[str]):
    old = read_blocks()
    blocks = [dict(b) for b in active(old)]
    if args == ["apply"]:
        ips = any(b["kind"] == "ip" for b in blocks)
        options = read_options()
        if blocks != old or not (blocks or options["kill"] or options["cpu"] or options["charge"] or options["net"] or options["hard"] or options["ports"]):
            change(old, blocks)
        else:                     # after a restart, or when another program removed them
            if ips and not tool("nft", "list", "table", "inet", "sysnet", check=False):
                set_firewall(blocks)
            set_hosts(blocks)
        if options["kill"] and not tool("nft", "list", "table", "inet", "sysnet_kill", check=False):
            tool("nft", "-f", "-", text=kill_rules(options["kill"]))
        if options["ports"] and not tool("nft", "list", "table", "inet", "sysnet_ports", check=False):
            set_ports(options["ports"])
        apps = active(options["apps"])
        if apps != options["apps"]:               # also ends the service when nobody needs it any more
            set_options(options, {**options, "apps": apps})
        if options["cpu"] and cpu_now() != options["cpu"]:       # new after every start; energy services may change it too
            try:
                set_cpu(options["cpu"])
            except (Failed, OSError) as e:        # the addresses above matter more
                print(e, file=sys.stderr)
        if options["charge"] and charge_now() != options["charge"]:
            try:
                set_charge(options["charge"])
            except (Failed, OSError) as e:
                print(e, file=sys.stderr)
        net_again(options["net"])
        for group in options["hard"]:
            try:
                hard_on(group)
            except (Failed, OSError) as e:
                print(e, file=sys.stderr)
    elif args == ["clear"]:
        change(old, [])
        set_apps([], {a["path"] for a in read_options()["apps"]})
    elif len(args) >= 3 and args[0] in ("end", "kill-process") and len(args) % 2:
        errors = []
        for pid, ticks in zip(args[1::2], args[2::2]):
            try:
                end_process(int(pid), ticks, args[0] == "kill-process")
            except Failed as e:
                errors.append(str(e))
        if errors:
            raise Failed(errors[0])
    elif args == ["reset"]:                       # nothing of SysNet stays behind
        change(old, [])
        options = read_options()
        if "wifi" not in options["net"] and wifi_kept(by_hand=False):
            options["net"] = {**options["net"], "wifi": "on"}
        set_options(options, dict(NOTHING))
        set_power(False)                          # also when the list of options was lost
        drop_image()
        drop_snaps()
    elif len(args) == 2 and args[0] == "view":
        options = read_options()
        user = None if args[1] == "off" else int(args[1])
        if user is not None and not 0 <= user < 2**32 - 1:
            raise Failed("bad user")
        set_options(options, {**options, "view": user})
    elif len(args) >= 2 and args[0] == "kill":
        options = read_options()
        adapters = [] if args[1:] == ["off"] else args[1:]
        if not all(ADAPTER.fullmatch(a) for a in adapters):
            raise Failed("bad adapter name")
        set_options(options, {**options, "kill": adapters})
    elif len(args) >= 3 and args[0] == "port" and args[1] in ("close", "open"):
        options, named = read_options(), {parse_port(p) for p in args[2:]}
        ports = sorted({*options["ports"], *named} if args[1] == "close" else {*options["ports"]} - named)
        if len(ports) > MOST_PORTS:
            raise Failed("too many ports")
        set_options(options, {**options, "ports": ports})
    elif len(args) == 2 and args[0] == "cpu" and re.fullmatch(r"off|[1-9][0-9]{1,2}", args[1]):
        percent = 100 if args[1] == "off" else int(args[1])
        if not SLOWEST <= percent <= 100:
            raise Failed(f"only {SLOWEST} to 100 percent")
        options = read_options()
        limit = percent if percent < 100 else None
        if limit is None and options["cpu"] is None and options["auto"] is None:
            set_cpu(100)                          # lowered by something else
        else:
            set_options(options, {**options, "cpu": limit, "auto": None})
    elif args == ["auto", "off"]:
        options = read_options()
        set_options(options, {**options, "auto": None})
    elif len(args) == 4 and args[0] == "auto" and all(re.fullmatch(r"[1-9][0-9]{1,2}", a) for a in args[1:]):
        auto = dict(zip(("battery", "plugged", "hot"), map(int, args[1:])))
        if not is_auto(auto):
            raise Failed(f"only {SLOWEST} to 100 percent")
        options = read_options()
        set_options(options, {**options, "auto": auto, "cpu": None})
    elif len(args) == 2 and args[0] == "charge" and re.fullmatch(r"off|[1-9][0-9]", args[1]):
        stop = None if args[1] == "off" else int(args[1])
        if stop and not LEAST_CHARGE <= stop <= 95:
            raise Failed(f"only {LEAST_CHARGE} to 95 percent")
        options = read_options()
        if stop is None and options["charge"] is None:
            set_charge(100)
        else:
            set_options(options, {**options, "charge": stop})
    elif len(args) >= 2 and args[0] == "net":
        set_net([] if args[1:] == ["off"] else args[1:])
    elif args in (["snap", "on"], ["snap", "off"]):
        options = read_options()
        set_options(options, {**options, "snap": args[1] == "on"})
        if args[1] == "on":
            if image_folder().is_dir():
                own_volume(image_folder())
            snapshot("auto")                      # the first one at once
    elif args == ["snap", "run"]:
        if read_options()["snap"]:
            snapshot("auto")
    elif args == ["snap", "now"]:
        snapshot("hand")
    elif args == ["snap", "clean"]:
        options = read_options()
        if options["snap"]:
            set_options(options, {**options, "snap": False})
        drop_snaps()
    elif len(args) == 3 and args[:2] in (["snap", "back"], ["snap", "drop"]) and SNAP_ID.fullmatch(args[2]):
        (go_back if args[1] == "back" else drop_snap)(args[2])
    elif args == ["image", "off"]:
        options = read_options()
        set_options(options, {**options, "image": None})
    elif args == ["image", "clean"]:
        options = read_options()
        if options["image"]:
            set_options(options, {**options, "image": None})
        drop_image()
    elif args == ["image", "now"]:
        if not read_options()["image"]:
            raise Failed("images are switched off")
        tool("systemctl", "start", "--no-block", "sysnet-image.service")
    elif len(args) in (4, 5) and args[4:] in ([], ["now"]) and args[0] == "image" and args[1] in EVERY and args[2] in ("home", "nohome") and re.fullmatch(r"[0-9]{1,10}", args[3]):
        options = read_options()
        new = {"every": args[1], "home": args[2] == "home", "user": int(args[3])}
        if not is_image(new):
            raise Failed("bad user")
        set_options(options, {**options, "image": new})
        if args[4:]:                              # the first one at once, with one password for both
            tool("systemctl", "start", "--no-block", "sysnet-image.service")
    elif len(args) >= 2 and args[0] == "harden":
        set_hard([] if args[1:] == ["off"] else args[1:])
    elif len(args) == 3 and args[0] == "boot" and args[1] in ("on", "off") and args[2] in OPTIONAL:
        options = read_options()
        off = [n for n in options["off"] if n != args[2]] + ([args[2]] if args[1] == "off" else [])
        if off == options["off"]:                 # switched off by somebody else
            tool("systemctl", "disable" if args[1] == "off" else "enable", args[2])
        else:
            set_options(options, {**options, "off": off})
    elif len(args) >= 3 and args[0] == "add" and args[-1].isdigit() and int(args[-1]) <= LONGEST:
        until = time.time() + int(args[-1]) if int(args[-1]) else None
        apps, args = [parse_program(a) for a in args[1:-1] if is_program(a)], [a for a in args if not is_program(a)]
        wanted = {target: kind for kind, target in map(parse_target, args[1:-1])}
        for b in blocks:                  # blocked already: only the time changes
            if b["target"] in wanted:
                wanted.pop(b["target"])
                b["until"] = until
        if len(args) > 2:
            change(old, blocks + [{"kind": k, "target": t, "until": until} for t, k in wanted.items()])
        set_apps([{"path": p, "until": until} for p in apps], set(apps))
    elif len(args) >= 2 and args[0] == "remove":
        apps, gone = {a for a in args[1:] if is_program(a)}, {parse_target(a)[1] for a in args[1:] if not is_program(a)}
        if gone:
            change(old, [b for b in blocks if b["target"] not in gone])
        set_apps([], apps)
    elif len(args) == 2 and args[0] == "batch":
        batch(old, blocks, json.loads(args[1]))
    else:
        raise Failed("usage: sysnet-block add ADDRESS|PROGRAM... SECONDS | remove ... | clear | apply | view UID|off | kill ADAPTER...|off | port close|open tcp/NUMBER|udp/NUMBER... | cpu PERCENT|off | auto BATTERY PLUGGED HOT|off | charge PERCENT|off | boot on|off SERVICE | net wifi|buffers|bbr|mtu...|off | harden GROUP...|off | image daily|weekly|monthly|hand home|nohome UID [now] | image now|off|clean | snap on|off|now|clean | snap back|drop DAY | reset")


# --------------------------------------------------- the service behind the full view

COUNT_RULES = "table inet sysnet_count\ndelete table inet sysnet_count\ntable inet sysnet_count {\n" + "".join(
    f"  set {way}{v} {{ typeof {way[0]}ifname . {ip} {side} . udp {port}; flags dynamic; counter; size 20000; timeout 30m; }}\n"
    for way, side, port in (("in", "saddr", "sport"), ("out", "daddr", "dport")) for v, ip in ((4, "ip"), (6, "ip6"))) + "".join(
    f"  set syn{v} {{ typeof oifname . {ip} daddr . tcp dport; flags dynamic; counter; size 20000; timeout 30m; }}\n"
    for v, ip in ((4, "ip"), (6, "ip6"))) + """\
  chain input {
    type filter hook input priority -300;
    iifname "lo" accept
    meta l4proto udp update @in4 { iifname . ip saddr . udp sport }
    meta l4proto udp update @in6 { iifname . ip6 saddr . udp sport }
  }
  chain output {
    type filter hook output priority 300;
    oifname "lo" accept
    meta l4proto udp update @out4 { oifname . ip daddr . udp dport }
    meta l4proto udp update @out6 { oifname . ip6 daddr . udp dport }
    tcp flags & (syn | ack) == syn update @syn4 { oifname . ip daddr . tcp dport }
    tcp flags & (syn | ack) == syn update @syn6 { oifname . ip6 daddr . tcp dport }
  }
}
"""


def output(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def wire_counts() -> tuple[dict[str, list[int]], dict[str, int]]:
    """({"adapter address port": [UDP bytes in, bytes out]}, {the same: TCP connections begun}) since the start"""
    udp: dict[str, list[int]] = {}
    begun: dict[str, int] = {}
    try:
        items = json.loads(output("nft", "-j", "list", "table", "inet", "sysnet_count"))["nftables"]
        for item in items:
            s = item.get("set") or {}
            name = str(s.get("name", ""))
            for e in s.get("elem", []):
                e = e["elem"]
                nic, ip, port = e["val"]["concat"]
                if name.startswith("syn"):
                    begun[f"{nic} {ip} {port}"] = e["counter"]["packets"]
                else:
                    udp.setdefault(f"{nic} {ip} {port}", [0, 0])[name.startswith("out")] = e["counter"]["bytes"]
    except (ValueError, KeyError, TypeError):
        pass
    return udp, begun


def process_cards(pids: set[int]) -> dict[str, dict]:
    """Program file, user and service of each process. Command lines are left out: they can hold secrets."""
    import pwd
    out = {}
    for pid in sorted(pids)[:400]:
        base = Path("/proc") / str(pid)
        try:
            exe = exe_of(pid)
            uid = (base / "status").read_text(errors="replace").split("\nUid:")[1].split()[0]
            group = (base / "cgroup").read_text(errors="replace").strip().splitlines()[-1].split(":", 2)[2]
            try:
                user = pwd.getpwuid(int(uid)).pw_name
            except KeyError:
                user = uid
            out[str(pid)] = {"exe": exe, "user": user, "unit": group}
        except (OSError, IndexError, ValueError):
            continue
    return out


def answer() -> bytes:
    """Everything the panel may ask for"""
    tcp, udp, listening = (tidy_ss(output("ss", what)) for what in ("-tinpeHO", "-unpeHO", "-tulnpeHO"))
    pids = {int(m[2]) for text in (tcp, udp, listening) for m in OWNER.finditer(text)}
    counts, syns = wire_counts()                # after the lists, so that no connection in them is missing here
    return json.dumps({"version": 1, "tcp": tcp, "udp": udp, "listening": listening, "counts": counts, "syns": syns,
                       "processes": process_cards(pids)}).encode() + b"\n"


class Warden:
    """Keeps blocked programs in their control group."""

    def __init__(self, groups=Path("/sys/fs/cgroup")):
        self.groups, self.home, self.on = groups, {}, False       # home: process -> group it came from
        self.odd: set[int] = set()

    def paths(self) -> set[str]:
        now = time.time()
        return {a["path"] for a in read_options()["apps"] if a["until"] is None or a["until"] > now}

    def round(self):
        wanted = self.paths()
        if bool(wanted) != self.on:
            if wanted:
                (self.groups / GROUP).mkdir(exist_ok=True)
            tool("nft", "-f", "-", text=app_rules(bool(wanted)))
            self.on = bool(wanted)
        for pid in [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()] if wanted else []:
            self.catch(pid, wanted)
        self.release(wanted)

    def release(self, wanted: set[str]):
        """Lets everything go that is neither blocked nor was started by a blocked program."""
        try:
            inside = [int(x) for x in (self.groups / GROUP / "cgroup.procs").read_text().split()]
        except OSError:
            return
        odd = {pid for pid in inside if not self.belongs(pid, wanted)}
        ready, self.odd = odd if not wanted else odd & self.odd, odd      # one that is just starting still has its old name
        for pid in inside:
            if pid in ready:
                home = self.home.pop(pid, None)
                if not (home and self.move(pid, home)):
                    (self.groups / FREE).mkdir(exist_ok=True)
                    self.move(pid, FREE)
        self.home = {pid: g for pid, g in self.home.items() if pid in inside}
        for name in (GROUP, FREE):
            if not wanted or name == FREE:
                try:
                    (self.groups / name).rmdir()
                except OSError:              # missing, or still in use
                    pass

    def belongs(self, pid: int, wanted: set[str]) -> bool:
        for _ in range(12):
            if self.exe(pid) in wanted:
                return True
            try:
                pid = int(Path(f"/proc/{pid}/stat").read_text(errors="replace").rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                return False
            if pid < 2:
                return False
        return False

    @staticmethod
    def exe(pid: int) -> str | None:
        try:
            return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            return None

    def move(self, pid: int, group: str) -> bool:
        try:
            (self.groups / group.lstrip("/") / "cgroup.procs").write_text(str(pid))
            return True
        except OSError:
            return False

    @staticmethod
    def group(pid: int) -> str:
        try:
            return [x[3:] for x in Path(f"/proc/{pid}/cgroup").read_text(errors="replace").split("\n") if x.startswith("0::")][0]
        except (OSError, IndexError):
            return ""

    def catch(self, pid: int, wanted: set[str]):
        if self.exe(pid) not in wanted:
            return
        group = self.group(pid)
        if not group:
            return
        if group.strip("/") != GROUP and self.move(pid, GROUP):
            self.home[pid] = group
            self.cut(pid)

    @staticmethod
    def cut(pid: int):
        """Ends the connections it already has; the firewall only knows new ones by their group."""
        for kind in ("-t", "-u"):
            for line in tidy_ss(output("ss", kind + "npHO")).splitlines():
                f = [x for x in line.split() if re.search(r":\d+$", x)]      # local and other address
                if f"pid={pid}," in line and len(f) >= 2:
                    (here, a), (there, b) = f[0].rsplit(":", 1), f[1].rsplit(":", 1)
                    output("ss", "-K", kind, "src", here, "sport", "=", f":{a}", "dst", there, "dport", "=", f":{b}")


class Gate:
    """Holds a blocked program at its very start until it is in the control group.

    Moving a process takes the kernel up to some hundredths of a second, enough for a small
    program to go online. With fanotify the kernel asks before it runs the file. This lives in
    a process of its own that never starts anything: it could otherwise wait for itself.
    """
    ADD, PERM, CLASS, NONBLOCK, CLOEXEC, ALLOW = 1, 0x40000, 4, 2, 1, 1

    def __init__(self, warden: Warden):
        self.warden, self.pid, self.pipe = warden, 0, None

    def start(self):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        try:
            fd = libc.fanotify_init(self.CLASS | self.NONBLOCK | self.CLOEXEC, os.O_RDONLY | os.O_CLOEXEC)
        except AttributeError:
            return
        if fd < 0:                              # an old kernel: catching right after the start has to do
            return
        read, write = os.pipe()
        self.pid = os.fork()
        if self.pid:
            os.close(fd)
            os.close(write)
            os.set_blocking(read, False)
            self.pipe = read
            return
        try:
            os.close(read)
            libc.prctl(1, 9)                    # end together with the service
            self._run(ctypes, libc, fd, write)
        finally:
            os._exit(0)

    def _run(self, ctypes, libc, fd, write):
        import select
        import signal
        import struct
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        marked, parent = {}, os.getppid()
        while os.getppid() == parent:
            wanted = self.warden.paths()
            for path in wanted:                 # after an update the same path is another file
                try:
                    s = os.stat(path)
                except OSError:
                    continue
                if marked.get(path) != (s.st_dev, s.st_ino) and libc.fanotify_mark(
                        fd, self.ADD, ctypes.c_uint64(self.PERM), -100, os.fsencode(path)) == 0:
                    marked[path] = (s.st_dev, s.st_ino)
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                data = os.read(fd, 8192)
            except OSError:
                continue
            i, wanted = 0, self.warden.paths()
            while i + 24 <= len(data):
                size, _, _, _, _, file, pid = struct.unpack_from("=IBBHQii", data, i)
                i += size
                if file < 0:
                    continue
                try:
                    if os.readlink(f"/proc/self/fd/{file}").removesuffix(" (deleted)") in wanted:
                        group = self.warden.group(pid)
                        if group.strip("/") != GROUP and self.warden.move(pid, GROUP):
                            os.write(write, f"{pid} {group}\n".encode())
                except OSError:
                    pass
                finally:
                    os.write(fd, struct.pack("=iI", file, self.ALLOW))
                    os.close(file)

    def collect(self):
        """Learns from the gate where its processes came from."""
        try:
            text = os.read(self.pipe, 65536).decode() if self.pipe is not None else ""
        except OSError:
            return
        for line in text.splitlines():
            pid, _, group = line.partition(" ")
            if pid.isdigit() and group:
                self.warden.home.setdefault(int(pid), group)

# ------------------------------------------------- traces of an intruder: commands

SECRET = re.compile(r"((?:key|token|secret|pass|pwd)\w{0,40}\s{0,3}[=:]\s{0,3}|-{1,2}[\w-]{0,20}(?:key|token|secret|pass|pwd)\w{0,20}\s|(?:bearer|basic)\s{1,3}|\s-u\s{0,3}[^\s:]{1,60}:(?=\S)|\bsshpass\s{1,3}-p\s{0,3}|\bnet1?(?:\.exe)?\s{1,3}user\s{1,3}[^\s/]\S{0,60}\s{1,3}(?![-/])|\bmysql\w{0,6}\s.{0,80}?\s-p(?=\S))\S+"
                    r"|(?<=://)[^\s/@]{1,200}(?=@)", re.I)
LOOKING, SUSPICIOUS, HOSTILE = 1, 2, 3
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "busybox", "cmd", "powershell", "pwsh"}
RUNNER = re.compile(r"(python|pypy|perl|ruby|php|node|sudo|doas|env|nohup|setsid|busybox)[\d.]*(w|-cgi)?")
# What a program is called says enough: name -> (kind, weight, technique in MITRE ATT&CK)
TOOLS = {name: (kind, weight, attack) for kind, weight, attack, names in (
    ("looking", LOOKING, "T1033", "whoami id who w users last lastlog groups quser qwinsta"),
    ("looking", LOOKING, "T1082", "uname hostname hostnamectl systeminfo lscpu dmidecode lsmod ver"),
    ("looking", LOOKING, "T1049", "netstat ss ifconfig ipconfig arp route nbtstat"),
    ("looking", LOOKING, "T1057", "ps pstree tasklist pslist"),
    ("looking", LOOKING, "T1087", "getent"),
    ("tool", SUSPICIOUS, "T1046", "nmap masscan zmap rustscan naabu nikto gobuster ffuf feroxbuster wfuzz dirb dirsearch sqlmap nuclei enum4linux enum4linux-ng smbmap"),
    ("tool", SUSPICIOUS, "T1110", "hydra medusa ncrack patator hashcat john kerbrute crowbar"),
    ("tool", HOSTILE, "T1059", "msfconsole msfvenom msfrpcd meterpreter sliver-client sliver-server havoc empire evil-winrm"),
    ("tool", HOSTILE, "T1021", "crackmapexec netexec nxc psexec wmiexec smbexec atexec"),
    ("tool", HOSTILE, "T1557", "responder ettercap bettercap mitm6 ntlmrelayx"),
    ("privesc", HOSTILE, "T1082", "linpeas linenum winpeas winpeasx64 winpeasany pspy pspy32 pspy64 linux-exploit-suggester les seatbelt lse unix-privesc-check traitor beroot"),
    ("tool", HOSTILE, "T1087.002", "sharphound bloodhound bloodhound-python adfind rubeus certify certipy powerview pingcastle adrecon"),
    ("creds", HOSTILE, "T1003", "mimikatz lazagne secretsdump mimipenguin gsecdump pypykatz nanodump unshadow pwdump fgdump hashdump"),
    ("tunnel", SUSPICIOUS, "T1572", "chisel ligolo ligolo-ng ngrok frpc frps iox gost revsocks proxychains proxychains4 dnscat dnscat2 iodine ptunnel"),
    ("miner", HOSTILE, "T1496", "xmrig xmr-stak minerd cpuminer ccminer nbminer t-rex lolminer phoenixminer ethminer nanominer teamredminer"),
) for name in names.split()}
# What a program is told to do: (kind, weight, technique, pattern). Patterns look only a short way, so that no long line can keep them busy.
ORDERS = [(kind, weight, attack, re.compile(pattern, re.I)) for kind, weight, attack, pattern in (
    ("revshell", HOSTILE, "T1059", r"/dev/(tcp|udp)/[\w.:-]{1,80}/\d"),
    ("revshell", HOSTILE, "T1059", r"^(nc|ncat|netcat|nc\.\w{1,12})\b.{0,200}\s(-\w{0,6}[ec]|--(sh-)?exec)\s{1,3}\S{0,60}(sh|cmd|powershell)\b"),
    ("revshell", HOSTILE, "T1059", r"\bmkfifo\b.{0,200}\b(nc|ncat|netcat|telnet|openssl)\b"),
    ("revshell", HOSTILE, "T1059", r"^socat\b.{0,200}\bexec:.{0,40}(sh|cmd|powershell)\b"),
    ("revshell", HOSTILE, "T1059", r"\bsocket\b.{0,400}(pty\.spawn|dup2|/bin/(ba|z|da)?sh\b|cmd\.exe)"),
    ("revshell", HOSTILE, "T1059", r"fsockopen\s?\(.{0,200}(exec|proc_open|/bin/)"),
    ("revshell", HOSTILE, "T1059.001", r"Net\.Sockets\.TCPClient"),
    ("revshell", HOSTILE, "T1059", r"pty\.spawn\s?\("),
    ("cradle", HOSTILE, "T1105", r"\b(iex|invoke-expression)\b.{0,300}\b(downloadstring|downloaddata|webclient|iwr|irm|invoke-webrequest|invoke-restmethod)\b"),
    ("cradle", HOSTILE, "T1105", r"\b(downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod)\b.{0,300}\|\s{0,3}(iex|invoke-expression)\b"),
    ("cradle", SUSPICIOUS, "T1105", r"\b(curl|wget)\b.{1,300}\|\s{0,3}(sudo\s{1,3})?(ba|z|da|k)?sh\b"),
    ("cradle", HOSTILE, "T1140", r"\bbase64\s{1,3}(-d|-D|--decode)\b.{0,200}\|\s{0,3}(sudo\s{1,3})?((ba|z|da)?sh|python\d?|perl)\b"),
    ("cradle", HOSTILE, "T1105", r"^certutil\b.{0,200}[-/](urlcache|decode|decodehex)\b"),
    ("cradle", HOSTILE, "T1218.005", r"^mshta\b.{0,40}(https?:|javascript:|vbscript:)"),
    ("cradle", HOSTILE, "T1218.010", r"^regsvr32\b.{0,200}(scrobj|[-/]i:\s?https?:)"),
    ("cradle", HOSTILE, "T1218.011", r"^rundll32\b.{0,100}(javascript:|https?:|url\.dll,\s?openurl)"),
    ("cradle", SUSPICIOUS, "T1197", r"^bitsadmin\b.{0,100}[-/]transfer\b"),
    ("encoded", SUSPICIOUS, "T1027", r"^(powershell|pwsh)\b.{0,300}\s[-/]e(nc?|nco\w{0,12}|c)?\s{1,3}[\"']?[A-Za-z0-9+/=]{40}"),
    ("creds", HOSTILE, "T1003.001", r"sekurlsa|lsadump|comsvcs\S{0,8}\s{0,3},?\s{0,3}(minidump|#\+?24)|\bprocdump\w{0,4}\b.{0,80}\blsass\b"),
    ("creds", HOSTILE, "T1003.002", r"^reg\s{1,3}save\s{1,3}\"?hk(lm|ey_local_machine)\\(sam|security|system)\b|^ntdsutil\b"),
    ("creds", HOSTILE, "T1003.008", r"^(cat|cp|less|more|head|tail|tar|base64|xxd|strings|dd|nc|curl|scp)\b.{0,200}/etc/g?shadow\b"),
    ("creds", SUSPICIOUS, "T1555", r"^(cat|cp|tar|zip|base64|xxd|strings|curl|sqlite3)\b.{0,300}(Login Data|logins\.json|key4\.db|cookies\.sqlite|\.local/share/keyrings|/Cookies\b)"),
    ("creds", SUSPICIOUS, "T1552.004", r"^(cat|cp|tar|zip|base64|xxd|curl|nc)\b.{0,300}\.ssh/(id_\w{1,20}(?![\w.]{0,20}\.pub\b)|\s|$)"),
    ("creds", SUSPICIOUS, "T1552.001", r"^(e|f)?grep\b.{0,20}\s-\w{0,6}r\w{0,6}\b.{0,60}(password|passwd|secret|api.?key)"),
    ("creds", SUSPICIOUS, "T1555.004", r"^cmdkey\b.{0,20}[-/]list\b|^vaultcmd\b.{0,20}[-/]list"),
    ("privesc", SUSPICIOUS, "T1548.001", r"^find\b.{0,200}\s-perm\s{1,3}\S{0,3}(0?[2467]000|[ug]=s|[ug]\+s)"),
    ("privesc", SUSPICIOUS, "T1548", r"^getcap\b.{0,20}\s-r\b|^whoami\b.{0,20}[-/](priv|all)\b|^accesschk"),
    ("privesc", SUSPICIOUS, "T1548.001", r"^chmod\b(\s{1,3}-\w{1,6})?\s{1,3}([ugo]{0,3}\+\w{0,3}s\w{0,2}|0?[46][0-7]{3})\s"),
    ("evasion", HOSTILE, "T1562.001", r"\bset-mppreference\b.{0,200}-disable\w{1,40}\s{1,3}(\$true|1)|\badd-mppreference\b.{0,40}-exclusion"),
    ("evasion", HOSTILE, "T1562.004", r"^netsh\b.{0,40}\b(advfirewall\s{1,3}set\s{1,3}\w{1,20}\s{1,3}state\s{1,3}off|firewall\s{1,3}set\s{1,3}opmode\s{1,3}(mode=)?disable)|\bset-netfirewallprofile\b.{0,80}-enabled\s{1,3}false"),
    ("evasion", SUSPICIOUS, "T1562.001", r"^(systemctl|service|sc|net)\b.{0,60}\b(stop|disable|mask|delete)\b.{0,60}\b(firewalld|ufw|auditd|clamav\S{0,20}|clamd|fail2ban|crowdsec|apparmor|falcon-sensor|windefend|sense|mpssvc|eventlog)\b"),
    ("evasion", SUSPICIOUS, "T1562.004", r"^ufw\s{1,3}(--force\s{1,3})?(disable|reset)\b|^setenforce\s{1,3}(0|permissive)\b|^iptables\b.{0,30}\s(-F|--flush)\s{0,3}$|^nft\s{1,3}flush\s{1,3}ruleset"),
    ("logs", HOSTILE, "T1070.001", r"^wevtutil\b\s{1,3}(cl|clear-log)\b|\bclear-eventlog\b"),
    ("logs", HOSTILE, "T1070.002", r"^(rm|shred|truncate|unlink)\b.{0,200}(\.(ba|z)sh_history|/var/log/(auth\.log|secure|wtmp|btmp|lastlog|audit|journal|syslog|messages))\b|^ln\b.{0,40}/dev/null\s{1,3}\S{0,80}_history"),
    ("logs", SUSPICIOUS, "T1070.002", r"^journalctl\b.{0,80}--vacuum-(time|size|files)=(0|1)[a-zA-Z]{0,2}\b"),
    ("ransom", HOSTILE, "T1490", r"^vssadmin\b.{0,40}\b(delete|resize)\s{1,3}shadow|^wbadmin\b.{0,10}\bdelete\b|^bcdedit\b.{0,80}(recoveryenabled\s{1,3}no|ignoreallfailures)|^wmic\b.{0,20}\bshadowcopy\b.{0,40}\bdelete\b"),
    ("account", HOSTILE, "T1136", r"^net1?\s{1,3}(user|localgroup)\b.{0,120}[-/]add\b|\b(new-localuser|add-localgroupmember)\b"),
    ("account", HOSTILE, "T1136.001", r"^(useradd|adduser|usermod)\b.{0,100}(\s-o\b|--non-unique|\s-u\s{0,3}0\b)"),
    ("account", SUSPICIOUS, "T1098", r"^(usermod|gpasswd)\b.{0,80}\b(sudo|wheel|root|docker|adm)\b"),
    ("account", HOSTILE, "T1098.004", r"\b(echo|printf)\b.{0,900}>{1,2}\s{0,3}\S{0,80}authorized_keys\b|^tee\b.{0,80}authorized_keys\b"),
    ("account", SUSPICIOUS, "T1547.001", r"^reg\s{1,3}add\b.{0,120}\\currentversion\\run(once)?\b"),
    ("remote", HOSTILE, "T1047", r"^wmic\b.{0,120}\bprocess\b.{0,20}\bcall\b.{0,10}\bcreate\b"),
    ("tunnel", SUSPICIOUS, "T1572", r"^ssh\b.{0,200}\s-\w{0,8}R\s{0,3}\S{0,80}\d{1,5}:|^cloudflared\b.{0,40}\btunnel\b|^plink\b.{0,100}\s-R\s|^netsh\b.{0,40}\bportproxy\b.{0,20}\badd\b"),
    ("miner", HOSTILE, "T1496", r"stratum(\+\w{1,4})?://|--donate-level\b|--coin[= ]{1,3}(monero|xmr)\b"),
    ("exfil", HOSTILE, "T1567", r"^(curl|wget|powershell|pwsh)\b.{0,400}(\s-T\b|--upload-file|\s-F\b|--data-binary|--post-file|-infile).{0,400}(transfer\.sh|file\.io|0x0\.st|gofile\.io|pastebin\.com|webhook\.site|oastify\.com|requestbin)"),
    ("exfil", SUSPICIOUS, "T1567", r"^(curl|wget|powershell|pwsh)\b.{0,400}(api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)"),
    ("looking", SUSPICIOUS, "T1482", r"^nltest\b|^net1?\s{1,3}(user|group|accounts)\b.{0,80}[-/]domain\b|^setspn\b.{0,20}\s-q|^dsquery\b"),
    ("looking", LOOKING, "T1087", r"^(cat|less|head)\b.{0,40}/etc/(passwd|group)\b|^net1?\s{1,3}(user|localgroup|group|view|share|session|accounts)\b"),
    ("looking", LOOKING, "T1069", r"^sudo\s{1,3}(-n\s{1,3})?(-l|--list)\b"),
    ("looking", LOOKING, "T1016", r"^ip\s{1,3}(-\w{1,6}\s{1,3}){0,3}(a|addr|address|r|route|n|neigh)\b|^netsh\s{1,3}wlan\s{1,3}show\s{1,3}profile"),
    ("looking", LOOKING, "T1082", r"^cat\b.{0,40}/(etc/(os-release|issue|\w{1,20}-release)|proc/version)\b|^(env|printenv|set)$"),
    ("looking", LOOKING, "T1053", r"^crontab\s{1,3}-l\b|^cat\b.{0,40}/etc/cron|^schtasks\b.{0,20}[-/]query\b"),
    ("looking", LOOKING, "T1083", r"^ls\b.{0,20}\s/(home|root|opt|var/www)\b|^find\s{1,3}/\s"),
    ("looking", LOOKING, "T1518", r"^(wmic|get-ciminstance)\b.{0,60}\b(antivirusproduct|product|qfe)\b"),
)]
# Without one of these words the slower patterns cannot fit: saves time, because every started program is looked at.
WORDS = ("/dev/tcp", "/dev/udp", "mkfifo", "socket", "fsockopen", "pty", "iex", "invoke-expression", "curl", "wget", "base64", "sekurlsa", "lsadump", "comsvcs", "lsass", "mppreference", "netfirewallprofile",
         "clear-eventlog", "localuser", "localgroupmember", "authorized_keys", "stratum", "--donate-level", "--coin")
TERMINALS = {"gnome-terminal-", "ptyxis", "ptyxis-agent", "kgx", "konsole", "yakuake", "xterm", "uxterm", "alacritty", "kitty", "foot", "footclient", "tilix", "terminator",
             "xfce4-terminal", "mate-terminal", "qterminal", "lxterminal", "wezterm-gui", "ghostty", "guake", "tilda", "warp", "terminology", "urxvt", "st", "code", "codium", "cursor",
             "zed-editor", "tmux: server", "tmux: client", "screen", "zellij", "windowsterminal", "openconsole", "conemu64", "mintty"}
INSTALLERS = {"dnf", "dnf5", "dnf5daemon-serv", "yum", "rpm", "rpm-ostree", "apt", "apt-get", "dpkg", "aptd", "unattended-upgr", "packagekitd", "pacman", "zypper", "akmods", "dkms",
              "kernel-install", "anacron", "run-parts", "dracut", "flatpak", "snapd"}


def mask(text: str, most=300) -> str:
    """One line to show, without passwords in it"""
    text = " ".join("".join(c if c.isprintable() else " " for c in text[:4000]).split())
    return SECRET.sub(lambda m: (m[1] or "") + "…", text)[:most]


def plain_name(path: str) -> str:
    name = re.split(r"[/\\]", path.strip("\"'"))[-1].lower().lstrip("-")
    return re.sub(r"\.(exe|com|py|sh|ps1|pl|rb|bat|cmd)$", "", name)


def judge(args: list[str]) -> list[tuple[str, int, str, str]]:
    """What a command looks like to somebody who knows how intruders work: [(kind, weight, technique, word)].
    A hint, not a proof: administrators use many of the same commands."""
    args = [str(a)[:4000] for a in args[:200] if a]
    if not args:
        return []
    names = [plain_name(args[0])]
    rest = args[1:]
    while rest and RUNNER.fullmatch(names[-1]) and len(names) < 4:       # sudo python3 sqlmap.py: all three names count
        while rest and rest[0].startswith("-") and names[-1] not in ("sudo", "doas"):
            if rest[0] in ("-c", "-e", "-m", "-r"):
                break
            rest = rest[1:]
        if not rest or rest[0].startswith("-"):
            break
        names.append(plain_name(rest[0]))
        rest = rest[1:]
    out = {}
    for name in names:
        if name in TOOLS:
            kind, weight, attack = TOOLS[name]
            out.setdefault((kind, attack), (kind, weight, attack, name))
    line = " ".join(args)[:6000]
    short = " ".join([names[0], *args[1:]])[:6000]
    lines = {short, " ".join([names[-1], *rest])[:6000]}
    if names[0] in SHELLS and len(args) > 2:                             # sh -c "...": what is inside counts as well
        inside = next((a for i, a in enumerate(args[1:], 1) if re.fullmatch(r"[-/]\w{0,6}c(ommand)?|[-/][ck]", args[i - 1], re.I)), "")
        for part in re.split(r"[;&|\n]{1,2}", inside[:4000])[:40]:
            words = part.split()
            if words:
                lines.add(" ".join([plain_name(words[0]), *words[1:]]))
                if plain_name(words[0]) in TOOLS:
                    kind, weight, attack = TOOLS[plain_name(words[0])]
                    out.setdefault((kind, attack), (kind, weight, attack, plain_name(words[0])))
    lower = line.lower()
    slow = any(w in lower for w in WORDS)
    for kind, weight, attack, pattern in ORDERS:
        if not slow and "^" not in pattern.pattern:
            continue
        for text in (*lines, line):
            if m := pattern.search(text):
                if out.get((kind, attack), ("", 0))[1] < weight:
                    out[kind, attack] = (kind, weight, attack, mask(m[0], 40))
                break
    return sorted(out.values(), key=lambda x: -x[1])


def stat_of(pid: int, proc=Path("/proc")) -> tuple[str, int, int]:
    """(name, parent, terminal) of a process"""
    text = (proc / str(pid) / "stat").read_text(errors="replace")
    name, rest = text[text.index("(") + 1:text.rindex(")")], text[text.rindex(")") + 2:].split()
    return name, int(rest[1]), int(rest[4])


def family(pid: int, proc=Path("/proc")) -> list[tuple[int, str]]:
    """[(number, name)] of the process, its parent and so on, without init"""
    out = []
    while pid > 1 and len(out) < 16:
        try:
            name, parent, _ = stat_of(pid, proc)
        except (OSError, ValueError, IndexError):
            break
        out.append((pid, name))
        pid = parent
    return out


def wired(pid: int, proc=Path("/proc")) -> bool:
    """Is its input or output a connection to another computer? That is how a remote-controlled shell looks."""
    base = proc / str(pid)
    marks = set()
    for n in ("0", "1"):
        try:
            if m := re.fullmatch(r"socket:\[(\d+)\]", os.readlink(base / "fd" / n)):
                marks.add(m[1])
        except OSError:
            continue
    for name in ("tcp", "tcp6") if marks else ():
        try:
            with open(base / "net" / name, errors="replace") as f:
                if any(len(x) > 9 and x[9] in marks for x in map(str.split, f)):
                    return True
        except OSError:
            continue
    return False


def by_hand(line: list[tuple[int, str]], terminal: bool) -> bool:
    """Typed by the user: it has a terminal, and one of the known terminal programs is above it"""
    return terminal and any(name.lower() in TERMINALS for _, name in line[1:])


def describe(pid: int, args: list[str], proc=Path("/proc")) -> dict | None:
    """A started command, if it is worth a look"""
    hits = judge(args)
    shell = plain_name(args[0]) in SHELLS if args else False
    if not hits and not shell:
        return None
    line = family(pid, proc)
    linked = wired(pid, proc) if shell or hits else False
    if shell and linked and not any(h[0] == "revshell" for h in hits):
        hits.insert(0, ("revshell", HOSTILE, "T1059", "socket"))
    if not hits:
        return None
    try:
        terminal = bool(stat_of(pid, proc)[2])
    except (OSError, ValueError, IndexError):
        terminal = False
    try:
        uid = os.stat(proc / str(pid)).st_uid
    except OSError:
        uid = -1
    try:
        exe = exe_of(pid) if proc == Path("/proc") else ""
    except OSError:
        exe = ""
    names = [name for _, name in line[1:]]
    return {"pid": pid, "uid": uid, "exe": exe[:200], "cmd": mask(" ".join(args)), "hits": hits[:4], "from": names[:8], "line": [p for p, _ in line],
            "root": line[-1][0] if line else pid, "hand": by_hand(line, terminal) and not linked and not any(wired(p, proc) for p, _ in line[1:6]),
            "install": any(n in INSTALLERS for n in names)}


def arguments(pid: int, proc=Path("/proc")) -> list[str]:
    try:
        with open(proc / str(pid) / "cmdline", "rb") as f:
            return [x.decode("utf-8", "replace") for x in f.read(16384).split(b"\0") if x]
    except OSError:
        return []


class Commands:
    """The last commands worth a look. Everything else is forgotten at once and never told to anybody."""

    def __init__(self, proc=Path("/proc")):
        self.proc, self.n = proc, 0
        self.found, self.small = deque(maxlen=200), deque(maxlen=200)     # many harmless ones must not push out the others
        self.recent: OrderedDict[int, tuple] = OrderedDict()               # what a process was, for when it is gone already

    def add(self, pid: int):
        args = arguments(pid, self.proc)
        if not args:
            return
        try:
            exe = exe_of(pid) if self.proc == Path("/proc") else ""
        except OSError:
            exe = ""
        self.recent.pop(pid, None)
        self.recent[pid] = (exe, args[0])
        while len(self.recent) > 600:
            self.recent.popitem(last=False)
        event = describe(pid, args, self.proc)
        if not event or os.getpid() in event["line"]:                      # its own tools
            return
        self.n += 1
        event.update(n=self.n, at=round(time.time(), 1), exe=event["exe"] or exe[:200])
        (self.small if event["hits"][0][1] == LOOKING else self.found).append(event)

    def told(self) -> list[dict]:
        return sorted([*self.found, *self.small], key=lambda e: e["n"])


# ----------------------------------------------------- traces of an intruder: files

# kind -> places below the home folder of the user
TREASURES = {
    "passwords": [f"{base}/{browser}/{profile}/Login Data" for base, browser in (
        (".config", "google-chrome"), (".config", "chromium"), (".config", "BraveSoftware/Brave-Browser"), (".config", "microsoft-edge"), (".config", "vivaldi"),
        (".var/app/com.google.Chrome/config", "google-chrome"), (".var/app/org.chromium.Chromium/config", "chromium"),
        (".var/app/com.brave.Browser/config", "BraveSoftware/Brave-Browser")) for profile in ("Default", "Profile *")]
    + [f"{base}/*/{name}" for base in (".mozilla/firefox", ".config/mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox", ".thunderbird", ".zen", ".librewolf")
       for name in ("logins.json", "key4.db")],
    "cookies": [f"{base}/{profile}/{name}" for base in (".config/google-chrome", ".config/chromium", ".config/BraveSoftware/Brave-Browser", ".config/microsoft-edge", ".config/vivaldi",
                                                        ".var/app/com.google.Chrome/config/google-chrome", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser")
                for profile in ("Default", "Profile *") for name in ("Cookies", "Network/Cookies")]
    + [f"{base}/*/cookies.sqlite" for base in (".mozilla/firefox", ".config/mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox", ".zen", ".librewolf")],
    "ssh": [".ssh/id_*", ".ssh/*.pem", ".ssh/*.key"],
    "gpg": [".gnupg/private-keys-v1.d/*", ".gnupg/secring.gpg"],
    "keyring": [".local/share/keyrings/*.keyring", ".local/share/kwalletd/*.kwl", ".local/share/keyrings/user.keystore", ".config/keepassxc/*.kdbx", "*.kdbx", "Documents/*.kdbx"],
    "cloud": [".aws/credentials", ".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json", ".azure/msal_token_cache.json", ".kube/config", ".docker/config.json",
              ".config/gh/hosts.yml", ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".local/share/sysnet-data/keys.json"],
    "wallet": [".bitcoin/wallet.dat", ".electrum/wallets/*", ".config/Exodus/exodus.wallet/*", ".config/solana/id.json", ".ethereum/keystore/*", ".config/*/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/CURRENT"],
}
TREASURES_OF_ALL = {"shadow": ["/etc/shadow", "/etc/gshadow", "/etc/sudoers"]}


class Files:
    """Tells which program opens the few files that thieves look for. It learns that they were opened, never what is in them."""
    MARK, FOLLOW_NOT, OPEN = 1, 4, 0x20
    MOST = 400

    def __init__(self, user: int | None, commands: Commands):
        self.user, self.commands, self.fd, self.n = user, commands, -1, 0
        self.marked: dict[str, tuple] = {}
        self.kinds: dict[str, str] = {}
        self.found: OrderedDict[tuple, dict] = OrderedDict()
        self.home = None
        if user is not None:
            import pwd
            try:
                self.home = Path(pwd.getpwuid(user).pw_dir)
            except KeyError:
                pass

    def start(self) -> int:
        import ctypes
        self._libc = ctypes.CDLL(None, use_errno=True)
        try:
            self.fd = self._libc.fanotify_init(2 | 1, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOATIME", 0) | getattr(os, "O_LARGEFILE", 0))      # only tell, hold up nobody
        except AttributeError:
            self.fd = -1
        if self.fd >= 0:
            self.look()
        return self.fd

    def places(self) -> dict[str, str]:
        out = {}
        for kind, paths in TREASURES_OF_ALL.items():
            out.update(dict.fromkeys(paths, kind))
        for kind, patterns in TREASURES.items() if self.home and self.home.is_absolute() and len(self.home.parts) > 1 else ():
            for pattern in patterns:
                try:
                    for p in itertools.islice(self.home.glob(pattern), 40):
                        if kind != "ssh" or p.suffix != ".pub":
                            s = os.lstat(p)
                            if s.st_uid == self.user and os.path.realpath(p.parent).startswith(str(self.home)) and (s.st_mode & 0o170000) == 0o100000:
                                out[str(p)] = kind                         # a link could lead to somebody else's file
                except (OSError, ValueError, RuntimeError):
                    continue
        return dict(itertools.islice(out.items(), self.MOST))

    def look(self):
        """Files come and go: programs write a new one and put it in the place of the old"""
        import ctypes
        self.kinds = self.places()
        for path in self.kinds:
            try:
                s = os.lstat(path)
            except OSError:
                continue
            if self.marked.get(path) != (s.st_dev, s.st_ino) and self._libc.fanotify_mark(
                    self.fd, self.MARK | self.FOLLOW_NOT, ctypes.c_uint64(self.OPEN), -100, os.fsencode(path)) == 0:
                self.marked[path] = (s.st_dev, s.st_ino)

    def read(self):
        import struct
        try:
            data = os.read(self.fd, 16384)
        except OSError:
            return
        i = 0
        while i + 24 <= len(data):
            size, _, _, _, _, file, pid = struct.unpack_from("=IBBHQii", data, i)
            i += max(size, 24)
            if file < 0:
                continue
            try:
                path = os.readlink(f"/proc/self/fd/{file}").removesuffix(" (deleted)")
            except OSError:
                path = ""
            finally:
                os.close(file)
            if path and pid != os.getpid():
                self.add(path, pid)

    def add(self, path: str, pid: int):
        kind = self.kinds.get(path)
        if not kind:
            return
        exe, name = self.commands.recent.get(pid, ("", ""))
        try:
            exe = exe_of(pid)
        except OSError:
            pass
        line = family(pid)
        if os.getpid() in [p for p, _ in line]:
            return
        try:
            terminal, script = bool(stat_of(pid)[2]), ""
            args = arguments(pid)
            if args and RUNNER.fullmatch(plain_name(exe)):                # which script, without its other words
                script = next((a for a in args[1:] if not a.startswith("-")), "")[:200]
        except (OSError, ValueError, IndexError):
            terminal, script = False, ""
        key, now = (path, exe, script), round(time.time(), 1)
        e = self.found.pop(key, None) or {"at": now, "count": 0, "kind": kind, "path": path, "exe": exe[:200], "name": (line[0][1] if line else plain_name(name))[:60],
                                          "script": mask(script, 200), "from": [n for _, n in line[1:]][:8], "hand": by_hand(line, terminal)}
        if now - e["at"] > 3600:
            e.update(at=now, count=0)
        self.n += 1
        e.update(n=self.n, last=now, count=e["count"] + 1)
        self.found[key] = e
        while len(self.found) > 300:
            self.found.popitem(last=False)


def new_programs():
    """The kernel tells about every started program, so a blocked one has no head start."""
    import socket
    import struct
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)          # NETLINK_CONNECTOR
        s.bind((os.getpid(), 1))
        body = struct.pack("=IIIIHHI", 1, 1, 0, 0, 4, 0, 1)                  # process events: listen
        s.send(struct.pack("=IHHII", 16 + len(body), 3, 0, 0, os.getpid()) + body)
        return s
    except OSError:
        return None


def serve() -> int:
    """Runs as a service until it is switched off."""
    import selectors
    import signal
    import socket
    import struct
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    SOCKET.parent.mkdir(mode=0o755, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    user = read_options()["view"]
    warden, selector, clients = Warden(), selectors.DefaultSelector(), set()
    door = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        door.bind(str(SOCKET))
        os.chmod(SOCKET, 0o600)
        if user is not None:
            os.chown(SOCKET, user, -1)
        door.listen(4)
        door.setblocking(False)
        selector.register(door, selectors.EVENT_READ, "door")
        tool("nft", "-f", "-", text=COUNT_RULES)
        try:
            warden.round()                     # the control group must be there before the gate opens
        except (Failed, OSError) as e:
            print(e, file=sys.stderr)
        gate = Gate(warden)
        gate.start()
        commands = Commands()
        files = Files(user, commands)
        if files.start() >= 0:
            selector.register(files.fd, selectors.EVENT_READ, "files")
        events = new_programs()
        if events:
            events.setblocking(False)
            selector.register(events, selectors.EVENT_READ, "events")
        due, again, last, said, began = 0.0, time.monotonic() + 60, -1.0, b"", round(time.time(), 1)
        while True:
            if time.monotonic() >= due:
                try:
                    gate.collect()
                    warden.round()
                except (Failed, OSError) as e:
                    print(e, file=sys.stderr)
                due = time.monotonic() + (2 if warden.on else 10)
            if files.fd >= 0 and time.monotonic() >= again:
                again = time.monotonic() + 60
                files.look()
            for key, _ in selector.select(max(0.05, due - time.monotonic())):
                if key.data == "events":
                    try:
                        data = key.fileobj.recv(4096)
                        what = struct.unpack_from("=I", data, 36)[0]
                        if what == 2:                                        # a program was started
                            pid = struct.unpack_from("=i", data, 56)[0]
                            if warden.on:
                                warden.catch(pid, warden.paths())
                            commands.add(pid)
                    except (OSError, struct.error, ValueError, IndexError):
                        pass
                elif key.data == "files":
                    files.read()
                elif key.data == "door":
                    c, _ = door.accept()
                    uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
                    if uid not in (0, user) or len(clients) >= 8:
                        c.close()
                        continue
                    c.settimeout(1)                        # one that does not listen must not hold up the rest
                    clients.add(c)
                    selector.register(c, selectors.EVENT_READ, "client")
                else:
                    c = key.fileobj
                    try:
                        asked = c.recv(64)
                        if asked.startswith(b"watch"):
                            c.sendall(json.dumps({"version": 1, "began": began, "commands": commands.told(), "files": list(files.found.values()),
                                                  "watched": len(files.marked), "sees_commands": bool(events)}).encode() + b"\n")
                            continue
                        if asked:
                            if time.monotonic() - last > 0.5:              # however often somebody asks
                                last, said = time.monotonic(), answer()
                            c.sendall(said)
                            continue
                    except OSError:
                        pass
                    selector.unregister(c)
                    clients.discard(c)
                    c.close()
    finally:
        SOCKET.unlink(missing_ok=True)
        for table in ("sysnet_count", "sysnet_apps"):
            output("nft", "delete", "table", "inet", table)
        warden.release(set())
        try:
            SOCKET.parent.rmdir()
        except OSError:
            pass


UPDATERS = {"dnf": ("dnf", "-y", "upgrade", "--refresh"), "apt-get": ("apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade")}


def updater() -> str:
    """The package manager that may be told to install all updates without further questions; "" on systems where that is not wise"""
    if Path("/run/ostree-booted").exists():
        return ""
    return next((name for name in UPDATERS if shutil.which(name, path="/usr/bin:/bin:/usr/sbin:/sbin")), "")


# What SysNet can install from the system's own packages: {name: {package manager: packages}}, and what is started afterwards
PACKAGES = {"clamav": {"dnf": ("clamav", "clamav-freshclam"), "apt-get": ("clamav", "clamav-freshclam")},
            "box": {"dnf": ("bubblewrap", "strace", "iproute", "nftables"), "apt-get": ("bubblewrap", "strace", "iproute2", "nftables")},
            "backup": {"dnf": ("restic", "rclone", "gnupg2"), "apt-get": ("restic", "rclone", "gnupg")},
            "image": {"dnf": ("rear", "xorriso", "mtools", "dosfstools", "syslinux", "grub2-efi-x64-modules", "grub2-tools-extra", "cpio"), "apt-get": ("rear", "xorriso", "mtools", "dosfstools", "isolinux", "syslinux-common", "grub-efi-amd64-bin", "cpio")}}


def install(what: str) -> int:
    name = updater()
    if not name:
        print(f"install these packages with your package manager: {' '.join(PACKAGES[what]['dnf'])}", file=sys.stderr)
        return 1
    return as_unit([*([("apt-get", "update")] if name == "apt-get" else []), (name, "-y", "install", *PACKAGES[what][name]),
                    *([("systemctl", "enable", "--now", "clamav-freshclam.service")] if what == "clamav" else [])])


def update(args: list[str]) -> int:
    """Installs the updates of the system"""
    name = updater()
    if args not in ([], ["security"]) or not name or (args and name != "dnf"):
        print("usage: sysnet-block update [security]", file=sys.stderr)
        return 1
    if read_options()["snap"]:                    # the day before an update is the one that people want back
        try:
            import fcntl
            with open("/run/sysnet-block.lock", "w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                snapshot("update")
        except (Failed, OSError) as e:
            print(f"no snapshot before the update: {e}", file=sys.stderr)
    return as_unit([("apt-get", "update"), UPDATERS[name]] if name == "apt-get" else [(*UPDATERS[name], *(["--security"] if args else []))])


def as_unit(steps) -> int:
    """Each step as a unit of its own, so that closing the panel or logging out cannot break it off half-way. Prints the reason when one fails."""
    unit = ["systemd-run", "--wait", "--collect", "--quiet", "--unit=sysnet-update", "--setenv=DEBIAN_FRONTEND=noninteractive", "--setenv=NEEDRESTART_MODE=l",
            "--property=KillMode=process", "--property=TimeoutStopSec=30min", "--"]
    began = f"@{time.time():.0f}"
    for step in steps:
        try:
            code = subprocess.run([*unit, *step], capture_output=True, text=True, stdin=subprocess.DEVNULL).returncode
        except OSError as e:
            print(e, file=sys.stderr)
            return 1
        if code:
            lines = output("journalctl", "-u", "sysnet-update", "-S", began, "-o", "cat", "-n", "30", "--no-pager").strip().splitlines()
            bad = [x for x in lines if re.search(r"error|fail|^E:", x, re.I)]
            print((bad or lines or ["the package manager ended with an error"])[-1][:300], file=sys.stderr)
            return 1
    return 0


def main() -> int:
    import fcntl               # does not exist on Windows, where this never runs
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o022)
    if os.geteuid():
        print("must run as root", file=sys.stderr)
        return 1
    if sys.argv[1:] == ["serve"]:
        return serve()
    if sys.argv[1:] == ["power"]:
        return power()
    if sys.argv[1:2] == ["update"]:             # takes minutes; the timer must not wait for it
        return update(sys.argv[2:])
    if sys.argv[1:2] == ["install"] and len(sys.argv) == 3 and sys.argv[2] in PACKAGES:
        return install(sys.argv[2])
    if sys.argv[1:] == ["image-run"]:           # from the timer; takes half an hour
        return image_run()
    with open("/run/sysnet-block.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)        # the timer may run at the same moment
        try:
            command(sys.argv[1:])
        except (Failed, ValueError, KeyError, TypeError, OSError) as e:
            print(str(e) or type(e).__name__, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

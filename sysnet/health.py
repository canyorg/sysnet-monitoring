"""How well is this computer protected? Reads settings, changes nothing. No Qt.

Each check gives points only for what could be read; what is unknown does not count.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from . import ai, block, forensics
from .conns import LINUX
from .probe import WIN, run

GOOD, MID, BAD, UNKNOWN = "good", "mid", "bad", "unknown"
SHARE = {GOOD: 1.0, MID: 0.5, BAD: 0.0}
# ports that a normal desktop opens for finding printers, addresses and names
USUAL = {(5353, "UDP"), (5355, "UDP"), (5355, "TCP"), (68, "UDP"), (546, "UDP"), (1900, "UDP"), (3702, "UDP"), (631, "UDP"),
         (123, "UDP"), (323, "UDP"), (41641, "UDP"), (51820, "UDP")}


@dataclass
class Check:
    key: str                 # texts: h_<key> (name), h_<key>_how (what to do)
    points: int
    state: str
    value: str = ""          # what was found, language-free
    command: str = ""        # for the user to run
    action: str = ""         # what the panel can do itself


def score(checks: list[Check]) -> int | None:
    known = [c for c in checks if c.state != UNKNOWN]
    total = sum(c.points for c in known)
    if not total:
        return None
    n = round(100 * sum(c.points * SHARE[c.state] for c in known) / total)
    return min(n, 50) if any(c.key == "danger" and c.state == BAD for c in known) else n


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ------------------------------------------------------------------ Linux

def updates(root=Path("/"), now=None) -> Check:
    """Days since anything was installed or updated"""
    places = [root / p for p in ("var/lib/dpkg/status", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite",
                                 "var/lib/pacman/local", "sysroot/ostree/repo/refs/heads/ostree")]
    times = []
    for p in places:
        try:
            times.append(p.stat().st_mtime)
        except OSError:
            pass
    command = "sudo dnf upgrade --refresh" if shutil.which("dnf") else "sudo apt update && sudo apt upgrade" \
        if shutil.which("apt") else "sudo pacman -Syu" if shutil.which("pacman") else ""
    if not times:
        return Check("updates", 15, UNKNOWN)
    days = max(0, int(((now or time.time()) - max(times)) / 86400))
    return Check("updates", 15, GOOD if days <= 10 else MID if days <= 30 else BAD, str(days), command)


def reboot(modules=Path("/usr/lib/modules"), running=None) -> Check:
    """Is a newer kernel waiting for a restart?"""
    running = running or os.uname().release
    try:
        kernels = {p.name: p.stat().st_mtime for p in modules.iterdir() if (p / "modules.dep").exists() or (p / "vmlinuz").exists()}
    except OSError:
        kernels = {}
    if running not in kernels:
        return Check("reboot", 5, UNKNOWN)
    newest = max(kernels, key=kernels.get)
    return Check("reboot", 5, GOOD if newest == running else MID, "" if newest == running else f"{running} → {newest}",
                 "" if newest == running else "systemctl reboot")


def encrypted(text: str) -> bool | None:
    """lsblk -J -o TYPE,MOUNTPOINTS: does '/' lie on an encrypted device?"""
    def walk(devices, crypt):
        for d in devices:
            here = crypt or d.get("type") == "crypt"
            if "/" in (d.get("mountpoints") or []) or "/sysroot" in (d.get("mountpoints") or []):
                return here
            found = walk(d.get("children", []), here)
            if found is not None:
                return found
        return None
    try:
        return walk(json.loads(text)["blockdevices"], False)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def yes_no(key: str, points: int, value: bool | None, command="", action="", bad=BAD, text="") -> Check:
    if value is None:
        return Check(key, points, UNKNOWN)
    return Check(key, points, GOOD if value else bad, text, "" if value else command, "" if value else action)


def wifi(text: str) -> Check:
    """nmcli -t -f ACTIVE,SECURITY device wifi"""
    m = re.search(r"^yes:(.*)$", text, re.M)
    if not m:
        return Check("wifi", 10, UNKNOWN)
    kind = m[1].replace("\\", "").strip()
    state = GOOD if re.search(r"WPA[23]|OWE", kind) and "WPA1" not in kind else MID if "WPA" in kind else BAD
    return Check("wifi", 10, state, kind or "—")


def linux_checks() -> list[Check]:
    system = {s: run("systemctl", "is-active", s).strip() for s in ("firewalld", "ufw", "nftables")}
    on = "active" in system.values()
    out = [updates(), reboot(),
           yes_no("disk", 15, encrypted(run("lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINTS"))),
           yes_no("firewall", 15, on if any(system.values()) else None, action="firewall_on",
                  text=", ".join(s for s, v in system.items() if v == "active"))]
    if system["firewalld"] == "active" and (zone := run("firewall-cmd", "--get-default-zone").strip()):
        wide = zone == "FedoraWorkstation"
        out.append(Check("zone", 5, MID if wide else GOOD, zone, "sudo firewall-cmd --set-default-zone=public" if wide else ""))
    shut = block.read_options()["ports"]
    open_ports = [p for p in ai.listening(run("ss", "-tulnpH")) if (p["port"], p["protocol"]) not in USUAL
                  and not (p["protocol"] == "UDP" and p["port"] > 32767) and f"{p['protocol'].lower()}/{p['port']}" not in shut]
    out.append(Check("ports", 10, GOOD if not open_ports else MID,
                     ", ".join(f"{p['port']}/{p['protocol'].lower()}" + (f" {p['app']}" if p["app"] != "system service" else "")
                               for p in open_ports[:6]), "sudo ss -tulnp" if open_ports else "", action="ports" if open_ports else ""))
    mode = run("getenforce").strip()
    armor = _read("/sys/module/apparmor/parameters/enabled").strip()
    if mode or armor:
        out.append(yes_no("mac", 10, mode == "Enforcing" or (not mode and armor == "Y"),
                          "sudo setenforce 1" if mode == "Permissive" else "", text="SELinux" if mode else "AppArmor"))
    boot = next(iter(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*")), None) if os.path.isdir("/sys/firmware/efi/efivars") else None
    try:
        out.append(yes_no("boot", 5, boot.read_bytes()[-1:] == b"\1" if boot else None))
    except OSError:
        pass
    if "GNOME" in os.environ.get("XDG_CURRENT_DESKTOP", ""):
        lock = run("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled").strip()
        idle = run("gsettings", "get", "org.gnome.desktop.session", "idle-delay").strip()
        if lock:
            out.append(yes_no("lock", 10, lock == "true" and not idle.endswith(" 0"),
                              "gsettings set org.gnome.desktop.screensaver lock-enabled true && "
                              "gsettings set org.gnome.desktop.session idle-delay 300"))
    login = _read("/etc/gdm/custom.conf") + _read("/etc/gdm3/custom.conf") + _read("/etc/sddm.conf")
    if login:
        out.append(yes_no("login", 5, not re.search(r"(?mi)^\s*AutomaticLoginEnable\s*=\s*true|^\s*User\s*=\s*\S", login)))
    out.append(wifi(run("nmcli", "-t", "-f", "ACTIVE,SECURITY", "device", "wifi", "list", "--rescan", "no")))
    out.append(yes_no("preload", 10, not forensics.tampering()["ld_so_preload"], "cat /etc/ld.so.preload"))
    return out


# ---------------------------------------------------------------- Windows

def windows_checks() -> list[Check]:
    import winreg

    def value(path, name):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                return winreg.QueryValueEx(k, name)[0]
        except OSError:
            return None
    base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    states = [value(rf"{base}\{p}", "EnableFirewall") for p in ("StandardProfile", "PublicProfile")]
    secure = value(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    wlan = run("netsh", "wlan", "show", "interfaces")
    kind = re.search(r":\s*((?:WPA[23]?|WEP|Open|Offen|Açık)\S*)", wlan)
    return [yes_no("firewall", 15, None if None in states else all(states)),
            yes_no("boot", 5, None if secure is None else bool(secure)),
            wifi(f"yes:{kind[1] if 'WP' in kind[1] else ''}") if kind else Check("wifi", 10, UNKNOWN)]


# --------------------------------------------------------- what the panel knows

def killswitch_of_vpn_app() -> bool:
    return bool(re.search(r"(?mi)^kill ?switch:\s*enabled", run("nordvpn", "settings"))) if shutil.which("nordvpn") else False


def look(vpn: bool | None, leak: str, dangerous: list[str], loose: list[str], waiting: tuple[int, int] | None = None, extra=()) -> list[Check]:
    """vpn: is one on? leak: result of the DNS test. dangerous: addresses contacted in the last day.
    loose: programs online that belong to no installed package. waiting: (updates, those for security), if known. extra: checks that the panel made itself"""
    out = linux_checks() if LINUX else windows_checks() if WIN else []
    if waiting:
        n, safety = waiting
        out.append(Check("waiting", 10, BAD if safety > 5 else MID if safety else GOOD, f"{safety} / {n}" if n else "", action="updates" if n else ""))
    out.append(Check("danger", 15, BAD if dangerous else GOOD, ", ".join(dangerous[:3]), action="flows" if dangerous else ""))
    out.append(Check("leak", 5, {"leak": BAD, "check": MID, "ok": GOOD}.get(leak, UNKNOWN), action="leaktest" if leak == "leak" else ""))
    if LINUX and (vpn or shutil.which("nordvpn") or shutil.which("mullvad") or shutil.which("protonvpn-app")):
        safe = bool(block.read_options()["kill"]) or killswitch_of_vpn_app()
        out.append(yes_no("kill", 10, safe, action="kill_on" if vpn else ""))
    if LINUX:
        out.append(Check("loose", 5, MID if loose else GOOD, ", ".join(loose[:4]), action="programs" if loose else ""))
    out += extra
    order = {BAD: 0, MID: 1, GOOD: 2, UNKNOWN: 3}
    return sorted(out, key=lambda c: (order[c.state], -c.points))

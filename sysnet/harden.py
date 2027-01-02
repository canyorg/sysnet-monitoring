"""Hardening: settings that close doors which are open by default. Reads them, and can change and restore most. No Qt.

Every item says what it is good for and what could stop working. Nothing is changed without the user's tick.
"""
from __future__ import annotations

import base64
import ctypes
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import block
from .probe import LINUX, WIN, run
from .store import _JsonFile

GOOD, OPEN, OURS, UNKNOWN = "good", "open", "ours", "unknown"           # closed already; could be closed; closed by us; cannot be read


@dataclass
class Item:
    key: str                          # texts: d_<key>, d_<key>_why
    state: str
    weight: int = 1                   # 3: important
    value: str = ""                   # what was found, language-free
    command: str = ""                 # for the user to run
    undo: str = ""
    how: str = ""                     # "root": by the root helper, "own": by the panel itself, "admin": Windows asks; "": only by the user


def score(items: list[Item]) -> int | None:
    known = [i for i in items if i.state != UNKNOWN]
    total = sum(i.weight for i in known)
    return round(100 * sum(i.weight for i in known if i.state != OPEN) / total) if total else None


class Before(_JsonFile):
    """Windows, and files of the user: what was there before we changed it"""

    def __init__(self, folder: Path):
        super().__init__(Path(folder) / "harden.json", {})


# ------------------------------------------------------------------- Linux

def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def yes(key: str, good: bool | None, weight=1, **more) -> Item:
    return Item(key, UNKNOWN if good is None else GOOD if good else OPEN, weight, **more)


def kernel_items() -> list[Item]:
    out, ours = [], block.read_options()["hard"]
    for group, files in block.HARD.items():
        now = {n: v for n in files if (v := block.hard_now(n))}
        if not now:
            continue
        loose = [n for n, v in now.items() if v not in files[n][1]]
        out.append(Item("k_" + group, OURS if group in ours and not loose else OPEN if loose else GOOD, 2, ", ".join(f"{n.replace('/', '.')}={now[n]}" for n in loose[:4]) + (" …" if len(loose) > 4 else ""), how="root"))
    return out


def sshd_items(text: str | None) -> list[Item]:
    """The first value of a word counts in this file"""
    def first(word: str) -> str:
        m = re.search(rf"^\s*{word}\s+(\S+)", text or "", re.M | re.I)
        return m[1].lower() if m else ""
    drop = "/etc/ssh/sshd_config.d/00-hardening.conf"

    def item(key, word, good, value):
        now = first(word)
        return yes(key, None if text is None else now in good, 3, value=f"{word} {now or 'default'}" if text is not None else "",
                   command=f"echo '{word} {value}' | sudo tee -a {drop} && sudo sshd -t && sudo systemctl reload sshd", undo=f"sudo sed -i '/^{word} /d' {drop} && sudo systemctl reload sshd")
    return [item("ssh_root", "PermitRootLogin", ("no", "prohibit-password", "without-password"), "no"), item("ssh_password", "PasswordAuthentication", ("no",), "no")]


def loose_keys(home: Path) -> list[Path]:
    """Private files of SSH and GnuPG that others may read, and the folders themselves"""
    found = []
    for folder in (home / ".ssh", home / ".gnupg"):
        try:
            for p in [folder, *list(folder.iterdir())[:300]]:
                s = p.lstat()
                public = p.suffix == ".pub" or p.name in ("known_hosts", "known_hosts.old", "authorized_keys", "config")
                if not stat.S_ISLNK(s.st_mode) and not stat.S_ISSOCK(s.st_mode) and s.st_uid == os.getuid() and s.st_mode & (0o022 if public else 0o077):
                    found.append(p)
        except OSError:
            continue
    return found


def auto_updates() -> bool | None:
    for unit in ("dnf5-automatic.timer", "dnf-automatic.timer", "dnf-automatic-install.timer", "rpm-ostreed-automatic.timer"):
        if run("systemctl", "is-enabled", unit).strip() == "enabled":
            return True
    conf = "".join(_read(str(p)) or "" for p in sorted(Path("/etc/apt/apt.conf.d").glob("*auto*")))
    if conf:
        return bool(re.search(r'Unattended-Upgrade\s+"1"', conf))
    return False if shutil.which("dnf") or shutil.which("apt-get") else None


SERVICES = ("rpcbind.socket", "rpcbind.service", "telnet.socket", "vsftpd.service", "tftp.socket", "rsh.socket", "smb.service", "nfs-server.service", "x11vnc.service", "vncserver.service", "xrdp.service", "avahi-daemon.service",
            "cups-browsed.service")


def linux_items(home: Path | None = None) -> list[Item]:
    home, dnf = home or Path.home(), bool(shutil.which("dnf"))
    out = kernel_items()
    try:
        mode = stat.S_IMODE(home.stat().st_mode)
        out.append(yes("home", not mode & 0o007, 2, value=f"{mode:o}", how="own", command=f"chmod o-rwx {home}"))
    except OSError:
        pass
    loose = loose_keys(home)
    out.append(yes("keys", not loose, 3, value=", ".join(p.name for p in loose[:4]), how="own", command="chmod 700 ~/.ssh && chmod 600 ~/.ssh/id_*"))
    if "active" in (run("systemctl", "is-active", "sshd").strip(), run("systemctl", "is-active", "ssh").strip()):
        texts = [_read(str(p)) for p in [*sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf")), Path("/etc/ssh/sshd_config")]] if os.access("/etc/ssh/sshd_config", os.R_OK) else [None]
        out += sshd_items(None if None in texts else "\n".join(texts))
    out.append(yes("updates", auto_updates(), 3, command="sudo dnf install dnf5-plugin-automatic && sudo systemctl enable --now dnf5-automatic.timer" if dnf else
                   "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades", undo="sudo systemctl disable --now dnf5-automatic.timer" if dnf else "sudo apt remove unattended-upgrades"))
    running = [s for s in SERVICES if run("systemctl", "is-active", s).strip() == "active"]
    out.append(yes("services", not running, 1, value=", ".join(s.split(".")[0] for s in running), command=f"sudo systemctl disable --now {' '.join(running)}" if running else "",
                   undo=f"sudo systemctl enable --now {' '.join(running)}" if running else ""))
    flaws = []
    try:
        flaws = [p.name for p in sorted(Path("/sys/devices/system/cpu/vulnerabilities").iterdir()) if p.read_text().startswith("Vulnerable")]
        out.append(yes("cpu", not flaws, 2, value=", ".join(flaws[:6]), command=("sudo dnf upgrade kernel linux-firmware microcode_ctl" if dnf else "sudo apt install intel-microcode amd64-microcode") if flaws else ""))
    except OSError:
        pass
    dm = "".join(_read(p) or "" for p in ("/etc/gdm/custom.conf", "/etc/gdm3/custom.conf", "/etc/sddm.conf", "/etc/lightdm/lightdm.conf"))
    out.append(yes("autologin", not re.search(r"^\s*(AutomaticLoginEnable\s*=\s*true|\[Autologin\]\s*\n(?:.*\n)*?\s*User\s*=\s*\w|autologin-user\s*=\s*\w)", dm, re.M | re.I), 2))
    bad = [p for p in os.environ.get("PATH", "").split(":") if p in ("", ".") or (os.path.isdir(p) and os.stat(p).st_mode & 0o002 and not os.stat(p).st_mode & 0o1000)]
    out.append(yes("path", not bad, 2, value=", ".join(p or "(empty)" for p in bad)))
    if shutil.which("resolvectl"):
        text = run("resolvectl", "status", "--no-pager")
        if "Protocols" in text:
            out.append(yes("dns", bool(re.search(r"\+DNSOverTLS|DNSOverTLS=(yes|opportunistic)", text)), 1, command="sudo mkdir -p /etc/systemd/resolved.conf.d && printf '[Resolve]\\nDNSOverTLS=opportunistic\\n' | sudo tee /etc/systemd/resolved.conf.d/tls.conf && "
                           "sudo systemctl restart systemd-resolved", undo="sudo rm /etc/systemd/resolved.conf.d/tls.conf && sudo systemctl restart systemd-resolved"))
            out.append(yes("llmnr", "+LLMNR" not in text, 1, command="sudo mkdir -p /etc/systemd/resolved.conf.d && printf '[Resolve]\\nLLMNR=no\\n' | sudo tee /etc/systemd/resolved.conf.d/llmnr.conf && sudo systemctl restart systemd-resolved",
                           undo="sudo rm /etc/systemd/resolved.conf.d/llmnr.conf && sudo systemctl restart systemd-resolved"))
    guard = run("systemctl", "is-active", "usbguard").strip() == "active"
    out.append(yes("usbguard", guard, 1, command=("sudo dnf install usbguard" if dnf else "sudo apt install usbguard") + " && sudo sh -c 'usbguard generate-policy > /etc/usbguard/rules.conf' && sudo systemctl enable --now usbguard",
                   undo="sudo systemctl disable --now usbguard"))
    return out


# ----------------------------------------------------------------- Windows

@dataclass(frozen=True)
class Key:
    """One value in the registry. good: values that are safe; None in it: also when it is missing"""
    key: str
    root: str
    path: str
    name: str
    want: int
    good: tuple
    weight: int = 1


KEYS = (
    Key("uac", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1, (1, None), 3),
    Key("uac_ask", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin", 5, (1, 2, 3, 4, 5, None), 3),
    Key("smb1", "HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0, (0, None), 3),
    Key("nla", "HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", 1, (1,), 3),
    Key("rdp", "HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1, (1, None), 2),
    Key("help", "HKLM", r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 0, (0, None), 1),
    Key("autorun", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255, (255,), 2),
    Key("llmnr", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0, (0,), 2),
    Key("lsa", "HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 1, (1, 2), 2),
    Key("lm", "HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel", 5, (3, 4, 5, None), 1),
    Key("anonymous", "HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymous", 1, (1, 2), 1),
    Key("wdigest", "HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", 0, (0, None), 3),
    Key("memory", "HKLM", r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", 1, (1,), 2),
    Key("scripts", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1, (1,), 1),
    Key("firewall", "HKLM", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "EnableFirewall", 1, (1,), 3),
    Key("smartscreen", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", 1, (1, None), 2),
    Key("endings", "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0, (0,), 2),
    Key("autoplay", "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers", "DisableAutoplay", 1, (1,), 1),
)
BY_KEY = {k.key: k for k in KEYS}


def registry(k: Key):
    """The number there; None when it is missing; raises OSError when it may not be read"""
    import winreg
    try:
        with winreg.OpenKey(getattr(winreg, "HKEY_LOCAL_MACHINE" if k.root == "HKLM" else "HKEY_CURRENT_USER"), k.path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as h:
            value, kind = winreg.QueryValueEx(h, k.name)
            return int(value) if kind == winreg.REG_DWORD else None
    except FileNotFoundError:
        return None


def reg(k: Key, value: int | None) -> str:
    """The command that sets (or removes) it. Everything in it comes from the table above, apart from a number."""
    place = f'"{k.root}\\{k.path}" /v {k.name}'
    return f"reg add {place} /t REG_DWORD /d {int(value)} /f" if value is not None else f"reg delete {place} /f"


def windows_items(before: dict, read=registry) -> list[Item]:
    out = []
    for k in KEYS:
        try:
            now = read(k)
        except OSError:
            out.append(Item("w_" + k.key, UNKNOWN, k.weight))
            continue
        if k.key == "nla" and out and read(BY_KEY["rdp"]) in (1, None):
            continue                                                                # nobody can come in that way at all
        good = now in k.good
        mine = k.key in before and now == k.want
        out.append(Item("w_" + k.key, OURS if mine else GOOD if good else OPEN, k.weight, f"{k.name} = {'—' if now is None else now}", "" if good else reg(k, k.want), reg(k, before[k.key] if mine else now) if mine or not good else "",
                        "own" if k.root == "HKCU" else "admin"))
    return out


def as_admin(commands: list[str], timeout=180) -> bool:
    """Windows asks the user, then runs them. True if they were started; whether they worked shows the next look."""
    if not WIN or not commands:
        return False
    return elevated("; ".join("& " + re.sub(r"^reg ", lambda _: f"\"{os.environ.get('SystemRoot', chr(67) + ':' + chr(92) + 'Windows')}\\System32\\reg.exe\" ", c) for c in commands), timeout) is not None


def elevated(text: str, timeout=180, cancel=None) -> int | None:
    """Runs this line of PowerShell as administrator, after Windows has asked the user. Its exit code; None when the user said no."""
    code = base64.b64encode(text.encode("utf-16-le")).decode()
    shell = str(Path(_system(), "WindowsPowerShell/v1.0/powershell.exe"))

    class Info(ctypes.Structure):
        _fields_ = [("size", ctypes.c_ulong), ("mask", ctypes.c_ulong), ("window", ctypes.c_void_p), ("verb", ctypes.c_wchar_p), ("file", ctypes.c_wchar_p), ("args", ctypes.c_wchar_p), ("folder", ctypes.c_wchar_p),
                    ("show", ctypes.c_int), ("app", ctypes.c_void_p), ("list", ctypes.c_void_p), ("cls", ctypes.c_wchar_p), ("key", ctypes.c_void_p), ("hot", ctypes.c_ulong), ("icon", ctypes.c_void_p), ("process", ctypes.c_void_p)]
    info = Info(ctypes.sizeof(Info), 0x40, None, "runas", shell, f"-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {code}", None, 0)
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info)) or not info.process:
        return None
    kernel = ctypes.windll.kernel32
    kernel.WaitForSingleObject.argtypes, kernel.CloseHandle.argtypes = [ctypes.c_void_p, ctypes.c_ulong], [ctypes.c_void_p]
    kernel.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    result = ctypes.c_ulong(1)
    for _ in range(timeout):
        if not kernel.WaitForSingleObject(info.process, 1000) or cancel and cancel.is_set():
            break
    kernel.GetExitCodeProcess(info.process, ctypes.byref(result))
    kernel.CloseHandle(info.process)
    return result.value


def _system() -> str:
    from .probe import system_folder
    return system_folder()


# -------------------------------------------------------------------- both

def look(before: dict) -> list[Item]:
    found = linux_items() if LINUX else windows_items(before) if WIN else []
    return sorted(found, key=lambda i: ({OPEN: 0, UNKNOWN: 1, OURS: 2, GOOD: 3}[i.state], -i.weight))


def own(keys: list[str]) -> list[str]:
    """Carries out what needs no password. Returns the errors."""
    errors = []
    for key in keys:
        try:
            if key == "home":
                home = Path.home()
                mode = stat.S_IMODE(home.stat().st_mode)
                os.chmod(home, mode & ~0o007)
            elif key == "keys":
                for p in loose_keys(Path.home()):
                    public = p.suffix == ".pub" or p.name in ("known_hosts", "known_hosts.old", "authorized_keys", "config")
                    os.chmod(p, stat.S_IMODE(p.lstat().st_mode) & ~(0o022 if public else 0o077))
        except OSError as e:
            errors.append(key if not e.strerror else f"{key}: {e.strerror}")
    return errors


def windows_change(keys: list[str], on: bool, before: Before, read=registry, admin=as_admin) -> list[str]:
    """Sets or restores. What was there is written down first."""
    todo = [BY_KEY[k] for k in keys if k in BY_KEY]
    commands = []
    for k in todo:
        try:
            now = read(k)
        except OSError:
            continue
        if on and now not in k.good:
            before.data[k.key] = now
            commands.append((k, reg(k, k.want)))
        elif not on and k.key in before.data:
            old = before.data[k.key]
            commands.append((k, reg(k, old if type(old) is int and 0 <= old < 2**32 else None)))
    before.save()
    for k, c in [x for x in commands if x[0].root == "HKCU"]:
        subprocess.run([str(Path(_system(), "reg.exe")), *_split(c)], capture_output=True, timeout=30, creationflags=0x08000000)
    if high := [c for k, c in commands if k.root == "HKLM"]:
        admin(high)
    errors = []
    for k, _ in commands:
        try:
            now = read(k)
        except OSError:
            now = None
        reached = now == k.want if on else now != k.want or before.data.get(k.key) == k.want
        if reached != on:
            before.data.pop(k.key, None)                                            # refused, or back to how it was
        if not reached:
            errors.append("w_" + k.key)
    before.save()
    return errors


def _split(command: str) -> list[str]:
    return [a.strip('"') for a in re.findall(r'"[^"]*"|\S+', command)[1:]]

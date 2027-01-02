"""What is in this file? Looks without opening it in any program: kind, name, contents, signs of malware. No Qt.

The work happens in a process of its own that may do nothing but read this one file (see isolated()), because a file
can also be built to attack the program that examines it. Nothing is ever executed here.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import block                         # this file may use nothing outside Python itself: the cage has no other packages

WIN, LINUX = sys.platform == "win32", sys.platform.startswith("linux")
NO_WINDOW = {"creationflags": 0x08000000} if WIN else {}
LARGEST = 4_000_000_000                         # bytes; larger ones are not hashed
LOOKED = 24_000_000                             # bytes of the contents that the analysis reads
FINE, ODD, BAD = "fine", "odd", "bad"
TIMEOUT = 90
# the harmless test file that every virus scanner has to find; kept in pieces, or scanners would find this program
EICAR = "".join(("X5O!P%@AP[4\\PZX54(P^)7CC)7}", "$EICAR-STAN", "DARD-ANTIVIRUS", "-TEST-FILE!$H+H*"))

ACTIVE = {"exe", "scr", "com", "pif", "dll", "sys", "cpl", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "reg", "inf", "chm",
          "sh", "bash", "run", "appimage", "deb", "rpm", "desktop", "py", "pl", "rb", "elf", "bin", "so", "iso", "img", "vhd", "vhdx", "one", "xll", "url", "msix", "appx", "apk", "scf", "ace"}
DOCUMENTS = {"doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "pdf", "rtf", "odt", "ods", "odp", "txt", "csv", "jpg", "jpeg", "png", "gif", "mp3", "mp4", "mkv", "avi", "htm", "html", "svg"}
PRIVATE = {"heic", "webp", "tif", "tiff", "raw", "mov", "m4a", "wav", "ogg", "md", "tex", "odg", "pages", "numbers", "key", "pem", "p12", "pfx", "ppk", "kdbx", "eml", "msg", "mbox", "pst", "vcf", "ics", "sqlite", "db", "bak"}
ARCHIVES = {"zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "zst", "tar", "cab"}


def clean(text: str, most=200) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text[:4 * most]).split())[:most]


@dataclass
class Report:
    sha256: str = ""
    md5: str = ""                               # older lists know only these two
    sha1: str = ""
    size: int = 0
    kind: str = ""                              # program, script, document, archive, image, other
    form: str = ""                              # "Windows program", "ELF", "PDF", ...
    score: int = 0                              # 0 to 100
    signs: list = field(default_factory=list)   # [[key, detail]]; texts: s_<key>
    error: str = ""

    def add(self, points: int, key: str, detail: str = ""):
        if [key, clean(detail, 160)] not in self.signs and len(self.signs) < 25:
            self.signs.append([key, clean(detail, 160)])
            self.score = min(100, self.score + points)

    @property
    def verdict(self) -> str:
        """The own analysis alone never calls a file bad, apart from the test file: it only knows what is unusual."""
        return BAD if any(k == "eicar" for k, _ in self.signs) else ODD if self.score >= 40 else FINE


def entropy(data: bytes) -> float:
    """0 to 8 bits per byte; packed or encrypted contents come close to 8"""
    if not data:
        return 0.0
    return -sum(c / len(data) * math.log2(c / len(data)) for c in Counter(data).values())


FORMS = ((b"MZ", "program", "Windows program"), (b"\x7fELF", "program", "Linux program"), (b"\xcf\xfa\xed\xfe", "program", "Mac program"), (b"\xca\xfe\xba\xbe", "program", "Java or Mac program"),
         (b"PK\x03\x04", "archive", "ZIP"), (b"Rar!\x1a\x07", "archive", "RAR"), (b"7z\xbc\xaf\x27\x1c", "archive", "7z"), (b"\x1f\x8b", "archive", "gzip"), (b"\xfd7zXZ\x00", "archive", "xz"),
         (b"(\xb5/\xfd", "archive", "zstd"), (b"BZh", "archive", "bzip2"), (b"MSCF", "archive", "CAB"), (b"%PDF", "document", "PDF"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "document", "Office (old) or MSI"),
         (b"{\\rtf", "document", "RTF"), (b"L\x00\x00\x00\x01\x14\x02\x00", "script", "Windows shortcut"), (b"\xed\xab\xee\xdb", "program", "RPM package"), (b"!<arch>\ndebian", "program", "Debian package"),
         (b"#!", "script", "script"), (b"\x89PNG", "image", "PNG"), (b"\xff\xd8\xff", "image", "JPEG"), (b"GIF8", "image", "GIF"), (b"RIFF", "other", "RIFF"), (b"\xe4R\\{\x8c\xd8\xa7M", "document", "OneNote"))


def form_of(head: bytes, name: str) -> tuple[str, str]:
    for magic, kind, form in FORMS:
        if head.startswith(magic):
            return kind, form
    if len(head) > 262 and head[257:262] == b"ustar":
        return "archive", "tar"
    ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ending in ACTIVE:
        return "script", ending.upper()
    return ("document" if ending in DOCUMENTS else "other"), ending.upper()


CONTAINERS = {"iso", "img", "vhd", "vhdx"}
USUAL = re.compile(r"(readme|license|licence|copying|changelog|changes|notice|authors|credits|install|version)[^/]{0,40}", re.I)      # papers that come with programs


def personal(path: str | os.PathLike, name: str, r: Report) -> bool:
    """Could this file hold something private? Everything does, except programs, scripts, and archives that hold programs and no documents.
    An archive that cannot be looked into counts as private."""
    ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if r.kind in ("program", "script"):
        return ending in CONTAINERS or r.form.lower() in CONTAINERS
    if r.form == "Office (old) or MSI":
        return ending not in ("msi", "msp")
    if r.kind != "archive" or r.form != "ZIP":
        return True
    try:
        with zipfile.ZipFile(path) as z:
            inside = [i.filename.replace("\\", "/").rsplit("/", 1)[-1] for i in z.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, EOFError, KeyError, struct.error):
        return True
    endings = {n.rsplit(".", 1)[-1].lower() for n in inside if "." in n and not USUAL.fullmatch(n)}
    return not endings & (ACTIVE - CONTAINERS) or bool(endings & (DOCUMENTS | ARCHIVES | CONTAINERS | PRIVATE))


def look_at_name(r: Report, name: str, head: bytes):
    if re.search("[\u202a-\u202e\u2066-\u2069]", name):
        r.add(60, "rtl")                                       # "annaexe.jpg" that is really a program
    elif not name.isprintable():
        r.add(40, "oddname")
    parts = [p.strip().lower() for p in name.lstrip(".").split(".")]
    ending = parts[-1] if len(parts) > 1 else ""
    if len(parts) > 2 and ending in ACTIVE and parts[-2] in DOCUMENTS:
        r.add(55, "double", ".".join(parts[-2:]))
    if re.search(r"\s{6,}\.\w{2,5}$", name):
        r.add(50, "spaces")
    if r.kind == "program" and r.form in ("Windows program", "Linux program") and (ending in DOCUMENTS or ending in ARCHIVES):
        r.add(60, "disguise", f"{r.form} → .{ending}")
    if r.form == "Windows shortcut" and ending != "lnk":
        r.add(50, "disguise", f"{r.form} → .{ending}")


# calls that programs of thieves and remote controllers need; harmless one by one
CALLS = {"inject": (30, (b"WriteProcessMemory", b"CreateRemoteThread", b"VirtualAllocEx", b"NtUnmapViewOfSection", b"QueueUserAPC", b"SetThreadContext"), 3),
         "keys": (20, (b"SetWindowsHookEx", b"GetAsyncKeyState", b"GetKeyboardState", b"GetForegroundWindow"), 3),
         "antidebug": (10, (b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"NtQueryInformationProcess"), 3)}
WORDS = (("ransom", 45, rb"(?i)your (personal )?files (have been|are|were) encrypted|decrypt(ion)? (key|tool).{0,80}(bitcoin|btc|monero)|\.onion/.{0,40}(pay|decrypt)"),
         ("miner", 45, rb"(?i)stratum\+(tcp|ssl)://|xmrig|--donate-level"),
         ("tool", 45, rb"(?i)sekurlsa::|mimikatz|meterpreter|ReflectiveLoader|cobaltstrike|beacon\.(x64|x86)\.dll"),
         ("vssdelete", 45, rb"(?i)vssadmin(\.exe)? delete shadows|wbadmin delete catalog|recoveryenabled no"),
         ("chatbot", 20, rb"(?i)api\.telegram\.org/bot|discord(app)?\.com/api/webhooks"),
         ("defender", 40, rb"(?i)DisableRealtimeMonitoring|Add-MpPreference.{0,40}Exclusion"),
         ("onion", 15, rb"(?i)\b[a-z2-7]{56}\.onion\b"))


def look_at_words(r: Report, data: bytes):
    wide = data.replace(b"\x00", b"") if data.count(b"\x00", 0, 200_000) > len(data[:200_000]) // 4 else b""       # UTF-16 in Windows programs
    for key, points, pattern in WORDS:
        if (m := re.search(pattern, data)) or (wide and (m := re.search(pattern, wide))):
            r.add(points, key, m[0][:60].decode("latin-1"))
    for both in ((b"Login Data", b"encrypted_key", b"Web Data"), (b"wallet.dat", b"Exodus", b"Electrum")):       # passwords of browsers, purses
        if all(w in data or w in wide for w in both):
            r.add(35, "thief", b", ".join(both).decode())


def look_at_pe(r: Report, data: bytes):
    try:
        at = struct.unpack_from("<I", data, 60)[0]
        if data[at:at + 4] != b"PE\0\0":
            return
        sections, _, _, _, optional, flags = struct.unpack_from("<HIIIHH", data, at + 6)
        magic = struct.unpack_from("<H", data, at + 24)[0]
        folders = at + 24 + (96 if magic == 0x10B else 112)
        signature = struct.unpack_from("<II", data, folders + 32)
        r.form = "Windows library" if flags & 0x2000 else "Windows program"
        if not signature[1]:
            r.add(8, "unsigned")
        start = at + 24 + optional
        packed = []
        for i in range(min(sections, 40)):
            raw = data[start + 40 * i:start + 40 * i + 40]
            if len(raw) < 40:
                break
            name = raw[:8].rstrip(b"\0").decode("latin-1")
            size, place = struct.unpack_from("<II", raw, 16)
            rights = struct.unpack_from("<I", raw, 36)[0]
            if re.match(r"UPX\d|\.aspack|\.adata|\.themida|\.vmp\d|\.petite|MPRESS", name):
                r.add(15, "packer", name)
            if rights & 0x20000000 and size > 4096 and entropy(data[place:place + 400_000]) > 7.3:
                packed.append(name)
            if rights & 0x20000000 and rights & 0x80000000 and not name.startswith("UPX"):
                r.add(15, "selfwriting", name)
        if packed:
            r.add(20, "packed", ", ".join(packed[:3]))
    except (struct.error, IndexError):
        r.add(15, "broken")
    for key, (points, names, least) in CALLS.items():
        if len(found := [n.decode() for n in names if n in data]) >= least:
            r.add(points, key, ", ".join(found))


def look_at_elf(r: Report, data: bytes):
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        r.add(25, "packer", "UPX")
    elif len(data) > 20_000 and entropy(data[:2_000_000]) > 7.6:
        r.add(25, "packed")
    if b"/etc/ld.so.preload" in data:
        r.add(40, "preload")
    found = [w for w in (b"/dev/tcp/", b"/etc/shadow", b"authorized_keys", b"/proc/%d/mem", b"ptrace", b"crontab") if w in data]
    if len(found) >= 3:
        r.add(25, "odd_places", ", ".join(w.decode() for w in found))


def look_at_script(r: Report, data: bytes):
    text = (data[:2_000_000].decode("utf-16", "replace") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data[:2_000_000].decode("utf-8", "replace"))
    hits = {}
    for line in re.split(r"[\n;]|&&|\|\|", text[:600_000])[:6000]:
        words = line.strip().split()
        for kind, weight, attack, word in block.judge(words[:60]) if words else ():
            if weight > block.LOOKING and kind != "tool":
                hits.setdefault(kind, (weight, attack, word))
    shell = bool(re.match(r"#!.{0,40}sh\b", text)) or r.form in ("BAT", "CMD", "PS1", "SH", "HTA", "DESKTOP")
    for kind, (weight, attack, word) in list(hits.items())[:8]:           # in other languages it may just be a word in a list
        r.add((45 if shell else 20) if weight == block.HOSTILE else 15 if shell else 8, "command", f"{kind} {attack}: {word}")
    if re.search(r"(?i)eval\s*\(\s*(unescape|atob|function|String\.fromCharCode)|ExecuteGlobal|Chr\(\d+\)\s*&\s*Chr\(\d+\)\s*&\s*Chr|\[char\]\d+\s*\+\s*\[char\]|FromBase64String.{0,200}(Invoke|IEX|Load)", text):
        r.add(40, "hidden_code")
    if m := re.search(r"[A-Za-z0-9+/=]{3000}", text):
        r.add(20, "blob", m[0][:20] + "…")
    if re.search(r"(?i)new ActiveXObject|WScript\.Shell|CreateObject\(", text) and re.search(r"(?i)https?://|XMLHTTP|ADODB\.Stream", text):
        r.add(45, "downloader")


def look_at_shortcut(r: Report, data: bytes):
    text = data.replace(b"\x00", b"").decode("latin-1")
    if m := re.search(r"(?i)(powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl)[^\x01-\x1f]{0,80}", text):
        r.add(55, "shortcut", m[0])


def look_at_pdf(r: Report, data: bytes):
    for word, points, key in ((rb"/JavaScript|/JS\b", 20, "pdf_script"), (rb"/Launch\b", 45, "pdf_launch"), (rb"/EmbeddedFile\b", 15, "pdf_file"), (rb"/OpenAction|/AA\b", 10, "pdf_open")):
        if re.search(word, data):
            r.add(points, key)


def look_at_office(r: Report, data: bytes):
    """The old format and macros: words inside are enough for a hint"""
    low = data.lower()
    if b"_vba_project" in low or b"vbaproject" in low:
        r.add(25, "macro")
        if any(w in low for w in (b"autoopen", b"document_open", b"workbook_open", b"auto_open")):
            r.add(25, "macro_auto")
        if any(w in low for w in (b"wscript.shell", b"powershell", b"urldownloadtofile", b"shell(")):
            r.add(40, "macro_shell")
    if r.form == "RTF" and re.search(rb"\\obj(data|ocx|update)", data):
        r.add(40, "rtf_object")


def look_at_zip(r: Report, file, name: str, depth=0):
    try:
        with zipfile.ZipFile(file) as z:
            items = z.infolist()
            names = [i.filename for i in items[:5000]]
            total = sum(i.file_size for i in items)
            if total > 50_000_000 and total > 200 * max(1, sum(i.compress_size for i in items)):
                r.add(50, "bomb", f"{total / 1e9:.1f} GB")
                return
            if "[Content_Types].xml" in names:
                r.kind, r.form = "document", "Office"
                if macro := next((i for i in items if i.filename.lower().endswith("vbaproject.bin") and i.file_size < LOOKED), None):
                    r.add(25, "macro")
                    look_at_office(r, z.read(macro))
                for i in items:
                    if i.filename.endswith(".rels") and i.file_size < 200_000 and re.search(rb'(attachedTemplate|oleObject|frame)"[^>]{0,300}TargetMode="External"|Target="(https?|file):[^"]{0,300}"[^>]{0,80}TargetMode="External"[^>]{0,200}(attachedTemplate|oleObject)', z.read(i)):
                        r.add(45, "template")
                return
            if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
                r.kind, r.form = "program", "Java program"
                return
            if "AndroidManifest.xml" in names:
                r.kind, r.form = "program", "Android app"
                return
            locked = any(i.flag_bits & 1 for i in items)
            active = [n for n in names if n.rsplit(".", 1)[-1].lower() in ACTIVE - {"py", "sh", "so", "js", "pl", "rb", "bin", "inf", "reg", "url", "img", "desktop"}]
            if locked:
                r.add(20 if not active else 45, "locked", ", ".join(active[:3]))
            for i in items[:400]:
                inner = Report()
                ending = i.filename.rsplit(".", 1)[-1].lower()
                if i.flag_bits & 1 or i.file_size > LOOKED or i.is_dir() or (ending not in ACTIVE | {"doc", "docm", "xlsm", "xls", "pdf", "rtf", "zip"} and len(items) > 60):
                    look_at_name(inner, os.path.basename(i.filename), b"")
                else:
                    with z.open(i) as f:
                        data = f.read(LOOKED)
                    inspect(inner, data, os.path.basename(i.filename), depth + 1)
                for key, detail in inner.signs:
                    if key not in ("unsigned",):
                        r.add(0, key, f"{i.filename[-60:]}: {detail}" if detail else i.filename[-80:])
                r.score = min(100, max(r.score, inner.score))
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, zlib.error, EOFError, KeyError, struct.error):
        r.add(5, "broken")


def inspect(r: Report, data: bytes, name: str, depth=0):
    """Fills in the report from the contents"""
    r.kind, r.form = form_of(data[:600], name)
    if EICAR.encode() in data[:2000]:
        r.add(100, "eicar")
        return
    look_at_name(r, name, data)
    ending = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if r.form == "ZIP" and depth < 3:
        look_at_zip(r, io.BytesIO(data), name, depth)
    elif r.form == "Windows program":
        look_at_pe(r, data)
    elif r.form == "Linux program":
        look_at_elf(r, data)
    elif r.form == "Windows shortcut":
        look_at_shortcut(r, data)
    elif r.form == "PDF":
        look_at_pdf(r, data)
    elif r.form.startswith("Office") or r.form == "RTF":
        look_at_office(r, data)
    elif r.form == "OneNote" and re.search(rb"(?i)powershell|mshta|WScript|\.hta|cmd\.exe", data.replace(b"\x00", b"")):
        r.add(50, "downloader")
    if r.kind == "script" and r.form != "Windows shortcut" or ending in ("hta", "svg", "html", "htm", "desktop"):
        look_at_script(r, data)
    if r.kind in ("program", "script"):
        look_at_words(r, data)


def hashes(path: str | os.PathLike, all_three=True) -> tuple[str, str, str]:
    """SHA-256, MD5, SHA-1; empty when it cannot be read or is too large"""
    sums = [hashlib.sha256(), *((hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False)) if all_three else ())]
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            if os.fstat(f.fileno()).st_size > LARGEST:
                return "", "", ""
            while part := f.read(1 << 20):
                for h in sums:
                    h.update(part)
        return tuple([h.hexdigest() for h in sums] + ["", ""])[:3]
    except OSError:
        return "", "", ""


def sha256(path: str | os.PathLike) -> str:
    return hashes(path, False)[0]


def analyse(path: str, name: str = "") -> Report:
    """Reads the file itself. Meant to run inside isolated()."""
    r = Report()
    try:
        r.size = os.path.getsize(path)
        r.sha256, r.md5, r.sha1 = hashes(path)
        with open(path, "rb") as f:
            data = f.read(LOOKED)
        if data.startswith(b"PK\x03\x04") and r.size > LOOKED:          # the list of a ZIP is at its end
            r.kind, r.form = "archive", "ZIP"
            look_at_name(r, name or os.path.basename(path), data)
            look_at_zip(r, path, name)
        else:
            inspect(r, data, name or os.path.basename(path))
    except (OSError, MemoryError, RecursionError, ValueError) as e:
        r.error = f"{type(e).__name__}"
    return r


# ------------------------------------------------- the room without doors

def cage(path: str) -> list[str]:
    """Linux: a room with nothing but Python and this one file in it, read-only, without network and without the home folder"""
    tool = shutil.which("bwrap", path="/usr/bin:/bin")
    if not tool or not LINUX:
        return []
    cmd = [tool, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--setenv", "PATH", "/usr/bin", "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for name in ("lib", "lib64", "bin", "sbin"):
        if os.path.islink(f"/{name}"):
            cmd += ["--symlink", os.readlink(f"/{name}"), f"/{name}"]
        elif os.path.isdir(f"/{name}"):
            cmd += ["--ro-bind", f"/{name}", f"/{name}"]
    for place in {str(Path(__file__).resolve().parent), os.path.realpath(sys.base_prefix)} - {"/usr"}:
        cmd += ["--ro-bind", place, place]
    return [*cmd, "--ro-bind", path, "/tmp/sample", "--chdir", "/tmp"]


def limits():
    """Without bwrap at least: no endless work, little memory, no written files"""
    import resource
    for what, most in ((resource.RLIMIT_CPU, TIMEOUT), (resource.RLIMIT_AS, 1_500_000_000), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(what, (most, most))
    os.nice(10)


def isolated(path: str | os.PathLike, name: str = "", run=subprocess.run) -> Report:
    """The analysis in a process of its own. Whatever goes wrong there stays there."""
    path = os.path.abspath(path)
    name = name or os.path.basename(path)
    code = "import sys, json; sys.path.insert(0, sys.argv[1]); from sysnet import scan; print(json.dumps(scan.as_dict(scan.analyse(sys.argv[2], sys.argv[3]))))"
    folder, cagecmd = str(Path(__file__).resolve().parent.parent), cage(path)
    answer = ""
    if getattr(sys, "frozen", False):                      # a program with windows has no output on Windows, so the answer comes in a file
        fd, answer = tempfile.mkstemp(suffix=".json", prefix="sysnet-")
        os.close(fd)
        tries = [[sys.executable, "--analyse", path, name, answer]]
    else:
        python = os.path.realpath(sys.executable) if LINUX else sys.executable
        tries = ([[*cagecmd, python, "-I", "-S", "-B", "-c", code, folder, "/tmp/sample", name]] if cagecmd else []) + [[python, "-I", "-S", "-B", "-c", code, folder, path, name]]
    try:
        return ask(tries, path, answer, run)
    finally:
        if answer:
            Path(answer).unlink(missing_ok=True)


def ask(tries: list[list[str]], path: str, answer: str, run) -> Report:
    for cmd in tries:                                      # some systems forbid ordinary users the better room
        try:
            p = run(cmd, capture_output=True, timeout=TIMEOUT + 10, stdin=subprocess.DEVNULL, **NO_WINDOW, **({} if WIN else {"preexec_fn": limits}))
            raw = json.loads(Path(answer).read_text(encoding="utf-8") if answer else p.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
            return Report(**{k: raw[k] for k in ("sha256", "md5", "sha1", "size", "kind", "form", "score", "signs", "error")})
        except subprocess.TimeoutExpired:
            return Report(*hashes(path), score=40, signs=[["endless", ""]])
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            continue
    return Report(*hashes(path), error="analysis failed")


def as_dict(r: Report) -> dict:
    return asdict(r)


def worker(args: list[str]) -> int:
    """--analyse FILE NAME ANSWER"""
    if len(args) != 3:
        return 2
    Path(args[2]).write_text(json.dumps(as_dict(analyse(args[0], args[1]))), encoding="utf-8")
    return 0

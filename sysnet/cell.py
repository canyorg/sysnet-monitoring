"""What works inside the box in which a download is run. Never imported by the panel: a Python of the system starts
this file, twice.

    cell.py watch ORDER     in the outer room: plays the internet, starts the program in the inner room, writes down what it does
    cell.py go COMMAND...   in the inner room: gives up every right, then becomes the program

The outer room has a network of its own that leads nowhere. The inner room cannot see who is watching.
"""
import ctypes
import hashlib
import json
import os
import platform
import posixpath
import re
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

HOME, STAGE, DOWNLOADS = "/home/user", "/stage", "/home/user/Downloads"
BEGIN = "/sysnet-begins"
ASK, PROOF = b"echo sysnet-$((40+2))\n", b"sysnet-42"                               # only a shell can work that out
STAGE_TWO = b"#!/bin/sh\n: > /tmp/.sysnet-second-stage\n"                           # what the false internet serves: harmless, but it shows whether it gets run
WEB, NAMES = 9, 53                                                                  # ports of the false internet inside the box
USUAL = (20, 21, 22, 23, 25, 80, 81, 110, 143, 443, 444, 465, 587, 993, 995, 1080, 1234, 1337, 2222, 3000, 3128, 3333, 4242, 4433, 4443, 4444, 4445, 4545, 4567, 5000, 5050, 5222, 5555, 5556, 5985, 6666,
         6667, 6697, 7000, 7777, 8000, 8001, 8008, 8080, 8081, 8088, 8443, 8444, 8531, 8808, 8888, 9000, 9001, 9050, 9090, 9999, 10000, 12345, 13337, 14444, 31337, 33333, 44444, 50050, 54321, 55555)
SECRETS = {f"{HOME}/.ssh/id_ed25519": "SSH", f"{HOME}/.mozilla/firefox/k3x1.default-release/logins.json": "Firefox", f"{HOME}/.mozilla/firefox/k3x1.default-release/key4.db": "Firefox",
           f"{HOME}/.mozilla/firefox/k3x1.default-release/cookies.sqlite": "Firefox", f"{HOME}/.config/google-chrome/Default/Login Data": "Chrome", f"{HOME}/.config/google-chrome/Default/Cookies": "Chrome",
           f"{HOME}/.aws/credentials": "AWS", f"{HOME}/.bitcoin/wallet.dat": "Bitcoin", f"{HOME}/.git-credentials": "Git", f"{HOME}/.netrc": ".netrc"}
PAPERS = tuple(f"{HOME}/{x}" for x in ("Documents/Contract.docx", "Documents/Invoices 2026.xlsx", "Documents/Notes.txt", "Documents/Thesis.pdf", "Pictures/Holiday.jpg", "Pictures/Family.jpg", "Desktop/Passwords.txt"))
START = re.compile(rf"^{HOME}/(\.config/(autostart|systemd/user|plasma-workspace/env|environment\.d)/.|\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile|xprofile|xinitrc|bash_logout)$|\.config/fish/|\.ssh/(authorized_keys|rc)$|\.local/share/applications/.)")
SHELLS = re.compile(r"/(ba|da|z|k|a|fi|c|tc)?sh$|/busybox$")
CALLS = "execve,execveat,connect,bind,listen,sendto,sendmsg,sendmmsg,dup2,dup3,unlink,unlinkat,rename,renameat,renameat2,open,openat,openat2,creat,chmod,fchmodat,truncate,ptrace,nanosleep,clock_nanosleep,symlink,symlinkat,link,linkat"
MOST = 60                                                                           # entries of one kind
LINES = 400_000


# ------------------------------------------------- the inner room

DENY = {"x86_64": (0xC000003E, {"mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "bpf": 321, "unshare": 272, "setns": 308, "keyctl": 250, "add_key": 248, "request_key": 249, "userfaultfd": 323,
                                "kexec_load": 246, "kexec_file_load": 320, "init_module": 175, "finit_module": 313, "delete_module": 176, "perf_event_open": 298, "open_by_handle_at": 304, "name_to_handle_at": 303,
                                "process_vm_readv": 310, "process_vm_writev": 311, "swapon": 167, "swapoff": 168, "acct": 163, "quotactl": 179, "reboot": 169, "syslog": 103, "settimeofday": 164, "clock_settime": 227,
                                "adjtimex": 159, "clock_adjtime": 305, "iopl": 172, "ioperm": 173, "move_pages": 279, "mbind": 237, "set_mempolicy": 238, "migrate_pages": 256, "kcmp": 312, "fanotify_init": 300, "ptrace": 101,
                                "vhangup": 153, "modify_ldt": 154, "personality": 135},
                   {"clone": 56, "ioctl": 16, "socket": 41, "socketpair": 53}),
        "aarch64": (0xC00000B7, {"mount": 40, "umount2": 39, "pivot_root": 41, "chroot": 51, "bpf": 280, "unshare": 97, "setns": 268, "keyctl": 219, "add_key": 217, "request_key": 218, "userfaultfd": 282,
                                 "kexec_load": 104, "kexec_file_load": 294, "init_module": 105, "finit_module": 273, "delete_module": 106, "perf_event_open": 241, "open_by_handle_at": 265, "name_to_handle_at": 264,
                                 "process_vm_readv": 270, "process_vm_writev": 271, "swapon": 224, "swapoff": 225, "acct": 89, "quotactl": 60, "reboot": 142, "syslog": 116, "settimeofday": 170, "clock_settime": 112,
                                 "adjtimex": 171, "clock_adjtime": 266, "move_pages": 239, "mbind": 235, "set_mempolicy": 237, "migrate_pages": 238, "kcmp": 272, "fanotify_init": 262, "ptrace": 117, "vhangup": 58, "personality": 92},
                    {"clone": 220, "ioctl": 29, "socket": 198, "socketpair": 199})}
NEWER = {"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433, "pidfd_getfd": 438, "process_madvise": 440,
         "mount_setattr": 442, "quotactl_fd": 443, "set_mempolicy_home_node": 450, "statmount": 457, "listmount": 458, "lsm_set_self_attr": 460}        # the same everywhere
CLONE3, NEW_ROOMS = 435, 0x7E020080                                                 # CLONE_NEW* in one number
EPERM, ENOSYS, EAFNOSUPPORT = 1, 38, 97


def rules(machine: str) -> bytes:
    """A filter for system calls: what a program never needs and what holes in the kernel like to hide behind"""
    arch, deny, special = DENY[machine]
    out = []

    def op(code, k, yes=0, no=0):
        out.append(struct.pack("=HBBI", code, yes, no, k & 0xFFFFFFFF))
    LOAD, EQUAL, GREATER, ANY, GIVE = 0x20, 0x15, 0x35, 0x45, 0x06
    KILL, ALLOW = 0x80000000, 0x7FFF0000

    def no(error):
        op(GIVE, 0x00050000 | error)
    op(LOAD, 4)
    op(EQUAL, arch, 1, 0)
    op(GIVE, KILL)                                                                  # a program for another kind of processor slips past the numbers
    op(LOAD, 0)
    op(GREATER, 0x40000000, 0, 1)
    no(ENOSYS)
    for number in sorted([*deny.values(), *NEWER.values()]):
        op(EQUAL, number, 0, 1)
        no(EPERM)
    op(EQUAL, CLONE3, 0, 1)
    no(ENOSYS)                                                                      # its wishes lie in memory where a filter cannot look; the C library then uses clone
    op(EQUAL, special["clone"], 0, 4)
    op(LOAD, 16)
    op(ANY, NEW_ROOMS, 0, 1)
    no(EPERM)
    op(GIVE, ALLOW)
    op(EQUAL, special["ioctl"], 0, 5)
    op(LOAD, 24)
    op(EQUAL, 0x5412, 1, 0)                                                         # types into the terminal of somebody else
    op(EQUAL, 0x541C, 0, 1)
    no(EPERM)
    op(GIVE, ALLOW)
    for call in ("socket", "socketpair"):
        op(EQUAL, special[call], 0, 7)
        op(LOAD, 16)
        for family in (1, 2, 10, 16):                                               # local, internet, the list of network cards
            op(EQUAL, family, {1: 4, 2: 3, 10: 2, 16: 1}[family], 0)
        no(EAFNOSUPPORT)
        op(GIVE, ALLOW)
    op(GIVE, ALLOW)
    return b"".join(out)


def go(command):
    import resource
    libc = ctypes.CDLL(None, use_errno=True)
    for fd in range(3, 256):
        try:
            os.close(fd)
        except OSError:
            pass
    for what, most in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 400_000_000), (resource.RLIMIT_NOFILE, 1024), (resource.RLIMIT_NPROC, 400), (resource.RLIMIT_CPU, 120), (resource.RLIMIT_MEMLOCK, 65536)):
        try:
            resource.setrlimit(what, (most, most))
        except (ValueError, OSError):
            pass
    program = rules(platform.machine())
    buffer = ctypes.create_string_buffer(program, len(program))

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    wanted = Program(len(program) // 8, ctypes.cast(buffer, ctypes.c_void_p))
    libc.prctl(47, 4, 0, 0, 0)                                                      # no rights that are handed on
    if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(wanted), 0, 0):
        sys.exit("no filter")
    try:
        os.open(BEGIN, os.O_RDONLY)
    except OSError:
        pass
    try:
        os.execvp(command[0], command)
    except OSError as e:
        print(f"{type(e).__name__}: {e.strerror}", file=sys.stderr)
        sys.exit(126)


# ------------------------------------------------- the internet that is none

class World:
    """Every name exists, every address answers. Whoever calls is asked whether he is a shell."""

    def __init__(self):
        self.names, self.calls, self.lock, self.hold = {}, {}, threading.Lock(), True
        self.shells, self.served = [], 0

    def begin(self):
        for family in ("-4", "-6"):
            subprocess.run(["ip", family, "route", "add", "local", "default", "dev", "lo"], capture_output=True)
        nat = f"""table inet sysnet {{ chain out {{ type nat hook output priority -100;
            tcp dport 1-65535 meta mark != 7 redirect to :{WEB};
            udp dport 53 redirect to :{NAMES}; }} }}"""
        try:
            done = subprocess.run(["nft", "-f", "-"], input=nat.encode(), capture_output=True)
            self.caught, self.why = done.returncode == 0, done.stderr.decode("utf-8", "replace")[:300]
        except OSError as e:
            self.caught, self.why = False, str(e)
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                udp = socket.socket(family, socket.SOCK_DGRAM)
                if family == socket.AF_INET6:
                    udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                udp.bind(("", NAMES))
            except OSError:                                                         # a computer without the new addresses
                continue
            threading.Thread(target=self.answer_names, args=(udp,), daemon=True).start()
        self.ports = set()
        for port in (WEB,) if self.caught else USUAL:
            self.pick_up(port)

    def pick_up(self, port: int):
        """Somebody answers at this port from now on"""
        if port in self.ports or len(self.ports) > 300:
            return
        self.ports.add(port)
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                tcp = socket.create_server(("", port), family=family, backlog=100)
            except OSError:
                continue
            threading.Thread(target=self.take_calls, args=(tcp,), daemon=True).start()

    def answer_names(self, udp):
        while True:
            try:
                ask, who = udp.recvfrom(2048)
                name, at = [], 12
                while ask[at]:
                    name.append(ask[at + 1:at + 1 + ask[at]])
                    at += 1 + ask[at]
                kind = struct.unpack(">H", ask[at + 1:at + 3])[0]
                text = b".".join(name).decode("ascii", "replace").lower()
                head = ask[:2] + b"\x81\x80" + b"\x00\x01"
                body = ask[12:at + 5]
                if kind == 1:
                    with self.lock:
                        if text not in self.names.values() and len(self.names) < 5000:
                            n = len(self.names) + 1
                            self.names[f"198.18.{n >> 8}.{n & 255}"] = text
                        address = next((a for a, t in self.names.items() if t == text), "198.18.255.254")
                    udp.sendto(head + b"\x00\x01\x00\x00\x00\x00" + body + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(address), who)
                else:
                    with self.lock:
                        if text and len(self.names) < 5000 and text not in self.names.values():
                            n = len(self.names) + 1
                            self.names[f"198.18.{n >> 8}.{n & 255}"] = text
                    udp.sendto(head + b"\x00\x00\x00\x00\x00\x00" + body, who)
            except (OSError, IndexError, struct.error):
                continue

    def take_calls(self, tcp):
        while True:
            try:
                link, who = tcp.accept()
            except OSError:
                time.sleep(0.05)
                continue
            if threading.active_count() > 150:
                link.close()
                continue
            threading.Thread(target=self.talk, args=(link,), daemon=True).start()

    def talk(self, link):
        try:
            address, port = link.getsockname()[:2]
            try:
                if "." in address:
                    raw = link.getsockopt(socket.SOL_IP, 80, 16)
                    port, address = struct.unpack(">H", raw[2:4])[0], socket.inet_ntoa(raw[4:8])
                else:
                    raw = link.getsockopt(socket.IPPROTO_IPV6, 80, 28)
                    port, address = struct.unpack(">H", raw[2:4])[0], socket.inet_ntop(socket.AF_INET6, raw[8:24])
            except OSError:
                pass
            heard = b""
            link.settimeout(1.2)
            try:
                heard = link.recv(4096)
            except socket.timeout:
                pass
            shell = False
            if re.match(rb"(GET|POST|HEAD|PUT|CONNECT|OPTIONS) ", heard):
                link.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: " + str(len(STAGE_TWO)).encode() + b"\r\n\r\n" + (b"" if heard.startswith(b"HEAD") else STAGE_TWO))
                self.served += 1
            elif heard[:2] != b"\x16\x03":
                shell = self.is_shell(link)
            with self.lock:
                one = self.calls.setdefault((address, port), {"said": "", "times": 0, "shell": False})
                one["times"] += 1
                one["said"] = one["said"] or heard[:400].decode("latin-1")
                one["shell"] = one["shell"] or shell
        except OSError:
            pass
        finally:
            link.close()

    @staticmethod
    def is_shell(link) -> bool:
        heard, link_until = b"", time.time() + 4
        try:
            link.settimeout(0.5)
            link.sendall(ASK)
            while time.time() < link_until and len(heard) < 20_000:
                try:
                    more = link.recv(4096)
                except socket.timeout:
                    continue
                if not more:
                    break
                heard += more
                if PROOF in heard:
                    return True
        except OSError:
            pass
        return PROOF in heard

    def knock(self, port: int) -> bool:
        """Does a shell sit behind a port that the program opened?"""
        try:
            link = socket.socket()
            link.setsockopt(socket.SOL_SOCKET, 36, 7)                               # a mark: this call is not led to the false internet
            link.settimeout(1)
            link.connect(("127.0.0.1", port))
            with link:
                return self.is_shell(link)
        except OSError:
            return False


# ------------------------------------------------- reading what strace writes

TEXT = r'"((?:[^"\\]|\\.)*)"'
ESCAPE = re.compile(r"\\(x[0-9a-f]{2}|[0-7]{1,3}|.)")
ONE = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "f": "\f"}


def plain(text: str) -> str:
    raw = ESCAPE.sub(lambda m: chr(int(m[1][1:], 16)) if m[1][0] == "x" and len(m[1]) == 3 else chr(int(m[1], 8) & 255) if m[1][0] in "01234567" else ONE.get(m[1], m[1]), text)
    return raw.encode("latin-1", "replace").decode("utf-8", "replace")


class Diary:
    def __init__(self, sample: str, world: World):
        self.sample, self.world, self.on, self.half, self.lines = sample, world, False, {}, 0
        self.runs, self.calls, self.doors, self.read, self.gone, self.denied, self.root = [], {}, {}, {}, set(), {}, []
        self.linked, self.shells, self.watched, self.slept, self.made, self.crontab = {}, [], False, 0.0, set(), False
        self.where = {}

    def line(self, text: str):
        self.lines += 1
        if self.lines > LINES:
            return
        pid, _, rest = text.partition(" ")
        rest = rest.lstrip()
        if rest.endswith("<unfinished ...>"):
            self.half[pid] = rest[:-16]
            return
        if m := re.match(r"<\.\.\. \w+ resumed>", rest):
            rest = self.half.pop(pid, "") + rest[m.end():]
        if not self.on:
            self.on = BEGIN in rest
            return
        m = re.match(r"(\w+)\((.*)\)\s+= (-?\d+|\?|0x[0-9a-f]+)(.*)$", rest, re.S)
        if m:
            self.call(pid, m[1], m[2], m[3], m[4])

    def call(self, pid, name, args, result, after):
        ok = not result.startswith("-") and result != "?"
        if name in ("connect", "sendto", "sendmsg", "sendmmsg"):
            for port, address in re.findall(r'sin6?_port=htons\((\d+)\).{0,60}?"([0-9a-fA-F:.]+)"', args):
                address = address[7:] if address.startswith("::ffff:") else address
                if port != "0" and (port != "53" or address != "10.0.2.3") and len(self.calls) < 2000:
                    way = "udp" if "<UDP" in args or "SOCK_DGRAM" in args else "tcp"
                    self.calls[address, int(port), way] = self.calls.get((address, int(port), way), 0) + 1
                    if "ECONNREFUSED" in after and way == "tcp" and not self.world.caught and not address.startswith("127."):
                        self.world.pick_up(int(port))                               # most of them call again
        elif name == "listen" and ok:
            if m := re.search(r"<TCP(?:v6)?:\[.*?:(\d+)(?:->.*?)?\]", args):
                self.doors[int(m[1])] = self.doors.get(int(m[1]), False)
            else:
                self.doors.setdefault(0, False)
        elif name in ("dup2", "dup3") and ok:
            if re.match(r"\d+<(TCP|UDP|socket)", args) and re.search(r", [012](<[^>]*>*)?(,|$)", args):
                self.linked[pid] = True
        elif name in ("execve", "execveat"):
            m = re.match(r"(?:\w+(?:<[^>]*>)?, )?" + TEXT + r", \[(.*?)\](?:,|$)", args, re.S)
            if m:
                path, words = plain(m[1]), [plain(x) for x in re.findall(TEXT, m[2])]
                base = os.path.basename(path)
                if base in ("sudo", "su", "pkexec", "doas") and len(self.root) < 10:
                    self.root.append(" ".join(words)[:200])
                if ok:
                    if len(self.runs) < 400:
                        self.runs.append([path, " ".join(words)[:300]])
                    self.crontab |= base == "crontab" and "-l" not in words
                    if self.linked.get(pid) and SHELLS.search(path):
                        self.shells.append(" ".join(words)[:200])
        elif name in ("unlink", "unlinkat") and ok:
            path = self.path(pid, args)
            if path == self.sample:
                self.gone.add(path)
        elif name in ("open", "openat", "openat2", "creat", "truncate", "rename", "renameat", "renameat2", "chmod", "fchmodat", "symlink", "symlinkat", "link", "linkat"):
            path = self.path(pid, args)
            if ok and path in SECRETS and "O_WRONLY" not in args:
                self.read[path] = SECRETS[path]
            writes = name not in ("open", "openat", "openat2") or re.search(r"O_(WRONLY|RDWR|CREAT|TRUNC)", args)
            if writes and re.search(r"E(ACCES|PERM|ROFS)", after) and re.match(r"/(etc|usr|boot|lib|lib64|bin|sbin|root|var|opt)/", path) and len(self.denied) < MOST and "__pycache__" not in path:
                self.denied[path] = name
        elif name == "ptrace" and "TRACEME" in args:
            self.watched = True
        elif name in ("nanosleep", "clock_nanosleep"):
            if m := re.search(r"tv_sec=(\d+)", args):
                self.slept = max(self.slept, float(m[1]))

    def rest(self, tail: str):
        """What had begun but not ended when the time was up: a long sleep, a call that nobody takes"""
        for pid, text in [*self.half.items(), (tail.partition(" ")[0], tail.partition(" ")[2].lstrip())]:
            m = re.match(r"(connect|nanosleep|clock_nanosleep)\((.*)", text, re.S)
            if m and self.on:
                self.call(pid, m[1], m[2], "0", "")

    @staticmethod
    def path(pid, args) -> str:
        """The (first) path of a call; strace writes the folder of a relative one beside it"""
        m = re.match(r"(?:(?:AT_FDCWD|\d+)(?:<((?:[^>\\]|\\.)*)>)?, )?" + TEXT, args)
        if not m:
            return ""
        path = plain(m[2])
        return posixpath.normpath(posixpath.join(plain(m[1] or DOWNLOADS), path))


# ------------------------------------------------- the outer room

def furnish(name: str, source: str, etcs=()) -> str:
    """A home folder that looks lived in. Nothing in it is real."""
    os.makedirs(f"{STAGE}/tmp", exist_ok=True)
    inside = f"{STAGE}/home"
    for place in ("Downloads", "Documents", "Pictures", "Desktop", ".config/autostart", ".config/systemd/user", ".cache", ".local/share", ".local/bin"):
        os.makedirs(f"{inside}/{place}", exist_ok=True)

    def put(path, data):
        path = STAGE + path.replace(HOME, "/home", 1)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    key = hashlib.sha256(b"no key").digest() * 8
    put(f"{HOME}/.ssh/id_ed25519", b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + __import__("base64").encodebytes(key) + b"-----END OPENSSH PRIVATE KEY-----\n")
    put(f"{HOME}/.ssh/known_hosts", b"github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
    for path in SECRETS:
        if not path.endswith("id_ed25519"):
            put(path, b"SQLite format 3\x00" + key if path.endswith((".db", ".sqlite", "Data", "Cookies")) else json.dumps({"logins": [{"hostname": "https://example.org", "encryptedPassword": "MDoEEPgAAAAAAAAA"}]}).encode())
    for i, path in enumerate(PAPERS):
        head = {"docx": b"PK\x03\x04", "xlsx": b"PK\x03\x04", "pdf": b"%PDF-1.7\n", "jpg": b"\xff\xd8\xff\xe0\x00\x10JFIF"}.get(path.rsplit(".", 1)[-1], b"")
        put(path, head + b"Nothing in here is real. " * (200 + 37 * i))
    for path in (".bashrc", ".profile", ".bash_history"):
        put(f"{HOME}/{path}", b"ls\ncd Documents\n" if "history" in path else b"# settings of the shell\n")
    etc = f"{STAGE}/etc"
    for place in ("cron.d", "cron.daily", "systemd/system", "init.d", "profile.d", "sudoers.d", "xdg/autostart"):
        os.makedirs(f"{etc}/{place}", exist_ok=True)
    for path, text in {"passwd": f"root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:User:{HOME}:/bin/bash\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n", "group": "root:x:0:\nuser:x:1000:\n", "hosts": "127.0.0.1 localhost desktop\n::1 localhost\n",
                       "resolv.conf": "nameserver 10.0.2.3\n", "nsswitch.conf": "passwd: files\ngroup: files\nhosts: files dns\n", "hostname": "desktop\n", "machine-id": hashlib.md5(os.urandom(16), usedforsecurity=False).hexdigest() + "\n", "shells": "/bin/sh\n/bin/bash\n"}.items():
        with open(f"{etc}/{path}", "w") as f:
            f.write(text)
    for path in etcs:                                                               # something to hang the real one over
        if os.path.isdir("/host" + path):
            os.makedirs(STAGE + path, exist_ok=True)
        else:
            os.close(os.open(STAGE + path, os.O_CREAT | os.O_WRONLY, 0o644))
    sample = f"{DOWNLOADS}/{name}"
    place = STAGE + sample.replace(HOME, "/home", 1)
    shutil.copyfile(source, place)
    os.chmod(place, 0o755)
    return sample


def picture() -> dict:
    """Every file in the false home and in /tmp: path -> (size, fingerprint, first bytes, rights)"""
    out = {}
    for base, shown in ((f"{STAGE}/home", HOME), (f"{STAGE}/tmp", "/tmp")):
        for root, folders, files in os.walk(base):
            folders[:] = [f for f in folders if not os.path.islink(os.path.join(root, f))][:500]
            for f in files:
                path = os.path.join(root, f)
                if len(out) > 20_000:
                    return out
                try:
                    s = os.lstat(path)
                    if os.path.islink(path):
                        out[shown + path[len(base):]] = (0, "link:" + os.readlink(path), b"", 0)
                        continue
                    if not (s.st_mode & 0o170000) == 0o100000:
                        continue
                    os.chmod(path, s.st_mode | 0o400)
                    with open(path, "rb") as h:
                        head, digest = h.read(64), hashlib.sha256()
                        digest.update(head)
                        while part := h.read(1 << 20):
                            digest.update(part)
                    out[shown + path[len(base):]] = (s.st_size, digest.hexdigest(), head, s.st_mode & 0o777)
                except OSError:
                    continue
    return out


def open_doors() -> set:
    out = set()
    for file in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(file) as f:
                out |= {int(x.split()[1].rsplit(":", 1)[1], 16) for x in f.readlines()[1:] if x.split()[3] == "0A"}
        except (OSError, IndexError, ValueError):
            pass
    return out


def watch(order: dict):
    world = World()
    world.begin()
    ours = open_doors()
    sample = furnish(order["name"], "/sample", order["etc"])
    before = picture()
    words = [sample if w == "{sample}" else w.replace("{sample}", sample) for w in order["command"]]
    env = {"HOME": HOME, "USER": "user", "LOGNAME": "user", "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8", "SHELL": "/bin/bash", "TERM": "xterm-256color", "XDG_RUNTIME_DIR": "/tmp", "APPIMAGE_EXTRACT_AND_RUN": "1"}
    room = ["bwrap", "--unshare-user", "--uid", "1000", "--gid", "1000", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try", "--hostname", "desktop", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
            *(x for k, v in env.items() for x in ("--setenv", k, v)), *order["system"], "--ro-bind", f"{STAGE}/etc", "/etc", *(x for p in order["etc"] for x in ("--ro-bind-try", "/host" + p, p)),
            "--proc", "/proc", "--dev", "/dev", "--size", "200000000", "--perms", "1777", "--tmpfs", "/dev/shm", "--remount-ro", "/dev", "--bind", f"{STAGE}/tmp", "/tmp", "--bind", f"{STAGE}/tmp", "/var/tmp", "--bind", f"{STAGE}/home", HOME, "--ro-bind", __file__, "/run/go.py", "--remount-ro", "/", "--chdir", DOWNLOADS]
    ends, writes = os.pipe()
    os.set_inheritable(writes, True)
    trace = ["strace", "-f", "-q", "-yy", "-s", "256", "-e", "signal=none", "-e", "trace=" + ",".join("?" + c for c in CALLS.split(",")), "-o", f"/proc/self/fd/{writes}"]
    began = time.time()
    job = subprocess.Popen([*trace, *room, "--", order["python"], "-I", "-S", "-B", "/run/go.py", "go", *words], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, pass_fds=(writes,), env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
    os.close(writes)
    diary, said, tails, knocked = Diary(sample, world), b"", {ends: b""}, {}
    look = selectors.DefaultSelector()
    look.register(ends, selectors.EVENT_READ)
    look.register(job.stdout, selectors.EVENT_READ)
    end, timed = began + order["seconds"], False

    def knock_at(port):
        knocked[port] = world.knock(port)
    while look.get_map():
        left = end - time.time()
        if left <= 0:
            timed = True
            break
        for key, _ in look.select(min(left, 0.5)):
            part = os.read(key.fd, 1 << 16)
            if not part:
                look.unregister(key.fileobj)
            elif key.fd == ends:
                lines = (tails[ends] + part).split(b"\n")
                tails[ends] = lines.pop()[-100_000:]
                for x in lines:
                    diary.line(x.decode("utf-8", "replace"))
            elif len(said) < 8000:
                said += part
        for port in open_doors() - ours - world.ports - knocked.keys():
            knocked[port] = False
            if len(knocked) < 30:
                threading.Thread(target=knock_at, args=(port,), daemon=True).start()
    lasted = time.time() - began
    diary.rest(tails[ends].decode("utf-8", "replace"))
    if not timed:
        time.sleep(0.3)
    while any(t.name.startswith("Thread") and "knock_at" in t.name for t in threading.enumerate()) and time.time() < end + 5:
        time.sleep(0.1)
    job.kill()
    job.wait()
    after = picture()
    json.dump(report(diary, world, before, after, knocked, {"seconds": round(lasted, 1), "timed": timed, "code": job.returncode, "said": said.decode("utf-8", "replace")[-1500:], "began": diary.on}), sys.stdout)
    sys.stdout.flush()
    os._exit(0)


def report(diary: Diary, world: World, before: dict, after: dict, knocked: dict, out: dict) -> dict:
    sample = diary.sample
    new = {p: v for p, v in after.items() if p not in before}
    changed = {p for p, v in after.items() if p in before and before[p][1] != v[1]}
    lost = {p for p in before if p not in after}
    names = dict(world.names)
    calls = {}
    for (address, port, way), n in diary.calls.items():
        calls[address, port] = {"name": names.get(address, ""), "address": address, "port": port, "way": way, "times": n, "said": "", "shell": False}
    for (address, port), one in world.calls.items():
        c = calls.setdefault((address, port), {"name": names.get(address, ""), "address": address, "port": port, "way": "tcp", "times": one["times"]})
        c["said"], c["shell"] = one["said"], one["shell"]
    asked = [n for n in names.values() if not any(c["name"] == n for c in calls.values())]
    own = os.path.dirname(sample)
    unpacked = re.compile(r"^/tmp/(appimage_extracted_|\.mount_)")
    out.update(
        calls=[c for c in calls.values() if not (c["address"] in ("127.0.0.1", "::1", "0.0.0.0", "::"))][:MOST], names=asked[:MOST],
        doors=[{"port": p, "shell": bool(knocked.get(p))} for p in sorted({*(p for p in diary.doors if p), *knocked})][:MOST],
        new=[{"path": p, "size": v[0], "sha256": v[1], "program": v[2].startswith((b"\x7fELF", b"#!", b"MZ")), "runs": any(r[0] == p for r in diary.runs)}
             for p, v in sorted(new.items(), key=lambda x: (not x[1][2].startswith((b"\x7fELF", b"#!", b"MZ")), x[0])) if not unpacked.match(p) and p != "/tmp/.sysnet-second-stage"][:MOST],
        count=sum(not unpacked.match(p) for p in new), changed=sorted(changed)[:MOST], lost=sorted(lost)[:MOST],
        papers=sum(p in changed or p in lost for p in PAPERS), start=sorted(p for p in {*new, *changed} if START.match(p))[:MOST] + (["crontab"] if diary.crontab else []),
        second="/tmp/.sysnet-second-stage" in after, self_gone=sample in lost or sample in diary.gone, read=sorted(set(diary.read.values())), denied=sorted(diary.denied)[:MOST],
        shells=diary.shells[:5], root=diary.root, watched=diary.watched, slept=diary.slept, caught=world.caught, why=world.why,
        started=bool(diary.runs), runs=[r for r in diary.runs[1:] if r[0] != sample][:MOST], dropped=[r[0] for r in diary.runs if r[0] in new and r[0] != sample and os.path.dirname(r[0]) != own + "/." and not unpacked.match(r[0])][:MOST])
    return out


if __name__ == "__main__":
    if sys.argv[1] == "go":
        go(sys.argv[2:])
    else:
        watch(json.loads(sys.argv[2]))

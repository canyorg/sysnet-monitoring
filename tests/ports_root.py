"""Closes ports for real. Needs root and a network of its own: sudo unshare -n python3 tests/ports_root.py

A neighbour behind a cable made of software tries to get in, before, while and after a port is closed."""
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sysnet import block  # noqa: E402

US, US6, FAR = "10.77.0.1", "fd77::1", "10.78.0.2"
SIX = Path("/proc/net/if_inet6").exists()


def sh(*cmd, text=None):
    subprocess.run(cmd, input=text, text=True, check=True)


def there(code: str, room="neighbour") -> str:
    return subprocess.run(["ip", "netns", "exec", room, sys.executable, "-c", "import socket,sys,time\n" + code], capture_output=True, text=True, timeout=30).stdout.strip()


def knock(host: str, port: int) -> str:
    """How a neighbour sees this TCP port"""
    return there(f"""
s = socket.socket(socket.AF_INET6 if ':' in {host!r} else socket.AF_INET); s.settimeout(3)
try:
    s.connect(({host!r}, {port})); print(s.recv(9).decode())
except OSError as e:
    print(type(e).__name__)""")


def ask(port: int) -> str:
    """The same for UDP"""
    return there(f"""
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect(({US!r}, {port}))
try:
    s.send(b'x'); print(s.recv(9).decode())
except OSError as e:
    print(type(e).__name__)""")


def serve(family, kind, port: int, room=""):
    s = socket.socket(family, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(("", port))
    if kind == socket.SOCK_DGRAM:
        def work():
            while True:
                _, who = s.recvfrom(9)
                s.sendto(b"here", who)
    else:
        s.listen()
        kept = []

        def work():
            while True:
                c, _ = s.accept()
                c.sendall(b"here")
                kept.append(c)
    threading.Thread(target=work, daemon=True).start()


def main():
    sh("ip", "link", "set", "lo", "up")
    for room, ours, theirs, net in (("neighbour", "v1", "v2", "10.77.0"), ("far", "w1", "w2", "10.78.0")):
        sh("ip", "netns", "add", room)
        sh("ip", "link", "add", ours, "type", "veth", "peer", "name", theirs, "netns", room)
        sh("ip", "addr", "add", f"{net}.1/24", "dev", ours)
        sh("ip", "link", "set", ours, "up")
        sh("ip", "-n", room, "addr", "add", f"{net}.2/24", "dev", theirs)
        sh("ip", "-n", room, "link", "set", theirs, "up")
        sh("ip", "-n", room, "route", "add", "default", "via", f"{net}.1")
    if SIX:
        sh("ip", "addr", "add", US6 + "/64", "dev", "v1", "nodad")
        sh("ip", "-n", "neighbour", "addr", "add", "fd77::2/64", "dev", "v2", "nodad")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    for port in (8080, 9090, 7000):
        serve(socket.AF_INET, socket.SOCK_STREAM, port)
    if SIX:
        serve(socket.AF_INET6, socket.SOCK_STREAM, 8080)
    serve(socket.AF_INET, socket.SOCK_DGRAM, 5300)
    server = subprocess.Popen(["ip", "netns", "exec", "far", sys.executable, "-c",
                               "import socket\ns = socket.create_server(('', 8080))\nwhile True:\n    c, _ = s.accept(); c.sendall(b'far'); c.close()"])
    # like a container: what comes to 8088 is sent on to 9090 before the computer's own rules see it
    sh("nft", "-f", "-", text="table ip like_docker { chain p { type nat hook prerouting priority dstnat; tcp dport 8088 redirect to :9090; }\n}\n")
    time.sleep(1)
    try:
        def look() -> dict:
            own = socket.create_connection((US, 8080), 3)
            out = {"tcp": knock(US, 8080), "udp": ask(5300), "container": knock(US, 8088), "other": knock(US, 9090), "through": knock(FAR, 8080), "myself": own.recv(9).decode()}
            own.close()
            return out | ({"tcp6": knock(US6, 8080)} if SIX else {})
        open_, shut = look(), None
        assert set(open_.values()) == {"here", "far"}, open_
        talk = subprocess.Popen(["ip", "netns", "exec", "neighbour", sys.executable, "-c",
                                 f"import socket, time\ns = socket.create_connection(({US!r}, 8080)); print(s.recv(9), flush=True)\ns.settimeout(4)\n"
                                 "while True:\n    time.sleep(0.2)\n    s.sendall(b'x')"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert "here" in talk.stdout.readline()
        for answer in (True, False):
            sh("nft", "-f", "-", text=block.port_rules(["tcp/8080", "tcp/8088", "udp/5300", "tcp/40999"], answer))
            shut = look()
            word = "ConnectionRefusedError" if answer else "TimeoutError"
            assert shut == {**open_, "tcp": word, "udp": word, "container": word, **({"tcp6": word} if SIX else {})}, shut
            if answer:
                talk.wait(15)                                                    # who was inside already is out as well
                assert "ConnectionResetError" in talk.stderr.read() or talk.returncode
        mine = socket.socket()                                                   # an own question that leaves from a port of this number
        mine.bind(("", 40999))
        mine.settimeout(3)
        mine.connect((FAR, 8080))
        assert mine.recv(9) == b"far"
        sh("nft", "-f", "-", text=block.port_rules([]))
        assert look() == open_
        assert "sysnet_ports" not in subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout
        print(f"ports: closed for TCP, {'IPv6, ' if SIX else ''}UDP and a container; open again afterwards; nothing else was touched")
    finally:
        server.kill()
        for room in ("neighbour", "far"):
            subprocess.run(["ip", "netns", "del", room])


if __name__ == "__main__":
    main()

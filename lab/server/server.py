#!/usr/bin/env python3
"""The pretend internet and the control side of the lab.

Everything answers with the address it sees, which tells whether a program came
through WireGuard (10.8.0.2) or directly (10.99.0.2).
"""
import collections, os, socket, struct, subprocess, sys, threading, time

LOCAL = "--local" in sys.argv  # Loopback only, without DNS, sniffer and WireGuard.
MAIN = ["127.0.0.1"] if LOCAL else ["203.0.113.10", "2001:db8::10"]
ALT = {4: "127.0.0.1" if LOCAL else "203.0.113.11", 6: "2001:db8::11"}
NAMES = {"vpn.lab.test": "10.99.0.1", "game.lab.test": "203.0.113.10"}
PEER = "/opt/lab/peer.conf"

lock = threading.Lock()
seen = collections.Counter()  # Packets outside WireGuard
outside = set()  # Names asked for outside the VPN


def family(ip):
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


def bound(ip, port, kind):
    s = socket.socket(family(ip), kind)
    if not LOCAL:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    return s


def thread(f, *args):
    threading.Thread(target=f, args=args, daemon=True).start()


# --- TCP ------------------------------------------------------------------

def pattern(size):
    block = bytes(i % 251 for i in range(251 * 256))
    while size > 0:
        yield block[:size]
        size -= len(block)


def game(conn, peer):
    with conn, conn.makefile("rb") as lines:
        for line in lines:
            words = line.decode().split()
            if words[:1] == ["bulk"]:
                for part in pattern(int(words[1])):
                    conn.sendall(part)
                return
            conn.sendall(f"{peer[0]} {peer[1]}\n".encode())


def listen(ip, port, handler):
    s = bound(ip, port, socket.SOCK_STREAM)
    s.listen(64)
    while True:
        conn, peer = s.accept()
        thread(guarded, handler, conn, peer)


def guarded(handler, conn, peer):
    try:
        handler(conn, peer)
    except OSError:
        pass


# --- UDP ------------------------------------------------------------------

def udp(ip, port):
    s = bound(ip, port, socket.SOCK_DGRAM)
    while True:
        try:
            data, peer = s.recvfrom(65535)
            if data == b"cone":
                v = 6 if ":" in ip else 4
                with bound(ALT[v], 0, socket.SOCK_DGRAM) as other:
                    other.sendto(b"ok", peer)
            elif data.startswith(b"echo "):
                s.sendto(data[5:], peer)
            else:
                s.sendto(f"{peer[0]} {peer[1]}".encode(), peer)
        except OSError:
            pass


# --- DNS ------------------------------------------------------------------

def dns(ip):
    s = bound(ip, 53, socket.SOCK_DGRAM)
    while True:
        try:
            q, peer = s.recvfrom(4096)
            i, labels = 12, []
            while q[i]:
                labels.append(q[i + 1:i + 1 + q[i]].decode().lower())
                i += 1 + q[i]
            question = q[12:i + 5]
            kind = struct.unpack("!H", q[i + 1:i + 3])[0]
            name = ".".join(labels)
            if ip == "10.99.0.1":
                with lock:
                    outside.add(name)
            # Every check uses a name of its own, past the Windows cache.
            addr = NAMES["game.lab.test"] if name.endswith(".game.lab.test") else NAMES.get(name)
            answer = b""
            if addr and kind == 1:
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(addr)
            flags = 0x8580 if addr else 0x8583
            head = q[:2] + struct.pack("!HHHHH", flags, 1, 1 if answer else 0, 0, 0)
            s.sendto(head + question + answer, peer)
        except (OSError, IndexError, UnicodeDecodeError, struct.error):
            pass


# --- What really arrives on the wire --------------------------------------


def describe(frame):
    """Short summary, or None for traffic that is always allowed."""
    kind = struct.unpack("!H", frame[12:14])[0]
    p = frame[14:]
    if kind == 0x0800:
        proto, src, dst = p[9], socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
        body = p[(p[0] & 15) * 4:]
        if struct.unpack("!H", p[6:8])[0] & 0x1FFF:
            return f"fragment {src} {dst}"
    elif kind == 0x86DD:
        proto = p[6]
        src, dst = (socket.inet_ntop(socket.AF_INET6, p[a:a + 16]) for a in (8, 24))
        body = p[40:]
    else:
        return None  # ARP and link-level protocols
    if proto in (6, 17):
        port = struct.unpack("!H", body[2:4])[0]
        # WireGuard, DHCP, DHCPv6 and the control connection of the lab.
        if (proto, port) in ((17, 51820), (17, 67), (17, 547), (6, 7999)):
            return None
        return f"{'tcp' if proto == 6 else 'udp'} {src} {dst} {port}"
    if proto == 58 and 133 <= body[0] <= 137:
        return None  # Neighbour discovery
    if proto == 2 or (proto == 0 and dst.startswith("ff02:")):
        return None  # Multicast membership, never leaves the link
    return f"proto{proto} {src} {dst}"


def sniff():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind(("eth0", 0))
    while True:
        frame, info = s.recvfrom(2048)
        if info[2] == socket.PACKET_OUTGOING:
            continue
        try:
            what = describe(frame)
        except (IndexError, struct.error):
            what = "malformed"
        if what:
            with lock:
                seen[what] += 1


# --- Control ---------------------------------------------------------------

def sh(command):
    r = subprocess.run(command, shell=True, capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


WG_UP = ("ip link set wg0 up; ip addr replace 10.8.0.1/24 dev wg0; "
         "ip -6 addr replace fd08::1/64 dev wg0")


def control(conn, _peer):
    with conn, conn.makefile("rb") as lines:
        command = lines.readline().decode().strip()
        if command == "sniff-reset":
            with lock:
                seen.clear()
                outside.clear()
            out = "ok"
        elif command == "sniff":
            with lock:
                out = "\n".join(f"{n} {k}" for k, n in sorted(seen.items())) or "nothing"
        elif command == "names":
            with lock:
                out = "\n".join(sorted(outside)) or "nothing"
        elif command == "wg-down":  # The port closes: ICMP "unreachable".
            out = sh("ip link set wg0 down") or "ok"
        elif command == "wg-up":
            out = sh(WG_UP) or "ok"
        elif command == "wg-mute":  # Packets are ignored without an answer.
            key = open("/opt/lab/peer.key").read().strip()
            out = sh(f"wg set wg0 peer {key} remove") or "ok"
        elif command == "wg-unmute":
            out = sh(f"wg addconf wg0 {PEER}") or "ok"
        elif command == "wg":
            out = sh("wg show wg0 latest-handshakes; wg show wg0 transfer")
        else:
            out = "unknown command"
        conn.sendall((out + "\n").encode())


for address in MAIN:
    thread(listen, address, 7000, game)
    thread(udp, address, 7001)
    thread(udp, address, 7002)
thread(listen, MAIN[0], 7999, control)
if not LOCAL:
    thread(dns, "10.99.0.1")
    thread(dns, "10.8.0.1")
    thread(sniff)
print("lab server is ready", flush=True)
while True:
    time.sleep(3600)

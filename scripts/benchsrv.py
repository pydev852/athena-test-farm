#!/usr/bin/env python3
"""benchsrv: the runner side of the battery benchmark (scripts/battery.py).
usage: benchsrv.py <bind_ip> <tcp_port> <upstream_dns>   (run as root: UDP/TCP port 53 on <bind_ip>)

TCP <tcp_port>: the client's first byte picks the direction: 'D' = the server streams zeros until the client closes,
'U' = the server reads and drops everything.
DNS port 53 (the emulator runs with -dns-server <bind_ip>, so the device's own resolver ends here too): A queries for
names under bench.test are answered at once with 203.0.113.9 (TTL 0); every other query is relayed to <upstream_dns>
(the runner's resolver), so the system's own lookups still work. Counters go to stdout every 30 s."""
import socket, struct, sys, threading, time

IP, PORT, UP = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ANS = bytes([203, 0, 113, 9])
CNT = {"tcp": 0, "bench": 0, "fwd": 0, "fwd_fail": 0}


def qinfo(q):
    i = 12; labels = []
    while i < len(q) and q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace").lower()); i += q[i] + 1
    qtype = struct.unpack(">H", q[i + 1:i + 3])[0] if i + 3 <= len(q) else 0
    return ".".join(labels), qtype, i + 5


def bench_answer(q, qtype, end):
    hdr = q[:2] + b"\x85\x00" + b"\x00\x01" + struct.pack(">H", 1 if qtype == 1 else 0) + b"\x00\x00\x00\x00"
    return hdr + q[12:end] + ((b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04" + ANS) if qtype == 1 else b"")


def forward(q, reply):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
        s.sendto(q, (UP, 53)); r = s.recv(4096); s.close()
        CNT["fwd"] += 1; reply(r)
    except OSError:
        CNT["fwd_fail"] += 1


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((IP, 53))
    while True:
        q, a = s.recvfrom(4096)
        if len(q) < 12:
            continue
        name, qtype, end = qinfo(q)
        if name.endswith("bench.test"):
            CNT["bench"] += 1
            s.sendto(bench_answer(q, qtype, end), a)
        else:
            threading.Thread(target=forward, args=(q, lambda r, a=a: s.sendto(r, a)), daemon=True).start()


def tcp53():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((IP, 53)); s.listen(64)
    while True:
        c, a = s.accept()
        threading.Thread(target=tcp53_one, args=(c,), daemon=True).start()


def tcp53_one(c):
    try:
        c.settimeout(10)
        n = struct.unpack(">H", c.recv(2))[0]; q = b""
        while len(q) < n:
            q += c.recv(n - len(q))
        name, qtype, end = qinfo(q)
        if name.endswith("bench.test"):
            r = bench_answer(q, qtype, end)
        else:
            t = socket.create_connection((UP, 53), 5); t.sendall(struct.pack(">H", len(q)) + q)
            m = struct.unpack(">H", t.recv(2))[0]; r = b""
            while len(r) < m:
                r += t.recv(m - len(r))
            t.close()
        c.sendall(struct.pack(">H", len(r)) + r)
    except Exception:
        pass
    c.close()


ZERO = bytes(1 << 20)


def bulk_one(c):
    try:
        d = c.recv(1)
        if d == b"D":
            while True:
                c.sendall(ZERO)
        elif d == b"U":
            while c.recv(1 << 20):
                pass
    except OSError:
        pass
    c.close()


def bulk():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((IP, PORT)); s.listen(64)
    while True:
        c, a = s.accept()
        CNT["tcp"] += 1
        threading.Thread(target=bulk_one, args=(c,), daemon=True).start()


for f in (tcp53, bulk):
    threading.Thread(target=f, daemon=True).start()
threading.Thread(target=udp, daemon=True).start()
while True:
    time.sleep(30)
    print(time.strftime("%H:%M:%S"), CNT, flush=True)

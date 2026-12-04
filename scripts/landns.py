#!/usr/bin/env python3
"""landns: a stand-in for a LAN / hand-set DNS server (Pi-hole, router): answers every A query with 198.18.0.42.
usage: landns.py <bind_ip>   (UDP and TCP port 53; run as root)"""
import socket, struct, sys, threading

IP = bytes([198, 18, 0, 42])


def answer(q):
    if len(q) < 12:
        return None
    qd = q[12:]; i = 0
    while i < len(qd) and qd[i]:
        i += qd[i] + 1
    qtype = struct.unpack(">H", qd[i + 1:i + 3])[0] if i + 3 <= len(qd) else 0
    question = qd[:i + 5]
    hdr = q[:2] + b"\x81\x80" + b"\x00\x01" + struct.pack(">H", 1 if qtype == 1 else 0) + b"\x00\x00\x00\x00"
    body = question + ((b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + IP) if qtype == 1 else b"")
    return hdr + body


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 53))
    while True:
        q, a = s.recvfrom(2048)
        r = answer(q)
        if r:
            s.sendto(r, a)
            print("udp", a, flush=True)


def tcp(ip):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, 53)); s.listen(8)
    while True:
        c, a = s.accept()
        try:
            n = struct.unpack(">H", c.recv(2))[0]; q = c.recv(n); r = answer(q)
            if r:
                c.sendall(struct.pack(">H", len(r)) + r)
        except Exception:
            pass
        c.close()


threading.Thread(target=tcp, args=(sys.argv[1],), daemon=True).start()
udp(sys.argv[1])

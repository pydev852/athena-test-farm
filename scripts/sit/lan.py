#!/usr/bin/env python3
"""lan.py: a device on the emulator's Wi-Fi (192.168.77.1) that answers SSDP, mDNS and broadcast searches, for situations.py"""
import socket, struct, threading, time


def serve(port, group=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("", port))
    if group:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton("192.168.77.1")))
    while True:
        d, p = s.recvfrom(4096)
        if d.startswith(b"M-SEARCH"):
            print(round(time.time(), 2), port, p, d, flush=True)
            s.sendto(b"HERE " + d, p)


for a in ((1900, "239.255.255.250"), (5354, "224.0.0.251"), (6666,)):
    threading.Thread(target=serve, args=a, daemon=True).start()
threading.Event().wait()

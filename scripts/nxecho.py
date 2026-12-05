#!/usr/bin/env python3
"""nxecho: threaded TCP echo server for scripts/netexp.py (nxprobe conn/loop/hold). usage: nxecho.py <ip> <port>"""
import socket, sys, threading


def h(c):
    try:
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
    c.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(512)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()

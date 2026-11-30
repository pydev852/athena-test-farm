#!/usr/bin/env python3
"""ersrv: runner-side servers for enginerepro.py, all on one address (default 203.0.113.1):
  :8080  HTTP, /blob.bin (the given file) and /small (1 KB), threaded
  :9100  upload sink, threaded: reads 4096 bytes every 50 ms (a slow reader, so uploads stay queued in the VPN)
  :9001  UDP echo
usage: ersrv.py <addr> <dir with blob.bin>
"""
import functools, http.server, os, socket, socketserver, sys, threading, time

ADDR, DIR = sys.argv[1], sys.argv[2]
with open(os.path.join(DIR, "small"), "wb") as f:
    f.write(b"s" * 1024)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class TS(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512

    def handle_error(self, *a):
        pass


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(30)
        try:
            while True:
                if not s.recv(4096):
                    return
                time.sleep(0.05)
        except OSError:
            return


class TSink(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 512

    def handle_error(self, *a):
        pass


def udp():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    u.bind((ADDR, 9001))
    while True:
        try:
            d, a = u.recvfrom(65535)
            u.sendto(d, a)
        except OSError:
            pass


threading.Thread(target=udp, daemon=True).start()
threading.Thread(target=TSink((ADDR, 9100), Sink).serve_forever, daemon=True).start()
TS((ADDR, 8080), functools.partial(Quiet, directory=DIR)).serve_forever()

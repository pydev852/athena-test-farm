#!/usr/bin/env python3
"""cpportal: the runner side of the captive portal Wi-Fi (captive.yml). Run as root after the TAP (the emulator's Wi-Fi,
-wifi-tap) has <addr>/24 and dnsmasq gives DHCP leases on it (DNS option = <addr>).

  <addr>:53   portal resolver (UDP + TCP). login.portal.test -> <addr> always. Locked 'hijack': every A -> <addr>
              (TTL --ttl, or ttl= of /lock), AAAA/other -> empty NOERROR. Otherwise forwarded to 8.8.8.8 (1.1.1.1 fallback).
  <addr>:80   portal web: login.portal.test or <addr> "/" or "/portal*" = login page (a form whose button fills the
              page); "/login*" (GET or POST, any client, any host) = unlock; any other request while locked = 302 to
              the login page (http, or https in the 'https' variant)
  <addr>:443  the same over TLS with a self-signed certificate for login.portal.test (--cert/--key)
  127.0.0.1:8099 control: /lock?variant=dnsonly|hijack|https[&ttl=N], /unlock, /state, /mark?label=...

iptables (own chains CP_FWD in filter FORWARD, CP_IN in filter INPUT, CP_PRE in nat PREROUTING, MASQUERADE in
POSTROUTING). Unlocked: the TAP network is routed and NATed to the internet. Locked: nothing is forwarded (DROP), TCP 80 to
anywhere is DNATed to the portal; 'hijack' also DNATs UDP/TCP 53 to the portal resolver; 'https' also DNATs TCP 443 to
the portal's TLS server; DoT (853) to the portal is reset (no DoT server there); 443 to the portal is reset except in 'https'.
Every DNS query, HTTP request and state change is a JSON line in <dir>/events.jsonl.

usage: cpportal.py --addr 192.168.77.1 --iface tapcp --wan eth0 --dir OUT [--cert c.pem --key k.pem] [--ttl 10]
"""
import argparse, http.server, json, os, socket, socketserver, ssl, struct, subprocess, threading, time, urllib.parse

ap = argparse.ArgumentParser()
ap.add_argument("--addr", default="192.168.77.1")
ap.add_argument("--iface", default="tapcp")
ap.add_argument("--wan", required=True)
ap.add_argument("--dir", required=True)
ap.add_argument("--cert")
ap.add_argument("--key")
ap.add_argument("--ttl", type=int, default=10)
ap.add_argument("--host", default="login.portal.test")
A = ap.parse_args()
os.makedirs(A.dir, exist_ok=True)
EV = open(os.path.join(A.dir, "events.jsonl"), "a")
LK = threading.Lock()
ST = {"locked": False, "variant": "open", "since": time.time(), "logins": 0}
UPSTREAM = [("8.8.8.8", 53), ("1.1.1.1", 53)]


def ev(kind, **kw):
    kw.update(t=round(time.time(), 3), kind=kind)
    with LK:
        EV.write(json.dumps(kw) + "\n"); EV.flush()


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if r.returncode:
        ev("ipt_err", cmd=cmd, err=r.stderr.strip()[-200:])
    return r.returncode


def ipt_init():
    sh("sysctl -qw net.ipv4.ip_forward=1")
    for t, ch, parent in (("filter", "CP_FWD", "FORWARD"), ("filter", "CP_IN", "INPUT"), ("nat", "CP_PRE", "PREROUTING")):
        sh(f"iptables -w -t {t} -N {ch} 2>/dev/null; iptables -w -t {t} -F {ch}")
        sh(f"iptables -w -t {t} -C {parent} -j {ch} 2>/dev/null || iptables -w -t {t} -I {parent} 1 -j {ch}")
    sh(f"iptables -w -t nat -C POSTROUTING -s {A.addr}/24 -o {A.wan} -j MASQUERADE 2>/dev/null || "
       f"iptables -w -t nat -A POSTROUTING -s {A.addr}/24 -o {A.wan} -j MASQUERADE")


def apply():
    locked, v, i, a = ST["locked"], ST["variant"], A.iface, A.addr
    for t, ch in (("filter", "CP_FWD"), ("filter", "CP_IN"), ("nat", "CP_PRE")):
        sh(f"iptables -w -t {t} -F {ch}")
    sh(f"iptables -w -A CP_FWD -o {i} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    sh(f"iptables -w -A CP_FWD -i {i} -j {'DROP' if locked else 'ACCEPT'}")
    if locked:
        sh(f"iptables -w -A CP_IN -i {i} -p tcp --dport 853 -j REJECT --reject-with tcp-reset")
        if v != "https":
            sh(f"iptables -w -A CP_IN -i {i} -p tcp --dport 443 -j REJECT --reject-with tcp-reset")
        sh(f"iptables -w -t nat -A CP_PRE -i {i} -p tcp --dport 80 -j DNAT --to-destination {a}:80")
        if v == "hijack":
            for p in ("udp", "tcp"):
                sh(f"iptables -w -t nat -A CP_PRE -i {i} -p {p} --dport 53 -j DNAT --to-destination {a}:53")
        if v == "https":
            sh(f"iptables -w -t nat -A CP_PRE -i {i} -p tcp --dport 443 -j DNAT --to-destination {a}:443")
    # Connections NATed or accepted under the previous state must not survive it
    sh(f"conntrack -D -s {a}/24 >/dev/null 2>&1; conntrack -D -d {a}/24 >/dev/null 2>&1; true")
    ev("state", locked=locked, variant=v)


def lock(variant, ttl=None):
    ST.update(locked=True, variant=variant, since=time.time(), ttl=int(ttl) if ttl else A.ttl)
    apply()


def unlock(why):
    if ST["locked"]:
        ST.update(locked=False, since=time.time(), logins=ST["logins"] + 1)
        ev("login", why=why)
        apply()


# ---------------- DNS ----------------
def qparse(d):
    """(id, flags, qname, qtype, end of question) of a query"""
    qid, fl, qd = struct.unpack("!HHH", d[:6])
    i, labels = 12, []
    while d[i]:
        labels.append(d[i + 1:i + 1 + d[i]].decode("ascii", "replace")); i += d[i] + 1
    qt = struct.unpack("!H", d[i + 1:i + 3])[0]
    return qid, fl, ".".join(labels).lower(), qt, i + 5


def answer_a(d, end, ip, ttl):
    """reply to query d (question ends at end) with one A record ip, or empty NOERROR when ip is None"""
    qid = d[:2]
    flags = struct.pack("!H", 0x8180 | (struct.unpack("!H", d[2:4])[0] & 0x0100))
    hdr = qid + flags + struct.pack("!HHHH", 1, 1 if ip else 0, 0, 0)
    out = hdr + d[12:end]
    if ip:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
    return out


def ans_summary(r):
    """A/AAAA addresses and rcode of a reply"""
    try:
        rc = r[3] & 0xF
        an = struct.unpack("!H", r[6:8])[0]
        _, _, _, _, i = qparse(r)
        out = []
        for _ in range(an):
            if r[i] & 0xC0 == 0xC0:
                i += 2
            else:
                while r[i]:
                    i += r[i] + 1
                i += 1
            t, _, _, ln = struct.unpack("!HHIH", r[i:i + 10]); i += 10
            if t == 1:
                out.append(socket.inet_ntoa(r[i:i + 4]))
            elif t == 28:
                out.append(socket.inet_ntop(socket.AF_INET6, r[i:i + 16]))
            i += ln
        return rc, out
    except Exception:
        return None, []


def resolve(d, src, proto):
    try:
        qid, fl, qn, qt, end = qparse(d)
    except Exception:
        ev("dns", src=src, proto=proto, err="unparsable"); return None
    host = qn == A.host or qn.endswith(".portal.test")
    how = None
    if host or (ST["locked"] and ST["variant"] == "hijack"):
        r = answer_a(d, end, A.addr if qt == 1 else None, ST.get("ttl", A.ttl))
        how = "portal" if host else "hijack"
    else:
        r = None
        for up in UPSTREAM:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
                s.sendto(d, up); r = s.recvfrom(4096)[0]; s.close(); how = "fwd " + up[0]; break
            except OSError:
                continue
    rc, addrs = ans_summary(r) if r else (None, [])
    ev("dns", src=src, proto=proto, q=qn, qt=qt, how=how or "no answer", rcode=rc, ans=addrs[:6],
       locked=ST["locked"], variant=ST["variant"])
    return r


def dns_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((A.addr, 53))
    while True:
        try:
            d, src = s.recvfrom(4096)
        except OSError:
            continue
        threading.Thread(target=lambda d=d, src=src: (lambda r: r and s.sendto(r, src))(resolve(d, src[0], "udp")),
                         daemon=True).start()


class DnsTcp(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request; c.settimeout(10)
        try:
            while True:
                h = c.recv(2)
                if len(h) < 2:
                    return
                n = struct.unpack("!H", h)[0]; d = b""
                while len(d) < n:
                    x = c.recv(n - len(d))
                    if not x:
                        return
                    d += x
                r = resolve(d, self.client_address[0], "tcp")
                if r:
                    c.sendall(struct.pack("!H", len(r)) + r)
        except OSError:
            return


class TT(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------- web ----------------
PAGE = """<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Portal Test Wi-Fi</title></head><body style="margin:0;font-family:sans-serif">
<form method="post" action="{base}/login" style="margin:0"><button type="submit" id="login"
style="width:100vw;height:100vh;font-size:40px;background:#1565c0;color:#fff;border:0">Portal Test Wi-Fi<br><br>LOG IN</button>
</form></body></html>"""
DONE = """<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Online</title>
</head><body style="font-family:sans-serif;font-size:32px">PORTAL LOGIN OK - you are online</body></html>"""


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", hdr=None, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        for k, v in (hdr or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def handle_any(self):
        tls = isinstance(self.connection, ssl.SSLSocket)
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        path = self.path
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(min(n, 65536))
        was = ST["locked"]
        mine = host in (A.host, A.addr)
        base = f"{'https' if ST['variant'] == 'https' else 'http'}://{A.host}"
        if path.startswith("/login"):
            unlock(f"{self.command} {host}{path} from {self.client_address[0]}")
            code = 200; self.send(200, DONE.encode())
        elif mine and (path == "/" or path.startswith("/portal")):
            code = 200; self.send(200, (PAGE.format(base=base) if was else DONE).encode())
        elif was:
            code = 302
            orig = urllib.parse.quote(f"{'https' if tls else 'http'}://{host}{path}", safe="")
            self.send(302, b"", {"Location": f"{base}/portal?orig={orig}"})
        else:
            code = 404; self.send(404, b"not found")
        ev("http", src=self.client_address[0], tls=tls, method=self.command, host=host, path=path[:200],
           ua=(self.headers.get("User-Agent") or "")[:160], status=code, locked=was, variant=ST["variant"])

    do_GET = do_POST = do_HEAD = handle_any


class WebSrv(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        if isinstance(request, ssl.SSLSocket):  # TLS handshake refused (e.g. the HTTPS probe or a browser and the self-signed cert)
            ev("tls_fail", src=client_address[0])


class Ctl(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/lock":
            lock(q.get("variant", "dnsonly"), q.get("ttl"))
        elif u.path == "/unlock":
            unlock("control " + q.get("why", ""))
        elif u.path == "/mark":
            ev("mark", label=q.get("label", ""))
        b = json.dumps(ST).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


ipt_init(); apply()
threading.Thread(target=dns_udp, daemon=True).start()
threading.Thread(target=TT((A.addr, 53), DnsTcp).serve_forever, daemon=True).start()
threading.Thread(target=WebSrv((A.addr, 80), Web).serve_forever, daemon=True).start()
if A.cert and A.key:
    tls = WebSrv((A.addr, 443), Web)
    cx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); cx.load_cert_chain(A.cert, A.key)
    tls.socket = cx.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
ev("start", addr=A.addr, iface=A.iface, wan=A.wan)
http.server.ThreadingHTTPServer(("127.0.0.1", 8099), Ctl).serve_forever()

#!/usr/bin/env python3
"""ytdns: the runner-side DNS the emulator's DNS is redirected to (iptables DNAT in the guest, UDP and TCP 53 -> 10.0.2.2:PORT).
Forwards to the runner's resolver with TTLs cut to 10 s, and answers names of the current block set the way the current mode
says. The mode and the names are read from a JSON control file on every query: {"mode": "...", "names": ["x", "*.y"], "tag": ""}.
Every query is logged as one JSON line.

modes: pass | nx (NXDOMAIN) | nodata (NOERROR, no records) | zero (0.0.0.0 / ::) | servfail | refused | timeout (no answer) |
       rst (A 203.0.113.1, the guest resets TCP and rejects UDP to it) | drop (A 203.0.113.2, the guest drops it) |
       unreach (A 203.0.113.3, the guest answers ICMP host unreachable)
       In rst/drop/unreach AAAA and HTTPS queries get NOERROR without records, so the client takes the IPv4 sinkhole.
"""
import json, os, re, socket, socketserver, struct, sys, threading, time
from dnslib import DNSRecord, RR, QTYPE, RCODE, A, AAAA

PORT = int(sys.argv[1]); CTL = sys.argv[2]; LOG = sys.argv[3]
UP = (os.environ.get("YTDNS_UPSTREAM", "127.0.0.53"), 53)
SINK = {"rst": "203.0.113.1", "drop": "203.0.113.2", "unreach": "203.0.113.3"}
LK = threading.Lock()
LF = open(LOG, "a")
_ctl = {"m": 0, "c": {"mode": "pass", "names": []}}
DYN = {"arm": None, "names": []}


def ctl():
    try:
        m = os.stat(CTL).st_mtime_ns
        if m != _ctl["m"]:
            _ctl["c"] = json.load(open(CTL)); _ctl["m"] = m
    except Exception:
        pass
    return _ctl["c"]


def match(name, pats):
    """'*' = every name, '~pattern' = an exception (never answered by the mode)"""
    for p in pats:
        if p.startswith("~") and match(name, [p[1:]]):
            return None
    for p in pats:
        if p.startswith("~"):
            continue
        if p == "*":
            return p
        if p.startswith("*."):
            s = p[2:]
            if name == s or name.endswith("." + s):
                return p
        elif name == p:
            return p
    return None


def forward(data, tcp):
    try:
        if tcp:
            with socket.create_connection(UP, timeout=5) as s:
                s.sendall(struct.pack("!H", len(data)) + data)
                ln = struct.unpack("!H", s.recv(2))[0]; b = b""
                while len(b) < ln:
                    c = s.recv(ln - len(b))
                    if not c: break
                    b += c
                return b
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
        s.sendto(data, UP); b, _ = s.recvfrom(65535); s.close(); return b
    except Exception:
        return None


def handle(data, client, tcp):
    t = time.time()
    try:
        q = DNSRecord.parse(data)
    except Exception:
        return None
    qn = str(q.q.qname).rstrip(".").lower(); qt = QTYPE.get(q.q.qtype, str(q.q.qtype))
    c = ctl(); mode = c.get("mode", "pass"); hit = match(qn, c.get("names", [])) if mode != "pass" else None
    nm = c.get("names", [])
    fg = [x for x in nm if x.startswith("@firstgv")]
    if mode != "pass" and (fg or "@rhosts" in nm):
        # '@firstgvN': the first N media hosts (rrN---sn-....googlevideo.com) asked for after the driver armed it are blocked
        # from then on; '@rhosts': every fallback media host (rN---sn-..., one r)
        n = int(fg[0][8:] or 1) if fg else 0
        with LK:
            if DYN["arm"] != c.get("arm"):
                DYN["arm"] = c.get("arm"); DYN["names"] = []
            if len(DYN["names"]) < n and c.get("arm") and t >= c["arm"] and qn not in DYN["names"] \
                    and re.match(r"rr\d+---sn-[a-z0-9-]+\.googlevideo\.com$", qn):
                DYN["names"].append(qn)
                LF.write(json.dumps({"t": round(t, 3), "firstgv": qn, "arm": c.get("arm"), "tag": c.get("tag", "")}) + "\n")
            if qn in DYN["names"]:
                hit = "@firstgv"
        if "@rhosts" in nm and re.match(r"r\d+---sn-[a-z0-9-]+\.googlevideo\.com$", qn):
            hit = "@rhosts"
    act = "pass"; ans = []
    out = None
    if hit:
        act = mode
        r = q.reply(); r.header.ra = 1
        if mode == "nx":
            r.header.rcode = RCODE.NXDOMAIN
        elif mode == "nodata":
            pass
        elif mode == "zero":
            if q.q.qtype == QTYPE.A: r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=5))
            elif q.q.qtype == QTYPE.AAAA: r.add_answer(RR(q.q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=5))
        elif mode == "servfail":
            r.header.rcode = RCODE.SERVFAIL
        elif mode == "refused":
            r.header.rcode = RCODE.REFUSED
        elif mode == "timeout":
            r = None
        elif mode in SINK:
            if q.q.qtype == QTYPE.A: r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A(SINK[mode]), ttl=5))
        out = r.pack() if r is not None else None
    else:
        b = forward(data, tcp)
        if b:
            try:
                r = DNSRecord.parse(b)
                for x in r.rr + r.auth + r.ar:
                    if x.rtype != QTYPE.OPT and x.ttl > 10: x.ttl = 10
                ans = [f"{QTYPE.get(x.rtype, x.rtype)}:{x.rdata}" for x in r.rr][:8]
                act = "pass:" + RCODE.get(r.header.rcode, str(r.header.rcode))
                out = r.pack()
            except Exception:
                out = b; act = "pass:raw"
        else:
            act = "pass:upstream-fail"
    with LK:
        LF.write(json.dumps({"t": round(t, 3), "c": client, "tcp": tcp, "q": qn, "qt": qt, "act": act, "rule": hit,
                             "tag": c.get("tag", ""), "ans": ans}) + "\n"); LF.flush()
    return out


class U(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        out = handle(data, self.client_address[0], False)
        if out: sock.sendto(out, self.client_address)


class T(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while True:
                h = self.request.recv(2)
                if len(h) < 2: return
                ln = struct.unpack("!H", h)[0]; d = b""
                while len(d) < ln:
                    c = self.request.recv(ln - len(d))
                    if not c: return
                    d += c
                out = handle(d, self.client_address[0], True)
                if out is None: return
                self.request.sendall(struct.pack("!H", len(out)) + out)
        except Exception:
            return


class TU(socketserver.ThreadingMixIn, socketserver.UDPServer): allow_reuse_address = True; daemon_threads = True
class TT(socketserver.ThreadingMixIn, socketserver.TCPServer): allow_reuse_address = True; daemon_threads = True


if __name__ == "__main__":
    u = TU(("0.0.0.0", PORT), U); tt = TT(("0.0.0.0", PORT), T)
    threading.Thread(target=tt.serve_forever, daemon=True).start()
    print(f"ytdns on {PORT}, upstream {UP}", flush=True)
    u.serve_forever()

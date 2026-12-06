#!/usr/bin/env python3
"""v6srv: the runner side of ipv6.yml's Wi-Fi (scripts/v6net.sh), run as root after "v6net.sh up".

  DNS 5300 (port 53 of any server is sent here), UDP and TCP, IPv4 and IPv6. <kind><n>.v6t.test, also with a label in
      front: d17 = A 203.0.113.17 and AAAA 2001:db8:100::17, a17 = A only, q17 = AAAA only. Everything else is asked
      upstream for A; AAAA is empty, except in mode v6 where it is DNS64 (2001:db8:64:64::/96). <dir>/dns.jsonl has
      every query.
  TCP 8080 (and 20000-29999): HTTP. /blob?n=<bytes> a download, /crc?n= its crc32, POST an upload (answers size and
      crc32), else the peer's address.
  UDP 9090 (and 20000-29999): echo; "DL <count> <size>" answers with that many numbered datagrams."""
import ipaddress, json, os, socket, struct, sys, threading, time, urllib.parse, zlib

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
LOG = open(os.path.join(OUT, "dns.jsonl"), "a")
LK = threading.Lock()
BLOCK = os.urandom(1 << 20) * 16
V4, V6 = "192.168.77.1", "2001:db8:77::1"
N64 = int(ipaddress.ip_address("2001:db8:64:64::"))


def mode():
    try:
        return open("/run/v6net/mode").read().strip()
    except OSError:
        return ""


def note(**kw):
    with LK:
        LOG.write(json.dumps(dict(kw, t=round(time.time(), 3))) + "\n")
        LOG.flush()


def upstream(q):
    for srv in (("127.0.0.53", 53), ("8.8.8.8", 53), ("1.1.1.1", 53)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(2)
            s.sendto(q, srv)
            return s.recv(4096)
        except OSError:
            pass
        finally:
            s.close()
    return None


def addresses(reply):
    """A records of a DNS reply"""
    def skip(i):
        while reply[i]:
            if reply[i] & 0xC0:
                return i + 2
            i += reply[i] + 1
        return i + 1
    if not reply:
        return []
    out, (qd, an), i = [], struct.unpack("!HH", reply[4:8]), 12
    for _ in range(qd):
        i = skip(i) + 4
    for _ in range(an):
        i = skip(i)
        t, _, _, n = struct.unpack("!HHIH", reply[i:i + 10])
        if t == 1 and n == 4:
            out.append(socket.inet_ntoa(reply[i + 10:i + 14]))
        i += 10 + n
    return out


def nat64(v4):
    return str(ipaddress.ip_address(N64 | int(ipaddress.ip_address(v4))))


def answer(q, peer, proto):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace").lower())
        i += q[i] + 1
    name, qt, end = ".".join(labels), struct.unpack("!H", q[i + 1:i + 3])[0], i + 5
    note(q=name, qt=qt, peer=peer, proto=proto)

    def reply(recs, rc=0):
        o = q[:2] + struct.pack("!HHHHH", 0x8180 | rc, 1, len(recs), 0, 0) + q[12:end]
        for r in recs:
            b = ipaddress.ip_address(r).packed
            o += b"\xc0\x0c" + struct.pack("!HHIH", 1 if len(b) == 4 else 28, 1, 5, len(b)) + b
        return o

    if labels[-2:] == ["v6t", "test"]:
        kind, n = (labels[-3][0], labels[-3][1:]) if len(labels) > 2 else ("", "")
        n = int(n) % 250 if n.isdigit() else 0
        if qt == 1 and kind in ("d", "a"):
            return reply([f"203.0.113.{n}"])
        if qt == 28 and kind in ("d", "q"):
            return reply([f"2001:db8:100::{n:x}"])
        if qt == 28 and kind == "a" and mode() == "v6":
            return reply([nat64(f"203.0.113.{n}")])
        return reply([])
    if qt == 28:
        if mode() != "v6":
            return reply([])
        if name == "ipv4only.arpa":
            return reply([nat64("192.0.0.170"), nat64("192.0.0.171")])
        a = upstream(q[:2] + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + q[12:end - 4] + struct.pack("!HH", 1, 1))
        return reply([nat64(x) for x in addresses(a)])
    return upstream(q) or reply([], 2)


def guard(f, *a):
    try:
        f(*a)
    except Exception as ex:
        note(error=repr(ex)[:200])


def dns_udp(s):
    def one(d, p):
        s.sendto(answer(d, p[0], "udp"), p)
    while True:
        d, p = s.recvfrom(4096)
        threading.Thread(target=guard, args=(one, d, p), daemon=True).start()


def dns_tcp(c, p):
    with c:
        c.settimeout(10)
        n = struct.unpack("!H", c.recv(2, socket.MSG_WAITALL))[0]
        r = answer(c.recv(n, socket.MSG_WAITALL), p[0], "tcp")
        c.sendall(struct.pack("!H", len(r)) + r)


def crc_of(n):
    crc = 0
    while n > 0:
        k = min(n, len(BLOCK))
        crc = zlib.crc32(memoryview(BLOCK)[:k], crc)
        n -= k
    return crc


def http(c, p):
    with c:
        c.settimeout(30)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        head = b""
        while b"\r\n\r\n" not in head:
            d = c.recv(65536)
            if not d:
                return
            head += d
            if head.startswith(b"ECHO"):
                # A connection that stays open: everything comes back
                c.settimeout(120)
                while d:
                    c.sendall(d)
                    d = c.recv(65536)
                return
        head, _, body = head.partition(b"\r\n\r\n")
        line = head.split(b"\r\n")[0].decode("ascii", "replace").split()
        u = urllib.parse.urlparse(line[1])
        arg = urllib.parse.parse_qs(u.query)
        if u.path == "/blob":
            n = int(arg["n"][0])
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
            while n > 0:
                k = min(n, len(BLOCK))
                c.sendall(memoryview(BLOCK)[:k])
                n -= k
            return
        if u.path == "/crc":
            out = b"%08x" % crc_of(int(arg["n"][0]))
        elif line[0] == "POST":
            n = int([h for h in head.split(b"\r\n") if h.lower().startswith(b"content-length")][0].split(b":")[1])
            got, crc = len(body), zlib.crc32(body)
            while got < n:
                d = c.recv(1 << 20)
                if not d:
                    break
                got += len(d)
                crc = zlib.crc32(d, crc)
            out = b"%d %08x" % (got, crc)
        else:
            out = f"hello {p[0]}".encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(out), out))


def serve(fam, addr, port, f):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port))
    s.listen(256)
    while True:
        c, p = s.accept()
        threading.Thread(target=guard, args=(f, c, p), daemon=True).start()


def echo(s):
    def dl(p, n, size):
        for i in range(n):
            s.sendto(struct.pack("!I", i) + b"x" * (size - 4), p)
            if i % 10 == 9:
                time.sleep(0.004)
    while True:
        d, p = s.recvfrom(65535)
        if d.startswith(b"DL "):
            n, size = d.split()[1:3]
            threading.Thread(target=guard, args=(dl, p, int(n), int(size)), daemon=True).start()
        else:
            try:
                s.sendto(d, p)
            except OSError as ex:
                note(error=repr(ex))


def udp(fam, addr, port):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((addr, port))
    return s


def discovery(group, port):
    """a LAN host that answers discovery: SSDP, mDNS (to the asker's own port), and a broadcast"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"tapcp")
    s.bind(("", port))
    if group:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(V4))
    while True:
        d, p = s.recvfrom(4096)
        note(discovery=port, peer=p[0], sport=p[1], text=d[:40].decode("latin1"))
        # From another port, as many devices do, and from the port asked
        o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        o.bind((V4, 0))
        o.sendto(b"OTHER " + d[:40], p)
        o.close()
        s.sendto(b"SAME " + d[:40], p)


for args in (("239.255.255.250", 1900), ("224.0.0.251", 5353), (None, 9999)):
    threading.Thread(target=guard, args=(discovery, *args), daemon=True).start()
for fam, addr, any_ in ((socket.AF_INET, V4, "0.0.0.0"), (socket.AF_INET6, V6, "::")):
    threading.Thread(target=dns_udp, args=(udp(fam, addr, 5300),), daemon=True).start()
    threading.Thread(target=echo, args=(udp(fam, addr, 9090),), daemon=True).start()
    threading.Thread(target=serve, args=(fam, any_, 5300, dns_tcp), daemon=True).start()
    threading.Thread(target=serve, args=(fam, any_, 8080, http), daemon=True).start()
print("v6srv up", flush=True)
threading.Event().wait()

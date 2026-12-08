#!/usr/bin/env python3
"""Packet generator for the nflog Go-vs-C differential test (run inside a netns as root).

usage: gen.py SEED COUNT [--pace N] [--dump FILE] [--net host|android]
Sends (or, with --dump, writes as [family u8][length u16 BE][bytes] records for replay.c) COUNT crafted IPv4/IPv6 packets through raw sockets (IP_HDRINCL / IPV6_HDRINCL), so they go
through the OUTPUT hook and both NFLOG groups. Packets are random but shaped: valid headers most of the
time, then broken fields, odd protocols, options, fragments, DNS payloads from ports 5354/5400 etc.
"""
import os, random, socket, struct, sys, time

def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


seed = int(sys.argv[1]); count = int(sys.argv[2])
pace = int(arg("--pace", 40))
DUMP = open(arg("--dump", ""), "wb") if "--dump" in sys.argv else None
NET = arg("--net", "host")
R = random.Random(seed)

if DUMP is None:
    s4 = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s4.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    IP_NODEFRAG = 22
    try:
        s4.setsockopt(socket.IPPROTO_IP, IP_NODEFRAG, 1)
    except OSError:
        pass
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        s6.setsockopt(socket.IPPROTO_IPV6, 36, 1)  # IPV6_HDRINCL
    except OSError:
        pass

N4 = "10.9.0." if NET == "host" else "198.51.100."
N6 = "2001:db8::" if NET == "host" else "2001:db8:9::"
V4SRC = [N4 + "1", "127.0.0.1", N4 + "9", "0.0.0.0", N4 + "1"]
V4DST = [N4 + "5", N4 + "7", "127.0.0.1", "8.8.8.8", N4 + "1", "224.0.0.22", "255.255.255.255"]
V6SRC = [N6 + "1", N6 + "1", "::1", "fe80::1", "::ffff:" + N4 + "1", "::ffff:127.0.0.1", "::", "2001:db8:0:0:1::1"]
V6DST = [N6 + "5", N6 + "7", "2001:db8:0:1:0:0:0:5", "ff02::16", N6 + "1", "2001::", "1:0:0:2:0:0:0:3"]
PORTS = [53, 443, 80, 5354, 5400, 123, 67, 68, 546, 547, 623, 1812, 2152, 3784, 4789, 5060, 6081, 6343,
         502, 636, 989, 990, 992, 993, 994, 995, 5061, 8080, 0, 65535, 40000, 12345]


def rb(n):
    return bytes(R.getrandbits(8) for _ in range(n))


def port():
    return R.choice(PORTS) if R.random() < 0.6 else R.randrange(65536)


def name(labels=None):
    out = b""
    for _ in range(labels if labels is not None else R.randrange(0, 4)):
        lab = R.choice([b"www", b"example", b"com", b"a" * R.randrange(1, 70), rb(R.randrange(0, 6)), b"x y", b"n\nl"])
        out += bytes([len(lab) & 0xff]) + lab
    return out + b"\x00"


def ptr(off):
    return struct.pack(">H", 0xC000 | off)


def rr(rtype=None):
    t = rtype if rtype is not None else R.choice([1, 28, 5, 16, 13, 12, 2, 6, 15, 33, 41, 256, 99, 1, 1, 28])
    nm = R.choice([ptr(12), name(), b"\x00", ptr(R.randrange(0, 80))])
    if t == 1:
        data = R.choice([rb(4), rb(4), rb(0), rb(5), rb(16)])
    elif t == 28:
        data = R.choice([rb(16), bytes(10) + b"\xff\xff" + rb(4), bytes(16), rb(4), rb(3)])
    elif t == 5:
        data = R.choice([name(), ptr(12), rb(R.randrange(0, 5))])
    elif t in (16, 13):
        data = R.choice([b"\x05hello\x03abc", rb(R.randrange(0, 8)), b"\x09short"])
    elif t in (12, 2):
        data = R.choice([name(), ptr(12)])
    elif t == 6:
        data = name() + name() + rb(R.choice([20, 19, 0]))
    elif t == 15:
        data = R.choice([b"\x00\x0a" + name(), b"\x00"])
    elif t == 33:
        data = R.choice([b"\x00\x01\x00\x02\x01\xbb" + name(), b"\x00\x01"])
    elif t == 41:
        data = R.choice([b"", b"\x00\x0a\x00\x02ab", b"\x00\x0a\x00\x09ab", b"\x00\x01", rb(R.randrange(0, 9))])
    elif t == 256:
        data = R.choice([b"\x00\x01\x00\x02http://x", b"\x00"])
    else:
        data = rb(R.randrange(0, 6))
    ttl = R.choice([0, 300, 0x01800000, R.getrandbits(32)])
    dlen = len(data) if R.random() < 0.9 else R.randrange(0, 40)
    return nm + struct.pack(">HHIH", t, 1, ttl, dlen) + data


def dns():
    k = R.random()
    if k < 0.1:
        return rb(R.randrange(0, 40))
    qd = R.choice([1, 1, 0, 2])
    an = R.choice([0, 1, 2, 3, 1, 1])
    ns = R.choice([0, 0, 1])
    ar = R.choice([0, 0, 1])
    flags = R.getrandbits(16)
    body = b""
    for _ in range(qd):
        body += R.choice([name(), ptr(12), name(0)]) + b"\x00\x01\x00\x01"
    for _ in range(an):
        body += rr()
    for _ in range(ns):
        body += rr()
    for _ in range(ar):
        body += rr(R.choice([41, 41, 1]))
    if R.random() < 0.15:  # wrong counts
        an = R.randrange(0, 5); qd = R.randrange(0, 3)
    if R.random() < 0.1:  # compression loop / deep pointers
        body = ptr(12) + b"\x00\x01\x00\x01"
        qd = 1
    msg = struct.pack(">HHHHHH", R.getrandbits(16), flags, qd, an, ns, ar) + body
    if R.random() < 0.1:
        msg = msg[:R.randrange(0, len(msg) + 1)]
    return msg


def l4(proto, v6):
    """transport header + payload for proto"""
    if proto == 6:
        doff = R.choice([5, 5, 5, 6, 8, 15, 4, 0, 7])
        opts = b""
        olen = max(0, doff * 4 - 20)
        while len(opts) < olen:
            o = R.choice([b"\x01", b"\x00", b"\x02\x04\x05\xb4", b"\x08\x0a" + rb(8), b"\x03", b"\x05\x01", b"\x09\x20" + rb(3)])
            opts += o
        opts = opts[:olen] if R.random() < 0.8 else opts
        sp, dp = port(), port()
        payload = dns() if R.random() < 0.3 else rb(R.choice([0, 0, 1, 10, 100, 1200]))
        hdr = struct.pack(">HHIIBBHHH", sp, dp, R.getrandbits(32), R.getrandbits(32), doff << 4,
                          R.getrandbits(8), 65535, 0, 0)
        return hdr + opts + payload
    if proto == 17:
        sp, dp = port(), port()
        if R.random() < 0.3:
            sp = R.choice([5354, 5400])
        payload = dns() if R.random() < 0.5 else rb(R.choice([0, 1, 10, 100, 1200, 3000]))
        ulen = 8 + len(payload)
        ulen = R.choice([ulen, ulen, ulen, 0, R.randrange(0, 8), R.randrange(8, 2000), max(8, ulen - 5)])
        return struct.pack(">HHHH", sp, dp, ulen & 0xffff, 0) + payload
    if proto in (1, 58):
        t = R.choice([0, 3, 8, 11, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 143, 1, 2, 4, R.randrange(256)])
        return bytes([t, R.randrange(4)]) + b"\x00\x00" + rb(R.choice([0, 2, 4, 20, 60, 1300]))
    if proto == 2:
        t = R.choice([0x11, 0x22, 0x16, 0x17, 0x12, R.randrange(256)])
        return bytes([t]) + rb(R.choice([0, 3, 7, 11, 20, 40]))
    if proto == 59:
        return rb(R.choice([0, 5, 50]))
    return rb(R.choice([0, 1, 8, 40, 200]))


def ipv4():
    proto = R.choice([6, 17, 1, 2, 6, 17, 17, 4, 94, 41, 59, 58, 47, 0, 132, R.randrange(256)])
    if proto in (4, 94) and R.random() < 0.7:
        inner = ipv4_hdr(R.choice([6, 17, 1]), l4(R.choice([6, 17, 1]), False))
        body = inner
    elif proto == 41:
        body = ipv6_bytes()
    else:
        body = l4(proto, False)
    return ipv4_hdr(proto, body)


def ipv4_hdr(proto, body):
    ihl = R.choice([5] * 12 + [6, 7, 15, 4, 3, 0])
    opts = b""
    olen = max(0, ihl * 4 - 20)
    while len(opts) < olen:
        opts += R.choice([b"\x01", b"\x00", b"\x94\x04\x00\x00", b"\x07\x07\x04" + rb(4), b"\x83\x02", b"\x44\x01",
                          b"\x07\x30" + rb(4), b"\x05"])
    opts = opts[:olen]
    flags = R.choice([0, 0, 0, 2, 2, 1, 1, 3, 4])
    fo = R.choice([0] * 8 + [1, 2, 100, 185, 8183, 8190, R.randrange(8192)])
    if flags & 1 or fo:
        body = body[:R.choice([8, 16, 64, 1000, len(body)])]
    total = 20 + len(opts) + len(body)
    hdr = struct.pack(">BBHHHBBH4s4s", (4 << 4) | ihl, 0, total & 0xffff, R.choice([0, 1, 7, 4242, R.getrandbits(16)]),
                      (flags << 13) | fo, 64, proto, 0, socket.inet_aton(R.choice(V4SRC)), socket.inet_aton(R.choice(V4DST)))
    return hdr + opts + body


def ipv6_bytes(dst=None):
    nh = R.choice([6, 17, 58, 6, 17, 58, 0, 0, 2, 44, 43, 60, 59, 1, 41, 4, R.randrange(256)])
    body = l4(nh if nh not in (0, 44, 43, 60) else R.choice([6, 17, 58]), True)
    if nh == 0:  # hop-by-hop
        inner = R.choice([6, 17, 58, 58, 0, 44, 59])
        hl = R.choice([0, 0, 1, 2, 255])
        optbytes = b""
        want = hl * 8 + 6
        while len(optbytes) < want:
            optbytes += R.choice([b"\x00", b"\x01\x00", b"\x01\x02\x00\x00", b"\x05\x02\x00\x00", b"\xc2\x04" + struct.pack(">I", R.choice([70000, 100, 1 << 20])),
                                  b"\xc2\x02\x00\x00", b"\x01\x10" + rb(16)])
        optbytes = optbytes[:want] if R.random() < 0.85 else optbytes[:R.randrange(0, want + 1)]
        body = bytes([inner, hl]) + optbytes + l4(inner if inner in (6, 17, 58) else 17, True)
    elif nh in (44, 43, 60):
        body = bytes([R.choice([6, 17, 58]), 0]) + rb(6) + body
    plen = len(body)
    plen = R.choice([plen] * 8 + [0, plen - 3, plen + 20, R.randrange(65536)])
    src = socket.inet_pton(socket.AF_INET6, R.choice(V6SRC))
    dst = socket.inet_pton(socket.AF_INET6, dst or R.choice(V6DST))
    return struct.pack(">IHBB16s16s", (6 << 28) | R.getrandbits(20), plen & 0xffff, nh, 64, src, dst) + body


def send6(pkt):
    if DUMP:
        DUMP.write(struct.pack(">BH", 6, len(pkt)) + pkt); return
    dst = socket.inet_ntop(socket.AF_INET6, pkt[24:40])
    s6.sendto(pkt, (dst, 0))


def good_dns():
    q = name(R.choice([2, 3]))
    body = q + b"\x00\x01\x00\x01"
    an = R.randrange(0, 5)
    for _ in range(an):
        t = R.choice([1, 28, 5, 16, 13, 12, 1, 28])
        if t == 1: d = rb(4)
        elif t == 28: d = R.choice([rb(16), bytes(10) + b"\xff\xff" + rb(4), bytes(15) + b"\x01", b"\x20\x01\x0d\xb8" + bytes(12)])
        elif t == 5: d = name(2)
        elif t in (16, 13): d = b"\x05hello\x02hi"
        else: d = ptr(12)
        body += R.choice([ptr(12), name(2)]) + struct.pack(">HHIH", t, 1, 60, len(d)) + d
    ar = R.choice([0, 1])
    if ar:
        body += b"\x00" + struct.pack(">HHIH", 41, 4096, R.choice([0, 0x01000000, 0x0f000000]), 0)
    return struct.pack(">HHHHHH", R.getrandbits(16), 0x8180 | R.randrange(16), 1, an, 0, ar) + body


def clean4(proto=None, payload=None, src=None, dst=None, sp=None, dp=None, ident=None, ff=0):
    proto = proto or R.choice([6, 17, 17, 1])
    if payload is None:
        if proto == 17 and R.random() < 0.5:
            payload = good_dns(); sp = sp or R.choice([5354, 5400])
        else:
            payload = rb(R.choice([0, 20, 200, 1400]))
    if proto == 6:
        body = struct.pack(">HHIIBBHHH", sp if sp is not None else port(), dp if dp is not None else port(), 1, 0, 5 << 4, 2, 65535, 0, 0) + payload
    elif proto == 17:
        body = struct.pack(">HHHH", sp if sp is not None else port(), dp if dp is not None else port(), 8 + len(payload), 0) + payload
    elif proto == 1:
        body = b"\x08\x00\x00\x00" + rb(4) + payload
    else:
        body = payload
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident if ident is not None else R.getrandbits(16), ff, 64, proto, 0,
                       socket.inet_aton(src or R.choice(V4SRC[:3])), socket.inet_aton(dst or R.choice(V4DST[:2]))) + body


def clean6(nh=None, sp=None):
    nh = nh or R.choice([6, 17, 58])
    if nh == 17:
        pl = good_dns() if R.random() < 0.5 else rb(R.choice([0, 30, 1300]))
        body = struct.pack(">HHHH", sp or R.choice([5354, 5400, port()]), port(), 8 + len(pl), 0) + pl
    elif nh == 6:
        body = struct.pack(">HHIIBBHHH", port(), port(), 1, 0, 5 << 4, 2, 65535, 0, 0) + rb(R.choice([0, 10]))
    else:
        body = bytes([R.choice([128, 1, 3, 135])]) + b"\x00\x00\x00" + rb(R.choice([4, 40]))
    src = socket.inet_pton(socket.AF_INET6, R.choice(V6SRC[:2] + V6SRC[4:5]))
    dst = socket.inet_pton(socket.AF_INET6, R.choice(V6DST[:3]))
    return struct.pack(">IHBB16s16s", 6 << 28, len(body), nh, 64, src, dst) + body


def send4(p):
    if DUMP:
        DUMP.write(struct.pack(">BH", 4, len(p)) + p); return
    s4.sendto(p, (socket.inet_ntoa(p[16:20]), 0))


def frags():
    """fragment sequences of one datagram: in order, reverse, duplicate, overlapping, list overflow"""
    ident = R.getrandbits(16)
    full = clean4(17, rb(R.choice([40, 100, 600])), ident=ident)[20:]
    cut = (len(full) // 2) // 8 * 8 or 8
    a = (0x2000, full[:cut]); b = (cut // 8, full[cut:])
    seq = R.choice([[a, b], [b, a], [a, a, b], [a, b, b], [b, b, a], [a], [b]])
    if R.random() < 0.1:
        seq = [(8183, rb(80))] * 50
    for ff, part in seq:
        p = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(part), ident, ff, 64, 17, 0,
                        socket.inet_aton(N4 + "1"), socket.inet_aton(N4 + "7")) + part
        send4(p)


sent = errs = 0
for i in range(count):
    try:
        k = R.random()
        if k < 0.25:
            send4(ipv4())
        elif k < 0.45:
            send6(ipv6_bytes())
        elif k < 0.65:
            send4(clean4())
        elif k < 0.80:
            send6(clean6())
        elif k < 0.85:
            frags()
        else:
            p = clean4() if R.random() < 0.5 else None
            for _ in range(R.randrange(1, 4)):  # repeats: the helper prints a flow once
                if p: send4(p)
                else: send6(clean6())
        sent += 1
    except OSError:
        errs += 1
    if (i + 1) % pace == 0 and not DUMP:
        time.sleep(0.005)
print(f"gen seed={seed} sent={sent} errors={errs}", file=sys.stderr)

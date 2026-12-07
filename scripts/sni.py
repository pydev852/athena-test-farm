#!/usr/bin/env python3
"""sni.py <pcap>: TLS SNI names (TCP ClientHello) and DNS query names in a classic libpcap file, with first-seen times.
No dependencies. Prints 'epoch kind name dst' lines, one per first sighting."""
import struct, sys, socket

def sni_from_hello(p):
    try:
        if len(p) < 6 or p[0] != 0x16 or p[5] != 1: return None
        i = 5 + 4 + 2 + 32
        i += 1 + p[i]
        i += 2 + struct.unpack(">H", p[i:i+2])[0]
        i += 1 + p[i]
        end = i + 2 + struct.unpack(">H", p[i:i+2])[0]; i += 2
        while i + 4 <= end:
            t, l = struct.unpack(">HH", p[i:i+4]); i += 4
            if t == 0: return p[i+5:i+5+struct.unpack(">H", p[i+3:i+5])[0]].decode(errors="replace")
            i += l
    except Exception: return None

def dns_qname(p):
    try:
        i, labels = 12, []
        while p[i]:
            labels.append(p[i+1:i+1+p[i]].decode(errors="replace")); i += 1 + p[i]
        return ".".join(labels)
    except Exception: return None

def main(fn):
    d = open(fn, "rb").read()
    magic = struct.unpack("<I", d[:4])[0]
    e = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
    link = struct.unpack(e + "I", d[20:24])[0]
    off, seen = 24, set()
    while off + 16 <= len(d):
        ts, us, incl, _ = struct.unpack(e + "IIII", d[off:off+16]); off += 16
        pkt = d[off:off+incl]; off += incl
        if link == 1: pkt = pkt[14:] if len(pkt) > 14 and pkt[12:14] == b"\x08\x00" else (pkt[14:] if pkt[12:14] == b"\x86\xdd" else b"")
        if not pkt: continue
        v = pkt[0] >> 4
        if v == 4:
            ihl = (pkt[0] & 15) * 4; proto = pkt[9]; dst = socket.inet_ntoa(pkt[16:20]); l4 = pkt[ihl:]
        elif v == 6:
            proto = pkt[6]; dst = socket.inet_ntop(socket.AF_INET6, pkt[24:40]); l4 = pkt[40:]
        else: continue
        name = kind = None
        if proto == 6 and len(l4) >= 20:
            dport = struct.unpack(">H", l4[2:4])[0]; pay = l4[(l4[12] >> 4) * 4:]
            if pay[:1] == b"\x16": name, kind = sni_from_hello(pay), "sni"
            elif pay[:4] in (b"GET ", b"POST", b"HEAD"):
                for line in pay.split(b"\r\n"):
                    if line.lower().startswith(b"host:"): name, kind = line[5:].strip().decode(errors="replace"), "http"
        elif proto == 17 and len(l4) >= 8 and struct.unpack(">H", l4[2:4])[0] == 53:
            name, kind = dns_qname(l4[8:]), "dns"
        elif proto == 17 and len(l4) >= 8 and struct.unpack(">H", l4[2:4])[0] == 443:
            name, kind = "(quic)", "quic"
        if name and (kind, name, dst if kind == "quic" else "") not in seen:
            seen.add((kind, name, dst if kind == "quic" else ""))
            print(ts, kind, name, dst)

main(sys.argv[1])

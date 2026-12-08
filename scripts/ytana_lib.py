"""Offline analysis of a ytads mitm job directory: label googlevideo media requests as ad or content from the UMP
MEDIA_HEADER video id (SABR responses) and print what a VPN observer could see of each (SNI, server address, connection
age and reuse, request and response sizes, timing). Usage: python3 ytana.py <job out dir> [--rows]"""
import gzip, json, os, re, sys, collections, statistics



def uvar(b, i):
    """UMP varint: length from the leading bits of the first byte"""
    x = b[i]
    if x < 0x80:
        return x, i + 1
    if x < 0xC0:
        return (x & 0x3F) + 64 * b[i + 1], i + 2
    if x < 0xE0:
        return (x & 0x1F) + 32 * (b[i + 1] + 256 * b[i + 2]), i + 3
    if x < 0xF0:
        return (x & 0x0F) + 16 * (b[i + 1] + 256 * (b[i + 2] + 256 * b[i + 3])), i + 4
    return int.from_bytes(b[i + 1:i + 5], "little"), i + 5


def ump(b):
    i, parts = 0, []
    try:
        while i < len(b):
            t, i = uvar(b, i)
            n, i = uvar(b, i)
            parts.append((t, b[i:i + n], n))
            i += n
    except IndexError:
        pass
    return parts


def pvar(b, i):
    r = s = 0
    while True:
        x = b[i]; i += 1
        r |= (x & 0x7F) << s; s += 7
        if x < 0x80:
            return r, i


def pb(b):
    """flat protobuf decode: {field: [values]} (bytes for length-delimited)"""
    out, i = collections.defaultdict(list), 0
    try:
        while i < len(b):
            k, i = pvar(b, i)
            f, w = k >> 3, k & 7
            if w == 0:
                v, i = pvar(b, i)
            elif w == 2:
                n, i = pvar(b, i); v = b[i:i + n]; i += n
            elif w == 1:
                v = b[i:i + 8]; i += 8
            elif w == 5:
                v = b[i:i + 4]; i += 4
            else:
                break
            out[f].append(v)
    except IndexError:
        pass
    return out


def media_headers(head):
    r = []
    for t, p, n in ump(head):
        if t == 20:
            f = pb(p)
            vid = f.get(2, [b""])[0]
            r.append({"vid": vid.decode(errors="replace") if isinstance(vid, bytes) else "", "itag": f.get(3, [None])[0],
                      "clen": f.get(14, [None])[0], "start_ms": f.get(11, [None])[0], "dur_ms": f.get(12, [None])[0],
                      "init": f.get(8, [0])[0], "seq": f.get(9, [None])[0]})
    return r


def ump_types(head):
    return [t for t, p, n in ump(head)]



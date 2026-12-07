"""Pure-Python flows of a pcap (Ethernet, IPv4/IPv6, TCP/UDP): per flow the TLS server name (TCP ClientHello) or the
QUIC server name (v1 Initial packets decrypted with the public initial keys), start, bytes each way and timestamps of
received payload. This is what a VPN app like Athena sees without decryption. Needs 'cryptography'.
Library use: flows(path) -> list of dict. CLI: python3 pcapflows.py <pcap[.gz]> prints a summary."""
import gzip, hashlib, hmac, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GUEST = ("10.0.2.", "192.168.232.", "fec0:", "fe80:")
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_label(secret, label, length):
    full = b"tls13 " + label
    info = struct.pack(">HB", length, len(full)) + full + b"\x00"
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:length]


def qvarint(b, i):
    x = b[i]; n = 1 << (x >> 6); v = x & 0x3F
    for k in range(1, n):
        v = (v << 8) | b[i + k]
    return v, i + n


def quic_initial_crypto(pkt):
    """CRYPTO frames [(offset, data)] of a client QUIC v1 Initial packet (first packet of a datagram), or None"""
    try:
        if pkt[0] & 0xC0 != 0xC0 or (pkt[0] >> 4) & 3 != 0:
            return None
        ver = pkt[1:5]
        if ver != b"\x00\x00\x00\x01":
            return None
        i = 5
        dcil = pkt[i]; dcid = pkt[i + 1:i + 1 + dcil]; i += 1 + dcil
        scil = pkt[i]; i += 1 + scil
        tl, i = qvarint(pkt, i); i += tl
        ln, i = qvarint(pkt, i)
        pn_off = i
        sec = hkdf_label(hkdf_extract(QUIC_V1_SALT, dcid), b"client in", 32)
        key, iv, hp = hkdf_label(sec, b"quic key", 16), hkdf_label(sec, b"quic iv", 12), hkdf_label(sec, b"quic hp", 16)
        sample = pkt[pn_off + 4:pn_off + 20]
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(sample) + enc.finalize()
        first = pkt[0] ^ (mask[0] & 0x0F)
        pnl = (first & 3) + 1
        pnb = bytes(pkt[pn_off + k] ^ mask[1 + k] for k in range(pnl))
        pn = int.from_bytes(pnb, "big")
        hdr = bytes([first]) + pkt[1:pn_off] + pnb
        nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
        pl = AESGCM(key).decrypt(nonce, bytes(pkt[pn_off + pnl:pn_off + ln]), hdr)
        out, j = [], 0
        while j < len(pl):
            ft = pl[j]
            if ft == 0x00 or ft == 0x01:
                j += 1
            elif ft == 0x06:
                off, j = qvarint(pl, j + 1); n, j = qvarint(pl, j)
                out.append((off, pl[j:j + n])); j += n
            elif ft in (0x02, 0x03):
                _, j = qvarint(pl, j + 1); _, j = qvarint(pl, j); rc, j = qvarint(pl, j); _, j = qvarint(pl, j)
                for _ in range(rc):
                    _, j = qvarint(pl, j); _, j = qvarint(pl, j)
                if ft == 0x03:
                    for _ in range(3):
                        _, j = qvarint(pl, j)
            elif ft == 0x1C:
                _, j = qvarint(pl, j + 1); _, j = qvarint(pl, j); n, j = qvarint(pl, j); j += n
            else:
                break
        return out
    except Exception:  # noqa
        return None


def hello_sni(b):
    """server name of a TLS handshake ClientHello message (no record header); None if incomplete/none"""
    try:
        if b[0] != 1:
            return None
        n = int.from_bytes(b[1:4], "big")
        if len(b) < 4 + n:
            return None
        i = 4 + 2 + 32
        i += 1 + b[i]
        i += 2 + int.from_bytes(b[i:i + 2], "big")
        i += 1 + b[i]
        end = i + 2 + int.from_bytes(b[i:i + 2], "big"); i += 2
        while i + 4 <= end:
            t = int.from_bytes(b[i:i + 2], "big"); l = int.from_bytes(b[i + 2:i + 4], "big")
            if t == 0:
                return b[i + 9:i + 9 + int.from_bytes(b[i + 7:i + 9], "big")].decode(errors="replace")
            i += 4 + l
        return ""
    except Exception:  # noqa
        return None


def tls_records_hello(stream):
    """concatenated handshake bytes of TLS records at the start of a TCP stream"""
    hs, i = b"", 0
    while i + 5 <= len(stream) and stream[i] == 0x16:
        l = int.from_bytes(stream[i + 3:i + 5], "big")
        hs += stream[i + 5:i + 5 + l]
        i += 5 + l
    return hs


def ip_str(b):
    if len(b) == 4:
        return ".".join(str(x) for x in b)
    return ":".join(f"{int.from_bytes(b[i:i + 2], 'big'):x}" for i in range(0, 16, 2))


def packets(path):
    f = gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")
    gh = f.read(24)
    le = gh[:4] == b"\xd4\xc3\xb2\xa1"
    E = "<" if le else ">"
    link = struct.unpack(E + "I", gh[20:24])[0]
    while True:
        h = f.read(16)
        if len(h) < 16:
            break
        ts, tu, cl, ol = struct.unpack(E + "IIII", h)
        d = f.read(cl)
        yield ts + tu / 1e6, link, d


def flows(path):
    fl = {}
    dns = {}
    for t, link, d in packets(path):
        if link == 1:
            et = int.from_bytes(d[12:14], "big"); p = d[14:]
        elif link == 101:
            et = 0x800 if d[0] >> 4 == 4 else 0x86DD; p = d
        else:
            continue
        if et == 0x800:
            ihl = (p[0] & 15) * 4; proto = p[9]; src, dst = ip_str(p[12:16]), ip_str(p[16:20])
            tot = int.from_bytes(p[2:4], "big"); l4 = p[ihl:tot]
            if int.from_bytes(p[6:8], "big") & 0x1FFF:
                continue
        elif et == 0x86DD:
            proto = p[6]; src, dst = ip_str(p[8:24]), ip_str(p[24:40]); l4 = p[40:40 + int.from_bytes(p[4:6], "big")]
        else:
            continue
        if proto == 6:
            sp, dp = int.from_bytes(l4[0:2], "big"), int.from_bytes(l4[2:4], "big")
            off = (l4[12] >> 4) * 4; flags = l4[13]; pay = l4[off:]
            seq = int.from_bytes(l4[4:8], "big")
        elif proto == 17:
            sp, dp = int.from_bytes(l4[0:2], "big"), int.from_bytes(l4[2:4], "big"); pay = l4[8:]; flags = 0; seq = 0
        else:
            continue
        if proto == 17 and 53 in (sp, dp) and sp == 53:
            parse_dns(pay, dns)
            continue
        up = src.startswith(GUEST)
        key = ("tcp" if proto == 6 else "udp", sp if up else dp, dst if up else src, dp if up else sp)
        x = fl.get(key)
        if x is None:
            if proto == 6 and not (flags & 2 and up):
                pass  # mid-stream start: still record
            x = fl[key] = {"proto": key[0], "cport": key[1], "srv": key[2], "port": key[3], "t0": t, "t1": t, "up": 0, "down": 0,
                           "pk_up": 0, "pk_down": 0, "sni": None, "quic": False, "rst": 0, "fin": 0, "syn": bool(flags & 2),
                           "_up": {}, "_crypto": {}, "rx": [], "tx": []}
        x["t1"] = t
        if proto == 6:
            if flags & 4: x["rst"] += 1
            if flags & 1: x["fin"] += 1
        if up:
            x["up"] += len(pay); x["pk_up"] += 1
            if pay: x["tx"].append((t, len(pay)))
            if x["sni"] is None and pay:
                if proto == 6:
                    if "isn0" not in x:
                        x["isn0"] = seq
                    rel = (seq - x["isn0"]) & 0xFFFFFFFF
                    if rel < 16384:
                        x["_up"][rel] = pay
                        buf, pos = b"", 0
                        for k in sorted(x["_up"]):
                            if k > pos: break
                            buf += x["_up"][k][pos - k:]; pos = max(pos, k + len(x["_up"][k]))
                        hs = tls_records_hello(buf)
                        s = hello_sni(hs) if hs else ("" if buf and buf[0] != 0x16 else None)
                        if s is not None:
                            x["sni"] = s
                else:
                    fr = quic_initial_crypto(pay)
                    if fr:
                        x["quic"] = True
                        for o, dd in fr:
                            x["_crypto"][o] = dd
                        buf, pos = b"", 0
                        for k in sorted(x["_crypto"]):
                            if k > pos: break
                            buf += x["_crypto"][k][pos - k:]; pos = max(pos, k + len(x["_crypto"][k]))
                        s = hello_sni(buf)
                        if s is not None:
                            x["sni"] = s
                    elif pay[0] & 0x80 == 0 and x["pk_up"] > 3:
                        x["sni"] = x["sni"]  # short header: keep waiting is pointless
        else:
            x["down"] += len(pay); x["pk_down"] += 1
            if pay: x["rx"].append((t, len(pay)))
    out = []
    for x in fl.values():
        x.pop("_up", None); x.pop("_crypto", None)
        x["dns"] = dns.get(x["srv"], "")
        out.append(x)
    return out


def parse_dns(b, dns):
    try:
        qd, an = int.from_bytes(b[4:6], "big"), int.from_bytes(b[6:8], "big")
        i = 12

        def name(i):
            labels = []
            while True:
                l = b[i]
                if l == 0:
                    return ".".join(labels), i + 1
                if l & 0xC0 == 0xC0:
                    n, _ = name(int.from_bytes(b[i:i + 2], "big") & 0x3FFF)
                    labels.append(n); return ".".join(labels), i + 2
                labels.append(b[i + 1:i + 1 + l].decode(errors="replace")); i += 1 + l
        q = None
        for _ in range(qd):
            q, i = name(i); i += 4
        for _ in range(an):
            _, i = name(i)
            ty, _, _, rl = struct.unpack(">HHIH", b[i:i + 10]); i += 10
            if ty in (1, 28):
                dns[ip_str(b[i:i + rl])] = q
            i += rl
    except Exception:  # noqa
        pass


if __name__ == "__main__":
    import collections
    fs = flows(sys.argv[1])
    print(len(fs), "flows")
    c = collections.Counter((x["proto"], x["quic"], (x["sni"] or x["dns"] or "?").split(".", 1)[-1]) for x in fs)
    for k, n in c.most_common(30):
        print(n, k)

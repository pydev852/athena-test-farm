#!/usr/bin/env python3
"""Flows of the emulator's packet capture (-tcpdump): per TCP/UDP flow the server name (TLS or QUIC ClientHello, else the
last DNS answer for its address), start/end, bytes each way, resets and a 1 s timeline of bytes down.
usage: ytpcap.py <pcap> <out.json> [local addresses, comma separated]"""
import json, subprocess, sys

pcap, out = sys.argv[1:3]
LOCAL = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else set()
F = ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport",
     "udp.dstport", "frame.len", "tls.handshake.extensions_server_name", "tcp.flags.reset", "tcp.flags.syn",
     "dns.qry.name", "dns.a", "dns.aaaa", "dns.flags.response", "tcp.flags.fin"]
cmd = ["tshark", "-r", pcap, "-n", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=,"]
for f in F:
    cmd += ["-e", f]
p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace")
flows, dns, t0 = {}, {}, None
for line in p.stdout:
    v = line.rstrip("\n").split("\t")
    if len(v) < len(F):
        continue
    r = dict(zip(F, v))
    try:
        t = float(r["frame.time_epoch"]); n = int(r["frame.len"] or 0)
    except ValueError:
        continue
    t0 = t0 or t
    src = r["ip.src"] or r["ipv6.src"]; dst = r["ip.dst"] or r["ipv6.dst"]
    if r["dns.flags.response"] in ("1", "True") and r["dns.qry.name"]:
        for a in (r["dns.a"] + "," + r["dns.aaaa"]).split(","):
            if a:
                dns[a] = r["dns.qry.name"].split(",")[0]
    if r["tcp.srcport"]:
        proto, sp, dp = "tcp", r["tcp.srcport"], r["tcp.dstport"]
    elif r["udp.srcport"]:
        proto, sp, dp = "udp", r["udp.srcport"], r["udp.dstport"]
    else:
        continue
    if dp in ("53",) or sp in ("53",):
        continue
    up = src in LOCAL or src.startswith("10.0.2.") or src.startswith("fec0:")
    key = (proto, sp, dst, dp) if up else (proto, dp, src, sp)
    f = flows.get(key)
    if f is None:
        f = flows[key] = {"proto": proto, "cport": key[1], "server": key[2], "sport": key[3], "start": t, "end": t,
                          "up": 0, "down": 0, "pk_up": 0, "pk_down": 0, "rst_up": 0, "rst_down": 0, "fin": 0, "sni": "",
                          "tl": {}}
    f["end"] = t
    if r["tls.handshake.extensions_server_name"] and not f["sni"]:
        f["sni"] = r["tls.handshake.extensions_server_name"].split(",")[0]
    if up:
        f["up"] += n; f["pk_up"] += 1
        if r["tcp.flags.reset"] in ("1", "True"): f["rst_up"] += 1
    else:
        f["down"] += n; f["pk_down"] += 1
        if r["tcp.flags.reset"] in ("1", "True"): f["rst_down"] += 1
        s = str(int(t))
        f["tl"][s] = f["tl"].get(s, 0) + n
    if r["tcp.flags.fin"] in ("1", "True"):
        f["fin"] += 1
p.wait()
res = []
for f in flows.values():
    f["dns"] = dns.get(f["server"], "")
    f["name"] = f["sni"] or f["dns"]
    res.append(f)
res.sort(key=lambda f: f["start"])
json.dump({"t0": t0, "flows": res}, open(out, "w"))
print(f"{len(res)} flows, {sum(f['down'] for f in res) / 1e6:.1f} MB down")
by = {}
for f in res:
    k = (f["proto"], f["name"].split(".", 1)[-1] if "googlevideo" in f["name"] else f["name"])
    b = by.setdefault(k, [0, 0])
    b[0] += 1; b[1] += f["down"]
for k, b in sorted(by.items(), key=lambda x: -x[1][1])[:30]:
    print(f"{k[0]} {k[1]:50s} flows={b[0]:4d} down={b[1] / 1e6:8.2f} MB")

"""What a VPN sees: per-connection table from a ytads job's packets.tsv.gz (guest capture), per video, with the ad
intervals from the UI events (uievents.txt). Usage: python3 ytraw.py <job out dir> [--all]"""
import collections, gzip, os, re, sys

D = sys.argv[1]
ALL = "--all" in sys.argv
GUEST = re.compile(r"^(10\.0\.2\.|192\.168\.2|fec0:|fe80:)")

videos = []
for l in open(os.path.join(D, "timeline.txt")):
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+) start=(\d+) secs=(\d+) how=(\w+)", l)
    if m:
        videos.append({"t": float(m.group(1)), "i": int(m.group(2)), "vid": m.group(3), "start": int(m.group(4)), "how": m.group(6)})
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_END (\d+)", l)
    if m and videos:
        videos[-1]["t_end"] = float(m.group(1))

# ad marks from accessibility events
AD = re.compile(r"Skip ad|Skip Ad|Video will play after ad|\bAd \d|Ad ·|Sponsored|Visit advertiser|ad_progress|skip_ad|Ad will end|My Ad Center|\bAd\b \d+ of \d+|Ad\s*[0-9]:[0-9]", re.I)
admarks = []
p = os.path.join(D, "uievents.txt")
if os.path.exists(p):
    for l in open(p, errors="replace"):
        m = re.match(r"(\d+\.\d+) (.*)", l)
        if m and AD.search(m.group(2)):
            admarks.append((float(m.group(1)), AD.search(m.group(2)).group(0)))


def ad_spans(v):
    t0, t1 = v["t"], v.get("t_end", v["t"] + 200)
    ts = [t for t, _ in admarks if t0 <= t <= t1]
    spans = []
    for t in ts:
        if spans and t - spans[-1][1] < 8:
            spans[-1][1] = t
        else:
            spans.append([t, t])
    return [(a - t0, b - t0) for a, b in spans]


H = None
streams = {}
dns = collections.defaultdict(set)
for l in gzip.open(os.path.join(D, "packets.tsv.gz"), "rt", errors="replace"):
    c = l.rstrip("\n").split("\t")
    if H is None:
        H = {k: i for i, k in enumerate(c)}
        continue
    g = lambda k: c[H[k]] if H[k] < len(c) else ""
    t = float(g("frame.time_epoch") or 0)
    src = g("ip.src") or g("ipv6.src"); dst = g("ip.dst") or g("ipv6.dst")
    if g("dns.qry.name") and g("dns.a"):
        for a in g("dns.a").split(","):
            dns[a].add(g("dns.qry.name"))
    if g("tcp.stream"):
        k = ("tcp", g("tcp.stream")); sp, dp = g("tcp.srcport"), g("tcp.dstport"); ln = int(g("tcp.len") or 0)
    elif g("udp.stream"):
        k = ("udp", g("udp.stream")); sp, dp = g("udp.srcport"), g("udp.dstport"); ln = int(g("udp.length") or 0)
    else:
        continue
    up = bool(GUEST.match(src))
    srv, sport = (dst, dp) if up else (src, sp)
    s = streams.get(k)
    if s is None:
        s = streams[k] = {"k": k, "t0": t, "srv": srv, "port": sport, "sni": "", "up": 0, "down": 0, "pk_up": 0, "pk_down": 0,
                          "t_last": t, "quic": False, "first_up": [], "first_down": [], "down_ts": []}
    s["t_last"] = t
    if g("tls.handshake.extensions_server_name") and not s["sni"]:
        s["sni"] = g("tls.handshake.extensions_server_name").split(",")[0]
    if g("quic.header_form"):
        s["quic"] = True
    if up:
        s["up"] += ln; s["pk_up"] += 1
        if ln and len(s["first_up"]) < 8:
            s["first_up"].append(ln)
    else:
        s["down"] += ln; s["pk_down"] += 1
        if ln and len(s["first_down"]) < 8:
            s["first_down"].append(ln)
        s["down_ts"].append((t, ln))

for s in streams.values():
    if not s["sni"]:
        s["sni"] = "dns:" + ",".join(sorted(dns.get(s["srv"], [])))[:60]

print(f"{len(streams)} streams, {len(admarks)} ad UI marks")
for v in videos:
    t0, t1 = v["t"], v.get("t_end", v["t"] + 200)
    sp = ad_spans(v)
    print(f"\n=== video {v['i']} {v['vid']} start={v['start']} {v['how']} len={t1 - t0:.0f}s ad spans {[(round(a), round(b)) for a, b in sp]}")
    ss = sorted([s for s in streams.values() if t0 - 2 <= s["t0"] <= t1 and s["port"] in ("443", "80")
                 and (ALL or "googlevideo" in s["sni"] or "youtube" in s["sni"] or "doubleclick" in s["sni"] or "googlesyndication" in s["sni"]
                      or "googleads" in s["sni"] or "dns:" in s["sni"])], key=lambda s: s["t0"])
    for s in ss:
        # bytes received in each 5 s bucket of the video
        b = collections.Counter()
        for t, ln in s["down_ts"]:
            if t0 <= t <= t1:
                b[int((t - t0) // 5)] += ln
        prof = " ".join(f"{k * 5}:{b[k] // 1024}k" for k in sorted(b) if b[k] > 4096)
        print(f"  +{s['t0'] - t0:6.1f} {s['k'][0]}{'/q' if s['quic'] else ''} {s['sni'][:44]:44} {s['srv']:15} up={s['up']:7} down={s['down']:9} "
              f"dur={s['t_last'] - s['t0']:5.0f} fu={s['first_up'][:4]} | {prof[:160]}")

"""What a VPN sees: per-connection table from a ytads job's packets.tsv.gz (guest capture), per video, with the ad
intervals from the UI events (uievents.txt). Usage: python3 ytraw.py <job out dir> [--all]"""
import collections, os, re, sys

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


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcapflows
pc = os.path.join(D, "guest.pcap.gz") if os.path.exists(os.path.join(D, "guest.pcap.gz")) else os.path.join(D, "guest.pcap")
streams = {}
for x in pcapflows.flows(pc):
    s = {"k": (x["proto"], x["cport"]), "t0": x["t0"], "srv": x["srv"], "port": str(x["port"]), "sni": x["sni"] or "",
         "up": x["up"], "down": x["down"], "t_last": x["t1"], "quic": x["quic"], "first_up": [l for _, l in x["tx"][:8]],
         "down_ts": x["rx"], "rst": x["rst"]}
    if not s["sni"]:
        s["sni"] = "dns:" + (x["dns"] or "")
    streams[(x["proto"], x["cport"], x["srv"], x["port"])] = s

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

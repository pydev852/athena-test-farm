"""raw-mode ytads job (QUIC allowed, no decryption): per play, the googlevideo flows exactly as a VPN sees them (server
name, TCP/QUIC, open time, bytes down in time buckets), with the ad on screen from the UI dumps (adstate.jsonl).
Usage: python3 ytrawplays.py <job dir>"""
import collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcapflows

VAD = ("Visit advertiser", "Skip ad", "LIKE AD", "My Ad Center")
D = sys.argv[1]
plays = []
for l in open(os.path.join(D, "timeline.txt")):
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+)", l)
    if m:
        plays.append({"t": float(m.group(1)), "i": int(m.group(2))})
for k, p in enumerate(plays):
    p["t_end"] = plays[k + 1]["t"] if k + 1 < len(plays) else 1e12
st = [json.loads(l) for l in open(os.path.join(D, "adstate.jsonl"))]
fl = [x for x in pcapflows.flows(os.path.join(D, "guest.pcap.gz")) if (x["sni"] or "").endswith("googlevideo.com") and x["down"] > 0]
for p in plays:
    t0 = p["t"]
    s = [x for x in st if t0 <= x["t"] < p["t_end"]]
    ad = [x for x in s if any(w in x["ad"] for w in VAD) or (x["pos"] and x["pos"][1] != 213 and x["pos"][1] > 0)]
    ct = [x for x in s if x["pos"] and x["pos"][1] == 213 and x["pos"][0] >= 1 and not any(w in x["ad"] for w in VAD)]
    span = (ad[0]["t"] - t0, ad[-1]["t"] - t0) if ad else None
    lens = sorted({x["pos"][1] for x in ad if x["pos"]})
    print(f"\nplay {p['i']}: ad on screen {('%.0f-%.0f s' % span) if span else 'none'} lens {lens}; content from {('%.0f s' % (ct[0]['t'] - t0)) if ct else 'never'}")
    for x in sorted([x for x in fl if t0 - 1 <= x["t0"] < p["t_end"]], key=lambda x: x["t0"]):
        b = collections.Counter()
        for t, n in x["rx"]:
            if t < p["t_end"]:
                b[int((t - t0) // 5) * 5] += n
        prof = " ".join(f"{k}:{v // 1024}k" for k, v in sorted(b.items()) if v > 2048)
        print(f"  +{x['t0'] - t0:5.1f}s {'quic' if x['quic'] else 'tcp ':4} {x['sni']:36} down={x['down'] // 1024:6}k up={x['up'] // 1024:4}k | {prof[:150]}")

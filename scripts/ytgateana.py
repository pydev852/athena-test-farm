"""Per play of an athena-mode ytads job: gate decisions (AthenaYtGate in logcat), when the video ad and the content
started on screen (adstate.jsonl UI dumps). Usage: python3 ytgateana.py <job dir>..."""
import json, os, re, sys

VAD = ("Visit advertiser", "Skip ad", "LIKE AD", "My Ad Center")
for D in sys.argv[1:]:
    plays = []
    for l in open(os.path.join(D, "timeline.txt")):
        m = re.search(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+)", l)
        if m:
            plays.append({"t": float(m.group(1)), "i": int(m.group(2))})
    for k, p in enumerate(plays):
        p["t_end"] = plays[k + 1]["t"] if k + 1 < len(plays) else 1e12
    st = [json.loads(l) for l in open(os.path.join(D, "adstate.jsonl"))]
    gate = []
    for l in open(os.path.join(D, "logcat.txt"), errors="replace"):
        m = re.match(r"\s*(\d+\.\d+) .*AthenaYtGate: (REFUSE|allow) (\S+) uid=(-?\d+) (\w+) new=(\w+) tries=(\d+) age=(\d+)ms", l)
        if m:
            gate.append((float(m.group(1)), m.group(2), m.group(3), m.group(5), int(m.group(7)), int(m.group(8))))
    print(f"==== {os.path.basename(D)}")
    for p in plays:
        t0 = p["t"]
        s = [x for x in st if t0 <= x["t"] < p["t_end"]]
        ad = [x for x in s if any(w in x["ad"] for w in VAD) or (x["pos"] and x["pos"][1] != 213 and x["pos"][1] > 0)]
        ct = [x for x in s if x["pos"] and x["pos"][1] == 213 and x["pos"][0] >= 1 and not any(w in x["ad"] for w in VAD)]
        bot = any(x.get("bot") for x in s)
        g = [x for x in gate if t0 <= x[0] < p["t_end"]]
        hosts = {}
        for t, d, h, pr, tries, age in g:
            e = hosts.setdefault(h, {"first": t - t0, "refused": 0, "allowed_at": None, "proto": set()})
            e["proto"].add(pr)
            if d == "REFUSE":
                e["refused"] += 1
            elif e["allowed_at"] is None:
                e["allowed_at"] = round(t - t0, 1)
        lens = sorted({x["pos"][1] for x in ad if x["pos"]})
        print(f" play {p['i']}: ad on screen {'%.0f s' % (ad[0]['t'] - t0) if ad else 'none'} (ad lengths {lens}), "
              f"content from {'%.0f s' % (ct[0]['t'] - t0) if ct else 'never'}{' BOT' if bot else ''}")
        for h, e in hosts.items():
            print(f"     {h:36} first {e['first']:5.1f}s refused {e['refused']:3}x allowed at {e['allowed_at']} {sorted(e['proto'])}")

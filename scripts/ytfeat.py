"""Per-play on-wire features of labeled googlevideo media (mitm jobs of ytads / ytpre). For each play: the googlevideo
hosts in order of first use, their label (ad / content, from the UMP media header video id), connection open time,
first request and response sizes, and whether the hosts/connections were shared.
Usage: python3 ytfeat.py <job dir> [<job dir> ...]"""
import collections, gzip, json, os, re, statistics, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ytana_lib import media_headers  # noqa


def load(D):
    flows = [json.loads(l) for l in open(os.path.join(D, "mitm", "flows.jsonl"))]
    conns = [json.loads(l) for l in open(os.path.join(D, "mitm", "conns.jsonl"))] if os.path.exists(os.path.join(D, "mitm", "conns.jsonl")) else []
    cc_t = {c["cid"]: c["t"] for c in conns if c.get("ev") == "cc"}
    plays = []
    for l in open(os.path.join(D, "timeline.txt")):
        m = re.search(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+) start=(\d+)", l)
        if m:
            plays.append({"t": float(m.group(1)), "i": int(m.group(2)), "vid": m.group(3), "job": os.path.basename(D.rstrip("/"))})
        m = re.search(r"^(\d+\.\d+) \S+ VIDEO_END (\d+)", l)
        if m and plays:
            plays[-1]["t_end"] = float(m.group(1))
    for f in flows:
        f["ctime"] = cc_t.get(f["cid"]) or f.get("c_t0") or f["t_req"]
        if "ump" in f:
            f["vids"] = set(f["ump"].get("vids") or [])
        else:
            f["vids"] = set()
            if f.get("body"):
                p = os.path.join(D, "mitm", "bodies", f["body"] + ".head.gz")
                if os.path.exists(p):
                    f["vids"] = {m["vid"] for m in media_headers(gzip.open(p).read()) if m["vid"]}
    return flows, plays


rows = []
for D in sys.argv[1:]:
    flows, plays = load(D)
    for p in plays:
        t0, t1 = p["t"], p.get("t_end", p["t"] + 120)
        gv = sorted([f for f in flows if f.get("host", "").endswith("googlevideo.com") and f.get("path") == "/videoplayback"
                     and t0 - 1 <= f["t_req"] <= t1], key=lambda f: f["t_req"])
        if not gv:
            continue
        hosts = collections.OrderedDict()
        for f in gv:
            lab = "?" if not f["vids"] else ("content" if f["vids"] == {p["vid"]} else ("ad" if p["vid"] not in f["vids"] else "mix"))
            h = hosts.setdefault(f["host"], {"labels": collections.Counter(), "conns": collections.OrderedDict(), "first_req": f["t_req"] - t0,
                                             "first_req_len": f["req_len"], "first_resp_len": f.get("resp_len"), "reqs": 0, "bytes": 0,
                                             "ad_vids": set()})
            h["labels"][lab] += 1
            h["reqs"] += 1
            h["bytes"] += f.get("resp_len") or 0
            if lab == "ad":
                h["ad_vids"] |= f["vids"]
            h["conns"].setdefault(f["cid"], {"open": f["ctime"] - t0, "first_req_len": f["req_len"], "n": 0})
            h["conns"][f["cid"]]["n"] += 1
        p["hosts"] = hosts
        rows.append(p)
        print(f"\n{p['job']} play {p['i']} ({p['vid']})")
        for name, h in hosts.items():
            lab = "+".join(f"{k}:{v}" for k, v in h["labels"].items())
            cs = " ".join(f"[open {c['open']:.1f}s req0={c['first_req_len']} n={c['n']}]" for c in h["conns"].values())
            print(f"  {name:36} {lab:16} first_req {h['first_req']:6.1f}s req0={h['first_req_len']:5} resp0={h['first_resp_len']} "
                  f"reqs={h['reqs']} MB={h['bytes'] / 1e6:.2f} ads={sorted(h['ad_vids'])} conns: {cs}")

# ---- summary ----
print("\n==== summary over plays with an ad ====")
n = shared = adfirst = cluster_same = sep = 0
gap = []
ad_req0, ct_req0, ad_resp0, ct_resp0 = [], [], [], []
content_during_ad = 0
for p in rows:
    hs = p["hosts"]
    ad_h = [k for k, h in hs.items() if h["labels"].get("ad")]
    ct_h = [k for k, h in hs.items() if h["labels"].get("content")]
    if not ad_h:
        continue
    n += 1
    if set(ad_h) & set(ct_h):
        shared += 1
    else:
        sep += 1
    if list(hs)[0] in ad_h:
        adfirst += 1
    cl = lambda h: h.split("---", 1)[1]
    if ct_h and any(cl(a) == cl(c) for a in ad_h for c in ct_h):
        cluster_same += 1
    for a in ad_h:
        ad_req0.append(hs[a]["first_req_len"]); ad_resp0.append(hs[a]["first_resp_len"] or 0)
    for c in ct_h:
        ct_req0.append(hs[c]["first_req_len"]); ct_resp0.append(hs[c]["first_resp_len"] or 0)
    if ct_h and ad_h:
        last_ad_first = max(hs[a]["first_req"] for a in ad_h)
        first_ct = min(hs[c]["first_req"] for c in ct_h)
        gap.append(round(first_ct - min(hs[a]["first_req"] for a in ad_h), 1))
        if first_ct < last_ad_first:
            content_during_ad += 1
print(f"plays with ad media: {n}; ad and content on different hosts: {sep}; same host: {shared}; ad host is the first host: {adfirst}; "
      f"ad and content in the same sn- cluster: {cluster_same}; content started before the last ad host: {content_during_ad}")
print(f"content first request minus first ad request (s): {sorted(gap)}")
for name, v in (("ad first req len", ad_req0), ("content first req len", ct_req0), ("ad first resp", ad_resp0), ("content first resp", ct_resp0)):
    if v:
        print(f"{name}: n={len(v)} min={min(v)} median={statistics.median(v)} max={max(v)}")
noad = [p for p in rows if not any(h["labels"].get("ad") for h in p["hosts"].values())]
print(f"plays without ad media: {len(noad)}; their host count: {[len(p['hosts']) for p in noad]}")

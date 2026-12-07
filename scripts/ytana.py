"""Offline analysis of a ytads mitm job directory: label googlevideo media requests as ad or content from the UMP
MEDIA_HEADER video id (SABR responses) and print what a VPN observer could see of each (SNI, server address, connection
age and reuse, request and response sizes, timing). Usage: python3 ytana.py <job out dir> [--rows]"""
import gzip, json, os, re, sys, collections, statistics

D = sys.argv[1]
ROWS = "--rows" in sys.argv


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


# ---- load ----
flows = [json.loads(l) for l in open(os.path.join(D, "mitm", "flows.jsonl"))]
conns = [json.loads(l) for l in open(os.path.join(D, "mitm", "conns.jsonl"))]
cc_t = {c["cid"]: c["t"] for c in conns if c["ev"] == "cc"}
sc = {c["cid"]: c for c in conns if c["ev"] == "sc"}
videos = []
for l in open(os.path.join(D, "timeline.txt")):
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+) start=(\d+) secs=(\d+) how=(\w+)", l)
    if m:
        videos.append({"t": float(m.group(1)), "i": int(m.group(2)), "vid": m.group(3), "start": int(m.group(4)), "how": m.group(6)})
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_END (\d+)", l)
    if m and videos:
        videos[-1]["t_end"] = float(m.group(1))


def video_at(t):
    v = None
    for x in videos:
        if x["t"] - 1 <= t:
            v = x
    return v


# ---- label googlevideo flows ----
gv = [f for f in flows if f.get("host", "").endswith("googlevideo.com") and f["path"] == "/videoplayback"]
byid = collections.defaultdict(set)
for f in gv:
    q = dict(f["q"])
    f["qd"] = q
    f["mh"] = []
    if f.get("body"):
        p = os.path.join(D, "mitm", "bodies", f["body"] + ".head.gz")
        if os.path.exists(p):
            h = gzip.open(p).read()
            f["mh"] = media_headers(h)
            f["umpt"] = ump_types(h)[:12]
    v = video_at(f["t_req"])
    f["video"] = v
    vids = {m["vid"] for m in f["mh"] if m["vid"]}
    f["vids"] = vids
    if vids:
        byid[q.get("id")] |= vids
for f in gv:
    v = f["video"]
    vids = f["vids"] or byid.get(f["qd"].get("id"), set())
    if not v or not vids:
        f["label"] = "unknown"
    elif v["vid"] in vids and len(vids) == 1:
        f["label"] = "content"
    elif v["vid"] not in vids:
        f["label"] = "ad"
    else:
        f["label"] = "mixed"

# connection facts: first flow on the connection, flows before on it
seen_c = collections.Counter()
for f in sorted(flows, key=lambda f: f["t_req"]):
    f["nth_on_conn"] = seen_c[f["cid"]]
    seen_c[f["cid"]] += 1
    f["conn_age"] = f["t_req"] - (cc_t.get(f["cid"]) or f["c_t0"] or f["t_req"])

print(f"{len(flows)} flows, {len(gv)} googlevideo /videoplayback, {len(videos)} videos")
print("labels:", collections.Counter(f["label"] for f in gv))
print("ump part types seen:", collections.Counter(t for f in gv for t in f.get("umpt", [])).most_common(20))

# ---- per video table ----
for v in videos:
    fs = [f for f in gv if f["video"] is v]
    ads = {x for f in fs if f["label"] == "ad" for x in f["vids"]}
    print(f"\n=== video {v['i']} {v['vid']} start={v['start']} {v['how']} : {len(fs)} media requests, ad vids {sorted(ads)}")
    if ROWS:
        for f in fs:
            q = f["qd"]
            print(f"  {f['t_req'] - v['t']:7.2f} {f['label']:7} {f['host'][:34]:34} c={f['cid'][:6]} n={f['nth_on_conn']:3} age={f['conn_age']:6.1f} "
                  f"{f['http']:8} {f['m']:4} req={f['req_len']:6} resp={f.get('resp_len', 0):8} itag={q.get('itag', '')} "
                  f"sabr={q.get('sabr', '')} src={q.get('source', '')} ctier={q.get('ctier', '')} vids={sorted(f['vids'])} "
                  f"mh={[(m['itag'], m['clen']) for m in f['mh'][:3]]}")

# ---- feature comparison ----
lab = [f for f in gv if f["label"] in ("ad", "content")]
print("\n--- features by label (ad vs content) ---")
for L in ("ad", "content"):
    fs = [f for f in lab if f["label"] == L]
    if not fs:
        continue
    print(f"[{L}] n={len(fs)}")
    print("  hosts:", collections.Counter(f["host"] for f in fs).most_common(8))
    print("  http:", collections.Counter(f["http"] for f in fs), " method:", collections.Counter(f["m"] for f in fs))
    print("  first on conn:", sum(1 for f in fs if f["nth_on_conn"] == 0), " conn age median:",
          round(statistics.median(f["conn_age"] for f in fs), 1))
    print("  req_len median:", statistics.median(f["req_len"] for f in fs), " resp_len median:",
          statistics.median(f.get("resp_len", 0) for f in fs))
    keys = collections.Counter(k for f in fs for k in f["qd"])
    print("  query keys:", sorted(keys.items(), key=lambda x: -x[1])[:60])
    for k in ("source", "ctier", "oad", "rqh", "c", "sabr", "mime", "itag", "aitags", "pcm2", "svpuc", "met", "mt", "mn", "ms", "mv", "pl", "ns", "rbqsm", "xpc", "bui", "spc"):
        c = collections.Counter(f["qd"].get(k) for f in fs)
        print(f"  {k}: {c.most_common(6)}")

# hosts shared between the ad and the content in the same video
print("\n--- per video: ad hosts vs content hosts ---")
for v in videos:
    fs = [f for f in gv if f["video"] is v]
    ah = {f["host"] for f in fs if f["label"] == "ad"}
    ch = {f["host"] for f in fs if f["label"] == "content"}
    acn = {f["cid"] for f in fs if f["label"] == "ad"}
    ccn = {f["cid"] for f in fs if f["label"] == "content"}
    if ah or ch:
        print(f"v{v['i']} {v['vid']}: ad hosts {sorted(ah)} | content hosts {sorted(ch)} | shared hosts {sorted(ah & ch)} | "
              f"shared conns {len(acn & ccn)} (ad conns {len(acn)}, content conns {len(ccn)})")

# other hosts in the run
print("\n--- all hosts (flows) ---")
for h, n in collections.Counter(f["host"] for f in flows).most_common(60):
    print(f"  {n:5} {h}")

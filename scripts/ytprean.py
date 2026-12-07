"""Offline analysis of one ytpre job directory (mitm mode).
Usage: python3 -I ytprean.py <job dir> [--json out.json] [--bursts]
Per video: was a pre-roll fetched, was its ad list inline (ad video id inside the /player or get_watch response) or
deferred (a player/ad_break request before the ad media, ad id in the ad_break response), what the arm did, time to
content media, SABR backoff, UI ad markers; with --bursts also the guest-side TLS bursts on youtubei connections."""
import collections, gzip, json, os, re, sys

D = sys.argv[1]
JS = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
BURSTS = "--bursts" in sys.argv


def jl(p):
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


flows = sorted(jl(os.path.join(D, "mitm", "flows.jsonl")), key=lambda f: f.get("t_req") or 0)
acts = jl(os.path.join(D, "mitm", "actions.jsonl"))
videos = []
for l in open(os.path.join(D, "timeline.txt")):
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_START (\d+) (\S+) start=(\d+) secs=(\d+) how=(\w+)", l)
    if m:
        videos.append({"t0": float(m.group(1)), "i": int(m.group(2)), "vid": m.group(3), "start": int(m.group(4)),
                       "how": m.group(6)})
    m = re.search(r"^(\d+\.\d+) \S+ VIDEO_END (\d+)", l)
    if m and videos:
        videos[-1]["t1"] = float(m.group(1))
prog = {}
if os.path.exists(os.path.join(D, "progress.json")):
    for r in json.load(open(os.path.join(D, "progress.json")))["videos"]:
        prog[r["i"]] = r
ui = []
if os.path.exists(os.path.join(D, "uievents.txt")):
    for l in open(os.path.join(D, "uievents.txt"), errors="replace"):
        m = re.match(r"(\d+\.\d+) (.*)", l)
        if m:
            ui.append((float(m.group(1)), m.group(2)))
ADUI = re.compile(r"Skip ad|Skip Ad|Skip\]|Sponsored|Visit advertiser|Ad \d+ of \d+|\bAd ·|Ad will end|skip_ad|ad_progress|"
                  r"\[Ad\]|Ad\s*[·•]|My Ad Center|Video will play after ad|ad_badge", re.I)


def body(f, kind="resp"):
    if not f.get("body"):
        return b""
    p = os.path.join(D, "mitm", "bodies", f"{f['body']}.{kind}.gz")
    try:
        return gzip.open(p).read()
    except Exception:  # noqa
        return b""


def rel(t, v):
    return None if t is None else round(t - v["t0"], 2)


def tdone(f):
    return f.get("t_resp_end") or f.get("t_resp") or f.get("t_rec")


out = []
for k, v in enumerate(videos):
    t1 = v.get("t1") or (videos[k + 1]["t0"] if k + 1 < len(videos) else 1e18)
    fs = [f for f in flows if v["t0"] - 2 <= (f.get("t_req") or 0) < t1]
    cur = v["vid"]
    yi = [f for f in fs if f["host"] == "youtubei.googleapis.com"]
    gv = [f for f in fs if f["host"].endswith("googlevideo.com")]
    adm = [f for f in gv if f.get("ump", {}).get("vids") and cur not in f["ump"]["vids"]]
    con = [f for f in gv if cur in f.get("ump", {}).get("vids", [])]
    va = [a for a in acts if v["t0"] - 2 <= a["t"] < t1]
    ad_vids = []
    for f in adm:
        for x in f["ump"]["vids"]:
            if x not in ad_vids:
                ad_vids.append(x)
    for a in va:
        if a.get("ad_vid") and a["ad_vid"] not in ad_vids:
            ad_vids.append(a["ad_vid"])
    # where does each ad video id appear (InnerTube responses in the window, from 5 s before)
    where = collections.defaultdict(list)
    for f in [f for f in flows if v["t0"] - 5 <= (f.get("t_req") or 0) < t1 and
              (f["host"] == "youtubei.googleapis.com" or f["path"] == "/initplayback")]:
        b = body(f)
        for a in ad_vids:
            if a.encode() in b:
                where[a].append(f"{f['path']}@{rel(f['t_req'], v)}")
    abr = [f for f in yi if f["path"].startswith("/youtubei/v1/player/ad_break")]
    plr = [f for f in yi if f["path"] in ("/youtubei/v1/player", "/youtubei/v1/get_watch")]
    init = [f for f in gv if f["path"] == "/initplayback"]
    t_ad_media = min([tdone(f) for f in adm] + [a["t"] for a in va if a["what"] == "ad_media"], default=None)
    t_ad_break_first = min([f["t_req"] for f in abr], default=None)
    t_content = min([tdone(f) for f in con if not f.get("err")], default=None)
    # classification of the pre-roll (first ad of the window)
    cls = "no_ad_media"
    if ad_vids:
        a0 = ad_vids[0]
        w = " ".join(where.get(a0, []))
        before = t_ad_break_first is not None and (t_ad_media is None or t_ad_break_first <= t_ad_media)
        if ("/player/ad_break" in w) or (before and "/youtubei/v1/player@" not in w and "get_watch" not in w):
            cls = "deferred(ad_break)"
        elif "/youtubei/v1/player@" in w or "get_watch" in w:
            cls = "inline(player)"
        elif "/initplayback" in w:
            cls = "inline(onesie)"
        else:
            cls = "ad_media_id_not_found" + ("+ad_break_before" if before else "")
    elif abr:
        cls = "ad_break_only"
    uiad = [(t, l) for t, l in ui if v["t0"] <= t < t1 and ADUI.search(l)]
    pols = [p for f in con for p in f.get("ump", {}).get("policy", [])]
    backs = [(rel(tdone(f), v), p.get("backoff_ms")) for f in con for p in f.get("ump", {}).get("policy", []) if p.get("backoff_ms")]
    errs = [(rel(tdone(f), v), e) for f in gv for e in f.get("ump", {}).get("sabr_err", [])]
    prot = sorted({p.get("status") for f in gv for p in f.get("ump", {}).get("prot", [])} - {None})
    ctxs = collections.Counter((c.get("type"), c.get("scope")) for f in gv for c in f.get("ump", {}).get("ctx", []))
    med = prog.get(v["i"], {}).get("media", [])
    pos = [(rel(m["t"], v), m["state"][0][0], int(m["state"][0][2])) for m in med if m.get("state")]
    r = {"i": v["i"], "vid": cur, "start": v["start"], "how": v["how"], "class": cls, "ad_vids": ad_vids,
         "ad_vid_where": dict(where), "n_player": len(plr), "player_t": [rel(f["t_req"], v) for f in plr],
         "n_onesie": len(init), "onesie_t": [rel(f["t_req"], v) for f in init],
         "ad_break": [{"t": rel(f["t_req"], v), "err": f.get("err"), "st": f.get("st"), "req": f.get("req_len"),
                       "resp": f.get("resp_len"), "cid": f["cid"][:6]} for f in abr],
         "actions": [{"t": rel(a["t"], v), "what": a["what"], "done": a["done"], "ad_vid": a.get("ad_vid")} for a in va],
         "t_first_ad_media": rel(t_ad_media, v), "n_ad_media": len(adm), "t_first_content_media": rel(t_content, v),
         "n_content_media": len(con), "backoffs": backs[:8], "sabr_errors": errs[:5], "prot_status": prot,
         "ctx_updates": {f"{a}/{b}": n for (a, b), n in ctxs.items()},
         "ui_ad_first": rel(uiad[0][0], v) if uiad else None, "ui_ad_last": rel(uiad[-1][0], v) if uiad else None,
         "ui_ad_n": len(uiad), "ui_ad_sample": [l[:140] for t, l in uiad[:2]],
         "media_pos": pos[:16],
         "yi_calls": [(rel(f["t_req"], v), f["path"].replace("/youtubei/v1/", ""), f.get("req_len"), f.get("resp_len"),
                       f.get("err"), f["cid"][:6]) for f in yi][:40]}
    out.append(r)

print(f"{D}: {len(videos)} videos, {len(flows)} flows, {len(acts)} actions")
print(collections.Counter(r["class"] for r in out))
for r in out:
    print(f"\n#{r['i']} {r['vid']} st={r['start']} {r['how']}: {r['class']} ads={r['ad_vids']} where={r['ad_vid_where']}")
    print(f"   player@{r['player_t']} onesie@{r['onesie_t']} ad_break={r['ad_break']} actions={r['actions'][:4]}")
    print(f"   ad media first {r['t_first_ad_media']} (n={r['n_ad_media']}), content first {r['t_first_content_media']} "
          f"(n={r['n_content_media']}), backoffs {r['backoffs']}, sabr_err {r['sabr_errors']}, prot {r['prot_status']}, ctx {r['ctx_updates']}")
    print(f"   UI ad marks {r['ui_ad_n']} first {r['ui_ad_first']} last {r['ui_ad_last']} {r['ui_ad_sample']}")
    print(f"   media {r['media_pos'][:10]}")
    print(f"   youtubei {r['yi_calls'][:14]}")

if BURSTS:
    # guest-side view: TLS client->server bursts on connections whose ClientHello named youtubei.googleapis.com
    import csv
    p = os.path.join(D, "packets.tsv.gz")
    if os.path.exists(p):
        rows = list(csv.DictReader(gzip.open(p, "rt"), delimiter="\t"))
        sni = {}
        for x in rows:
            if x.get("tls.handshake.extensions_server_name") and x.get("tcp.stream"):
                sni[x["tcp.stream"]] = x["tls.handshake.extensions_server_name"]
        ystreams = {s for s, n in sni.items() if n == "youtubei.googleapis.com"}
        up = collections.defaultdict(list)
        for x in rows:
            s = x.get("tcp.stream")
            if s in ystreams and x.get("tcp.dstport") == "443" and x.get("tcp.len") not in ("", "0", None):
                up[s].append((float(x["frame.time_epoch"]), int(x["tcp.len"])))
        for v in videos:
            t1 = v.get("t1", 1e18)
            print(f"\n[bursts] video #{v['i']} {v['vid']}")
            for s, pk in up.items():
                pk = [p for p in pk if v["t0"] - 2 <= p[0] < t1]
                if not pk:
                    continue
                b, last, outb = [], None, []
                for t, n in pk:
                    if last is None or t - last > 0.3:
                        outb.append([t, 0, 0]);
                    outb[-1][1] += n; outb[-1][2] += 1; last = t
                print(f"  stream {s}: " + " ".join(f"{round(t - v['t0'], 1)}s:{n}B/{c}" for t, n, c in outb[:30]))

if JS:
    json.dump(out, open(JS, "w"), indent=1)

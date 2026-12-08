#!/usr/bin/env python3
"""an.py <dir with downloaded skm-* artifacts>: per-open rows, robustness rows, cost rows -> rows.json + printout."""
import calendar, glob, json, os, re, statistics as st, sys

ROOT = sys.argv[1]


def kv(s):
    return dict(x.split("=", 1) for x in s.split() if "=" in x)


def helper_events(text):
    ev, start = [], None
    for ln in text.splitlines():
        f = ln.split(" ", 2)
        if len(f) < 2 or not f[0].isdigit():
            continue
        cs, k, rest = int(f[0]), f[1], (f[2] if len(f) > 2 else "")
        if k == "START" and start is None:
            d = kv(rest)
            start = (float(d["epoch"]), int(d["up"]))
        ev.append((cs, k, rest))
    return ev, start


def audio_events(path, uid):
    """YouTube's player events from the PlayerBase event log: list of (epoch_s, piid, text)"""
    out = []
    if not os.path.exists(path):
        return out
    yt_piids = set()
    if not uid or not str(uid).isdigit():
        # fall back: the app uid (>= 10000) that owns a USAGE_MEDIA AudioTrack
        m = re.search(r"new player piid:\d+ uid/pid:(1\d{4})/\d+ type:android.media.AudioTrack attr:AudioAttributes: usage=USAGE_MEDIA", open(path, errors="replace").read())
        uid = m.group(1) if m else "none"
    for ln in open(path, errors="replace"):
        m = re.match(r"(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d):(\d\d\d) (.*)", ln.strip())
        if not m:
            continue
        mo, d, h, mi, s, ms, txt = m.groups()
        ep = calendar.timegm((2026, int(mo), int(d), int(h), int(mi), int(s))) + int(ms) / 1000
        pm = re.search(r"piid:(\d+)", txt)
        if not pm:
            continue
        piid = int(pm.group(1))
        if "new player" in txt:
            if f"uid/pid:{uid}/" in txt:
                yt_piids.add(piid)
            continue
        if piid in yt_piids:
            out.append((ep, piid, txt))
    return out


def content_time(samples):
    ads = [s["t"] for s in samples if s.get("ad") and s.get("t") is not None]
    last_ad = max(ads) if ads else None
    for s in samples:
        if s.get("t") is None or (last_ad is not None and s["t"] <= last_ad):
            continue
        if s.get("ms") == 3 and not s.get("ad") and "youtube" in s.get("focus", ""):
            return s["t"]
    return None


def open_row(r, o, d, hev, hstart, nxt_open_cs):
    S = o["samples"]
    row = {"trial": r["trial"], "arm": r["arm"], "open": o["tag"]}
    row["bot"] = bool(o.get("bot_end")) or any(s.get("bot") for s in S)
    ad = [s["t"] for s in S if s.get("ad") and s.get("t") is not None]
    sk = [s["t"] for s in S if s.get("skip") and s.get("t") is not None]
    row["obs_ad"] = [min(ad), max(ad)] if ad else None
    row["obs_skip"] = [min(sk), max(sk)] if sk else None
    row["content_t"] = content_time(S)
    row["main_s"] = o["main_s"]
    row["op_end"] = o.get("op_end")
    row["ops_seen"] = sorted({s.get("op", "")[:22] for s in S})
    row["uia"] = [(s.get("r"), s.get("uia_skip")) for s in S if "uia_skip" in s]
    t0 = o["t_open_cs"]
    if hev is not None:
        win = [(round((cs - t0) / 100, 2), k, rest) for cs, k, rest in hev if t0 <= cs < nxt_open_cs]
        polls = [(t, kv(rest)) for t, k, rest in win if k == "P"]
        row["h_polls"] = len(polls)
        row["h_first_ad"] = min((t for t, p in polls if p.get("ad") == "1"), default=None)
        row["h_last_ad"] = max((t for t, p in polls if p.get("ad") == "1"), default=None)
        row["h_first_skip"] = min((t for t, p in polls if p.get("skip") == "1"), default=None)
        row["h_skip_en"] = sorted({p.get("en") for t, p in polls if p.get("skip") == "1"})
        row["mutes"] = [t for t, k, _ in win if k == "MUTE"]
        row["unmutes"] = [(t, rest) for t, k, rest in win if k == "UNMUTE"]
        row["taps"] = [(t, rest) for t, k, rest in win if k == "TAP"]
        row["refused"] = [(t, rest) for t, k, rest in win if k == "REFUSE"]
        outc = []
        for t, k, rest in win:
            if k != "TAP":
                continue
            nx = [p for tt, p in polls if tt > t][:1]
            if not nx:
                outc.append("no-poll")
            elif nx[0].get("fg") == "0":
                outc.append("left-youtube")
            elif nx[0].get("ad") == "0":
                outc.append("skipped")
            elif nx[0].get("skip") == "0":
                outc.append("next-ad")
            else:
                outc.append("still-skip")
        row["tap_outcome"] = outc
        row["tap_hits"] = sorted({kv(rest).get("hit", "") for t, k, rest in win if k == "P" and kv(rest).get("skip") == "1"})
    # audio ground truth (YouTube's AudioTracks) relative to the open, using the helper's epoch/uptime pair
    aev = audio_events(os.path.join(d, f"audio-{o['tag']}.txt"), r.get("yt_uid"))
    if hstart and aev:
        ep0 = hstart[0] + (t0 - hstart[1]) / 100
        nxt_ep = hstart[0] + (nxt_open_cs - hstart[1]) / 100
        row["audio"] = [(round(ep - ep0, 2), piid, re.sub(r"player piid:\d+ ", "", txt)[:60]) for ep, piid, txt in aev if ep0 - 2 <= ep < nxt_ep]
    else:
        # no clock pair (off arm): times relative to the first YouTube player start in this dump
        st0 = next((ep for ep, piid, txt in aev if "event:started" in txt), None)
        row["audio_rel"] = [(round(ep - st0, 2), piid, re.sub(r"player piid:\d+ ", "", txt)[:60]) for ep, piid, txt in aev] if st0 else []
    return row


def main():
    rows, robs, costs, trials = [], [], [], []
    for f in sorted(glob.glob(os.path.join(ROOT, "**", "res.json"), recursive=True)):
        d = os.path.dirname(f)
        r = json.load(open(f))
        trials.append({"trial": r["trial"], "arm": r["arm"], "status": r.get("status"), "op_end": r.get("op_end"),
                       "op_after_helper_stop": r.get("op_after_helper_stop")})
        if r.get("status") != "ok":
            continue
        hev, hstart = (None, None)
        if r["arm"] in ("on", "onx"):
            hev, hstart = helper_events(r.get("helper_log", ""))
        if r["arm"] in ("on", "off", "onx"):
            ops = r["opens"]
            for i, o in enumerate(ops):
                nxt = ops[i + 1]["t_open_cs"] if i + 1 < len(ops) else 10 ** 12
                rows.append(open_row(r, o, d, hev, hstart, nxt))
            if r.get("cost"):
                for c in r["cost"]:
                    c = dict(c); c["trial"] = r["trial"]; costs.append(c)
        else:
            robs.append({"trial": r["trial"], "first_mute_s": r.get("first_mute_s"), "scenarios": r.get("scenarios"),
                         "final_op": r.get("final_op"), "final_players": r.get("final_players"), "op_end": r.get("op_end"),
                         "samples_ad": [s["t"] for s in r.get("samples", []) if s.get("ad")][:3]})
    json.dump({"trials": trials, "opens": rows, "rob": robs, "cost": costs}, open(os.path.join(ROOT, "rows.json"), "w"), indent=1)
    for t in trials:
        print("TRIAL", json.dumps(t))
    for x in rows:
        print("OPEN", json.dumps({k: v for k, v in x.items() if k not in ("audio", "audio_rel")}))
        for a in x.get("audio", x.get("audio_rel", [])):
            print("     audio", a)
    for x in robs:
        print("ROB", json.dumps(x)[:1500])
    for c in costs:
        print("COST", json.dumps({k: v for k, v in c.items() if k != "poll_dt_cs"}))


main()

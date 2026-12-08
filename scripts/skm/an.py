#!/usr/bin/env python3
"""an.py <dir with downloaded skm-* artifacts>: per-trial table + aggregates for the skip+mute re-test."""
import glob, json, os, re, statistics as st, sys
from datetime import datetime

ROOT = sys.argv[1]
YTUID = None


def hl_events(text, t_open):
    """helper log -> list of (t_rel_s, kind, rest)"""
    ev = []
    for ln in text.splitlines():
        f = ln.split(" ", 2)
        if len(f) < 2 or not f[0].isdigit():
            continue
        ev.append(((int(f[0]) - t_open) / 100, f[1], f[2] if len(f) > 2 else ""))
    return ev


def kv(s):
    return dict(x.split("=", 1) for x in s.split() if "=" in x)


def audio_events(path):
    """AudioService playback event log lines with wall-clock -> list of (datetime, line)"""
    out = []
    if not os.path.exists(path):
        return out
    for ln in open(path, errors="replace"):
        m = re.match(r"\s*(\d\d-\d\d \d\d:\d\d:\d\d[:.]\d\d\d) (.*)", ln)
        if m:
            out.append((m.group(1), m.group(2).strip()))
    return out


def content_time(samples):
    ads = [s for s in samples if s.get("ad")]
    last_ad = max((s["t"] for s in ads if s.get("t") is not None), default=None)
    for s in samples:
        if s.get("t") is None:
            continue
        if last_ad is not None and s["t"] <= last_ad:
            continue
        if s.get("ms") == 3 and not s.get("ad") and "youtube" in s.get("focus", ""):
            return s["t"]
    return None


def analyze_trial(d):
    r = json.load(open(os.path.join(d, "res.json")))
    o = {"trial": r["trial"], "arm": r["arm"], "status": r.get("status")}
    if r.get("status") != "ok":
        return o, r
    S = r.get("samples", [])
    o["bot"] = bool(r.get("bot_end")) or any(s.get("bot") for s in S)
    ad_s = [s["t"] for s in S if s.get("ad") and s.get("t") is not None]
    sk_s = [s["t"] for s in S if s.get("skip") and s.get("t") is not None]
    o["obs_ad"] = (min(ad_s), max(ad_s)) if ad_s else None
    o["obs_skip_first"] = min(sk_s) if sk_s else None
    o["content_t"] = content_time(S)
    o["ms_first_play"] = min((s["t"] for s in S if s.get("ms") == 3 and s.get("t") is not None), default=None)
    o["op_end_main"] = r.get("op_end_main")
    o["op_end"] = r.get("op_end")
    o["n_samples"] = len(S)
    o["main_s"] = r.get("main_s")
    o["uia_skip"] = [(s.get("r"), s.get("uia_skip")) for s in S if "uia_skip" in s]
    if r["arm"] == "on":
        ev = hl_events(r.get("helper_log", ""), r["t_open_cs"])
        polls = [(t, kv(rest)) for t, k, rest in ev if k == "P"]
        o["polls"] = len(polls)
        o["poll_dt_cs"] = [int(p["dt"]) for t, p in polls if "dt" in p]
        fg_ad = [t for t, p in polls if p.get("ad") == "1"]
        o["h_first_ad"] = min(fg_ad) if fg_ad else None
        o["h_first_skip"] = min((t for t, p in polls if p.get("skip") == "1"), default=None)
        o["mutes"] = [round(t, 1) for t, k, _ in ev if k == "MUTE"]
        o["unmutes"] = [(round(t, 1), rest) for t, k, rest in ev if k == "UNMUTE"]
        o["taps"] = [(round(t, 1), rest) for t, k, rest in ev if k == "TAP"]
        o["refused"] = [(round(t, 1), rest) for t, k, rest in ev if k == "REFUSE"]
        # tap outcome: next poll after the tap
        outc = []
        for t, k, rest in ev:
            if k != "TAP":
                continue
            nxt = [p for tt, p in polls if tt > t][:2]
            if not nxt:
                outc.append("no-poll"); continue
            p = nxt[0]
            if p.get("fg") == "0":
                outc.append("left-youtube")
            elif p.get("skip") == "0" and p.get("ad") == "0":
                outc.append("skipped")
            elif p.get("skip") == "0":
                outc.append("skipped-next-ad")
            else:
                outc.append("still-skip")
        o["tap_outcome"] = outc
        o["cost"] = r.get("cost")
        o["op_after_helper_stop"] = r.get("op_after_helper_stop")
    if r["arm"] == "rob":
        o["scenarios"] = r.get("scenarios")
        o["first_mute_s"] = r.get("first_mute_s")
    o["audio"] = [e for e in audio_events(os.path.join(d, "audio-main.txt")) if "appOps" in e[1] or "muted" in e[1]][:12]
    return o, r


def main():
    rows = []
    for d in sorted(glob.glob(os.path.join(ROOT, "**", "res.json"), recursive=True)):
        o, r = analyze_trial(os.path.dirname(d))
        rows.append(o)
    for o in rows:
        print(json.dumps({k: v for k, v in o.items() if k not in ("cost", "poll_dt_cs", "audio")}, default=str))
    json.dump(rows, open(os.path.join(ROOT, "rows.json"), "w"), indent=1, default=str)


main()

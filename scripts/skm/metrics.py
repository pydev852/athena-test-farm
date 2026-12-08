#!/usr/bin/env python3
"""metrics.py <res dir>...: combines rows.json (an.py) of several runs into the numbers for 06b."""
import json, os, statistics as st, sys


def med(v):
    return round(st.median(v), 2) if v else None


def ad_players(o):
    """YouTube AudioTrack timeline of one open (on arm, wall-clock aligned): per player start, first appOps mute,
    unmute (source:none), stop"""
    P = {}
    for t, piid, txt in o.get("audio", []):
        p = P.setdefault(piid, {"piid": piid})
        if "event:started" in txt and "start" not in p:
            p["start"] = t
        elif "source:appOps" in txt and "mute" not in p:
            p["mute"] = t
        elif "source:none" in txt:
            p["unmute"] = t
        elif "event:stopped" in txt and "stop" not in p:
            p["stop"] = t
    return [p for p in sorted(P.values(), key=lambda p: p.get("start", 1e9)) if "start" in p]


def main():
    opens, trials = [], []
    for d in sys.argv[1:]:
        R = json.load(open(os.path.join(d, "rows.json")))
        opens += R["opens"]; trials += R["trials"]
    print("trials:", {a: sum(1 for t in trials if t["arm"] == a) for a in ("off", "on", "onx", "rob")},
          "not ok:", [t["trial"] for t in trials if t["status"] != "ok"])
    for arm in ("off", "on"):
        O = [o for o in opens if (o["arm"] == arm or (arm == "on" and o["arm"] == "onx"))]
        for which in ("o1", "later"):
            S = [o for o in O if (o["open"] == "o1") == (which == "o1")]
            ad = [o for o in S if o["obs_ad"]]
            sk = [o for o in ad if o["obs_skip"] or o.get("h_first_skip")]
            un = [o for o in ad if not (o["obs_skip"] or o.get("h_first_skip"))]
            ct_all = [o["content_t"] for o in S if o["content_t"] is not None]
            print(f"\n== {arm} {which}: opens {len(S)}, bot {sum(o['bot'] for o in S)}, with ad {len(ad)}, skippable {len(sk)}, "
                  f"unskippable-only {len(un)}, content reached {len(ct_all)}/{len(S)}, content_t median {med(ct_all)}")
            print("   content_t unskippable:", sorted(o["content_t"] for o in un if o["content_t"] is not None))
            print("   content_t skippable:", [(o["trial"], o["open"], o["content_t"], (o["obs_skip"] or [o.get("h_first_skip")])[0], o.get("main_s"), bool(o.get("taps"))) for o in sk])
    # skip taps
    T = [o for o in opens if o["arm"] in ("on", "onx") and o.get("taps")]
    print("\n== taps (opens with taps):", len(T))
    lat, gone = [], []
    for o in T:
        t0 = o["taps"][0][0]
        lat.append(round(t0 - o["h_first_skip"], 2))
        gone.append(round(o["h_last_ad"] - t0, 2) if o["h_last_ad"] else None)
        print("  ", o["trial"], o["open"], "skip seen", o["h_first_skip"], "taps", [(t, r) for t, r in o["taps"]], "outcome",
              o["tap_outcome"], "last ad poll", o["h_last_ad"], "content", o["content_t"], "refused", len(o["refused"]))
    print("   skip-visible -> tap s:", lat, "median", med(lat))
    print("   taps total", sum(len(o["taps"]) for o in T), "refused total", sum(len(o["refused"]) for o in opens if o["arm"] in ("on", "onx") and o["trial"][0] not in "abc"))
    # skippable but not tapped in the fixed runs
    miss = [o for o in opens if o["arm"] in ("on", "onx") and o["trial"][0] not in "abc" and o.get("h_first_skip") and not o.get("taps")]
    print("   skippable seen by the fixed helper but not tapped:", [(o["trial"], o["open"]) for o in miss])
    # audio leaks
    print("\n== audio (on arms, AudioService player events aligned to the helper clock)")
    leak_first, leak_pod, content_muted, unmute_after_adui, flick = [], [], [], [], []
    for o in opens:
        if o["arm"] not in ("on", "onx") or not o.get("obs_ad") or not o.get("audio"):
            continue
        P = ad_players(o)
        last = o["h_last_ad"] or 0
        adp = [p for p in P if p["start"] <= last + 0.3]
        cp = [p for p in P if p["start"] > last + 0.3]
        for i, p in enumerate(adp):
            m = p.get("mute")
            lk = round(max(0.0, (m - p["start"])) if m is not None else (p.get("stop", last) - p["start"]), 2)
            (leak_first if i == 0 else leak_pod).append(lk)
        if cp:
            p = cp[0]
            content_muted.append(round(p["unmute"] - p["start"], 2) if "mute" in p and "unmute" in p and p["mute"] - p["start"] < 0.3 else 0.0)
        um = [t for t, r in o["unmutes"]]
        if um and len(o["mutes"]) > 1:
            flick.append((o["trial"], o["open"], o["mutes"], um))
    print("   first ad player audible before the mute (s):", sorted(leak_first), "median", med(leak_first), "n", len(leak_first),
          "zero:", sum(1 for x in leak_first if x < 0.1))
    print("   later ad players in the same break:", sorted(leak_pod))
    print("   content player muted at its start (s):", sorted(content_muted), "max", max(content_muted) if content_muted else None)
    print("   re-mutes inside one ad break (unmute between two ads):", flick)
    # detection latency (helper polls): gap between the last no-ad poll and the first ad poll is the upper bound
    # mute vs ad UI: helper first-ad poll vs observer first ad sample
    d = [round(o["h_first_ad"] - o["obs_ad"][0], 2) for o in opens if o["arm"] in ("on", "onx") and o.get("h_first_ad") and o.get("obs_ad")]
    print("\n   helper first-ad poll minus observer first ad sample (s):", sorted(d))
    u = [round(o["unmutes"][-1][0] - o["h_last_ad"], 2) for o in opens if o["arm"] in ("on", "onx") and o.get("unmutes") and o.get("h_last_ad") and o["unmutes"][-1][1] == "ad-gone"]
    print("   unmute after the last ad poll (s):", sorted(u), "median", med(u))
    ops = [(o["trial"], o["open"], o["op_end"]) for o in opens if o["arm"] in ("on", "onx")]
    print("   op at end of each on-open window:", sorted({x[2] for x in ops}), [x for x in ops if x[2] not in ("allow", "default")])
    print("   trial end op:", sorted({(t["arm"], t["op_end"], t["op_after_helper_stop"]) for t in trials if t["arm"] != "off"}))


main()

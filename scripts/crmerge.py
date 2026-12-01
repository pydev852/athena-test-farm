#!/usr/bin/env python3
"""crmerge: one table from all crashrepro result.json files under a directory."""
import json, os, sys
from collections import defaultdict

rows = defaultdict(lambda: {"n": 0, "valid": 0, "crash": 0, "match": 0, "exc": set(), "jobs": set()})
for dp, _, fs in os.walk(sys.argv[1]):
    if "result.json" not in fs:
        continue
    r = json.load(open(os.path.join(dp, "result.json")))
    for a in r.get("attempts", []):
        k = (r.get("scenario"), a["variant"], r.get("build"), (r.get("device") or {}).get("sdk") or r.get("api"))
        x = rows[k]; x["n"] += 1; x["jobs"].add(r.get("status", "?"))
        if a["trigger"].get("invalid"):
            continue
        x["valid"] += 1; x["crash"] += a["crash"]; x["match"] += a["match"]
        for c in a["evidence"]["crashes"]:
            x["exc"].add(("abort: " + c["abort"]) if c.get("abort") else (c["causes"][-1] if c["causes"] else c["exc"])[:90])
        for an in (a["trigger"].get("anr") or []) if r.get("scenario") == "SPL" else []:
            x["exc"].add(f"ANR {an['pkg']}: {an['reason'][:70]}")
print("| scenario | variant | build | API | attempts | valid | crash | matching Play | exceptions | job status |")
print("|---|---|---|---|---|---|---|---|---|---|")
for k in sorted(rows, key=lambda k: tuple(str(v) for v in k)):
    x = rows[k]
    print(f"| {k[0]} | {k[1]} | {k[2]} | {k[3]} | {x['n']} | {x['valid']} | {x['crash']} | {x['match']} | {'; '.join(sorted(x['exc']))[:300]} | {','.join(sorted(x['jobs']))} |")

# SPL (ANR #12): per build, API and variant
spl = defaultdict(list)
for dp, _, fs in os.walk(sys.argv[1]):
    if "result.json" in fs:
        r = json.load(open(os.path.join(dp, "result.json")))
        if r.get("scenario") == "SPL":
            for a in r.get("attempts", []):
                spl[(r.get("build"), (r.get("device") or {}).get("sdk") or r.get("api"), a["variant"])].append(a["trigger"])


def med(v):
    v = sorted(x for x in v if x is not None)
    return f"{v[len(v) // 2]:.1f}" if v else "-"


def mx(v):
    v = [x for x in v if x is not None]
    return f"{max(v):.1f}" if v else "-"


if spl:
    print("\nSPL (ANR #12 No focused window): E = am start -> input_focus Focus entering MainActivity (s); Displayed (s); hold = "
          "first..last 'Canceling draw' of MainActivity (s); pred = a BACK waited >= T for focus\n")
    print("| build | API | variant | n | no-focus ANR (hit) | other ANR | noise | pred | E med / max | Displayed med / max | hold med / max | loadPackages |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for k in sorted(spl, key=lambda k: tuple(str(v) for v in k)):
        v = spl[k]
        print(f"| {k[0]} | {k[1]} | {k[2]} | {len(v)} | {sum(x['cls'] == 'hit' for x in v)} | {sum(x['cls'] == 'other' for x in v)} | "
              f"{sum(bool(x.get('noise')) for x in v)} | {sum(bool(x['pred_hit']) for x in v)} | {med([x['E'] for x in v])} / {mx([x['E'] for x in v])} | "
              f"{med([(x['displayed_ms'] or 0) / 1000 if x['displayed_ms'] else None for x in v])} / {mx([(x['displayed_ms'] or 0) / 1000 if x['displayed_ms'] else None for x in v])} | "
              f"{med([x['hold_s'] for x in v])} / {mx([x['hold_s'] for x in v])} | {sum(x.get('loadpackages_called') or 0 for x in v)} |")

# FDL (#15 Looper eventfd): fd growth per connection, fd reached, crash classes, step of death
fdl = defaultdict(list)
for dp, _, fs in os.walk(sys.argv[1]):
    if "result.json" in fs:
        r = json.load(open(os.path.join(dp, "result.json")))
        if r.get("scenario") == "FDL":
            for a in r.get("attempts", []):
                fdl[(r.get("build"), (r.get("device") or {}).get("sdk") or r.get("api"), a["variant"])].append(a)
if fdl:
    print("\nFDL (#15 Looper wake eventfd): per_syn = fd growth per failed connection (500-SYN probe); classes: #15 wake eventfd, "
          "#15-epoll, #10 window add, other\n")
    print("| build | API | variant | n | valid | per_syn | fd start -> max (limit) | crash | #15 | #15-epoll | #10 | other | died in | RenderThread at start | tombstone paths |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for k in sorted(fdl, key=lambda k: tuple(str(v) for v in k)):
        v = fdl[k]; ok = [a for a in v if not a["trigger"].get("invalid")]
        cl = [c for a in ok for c in a.get("class", [])]
        ps = sorted(a["trigger"]["probe"]["per_syn"] for a in ok if a["trigger"].get("probe"))
        rng = ", ".join(f"{a['trigger'].get('fd_start')}->{a['trigger'].get('fd_max')}" for a in ok)
        lim = sorted({a["trigger"].get("soft_limit") for a in ok})
        died = ", ".join(str(a["trigger"].get("died_in_step") or ("before" if a["trigger"].get("died_before_steps") else "-")) for a in ok)
        rt = sum(bool(a["trigger"].get("render_thread")) for a in ok)
        tp = sorted({t.get("path") or t.get("thread", "?") for a in ok for t in a["trigger"].get("tombstones", [])})
        print(f"| {k[0]} | {k[1]} | {k[2]} | {len(v)} | {len(ok)} | {ps[len(ps) // 2] if ps else '-'} | {rng} ({lim}) | "
              f"{sum(a['crash'] for a in ok)} | {cl.count('#15')} | {cl.count('#15-epoll')} | {cl.count('#10')} | {cl.count('other')} | "
              f"{died} | {rt}/{len(ok)} | {', '.join(tp)} |")

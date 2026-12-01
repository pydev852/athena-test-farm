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
            x["exc"].add((c["causes"][-1] if c["causes"] else c["exc"])[:90])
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

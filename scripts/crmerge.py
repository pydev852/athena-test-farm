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
print("| scenario | variant | build | API | attempts | valid | crash | matching Play | exceptions | job status |")
print("|---|---|---|---|---|---|---|---|---|---|")
for k in sorted(rows, key=lambda k: tuple(str(v) for v in k)):
    x = rows[k]
    print(f"| {k[0]} | {k[1]} | {k[2]} | {k[3]} | {x['n']} | {x['valid']} | {x['crash']} | {x['match']} | {'; '.join(sorted(x['exc']))[:300]} | {','.join(sorted(x['jobs']))} |")

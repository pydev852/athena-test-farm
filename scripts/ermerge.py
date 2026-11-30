#!/usr/bin/env python3
"""ermerge: one markdown table from the result.json files of enginerepro jobs (build x API x scenario)."""
import json, os, sys
from collections import defaultdict

rows = []
for d, _, fs in os.walk(sys.argv[1]):
    if "result.json" in fs:
        try:
            rows.append(json.load(open(os.path.join(d, "result.json"))))
        except Exception as e:
            print(f"<!-- {d}: {e} -->")
cell = defaultdict(lambda: [0, 0, set()])
sigs = defaultdict(lambda: defaultdict(int))
hangs = defaultdict(lambda: defaultdict(int))
status = []
for r in rows:
    b, api = r.get("build"), r.get("api")
    status.append(f"{b} api{api}: {r.get('status')} vpn={r.get('vpn_started')} runs={len(r.get('runs', []))} {r.get('elapsed_s')} s")
    for x in r.get("runs", []):
        c = cell[(b, api, x["scenario"])]
        c[0] += 1
        if x.get("crashed"):
            c[1] += 1
        for k in x.get("crashes", []):
            s = f"{k.get('signal') or 'java'} {' < '.join(k.get('frames', [])[:4])} {('abort: ' + k['abort'][:80]) if k.get('abort') else ''}"
            sigs[b][s.strip()] += 1; c[2].add("native" if k.get("signal") else "java")
        for t in x.get("tombstones", []):
            sigs[b][f"tombstone {t.get('signal')} {' < '.join(t.get('frames', [])[:4])}"] += 1
        for a in x.get("anrs", []):
            sigs[b]["ANR " + a[-120:]] += 1; c[2].add("anr")
        for a in x.get("fdsan", []):
            sigs[b]["fdsan " + a[-140:]] += 1; c[2].add("fdsan")
        if x.get("pid_change_unexplained") and not x.get("forced_restart"):
            sigs[b]["pid changed without crash lines"] += 1; c[2].add("pid?")
        for m in x.get("cases", []):
            if m.get("hang"):
                hangs[b][f"{m['case']} anr_after_clear={bool(m.get('anr_after_clear'))} frames={' | '.join(m.get('athena_frames', [])[:3])[:200]}"] += 1
            elif m.get("alive_before") and not m.get("alive_after"):
                hangs[b][f"{m['case']} probe failed after injection (pid_same={m.get('pid_same')})"] += 1
builds = sorted({k[0] for k in cell}); apis = sorted({k[1] for k in cell}, key=lambda a: float(a or 0)); scs = sorted({k[2] for k in cell})
print("| build | scenario | " + " | ".join(f"api{a}" for a in apis) + " |")
print("|---|---|" + "---|" * len(apis))
for b in builds:
    for s in scs:
        out = []
        for a in apis:
            c = cell.get((b, a, s))
            out.append("-" if not c else f"{c[1]}/{c[0]}" + (f" ({','.join(sorted(c[2]))})" if c[2] else ""))
        print(f"| {b} | {s} | " + " | ".join(out) + " |")
print("\ncrashed runs / runs per cell\n")
for b in builds:
    print(f"\n### {b} crash signatures\n")
    for s, n in sorted(sigs[b].items(), key=lambda kv: -kv[1]):
        print(f"- {n}x {s}")
    for s, n in sorted(hangs[b].items(), key=lambda kv: -kv[1]):
        print(f"- HANG {n}x {s}")
print("\n### jobs\n")
for s in sorted(status):
    print(f"- {s}")

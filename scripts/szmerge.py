#!/usr/bin/env python3
"""szmerge.py <dir>: one markdown table of shizuku.py results (one row per job, then every BUG check)."""
import glob, json, os, sys

rows = []
for p in sorted(glob.glob(os.path.join(sys.argv[1], "**", "result.json"), recursive=True)):
    try:
        rows.append(json.load(open(p)))
    except (OSError, ValueError):
        pass
print("| config | status | checks ok | bugs | starts |")
print("|---|---|---|---|---|")
for r in rows:
    c = r.get("checks", [])
    bad = [x for x in c if not x["ok"]]
    print(f"| {r.get('cfg')} | {r.get('status')} | {len(c) - len(bad)}/{len(c)} | {len(bad)} | "
          f"{' '.join(str(s.get('ok')) for s in r.get('starts', []))} |")
print()
for r in rows:
    bad = [x for x in r.get("checks", []) if not x["ok"]]
    if not bad:
        continue
    print(f"### {r.get('cfg')}")
    for x in bad:
        print(f"- {x['step']}: {x['name']} — {x['detail'][:160]}")
    print()
print("## every check (OK = what a firewall user expects)")
print()
for r in rows:
    c = r.get("checks", [])
    if not c:
        continue
    print(f"<details><summary>{r.get('cfg')}: {sum(x['ok'] for x in c)}/{len(c)} OK</summary>")
    print()
    print("| step | check | result | detail |")
    print("|---|---|---|---|")
    for x in c:
        d = str(x.get("detail", ""))[:140].replace("|", "/")
        print(f"| {x['step']} | {x['name'].replace('|', '/')} | {'OK' if x['ok'] else 'BUG'} | {d} |")
    print()
    print("</details>")
    print()

#!/usr/bin/env python3
"""rootmerge.py <dir>: root.py results as markdown: one row per job, then a check x job matrix per scenario
(OK = what a firewall user expects, BUG = not), then every failing check with its detail."""
import glob, json, os, sys

rows = []
for p in sorted(glob.glob(os.path.join(sys.argv[1], "**", "result.json"), recursive=True)):
    try:
        rows.append(json.load(open(p)))
    except (OSError, ValueError):
        pass
print("| config | status | checks ok | bugs | start s | reboot (rules / boot_completed / pb open samples) |")
print("|---|---|---|---|---|---|")
for r in rows:
    c = r.get("checks", [])
    bad = [x for x in c if not x["ok"]]
    st = " ".join(str(s.get("s")) for s in r.get("starts", []))
    rb = "; ".join(f"{x.get('t_rules')}/{x.get('t_boot_completed')}/{x.get('pb_open_samples')}" for x in r.get("reboots", []))
    print(f"| {r.get('cfg')} | {r.get('status')} | {len(c) - len(bad)}/{len(c)} | {len(bad)} | {st} | {rb} |")
print()
by = {}
for r in rows:
    by.setdefault(r.get("scenario"), []).append(r)
for sc, rs in by.items():
    names = []
    for r in rs:
        for x in r.get("checks", []):
            k = (x["step"], x["name"])
            if k not in names:
                names.append(k)
    print(f"## {sc}")
    print()
    print("| step | check | " + " | ".join(f"API {r.get('api')} {r.get('build', '')[:14]}" for r in rs) + " |")
    print("|---|---|" + "---|" * len(rs))
    for k in names:
        cells = []
        for r in rs:
            v = [x for x in r.get("checks", []) if (x["step"], x["name"]) == k]
            cells.append(" ".join("OK" if x["ok"] else "**BUG**" for x in v) or "-")
        print(f"| {k[0]} | {k[1].replace('|', '/')} | " + " | ".join(cells) + " |")
    print()
print("## failing checks")
print()
for r in rows:
    bad = [x for x in r.get("checks", []) if not x["ok"]]
    if bad:
        print(f"### {r.get('cfg')}")
        for x in bad:
            print(f"- {x['step']}: {x['name']} — {str(x['detail'])[:220]}")
        print()

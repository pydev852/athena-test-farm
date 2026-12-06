#!/usr/bin/env python3
"""v6merge.py <dir>: a markdown summary of all ipv6.yml jobs: the counts, then everything that is not a PASS"""
import glob, json, sys
rs = [json.load(open(f)) for f in sorted(glob.glob(sys.argv[1] + "/**/result.json", recursive=True))]
print("| build | API | scenarios | v6 | status | PASS | FAIL | SETUP | min |\n|---|---|---|---|---|---|---|---|---|")
for r in rs:
    c = r.get("counts", {})
    print(f"| {r['build']}{' sabotage=' + r['sabotage'] if r['sabotage'] else ''} | {r['api']} | {r['scenarios']} | {r['v6']} {r['settings']} | {r.get('status')} | {c.get('PASS')} | {c.get('FAIL')} | {c.get('SETUP')} | {r.get('elapsed_s', 0) // 60} |")
for r in rs:
    bad = [c for c in r["checks"] if c["result"] != "PASS"]
    if bad:
        print(f"\n### {r['build']} API {r['api']} {r['scenarios']}\n")
        for c in bad:
            print(f"- **{c['result']}** {c['step']}: {c['name']} — `{c['detail'][:300].replace('`', '')}`")

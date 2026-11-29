#!/usr/bin/env python3
"""tfmerge.py <dir>: one markdown table from every tunfault result.json below <dir>."""
import json, os, statistics, sys

rows = []
for d, _, fs in os.walk(sys.argv[1]):
    if "result.json" in fs:
        rows.append(json.load(open(os.path.join(d, "result.json"))))


def key(r):
    a = str(r.get("api") or "0").split(".")[0]
    return (r.get("build", ""), int(a) if a.isdigit() else 0)


def cell(tests, mode, name):
    t = [x for x in tests if x["mode"] == mode and x["test"] == name]
    if not t:
        return "-"
    p = sum(1 for x in t if x["pass"])
    s = f"{p}/{len(t)}"
    stalls = [x["stall_at"] for x in t if x.get("stall_at") is not None]
    if stalls:
        s += " stall@" + ",".join(f"{v / 1e6:.1f}M" for v in stalls)
    if name == "drop1":
        s += " d=" + ",".join(str(x["dropped"]) for x in t)
    return s


print("| build | API | status | mode | dl MB/s | drop1 | pause10x20s | pause5x15s | rate750k | probes failed |")
print("|---|---|---|---|---|---|---|---|---|---|")
for r in sorted(rows, key=key):
    tests = r.get("tests", [])
    for mode in ("novpn", "athena"):
        dl = [x["mbps"] for x in tests if x["mode"] == mode and x["test"] == "dl" and x["pass"] and x["mbps"]]
        pr = r.get("modes", {}).get(mode, {}).get("probes", [])
        bad = [p["line"].split(":")[0] for p in pr if not p["pass"]]
        print(f"| {r.get('build')} | {r.get('api')} | {r.get('status')} | {mode} | {statistics.median(dl) if dl else '-'} | "
              f"{cell(tests, mode, 'drop1')} | {cell(tests, mode, 'pause10x20s')} | {cell(tests, mode, 'pause5x15s')} | "
              f"{cell(tests, mode, 'rate750k')} | {len(bad)}/{len(pr)} {'; '.join(bad)[:200]} |")

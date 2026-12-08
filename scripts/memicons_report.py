#!/usr/bin/env python3
"""Tables from the memicons summaries: memicons_report.py DIR (the downloaded mem-* artifacts)."""
import glob, json, os, statistics, sys

rows = {}
for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "summary.json"), recursive=True)):
    s = json.load(open(f))
    rows.setdefault((s["build"], s["api"]), []).append(s)

KEYS = [("total_pss", "TOTAL PSS"), ("private_dirty", "Private Dirty"), ("native_pss", "Native Heap PSS"), ("native_heap_alloc", "Native alloc"),
        ("java_heap", "Java Heap"), ("graphics", "Graphics"), ("total_rss", "TOTAL RSS")]


def fmt(v):
    if not v:
        return "-"
    m = statistics.median(v) / 1024
    return f"{m:.1f} ({min(v) / 1024:.1f}-{max(v) / 1024:.1f})"


for phase in ("ui", "bg", "trim", "trim90", "gc", "reopen"):
    print(f"\n### {phase} (MB, median (min-max))\n")
    print("| build | API | n | " + " | ".join(k[1] for k in KEYS) + " |")
    print("|---|---|---|" + "---|" * len(KEYS))
    for (b, api), ss in sorted(rows.items(), key=lambda x: (x[0][1], ["before", "icons", "after"].index(x[0][0]) if x[0][0] in ("before", "icons", "after") else 9)):
        ok = [s for s in ss if s.get("status") == "ok" and phase in s.get("mem", {})]
        vals = [fmt([s["mem"][phase].get(k) for s in ok if s["mem"][phase].get(k)]) for k, _ in KEYS]
        print(f"| {b} | {api} | {len(ok)} | " + " | ".join(vals) + " |")

print("\n### runs\n")
for (b, api), ss in sorted(rows.items()):
    for s in ss:
        print(b, api, s.get("rep"), s.get("status"), "apps", s.get("apps_installed"), "texts", s.get("list_texts_seen"),
              "rules", s.get("rules_loaded"), "dns", s.get("dns_check"), "vpn", s.get("vpn_still_up"),
              "fatal", s.get("athena_fatal"), "pid_same", s.get("pid_same"))

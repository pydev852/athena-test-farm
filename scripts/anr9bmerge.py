#!/usr/bin/env python3
"""anr9merge.py <dir> -> markdown table of anr9b.py results (<dir>/**/summary.json)"""
import glob, json, os, sys

rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "summary.json"), recursive=True)):
    try:
        rows.append(json.load(open(f)))
    except Exception as e:
        print(f"<!-- bad {f}: {e} -->")
rows.sort(key=lambda r: (r.get("build", ""), str(r.get("api")), str(r.get("cores")), r.get("variant") or "", r.get("rep") or ""))
print("| build | API | RAM/cores | profile | variant | rep | cycles | parsers (log max) | busy DD max | peak RSS MB | GC waits >=5 s (max s) | main stall max s | ANRs | reasons | trace: main top / parser DD / GC waiters | status |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in rows:
    ph = r.get("phases", [])
    rs = sorted({x[:80] for p in ph for x in p.get("reasons", [])})
    tr = [t for p in ph for t in p.get("traces", [])]
    ts = "; ".join(f"{(t['main'][0] if t['main'] else '?')[:40]} / {t.get('dd_parser_threads')} ({t.get('dd_runnable')} R) / {t.get('gc_waiters')}" for t in tr[:3])
    print(f"| {r.get('build')} | {r.get('api')} | {r.get('ram_mb')}/{r.get('cores')} | {r.get('profile')} | {r.get('variant')} | {r.get('rep')} | "
          f"{len([p for p in ph if p['phase'].startswith('c')])} | {r.get('parsers_log_max')} | {r.get('dd_busy_max')} | {r.get('rss_max_mb')} | "
          f"{r.get('gc_waits_ge5s')} ({r.get('gc_wait_max_s')}) | {r.get('main_stall_max_s')} | {r.get('anr_total')} | {'; '.join(rs)[:220]} | {ts[:300]} | {r.get('status')} |")

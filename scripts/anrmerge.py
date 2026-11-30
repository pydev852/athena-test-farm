#!/usr/bin/env python3
"""anrmerge.py <dir> -> markdown tables of anrrepro.py results (<dir>/**/summary.json)"""
import glob, json, os, sys

rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "summary.json"), recursive=True)):
    try:
        rows.append(json.load(open(f)))
    except Exception as e:
        print(f"<!-- bad {f}: {e} -->")
rows.sort(key=lambda r: (r.get("scenario", ""), r.get("build", ""), str(r.get("spin")), r.get("rep") or ""))
print("| scenario | build | API | RAM/cores | spin | rep | ANRs | reasons | main stall max s (steady) | blocking-GC waits | suspend-all max s | 1.80 clear calls max s (n) | status |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in rows:
    rs = sorted({x[:70] for p in r.get("phases", []) for x in p.get("reasons", [])})
    print(f"| {r.get('scenario')} | {r.get('build')} | {r.get('api')} | {r.get('ram_mb')}/{r.get('cores')} | {r.get('spin')} | {r.get('rep')} | "
          f"{r.get('anr_total')} | {'; '.join(rs)[:200]} | {r.get('main_stall_max_s')} ({r.get('main_stall_steady_max_s')}) | "
          f"{r.get('blocking_gc_waits')} | {r.get('suspend_all_max_s')} | {(r.get('clear_calls') or {}).get('max_s')} ({(r.get('clear_calls') or {}).get('n')}) | {r.get('status')} |")
au = [r for r in rows if r.get("scenario") == "AU" and r.get("status") == "ok"]
if au:
    print("\nAU attempts (forced WorkManager lock except control):\n")
    print("| build | rep | attempt | ANR after s | AutoUpdateManager on main | reason |")
    print("|---|---|---|---|---|---|")
    for r in au:
        for a in r.get("attempts", []):
            print(f"| {r.get('build')} | {r.get('rep')} | {a.get('name')} | {a.get('anr_after_s') if not a.get('invalid') else 'invalid: ' + a['invalid']} | "
                  f"{a.get('main_au')} | {'; '.join(a.get('reasons') or [])[:90]} |")

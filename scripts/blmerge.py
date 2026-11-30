#!/usr/bin/env python3
"""blmerge.py <dir> -> markdown table of blocklist.py results (<dir>/**/summary.json)"""
import glob, json, os, sys

rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "summary.json"), recursive=True)):
    try:
        r = json.load(open(f))
    except Exception as e:
        print(f"<!-- bad {f}: {e} -->"); continue
    rows.append(r)
rows.sort(key=lambda r: (r.get("profile", ""), str(r.get("api")), str(r.get("ram_mb")), r.get("build", ""), r.get("rep") or ""))
mb = lambda k: round(k / 1024) if k else "-"
print("| build | API | RAM | lists | rep | crash | restarts | peak RSS+swap MB | peak PSS MB | peak VMAs | load s (r0..rN idle) | domains | DNS block/normal | status |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in rows:
    if r.get("status") != "ok":
        print(f"| {r.get('build')} | {r.get('api')} | {r.get('ram_mb')} | {r.get('profile')} | {r.get('rep') or ''} | | | | | | | | | {r.get('status')} |")
        continue
    p = r.get("peak", {})
    c = "no"
    if r.get("crash"):
        t = r.get("tombstones") or []
        c = f"YES n={r.get('native_crashes')}+{r.get('java_crashes')}j"
        if t:
            pc = {}
            for x in t:
                pc[x.get("path", "?")] = pc.get(x.get("path", "?"), 0) + 1
            h = next((x for x in t if x.get("path") == "hosts"), t[0])
            c += f" paths={pc} {h.get('signal')} {(h.get('abort') or '')[:50]} leaf={h.get('leaf')} java={' < '.join((h.get('java_frames') or [])[:6])}"
            if not h.get("java_frames"):
                fr = [x for x in h.get("frames", []) if "libc.so" not in x][:2]
                c += f" {'; '.join(x[:60] for x in fr)}"
        elif r.get("abort_msgs"):
            c += f" {r['abort_msgs'][0][:60]}"
    if r.get("lmk_kills"):
        c += f" lmk={r['lmk_kills']}"
    if r.get("scudo_errors") or r.get("cant_populate"):
        c += f" scudo={r.get('scudo_errors')} cant_populate={r.get('cant_populate')}"
    ld = ",".join(str(x.get("idle_after_s")) if not x.get("timeout") else "TO" for x in r.get("rounds", []))
    dl = r.get("domain_loads") or []
    dom = f"{dl[-1]['total']} ({len(dl)} loads, {r.get('list_loads_n', 0)} list loads)" if dl else "n/a"
    d = r.get("dns_end", {})
    dns = f"{'Y' if d.get('ad_blocked') else 'N'}/{'Y' if d.get('normal_resolves') else 'N'}"
    print(f"| {r.get('build')} | {r.get('api')} | {r.get('ram_mb')} | {r.get('profile')} | {r.get('rep') or ''} | {c} | {r.get('restarts')} | "
          f"{mb(p.get('rss_swap_kb'))} | {mb(p.get('pss_kb'))} | {p.get('maps')} / {r.get('max_map_count')} | {ld} | {dom} | {dns} | ok |")
el = [r for r in rows if r.get("profile") == "easylist" and r.get("status") == "ok"]
if el:
    print("\nEasyList only, names resolved through the VPN at the end:\n")
    for r in el:
        print(f"- {r.get('build')} api{r.get('api')}: {json.dumps((r.get('dns_end') or {}).get('easylist_names'))} logged={r.get('blocked_names_logged')}")

#!/usr/bin/env python3
"""rlmerge.py <dir>: one table row per rules job (boot.json + result.json), then every failed check"""
import json, pathlib, sys

root = pathlib.Path(sys.argv[1])
rows, fails = [], []
for b in sorted(root.rglob("boot.json")):
    bj = json.loads(b.read_text())
    rp = b.parent / "result.json"
    r = json.loads(rp.read_text()) if rp.exists() else {}
    cfg = b.parent.name
    ch = r.get("checks", [])
    hard = [c for c in ch if not c.get("info")]
    steps = {}
    for c in hard:
        steps.setdefault(c["step"], []).append(c["ok"])
    st = " ".join(f"{s}:{sum(v)}/{len(v)}" for s, v in steps.items())
    rows.append(f"| {cfg} | {bj.get('emulator', '')[:40]} | {'yes' if bj.get('booted') else 'NO'} ({bj.get('boot_s')} s) | "
                f"{r.get('status', '-')} | {st or '-'} | {r.get('probe_uid1', '-')}->{r.get('probe_uid2', '-')} | {r.get('crash_lines', '-')} |")
    fails += [f"- {cfg} {c['step']} {c['name']}: {c['detail'][:200]}" for c in hard if not c["ok"]]
print("| config | emulator | booted | status | checks ok per step | probe uid | crash lines |\n|---|---|---|---|---|---|---|")
print("\n".join(rows))
print("\nFailed checks:\n" + ("\n".join(fails) if fails else "none"))

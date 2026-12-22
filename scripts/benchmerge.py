#!/usr/bin/env python3
"""benchmerge: battery.py result.json files -> markdown tables (one row per job, then medians per app/build/api/mode).
usage: benchmerge.py <dir with result.json files somewhere below> [--json out.json]"""
import json, os, statistics, sys

rows = []
for d, _, fs in os.walk(sys.argv[1]):
    if "result.json" in fs:
        try:
            rows.append(json.load(open(os.path.join(d, "result.json"))))
        except ValueError:
            pass


def g(r, *path):
    for p in path:
        if not isinstance(r, dict) or p not in r:
            return None
        r = r[p]
    return r


def metrics(r):
    m = {}
    for ph in ("off", "on"):
        for t in ("tcp_down", "tcp_up"):
            s = g(r, "steps", ph, t) or {}
            gb = (s.get("BYTES") or 0) / 1e9
            m[f"{ph}_{t}_mbps"] = s.get("MBPS")
            m[f"{ph}_{t}_fw_s_per_gb"] = round(s["fw_cpu_s"] / gb, 2) if gb > 0.01 and "fw_cpu_s" in s else None
            m[f"{ph}_{t}_sys_s_per_gb"] = round(s["sys_busy_s"] / gb, 2) if gb > 0.01 and "sys_busy_s" in s else None
        for t in ("dns_sys", "dns_direct", "dns_sys_w4"):
            s = g(r, "steps", ph, t) or {}
            k = (s.get("SENT") or 0) / 1000
            m[f"{ph}_{t}_qps"] = s.get("QPS")
            m[f"{ph}_{t}_ok"] = round(s["ANSWERED"] / s["SENT"], 3) if s.get("SENT") else None
            m[f"{ph}_{t}_fw_s_per_kq"] = round(s["fw_cpu_s"] / k, 3) if k and "fw_cpu_s" in s else None
            m[f"{ph}_{t}_sys_s_per_kq"] = round(s["sys_busy_s"] / k, 3) if k and "sys_busy_s" in s else None
            u = s.get("udp_snmp") or {}
            m[f"{ph}_{t}_udp_rcvbuf_err"] = u.get("RcvbufErrors") if s else None
    i = g(r, "steps", "idle") or {}
    mins = (i.get("wall_s") or 0) / 60
    m["idle_min"] = round(mins, 1) if mins else None
    m["idle_fw_cpu_s"] = i.get("fw_cpu_s")
    h = (i.get("wall_s") or 0) / 3600
    m["idle_fw_s_per_h"] = round(i["fw_cpu_s"] / h, 2) if h and i.get("fw_cpu_s") is not None else None
    m["idle_wakeups_per_h"] = round(i["alarm_wakeups"] / h, 1) if h and i.get("alarm_wakeups") is not None else None
    m["idle_cs_per_h"] = round((i.get("app_vcs", 0) + i.get("app_ncs", 0) + i.get("su_vcs", 0) + i.get("su_ncs", 0)) / h) if h else None
    m["idle_dev_busy_pct"] = round(100 * i["sys_busy_s"] / i["sys_total_s"], 2) if i.get("sys_total_s") else None
    st = g(r, "steps", "start") or {}
    m["start_fw_cpu_s"] = st.get("fw_cpu_s")
    m["idle_app_cs"] = (i.get("app_vcs", 0) + i.get("app_ncs", 0) + i.get("su_vcs", 0) + i.get("su_ncs", 0)) if i else None
    m["idle_alarm_wakeups"] = i.get("alarm_wakeups")
    m["idle_alarms"] = i.get("alarms")
    m["idle_sys_busy_s"] = i.get("sys_busy_s")
    m["idle_ctxt"] = i.get("ctxt")
    bs = i.get("batterystats") or {}
    m["idle_bs_cpu_ms"] = bs.get("cpu_ms")
    m["idle_bs_mah"] = bs.get("pwi_mah") if bs.get("pwi_mah") is not None else bs.get("uid_mah_text")
    m["idle_bs_wl_ms"] = bs.get("wl_partial_ms")
    m["idle_vpn_kept"] = r.get("vpn_after_idle")
    m["calib"] = statistics.mean([c for c in (r.get("calib") or []) if c]) if any(r.get("calib") or []) else None
    return m


def key(r):
    return (r.get("app"), r.get("build"), str(r.get("api")), r.get("mode"))


def fmt(v):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.3f}" if abs(v) < 1 else f"{v:.1f}" if abs(v) < 100 else f"{v:.0f}"
    return str(v)


COLS = [("on_tcp_down_mbps", "down Mb/s"), ("off_tcp_down_mbps", "down Mb/s off"), ("on_tcp_down_fw_s_per_gb", "fw s/GB down"),
        ("on_tcp_up_mbps", "up Mb/s"), ("off_tcp_up_mbps", "up Mb/s off"), ("on_tcp_up_fw_s_per_gb", "fw s/GB up"),
        ("on_tcp_down_sys_s_per_gb", "dev s/GB down"), ("off_tcp_down_sys_s_per_gb", "dev s/GB down off"),
        ("on_dns_sys_qps", "dns q/s"), ("on_dns_sys_ok", "dns ok"), ("on_dns_sys_fw_s_per_kq", "fw s/kq dns"),
        ("on_dns_direct_qps", "udp53 q/s"), ("on_dns_direct_ok", "udp53 ok"), ("on_dns_direct_fw_s_per_kq", "fw s/kq udp53"),
        ("on_dns_sys_w4_ok", "dns ok w4"), ("on_dns_sys_w4_fw_s_per_kq", "fw s/kq w4"),
        ("on_dns_sys_udp_rcvbuf_err", "udp rcvbuf err"), ("start_fw_cpu_s", "start fw s"),
        ("idle_fw_cpu_s", "idle fw s"), ("idle_fw_s_per_h", "idle fw s/h"), ("idle_app_cs", "idle ctx sw"),
        ("idle_cs_per_h", "idle ctx sw/h"), ("idle_alarm_wakeups", "idle alarm wakeups"), ("idle_wakeups_per_h", "wakeups/h"),
        ("idle_dev_busy_pct", "idle dev busy %"),
        ("idle_bs_cpu_ms", "idle bs cpu ms"), ("idle_bs_mah", "idle bs mAh"), ("idle_sys_busy_s", "idle dev busy s"),
        ("calib", "calib")]

print(f"# Battery benchmark ({len(rows)} jobs)\n")
print("| job | status | " + " | ".join(c[1] for c in COLS) + " |")
print("|---|---|" + "---|" * len(COLS))
groups = {}
for r in sorted(rows, key=lambda r: (key(r), r.get("cfg") or "")):
    m = metrics(r)
    if r.get("status") == "ok":  # medians from valid jobs only (a failed attempt's artifact stays next to its rerun's)
        groups.setdefault(key(r), []).append(m)
    print(f"| {r.get('cfg')} | {r.get('status')} | " + " | ".join(fmt(m.get(c)) for c, _ in COLS) + " |")

print("\n## Medians per app / build / API / mode\n")
print("| app | build | api | mode | n | " + " | ".join(c[1] for c in COLS) + " |")
print("|---|---|---|---|---|" + "---|" * len(COLS))
med = {}
for k in sorted(groups, key=lambda k: tuple(str(x) for x in k)):
    ms = groups[k]
    out = {}
    for c, _ in COLS:
        v = [m[c] for m in ms if isinstance(m.get(c), (int, float)) and not isinstance(m.get(c), bool)]
        out[c] = statistics.median(v) if v else None
    med["|".join(str(x) for x in k)] = dict(out, n=len(ms))
    print(f"| {' | '.join(str(x) for x in k)} | {len(ms)} | " + " | ".join(fmt(out[c]) for c, _ in COLS) + " |")

if "--json" in sys.argv:
    json.dump({"jobs": [dict(metrics(r), cfg=r.get("cfg"), status=r.get("status")) for r in rows], "medians": med},
              open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)

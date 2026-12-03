#!/usr/bin/env python3
"""cpmerge: one markdown table from the result.json files of captive.py jobs (one row per build x API x scenario run)."""
import json, os, sys


def ok(res, key):
    v = (res or {}).get(key)
    if v is None:
        return "-"
    if v.startswith("ok"):
        if "status=" in v:
            return v.split("status=")[1].split()[0]
        return "ok"
    return "FAIL"


rows = []
for d, _, fs in os.walk(sys.argv[1]):
    if "result.json" in fs:
        try:
            rows.append(json.load(open(os.path.join(d, "result.json"))))
        except Exception as e:
            print(f"<!-- {d}: {e} -->")
print("| build | api | run | Wi-Fi verdict (s) | sign-in notif (s) | CPL page | login via (s) | VPN after | "
      "VPN client before login: portal host / portal page / probe | VPN client after login: example.com / +20 s | portal DNS q | Athena [Conn] |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|")
status = []
for x in sorted(rows, key=lambda r: (r.get("build") or "", str(r.get("api")))):
    status.append(f"{x.get('build')} api{x.get('api')}: {x.get('status')} vpn={x.get('vpn_started')} runs={len(x.get('runs', []))} "
                  f"{x.get('elapsed_s')} s route={x.get('route_uid2000', '')[:60]}")
    for r in x.get("runs", []):
        if r.get("error") and "wifi_verdict" not in r:
            print(f"| {x.get('build')} | {x.get('api')} | {r['label']} | error {r['error'][:80]} |||||||||")
            continue
        verdict = (r.get("wifi_verdict") or "").split(" ")[-1]
        pre, post, post20 = r.get("client_pre_vpn"), r.get("client_post_vpn"), r.get("client_post20_vpn")
        portal_url = next((k for k in (pre or {}) if k.startswith("get ") and "login.portal.test" in k), "")
        cc = (r.get("logcat_counts") or {}).get("athena_conn", {})
        print(f"| {x.get('build')} | {x.get('api')} | {r['label']} | {verdict} ({r.get('t_captive_s')}) | "
              f"{'yes' if r.get('signin_notification') else 'no'} ({r.get('t_signin_notif_s')}) | "
              f"{'loaded' if r.get('cpl_page_loaded') else ('open' if r.get('cpl_is_portal_app') else 'no')}{' tls-fail' if r.get('cpl_tls_fail') else ''} | "
              f"{r.get('login_via')} ({r.get('t_validated_after_login_s')}) | {(r.get('vpn_after_login') or '').split(' und=')[0]} | "
              f"{ok(pre, 'resolve login.portal.test')} / {ok(pre, portal_url)} / {ok(pre, 'get http://connectivitycheck.gstatic.com/generate_204')} | "
              f"{ok(post, 'get http://example.com/')} / {ok(post20, 'get http://example.com/')} | {r.get('portal_dns_total')} | {sum(cc.values())} |")
print("\nWi-Fi verdict: NetworkMonitor's capabilities on the portal Wi-Fi after reconnecting (CAPTIVE = CAPTIVE_PORTAL). "
      "CPL page: CaptivePortalLogin got the portal page (portal log, WebView user agent). login via: captiveportallogin = the "
      "LOG IN tap inside CaptivePortalLogin validated the network; runner+report = the runner logged in and asked for a "
      "re-evaluation. VPN client: CpNet as the shell uid (through Athena's VPN when it is up); status code, ok, or FAIL.\n")
print("### jobs\n")
for s in status:
    print(f"- {s}")

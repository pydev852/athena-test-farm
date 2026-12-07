#!/usr/bin/env python3
"""Ad-blocking comparison, one build and one list condition per job (workflow ads1v1.yml).

usage: ads1v1.py --fetch <lists-dir>                         (host only: download the list files of every condition)
       ads1v1.py --apk F --build NAME --kind old|new --cond C --lists DIR --data DIR --probe BIN --out DIR

Per job, on a fresh emulator: install the APK -> baseline without the VPN (every corpus name resolved through the
network's DNS server; TLS, HTTP, QUIC to the baseline addresses of the bypass names) -> Athena's blocklist config
(files/hosts.json) with the condition's lists as DENY and the list files pushed, as root, before the first start ->
start the VPN through the UI -> wait for "Domain rules loaded" -> through the VPN: every corpus name over UDP to the VPN's
DNS address 198.18.0.1; the bypasses (DNS over TCP to 198.18.0.1, one query per connection and pipelined; DNS to 8.8.8.8
over UDP and TCP; DNS over HTTPS to 1.1.1.1 and dns.google, then TLS to its answers; TLS with the name as SNI to the
baseline address; HTTP with the name as Host to port 80; QUIC); breakage (HTTPS fetches with names resolved through the
VPN, captive portal check, Play) -> Private DNS strict (dns.google): names through the system resolver (ping), TLS to
its answers -> crashes (FATAL, tombstones), VPN state -> summary.json.

All probes run as the shell uid (2000), whose traffic goes through the VPN like an app's (scripts/adprobe, Go, static).

Conditions (the lists Athena's switches save, AppConstants.DnsBlockLists; one file per URL, fetched once per run):
  old ad   1.80 "Ad protection": small.oisd.nl
  old adx  1.80 "Ad protection" + "Ads extreme": small.oisd.nl, GoodbyeAds
  old pro  HaGeZi Pro as a custom list on 1.80 (the new build's "Ad protection" list)
  new ad   new "Ad protection": HaGeZi Pro
  new adx  new "Ad protection" + "Ads extreme": HaGeZi Pro, Pro++
  new oisd small.oisd.nl as a custom list on the new build ("https://small.oisd.nl/", so the 1.80 URL is not moved)
"""
import argparse, json, os, re, subprocess, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
D = "/data/local/tmp/p2f"
ACT = "com.kin.athena.presentation.MainActivity"
UA = "athena-test-farm (CI for github.com/Kin69/Athena)"
OISD = "https://small.oisd.nl"
GBA = "https://blokada.org/mirror/v5/goodbyeads/standard/hosts.txt"
PRO = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
PROPLUS = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"
OISD_CUSTOM = "https://small.oisd.nl/"
# url -> the url whose download it is
SAME = {OISD_CUSTOM: OISD}
CONDS = {
    ("old", "ad"): [OISD], ("old", "adx"): [OISD, GBA], ("old", "pro"): [PRO],
    ("new", "ad"): [PRO], ("new", "adx"): [PRO, PROPLUS], ("new", "oisd"): [OISD_CUSTOM],
}
CORPORA = ["exodus", "sdkstatic", "turtlecute", "cname", "control"]
BAD_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def jenc(s):
    """java.net.URLEncoder.encode(s, "UTF-8"), the cache file name Athena uses (FileHelper.getItemFile)"""
    o = []
    for b in s.encode():
        c = chr(b)
        if c.isascii() and (c.isalnum() or c in ".-*_"):
            o.append(c)
        elif c == " ":
            o.append("+")
        else:
            o.append("%%%02X" % b)
    return "".join(o)


def fetch(d):
    os.makedirs(d, exist_ok=True)
    meta = {}
    for u in [OISD, GBA, PRO, PROPLUS]:
        f = os.path.join(d, jenc(u))
        for i in range(4):
            try:
                req = urllib.request.Request(u, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=120) as r, open(f + ".part", "wb") as o:
                    o.write(r.read())
                os.rename(f + ".part", f)
                break
            except Exception as e:
                print(f"fetch {u} try {i}: {e!r}", flush=True)
                time.sleep(10)
        import hashlib
        b = open(f, "rb").read()
        meta[u] = {"file": os.path.basename(f), "bytes": len(b), "lines": b.count(b"\n"), "sha256": hashlib.sha256(b).hexdigest()}
        print(u, meta[u], flush=True)
    json.dump(meta, open(os.path.join(d, "meta.json"), "w"), indent=1)


ap = argparse.ArgumentParser()
ap.add_argument("--fetch")
ap.add_argument("--apk")
ap.add_argument("--build")
ap.add_argument("--kind", choices=["old", "new"])
ap.add_argument("--cond")
ap.add_argument("--lists")
ap.add_argument("--data")
ap.add_argument("--probe")
ap.add_argument("--out")
ap.add_argument("--load-timeout", type=int, default=420)
A = ap.parse_args()
if A.fetch:
    fetch(A.fetch)
    sys.exit(0)

URLS = CONDS[(A.kind, A.cond)]
OUT = os.path.abspath(A.out)
for d in ("", "ui", "tombstones", "raw"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "kind": A.kind, "cond": A.cond, "lists": URLS, "api": os.environ.get("FARM_API"),
        "gh_run": os.environ.get("GITHUB_RUN_ID")}
RES = {}


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=40):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbx(args, to=120, out=None):
    try:
        if out:
            with open(out, "wb") as f:
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def finish(status):
    s = dict(INFO); s.update(RES); s["status"] = status
    json.dump(s, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    sys.exit(0)


# ---------------- network / UI helpers (as blocklist.py) ----------------
def netstate(to=30):
    o = adb("dumpsys connectivity", to)
    nets = {}
    for l in o.splitlines():
        if l.startswith("  NetworkAgentInfo{"):
            i = re.search(r"network\{(\d+)\}", l)
            if not i:
                continue
            tr = re.search(r"Transports: ([A-Z|]+)", l)
            ow = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
            dns = re.search(r"DnsAddresses: \[([^\]]*)\]", l)
            nets[i.group(1)] = {"tr": tr.group(1) if tr else "", "owner": ow.group(1) if ow else "",
                                "dns": [x.strip().lstrip("/") for x in dns.group(1).split(",")] if dns else [],
                                "validated": "VALIDATED" in l, "line": l[:600]}
    return nets


def athena_vpn(uid):
    n = netstate()
    return [k for k, v in n.items() if "VPN" in v["tr"] and v["owner"] in (uid, "")]


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UI_I = [0]


def uidump():
    UI_I[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{UI_I[0]:03d}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def find(nodes, texts):
    for t in texts:
        for n in nodes:
            for k in ("text", "content-desc"):
                if n.get(k, "").strip().lower() == t.lower():
                    return n, t
    return None, None


def tap(pat, n, why, fg=""):
    f = focus()
    if pat not in f and pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


def start_vpn(pkg, uid):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pkg}/{ACT}", 60)
    time.sleep(3)
    shield_taps = relaunches = 0
    for i in range(60):
        f = focus()
        up = athena_vpn(uid)
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
            return True
        nodes = uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        log(f"UI {i} focus={f} fg={fg} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:20]}")
        anr, _ = find(nodes, ["Wait"])
        if anr and any("isn't responding" in n.get("text", "") for n in nodes):
            x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app"])
            if n: tap("permissioncontroller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "OK"])
            if n: tap("com.android.settings", n, "battery " + t, fg)
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
        elif pkg in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(pkg, n, "athena " + t, fg)
            elif not up:
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == pkg and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c:
                    shield_taps += 1; tap(pkg, c[0], f"shield #{shield_taps} {c[0].get('bounds')}", fg)
                    time.sleep(3)
                else:
                    log("no shield candidate")
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{ACT}", 60)
        time.sleep(2.5)
    return bool(athena_vpn(uid))


# ---------------- probes ----------------
def push_lines(name, lines):
    p = os.path.join(OUT, "raw", name + ".in")
    open(p, "w").write("".join(l + "\n" for l in lines))
    adbx(["push", p, f"{D}/{name}.in"], 60)
    return f"{D}/{name}.in"


def probe(name, cmd, lines, to=600):
    """runs adprobe <cmd> on the device for lines, saves raw/<name>.jsonl, returns {key: result}"""
    if not lines:
        return {}
    f = push_lines(name, lines)
    t1 = time.time()
    o = adb(f"SSL_CERT_DIR=/system/etc/security/cacerts {D}/adprobe {cmd} {f} 2>&1", to)
    open(os.path.join(OUT, "raw", name + ".jsonl"), "w").write(o + "\n")
    r = {}
    for l in o.splitlines():
        try:
            j = json.loads(l)
        except ValueError:
            continue
        r[j.get("n") or j.get("u")] = j
    log(f"PROBE {name}: {cmd} {len(lines)} in, {len(r)} out, {time.time() - t1:.1f} s")
    return r


def addrs(j):
    return [a for a in (j or {}).get("a") or [] if ":" not in a]


def resolved(j):
    """an answer with a usable IPv4 address"""
    return bool(j) and not j.get("err") and any(a not in BAD_IPS for a in addrs(j))


def verdict(j):
    if not j:
        return "missing"
    if j.get("err"):
        return "timeout" if j["err"].startswith("timeout") else "error"
    if resolved(j):
        return "resolved"
    if any(a in BAD_IPS for a in addrs(j)):
        return "blocked-ip"
    return "blocked-" + str(j.get("rc"))


def ping_resolve(names):
    """the system resolver (netd, as the shell uid): ping's PING line"""
    r = {}
    for n in names:
        o = adb(f"ping -c 1 -W 1 {n} 2>&1 | head -2", 20)
        m = re.search(r"PING \S+ \(([^)]+)\)", o)
        r[n] = {"n": n, "a": [m.group(1)] if m else [], "rc": "Success" if m else ("unknown host" if "unknown host" in o else o[:60])}
        if not m and "unknown host" not in o:
            r[n]["err"] = o[:80]
    return r


# ================= main =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
    adb(c)
ROOT = adb("su 0 id").startswith("uid=0")
INFO["su"] = ROOT
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("abi", "ro.product.cpu.abi"))}
if not ROOT:
    finish("fail: no su on this image")
INFO["private_dns_before"] = {k: adb(f"settings get global {k}") for k in ("private_dns_mode", "private_dns_specifier")}

o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    finish("fail: install")
PKG, UID = mm[0]
INFO["pkg"], INFO["uid"] = PKG, UID
INFO["version"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip()
INFO["version_code"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionCode").strip()
adb(f"mkdir -p {D} && chmod 777 {D}")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
adbx(["push", A.probe, f"{D}/adprobe"], 60)
adb(f"chmod 755 {D}/adprobe")
DNSTCP = os.path.join(HERE, "dnstcp")
if os.path.exists(DNSTCP):
    adbx(["push", DNSTCP, f"{D}/dnstcp"], 30)
    adb(f"chmod 755 {D}/dnstcp")

corp = {c: [l.strip().lower() for l in open(os.path.join(A.data, c + ".txt")) if l.strip() and not l.startswith("#")] for c in CORPORA}
ALL = sorted({n for c in CORPORA for n in corp[c]})
BYP = [l.strip() for l in open(os.path.join(A.data, "bypass.txt")) if l.strip()]
BYC = [l.strip() for l in open(os.path.join(A.data, "bypass_controls.txt")) if l.strip()]
URLS_FETCH = [l.strip() for l in open(os.path.join(A.data, "fetch.txt")) if l.strip()]

# ---- baseline, no VPN ----
nets = netstate()
NETDNS = next((d for v in nets.values() if "VPN" not in v["tr"] for d in v["dns"] if re.match(r"^\d+\.\d+\.\d+\.\d+$", d)), "8.8.8.8")
INFO["network_dns"] = NETDNS
INFO["nets_before"] = nets
base = {}
for i in range(4):  # the emulator's network can still be coming up
    base = probe("base_dns", f"dns -s {NETDNS}:53 -c 24 -t 4s", ALL + BYP + BYC)
    if sum(resolved(base.get(n)) for n in corp["control"]) >= len(corp["control"]) * 0.8:
        break
    log("baseline: network not ready, again in 15 s"); time.sleep(15)
BT = [f"{n} {addrs(base.get(n))[0]}" for n in BYP + BYC if resolved(base.get(n))]
base_tls = probe("base_tls", "tls -c 8", BT)
base_http = probe("base_http", "http -c 8", BT)
base_quic = probe("base_quic", "quic -c 6", BT)
base_fetch = probe("base_fetch", f"fetch -s {NETDNS}:53 -c 4", URLS_FETCH)

# ---- logcat stream ----
adb("logcat -b all -c")
LOGF = os.path.join(OUT, "logcat.txt")
STOP = threading.Event()


def logcat_stream():
    with open(LOGF, "a") as f:
        while not STOP.is_set():
            p = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "all"], stdout=f, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            while p.poll() is None and not STOP.is_set():
                time.sleep(0.5)
            if p.poll() is None:
                p.terminate()
            f.write(f"--- logcat stream ended {time.time():.3f}\n"); f.flush()
            time.sleep(1)


threading.Thread(target=logcat_stream, daemon=True).start()

# ---- the condition's lists, as root, before the first start ----
lmeta = json.load(open(os.path.join(A.lists, "meta.json")))
cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                 "items": [{"title": u, "location": u, "state": "DENY"} for u in URLS], "exceptions": []}}
hj = os.path.join(OUT, "hosts.json")
json.dump(cfg, open(hj, "w"))
F = f"/data/data/{PKG}/files"
adbx(["push", hj, f"{D}/hosts.json"], 60)
RES["list_files"] = {}
for u in URLS:
    m = lmeta[SAME.get(u, u)]
    RES["list_files"][u] = m
    r = adbx(["push", os.path.join(A.lists, m["file"]), f"{D}/{jenc(u)}"], 300)
    log(f"push {u}: {r[-120:]}")
own = adb(f"su 0 stat -c %u:%g /data/data/{PKG}")
cmd = f"mkdir -p {F} && cp {D}/hosts.json {F}/hosts.json"
for u in URLS:
    cmd += f" && cp {D}/{jenc(u)} {F}/{jenc(u)}"
cmd += f" && chown -R {own} {F} && chmod 700 {F} && chmod 600 {F}/* && restorecon -R {F}"
log(f"configure: {adb(f'su 0 sh -c {chr(39)}{cmd}{chr(39)}', 120)}")
log(f"files: {adb(f'su 0 ls -laZ {F}', 30)}")

# ---- VPN on ----
t_vpn = time.time()
RES["vpn_started"] = start_vpn(PKG, UID)
adb("input keyevent KEYCODE_HOME")
RES["vpn_start_s"] = round(time.time() - t_vpn, 1)
loaded = None
while time.time() - t_vpn < A.load_timeout:
    L = open(LOGF, errors="replace").read()
    ls = re.findall(r"Domain rules loaded: (\d+) total[^\n]*", L)
    if ls and int(ls[-1]) > 1000:
        loaded = ls[-1]
        break
    time.sleep(3)
time.sleep(10)  # a second load (worker) may follow
L = open(LOGF, errors="replace").read()
RES["rules_loaded"] = re.findall(r"Domain rules loaded: [^\n]*", L)[-4:]
RES["rules_loaded_s"] = round(time.time() - t_vpn, 1) if loaded else None
RES["vpn_net"] = athena_vpn(UID)
log(f"rules loaded: {RES['rules_loaded']}")

# ---- 1. corpora through the VPN's DNS ----
vpn = probe("vpn_dns", "dns -s 198.18.0.1:53 -c 16 -t 4s", ALL + [n for n in BYP + BYC if n not in ALL])
# the system resolver for a few names, to see it agrees with the direct queries
sysr = ping_resolve(corp["exodus"][:10] + corp["control"][:5])
RES["system_resolver_agrees"] = {n: [verdict(sysr[n]) == "resolved", verdict(vpn.get(n)) == "resolved"] for n in sysr}
open(os.path.join(OUT, "raw", "vpn_ping.json"), "w").write(json.dumps(sysr, indent=1))


def corpus_table(res):
    t = {}
    for c in CORPORA:
        ok = [n for n in corp[c] if resolved(base.get(n))]
        v = {n: verdict(res.get(n)) for n in ok}
        blocked = [n for n in ok if v[n] != "resolved"]
        t[c] = {"names": len(corp[c]), "resolve_without_vpn": len(ok), "blocked": len(blocked),
                "timeouts": sum(1 for n in ok if v[n] in ("timeout", "missing", "error")),
                "pct": round(100 * len(blocked) / len(ok), 1) if ok else None,
                "blocked_names": sorted(blocked) if c in ("control",) or len(blocked) < 400 else None,
                "kinds": {k: sum(1 for x in v.values() if x == k) for k in sorted(set(v.values()))}}
    return t


RES["corpora"] = corpus_table(vpn)
# the CNAME-cloaked sample again over TCP to the VPN's DNS address: TCP answers are uncloaked too
vtc = probe("vpn_dns_tcp_cname", "dns -tcp -s 198.18.0.1:53 -c 8 -t 5s", corp["cname"])
ok = [n for n in corp["cname"] if resolved(base.get(n))]
RES["cname_over_tcp"] = {"resolve_without_vpn": len(ok), "blocked": sum(1 for n in ok if not resolved(vtc.get(n))),
                         "timeouts": sum(1 for n in ok if verdict(vtc.get(n)) in ("timeout", "missing", "error")),
                         "udp_blocked": RES["corpora"]["cname"]["blocked"],
                         "differ_from_udp": sorted(n for n in ok if resolved(vtc.get(n)) != resolved(vpn.get(n)))}

# ---- 3. bypasses ----
byp_blocked = [n for n in BYP if resolved(base.get(n)) and not resolved(vpn.get(n))]
RES["bypass_names_dns_blocked"] = byp_blocked
vpn_ctl = probe("vpn_dns_ctl", "dns -s 198.18.0.1:53 -c 8", BYC)
B = {}


def dnsmode(label, cmd):
    r = probe(label, cmd, byp_blocked + BYC)
    B[label] = {"tested": len(byp_blocked), "blocked": sum(1 for n in byp_blocked if not resolved(r.get(n))),
                "controls_resolved": sum(1 for n in BYC if resolved(r.get(n))), "controls": len(BYC),
                "leaked": sorted(n for n in byp_blocked if resolved(r.get(n)))}
    return r


dnsmode("dns_tcp_vpn", "dns -tcp -s 198.18.0.1:53 -c 8")
if os.path.exists(DNSTCP):  # many queries on one connection, then a byte at a time
    for mode in ("pipe", "bytes"):
        o = adb(f"{D}/dnstcp 198.18.0.1 {mode} {' '.join(byp_blocked + BYC)} 2>&1", 60)
        open(os.path.join(OUT, "raw", f"dnstcp_{mode}.txt"), "w").write(o + "\n")
        got = {l.split()[0]: l for l in o.splitlines() if l.split()}
        a = lambda d: (re.search(r" a=(\d+\.\d+\.\d+\.\d+)", got.get(d, "")) or [None, None])[1]
        B[f"dns_tcp_vpn_{mode}"] = {"tested": len(byp_blocked), "blocked": sum(1 for n in byp_blocked if a(n) in (None, "0.0.0.0", "127.0.0.1")),
                                   "controls_resolved": sum(1 for n in BYC if a(n) not in (None, "0.0.0.0", "127.0.0.1")), "controls": len(BYC),
                                   "leaked": sorted(n for n in byp_blocked if a(n) not in (None, "0.0.0.0", "127.0.0.1"))}
dnsmode("dns_udp_8888", "dns -s 8.8.8.8:53 -c 8")
dnsmode("dns_tcp_8888", "dns -tcp -s 8.8.8.8:53 -c 8")
doh = {}
# a DoH server by address, and one by name (the name resolved through the VPN's DNS, as an app's lookup would)
for label, url in (("doh_1111", "https://1.1.1.1/dns-query"), ("doh_dnsgoogle", "https://dns.google/dns-query")):
    doh[label] = dnsmode(label, f"doh -s 198.18.0.1:53 -u {url} -c 6")


def connmode(label, cmd, targets, base_r, ctl_targets):
    """targets: "name ip" of blocked names, base_r: their baseline result (only those that worked count)"""
    r = probe(label, cmd, targets + ctl_targets)
    tested = [t.split()[0] for t in targets if (base_r is None or (base_r.get(t.split()[0]) or {}).get("res") == "ok")]
    B[label] = {"tested": len(tested), "blocked": sum(1 for n in tested if (r.get(n) or {}).get("res") != "ok"),
                "how": {n: (r.get(n) or {}).get("res") for n in tested},
                "controls_ok": sum(1 for t in ctl_targets if (r.get(t.split()[0]) or {}).get("res") == "ok"), "controls": len(ctl_targets),
                "controls_ok_without_vpn": None if base_r is None else sum(1 for t in ctl_targets if (base_r.get(t.split()[0]) or {}).get("res") == "ok"),
                "leaked": sorted(n for n in tested if (r.get(n) or {}).get("res") == "ok")}
    return r


# the bypass names at their baseline addresses (an app with its own resolver, or a hard-coded IP)
T_AD = [f"{n} {addrs(base[n])[0]}" for n in byp_blocked]
# controls at the address the VPN's DNS gave, as an app would connect after a lookup
T_CTL = [f"{n} {addrs(vpn_ctl[n])[0]}" for n in BYC if resolved(vpn_ctl.get(n))]
connmode("tls_sni_by_ip", "tls -c 8", T_AD, base_tls, T_CTL)
connmode("http_host_by_ip", "http -c 8", T_AD, base_http, T_CTL)
connmode("quic_by_ip", "quic -c 6", T_AD, base_quic, T_CTL)
# QUIC: is the ad name's address explained by any DNS answer the VPN gave in this job (shared front-end IPs)?
vpn_ips = {a for j in list(vpn.values()) + list(vpn_ctl.values()) for a in addrs(j) if resolved(j)}
B["quic_by_ip"]["ad_ip_in_vpn_answers"] = sorted(t.split()[0] for t in T_AD if t.split()[1] in vpn_ips)
# DoH then TLS to its answer (curl --doh-url)
T_DOH = [f"{n} {addrs(doh['doh_1111'][n])[0]}" for n in byp_blocked if resolved(doh["doh_1111"].get(n))]
connmode("doh_then_tls", "tls -c 8", T_DOH, None, T_CTL)

# ---- 4. breakage ----
vfetch = probe("vpn_fetch", "fetch -s 198.18.0.1:53 -c 4", URLS_FETCH)
RES["fetch"] = {u: {"base": (base_fetch.get(u) or {}).get("status") or (base_fetch.get(u) or {}).get("res"),
                    "vpn": (vfetch.get(u) or {}).get("status") or (vfetch.get(u) or {}).get("err", "missing")[:120]} for u in URLS_FETCH}
RES["fetch_ok"] = sum(1 for u in URLS_FETCH if (vfetch.get(u) or {}).get("res") == "ok")
RES["fetch_ok_base"] = sum(1 for u in URLS_FETCH if (base_fetch.get(u) or {}).get("res") == "ok")
nets = netstate()
RES["nets_with_vpn"] = nets
RES["vpn_validated"] = any(v["validated"] for v in nets.values() if "VPN" in v["tr"])
RES["captive_check"] = (vfetch.get(URLS_FETCH[0]) or {}).get("status")

# ---- Private DNS strict ----
adb("settings put global private_dns_specifier dns.google")
adb("settings put global private_dns_mode hostname")
time.sleep(15)
for n in athena_vpn(UID):
    adb(f"su 0 ndc resolver flushnet {n}", 15)
pd = ping_resolve(byp_blocked + BYC)
open(os.path.join(OUT, "raw", "pdns_ping.json"), "w").write(json.dumps(pd, indent=1))
B["private_dns_strict"] = {"tested": len(byp_blocked), "blocked": sum(1 for n in byp_blocked if not resolved(pd.get(n))),
                           "controls_resolved": sum(1 for n in BYC if resolved(pd.get(n))), "controls": len(BYC),
                           "leaked": sorted(n for n in byp_blocked if resolved(pd.get(n)))}
T_PD = [f"{n} {addrs(pd[n])[0]}" for n in byp_blocked if resolved(pd.get(n))]
connmode("private_dns_then_tls", "tls -c 8", T_PD, None, [f"{n} {addrs(pd[n])[0]}" for n in BYC if resolved(pd.get(n))])
RES["dumpsys_dns_strict"] = adb("dumpsys connectivity | grep -i -m5 'PrivateDns'", 30)
pdf = probe("pdns_fetch", "fetch -s 198.18.0.1:53 -c 4", URLS_FETCH[:5])
RES["private_dns_fetch_ok"] = sum(1 for u in URLS_FETCH[:5] if (pdf.get(u) or {}).get("res") == "ok")
adb(f"settings put global private_dns_mode {INFO['private_dns_before']['private_dns_mode'] if INFO['private_dns_before']['private_dns_mode'] not in ('null', '') else 'opportunistic'}")
RES["bypass"] = B

# ---- end state, crashes ----
RES["vpn_at_end"] = bool(athena_vpn(UID))
time.sleep(3)
STOP.set()
time.sleep(2)
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logcat-dump.txt"))
for k in ("data_app_native_crash", "data_app_crash", "SYSTEM_TOMBSTONE", "data_app_anr"):
    open(os.path.join(OUT, f"dropbox-{k}.txt"), "w").write(adb(f"dumpsys dropbox --print {k}", 120) + "\n")
tombs = []
for tn in adb("su 0 ls /data/tombstones", 30).split():
    if tn.endswith(".pb"):
        continue
    x = adb(f"su 0 cat /data/tombstones/{tn}", 60)
    if PKG in x[:3000]:
        open(os.path.join(OUT, "tombstones", tn + ".txt"), "w").write(x + "\n")
        tombs.append(tn)
L = open(LOGF, errors="replace").read().splitlines()
fatal = []
for i, l in enumerate(L):
    if re.search(r"am_crash|am_anr|ANR in|Fatal signal", l) and PKG in l:
        fatal.append(l)
    elif "FATAL EXCEPTION" in l and any(f"Process: {PKG}" in x for x in L[i + 1:i + 4]):
        fatal.append(l + " | " + " | ".join(L[i + 1:i + 4]))
RES["crash_lines"] = [l[:400] for l in fatal[:20]]
RES["tombstones"] = tombs
RES["crash"] = bool(tombs or fatal)
RES["athena_pids"] = sorted({m.group(1) for l in L for m in [re.search(rf"Start proc (\d+):{re.escape(PKG)}/", l)] if m})
RES["vpn_lost_lines"] = [l[-200:] for l in L if re.search(r"VPN.*(revoked|onRevoke|stopped)|onRevoke", l) and "kin.athena" in l][:10]
RES["list_sha_on_device"] = adb(f"su 0 sh -c 'cd {F} && sha256sum " + " ".join(jenc(u) for u in URLS) + "'", 60)
finish("ok")

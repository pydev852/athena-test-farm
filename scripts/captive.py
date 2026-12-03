#!/usr/bin/env python3
"""captive: Athena on a captive portal Wi-Fi. The emulator's Wi-Fi is a TAP network of the runner (captive.yml) where
scripts/cpportal.py is the portal (DNS resolver, web page, iptables); this script drives one emulator.

usage: captive.py --apk app.apk --build TAG --out DIR [--scenarios CP_dnsonly,CP_hijack] [--reps 1] [--ctl URL]

Scenario names: CP_<variant>[_novpn][_cell]
  variant  dnsonly  before login only the portal's resolver answers DNS (it resolves normally); other DNS (8.8.8.8,
                    9.9.9.9, 1.1.1.1, DoT 853) and everything else is dropped; HTTP to anywhere gets 302 to the portal
           hijack   as dnsonly, and all port-53 DNS (any server) is answered by the portal resolver with the portal's
                    address for every name (TTL 10 s)
           https    as dnsonly, and the portal page is HTTPS with a self-signed certificate (HTTP and HTTPS to anywhere
                    are sent to it)
  _novpn   control: Athena's VPN stopped for the scenario
  _cell    mobile data stays on (default: off, so the portal Wi-Fi is the only network and Athena's underlying network)
Per scenario: portal locked, Wi-Fi reconnected; wait for NetworkMonitor's verdict (CAPTIVE_PORTAL); a client inside the
VPN (CpNet as the shell uid, whose traffic goes through Athena's tun0: checked with ip route get ... uid 2000) resolves
and fetches the portal and a normal site, and the same client bound to the Wi-Fi network (as CaptivePortalLogin is) as
a control; the "Sign in to network" notification is tapped (CaptivePortalLogin opens, screenshot, page loaded per the
portal's log); "LOG IN" is tapped inside CaptivePortalLogin; if the network is not VALIDATED within 45 s the runner
logs in instead and asks NetworkMonitor to re-evaluate (reportNetworkConnectivity), then reconnects Wi-Fi. After the
login the VPN client fetches normal sites twice (at once and 20 s later). A host-side sampler records every ~1 s the
Wi-Fi/VPN/cellular NetworkAgentInfo lines, the notifications and the focused window; logcat is streamed (Athena,
NetworkMonitor, CaptivePortalLogin); the portal logs every DNS query and HTTP request (events.jsonl).
"""
import argparse, json, os, re, subprocess, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
CLIENT = "com.kin.athena.service.vpn.service.VpnConnectionClient"
A_START = "com.kin.athena.START_VPN"
A_STOP = "com.kin.athena.vpn.controller.ACTION_STOP_VPN"
D = "/data/local/tmp/cp"
PORTAL_IP = "192.168.77.1"
PORTAL_HOST = "login.portal.test"

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scenarios", default="CP_dnsonly,CP_hijack,CP_https,CP_dnsonly_novpn")
ap.add_argument("--reps", type=int, default=1)
ap.add_argument("--ctl", default="http://127.0.0.1:8099")
ap.add_argument("--events", default="", help="the portal's events.jsonl")
ap.add_argument("--athena", default="", help="settings variant tokens, see athena_presettings (empty: defaults)")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "shots", "logs"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "runs": []}


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL,
                           errors="replace")
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbx(args, to=120, out=None):
    try:
        if out:
            with open(out, "wb") as f:
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL, errors="replace")
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb(f"su 0 sh -c '{cmd}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


def ctl(path):
    try:
        return json.loads(urllib.request.urlopen(A.ctl + path, timeout=20).read())
    except Exception as ex:
        log(f"portal control {path}: {ex!r}")
        return {}


# ---------------- networks ----------------
def nai(line):
    g = lambda rx: (lambda m: m.group(1) if m else None)(re.search(rx, line))
    return {"id": g(r"network\{(\d+)\}"), "tr": g(r"Transports: ([A-Z_|]+)") or "",
            "caps": (g(r"Capabilities: ([A-Z_&]+)") or "").split("&"), "owner": g(r"(?:OwnerUid|EstablishingAppUid): (\d+)"),
            "st": g(r"ni\{.{0,80}?\b(CONNECTED|SUSPENDED|CONNECTING|DISCONNECTING|DISCONNECTED|BLOCKED|IDLE)\b"),
            "und": g(r"[Uu]nderlying ?[Nn]etworks: ?(\[[^\]]*\]|null|Null)"), "dns": g(r"DnsAddresses: \[([^\]]*)\]"),
            "ip": g(r"LinkAddresses: \[([^\]]*)\]"), "pdns": g(r"PrivateDns\w*: ?(\S+)")}


def nets():
    o = adb("dumpsys connectivity networks 2>/dev/null | grep NetworkAgentInfo || dumpsys connectivity | grep '^  NetworkAgentInfo'", 30)
    return [nai(l) for l in o.splitlines() if "NetworkAgentInfo" in l]


def state_of(ns):
    """compact state per kind: wifi id + CAPTIVE_PORTAL/PARTIAL/VALIDATED; vpn id + validated + underlying; cell"""
    out = {"wifi": "none", "vpn": "none", "cell": "none", "wifi_id": None}
    for n in ns:
        c = n["caps"]
        flags = "+".join(x for x, k in (("CAPTIVE", "CAPTIVE_PORTAL"), ("PARTIAL", "PARTIAL_CONNECTIVITY"), ("VALIDATED", "VALIDATED")) if k in c) or "unvalidated"
        if "VPN" in n["tr"]:
            if n["owner"] in (UID, None):
                out["vpn"] = f"{n['id']} {n['st']} {flags} und={n['und']}"
        elif "WIFI" in n["tr"]:
            out["wifi"] = f"{n['id']} {n['st']} {flags}"; out["wifi_id"] = n["id"]
        elif "CELLULAR" in n["tr"] and "INTERNET" in c:
            out["cell"] = f"{n['id']} {n['st']} {flags}"
    return out


def vpn_up():
    return any("VPN" in n["tr"] and n["owner"] in (UID, None) for n in nets())


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
    return m.group(1) if m else None


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


# ---------------- UI (focus-gated taps, as in enginerepro.py) ----------------
UIN = [0]


def uidump(tag=""):
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    if i < 300:
        open(os.path.join(OUT, "ui", f"ui-{i:03d}{('-' + tag) if tag else ''}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def find(nodes, texts, sub=False):
    for t in texts:
        for n in nodes:
            for k in ("text", "content-desc"):
                v = n.get(k, "").strip().lower()
                if (t.lower() in v) if sub else (v == t.lower()):
                    return n, t
    return None, None


def center(n):
    x1, y1, x2, y2 = n["b"]
    return (x1 + x2) // 2, (y1 + y2) // 2


def tap(pkg_pat, n, why, fg=""):
    f = focus()
    if pkg_pat not in f and pkg_pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x, y = center(n)
    adb(f"input tap {x} {y}")
    log(f"TAP {why} at {x},{y} ({f})")
    return True


W, H = 1080, 2400


def shield_node(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def start_vpn_ui():
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(3)
    shield_taps = 0; relaunches = 0
    for i in range(60):
        f = focus()
        up = vpn_up()
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up focus={f}")
            return True
        nodes = uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        if fg and fg not in f:
            f = f + " dump=" + fg
        log(f"UI {i} focus={f} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:25]}")
        anr, _ = find(nodes, ["Wait"])
        if anr and any("isn't responding" in n.get("text", "") for n in nodes):
            x, y = center(anr); adb(f"input tap {x} {y}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
            if n: tap("permissioncontroller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "OK"])
            if n: tap("com.android.settings", n, "battery " + t, fg)
        elif PKG in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(PKG, n, "keep firewall on: Cancel", fg)
        elif PKG in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am force-stop {PKG}"); time.sleep(1); adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(5)
        elif PKG in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(PKG, n, "athena " + t, fg)
            elif not up:
                s = shield_node(nodes)
                if s:
                    shield_taps += 1; tap(PKG, s, f"shield #{shield_taps} {s.get('bounds')}", fg)
                    time.sleep(3)
                else:
                    log("no shield candidate")
                    if fg != PKG and relaunches < 3:
                        relaunches += 1; shield_taps = 0
                        adb(f"am force-stop {PKG}"); time.sleep(1); adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(5)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {PKG}/{ACT}", 60)
        time.sleep(2.5)
    return vpn_up()


def am_client(action):
    return root(f"am startservice -n {PKG}/{CLIENT} -a {action}", 30)


def ensure_vpn(why):
    if vpn_up():
        return True
    o = am_client(A_START)
    for _ in range(20):
        time.sleep(1)
        if vpn_up():
            log(f"VPN up again via am START_VPN ({why})")
            return True
    log(f"am START_VPN did not bring the VPN up ({why}): {o[-200:]}; trying the UI")
    ok = start_vpn_ui()
    adb("input keyevent KEYCODE_HOME")
    return ok


def stop_vpn():
    """control runs: Athena force-stopped (its client stop action is not in every build), so no VPN at all"""
    am_client(A_STOP)
    time.sleep(2)
    adb(f"am force-stop {PKG}")
    for _ in range(15):
        time.sleep(1)
        if not vpn_up():
            return True
    return False


# ---------------- device tools ----------------
def build_cpnet():
    dex = os.path.join(HERE, "cpnet-dex", "classes.dex")
    if not os.path.exists(dex):
        tmp = os.path.join(HERE, "cpnet-dex"); os.makedirs(tmp, exist_ok=True)
        subprocess.run(["javac", "--release", "8", "-d", tmp, os.path.join(HERE, "CpNet.java")], check=True, capture_output=True, timeout=120)
        sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ""
        bts = sorted(os.listdir(os.path.join(sdk, "build-tools"))) if sdk and os.path.isdir(os.path.join(sdk, "build-tools")) else []
        d8 = next((os.path.join(sdk, "build-tools", b, "d8") for b in reversed(bts) if os.path.exists(os.path.join(sdk, "build-tools", b, "d8"))), "d8")
        subprocess.run([d8, "--min-api", "26", "--output", tmp, os.path.join(tmp, "CpNet.class")], check=True, capture_output=True, timeout=180)
    log(f"push cpnet: {adbx(['push', dex, f'{D}/cpnet.dex'], 60)}")


def flush_dns():
    """empties netd's DNS caches of every network, so each client run really asks"""
    for n in nets():
        if n["id"]:
            root(f"ndc resolver flushnet {n['id']} >/dev/null 2>&1", 20)


def cpnet(cmds, net=None, as_root=False, to=120):
    """runs CpNet (shell uid unless as_root), returns {"<cmd> <arg>": "ok ... | fail ..."}"""
    if not as_root:
        flush_dns()
    pre = f"-net {net} " if net else ""
    c = f"CLASSPATH={D}/cpnet.dex app_process /system/bin CpNet {pre}-t 8000 " + " ".join(f"{a} '{b}'" for a, b in cmds)
    o = root(c.replace("'", ""), to) if as_root else adb(c, to)
    res = {}
    for l in o.splitlines():
        m = re.match(r"CPNET (\S+) (\S+) (.*)", l)
        if m:
            res[f"{m.group(1)} {m.group(2)}"] = m.group(3)[:300]
    if not res:
        res["error"] = o[-300:]
    return res


BROWSER = None


def setup_browser():
    """Chrome (if the image has it) without its first-run screens: command-line flags file + persistent debug app"""
    global BROWSER
    if "com.android.chrome" in adb("pm list packages com.android.chrome"):
        root('echo "_ --disable-fre --no-default-browser-check --no-first-run" > /data/local/tmp/chrome-command-line; '
             'chmod 644 /data/local/tmp/chrome-command-line')
        adb("am set-debug-app --persistent com.android.chrome")
        adb("am force-stop com.android.chrome")
        BROWSER = "com.android.chrome"
    INFO["browser"] = BROWSER


def browser(name, url):
    """opens url in the browser (an app inside the VPN), screenshot after 12 s; the portal log tells whether its
    requests reached the portal (non-WebView user agent)"""
    t0 = time.time()
    adb(f"am start -a android.intent.action.VIEW -d {url} {BROWSER}", 30)
    time.sleep(6)
    for _ in range(3):  # Chrome's first-run / notification prompts, then the URL again
        nodes = uidump()
        n, t = find(nodes, ["No thanks", "Accept & continue", "Use without an account", "No, thanks", "Got it"])
        if not n or BROWSER not in focus():
            break
        x, y = center(n); adb(f"input tap {x} {y}"); log(f"TAP Chrome prompt {t}")
        time.sleep(2)
        adb(f"am start -a android.intent.action.VIEW -d {url} {BROWSER}", 30)
        time.sleep(4)
    time.sleep(15)
    out = {"focus": focus(), "shot": screenshot(name)}
    nodes = uidump(name)
    out["texts"] = [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")][:20]
    pe = [e for e in portal_events(t0, time.time()) if e["kind"] == "http" and "wv)" not in e.get("ua", "") and "CpNet" not in e.get("ua", "")]
    out["portal_requests"] = [f"{e.get('method')} {e.get('host')}{e.get('path', '')[:50]} {e.get('status')}" for e in pe][:10]
    out["portal_page_shown"] = any(e.get("status") == 200 and e.get("path", "").startswith("/portal") for e in pe)
    adb(f"am force-stop {BROWSER}")
    adb("input keyevent KEYCODE_HOME")
    log(f"browser {url}: {out['portal_requests']} texts {out['texts'][:8]}")
    return out


def screenshot(name):
    p = os.path.join(OUT, "shots", f"{name}.png")
    adbx(["exec-out", "screencap", "-p"], 30, p)
    return os.path.basename(p)


# ---------------- sampler and logs ----------------
SAMP = ("dumpsys connectivity networks 2>/dev/null | grep NetworkAgentInfo | sed 's/^ */N /'; "
        "dumpsys notification --noredact 2>/dev/null | grep -E 'NotificationRecord[(]|android[.]title=|android[.]text=' | sed 's/^ */O /'; "
        "dumpsys window 2>/dev/null | grep -m1 mCurrentFocus | sed 's/^ */F /'")


class Sampler(threading.Thread):
    def __init__(self, path):
        super().__init__(daemon=True)
        self.f = open(path, "w"); self.stop = threading.Event(); self.n = 0

    def run(self):
        while not self.stop.is_set():
            t = time.time()
            o = adb(SAMP, 20)
            self.f.write(f"@ {(t + time.time()) / 2:.3f}\n{o}\n"); self.f.flush(); self.n += 1
            self.stop.wait(max(0.0, 1.0 - (time.time() - t)))
        self.f.close()


def notifs(lines):
    cur, d = None, {}
    for l in lines:
        l = l.strip()
        m = re.search(r"NotificationRecord\(\S+ pkg=(\S+) .*?id=(-?\d+) tag=(\S+)", l)
        if m:
            cur = f"{m.group(1)}|{m.group(2)}|{m.group(3)}"; d.setdefault(cur, ["", ""]); continue
        m = re.match(r"android\.(title|text)=\S+ \((.*)\)$", l)
        if m and cur:
            d[cur][0 if m.group(1) == "title" else 1] = m.group(2)[:120]
    return d


def is_signin(k, v):
    return "ConnectivityNotification" in k or re.search(r"[Ss]ign in|captive|portal", v[0] + " " + v[1]) is not None


def analyze_samples(path, phases):
    ph = lambda t: ([p for p, t0 in phases if t0 <= t] or ["pre"])[-1]
    S, cur = [], None
    for l in open(path, errors="replace"):
        l = l.rstrip("\n")
        if l.startswith("@ "):
            cur = {"t": float(l[2:]), "N": [], "O": [], "F": []}; S.append(cur)
        elif cur is not None and len(l) > 2 and l[1] == " " and l[0] in "NOF":
            cur[l[0]].append(l[2:])
    tr, nv, fo = [], [], []
    prev, pn, pf = None, None, None
    signin_first = None
    for s in S:
        st = state_of([nai(x) for x in s["N"]])
        st.pop("wifi_id")
        if prev is not None:
            for k in ("wifi", "vpn", "cell"):
                if st[k] != prev[k]:
                    tr.append({"t": round(s["t"], 1), "phase": ph(s["t"]), "kind": k, "to": st[k]})
        elif S:
            tr.append({"t": round(s["t"], 1), "phase": ph(s["t"]), "kind": "initial", "to": st})
        prev = st
        n = notifs(s["O"])
        if pn is not None:
            for k in n.keys() - pn.keys():
                nv.append({"t": round(s["t"], 1), "phase": ph(s["t"]), "ev": "add", "key": k, "title": n[k][0], "text": n[k][1]})
            for k in pn.keys() - n.keys():
                nv.append({"t": round(s["t"], 1), "phase": ph(s["t"]), "ev": "remove", "key": k, "title": pn[k][0]})
        if signin_first is None and any(is_signin(k, v) for k, v in n.items()):
            signin_first = round(s["t"], 1)
        pn = n
        f = re.sub(r"Window\{\w+ u\d+ ", "", (s["F"][0] if s["F"] else "").split("mCurrentFocus=", 1)[-1]).rstrip("}")
        if f != pf:
            fo.append({"t": round(s["t"], 1), "phase": ph(s["t"]), "focus": f})
        pf = f
    return {"samples": len(S), "transitions": tr, "notif": [x for x in nv if PKG not in x["key"]], "focus": fo,
            "signin_notif_first_t": signin_first}


LOGPAT = [("athena_conn", r"\[Conn\]"), ("athena_dns", r"(?i)athena.*\bdns\b|\bdns\b.*athena"),
          ("athena_any", None), ("netmon", r"NetworkMonitor"), ("netmon_probe", r"NetworkMonitor.*(PROBE_|Probe|probe)"),
          ("captive_login", r"(?i)captiveportallogin|CaptivePortalLogin"), ("vpn_sys", r"\b(Vpn|VpnManagerService)\s*:"),
          ("report", r"reportNetworkConnectivity|Forcing reevaluation")]


def analyze_logcat(path, phases):
    ph = lambda t: ([p for p, t0 in phases if t0 <= t] or ["pre"])[-1]
    pid_re = None
    cnt, keep = {}, []
    for l in open(path, errors="replace"):
        m = re.match(r"\s*(\d+\.\d+)\s+(\d+)\s+(\d+)", l)
        if not m:
            continue
        for cat, rx in LOGPAT:
            hit = (APIDS and m.group(2) in APIDS[0]) if cat == "athena_any" else re.search(rx, l)
            if hit:
                p = ph(float(m.group(1)))
                cnt.setdefault(cat, {}); cnt[cat][p] = cnt[cat].get(p, 0) + 1
                if cat != "athena_any" and len(keep) < 6000:
                    keep.append(f"{p}\t{cat}\t{l.rstrip()[:400]}")
    return cnt, keep


APIDS = []


def portal_events(t0, t1):
    out = []
    try:
        for l in open(A.events, errors="replace"):
            try:
                e = json.loads(l)
            except ValueError:
                continue
            if t0 <= e.get("t", 0) <= t1:
                out.append(e)
    except OSError:
        pass
    return out


def summarize_portal(evs, phases):
    ph = lambda t: ([p for p, t0 in phases if t0 <= t] or ["pre"])[-1]
    dns, http, other = {}, [], []
    for e in evs:
        p = ph(e["t"])
        if e["kind"] == "dns":
            k = f"{e.get('q')} qt{e.get('qt')} {e.get('how')}"
            dns.setdefault(p, {}); dns[p][k] = dns[p].get(k, 0) + 1
        elif e["kind"] == "http":
            http.append({"t": e["t"], "phase": p, "tls": e.get("tls"), "m": e.get("method"), "host": e.get("host"),
                         "path": e.get("path", "")[:80], "status": e.get("status"), "ua": e.get("ua", "")[:90], "locked": e.get("locked")})
        else:
            other.append(dict(e, phase=p))
    return {"dns": dns, "http": http[:200], "other": other[:50]}


# ---------------- the scenario ----------------
def wait_wifi(pred, secs, why):
    t = time.time()
    while time.time() - t < secs:
        st = state_of(nets())
        if pred(st):
            log(f"{why}: {st['wifi']} after {time.time() - t:.1f} s")
            return st, round(time.time() - t, 1)
        time.sleep(1)
    st = state_of(nets())
    log(f"{why}: not reached in {secs} s, wifi {st['wifi']}")
    return st, None


def signin_notification():
    o = adb("dumpsys notification --noredact 2>/dev/null | grep -E 'NotificationRecord[(]|android[.]title=|android[.]text='", 30)
    return {k: v for k, v in notifs(o.splitlines()).items() if is_signin(k, v)}


def open_signin(r):
    """taps the 'Sign in to ...' notification in the shade; returns the focused window afterwards"""
    n = None
    for how in ("cmd", "swipe", "swipe"):
        if how == "cmd":
            adb("cmd statusbar expand-notifications")
        else:
            adb(f"input swipe {W // 2} 5 {W // 2} {H * 2 // 3} 300")
        time.sleep(2.5)
        nodes = uidump("shade")
        n, t = find(nodes, ["Sign in to", "sign in"], sub=True)
        if n:
            break
    r["shade_texts"] = [x.get("text") or x.get("content-desc") for x in nodes if x.get("text") or x.get("content-desc")][:25]
    if not n:
        adb("cmd statusbar collapse")
        r["cpl_open"] = "no notification in the shade"
        return None
    # The sign-in notification usually sits in the collapsed "Android System" group: a tap on its line only expands
    # the group, so expand first (the group's Expand button above it), then tap the notification until a window opens
    ex = [x for x in nodes if x.get("content-desc") == "Expand" and x["b"][1] < n["b"][1]]
    if ex:
        ex.sort(key=lambda x: n["b"][1] - x["b"][3])
        cx, cy = center(ex[0]); adb(f"input tap {cx} {cy}"); log(f"TAP group Expand at {cx},{cy}")
        time.sleep(1.5)
        n2, _ = find(uidump("shade2"), ["Sign in to"], sub=True)
        n = n2 or n
    f = ""
    for i in range(3):
        x, y = center(n); adb(f"input tap {x} {y}")
        log(f"TAP notification '{n.get('text') or n.get('content-desc')}' at {x},{y} (#{i + 1})")
        time.sleep(4)
        f = focus()
        if "NotificationShade" not in f:
            break
        n2, _ = find(uidump("shade3"), ["Sign in to"], sub=True)
        if not n2:
            break
        n = n2
    time.sleep(4)
    f = focus()
    r["cpl_focus"] = f
    return f


def sc_captive(r, name):
    m = re.match(r"CP_(dnsonly|hijack|https)((?:_novpn|_cell|_ttl\d+)*)$", name)
    if not m:
        r["error"] = "unknown scenario"; return
    variant, mods = m.group(1), m.group(2)
    novpn, cell = "_novpn" in mods, "_cell" in mods
    ttl = (re.search(r"_ttl(\d+)", mods) or [None, ""])[1]
    r.update(variant=variant, vpn=not novpn, cell=cell, ttl=ttl or None)
    if novpn:
        r["vpn_stopped"] = stop_vpn()
        log(f"control without the VPN: stopped={r['vpn_stopped']}")
    else:
        r["vpn_up_start"] = ensure_vpn("before " + r["label"])
    adb(f"svc data {'enable' if cell else 'disable'}")
    time.sleep(5)
    lab = r["label"]
    sp = os.path.join(OUT, "logs", f"samples-{lab}.txt")
    samp = Sampler(sp); samp.start()
    lcf = os.path.join(OUT, "logs", f"logcat-{lab}.txt")
    dnow = adb("date +%s")
    lc = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "main,system,events,crash", "-T", f"{dnow}.000"],
                          stdout=open(lcf, "w"), stderr=subprocess.DEVNULL)
    APIDS[:] = [set(adb(f"pidof {PKG}; pidof {PKG}:vpn").split())]
    phases = []
    t_start = time.time()

    def phase(p):
        phases.append((p, time.time())); ctl(f"/mark?label={lab}:{p}"); log(f"--- {lab} phase {p}")

    phase("connect")
    adb("svc wifi disable"); time.sleep(3)
    ctl(f"/lock?variant={variant}" + (f"&ttl={ttl}" if ttl else ""))
    time.sleep(1)
    t_en = time.time()
    adb("svc wifi enable")
    st, r["t_captive_s"] = wait_wifi(lambda s: "CAPTIVE" in s["wifi"] or "VALIDATED" in s["wifi"] or "PARTIAL" in s["wifi"], 90, "wifi verdict")
    r["wifi_verdict"] = st["wifi"]; r["vpn_at_verdict"] = st["vpn"]; r["cell_at_verdict"] = st["cell"]
    wid = st["wifi_id"]
    r["wifi_netid"] = wid
    phase("notif")
    t = time.time(); sn = {}
    while time.time() - t < 20 and not sn:
        sn = signin_notification()
        if not sn:
            time.sleep(1)
    r["signin_notification"] = {k: v for k, v in sn.items()}
    r["t_signin_notif_s"] = round(time.time() - t_en, 1) if sn else None
    log(f"sign-in notification: {sn}")
    phase("client_pre")
    r["route_uid2000"] = {d: adb(f"ip route get {d} uid 2000 2>&1 | head -1") for d in (PORTAL_IP, "8.8.8.8")}
    r["route_uid2000_tun"] = "tun" in r["route_uid2000"]["8.8.8.8"]
    https = variant == "https"
    pu = f"{'https' if https else 'http'}://{PORTAL_HOST}/portal"
    pre = [("resolve", PORTAL_HOST), ("resolve", "connectivitycheck.gstatic.com"), ("resolve", "example.com"),
           ("get", "http://connectivitycheck.gstatic.com/generate_204"), ("get", pu), ("get", f"http://{PORTAL_IP}/portal"),
           ("get", "https://www.google.com/generate_204")]
    r["client_pre_vpn"] = cpnet(pre)
    log(f"client (default network, shell uid) before login: {r['client_pre_vpn']}")
    if wid:
        r["client_pre_wifi"] = cpnet(pre[:5], net=wid)
        log(f"client bound to Wi-Fi {wid} before login: {r['client_pre_wifi']}")
    if BROWSER:
        phase("browser_pre")
        r["browser_pre"] = browser(f"{lab}-browser-pre", f"http://example.com/?cp={lab}")
    phase("cpl_open")
    f = open_signin(r)
    r["cpl_shot"] = screenshot(f"{lab}-cpl")
    nodes = uidump("cpl")
    r["cpl_texts"] = [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")][:30]
    r["cpl_is_portal_app"] = bool(f and re.search(r"(?i)captiveportallogin", f))
    pe = portal_events(phases[-1][1], time.time())
    r["cpl_page_loaded"] = any(e["kind"] == "http" and e.get("status") == 200 and "wv)" in e.get("ua", "") for e in pe)
    r["cpl_portal_requests"] = [f"{e.get('method')} {e.get('host')}{e.get('path', '')[:60]} {e.get('status')} {'wv' if 'wv)' in e.get('ua', '') else e.get('ua', '')[:30]}"
                                for e in pe if e["kind"] == "http"][:20]
    r["cpl_tls_fail"] = sum(1 for e in pe if e["kind"] == "tls_fail")
    log(f"CaptivePortalLogin: focus {f}; page loaded {r['cpl_page_loaded']}; requests {r['cpl_portal_requests']}; texts {r['cpl_texts'][:10]}")
    phase("login")
    r["login_via"] = None
    if r["cpl_is_portal_app"]:
        n, t = find(nodes, ["LOG IN", "Portal Test Wi-Fi"], sub=True)
        x, y = center(n) if n else (W // 2, H // 2)
        adb(f"input tap {x} {y}")
        log(f"TAP login in CaptivePortalLogin at {x},{y} ({'node ' + t if n else 'screen centre'})")
        st, tv = wait_wifi(lambda s: "VALIDATED" in s["wifi"], 45, "validated after the in-app login")
        if tv is not None:
            r["login_via"] = "captiveportallogin"; r["t_validated_after_login_s"] = tv
        r["cpl_after_login_focus"] = focus()
        r["cpl_after_shot"] = screenshot(f"{lab}-cpl-after")
    if r["login_via"] is None:
        locked = ctl("/state").get("locked")
        r["login_inapp_reached_portal"] = locked is False
        ctl("/unlock?why=runner")
        rep = cpnet([("report", wid)], as_root=True) if wid else {}
        log(f"runner login (portal was locked: {locked}); reportNetworkConnectivity: {rep}")
        st, tv = wait_wifi(lambda s: "VALIDATED" in s["wifi"], 45, "validated after the runner login + report")
        if tv is not None:
            r["login_via"] = "runner+report"; r["t_validated_after_login_s"] = tv
        else:
            adb("svc wifi disable"); time.sleep(3); adb("svc wifi enable")
            st, tv = wait_wifi(lambda s: "VALIDATED" in s["wifi"], 60, "validated after a Wi-Fi reconnect")
            r["login_via"] = "runner+reconnect" if tv is not None else "never validated"
            r["t_validated_after_login_s"] = tv
    st = state_of(nets())
    r["wifi_after_login"] = st["wifi"]; r["vpn_after_login"] = st["vpn"]
    adb("input keyevent KEYCODE_HOME")
    phase("client_post")
    post = [("resolve", "example.com"), ("get", "http://example.com/"), ("get", "http://connectivitycheck.gstatic.com/generate_204"),
            ("get", "https://www.google.com/generate_204")]
    r["client_post_vpn"] = cpnet(post)
    log(f"client after login: {r['client_post_vpn']}")
    time.sleep(20)
    phase("client_post20")
    r["client_post20_vpn"] = cpnet(post)
    log(f"client 20 s after login: {r['client_post20_vpn']}")
    if BROWSER:
        phase("browser_post")
        r["browser_post"] = browser(f"{lab}-browser-post", f"http://example.org/?cp={lab}")
    phase("end")
    time.sleep(2)
    samp.stop.set(); samp.join(15)
    lc.terminate()
    t_end = time.time()
    for n_, c in (("netstack", "dumpsys network_stack 2>/dev/null | head -600"), ("conn", "dumpsys connectivity 2>/dev/null | head -400")):
        open(os.path.join(OUT, "logs", f"{n_}-{lab}.txt"), "w").write(adb(c, 60) + "\n")
    adb("am force-stop com.android.captiveportallogin; am force-stop com.google.android.captiveportallogin")
    ctl("/unlock?why=end")
    adb("svc data enable")
    if novpn:
        ensure_vpn("after the no-VPN control")
    r["phases"] = [(p, round(t - t_start, 1)) for p, t in phases]
    try:
        r["samples"] = analyze_samples(sp, phases)
        tr = r["samples"]["transitions"]
        r["wifi_states"] = [f"{x['phase']}:{x['to']}" for x in tr if x["kind"] == "wifi"][:30]
        r["vpn_states"] = [f"{x['phase']}:{x['to']}" for x in tr if x["kind"] == "vpn"][:30]
        snf = r["samples"]["signin_notif_first_t"]
        r["signin_notif_sampled_s"] = round(snf - t_en, 1) if snf else None
    except Exception as ex:
        r["samples_error"] = repr(ex)
    try:
        r["logcat_counts"], keep = analyze_logcat(lcf, phases)
        open(os.path.join(OUT, "logs", f"logsel-{lab}.txt"), "w").write("\n".join(keep) + "\n")
        subprocess.run(["gzip", "-f", lcf], timeout=120)
    except Exception as ex:
        r["logcat_error"] = repr(ex)
    pe = portal_events(t_start - 1, t_end)
    r["portal"] = summarize_portal(pe, phases)
    wifi_ip = None
    r["portal_dns_total"] = sum(sum(v.values()) for v in r["portal"]["dns"].values())
    log(f"{lab}: verdict {r['wifi_verdict']} in {r['t_captive_s']} s, notif {bool(sn)}, cpl {r['cpl_is_portal_app']} loaded "
        f"{r['cpl_page_loaded']}, login {r['login_via']} ({r.get('t_validated_after_login_s')} s), wifi {r.get('wifi_states')}, "
        f"vpn {r.get('vpn_states')}, portal dns {r['portal_dns_total']}")


# ---------------- Athena / Android settings variants (--athena, optional; empty = defaults, nothing changed) ----------------
# Tokens, comma separated: dns=<IPv4> (Athena's DNS server, DataStore dnsServer1, written before the first start),
# bl=1 (Athena's default DNS blocklists Malware Protection + Ad Protection: hosts.json + the downloaded list files, as
# blocklist.py, before the first start), aon=1 (Always-on VPN for Athena, no lockdown), lock=1 (Always-on + "Block
# connections without VPN"), pdns=off|opportunistic|<hostname> (Android Private DNS). Set once per job, after the install.
ATH = dict(t.split("=", 1) for t in A.athena.split(",") if "=" in t)
BL_LISTS = [("Malware Protection", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt"),
            ("Ad Protection", "https://small.oisd.nl")]
BL_CHECK = ["g.doubleclick.net", "pagead2.googleadservices.com", "doubleclick.net"]  # the first two are on small.oisd.nl


def jenc(s):
    """java.net.URLEncoder.encode(s, "UTF-8"), Athena's list cache file name (as blocklist.py)"""
    return "".join(c if c.isascii() and (c.isalnum() or c in ".-*_") else "+" if c == " " else "".join("%%%02X" % b for b in c.encode())
                   for c in s)


def ds_string_entry(key, val):
    kb, vb = key.encode(), val.encode()
    v = b"\x2a" + bytes([len(vb)]) + vb  # Value.string (field 5)
    e = b"\x0a" + bytes([len(kb)]) + kb + b"\x12" + bytes([len(v)]) + v
    return b"\x0a" + bytes([len(e)]) + e


def athena_presettings():
    """before Athena's first start: DataStore DNS server, blocklists, Private DNS"""
    S = {"tokens": ATH}
    F = f"/data/data/{PKG}/files"
    own = adb(f"su 0 stat -c %u:%g /data/data/{PKG}")
    if "dns" in ATH:
        p = os.path.join(OUT, "settings.preferences_pb")
        open(p, "wb").write(ds_string_entry("dnsServer1", ATH["dns"]))
        adbx(["push", p, f"{D}/sp.pb"], 30)
        S["dns_write"] = root(f"mkdir -p {F}/datastore && cp {D}/sp.pb {F}/datastore/settings.preferences_pb && chown -R {own} {F} "
                              f"&& chmod 600 {F}/datastore/settings.preferences_pb && restorecon -R {F} && ls -lZ {F}/datastore")
    if ATH.get("bl") == "1":
        cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                         "items": [{"title": t, "location": u, "state": "DENY"} for t, u in BL_LISTS], "exceptions": []}}
        hj = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(hj, "w"))
        adbx(["push", hj, f"{D}/hosts.json"], 60)
        cmd = f"mkdir -p {F} && cp {D}/hosts.json {F}/hosts.json"
        S["bl_files"] = {}
        for t, u in BL_LISTS:
            fn = jenc(u); lp = os.path.join(OUT, fn)
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "athena-test-farm (CI for github.com/Kin69/Athena)"})
                open(lp, "wb").write(urllib.request.urlopen(req, timeout=120).read())
            except Exception as ex:
                S["bl_files"][t] = f"download failed {ex!r}"; continue
            S["bl_files"][t] = os.path.getsize(lp)
            adbx(["push", lp, f"{D}/{fn}"], 300)
            cmd += f" && cp {D}/{fn} {F}/{fn}"
        cmd += f" && chown -R {own} {F} && chmod 700 {F} && chmod 600 {F}/* && restorecon -R {F}"
        S["bl_write"] = root(cmd, 120)[-200:]
    if "pdns" in ATH:
        v = ATH["pdns"]
        if v in ("off", "opportunistic"):
            adb(f"settings put global private_dns_mode {v}")
        else:
            adb(f"settings put global private_dns_mode hostname; settings put global private_dns_specifier {v}")
    S["private_dns"] = {k: adb(f"settings get global {k}") for k in ("private_dns_mode", "private_dns_specifier")}
    INFO["athena_settings"] = S
    log(f"settings before the first start: {S}")


def vpnalwayson(args):
    dex = os.path.join(HERE, "cpaon-dex", "classes.dex")
    if not os.path.exists(dex):
        tmp = os.path.join(HERE, "cpaon-dex"); os.makedirs(tmp, exist_ok=True)
        subprocess.run(["javac", "--release", "8", "-d", tmp, os.path.join(HERE, "VpnAlwaysOn.java")], check=True, capture_output=True, timeout=120)
        sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ""
        bts = sorted(os.listdir(os.path.join(sdk, "build-tools"))) if sdk and os.path.isdir(os.path.join(sdk, "build-tools")) else []
        d8 = next((os.path.join(sdk, "build-tools", b, "d8") for b in reversed(bts) if os.path.exists(os.path.join(sdk, "build-tools", b, "d8"))), "d8")
        subprocess.run([d8, "--min-api", "26", "--output", tmp, os.path.join(tmp, "VpnAlwaysOn.class")], check=True, capture_output=True, timeout=180)
        adbx(["push", dex, f"{D}/cpaon.dex"], 60)
    return " ".join(root(f"CLASSPATH={D}/cpaon.dex app_process /system/bin VpnAlwaysOn {args}", 60).split())[-300:]


def upstream_dns_seen():
    """destinations of DNS (53/853) flows from the Wi-Fi subnet in the runner's conntrack table"""
    try:
        o = subprocess.run("sudo conntrack -L 2>/dev/null | grep -E 'dport=(53|853) ' | grep 'src=192.168.77.'", shell=True,
                           capture_output=True, text=True, timeout=30).stdout
    except Exception as ex:
        return repr(ex)
    out = {}
    for l in o.splitlines():
        m = re.search(r"src=192\.168\.77\.\d+ dst=(\S+) sport=\d+ dport=(\d+)", l)
        if m:
            k = f"{m.group(1)}:{m.group(2)}"; out[k] = out.get(k, 0) + 1
    return out


def athena_postsettings():
    """after the VPN started on the open network: Always-on / lockdown; checks of the DNS server and blocklists"""
    S = INFO.setdefault("athena_settings", {"tokens": ATH})
    if ATH.get("aon") == "1" or ATH.get("lock") == "1":
        S["always_on"] = vpnalwayson(f"{PKG} {1 if ATH.get('lock') == '1' else 0}")
        time.sleep(5)
        S["vpn_after_always_on"] = ensure_vpn("after Always-on")
        S["always_on_secure"] = {k: adb(f"settings get secure {k}") for k in ("always_on_vpn_app", "always_on_vpn_lockdown")}
    subprocess.run("sudo conntrack -D -p udp --dport 53 -s 192.168.77.0/24 >/dev/null 2>&1", shell=True, timeout=30)
    S["check_resolve"] = cpnet([("resolve", f"cpchk{int(time.time())}.example.com")] + [("resolve", d) for d in BL_CHECK])
    S["upstream_dns_open"] = upstream_dns_seen()
    log(f"settings after the VPN start: {S}")
    save("running")


# ================= main =================
log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"))}
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data enable"):
    adb(c)
m = re.search(r"(\d+)x(\d+)", adb("wm size"))
if m:
    W, H = int(m.group(1)), int(m.group(2))
INFO["root"] = adb("su 0 id").startswith("uid=0")
if not INFO["root"]:
    save("fail: no su on this image"); sys.exit(0)
adb(f"mkdir -p {D} && chmod 777 {D}")
build_cpnet()
setup_browser()
UID = None
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    save("fail: install"); sys.exit(0)
PKG, UID = mm[0]
INFO.update(pkg=PKG, uid=UID, version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip())
INFO["wifi_link"] = adb("ip -4 addr show wlan0 | grep inet; ip route show table all | grep -m3 wlan0")
if PORTAL_IP.rsplit(".", 1)[0] + "." not in INFO["wifi_link"]:
    log(f"Wi-Fi is not on the portal TAP: {INFO['wifi_link']}")
    save("fail: Wi-Fi not on the portal TAP (wlan0 has no 192.168.77.x address)"); sys.exit(0)
INFO["captive_settings"] = {k: adb(f"settings get global {k}") for k in ("captive_portal_mode", "captive_portal_http_url",
                                                                          "captive_portal_https_url", "private_dns_mode")}
INFO["cpl_packages"] = adb("pm list packages | grep -i captiveportal")
log(f"wifi link {INFO['wifi_link']}; {INFO['captive_settings']}; {INFO['cpl_packages']}")
if ATH:
    athena_presettings()
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"dumpsys deviceidle whitelist +{PKG}")
adb(f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 120)[-120:]}")
time.sleep(5)
ok = start_vpn_ui()
INFO["vpn_started"] = ok
adb("input keyevent KEYCODE_HOME")
if not ok:
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logs", "logcat-start.txt"))
    save("fail: vpn not started"); sys.exit(0)
time.sleep(5)
INFO["route_uid2000"] = adb("ip route get 8.8.8.8 uid 2000 2>&1 | head -1")
INFO["client_open"] = cpnet([("resolve", "example.com"), ("get", "http://connectivitycheck.gstatic.com/generate_204")])
log(f"route {INFO['route_uid2000']}; client on the open network {INFO['client_open']}")
if ATH:
    athena_postsettings()
save("running")

for rep in range(1, A.reps + 1):
    for sc in [s.strip() for s in A.scenarios.split(",") if s.strip()]:
        label = f"{sc}-{rep}"
        r = {"scenario": sc, "rep": rep, "label": label}
        t = time.time()
        pid0 = adb(f"pidof {PKG}")
        log(f"=== {label}")
        try:
            sc_captive(r, sc)
        except Exception as ex:  # keep going: a broken scenario must not hide the others
            r["error"] = repr(ex)
            log(f"scenario error {label}: {ex!r}")
            ctl("/unlock?why=error"); adb("svc data enable"); adb("svc wifi enable")
        r["secs"] = round(time.time() - t, 1)
        r["pid0"], r["pid1"] = pid0, adb(f"pidof {PKG}")
        r["athena_crash_lines"] = [l for l in adb("logcat -b crash -d 2>/dev/null | tail -50", 30).splitlines() if PKG in l][:10]
        INFO["runs"].append(r)
        save("running")

adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logs", "logcat-end.txt"))
subprocess.run(["gzip", "-f", os.path.join(OUT, "logs", "logcat-end.txt")], timeout=120)
save("ok")

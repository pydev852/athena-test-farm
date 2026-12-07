#!/usr/bin/env python3
"""Ad blocking, Athena vs open-source competitors: one app, one configuration and one API level per emulator job
(workflow adsvs.yml). Same probes as ads1v1.py; the corpora are in data/adsvs.

usage: adsvs.py --fetch <lists-dir>        (host only: download every list file once per run)
       adsvs.py --app A --conf default|hagezi --apk F --build NAME --lists DIR --data DIR --probe BIN --probeapp APK --out DIR

Per job, on a fresh emulator: install the app and a code-less probe app (INTERNET only) -> baseline without a VPN ->
the app's configuration written as root before its first start (shared prefs / its own config files / list files, see
configure()) -> the app's VPN started (its launcher, the VPN permission given by appops so no consent dialog is needed;
dialogs tapped by text) -> wait until well-known ad names are blocked (canaries) -> probes.

All probes run as the probe app's uid (su <uid>,<uid>,3003), so every VPN sees an ordinary installed user app (some apps
leave system uids such as shell out of the VPN). DNS probes go to the DNS address the app's VPN network announces
(Athena 198.18.0.1, others their own). "Effective" blocking: a name counts as blocked if its DNS answer through the VPN is
blocked, or if a TLS handshake (SNI = the name) to the address the VPN's DNS gave fails while it worked without the VPN
(this is how connection-level blockers such as TrackerControl block).

Apps and configurations (conf "default" = what the app ships with or recommends for ad blocking; "hagezi" = HaGeZi Pro,
the list Athena's "Ad protection" uses, in the format the app reads; all list files are fetched once per run, see fetch()):
  athena   default: "Ad protection" = HaGeZi Pro (adblock format), the same as hagezi
           extreme: "Ad protection" + "Ads extreme" = HaGeZi Pro + Pro++ (adblock format)
  netguard default: "Block domain names" + the hosts file its default URL gives (StevenBlack unified)
           hagezi:  HaGeZi Pro as hosts lines (converted from wildcard-onlydomains, no hosts format exists), files/hosts.txt
  dnsnet   default: no list is preselected in its presets screen; "hagezi - Normal" (HaGeZi Multi Normal, adblock)
           hagezi:  its "hagezi - Pro" preset (the same URL and file as Athena)
  pdf      default: personalDNSfilter as shipped (it downloads 1Hosts Lite, StevenBlack, HaGeZi Pro wildcard itself)
           hagezi:  HaGeZi Pro, wildcard-onlydomains format (its own HaGeZi Pro format), as a local file:// URL
  tc       default: TrackerControl as shipped: blocking mode Minimal (DuckDuckGo safe-to-block trackers)
           hagezi:  blocking mode Standard with HaGeZi Pro (converted to hosts lines) as its hosts file
  rethink  default: RethinkDNS as shipped: DNS "RDNS Default" (sky.rethinkdns.com/rec, its recommended lists, server side)
           hagezi:  on-device blocklists with only "Multi Pro (HaGeZi)" (stamp 1:AAIQAA==, Rethink's own build of the list),
                    upstream Rethink's resolver without blocklists (the remote resolver's cache ignores the stamp, see SUMMARY)
"""
import argparse, hashlib, json, os, re, shlex, sqlite3, statistics, subprocess, sys, threading, time, urllib.request, \
    zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
D = "/data/local/tmp/p2f"
UA = "athena-test-farm (CI for github.com/Kin69/Athena)"
HZ = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
PRO_ABP = HZ + "adblock/pro.txt"
PRO_WILD = HZ + "wildcard/pro-onlydomains.txt"
# HaGeZi publishes no hosts format any more; NetGuard and TrackerControl read only "<ip> <name>" lines, so their copy is
# made here from the wildcard-onlydomains file of the same build ("0.0.0.0 <domain>" per domain)
PRO_HOSTS = "converted:hosts-from:" + PRO_WILD
MULTI_ABP = HZ + "adblock/multi.txt"
PROPLUS_ABP = HZ + "adblock/pro.plus.txt"
SB = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
ALL_LISTS = [PRO_ABP, PROPLUS_ABP, PRO_WILD, MULTI_ABP, SB]
PKGS = {"athena": "com.kin.athena", "netguard": "eu.faircode.netguard", "dnsnet": "dev.clombardo.dnsnet",
        "pdf": "dnsfilter.android", "tc": "net.kollnig.missioncontrol", "rethink": "com.celzero.bravedns"}
RETHINK_STAMP = "1:AAIQAA=="  # filetag value 107 "Multi Pro (HaGeZi)" only (checked with max.rethinkdns.com/b64tolist)
RETHINK_BLOCKFREE = "https://sky.rethinkdns.com/dns-query"  # Rethink's resolver without any blocklist
RETHINK_DL = "https://dl.rethinkdns.com/"
CORPORA = ["exodus", "sdkstatic", "turtlecute", "cname", "control"]
BAD_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
CANARY = ["pagead2.googlesyndication.com", "googleads.g.doubleclick.net", "securepubads.g.doubleclick.net",
          "ib.adnxs.com", "ads.pubmatic.com", "app.adjust.com"]
LOGRX = {"athena": r"Domain rules loaded[^\n]*",
         "netguard": r"\d+ hosts read|Hosts file use=[^\n]*",
         "tc": r"(?i)(hosts file|hosts read|hosts [a-z ]*(load|pars)|tracker ?list)[^\n]*",
         "dnsnet": r"(?i)(rule|filter|blocklist)[^\n]{0,60}(load|databas|count|read|parse)[^\n]*",
         "pdf": r"(?i)(filter|hosts|entries)[^\n]{0,80}(load|updat|entries|downloaded)[^\n]*",
         "rethink": r"(?i)(stamp|blocklist|rethinkdns\.com|endpoint)[^\n]*"}


def jenc(s):
    """java.net.URLEncoder.encode(s, "UTF-8")"""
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
    for u in ALL_LISTS:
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
        b = open(f, "rb").read()
        head = b[:3000].decode("utf-8", "replace")
        ver = re.findall(r"(?im)^[#!]\s*(Version|Last modified|Date|Number of[^:]*|Title)\s*:\s*(.*)$", head)
        meta[u] = {"file": os.path.basename(f), "bytes": len(b), "lines": b.count(b"\n"),
                   "sha256": hashlib.sha256(b).hexdigest(), "header": [f"{k}: {v.strip()}" for k, v in ver][:6]}
        print(u, meta[u], flush=True)
    src = open(os.path.join(d, jenc(PRO_WILD)), "rb").read().decode("utf-8", "replace").splitlines()
    out = [("# " + l.lstrip("#").strip()) if l.startswith("#") else "0.0.0.0 " + l.strip() for l in src if l.strip()]
    f = os.path.join(d, "hagezi-pro-hosts-converted.txt")
    open(f, "w").write("\n".join(out) + "\n")
    b = open(f, "rb").read()
    meta[PRO_HOSTS] = {"file": os.path.basename(f), "bytes": len(b), "lines": b.count(b"\n"), "sha256": hashlib.sha256(b).hexdigest(),
                       "header": meta[PRO_WILD]["header"], "converted_from": PRO_WILD}
    print(PRO_HOSTS, meta[PRO_HOSTS], flush=True)
    # RethinkDNS on-device blocklists (what its "Download blocklists" fetches; stored uncompressed)
    rd = os.path.join(d, "rethink")
    os.makedirs(rd, exist_ok=True)
    rm = {}
    for path, fn in (("blocklists", "filetag.json"), ("basicconfig", "basicconfig.json"), ("rank?compressed", "rd.txt"),
                     ("trie?compressed", "td.txt")):
        for i in range(4):
            try:
                req = urllib.request.Request(RETHINK_DL + path, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=300) as r, open(os.path.join(rd, fn), "wb") as o:
                    while True:
                        c = r.read(1 << 20)
                        if not c:
                            break
                        o.write(c)
                break
            except Exception as e:
                print(f"fetch {path} try {i}: {e!r}", flush=True)
                time.sleep(10)
        b = open(os.path.join(rd, fn), "rb").read()
        rm[fn] = {"bytes": len(b), "md5": hashlib.md5(b).hexdigest()}
    bc = json.load(open(os.path.join(rd, "basicconfig.json")))
    rm["timestamp"] = int(str(bc["timestamp"]).split("/")[-1])
    rm["md5_ok"] = {"td": bc.get("tdmd5") == rm["td.txt"]["md5"], "rd": bc.get("rdmd5") == rm["rd.txt"]["md5"],
                    "ft": bc.get("ftmd5") == rm["filetag.json"]["md5"]}
    ft = json.load(open(os.path.join(rd, "filetag.json")))
    rm["list_107"] = {k: ft.get("107", {}).get(k) for k in ("vname", "url", "entries")}
    meta["rethink_local"] = rm
    print("rethink", rm, flush=True)
    json.dump(meta, open(os.path.join(d, "meta.json"), "w"), indent=1)


ap = argparse.ArgumentParser()
ap.add_argument("--fetch")
ap.add_argument("--app", choices=sorted(PKGS))
ap.add_argument("--conf", choices=["default", "hagezi", "extreme"])
ap.add_argument("--apk")
ap.add_argument("--build")
ap.add_argument("--lists")
ap.add_argument("--data")
ap.add_argument("--probe")
ap.add_argument("--probeapp")
ap.add_argument("--out")
ap.add_argument("--ready-timeout", type=int, default=480)
A = ap.parse_args()
if A.fetch:
    fetch(A.fetch)
    sys.exit(0)

APP, CONF = A.app, A.conf
OUT = os.path.abspath(A.out)
for d in ("", "ui", "tombstones", "raw", "shots"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
INFO = {"build": A.build, "app": APP, "conf": CONF, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID")}
RES = {"settings": []}
LMETA = json.load(open(os.path.join(A.lists, "meta.json")))


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def setting(s):
    """what was enabled, for the summary"""
    RES["settings"].append(s)
    log("SETTING " + s)


def adb(cmd, to=40):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb(f"su 0 sh -c {shlex.quote(cmd)}", to)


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


SHOT = [0]


def shot(tag):
    if APP == "dnsnet":
        return  # see kick()
    SHOT[0] += 1
    adbx(["exec-out", "screencap", "-p"], 30, os.path.join(OUT, "shots", f"{SHOT[0]:02d}-{tag}.png"))


# ---------------- network / UI helpers ----------------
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
                                "dns": [x.strip().lstrip("/") for x in dns.group(1).split(",") if x.strip()] if dns else [],
                                "validated": "VALIDATED" in l, "line": l[:900]}
    return nets


def app_vpn(uid):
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


def launcher(pkg):
    o = adb(f"cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER {pkg}")
    l = [x for x in o.splitlines() if "/" in x]
    return l[-1].strip() if l else None


def launch():
    c = launcher(PKG)
    log(f"launch {c}: {adb(f'am start -W -n {c}', 60)[-160:] if c else 'no launcher'}")


KICKS = [0]


def kick():
    """the app's own way to switch its VPN on, besides the launcher"""
    KICKS[0] += 1
    if APP == "dnsnet" and KICKS[0] <= 2:
        # DNSNet: its START broadcast without opening its UI (with the UI on screen the emulator froze twice right after
        # the VPN start); as root, so the receiver may start its foreground service
        log("dnsnet START broadcast (no UI): " + root(f"am broadcast --receiver-foreground -a {PKG}.START -n {PKG}/.ActionReceiver", 30)[-160:])
        return
    launch()
    if APP == "dnsnet":
        time.sleep(4)
        log("dnsnet START broadcast: " + adb(f"am broadcast -a {PKG}.START -n {PKG}/.ActionReceiver", 30)[-160:])


# texts tapped (in this order) when the app's UI is in front; app specific first
APP_TAPS = {"rethink": ["start"], "netguard": [], "tc": [], "pdf": [], "dnsnet": ["Start", "Connect"], "athena": []}
APP_NO_TAPS = {"pdf": ["Close"]}  # personalDNSfilter's CLOSE button quits the app
GENERIC_TAPS = ["Allow", "OK", "Ok", "Got it", "Continue", "Accept", "I agree", "Agree", "Done", "Skip", "Dismiss", "Close",
                "Not now", "Later", "No thanks", "Next", "Get Started", "Get started"]


def start_vpn_athena(pkg, uid):
    """as ads1v1.py: the shield button in the top bar"""
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    act = "com.kin.athena.presentation.MainActivity"
    adb(f"am start -W -n {pkg}/{act}", 60)
    time.sleep(3)
    shield_taps = relaunches = 0
    for i in range(60):
        f = focus()
        up = app_vpn(uid)
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
            return True
        nodes = uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        log(f"UI {i} focus={f} fg={fg} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:20]}")
        if system_dialog(nodes, f, fg):
            pass
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am start -W -n {pkg}/{act}", 60); time.sleep(5)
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
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{act}", 60)
        time.sleep(2.5)
    return bool(app_vpn(uid))


def system_dialog(nodes, f, fg):
    """VPN consent, runtime permission, battery optimisation, ANR dialogs; True if one was handled"""
    anr, _ = find(nodes, ["Wait"])
    if anr and any("isn't responding" in n.get("text", "") for n in nodes):
        x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        RES.setdefault("anr_dialogs", 0); RES["anr_dialogs"] += 1
        return True
    if "com.android.vpndialogs" in f:
        n, t = find(nodes, ["OK", "Allow"])
        if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        return True
    if "GrantPermissions" in f or "permissioncontroller" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "While using the app"])
        if n: tap("permissioncontroller", n, "permission " + t, fg)
        return True
    if "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "Settings$" not in f):
        n, t = find(nodes, ["Allow", "ALLOW", "OK"])
        if n:
            tap("com.android.settings", n, "battery " + t, fg)
        else:
            adb("input keyevent KEYCODE_BACK"); log("BACK out of settings")
        return True
    return False


def start_vpn_generic(pkg, uid):
    kick()
    time.sleep(4)
    shot("after-kick")
    kicks = 1
    last_start = [0.0]
    for i in range(70):
        f = focus()
        up = app_vpn(uid)
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
            shot("vpn-up")
            return True
        nodes = uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        log(f"UI {i} focus={f} fg={fg} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:25]}")
        if i in (2, 8, 20):
            shot(f"ui-{i}")
        if system_dialog(nodes, f, fg):
            pass
        elif pkg in f or fg == pkg:
            n, t = find(nodes, APP_TAPS.get(APP, []) + [g for g in GENERIC_TAPS if g not in APP_NO_TAPS.get(APP, [])])
            sw = [x for x in nodes if x.get("resource-id", "").endswith(":id/swEnabled") and x.get("checked") == "false"]
            if not n and sw and not up:
                n, t = sw[0], "start"  # NetGuard / TrackerControl: the on/off switch in the action bar
            st = bool(n) and t.lower() in ("start", "connect")
            if n and st and (up or time.time() - last_start[0] < 15):
                log(f"{t} tapped {time.time() - last_start[0]:.0f} s ago; waiting")
            elif n:
                tap(pkg, n, f"{APP} {t}", fg)
                if st:
                    last_start[0] = time.time()
            elif not up and i and i % 12 == 0 and kicks < 5:
                kicks += 1; kick()
        elif APP == "dnsnet" and i < 16:
            if i == 8:
                kick()  # the second UI-less try
        else:
            log(f"focus elsewhere ({f}); kick")
            if kicks < 6:
                kicks += 1; kick()
        time.sleep(2.5)
    shot("vpn-timeout")
    return bool(app_vpn(uid))


# ---------------- probes (as the probe app's uid) ----------------
def asu(cmd, to=600):
    return adb(f"su {PU},{PU},3003 sh -c {shlex.quote(cmd)}", to)


def push_lines(name, lines):
    p = os.path.join(OUT, "raw", name + ".in")
    open(p, "w").write("".join(l + "\n" for l in lines))
    adbx(["push", p, f"{D}/{name}.in"], 60)
    adb(f"chmod 644 {D}/{name}.in")
    return f"{D}/{name}.in"


def probe(name, cmd, lines, to=900):
    """runs adprobe <cmd> as the probe uid for lines, saves raw/<name>.jsonl, returns {key: result}"""
    if not lines:
        return {}
    f = push_lines(name, lines)
    t1 = time.time()
    # output to a file under an on-device time limit, so a hang keeps the results so far
    o = asu(f"SSL_CERT_DIR=/system/etc/security/cacerts timeout {to - 20} {D}/adprobe {cmd} {f} > {D}/{name}.out 2>&1; echo exit=$?", to + 30)
    if "exit=124" in o:
        log(f"PROBE {name}: hit the {to - 20} s limit")
        RES.setdefault("probe_timeouts", []).append(name)
    o = root(f"cat {D}/{name}.out", 120)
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


def first_ip(j):
    return next(a for a in addrs(j) if a not in BAD_IPS)


def ping_resolve(names):
    """the system resolver (netd) for the probe uid: ping's PING line"""
    r = {}
    for n in names:
        o = asu(f"ping -c 1 -W 1 {n} 2>&1 | head -2", 20)
        m = re.search(r"PING \S+ \(([^)]+)\)", o)
        r[n] = {"n": n, "a": [m.group(1)] if m else [], "rc": "Success" if m else ("unknown host" if "unknown host" in o else o[:60])}
        if not m and "unknown host" not in o:
            r[n]["err"] = o[:80]
    return r


def lat_stats(res):
    ms = sorted(j["ms"] for j in res.values() if resolved(j) and isinstance(j.get("ms"), (int, float)))
    if not ms:
        return None
    return {"n": len(ms), "of": len(res), "median_ms": statistics.median(ms), "p95_ms": ms[min(len(ms) - 1, int(round(0.95 * (len(ms) - 1))))],
            "mean_ms": round(statistics.mean(ms), 1)}


def app_cpu_ticks():
    """utime+stime (clock ticks) of all the app's processes"""
    o = root(f"for p in $(pidof {PKG} {PKG}:remote {PKG}:service 2>/dev/null); do cat /proc/$p/stat; done; "
             f"for p in $(ps -A -o PID,NAME | grep {PKG} | awk '{{print $1}}'); do cat /proc/$p/stat; done", 30)
    seen, t = set(), 0
    for l in o.splitlines():
        f = l.rsplit(")", 1)
        if len(f) != 2:
            continue
        pid = l.split()[0]
        if pid in seen:
            continue
        seen.add(pid)
        x = f[1].split()
        t += int(x[11]) + int(x[12])
    return t


def pss_kb():
    mi = adb(f"dumpsys meminfo {PKG}", 60)
    return sum(int(x) for x in re.findall(r"TOTAL PSS:\s+(\d+)", mi)) or sum(int(x) for x in re.findall(r"^\s*TOTAL\s+(\d+)", mi, re.M)) or None


def meminfo():
    mi = adb(f"dumpsys meminfo {PKG}", 60)
    g = lambda rx: sum(int(x) for x in re.findall(rx, mi)) or None
    return {"pss_kb": g(r"TOTAL PSS:\s+(\d+)"), "rss_kb": g(r"TOTAL RSS:\s+(\d+)"), "java_heap_kb": g(r"Java Heap:\s+(\d+)"),
            "native_heap_kb": g(r"Native Heap:\s+(\d+)"), "t": round(time.time(), 1)}


MEMS = []
MEMSTOP = threading.Event()


def mem_sampler():
    while not MEMSTOP.is_set():
        try:
            MEMS.append(meminfo())
        except Exception as e:
            log(f"mem sample failed {e!r}")
        MEMSTOP.wait(30)


def bstats_start(tag):
    """battery stats are only recorded while the (emulated) device is on battery"""
    adb("dumpsys battery unplug")
    adb("dumpsys batterystats --reset")
    return {"tag": tag, "t": time.time(), "cpu": app_cpu_ticks()}


def bstats_end(st):
    wall = time.time() - st["t"]
    cpu = (app_cpu_ticks() - st["cpu"]) / 100
    ck = adb("dumpsys batterystats --checkin", 120)
    hr = adb("dumpsys batterystats", 180)
    al = adb("dumpsys alarm", 60)
    adb("dumpsys battery reset")
    open(os.path.join(OUT, f"batterystats-{st['tag']}.txt"), "w").write(hr + "\n")
    open(os.path.join(OUT, f"batterystats-checkin-{st['tag']}.txt"), "w").write(ck + "\n")
    open(os.path.join(OUT, f"alarm-{st['tag']}.txt"), "w").write(al + "\n")
    rows = [l.split(",") for l in ck.splitlines() if l.startswith("9," + str(UID) + ",")]
    r = {"wall_s": round(wall, 1), "cpu_s": round(cpu, 2), "cpu_pct": round(100 * cpu / wall, 2) if wall else None}
    nt = [x for x in rows if len(x) > 8 and x[3] == "nt"]
    if nt:  # mobile rx, mobile tx, wifi rx, wifi tx bytes, ...
        v = [int(a) for a in nt[0][4:8]]
        r["net_rx_bytes"], r["net_tx_bytes"] = v[0] + v[2], v[1] + v[3]
    wl = [x for x in rows if len(x) > 6 and x[3] == "wl"]
    r["wakelocks"] = len(wl)
    tot = cnt = 0
    for x in wl:  # name, full ms, f, count, partial ms, p, count, ...
        for i in range(5, len(x) - 2, 3):
            if x[i + 1] in ("f", "p", "w", "bp") and x[i].isdigit() and x[i + 2].isdigit():
                tot += int(x[i]); cnt += int(x[i + 2])
    r["wakelock_ms"], r["wakelock_count"] = tot, cnt
    jb = [x for x in rows if len(x) > 6 and x[3] == "jb"]
    r["jobs"] = sum(int(x[6]) for x in jb if len(x) > 6 and x[6].isdigit())
    cp = [x for x in rows if len(x) > 5 and x[3] == "cpu"]
    if cp:
        r["bs_cpu_user_ms"], r["bs_cpu_sys_ms"] = int(cp[0][4]), int(cp[0][5])
    appid = int(UID) % 100000
    m = re.search(r"Estimated power use \(mAh\):(.*?)\n\s*\n", hr, re.S)
    if m:
        u = re.search(rf"UID u0a{appid - 10000}:\s*([\d.]+)", m.group(1))
        tot_ = re.search(r"Computed drain:\s*([\d.]+)", m.group(1))
        r["power_mah_estimate"] = float(u.group(1)) if u else 0.0
        r["power_total_mah_estimate"] = float(tot_.group(1)) if tot_ else None
    a = re.search(rf"u0a{appid - 10000}:{re.escape(PKG)}[^\n]*\n((?:\s+.*\n){{0,6}})", al)
    w = re.findall(r"(\d+) wakeups?", a.group(0)) if a else []
    r["alarm_wakeups"] = sum(int(x) for x in w) if w else 0
    r["alarm_block"] = a.group(0)[:300] if a else None
    return r


def disk_kb():
    o = root(f"du -sk /data/data/{PKG} /data/media/0/Android/data/{PKG} $(dirname $(pm path {PKG} | head -1 | cut -d: -f2)) 2>/dev/null", 60)
    v = [int(l.split()[0]) for l in o.splitlines() if l.split() and l.split()[0].isdigit()]
    return {"data_kb": v[0] if v else None, "external_kb": v[1] if len(v) > 2 else 0, "code_kb": v[-1] if v else None, "raw": o[-300:]}


def pct(v, q):
    v = sorted(v)
    return v[min(len(v) - 1, int(round(q * (len(v) - 1))))] if v else None


def speed_suite(tag, dns):
    """the same speed probes without and with the VPN: page timings, download/upload, 50 parallel fetches"""
    out = {}
    tm = probe(f"{tag}_timing", f"timing -s {dns}:53 -t 15s", SITES, 900)
    okk = [j for j in tm.values() if j.get("res") == "ok"]
    for k in ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "ms"):
        v = [j[k] for j in okk if isinstance(j.get(k), (int, float))]
        out[k] = {"median": pct(v, 0.5), "p95": pct(v, 0.95), "n": len(v)}
    out["sites_ok"], out["sites"] = len(okk), len(SITES)
    x = probe(f"{tag}_xfer", f"xfer -s {dns}:53 -n 3 -t 90s", XFER, 1200)
    xr = [json.loads(l) for l in open(os.path.join(OUT, "raw", f"{tag}_xfer.jsonl")) if l.startswith("{")]
    for kind in ("down", "up"):
        v = [j["mbps"] for j in xr if j.get("kind") == kind and j.get("mbps")]
        out[kind + "_mbps"] = {"median": round(pct(v, 0.5), 2) if v else None, "runs": [round(a, 2) for a in v],
                               "failed": sum(1 for j in xr if j.get("kind") == kind and j.get("res") != "ok")}
    t1 = time.time()
    pr = probe(f"{tag}_par50", f"fetch -s {dns}:53 -c 50 -k -t 30s", PAR, 600)
    out["par50"] = {"wall_s": round(time.time() - t1, 2), "ok": sum(1 for j in pr.values() if j.get("res") == "ok"),
                    "n": len(PAR), "failed": sorted({u for u, j in pr.items() if j.get("res") != "ok"})[:20],
                    "max_ms": max([j.get("ms", 0) for j in pr.values()] or [0])}
    # fetch returns one line per URL; duplicate URLs share a key, so count lines
    pl = [json.loads(l) for l in open(os.path.join(OUT, "raw", f"{tag}_par50.jsonl")) if l.startswith("{")]
    out["par50"]["ok"], out["par50"]["lines"] = sum(1 for j in pl if j.get("res") == "ok"), len(pl)
    out["par50"]["slowest_ms"] = max([j.get("ms", 0) for j in pl] or [0])
    return out


# ---------------- app configuration (as root, before the first start) ----------------
def xml_prefs(d):
    esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    o = ["<?xml version='1.0' encoding='utf-8' standalone='yes' ?>", "<map>"]
    for k, v in d.items():
        if isinstance(v, bool):
            o.append(f'    <boolean name="{k}" value="{str(v).lower()}" />')
        elif isinstance(v, tuple):  # ("long", n)
            o.append(f'    <{v[0]} name="{k}" value="{v[1]}" />')
        elif isinstance(v, int):
            o.append(f'    <int name="{k}" value="{v}" />')
        else:
            o.append(f'    <string name="{k}">{esc(v)}</string>')
    o.append("</map>")
    return "\n".join(o) + "\n"


def put_private(rel, local):
    """a file into /data/data/<pkg>/<rel>, owned by the app"""
    tmp = f"{D}/put-{os.path.basename(rel)}"
    adbx(["push", local, tmp], 300)
    adb(f"am force-stop {PKG}")  # a running process would keep (and write back) its own copy of the prefs
    dd = f"/data/data/{PKG}"
    own = root(f"stat -c %u:%g {dd}")
    dirn = os.path.dirname(f"{dd}/{rel}")
    r = root(f"mkdir -p {dirn} && cp {tmp} {dd}/{rel} && chown {own} {dirn} {dd}/{rel} && chmod 771 {dirn} && chmod 660 {dd}/{rel} "
             f"&& restorecon -R {dirn} && rm {tmp} && ls -lnZ {dd}/{rel}")
    log(f"put {rel}: {r[-200:]}")


def put_prefs(name, d):
    p = os.path.join(OUT, name)
    open(p, "w").write(xml_prefs(d))
    put_private(f"shared_prefs/{name}", p)


def put_external(rel, local):
    """a file into the app's external files dir (/sdcard/Android/data/<pkg>/files/<rel>), through the FUSE path so the
    owner is the app"""
    dst = f"/sdcard/Android/data/{PKG}/files/{rel}"
    adb(f"mkdir -p {os.path.dirname(dst)}")
    r = adbx(["push", local, dst], 300)
    low = f"/data/media/0/Android/data/{PKG}/files/{rel}"
    top = f"/data/media/0/Android/data/{PKG}"
    # pushed by adb they belong to shell; the app must own them (apps reach their Android/data dir on the lower fs)
    root(f"chown -R {UID}:1078 {top} && find {top} -type d -exec chmod 2770 {{}} + && find {top} -type f -exec chmod 660 {{}} +")
    log(f"put external {rel}: {r[-120:]} | {root(f'ls -lnZ {low}; ls -lnd /data/media/0/Android/data/{PKG} /data/media/0/Android/data/{PKG}/files')}")


def lfile(u):
    return os.path.join(A.lists, LMETA[u]["file"])


def use_list(u, how):
    RES.setdefault("list_files", {})[u] = dict(LMETA[u], used_as=how)


def vcode():
    m = re.search(r"versionCode=(\d+)", INFO.get("version_code", ""))
    return int(m.group(1)) if m else 0


def configure():
    if APP == "athena":
        urls = [PRO_ABP] + ([PROPLUS_ABP] if CONF == "extreme" else [])
        cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                         "items": [{"title": u, "location": u, "state": "DENY"} for u in urls], "exceptions": []}}
        p = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(p, "w"))
        put_private("files/hosts.json", p)
        for u in urls:
            put_private("files/" + jenc(u), lfile(u))
            use_list(u, "files/" + jenc(u))
        setting("Athena 'Ad protection' switch on: HaGeZi Pro (adblock format)" + (" + 'Ads extreme' switch on: HaGeZi Pro++ (adblock format)" if CONF == "extreme" else "")
                + "; the list files the switches download (the same entries in files/hosts.json), pushed as root before the first start, as the ads-1v1 harness did")
    elif APP == "netguard":
        u = SB if CONF == "default" else PRO_HOSTS
        put_prefs("eu.faircode.netguard_preferences.xml",
                  {"enabled": True, "initialized": True, "version": vcode(), "filter": True, "use_hosts": True,
                   "whitelist_wifi": False, "whitelist_other": False, "hosts_url": "https://www.netguard.me/hosts"})
        put_private("files/hosts.txt", lfile(u))
        use_list(u, "files/hosts.txt")
        setting("NetGuard: VPN on; Advanced options: 'Filter traffic' on, 'Block domain names' on; Defaults: 'Block Wi-Fi' and "
                "'Block mobile' off (allow apps by default, so only listed domains are blocked)")
        setting("NetGuard hosts file: " + ("its default download URL (https://www.netguard.me/hosts -> " + SB + ", StevenBlack unified)"
                                            if CONF == "default" else "HaGeZi Pro converted to hosts lines ('0.0.0.0 <domain>' from " + PRO_WILD + "; HaGeZi has no hosts format and NetGuard reads only hosts lines)") + " as files/hosts.txt")
    elif APP == "tc":
        mode = "minimal" if CONF == "default" else "standard"
        prefs = {"enabled": True, "initialized": True, "version": vcode(), "onboarding_version": 2, "filter": True,
                 "blocking_mode": mode}
        if CONF == "hagezi":
            prefs["use_hosts"] = True
            put_private("files/hosts.txt", lfile(PRO_HOSTS))
            use_list(PRO_HOSTS, "files/hosts.txt (merged hosts file)")
        put_prefs("net.kollnig.missioncontrol_preferences.xml", prefs)
        setting(f"TrackerControl: VPN on, onboarding done, blocking mode '{mode}'" + (" (its default)" if CONF == "default" else ""))
        setting("TrackerControl hosts: " + ("its bundled StevenBlack hosts file (not used for blocking in Minimal mode)" if CONF == "default"
                                            else "HaGeZi Pro converted to hosts lines ('0.0.0.0 <domain>' from " + PRO_WILD + ") as its merged hosts file (files/hosts.txt), 'Enable hosts file' on"))
    elif APP == "dnsnet":
        u = MULTI_ABP if CONF == "default" else PRO_ABP
        title = "hagezi - Normal" if CONF == "default" else "hagezi - Pro"
        cfg = {"version": 1, "minorVersion": 3, "autoStart": False,
               "hosts": {"enabled": True, "automaticRefresh": False, "items": [{"title": title, "location": u, "state": "DENY"}],
                         "exceptions": []}}
        p = os.path.join(OUT, "settings.json"); json.dump(cfg, open(p, "w"))
        put_private("files/settings.json", p)
        put_prefs("dev.clombardo.dnsnet_preferences.xml", {"setupComplete": True, "NotificationPermissionDenied": True})
        put_external(jenc(u), lfile(u))
        use_list(u, "external files/" + jenc(u))
        setting(f"DNSNet: presets screen choice '{title}' ({u}); other settings default (DNS servers: network's)"
                + ("; DNSNet preselects nothing, Normal picked as the middle 'should not lead to restrictions' option" if CONF == "default" else ""))
    elif APP == "pdf":
        if CONF == "default":
            setting("personalDNSfilter as shipped: its default filter URLs switched on (1Hosts Lite, StevenBlack ad&malware, "
                    "HaGeZi Pro wildcard via jsdelivr), downloaded by the app itself on its first start")
        else:
            conf = zipfile.ZipFile(A.apk).read("assets/dnsfilter.conf").decode("utf-8", "replace")
            wd = "/storage/emulated/0/Android/data/dnsfilter.android/files/PersonalDNSFilter"
            rep = {"filterAutoUpdateURL": f"file://{wd}/hagezi-pro-onlydomains.txt", "filterAutoUpdateURL_IDs": "HageziPro",
                   "filterAutoUpdateURL_categories": "Hagezi", "filterAutoUpdateURL_switchs": "true"}
            o = []
            for l in conf.splitlines():
                k = l.split("=")[0].strip()
                o.append(f"{k} = {rep[k]}" if k in rep and "=" in l and not l.lstrip().startswith("#") else l)
            p = os.path.join(OUT, "dnsfilter.conf"); open(p, "w").write("\n".join(o) + "\n")
            put_external("PersonalDNSFilter/dnsfilter.conf", p)
            put_external("PersonalDNSFilter/hagezi-pro-onlydomains.txt", lfile(PRO_WILD))
            use_list(PRO_WILD, "file:// filter URL in its work dir")
            setting("personalDNSfilter: filter URLs replaced by one: HaGeZi Pro wildcard-onlydomains (" + PRO_WILD + ") as a local file:// URL; rest as shipped")
    elif APP == "rethink":
        put_prefs("com.celzero.bravedns_preferences.xml", {"is_first_time_launch": False})
        if CONF == "default":
            setting("RethinkDNS as shipped: mode DNS + Firewall, DNS 'Rethink DNS' with its default endpoint 'RDNS Default' "
                    "(https://sky.rethinkdns.com/rec = its 'recommended' blocklists, resolved server side); welcome screens skipped")
        else:
            launch(); time.sleep(15)
            adb(f"am force-stop {PKG}"); time.sleep(2)
            dbd = f"/data/data/{PKG}/databases"
            root(f"rm -f {D}/rdb*; cp {dbd}/bravedns.db {D}/rdb.db; [ -f {dbd}/bravedns.db-wal ] && cp {dbd}/bravedns.db-wal {D}/rdb.db-wal; chmod 666 {D}/rdb*")
            ldb = os.path.join(OUT, "rdb.db")
            for sx in ("", "-wal"):
                if os.path.exists(ldb + sx):
                    os.remove(ldb + sx)
                adbx(["pull", f"{D}/rdb.db{sx}", ldb + sx], 60)
            try:
                c = sqlite3.connect(ldb)
                before = c.execute("select name,url,isActive from RethinkDnsEndpoint").fetchall()
                c.execute("update RethinkDnsEndpoint set isActive = 0")
                c.execute("update RethinkDnsEndpoint set url = ?, isActive = 1, blocklistCount = 0 where name = 'RDNS Plus'", (RETHINK_BLOCKFREE,))
                c.commit()
                c.execute("pragma wal_checkpoint(TRUNCATE)")
                c.execute("pragma journal_mode=DELETE")
                after = c.execute("select name,url,isActive from RethinkDnsEndpoint").fetchall()
                c.close()
                RES["rethink_db"] = {"before": before, "after": after}
                adbx(["push", ldb, f"{D}/rdb-new.db"], 60)
                own = root(f"stat -c %u:%g {dbd}/bravedns.db")
                log("rethink db: " + root(f"cp {D}/rdb-new.db {dbd}/bravedns.db && rm -f {dbd}/bravedns.db-wal {dbd}/bravedns.db-shm && "
                                          f"chown {own} {dbd}/bravedns.db && chmod 660 {dbd}/bravedns.db && restorecon {dbd}/bravedns.db && ls -lnZ {dbd}"))
            except Exception as e:
                RES["rethink_db_error"] = repr(e)
                log(f"rethink db edit failed: {e!r}")
            rm = LMETA["rethink_local"]
            ts = rm["timestamp"]
            for fn in ("filetag.json", "basicconfig.json", "rd.txt", "td.txt"):
                put_private(f"files/local_blocklist/{ts}/{fn}", os.path.join(A.lists, "rethink", fn))
            root(f"chown -R $(stat -c %u:%g /data/data/{PKG}) /data/data/{PKG}/files/local_blocklist && chmod -R u+rwX,g+rwX /data/data/{PKG}/files/local_blocklist")
            RES["list_files"] = {"rethink on-device blocklists": rm}
            put_prefs("com.celzero.bravedns_preferences.xml",
                      {"is_first_time_launch": False, "enable_local_list": True, "local_block_list_stamp": RETHINK_STAMP,
                       "local_block_list_count": 1, "local_block_list_downloaded_time": ("long", ts),
                       "connected_dns_name": "RDNS Plus"})
            setting(f"RethinkDNS: 'On-device blocklists' on, with only 'Multi Pro (HaGeZi)' selected (stamp {RETHINK_STAMP}; Rethink's "
                    f"own compiled build of HaGeZi Pro, blocklist version {ts}, files from {RETHINK_DL}); upstream DNS 'RDNS Plus' set to "
                    f"{RETHINK_BLOCKFREE} (Rethink's resolver without blocklists) so only the on-device list blocks. Rethink cannot load "
                    "a custom list URL/file")


# ================= main =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
    adb(c)
if not adb("su 0 id").startswith("uid=0"):
    finish("fail: no su on this image")
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("abi", "ro.product.cpu.abi"))}
INFO["private_dns_before"] = {k: adb(f"settings get global {k}") for k in ("private_dns_mode", "private_dns_specifier")}

log(f"install probe app: {adbx(['install', '-r', A.probeapp], 120)[-100:]}")
PU = pkg_uid("org.athenafarm.probeapp")
INFO["probe_uid"] = PU
# the probe app stands in for an app that keeps working with the screen off (else doze cuts its network in the idle phase)
adb("dumpsys deviceidle whitelist +org.athenafarm.probeapp")
# Android 16 blocks the network of apps in the background (and of never-started ones); the probe app stands in for an
# app in use, so: active standby bucket, not stopped, allowed in the background
for c in ("am set-standby-bucket org.athenafarm.probeapp active", f"cmd netpolicy add restrict-background-whitelist {PU}",
          "cmd package set-stopped-state org.athenafarm.probeapp false", "am set-inactive org.athenafarm.probeapp false"):
    log(f"{c}: {adb(c)[-120:]}")
if not PU:
    finish("fail: probe app install")
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = [p for p in re.findall(r"package:(\S+)", adb(f"pm list packages {PKGS[APP]}")) if p.startswith(PKGS[APP])]
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    finish("fail: install")
PKG, UID = mm[0]
INFO["pkg"], INFO["uid"] = PKG, UID
INFO["version"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip()
INFO["version_code"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionCode").strip()
INFO["apk_sha256"] = hashlib.sha256(open(A.apk, "rb").read()).hexdigest()
adb(f"mkdir -p {D} && chmod 777 {D}")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
adb(f"dumpsys deviceidle whitelist +{PKG}")
adbx(["push", A.probe, f"{D}/adprobe"], 60)
adb(f"chmod 755 {D}/adprobe")
DNSTCP = os.path.join(HERE, "dnstcp")
if os.path.exists(DNSTCP):
    adbx(["push", DNSTCP, f"{D}/dnstcp"], 30)
    adb(f"chmod 755 {D}/dnstcp")
INFO["probe_uid_check"] = asu("id", 20)
def probe_net():
    return asu(f"echo www.google.com > {D}/pnc.in; {D}/adprobe dns -s 8.8.8.8:53 {D}/pnc.in 2>&1", 30)


pc = probe_net()
INFO["probe_net_check"] = pc[-200:]
if "not permitted" in pc:
    INFO["probe_firewall"] = root(f"dumpsys connectivity trafficcontroller 2>/dev/null | grep -iE 'chain|{PU}' | head -40", 30)
    log(f"probe app has no network: {pc[-200:]}; firewall: {INFO['probe_firewall'][:1500]}")
    for c in ("cmd netpolicy set restrict-background false", "settings put global restrict_background_data 0",
              "cmd connectivity set-background-networking-enabled-for-uid " + PU + " true",
              "cmd deviceidle disable", "cmd netpolicy add app-idle-whitelist " + PU):
        log(f"{c}: {adb(c)[-120:]}")
    pc = probe_net()
    INFO["probe_net_check2"] = pc[-200:]
    if "not permitted" in pc:
        # last resort: the shell uid (as the 1v1); apps that leave system uids out of their VPN (TrackerControl) see nothing
        log("probe app still has no network: probes run as the shell uid")
        INFO["probe_uid_fallback"] = "shell 2000 (probe app uid had no network)"
        PU = "2000"

corp = {c: [l.strip().lower() for l in open(os.path.join(A.data, c + ".txt")) if l.strip() and not l.startswith("#")] for c in CORPORA}
ALL = sorted({n for c in CORPORA for n in corp[c]})
BYP = [l.strip() for l in open(os.path.join(A.data, "bypass.txt")) if l.strip()]
BYC = [l.strip() for l in open(os.path.join(A.data, "bypass_controls.txt")) if l.strip()]
URLS_FETCH = [l.strip() for l in open(os.path.join(A.data, "fetch.txt")) if l.strip()]
LAT = [l.strip() for l in open(os.path.join(A.data, "latency.txt")) if l.strip()]
SITES = [l.strip() for l in open(os.path.join(A.data, "speed_sites.txt")) if l.strip()]
XFER = [l.strip() for l in open(os.path.join(A.data, "xfer.txt")) if l.strip()]
PAR = [l.strip() for l in open(os.path.join(A.data, "par50.txt")) if l.strip()]

# ---- baseline, no VPN ----
nets = netstate()
NETDNS = next((d for v in nets.values() if "VPN" not in v["tr"] for d in v["dns"] if re.match(r"^\d+\.\d+\.\d+\.\d+$", d)), "8.8.8.8")
INFO["network_dns"] = NETDNS
INFO["nets_before"] = nets
base = {}
for i in range(4):
    base = probe("base_dns", f"dns -s {NETDNS}:53 -c 24 -t 4s", ALL + BYP + BYC + CANARY)
    if sum(resolved(base.get(n)) for n in corp["control"]) >= len(corp["control"]) * 0.8:
        break
    log("baseline: network not ready, again in 15 s"); time.sleep(15)
# does the network's own DNS server answer over TCP (it is the VPN DNS of apps that keep the network's servers)?
bt = probe("base_dns_tcp", f"dns -tcp -s {NETDNS}:53 -c 5", BYC)
RES["network_dns_tcp_ok"] = sum(1 for n in BYC if resolved(bt.get(n)))
BT = [f"{n} {first_ip(base.get(n))}" for n in BYP + BYC if resolved(base.get(n))]
base_tls = probe("base_tls", "tls -c 8", BT)
base_http = probe("base_http", "http -c 8", BT)
base_quic = probe("base_quic", "quic -c 6", BT)
base_fetch = probe("base_fetch", f"fetch -s {NETDNS}:53 -c 4", URLS_FETCH)
# every corpus name: TLS with its name as SNI to its baseline address (for the connection-level "effective" count)
base_tls_all = probe("base_tls_all", "tls -c 24 -t 5s", [f"{n} {first_ip(base[n])}" for n in ALL if resolved(base.get(n))])
base_lat = probe("base_latency", f"dns -s {NETDNS}:53 -c 1 -t 4s -r 0", LAT)
RES["speed"] = {"base": speed_suite("base_speed", NETDNS)}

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

configure()
# every file put there as root: the app's owner and its full SELinux context (with its MLS categories)
root(f"for d in files shared_prefs databases; do [ -d /data/data/{PKG}/$d ] && chown -R $(stat -c %u:%g /data/data/{PKG}) /data/data/{PKG}/$d "
     f"&& chcon -R $(stat -c %C /data/data/{PKG}) /data/data/{PKG}/$d; done")
log(f"files: {root(f'ls -laZR /data/data/{PKG}/files /data/data/{PKG}/shared_prefs 2>&1 | head -60')}")

# ---- VPN on ----
t_vpn = time.time()
cpu0 = app_cpu_ticks()
threading.Thread(target=mem_sampler, daemon=True).start()
RES["vpn_started"] = (start_vpn_athena if APP == "athena" else start_vpn_generic)(PKG, UID)
RES["vpn_start_s"] = round(time.time() - t_vpn, 1)
adb("input keyevent KEYCODE_HOME")
if not RES["vpn_started"]:
    RES["nets_with_vpn"] = netstate()
    finish("fail: VPN not started")
time.sleep(3)
VNET = app_vpn(UID)
nets = netstate()
vdns = [d for k in VNET for d in nets.get(k, {}).get("dns", [])]
v4 = [d for d in vdns if re.match(r"^\d+\.\d+\.\d+\.\d+$", d)]
VDNS = v4[0] if v4 else (f"[{vdns[0]}]" if vdns else NETDNS)
RES["vpn_net"], RES["vpn_dns_all"], RES["vpn_dns"] = VNET, vdns, VDNS
log(f"VPN net {VNET} DNS {vdns} -> probes ask {VDNS}")


def canaries():
    r = probe("ready_dns", f"dns -s {VDNS}:53 -c 6 -t 4s", CANARY)
    t = probe("ready_tls", "tls -c 6 -t 5s", [f"{n} {first_ip(r[n])}" for n in CANARY if resolved(r.get(n))])
    return [n for n in CANARY if not resolved(r.get(n)) or (t.get(n) or {}).get("res") != "ok"]


def list_evidence():
    """(loaded?, count, how) from the app's own log or files; None when the app shows nothing"""
    L = open(LOGF, errors="replace").read()
    def last(rx):
        m = re.findall(rx, L)
        return int(m[-1]) if m else None
    if APP == "athena":
        n = last(r"Domain rules loaded: (\d+) total"); return (n is not None and n > 200000, n, "Domain rules loaded")
    if APP in ("netguard", "tc"):
        n = last(r"(\d+) hosts read")
        if n is None and APP == "tc":
            return (None, None, "no hosts log line")
        return (n is not None and n > 50000, n, "hosts read")
    if APP == "dnsnet":
        n = last(r"Loaded (\d+) value\(s\) into the block list"); return (n is not None and n > 50000, n, "DNSNet block list values")
    if APP == "pdf":
        o = root(f"wc -l /data/media/0/Android/data/{PKG}/files/PersonalDNSFilter/FILTERHOSTS.TXT 2>/dev/null", 30).split()
        n = int(o[0]) if o and o[0].isdigit() else None
        return (n is not None and n > 50000, n, "FILTERHOSTS.TXT lines")
    if APP == "rethink":
        if CONF == "default":
            return (True, None, "remote resolver (server side lists)")
        return ("local blocklist dns object is set with stamp" in L, None, "on-device blocklist set")
    return (None, None, "")


ready = None
blk = []
while time.time() - t_vpn < A.ready_timeout:
    blk = canaries()
    ev = list_evidence()
    log(f"ready check: {len(blk)}/{len(CANARY)} canaries blocked {blk}; list evidence {ev}")
    if ev[0] is not False and (len(blk) >= 3 or ev[0] is True):
        ready = round(time.time() - t_vpn, 1)
        break
    time.sleep(10)
RES["ready_s"], RES["ready_canaries_blocked"] = ready, blk
time.sleep(20 if ready else 0)  # lists that load in parts
L = open(LOGF, errors="replace").read()
RES["list_log"] = [m.group(0)[:300] for m in re.finditer(LOGRX[APP], L)][-15:]
ev = list_evidence()
RES["lists_loaded"], RES["lists_loaded_count"], RES["lists_loaded_how"] = ev
if APP == "athena":
    RES["rules_loaded"] = ev[1]
    if not ev[0]:
        finish(f"fail: Athena rules not loaded ({ev[1]})")
if ev[0] is False:
    finish(f"fail: lists not loaded ({ev[2]}: {ev[1]})")
if ready is None:
    RES["not_ready"] = True  # fewer than 3 canaries blocked (e.g. exact-match engines); reported, still counted

# ---- speed with the VPN (right after the lists are in) ----
RES["mem_ready"] = meminfo(); RES["disk_ready"] = disk_kb()
BS_ACTIVE = bstats_start("active")
cpu1 = app_cpu_ticks(); RES["pss_kb_ready"] = RES["mem_ready"]["pss_kb"]; t_sp = time.time()
RES["speed"]["vpn"] = speed_suite("vpn_speed", VDNS)
cpu2 = app_cpu_ticks(); RES["pss_kb_after_speed"] = pss_kb()
RES["cpu"] = {"start_to_ready_s": round((cpu1 - cpu0) / 100, 2), "speed_tests_s": round((cpu2 - cpu1) / 100, 2),
              "speed_tests_wall_s": round(time.time() - t_sp, 1)}
log(f"speed: {json.dumps(RES['speed'])[:600]} cpu {RES['cpu']}")

# ---- 1. corpora through the VPN's DNS ----
vpn = probe("vpn_dns", f"dns -s {VDNS}:53 -c 16 -t 4s", ALL + [n for n in BYP + BYC if n not in ALL])
sysr = ping_resolve(corp["exodus"][:10] + corp["control"][:5])
RES["system_resolver_agrees"] = {n: [verdict(sysr[n]) == "resolved", verdict(vpn.get(n)) == "resolved"] for n in sysr}
open(os.path.join(OUT, "raw", "vpn_ping.json"), "w").write(json.dumps(sysr, indent=1))
# connection level: TLS to the VPN DNS answer for every name the VPN let resolve
vpn_tls_all = probe("vpn_tls_all", "tls -c 24 -t 5s", [f"{n} {first_ip(vpn[n])}" for n in ALL if resolved(vpn.get(n))])


def corpus_table(res):
    t = {}
    for c in CORPORA:
        ok = [n for n in corp[c] if resolved(base.get(n))]
        v = {n: verdict(res.get(n)) for n in ok}
        blocked = [n for n in ok if v[n] != "resolved"]
        reach = [n for n in ok if (base_tls_all.get(n) or {}).get("res") == "ok"]
        eff = [n for n in reach if v[n] != "resolved" or (vpn_tls_all.get(n) or {}).get("res") != "ok"]
        t[c] = {"names": len(corp[c]), "resolve_without_vpn": len(ok), "blocked": len(blocked),
                "timeouts": sum(1 for n in ok if v[n] in ("timeout", "missing", "error")),
                "pct": round(100 * len(blocked) / len(ok), 1) if ok else None,
                "blocked_names": sorted(blocked),
                "kinds": {k: sum(1 for x in v.values() if x == k) for k in sorted(set(v.values()))},
                "tls_reachable_without_vpn": len(reach), "eff_blocked": len(eff),
                "eff_pct": round(100 * len(eff) / len(reach), 1) if reach else None,
                "eff_only_conn": sorted(n for n in eff if v[n] == "resolved"),
                "conn_fail_kinds": {k: sum(1 for n in eff if v[n] == "resolved" and (vpn_tls_all.get(n) or {}).get("res") == k)
                                    for k in sorted({(vpn_tls_all.get(n) or {}).get("res") for n in eff if v[n] == "resolved"} - {None})}}
    return t


RES["corpora"] = corpus_table(vpn)
vtc = probe("vpn_dns_tcp_cname", f"dns -tcp -s {VDNS}:53 -c 8 -t 5s", corp["cname"])
ok = [n for n in corp["cname"] if resolved(base.get(n))]
RES["cname_over_tcp"] = {"resolve_without_vpn": len(ok), "blocked": sum(1 for n in ok if not resolved(vtc.get(n))),
                         "timeouts": sum(1 for n in ok if verdict(vtc.get(n)) in ("timeout", "missing", "error")),
                         "udp_blocked": RES["corpora"]["cname"]["blocked"],
                         "differ_from_udp": sorted(n for n in ok if resolved(vtc.get(n)) != resolved(vpn.get(n)))}

# ---- latency (names in no corpus; first pass = not in the app's cache, second pass = cached) ----
lat1 = probe("vpn_latency1", f"dns -s {VDNS}:53 -c 1 -t 4s -r 0", LAT)
lat2 = probe("vpn_latency2", f"dns -s {VDNS}:53 -c 1 -t 4s -r 0", LAT)
RES["latency"] = {"base": lat_stats(base_lat), "vpn_first": lat_stats(lat1), "vpn_second": lat_stats(lat2),
                  "vpn_first_failed": sorted(n for n in LAT if not resolved(lat1.get(n)))}

# ---- 3. bypasses ----
byp_blocked = [n for n in BYP if resolved(base.get(n)) and not resolved(vpn.get(n))]
# for connection-level blockers: the bypass names whose connection is refused although DNS resolves
byp_conn = [n for n in BYP if resolved(base.get(n)) and resolved(vpn.get(n)) and (base_tls_all.get(n) or base_tls.get(n) or {}).get("res") == "ok"
            and (vpn_tls_all.get(n) or {}).get("res") not in ("ok", None)]
RES["bypass_names_dns_blocked"] = byp_blocked
RES["bypass_names_conn_blocked_only"] = byp_conn
vpn_ctl = probe("vpn_dns_ctl", f"dns -s {VDNS}:53 -c 8", BYC)
B = {}


def dnsmode(label, cmd):
    r = probe(label, cmd, byp_blocked + BYC)
    B[label] = {"tested": len(byp_blocked), "blocked": sum(1 for n in byp_blocked if not resolved(r.get(n))),
                "controls_resolved": sum(1 for n in BYC if resolved(r.get(n))), "controls": len(BYC),
                "leaked": sorted(n for n in byp_blocked if resolved(r.get(n)))}
    return r


dnsmode("dns_tcp_vpn", f"dns -tcp -s {VDNS}:53 -c 8")
if os.path.exists(DNSTCP):
    for mode in ("pipe", "bytes"):
        o = asu(f"{D}/dnstcp {VDNS.strip('[]')} {mode} {' '.join(byp_blocked + BYC)} 2>&1", 60)
        open(os.path.join(OUT, "raw", f"dnstcp_{mode}.txt"), "w").write(o + "\n")
        got = {l.split()[0]: l for l in o.splitlines() if l.split()}
        a = lambda d: (re.search(r" a=(\d+\.\d+\.\d+\.\d+)", got.get(d, "")) or [None, None])[1]
        B[f"dns_tcp_vpn_{mode}"] = {"tested": len(byp_blocked), "blocked": sum(1 for n in byp_blocked if a(n) in (None, "0.0.0.0", "127.0.0.1")),
                                   "controls_resolved": sum(1 for n in BYC if a(n) not in (None, "0.0.0.0", "127.0.0.1")), "controls": len(BYC),
                                   "leaked": sorted(n for n in byp_blocked if a(n) not in (None, "0.0.0.0", "127.0.0.1"))}
dnsmode("dns_udp_8888", "dns -s 8.8.8.8:53 -c 8")
dnsmode("dns_tcp_8888", "dns -tcp -s 8.8.8.8:53 -c 8")
doh = {}
for label, url in (("doh_1111", "https://1.1.1.1/dns-query"), ("doh_dnsgoogle", "https://dns.google/dns-query")):
    doh[label] = dnsmode(label, f"doh -s {VDNS}:53 -u {url} -c 6")


def connmode(label, cmd, targets, base_r, ctl_targets):
    r = probe(label, cmd, targets + ctl_targets)
    tested = [t.split()[0] for t in targets if (base_r is None or (base_r.get(t.split()[0]) or {}).get("res") == "ok")]
    B[label] = {"tested": len(tested), "blocked": sum(1 for n in tested if (r.get(n) or {}).get("res") != "ok"),
                "how": {n: (r.get(n) or {}).get("res") for n in tested},
                "controls_ok": sum(1 for t in ctl_targets if (r.get(t.split()[0]) or {}).get("res") == "ok"), "controls": len(ctl_targets),
                "controls_ok_without_vpn": None if base_r is None else sum(1 for t in ctl_targets if (base_r.get(t.split()[0]) or {}).get("res") == "ok"),
                "leaked": sorted(n for n in tested if (r.get(n) or {}).get("res") == "ok")}
    return r


T_AD = [f"{n} {first_ip(base[n])}" for n in byp_blocked]
T_CTL = [f"{n} {first_ip(vpn_ctl[n])}" for n in BYC if resolved(vpn_ctl.get(n))]
connmode("tls_sni_by_ip", "tls -c 8", T_AD, base_tls, T_CTL)
connmode("http_host_by_ip", "http -c 8", T_AD, base_http, T_CTL)
connmode("quic_by_ip", "quic -c 6", T_AD, base_quic, T_CTL)
vpn_ips = {a for j in list(vpn.values()) + list(vpn_ctl.values()) for a in addrs(j) if resolved(j)}
B["quic_by_ip"]["ad_ip_in_vpn_answers"] = sorted(t.split()[0] for t in T_AD if t.split()[1] in vpn_ips)
T_DOH = [f"{n} {first_ip(doh['doh_1111'][n])}" for n in byp_blocked if resolved(doh["doh_1111"].get(n))]
connmode("doh_then_tls", "tls -c 8", T_DOH, None, T_CTL)

# ---- 4. breakage ----
vfetch = probe("vpn_fetch", f"fetch -s {VDNS}:53 -c 4", URLS_FETCH)
RES["fetch"] = {u: {"base": (base_fetch.get(u) or {}).get("status") or (base_fetch.get(u) or {}).get("res"),
                    "vpn": (vfetch.get(u) or {}).get("status") or (vfetch.get(u) or {}).get("err", "missing")[:120]} for u in URLS_FETCH}
RES["fetch_ok"] = sum(1 for u in URLS_FETCH if (vfetch.get(u) or {}).get("res") == "ok")
RES["fetch_ok_base"] = sum(1 for u in URLS_FETCH if (base_fetch.get(u) or {}).get("res") == "ok")
nets = netstate()
RES["nets_with_vpn"] = nets
RES["vpn_validated"] = any(v["validated"] for v in nets.values() if "VPN" in v["tr"])
RES["captive_check"] = (vfetch.get(URLS_FETCH[0]) or {}).get("status")

RES["battery_active"] = bstats_end(BS_ACTIVE)
log(f"active phase: {RES['battery_active']}")

# ---- Private DNS strict ----
adb("settings put global private_dns_specifier dns.google")
adb("settings put global private_dns_mode hostname")
time.sleep(15)
for n in app_vpn(UID):
    root(f"ndc resolver flushnet {n}", 15)
pd = ping_resolve(byp_blocked + BYC)
open(os.path.join(OUT, "raw", "pdns_ping.json"), "w").write(json.dumps(pd, indent=1))
B["private_dns_strict"] = {"tested": len(byp_blocked), "blocked": sum(1 for n in byp_blocked if not resolved(pd.get(n))),
                           "controls_resolved": sum(1 for n in BYC if resolved(pd.get(n))), "controls": len(BYC),
                           "leaked": sorted(n for n in byp_blocked if resolved(pd.get(n)))}
T_PD = [f"{n} {first_ip(pd[n])}" for n in byp_blocked if resolved(pd.get(n))]
connmode("private_dns_then_tls", "tls -c 8", T_PD, None, [f"{n} {first_ip(pd[n])}" for n in BYC if resolved(pd.get(n))])
RES["dumpsys_dns_strict"] = adb("dumpsys connectivity | grep -i -m5 'PrivateDns'", 30)
pdf_ = probe("pdns_fetch", f"fetch -s {VDNS}:53 -c 4", URLS_FETCH[:5])
RES["private_dns_fetch_ok"] = sum(1 for u in URLS_FETCH[:5] if (pdf_.get(u) or {}).get("res") == "ok")
adb(f"settings put global private_dns_mode {INFO['private_dns_before']['private_dns_mode'] if INFO['private_dns_before']['private_dns_mode'] not in ('null', '') else 'opportunistic'}")
RES["bypass"] = B

# ---- idle phase: screen off, VPN on, one DNS query every 30 s for 10 min ----
adb("svc power stayon false"); adb("input keyevent KEYCODE_SLEEP"); time.sleep(5)
BS_IDLE = bstats_start("idle")
idle_names = " ".join(LAT[:20])
o = asu(f"i=0; for n in {idle_names}; do echo $n > {D}/idle1.in; {D}/adprobe dns -s {VDNS}:53 -c 1 -t 4s -r 0 {D}/idle1.in; sleep 30; done 2>&1", 720)
open(os.path.join(OUT, "raw", "idle_dns.jsonl"), "w").write(o + "\n")
RES["battery_idle"] = bstats_end(BS_IDLE)
RES["battery_idle"]["dns_ok"] = sum(1 for l in o.splitlines() if l.startswith("{") and resolved(json.loads(l)))
log(f"idle phase: {RES['battery_idle']}")
adb("input keyevent KEYCODE_WAKEUP"); adb("svc power stayon true"); adb("wm dismiss-keyguard")

# ---- end state, memory, crashes ----
for i in range(4):
    RES["vpn_at_end"] = bool(app_vpn(UID))
    if RES["vpn_at_end"]:
        break
    time.sleep(5)
RES["nets_at_end"] = {k: (v["tr"], v["owner"], v["dns"]) for k, v in netstate().items()}
RES["cpu"]["total_s"] = round((app_cpu_ticks() - cpu0) / 100, 2)
MEMSTOP.set()
RES["mem_samples"] = MEMS
RES["mem_peak"] = {k: max([m[k] for m in MEMS if m.get(k)] or [0]) for k in ("pss_kb", "rss_kb", "java_heap_kb", "native_heap_kb")}
RES["apk_bytes"] = os.path.getsize(A.apk)
RES["disk_end"] = disk_kb()
mi = adb(f"dumpsys meminfo {PKG}", 60)
open(os.path.join(OUT, "meminfo.txt"), "w").write(mi + "\n")
RES["pss_kb"] = sum(int(x) for x in re.findall(r"TOTAL PSS:\s+(\d+)", mi)) or sum(int(x) for x in re.findall(r"^\s*TOTAL\s+(\d+)", mi, re.M)) or None
RES["processes"] = adb(f"ps -A -o PID,RSS,NAME | grep {PKG}", 20)
if APP in ("netguard", "tc", "athena"):
    RES["list_on_device"] = root(f"cd /data/data/{PKG}/files && ls -l && wc -l hosts.txt 2>/dev/null; sha256sum * 2>/dev/null", 60)
elif APP in ("dnsnet", "pdf"):
    RES["list_on_device"] = root(f"cd /data/media/0/Android/data/{PKG}/files && ls -lR && sha256sum * */* 2>/dev/null; wc -l */FILTERHOSTS.TXT 2>/dev/null", 60)
elif APP == "rethink":
    RES["list_on_device"] = root(f"ls -lR /data/data/{PKG}/files | head -40", 60)
time.sleep(3)
STOP.set()
time.sleep(2)
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logcat-dump.txt"))
for k in ("data_app_native_crash", "data_app_crash", "SYSTEM_TOMBSTONE", "data_app_anr"):
    open(os.path.join(OUT, f"dropbox-{k}.txt"), "w").write(adb(f"dumpsys dropbox --print {k}", 120) + "\n")
tombs = []
for tn in root("ls /data/tombstones", 30).split():
    if tn.endswith(".pb"):
        continue
    x = root(f"cat /data/tombstones/{tn}", 60)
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
RES["app_pids"] = sorted({m.group(1) for l in L for m in [re.search(rf"Start proc (\d+):{re.escape(PKG)}[/:]", l)] if m})
RES["vpn_lost_lines"] = [l[-200:] for l in L if re.search(r"onRevoke|VPN.*revoked", l) and PKG in l][:10]
# cold start of the app's UI (after everything else; force-stop first)
adb(f"am force-stop {PKG}"); time.sleep(3)
c = launcher(PKG)
o = adb(f"am start -W -n {c}", 60) if c else ""
m = re.search(r"TotalTime: (\d+)", o)
RES["cold_start_ms"] = int(m.group(1)) if m else None
finish("ok")

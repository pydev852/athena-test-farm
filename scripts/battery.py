#!/usr/bin/env python3
"""battery: CPU and wakeup cost of a firewall app on one google_apis emulator (a proxy for battery; emulator numbers are
relative only).

usage: battery.py --app athena|netguard|netguardf|rethink|none --apk APK --mode vpn|root|none --build TAG
                  --probe-dir DIR --out DIR [--idle-min 15] [--tcp-secs 20] [--streams 2] [--dns-count 3000]

All load comes from the probe app org.athenafarm.pa (INTERNET permission only, no code): scripts/bench runs under
`su <pa uid>`, so the kernel routes and filters it as that app's traffic (through the VPN, or past root-mode
iptables). The runner side is scripts/benchsrv.py on 203.0.113.1 (TCP sink/source, DNS for *.bench.test; the
emulator runs with -dns-server 203.0.113.1, so the device's own resolver also ends there).

Steps
  setup     probe app, the app under test (not started), farmsu in root mode (see scripts/root.py)
  calib     a fixed integer loop on the device (runner speed index, to read numbers from different runners)
  off       the load with the firewall OFF: TCP down/up for --tcp-secs each (--streams streams), DNS to the system
            resolver address and DNS straight to 203.0.113.1:53 (--dns-count unique names each, 32 in flight, a new
            socket per query), then half as many to the system resolver with 4 in flight; per DNS step the kernel's
            UDP counters (/proc/net/snmp) and, in root mode, iptables -t nat -L -v before and after
  start     the firewall on through its UI (Athena: shield -> "Use VPN" / "Use Root"; NetGuard: the switch; Rethink:
            START); the competitors' F-Droid builds with their defaults, except NetGuard allows apps by default
            (whitelist_wifi/whitelist_other false) and netguardf also turns on "filter" (all traffic through the VPN)
  on        the same load with the firewall ON
  idle      --idle-min minutes, screen off, battery unplugged (dumpsys battery unplug), batterystats reset at start
Per load step: CPU seconds of the app (utime+stime+cutime+cstime of every process of the app's uid; in root mode also
the farmsu daemon's tree = Athena's su shells), the whole device's busy CPU (/proc/stat), bytes / queries and time.
Idle: the same CPU numbers, voluntary + involuntary context switches of the app's live threads, the device's ctxt,
AlarmManager wakeups / alarms of the package (dumpsys alarm, before/after), batterystats (checkin) for the app uid:
cpu, wakeup alarms, wakelocks, estimated mAh.
"""
import argparse, json, os, re, subprocess, sys, time

ACT = "com.kin.athena.presentation.MainActivity"
D = "/data/local/tmp/sz"           # farmsu's directory (as in root.py)
B = "/data/local/tmp/bb"
SERVER = "203.0.113.1"; TPORT = 5201
PKGS = {"athena": "com.kin.athena", "netguard": "eu.faircode.netguard", "netguardf": "eu.faircode.netguard",
        "rethink": "com.celzero.bravedns", "none": None}
HZ = 100

ap = argparse.ArgumentParser()
ap.add_argument("--app", required=True, choices=list(PKGS))
ap.add_argument("--apk", default="")
ap.add_argument("--mode", required=True, choices=["vpn", "root", "none"])
ap.add_argument("--build", required=True)
ap.add_argument("--probe-dir", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--idle-min", type=float, default=15)
ap.add_argument("--tcp-secs", type=float, default=20)
ap.add_argument("--streams", type=int, default=2)
ap.add_argument("--dns-count", type=int, default=3000)
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "dump", "shot"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"app": A.app, "build": A.build, "mode": A.mode, "api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "runner_cpu": os.environ.get("RUNNER_CPU"), "steps": {}}
PKG = PKGS[A.app]
UID = None
PA = None


def log(msg):
    l = f"{time.time() - T0:8.1f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


def adb(cmd, to=60):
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


def root(cmd, to=60):
    """adbd runs as root (adb root in setup), so no su: in root mode /system/xbin/su is farmsu, and every session
    there is counted as Athena's"""
    return adb(cmd, to)


def dump(name, text):
    open(os.path.join(OUT, "dump", name), "w").write(text + "\n")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
    return m.group(1) if m else None


# ---------------- UI ----------------
def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def screen():
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    return (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)


UIN = [0]


def uidump(tag=""):
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{i:03d}{('-' + tag) if tag else ''}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def texts(nodes):
    return [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")]


def find(nodes, ts, contains=False, pkg=None):
    for t in ts:
        for n in nodes:
            if pkg and n.get("package") != pkg:
                continue
            for k in ("text", "content-desc"):
                v = n.get(k, "").strip().lower()
                if (t.lower() in v) if contains else (v == t.lower()):
                    return n, t
    return None, None


def tapn(n, why):
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} focus={focus()[-90:]}")


def shot(tag):
    p = os.path.join(OUT, "shot", f"{UIN[0]:03d}-{tag}.png")
    adbx(["exec-out", "screencap", "-p"], 30, p)
    return p


def handle_common(nodes, f):
    """system dialogs: ANR, runtime permissions, battery optimisation, VPN consent. True if one was tapped."""
    anr, _ = find(nodes, ["Wait"])
    if anr and any("isn't responding" in (n.get("text") or "") for n in nodes):
        tapn(anr, "ANR Wait"); INFO["anr_dialogs"] = INFO.get("anr_dialogs", 0) + 1; return True
    if "GrantPermissions" in f or "permissioncontroller" in f or "packageinstaller" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
        if n:
            tapn(n, "permission " + t); return True
    if "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "OK", "Yes", "YES"])
        if n:
            tapn(n, "battery " + t); INFO["battery_exemption_dialog"] = True; return True
    if "com.android.vpndialogs" in f:
        n, t = find(nodes, ["OK", "Allow"])
        if n:
            tapn(n, "vpn consent " + t); return True
    return False


def launch():
    if A.app == "athena":
        adb(f"am start -W -n {PKG}/{ACT}", 60)
    else:
        adb(f"monkey -p {PKG} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1", 60)
    time.sleep(3)


def vpn_info():
    """(owner uid or '', tun interface, first IPv4 DNS server) of the VPN network, from dumpsys connectivity"""
    o = adb("dumpsys connectivity 2>/dev/null | grep -E '^  NetworkAgentInfo'", 30)
    # every non-VPN network carries NOT_VPN: the VPN is the one whose transports include VPN
    ls = [l for l in o.splitlines() if re.search(r"nc\{\[ Transports: [A-Z|]*\bVPN\b", l)]
    if not ls:
        return None
    l = ls[0]
    own = re.search(r"OwnerUid: (\d+)", l)
    ifn = re.search(r"InterfaceName: (\S+)", l)
    dns = re.search(r"DnsAddresses: \[([^\]]*)\]", l)
    v4 = [a.strip().lstrip("/") for a in (dns.group(1).split(",") if dns else []) if re.match(r"^\s*/?\d+\.\d+\.\d+\.\d+\s*$", a)]
    return {"owner": own.group(1) if own else "", "iface": ifn.group(1) if ifn else "", "dns4": v4[0] if v4 else ""}


def vpn_ours():
    v = vpn_info()
    return bool(v) and (v["owner"] == str(UID) or (not v["owner"] and v["iface"].startswith("tun")))


def vpn_dump(tag):
    dump(f"connectivity-{tag}.txt", adb("dumpsys connectivity 2>/dev/null | grep -E '^  NetworkAgentInfo'", 30))


def wifi_dns():
    o = "\n".join(l for l in adb("dumpsys connectivity 2>/dev/null | grep -E '^  NetworkAgentInfo'", 30).splitlines()
                  if re.search(r"nc\{\[ Transports: WIFI ", l))
    m = re.search(r"DnsAddresses: \[([^\]]*)\]", o)
    v4 = [a.strip().lstrip("/") for a in (m.group(1).split(",") if m else []) if re.match(r"^\s*/?\d+\.\d+\.\d+\.\d+\s*$", a)]
    return v4[0] if v4 else "10.0.2.3"


# ---------------- Athena ----------------
def shield_node(nodes):
    W, H = screen()
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def easy_count():
    o = root("iptables -w -S 2>/dev/null | grep -c EasyApps; ip6tables -w -S 2>/dev/null | grep -c EasyApps; "
             "iptables -w -S OUTPUT 2>/dev/null | grep -c \"j EasyApps\"", 30).split()
    try:
        return tuple(int(x) for x in o[:3])
    except ValueError:
        return (-1, -1, -1)


def start_athena_vpn():
    launch(); time.sleep(2)
    taps = 0
    for i in range(40):
        f = focus(); nodes = uidump("start-vpn"); on = vpn_ours()
        if on and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"START vpn done after {i} rounds"); return True
        log(f"UI {i} on={on} focus={f[-80:]} texts={texts(nodes)[:20]}")
        if handle_common(nodes, f):
            time.sleep(2.5); continue
        if PKG in f:
            n, t = find(nodes, ["Use VPN"], contains=True)
            if n:
                tapn(n, "sheet " + t); time.sleep(3); continue
            if any("Disable Firewall" in (n.get("text") or "") for n in nodes):
                n, t = find(nodes, ["Cancel"])
                if n:
                    tapn(n, "keep on: Cancel"); time.sleep(2); continue
            n, t = find(nodes, ["Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip"])
            if n:
                tapn(n, "athena " + t); time.sleep(2); continue
            if not on and (taps < 3 or i % 6 == 5):
                s = shield_node(nodes)
                if s:
                    taps += 1; tapn(s, f"shield #{taps}"); time.sleep(4); continue
            time.sleep(3)
        else:
            if not on:
                launch()
            time.sleep(2)
    return vpn_ours()


def wait_rules(budget=150):
    t0 = time.time(); last = None; same = 0
    while time.time() - t0 < budget:
        c = easy_count()
        if c == last and c[2] > 0:
            same += 1
            if same >= 3:
                break
        else:
            same = 0
        last = c
        time.sleep(2)
    log(f"RULES loaded: {last} after {round(time.time() - t0, 1)} s")
    return last


def start_athena_root():
    launch(); time.sleep(2)
    tapped = 0; picked = False; last_tap = 0
    for i in range(30):
        f = focus(); nodes = uidump("start-root"); tx = texts(nodes)
        if easy_count()[2] > 0 and picked and PKG in f and not any("Use Root" in t for t in tx):
            break
        log(f"UI {i} focus={f[-70:]} texts={tx[:16]}")
        if handle_common(nodes, f):
            time.sleep(2.5); continue
        if PKG not in f:
            launch(); time.sleep(2); continue
        if any("Magisk" in t for t in tx):
            shot("magisk-dialog"); INFO["magisk_dialog"] = tx[:12]; return False
        n, t = find(nodes, ["Use Root"], contains=True)
        if n:
            tapn(n, "sheet Use Root"); picked = True; time.sleep(4); continue
        if any("Disable Firewall" in t for t in tx):
            n, _ = find(nodes, ["Cancel"])
            if n:
                tapn(n, "keep on: Cancel"); time.sleep(2); continue
        n, t = find(nodes, ["Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Got it", "OK", "Done"])
        if n and not any("Use VPN" in x for x in tx):
            tapn(n, "athena " + t); time.sleep(2); continue
        c = easy_count()
        if not picked and (tapped == 0 or (tapped == 1 and i - last_tap >= 4 and c[2] == 0 and c[0] <= 5)):
            s = shield_node(nodes)
            if s:
                tapped += 1; last_tap = i; tapn(s, f"shield #{tapped}"); time.sleep(4); continue
        if picked and c[0] > 5:
            break
        time.sleep(3)
    last = wait_rules()
    INFO["root_rules"] = last
    return bool(last) and last[2] > 0


# ---------------- competitors ----------------
NG_PREFS = "/data/data/eu.faircode.netguard/shared_prefs/eu.faircode.netguard_preferences.xml"


def netguard_prefs():
    """allow apps by default (whitelist_wifi/whitelist_other = 'Block Wi-Fi/mobile' by default -> false); netguardf:
    filter on (every app's traffic through the VPN instead of only blocked apps')"""
    kv = {"whitelist_wifi": "false", "whitelist_other": "false"}
    if A.app == "netguardf":
        kv["filter"] = "true"
    body = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n" + \
           "".join(f'    <boolean name="{k}" value="{v}" />\n' for k, v in kv.items()) + "</map>\n"
    p = os.path.join(OUT, "netguard_prefs.xml"); open(p, "w").write(body)
    adbx(["push", p, f"{B}/ng.xml"], 30)
    o = root(f"d=/data/data/{PKG}/shared_prefs; mkdir -p $d && cp {B}/ng.xml {NG_PREFS} && chown -R {UID}:{UID} $d && "
             f"chmod 771 $d && chmod 660 {NG_PREFS} && restorecon -R $d; ls -lZ $d")
    log(f"netguard prefs: {kv} -> {o[-200:]}")
    INFO["netguard_prefs"] = kv


def start_generic():
    """first-run dialogs and the main switch / START button, until a VPN owned by the app is up"""
    launch(); time.sleep(3)
    taps = 0
    for i in range(45):
        f = focus(); nodes = uidump("start"); tx = texts(nodes); on = vpn_ours()
        if on and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"START {A.app} done after {i} rounds"); return True
        log(f"UI {i} on={on} focus={f[-80:]} texts={tx[:24]}")
        if handle_common(nodes, f):
            time.sleep(2.5); continue
        if PKG not in f and "com.android.settings" in f:
            adb("input keyevent KEYCODE_BACK"); log("BACK from settings"); time.sleep(2); continue
        if PKG not in f:
            n, t = find(nodes, ["OK", "Allow", "Got it"])
            if n and "com.android" not in f:
                tapn(n, f"other {t}"); time.sleep(2); continue
            if not on:
                launch()
            time.sleep(2); continue
        n, t = find(nodes, ["I agree", "Agree", "Got it", "OK", "Continue", "Next", "NEXT", "Finish", "Skip", "SKIP", "Done",
                            "Proceed", "Allow", "Later", "Not now", "Dismiss", "No thanks"], pkg=PKG)
        if n:
            tapn(n, f"{A.app} {t}"); time.sleep(2.5); continue
        if not on:
            n, t = find(nodes, ["START", "Start"], pkg=PKG)
            if n:
                taps += 1; tapn(n, f"start button #{taps}"); time.sleep(4); continue
            sw = [x for x in nodes if x.get("package") == PKG and (x.get("class", "").endswith("Switch") or
                  x.get("class", "").endswith("SwitchCompat") or "SwitchMaterial" in x.get("class", ""))
                  and x.get("checked") == "false"]
            if sw:
                sw.sort(key=lambda x: (x["b"][1], -x["b"][0]))
                taps += 1; tapn(sw[0], f"switch #{taps}"); time.sleep(4); continue
        time.sleep(3)
    shot("start-gave-up")
    return vpn_ours()


# ---------------- measurement ----------------
def ps():
    """[(pid, ppid, uid, name)]"""
    out = []
    for l in adb("ps -A -o PID,PPID,UID,NAME 2>/dev/null", 30).splitlines()[1:]:
        p = l.split()
        if len(p) >= 4 and p[0].isdigit():
            out.append((p[0], p[1], p[2], p[3]))
    return out


def uid_name(uid):
    u = int(uid)
    return f"u0_a{u - 10000}" if u >= 10000 else str(u)


def tracked():
    """pids to account: every process of the app's uid; in root mode also the farmsu daemon and all its descendants"""
    P = ps()
    pids = {p[0]: "app" for p in P if UID and p[2] in (str(UID), uid_name(UID))}
    if A.mode == "root":
        dm = next((p[0] for p in P if p[3] == "farmsu" and p[1] == "1"), "")  # the daemon (double-forked, parent init)
        if dm:
            kids = {}
            for p in P:
                kids.setdefault(p[1], []).append(p[0])
            st = [dm]
            while st:
                x = st.pop()
                if x not in pids:
                    pids[x] = "su"
                st += kids.get(x, [])
    return pids


SNAP = r'''for p in $PIDS; do s=$(cat /proc/$p/stat 2>/dev/null) || continue; v=0; n=0
for t in /proc/$p/task/*; do a=$(grep -E "^(voluntary|nonvoluntary)_ctxt_switches" $t/status 2>/dev/null | awk '{print $2}' | tr '\n' ' ')
set -- $a; echo "T|$p|${t##*/}|${1:-0}|${2:-0}"; done; echo "P|$p|0|0|$s"; done
head -1 /proc/stat | sed 's/^/S|/'; grep -E '^(ctxt|intr)' /proc/stat | awk '{print "C|"$1"|"$2}'; cat /proc/uptime | sed 's/^/U|/' '''


def snap():
    pids = tracked()
    script = f"PIDS='{' '.join(pids)}'\n" + SNAP
    open(os.path.join(OUT, "snap.sh"), "w").write(script)
    adbx(["push", os.path.join(OUT, "snap.sh"), f"{B}/snap.sh"], 30)
    o = adb(f"sh {B}/snap.sh", 60)
    r = {"procs": {}, "t": time.time(), "threads": {}}
    for l in o.splitlines():
        f = l.split("|", 4)
        if f[0] == "T" and len(f) == 5:
            try:
                r["threads"][f"{f[1]}/{f[2]}"] = (int(f[3]), int(f[4]))
            except ValueError:
                pass
        elif f[0] == "P" and len(f) == 5:
            s = f[4]; rest = s[s.rfind(")") + 2:].split()
            name = s[s.find("(") + 1:s.rfind(")")]
            try:
                key = f"{f[1]}@{rest[19]}"
                r["procs"][key] = {"pid": f[1], "name": name, "kind": pids.get(f[1], "?"),
                                   "cpu": sum(int(x) for x in rest[11:15]) / HZ, "self": sum(int(x) for x in rest[11:13]) / HZ,
                                   "vcs": int(f[2]), "ncs": int(f[3])}
            except (IndexError, ValueError):
                pass
        elif f[0] == "S":
            v = [int(x) for x in l.split()[1:]]
            r["sys_total"] = sum(v[:8]) / HZ; r["sys_idle"] = (v[3] + v[4]) / HZ
        elif f[0] == "C" and len(f) == 3:
            r[f[1]] = int(f[2])
        elif f[0] == "U":
            r["uptime"] = float(l[2:].split()[0])
    r["npids"] = {k: sum(1 for x in pids.values() if x == k) for k in ("app", "su")}
    return r


def delta(a, b):
    out = {"app_cpu_s": 0.0, "su_cpu_s": 0.0, "app_vcs": 0, "app_ncs": 0, "su_vcs": 0, "su_ncs": 0, "procs": {}}
    for k, p in b["procs"].items():
        q = a["procs"].get(k, {"cpu": 0})
        kind = "su" if p["kind"] == "su" else "app"
        d = p["cpu"] - q["cpu"]
        # context switches per thread: threads alive at the end (new ones count from 0); threads gone are lost
        new = k not in a["procs"]
        vc = nc = 0
        for t, (v, n) in b["threads"].items():
            if t.split("/")[0] == p["pid"]:
                v0, n0 = (0, 0) if new else a["threads"].get(t, (0, 0))
                vc += max(0, v - v0); nc += max(0, n - n0)
        out[f"{kind}_cpu_s"] += d; out[f"{kind}_vcs"] += vc; out[f"{kind}_ncs"] += nc
        if d > 0.005 or vc > 0:
            out["procs"][f"{p['name']}:{p['pid']}"] = {"cpu_s": round(d, 2), "vcs": vc, "ncs": nc}
    out["npids"] = b.get("npids")
    gone = [k for k in a["procs"] if k not in b["procs"]]
    if gone:
        out["gone"] = [a["procs"][k]["name"] + ":" + a["procs"][k]["pid"] for k in gone]
    wall = b["sys_total"] - a["sys_total"]
    out["sys_busy_s"] = round(wall - (b["sys_idle"] - a["sys_idle"]), 2)
    out["sys_total_s"] = round(wall, 2)
    out["ctxt"] = b.get("ctxt", 0) - a.get("ctxt", 0)
    out["intr"] = b.get("intr", 0) - a.get("intr", 0)
    out["wall_s"] = round(b["t"] - a["t"], 1)
    for k in ("app_cpu_s", "su_cpu_s"):
        out[k] = round(out[k], 2)
    out["fw_cpu_s"] = round(out["app_cpu_s"] + out["su_cpu_s"], 2)
    return out


def kv(line):
    return {k: float(v) for k, v in re.findall(r"(\w+)=([-\d.]+)", line)}


def as_pa(cmd, to):
    return adb(f"{B}/bench -u {PA} {cmd}", to)


def load(tag):
    """the load steps; each with its own CPU delta"""
    res = {}
    dns_sys = (vpn_info() or {}).get("dns4") or wifi_dns()
    steps = [("tcp_down", f"tcp {SERVER} {TPORT} down {A.tcp_secs} {A.streams}"),
             ("tcp_up", f"tcp {SERVER} {TPORT} up {A.tcp_secs} {A.streams}"),
             # a new socket (source port) per query, as Android's resolver does: NetGuard closes a port-53 UDP session
             # after its first answer, so one socket for all queries loses nearly every answer there
             ("dns_sys", f"dns {dns_sys} 53 {A.dns_count} 32 2000 fresh"),
             ("dns_direct", f"dns {SERVER} 53 {A.dns_count} 32 2000 fresh"),
             # lost answers vs concurrency: the same kind of names with 4 in flight instead of 32
             ("dns_sys_w4", f"dns {dns_sys} 53 {A.dns_count // 2} 4 2000 fresh")]
    for name, cmd in steps:
        time.sleep(3)
        if name.startswith("dns"):
            u0 = udp_snmp()
            if A.mode == "root":
                dump(f"nat-{tag}-{name}-before.txt", adb("iptables -w -t nat -L -n -v -x 2>&1", 30))
        a = snap()
        o = as_pa(cmd, int(A.tcp_secs * 3 + 120))
        b = snap()
        d = delta(a, b); d["out"] = o[-200:]; d.update(kv(o.splitlines()[-1] if o else ""))
        if name.startswith("dns"):
            d["server"] = SERVER if name == "dns_direct" else dns_sys
            u1 = udp_snmp()
            d["udp_snmp"] = {k: u1[k] - u0.get(k, 0) for k in u1 if u1[k] - u0.get(k, 0)}
            d["udp_sockets_drops"] = adb("awk 'NR>1 && $NF>0 {print $2, $8, $NF}' /proc/net/udp 2>/dev/null | head -20", 30)
            if A.mode == "root":
                dump(f"nat-{tag}-{name}-after.txt", adb("iptables -w -t nat -L -n -v -x 2>&1", 30))
        res[name] = d
        log(f"LOAD {tag} {name}: {o[-160:]} fw_cpu={d['fw_cpu_s']} s (app {d['app_cpu_s']} su {d['su_cpu_s']}) "
            f"sys_busy={d['sys_busy_s']}/{d['sys_total_s']} s")
        INFO["steps"][tag] = res; save("running")
    return res


def udp_snmp():
    """the kernel's UDP counters (RcvbufErrors = datagrams dropped on a full socket buffer, NoPorts, InErrors ...)"""
    ls = [l.split() for l in adb("grep -E '^Udp:' /proc/net/snmp", 30).splitlines()]
    if len(ls) >= 2:
        try:
            return {k: int(v) for k, v in zip(ls[0][1:], ls[1][1:])}
        except ValueError:
            pass
    return {}


def alarm_stats(tag):
    o = adb("dumpsys alarm 2>/dev/null", 60)
    dump(f"alarm-{tag}.txt", o)
    if not PKG:
        return {}
    w = a = 0; hdr = []
    sec = o.split("Alarm Stats:", 1)[-1] if "Alarm Stats:" in o else ""
    lines = sec.splitlines()
    for i, l in enumerate(lines):
        if re.match(r"\s+\S*:" + re.escape(PKG) + r"\b", l) or re.match(r"\s+u\d+a?\d*:" + re.escape(PKG) + r"\s", l):
            hdr.append(l.strip()[:200])
            m = re.search(r"(\d+) wakeups?", l); w += int(m.group(1)) if m else 0
            for l2 in lines[i + 1:]:
                if re.match(r"\s{2}\S", l2) and not re.match(r"\s{4}", l2):
                    break
                m = re.search(r"(\d+) alarms?", l2); a += int(m.group(1)) if m else 0
    return {"wakeups": w, "alarms": a, "hdr": hdr[:3]}


def batterystats(tag):
    o = adb("dumpsys batterystats --checkin 2>/dev/null", 120)
    dump(f"batterystats-checkin-{tag}.txt", o)
    full = adb("dumpsys batterystats 2>/dev/null", 120)
    dump(f"batterystats-{tag}.txt", full)
    r = {"pwi_mah": None, "cpu_ms": None, "wakeup_alarms": None, "wl_partial_ms": 0, "wl_count": 0}
    u = str(UID) if UID else None
    for l in o.splitlines():
        f = l.split(",")
        if len(f) < 4 or f[1] != u or f[2] != "l":
            continue
        if f[3] == "pwi" and len(f) > 5:
            try:
                r["pwi_mah"] = round((r["pwi_mah"] or 0) + float(f[5]), 4)
            except ValueError:
                pass
        elif f[3] == "cpu" and len(f) > 5:
            r["cpu_ms"] = int(f[4]) + int(f[5])
        elif f[3] == "wua":
            try:
                r["wakeup_alarms"] = (r["wakeup_alarms"] or 0) + int(f[-1])
            except ValueError:
                pass
        elif f[3] == "wl" and len(f) > 9:
            try:
                r["wl_partial_ms"] += int(f[8]); r["wl_count"] += int(f[10]) if len(f) > 10 and f[10].isdigit() else 0
            except ValueError:
                pass
    m = re.search(r"Estimated power use \(mAh\):\s*\n\s*Capacity: ([\d.]+), Computed drain: ([\d.]+)", full)
    if m:
        r["capacity"] = float(m.group(1)); r["computed_drain_mah"] = float(m.group(2))
    um = re.search(r"\n\s+UID " + re.escape(uid_name(UID) if UID else "x") + r": ([\d.]+)", full) if UID else None
    if um:
        r["uid_mah_text"] = float(um.group(1))
    return r


def idle():
    log(f"IDLE {A.idle_min} min, screen off, unplugged")
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    for c in ("svc power stayon false", "settings put system screen_off_timeout 15000", "dumpsys battery unplug",
              "dumpsys batterystats --reset"):
        adb(c)
    al0 = alarm_stats("idle-start")
    a = snap()
    adb("input keyevent KEYCODE_SLEEP"); time.sleep(2)
    INFO["idle_screen"] = adb("dumpsys power 2>/dev/null | grep -m1 -E 'mWakefulness='")
    time.sleep(max(0, A.idle_min * 60 - 2))
    b = snap()
    al1 = alarm_stats("idle-end")
    bs = batterystats("idle")
    dump("deviceidle-idle-end.txt", adb("dumpsys deviceidle 2>/dev/null", 60))
    dump("power-idle-end.txt", adb("dumpsys power 2>/dev/null", 60))
    v = vpn_info() if A.mode == "vpn" else None
    adb("input keyevent KEYCODE_WAKEUP"); adb("dumpsys battery reset"); adb("svc power stayon true")
    d = delta(a, b)
    d["alarm_wakeups"] = al1.get("wakeups", 0) - al0.get("wakeups", 0) if PKG else None
    d["alarms"] = al1.get("alarms", 0) - al0.get("alarms", 0) if PKG else None
    d["alarm_hdr"] = al1.get("hdr")
    d["batterystats"] = bs
    d["deep_idle_state"] = adb("dumpsys deviceidle get deep 2>/dev/null; dumpsys deviceidle get light 2>/dev/null").replace("\n", " ")
    d["vpn_end"] = v
    if A.mode == "root":
        d["root_rules_end"] = easy_count()
    INFO["steps"]["idle"] = d
    log(f"IDLE done: fw_cpu={d['fw_cpu_s']} s (app {d['app_cpu_s']} su {d['su_cpu_s']}) vcs={d['app_vcs']}+{d['su_vcs']} "
        f"alarm wakeups={d['alarm_wakeups']} alarms={d['alarms']} sys_busy={d['sys_busy_s']} ctxt={d['ctxt']} bs={bs}")
    save("running")


def setup():
    global UID, PA
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    INFO["adb_root"] = adbx(["root"], 60); time.sleep(3); adbx(["wait-for-device"], 120)
    INFO["adb_id"] = adb("id")
    if not adb("id").startswith("uid=0"):
        save("fail: adb root"); sys.exit(0)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                           ("fingerprint", "ro.build.fingerprint"))}
    INFO["device"]["cpus"] = adb("nproc")
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
        adb(c)
    adb(f"mkdir -p {B} && chmod 777 {B}")
    here = os.path.dirname(os.path.abspath(__file__))
    log(f"push bench: {adbx(['push', os.path.join(here, 'bench'), f'{B}/bench'], 60)}")
    adb(f"chmod 755 {B}/bench")
    o = adbx(["install", "-r", os.path.join(A.probe_dir, "pa-v1.apk")], 120)
    PA = pkg_uid("org.athenafarm.pa")
    # the load generator, not the app under test: off the background network chain (API 35+ cut the network of apps
    # without a foreground process unless they are allowlisted), as root.py does for its probes
    adb("dumpsys deviceidle whitelist +org.athenafarm.pa")
    log(f"probe pa uid {PA}: {o[-60:]}")
    if A.mode == "root" and not su_install():
        save("fail: farmsu"); sys.exit(0)
    if PKG:
        log(f"install {A.app}: {adbx(['install', '-r', A.apk], 300)[-120:]}")
        if not re.findall(r"package:(\S+)", adb(f"pm list packages {PKG}")):
            save("fail: install"); sys.exit(0)
        UID = pkg_uid(PKG)
        adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
        INFO.update(pkg=PKG, uid=UID, version=adb(f"dumpsys package {PKG} | grep -m1 versionName").strip())
    INFO["pa_uid"] = PA
    INFO["private_dns"] = adb("settings get global private_dns_mode")
    INFO["wifi_dns"] = wifi_dns()
    quiet("setup")


def quiet(why, budget=300, limit=0.25):
    """wait until the device's busy CPU share stays under limit for two 10 s windows (boot-time work: dexopt, GMS)"""
    t0 = time.time(); ok = 0; hist = []
    a = snap_sys()
    while time.time() - t0 < budget:
        time.sleep(10)
        b = snap_sys()
        tot = b[0] - a[0]; busy = (tot - (b[1] - a[1])) / tot if tot > 0 else 1
        hist.append(round(busy, 2)); a = b
        ok = ok + 1 if busy < limit else 0
        if ok >= 2:
            break
    INFO.setdefault("quiet", {})[why] = {"s": round(time.time() - t0), "busy": hist}
    log(f"QUIET {why}: {round(time.time() - t0)} s busy {hist}")


def snap_sys():
    v = [int(x) for x in adb("head -1 /proc/stat").split()[1:]]
    return sum(v[:8]), v[3] + v[4]


def su_install():
    """farmsu as in root.py: setenforce 0, daemon, client bind-mounted as /system/xbin/su"""
    adb(f"mkdir -p {D} && chmod 777 {D}")
    here = os.path.dirname(os.path.abspath(__file__))
    adbx(["push", os.path.join(here, "farmsu"), f"{D}/farmsu"], 60)
    adb(f"chmod 755 {D}/farmsu")
    out = {"selinux": adb("setenforce 0 2>&1; getenforce")}
    out["daemon"] = adb(f"{D}/farmsu --daemon {D} 2>&1", 30)
    out["mount"] = adb(f"rm -rf {D}/xbin; mkdir {D}/xbin; cp -a /system/xbin/. {D}/xbin/; rm -f {D}/xbin/su; "
                       f"cp {D}/farmsu {D}/xbin/su; chown -R 0:0 {D}/xbin; chmod 755 {D}/xbin {D}/xbin/su; "
                       f"chcon -R u:object_r:system_file:s0 {D}/xbin; mount -o bind {D}/xbin /system/xbin 2>&1", 30)
    zp = adb("pidof zygote64 || pidof zygote").split()
    if zp:
        vis = adb(f"grep -c ' /system/xbin ' /proc/{zp[0]}/mountinfo 2>&1")
        if vis.strip() in ("", "0"):
            out["nsenter"] = adb(f"nsenter -t {zp[0]} -m -- mount -o bind {D}/xbin /system/xbin 2>&1")
    out["shell_su"] = adb("id 2>&1")[:80]
    out["daemon_up"] = "@farmsu" in adb("cat /proc/net/unix 2>/dev/null | grep -m1 @farmsu")
    INFO["su_install"] = out
    log(f"SU install: {out}")
    return out["daemon_up"] and out["shell_su"].startswith("uid=0")


def save_logcat(tag):
    p = os.path.join(OUT, f"logcat-{tag}.txt")
    adbx(["logcat", "-d", "-v", "time", "-b", "all"], 180, p)
    try:
        keep = [l.rstrip()[:400] for l in open(p, errors="replace")
                if re.search(r"FATAL|AndroidRuntime|ActivityManager.*(Killing|Stopping service|died)", l)]
    except OSError:
        keep = []
    INFO["fatal"] = [l for l in keep if re.search(r"FATAL EXCEPTION|Fatal signal", l)][:10]
    INFO["am_kills"] = [l[-200:] for l in keep if PKG and PKG in l and "Killing" in l][:10]


def end_dumps():
    dump("ps-end.txt", adb("ps -A -o PID,PPID,UID,TIME,NAME 2>/dev/null", 60))
    if A.mode == "root":
        dump("su.log", adb(f"cat {D}/su.log 2>/dev/null", 60))
        dump("iptables-end.txt", adb("iptables -w -S; iptables -w -t nat -S; ip6tables -w -S", 60))
        INFO["farmsu_daemon"] = adb("pgrep -f 'farmsu --daemon'; pidof farmsu")


def main():
    setup()
    INFO["calib"] = [kv(adb(f"{B}/bench calib 2000", 30)).get("ITERS") for _ in range(2)]
    log(f"calib {INFO['calib']}")
    INFO["steps"]["off"] = load("off")
    if PKG:
        if A.app in ("netguard", "netguardf"):
            netguard_prefs()
        # every app asks for the battery-optimisation exemption at its first start (Athena and Rethink with the system
        # dialog, NetGuard by sending the user to the settings list); granted up front for all, as a user who accepts
        INFO["deviceidle_whitelist"] = adb(f"dumpsys deviceidle whitelist +{PKG}")
        s0 = snap()
        t = time.time()
        if A.app == "athena":
            ok = start_athena_root() if A.mode == "root" else start_athena_vpn()
        else:
            ok = start_generic()
        INFO["start"] = {"ok": ok, "s": round(time.time() - t, 1), "vpn": vpn_info()}
        log(f"START {A.app} {A.mode}: ok={ok} {INFO['start']}")
        shot("on")
        adb("input keyevent KEYCODE_HOME")
        vpn_dump("start")
        if not ok:
            end_dumps(); save_logcat("end"); save("fail: start"); return
        quiet("started", budget=180)
        INFO["steps"]["start"] = delta(s0, snap())  # the start itself (UI, rule load), incl. 20 s+ settled after it
        log(f"START cost: fw_cpu={INFO['steps']['start']['fw_cpu_s']} s (app {INFO['steps']['start']['app_cpu_s']} "
            f"su {INFO['steps']['start']['su_cpu_s']}) npids={INFO['steps']['start']['npids']}")
        if A.app in ("netguard", "netguardf"):
            dump("netguard-prefs-after.xml", root(f"cat {NG_PREFS}"))
    INFO["steps"]["on"] = load("on")
    quiet("before idle", budget=120)
    idle()
    if A.mode == "vpn" and PKG:
        INFO["vpn_after_idle"] = vpn_ours()
        vpn_dump("end")
    end_dumps()
    save_logcat("end")
    save("ok")


try:
    main()
except SystemExit:
    raise
except Exception:
    import traceback
    log("EXCEPTION " + traceback.format_exc())
    INFO["exception"] = traceback.format_exc()[-1500:]
    save_logcat("exception")
    save("exception")

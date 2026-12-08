#!/usr/bin/env python3
"""Athena memory with many app icons: before/after the icon cache change (workflow memicons.yml).

usage: memicons.py --fetch-apps DIR --apps data/memicons/apps.json   (host: F-Droid APKs, checked against their sha256)
       memicons.py --fetch-list DIR                                  (host: HaGeZi Pro, adblock format)
       memicons.py --apk F --build NAME --apps-dir DIR --apps data/memicons/apps.json --list DIR --out DIR

Per job, on a fresh emulator: install ~90 GPLv3 apps from F-Droid (so the app list has a realistic number of icons) ->
install Athena, push files/hosts.json + the HaGeZi Pro file as root (as adsvs.py) -> start the VPN (shield button) ->
wait for "Domain rules loaded" -> open the UI, scroll the app list to the end -> meminfo "ui" -> HOME, 45 s -> meminfo "bg"
-> am send-trim-memory HIDDEN, 15 s -> meminfo "trim" -> UI again (screenshots: icons back) -> DNS check through the VPN.
"""
import argparse, hashlib, json, os, re, shlex, subprocess, sys, threading, time, urllib.request

UA = "athena-test-farm (CI for github.com/Kin69/Athena)"
PKG = "com.kin.athena"
ACT = "com.kin.athena.presentation.MainActivity"
PRO_ABP = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
FDROID = "https://f-droid.org/repo/"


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


def get(u, f):
    for i in range(4):
        try:
            req = urllib.request.Request(u, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=180) as r, open(f + ".part", "wb") as o:
                while True:
                    c = r.read(1 << 20)
                    if not c:
                        break
                    o.write(c)
            os.rename(f + ".part", f)
            return True
        except Exception as e:
            print(f"fetch {u} try {i}: {e!r}", flush=True)
            time.sleep(10 * (i + 1))
    return False


ap = argparse.ArgumentParser()
ap.add_argument("--fetch-apps")
ap.add_argument("--fetch-list")
ap.add_argument("--apps")
ap.add_argument("--apps-dir")
ap.add_argument("--list")
ap.add_argument("--apk")
ap.add_argument("--build")
ap.add_argument("--out")
A = ap.parse_args()

if A.fetch_apps:
    os.makedirs(A.fetch_apps, exist_ok=True)
    ok = 0
    for a in json.load(open(A.apps)):
        f = os.path.join(A.fetch_apps, a["apk"])
        if not (os.path.exists(f) and hashlib.sha256(open(f, "rb").read()).hexdigest() == a["sha256"]):
            if not get(FDROID + a["apk"], f):
                continue
        if hashlib.sha256(open(f, "rb").read()).hexdigest() != a["sha256"]:
            print(f"sha256 mismatch {a['apk']}", flush=True)
            os.remove(f)
            continue
        ok += 1
    print(f"apps ok {ok}", flush=True)
    sys.exit(0)

if A.fetch_list:
    os.makedirs(A.fetch_list, exist_ok=True)
    f = os.path.join(A.fetch_list, jenc(PRO_ABP))
    assert get(PRO_ABP, f)
    b = open(f, "rb").read()
    json.dump({"url": PRO_ABP, "file": jenc(PRO_ABP), "bytes": len(b), "lines": b.count(b"\n"),
               "sha256": hashlib.sha256(b).hexdigest()}, open(os.path.join(A.fetch_list, "meta.json"), "w"), indent=1)
    print(open(os.path.join(A.fetch_list, "meta.json")).read())
    sys.exit(0)

OUT = os.path.abspath(A.out)
for d in ("", "shots", "meminfo", "ui"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "rep": os.environ.get("FARM_REP"), "gh_run": os.environ.get("GITHUB_RUN_ID")}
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
    SHOT[0] += 1
    adbx(["exec-out", "screencap", "-p"], 30, os.path.join(OUT, "shots", f"{SHOT[0]:02d}-{tag}.png"))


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
            nets[i.group(1)] = {"tr": tr.group(1) if tr else "", "owner": ow.group(1) if ow else ""}
    return nets


def app_vpn(uid):
    return [k for k, v in netstate().items() if "VPN" in v["tr"] and v["owner"] in (uid, "")]


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


def system_dialog(nodes, f, fg):
    anr, _ = find(nodes, ["Wait"])
    if anr and any("isn't responding" in n.get("text", "") for n in nodes):
        x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        RES["anr_dialogs"] = RES.get("anr_dialogs", 0) + 1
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


def start_vpn_athena(uid):
    """as adsvs.py: the shield button in the top bar"""
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {PKG}/{ACT}", 60)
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
        elif (PKG in f or fg == PKG) and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(PKG, n, "keep firewall on: Cancel", fg)
        elif (PKG in f or fg == PKG) and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(5)
        elif PKG in f or fg == PKG:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(PKG, n, "athena " + t, fg)
            elif not up:
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c:
                    shield_taps += 1; tap(PKG, c[0], f"shield #{shield_taps} {c[0].get('bounds')}", fg)
                    time.sleep(3)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {PKG}/{ACT}", 60)
        time.sleep(2.5)
    return bool(app_vpn(uid))


def put_private(rel, local):
    """a file into /data/data/<pkg>/<rel>, owned by the app"""
    tmp = f"/data/local/tmp/put-{os.path.basename(rel)}"
    adbx(["push", local, tmp], 300)
    adb(f"am force-stop {PKG}")
    dd = f"/data/data/{PKG}"
    own = root(f"stat -c %u:%g {dd}")
    dirn = os.path.dirname(f"{dd}/{rel}")
    r = root(f"mkdir -p {dirn} && cp {tmp} {dd}/{rel} && chown {own} {dirn} {dd}/{rel} && chmod 771 {dirn} && chmod 660 {dd}/{rel} "
             f"&& restorecon -R {dirn} && rm {tmp} && ls -lnZ {dd}/{rel}")
    log(f"put {rel}: {r[-200:]}")


MEMRX = {"total_pss": r"TOTAL PSS:\s+(\d+)", "total_rss": r"TOTAL RSS:\s+(\d+)", "java_heap": r"Java Heap:\s+(\d+)",
         "native_heap": r"Native Heap:\s+(\d+)", "graphics": r"Graphics:\s+(\d+)", "code": r"Code:\s+(\d+)",
         "stack": r"Stack:\s+(\d+)", "private_other": r"Private Other:\s+(\d+)", "system": r"System:\s+(\d+)",
         "views": r"Views:\s+(\d+)", "activities": r"Activities:\s+(\d+)", "view_root": r"ViewRootImpl:\s+(\d+)"}


def meminfo(tag):
    mi = adb(f"dumpsys meminfo {PKG}", 60)
    open(os.path.join(OUT, "meminfo", f"{tag}.txt"), "w").write(mi + "\n")
    r = {"t": round(time.time(), 1)}
    for k, rx in MEMRX.items():
        m = re.search(rx, mi)
        r[k] = int(m.group(1)) if m else None
    # the table's "Native Heap" row: Pss Total, Private Dirty, Private Clean, Swap Dirty, [Rss Total,] Heap Size, Alloc, Free
    m = re.search(r"^\s*Native Heap\s+([\d\s]+)$", mi, re.M)
    if m:
        v = [int(x) for x in m.group(1).split()]
        r["native_row"] = v
        r["native_pss"], r["native_private_dirty"] = v[0], v[1]
        r["native_heap_size"], r["native_heap_alloc"], r["native_heap_free"] = v[-3], v[-2], v[-1]
    m = re.search(r"^\s*TOTAL\s+(\d+)\s+(\d+)\s+(\d+)", mi, re.M)
    if m:
        r["private_dirty"], r["private_clean"] = int(m.group(2)), int(m.group(3))
    m = re.search(r"^\s*Dalvik Heap\s+([\d\s]+)$", mi, re.M)
    if m:
        v = [int(x) for x in m.group(1).split()]
        r["dalvik_heap_alloc"] = v[-2]
    r["pid"] = adb(f"pidof {PKG}")
    log(f"MEM {tag}: {json.dumps(r)}")
    RES.setdefault("mem", {})[tag] = r
    return r


def app_texts(nodes):
    return [n.get("text") for n in nodes if n.get("package") == PKG and n.get("text")]


def scroll_to_end():
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    seen, last = set(), None
    for i in range(40):
        for _ in range(2):
            adb(f"input swipe {W // 2} {int(H * 0.8)} {W // 2} {int(H * 0.3)} 120")
            time.sleep(0.4)
        time.sleep(1.0)
        t = app_texts(uidump())
        seen.update(t)
        if t == last:
            log(f"list end after {i + 1} rounds, {len(seen)} texts seen")
            return len(seen)
        last = t
    log(f"list end not detected, {len(seen)} texts seen")
    return len(seen)


def dns_check(uid):
    """the system resolver for an installed app's uid: a HaGeZi Pro name must be blocked, a normal one resolved"""
    r = {}
    for n in ("pagead2.googlesyndication.com", "ads.pubmatic.com", "example.com", "f-droid.org"):
        o = adb(f"su {uid},{uid},3003 sh -c {shlex.quote(f'ping -c 1 -W 2 {n} 2>&1 | head -2')}", 30)
        m = re.search(r"PING \S+ \(([^)]+)\)", o)
        r[n] = m.group(1) if m else ("unknown host" if "unknown host" in o else o[:80])
    log(f"DNS check as uid {uid}: {r}")
    return r


def bitmap_count(tag):
    """which Java Bitmaps are alive (am dumpheap -g collects first); the hprof stays on the runner"""
    pid = adb(f"pidof {PKG}").split()
    if not pid:
        return
    hp = "/data/local/tmp/athena.hprof"
    log("dumpheap: " + root(f"rm -f {hp}; am dumpheap -g {pid[0]} {hp}", 120))
    last = -1
    for _ in range(60):
        time.sleep(2)
        sz = root(f"stat -c %s {hp} 2>/dev/null")
        if sz.isdigit() and int(sz) > 0 and int(sz) == last:
            break
        last = int(sz) if sz.isdigit() else -1
    root(f"chmod 644 {hp}")
    local = "/tmp/athena.hprof"  # outside out/, never uploaded
    adbx(["pull", hp, local], 300)
    try:
        r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "hprof_bitmaps.py"), local],
                           capture_output=True, text=True, timeout=300)
        res = json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr[-300:]}
    except Exception as e:
        res = {"error": repr(e)}
    RES.setdefault("bitmaps", {})[tag] = res
    log(f"bitmaps {tag}: {json.dumps(res)[:600]}")
    try:
        os.remove(local)
    except OSError:
        pass
    root(f"rm -f {hp}")


# ================= main =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
    adb(c)
if not adb("su 0 id").startswith("uid=0"):
    finish("fail: no su on this image")
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("density", "ro.sf.lcd_density"))}
INFO["wm"] = adb("wm size; wm density")

# ---- the other apps, before Athena so its first scan lists them ----
t0 = time.time()
apps = json.load(open(A.apps))
ok = []
for a in apps:
    f = os.path.join(A.apps_dir, a["apk"])
    if not os.path.exists(f):
        continue
    o = adbx(["install", "-r", "-t", f], 180)
    if "Success" in o:
        ok.append(a["pkg"])
    else:
        log(f"install {a['pkg']} failed: {o[-160:]}")
RES["apps_installed"] = len(ok)
RES["apps_install_s"] = round(time.time() - t0)
RES["user_packages"] = len(adb("pm list packages -3").splitlines())
log(f"installed {len(ok)}/{len(apps)} apps in {RES['apps_install_s']} s; user packages {RES['user_packages']}")
# the DNS checks run as an app with INTERNET (Android 16 gives no DNS to an app without it)
PROBE = next((p for p in ok if "granted=true" in adb(f"dumpsys package {p} | grep 'android.permission.INTERNET: granted=true'")), None)
PROBE_UID = pkg_uid(PROBE) if PROBE else None
RES["probe_app"] = PROBE
log(f"probe app {PROBE} uid {PROBE_UID}")
# the DNS checks run as this app's uid: an app in use (Android blocks the network of never-started background apps)
if PROBE:
    for c in (f"am set-standby-bucket {PROBE} active", f"cmd netpolicy add restrict-background-whitelist {PROBE_UID}",
              f"cmd package set-stopped-state {PROBE} false", f"am set-inactive {PROBE} false", f"dumpsys deviceidle whitelist +{PROBE}"):
        log(f"{c}: {adb(c)[-120:]}")
# the launcher is busy (ANR) after so many installs: restart it and let it settle
time.sleep(20)
adb("am force-stop com.google.android.apps.nexuslauncher")
adb("input keyevent KEYCODE_HOME")
time.sleep(20)
for _ in range(3):
    n, _t = find(uidump(), ["Wait"])
    if not n:
        break
    x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog"); time.sleep(5)

# ---- Athena ----
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install athena: {o[-200:]}")
UID = pkg_uid(PKG)
if not UID:
    finish("fail: install")
INFO["version"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip()
INFO["apk_sha256"] = hashlib.sha256(open(A.apk, "rb").read()).hexdigest()
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
adb(f"dumpsys deviceidle whitelist +{PKG}")

LMETA = json.load(open(os.path.join(A.list, "meta.json")))
RES["list"] = LMETA
cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                 "items": [{"title": PRO_ABP, "location": PRO_ABP, "state": "DENY"}], "exceptions": []}}
p = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(p, "w"))
put_private("files/hosts.json", p)
put_private("files/" + jenc(PRO_ABP), os.path.join(A.list, LMETA["file"]))
root(f"for d in files shared_prefs databases; do [ -d /data/data/{PKG}/$d ] && chown -R $(stat -c %u:%g /data/data/{PKG}) /data/data/{PKG}/$d "
     f"&& chcon -R $(stat -c %C /data/data/{PKG}) /data/data/{PKG}/$d; done")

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
            time.sleep(1)


threading.Thread(target=logcat_stream, daemon=True).start()

t_vpn = time.time()
RES["vpn_started"] = start_vpn_athena(UID)
RES["vpn_start_s"] = round(time.time() - t_vpn, 1)
if not RES["vpn_started"]:
    shot("vpn-fail")
    finish("fail: VPN not started")

# release builds log no "Domain rules loaded": the list is in once its ad names stop resolving through the VPN
rules = None
while PROBE_UID and time.time() - t_vpn < 300:
    d = dns_check(PROBE_UID)
    blocked = lambda v: v == "unknown host" or v in ("0.0.0.0", "127.0.0.1")
    # toybox ping resolves before it opens its socket: "unknown host" = no answer, anything else (an address, or the app
    # uid's "socket: Operation not permitted") = resolved
    if blocked(d["pagead2.googlesyndication.com"]) and blocked(d["ads.pubmatic.com"]) and not blocked(d["example.com"]):
        rules = d; break
    time.sleep(10)
RES["rules_loaded"] = rules
RES["rules_loaded_s"] = round(time.time() - t_vpn, 1)
log(f"rules loaded {rules} after {RES['rules_loaded_s']} s")
if not rules:
    shot("rules-fail")
    finish("fail: rules not loaded")
time.sleep(20)

# ---- 1. UI open, list scrolled to the end ----
adb(f"am start -W -n {PKG}/{ACT}", 60)
time.sleep(6)
shot("ui-top")
RES["list_texts_seen"] = scroll_to_end()
shot("ui-end")
time.sleep(10)
meminfo("ui")
if os.environ.get("FARM_HPROF_UI"):
    bitmap_count("ui")

# ---- 2. HOME, 45 s ----
adb("input keyevent KEYCODE_HOME")
time.sleep(45)
meminfo("bg")

# ---- 3. explicit trim ----
log("send-trim-memory: " + adb(f"am send-trim-memory {PKG} HIDDEN"))
time.sleep(15)
meminfo("trim")
time.sleep(75)
meminfo("trim90")
# what a collection frees now (ART runs one on SIGUSR1): the icons trim dropped are unreachable, those kept are not
pid = adb(f"pidof {PKG}").split()
if pid:
    log("SIGUSR1 (GC): " + root(f"kill -10 {pid[0]}"))
    time.sleep(8)
    meminfo("gc")
    bitmap_count("gc")

# ---- 4. UI again: icons back, VPN still filtering ----
adb(f"am start -W -n {PKG}/{ACT}", 60)
time.sleep(4)
shot("reopen-top")
for _ in range(3):
    adb("input swipe 540 1900 540 700 120"); time.sleep(0.5)
time.sleep(2)
shot("reopen-scrolled")
meminfo("reopen")
adb("input keyevent KEYCODE_HOME")
RES["dns_check"] = dns_check(PROBE_UID) if PROBE_UID else None
RES["vpn_still_up"] = bool(app_vpn(UID))
time.sleep(2)
STOP.set()
crash = adb("logcat -b crash -d", 60)
open(os.path.join(OUT, "crash.txt"), "w").write(crash + "\n")
RES["crash_lines"] = len([l for l in crash.splitlines() if PKG in l or "FATAL" in l])
L = open(LOGF, errors="replace").read()
RES["athena_fatal"] = len(re.findall(r"FATAL EXCEPTION[^\n]*\n[^\n]*Process: com\.kin\.athena", L))
RES["low_memory_kills"] = len(re.findall(r"lowmemorykiller.*com\.kin\.athena|Killing \d+:com\.kin\.athena", L))
RES["pid_same"] = len({v.get("pid") for v in RES.get("mem", {}).values()}) == 1
finish("ok")

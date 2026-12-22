#!/usr/bin/env python3
"""uismoke: screens touched by the dead-code cleanup, through the UI of one build on a rooted google_apis emulator.

usage: uismoke.py --apk A --build LABEL --out DIR

Settings and About open; the logo tapped three times opens the Debug screen in a debug build and nothing in a release
build; Filtering > Custom Blocklist > Add opens the add dialog; Privacy & Security shows Export Backup (and whether the
"In Development" rows are there); no crash.
"""
import argparse, html, json, os, re, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
D = "/data/local/tmp/ui"
ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
A = ap.parse_args()
OUT = os.path.abspath(A.out)
for d in ("ui", "shot"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "checks": []}
PKG = UID = None


def log(msg):
    l = f"{time.time() - T0:8.1f} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1, default=str)


def check(name, ok, detail="", info=False):
    INFO["checks"].append({"name": name, "ok": bool(ok), "detail": detail, "info": info})
    log(f"CHECK {'OK ' if ok else 'BUG'} {name}{' (info)' if info else ''}: {str(detail)[:400]}")
    save("running")


def root(cmd, to=60):
    return adb(f"su 0 sh -c '{cmd}'", to)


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
    return adb(f"su 0 sh -c '{cmd}'", to)


# ---------------- VPN state and start (focus-gated taps, as in tunfault.py) ----------------
def vpns():
    o = adb("dumpsys connectivity", 30)
    nets = {}
    for l in o.splitlines():
        if l.startswith("  NetworkAgentInfo{"):
            i = re.search(r"network\{(\d+)\}", l)
            tr = re.search(r"Transports: ([A-Z|]+)", l)
            ow = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
            if i and tr and "VPN" in tr.group(1):
                nets[i.group(1)] = ow.group(1) if ow else ""
            elif i and re.search(r"type: VPN", l):  # API 24-25 format
                nets[i.group(1)] = ""
    return nets


def vpn_up():
    v = vpns()
    if any(o == UID for o in v.values()):
        return True
    svc = "ServiceRecord" in adb(f"dumpsys activity services {PKG} | grep -m1 ServiceRecord")
    if v and svc:
        return True
    return svc and "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
    return m.group(1) if m else None


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UIN = [0]


def uidump():
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{i:02d}.xml"), "w").write(x + "\n")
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


def tap(pkg_pat, n, why, fg=""):
    f = focus()
    if pkg_pat not in f and pkg_pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


def start_vpn(pkg):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pkg}/{ACT}", 60)
    time.sleep(3)
    shield_taps = 0; relaunches = 0
    for i in range(60):
        f = focus()
        up = vpn_up()
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up focus={f}")
            adb("input keyevent KEYCODE_HOME")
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
            x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f or "packageinstaller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
            if n: tap("permission" if "permission" in f else "packageinstaller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "OK", "Yes", "YES"])
            if n: tap("com.android.settings", n, "battery " + t, fg)
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am force-stop {pkg}"); time.sleep(1); adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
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
                    if fg != pkg and relaunches < 3:
                        relaunches += 1; shield_taps = 0
                        adb(f"am force-stop {pkg}"); time.sleep(1); adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{ACT}", 60)
        time.sleep(2.5)
    return vpn_up()



def varint(n):
    n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return bytes(out)


def ld(field, data):
    return varint(field << 3 | 2) + varint(len(data)) + data


def enc(prefs):
    out = b""
    for k, v in prefs.items():
        val = varint(1 << 3) + varint(1 if v else 0)
        out += ld(1, ld(1, k.encode()) + ld(2, val))
    return out


SEED = {"isFirstTimeRunning": False, "useRootMode": False, "useShizukuMode": False, "premiumUnlocked": True,
        "defaultAdListsOffered": True, "showDialog": False}


def dump(tag):
    nodes = uidump()
    for n in nodes:  # uiautomator writes &amp; and friends
        for k in ("text", "content-desc"):
            if n.get(k):
                n[k] = html.unescape(n[k])
    texts = [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")]
    adbx(["exec-out", "screencap", "-p"], 30, os.path.join(OUT, "shot", f"{tag}.png"))
    log(f"UI {tag}: {texts[:40]}")
    return nodes, texts


def tap_node(n, why):
    x1, y1, x2, y2 = n["b"]
    f = focus()
    if PKG not in f:
        log(f"REFUSE tap {why}: focus={f}"); return False
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2}")
    time.sleep(2.5)
    return True


def tap_text(texts, why, contains=False, scrolls=4):
    for i in range(scrolls + 1):
        nodes, _ = dump(f"{why}-{i}")
        for t in texts:
            for n in nodes:
                for k in ("text", "content-desc"):
                    v = (n.get(k) or "").strip()
                    if v and (v.lower() == t.lower() or (contains and t.lower() in v.lower())):
                        return tap_node(n, f"{why} '{v}'")
        adb(f"input swipe {W // 2} {int(H * 0.7)} {W // 2} {int(H * 0.35)} 400"); time.sleep(1.5)
    log(f"not found for {why}: {texts}")
    return False


def has(texts, t, contains=False):
    return any((x or "").strip().lower() == t.lower() or (contains and t.lower() in (x or "").lower()) for x in texts)


log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "input keyevent 82", "logcat -G 16M"):
    adb(c)
os.makedirs(os.path.join(OUT, "shot"), exist_ok=True)
W, H = 1080, 2400
m = re.search(r"(\d+)x(\d+)", adb("wm size"))
if m:
    W, H = int(m.group(1)), int(m.group(2))
adb(f"mkdir -p {D} && chmod 777 {D}")
log(f"install: {adbx(['install', '-r', '-g', A.apk], 300)[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
PKG = pk[0]; UID = pkg_uid(PKG)
INFO.update(pkg=PKG)
adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(6); adb(f"am force-stop {PKG}"); time.sleep(2)
local = os.path.join(OUT, "seed.pb"); open(local, "wb").write(enc(SEED))
adbx(["push", local, f"{D}/seed.pb"], 60)
files = f"/data/data/{PKG}/files"
own = root(f"stat -c %u:%g {files}").strip()
ds = f"{files}/datastore/settings.preferences_pb"
log(root(f"am force-stop {PKG}; mkdir -p {files}/datastore && cp {D}/seed.pb {ds} && chown -R {own} {files}/datastore && "
         f"chmod 700 {files}/datastore && chmod 600 {ds} && restorecon -R {files}/datastore; ls -lZ {files}/datastore"))
adb("logcat -c")
adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(8)
dump("home")

# Settings, then About: the logo tapped three times opens the Debug screen in debug builds only
check("settings opens", tap_text(["Settings"], "settings") and has(dump("settings")[1], "About"), "")
if tap_text(["About"], "about"):
    nodes, texts = dump("about")
    # the logo: an unlabeled view centred below the app bar (its tap detector is not "clickable" in the dump)
    cand = [n for n in nodes if not n.get("text") and not n.get("content-desc") and n["b"][1] > H * 0.1
            and n["b"][3] < H * 0.55 and abs((n["b"][0] + n["b"][2]) / 2 - W / 2) < W * 0.1 and (n["b"][2] - n["b"][0]) < W * 0.5]
    cand.sort(key=lambda n: (n["b"][2] - n["b"][0]) * (n["b"][3] - n["b"][1]))
    log(f"logo candidates: {[n.get('bounds') for n in cand]}")
    if cand:
        x1, y1, x2, y2 = cand[0]["b"]
        if PKG in focus():
            # three taps within the logo's 500 ms window: cmd input (no app_process start per tap)
            cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
            log("triple tap: " + adb(f"cmd input tap {cx} {cy}; cmd input tap {cx} {cy}; cmd input tap {cx} {cy}"))
        time.sleep(3)
        _, t2 = dump("after-logo")
        INFO["debug_screen_opened"] = has(t2, "Delete iptables chain")
        check("logo x3: Debug screen in debug builds only", INFO["debug_screen_opened"] == PKG.endswith(".debug"),
              f"opened={INFO['debug_screen_opened']} pkg={PKG}")
        if INFO["debug_screen_opened"]:
            adb("input keyevent KEYCODE_BACK"); time.sleep(2)
    else:
        check("logo found on About", False, "no candidate")
    adb("input keyevent KEYCODE_BACK"); time.sleep(2)

# Filtering > Custom Blocklist > Add: the add dialog opens and closes
if tap_text(["Filtering"], "filtering") and tap_text(["Custom Blocklist"], "custom-blocklist", contains=True):
    ok = tap_text(["Add Custom Blocklist"], "add-blocklist", scrolls=0)
    _, t3 = dump("add-dialog")
    check("custom blocklist add dialog opens", ok and has(t3, "Add Custom Blocklist"), t3[:15])
    adb("input keyevent KEYCODE_BACK"); time.sleep(2)
    adb("input keyevent KEYCODE_BACK"); time.sleep(2)
    adb("input keyevent KEYCODE_BACK"); time.sleep(2)
else:
    check("custom blocklist screen opens", False, "")

# Privacy & Security: the backup rows are there; the "In Development" rows are recorded
adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
if not has(dump("back-home")[1], "About"):
    tap_text(["Settings"], "settings2")
if tap_text(["Privacy & Security"], "privacy"):
    seen = set()
    for i in range(4):
        _, t = dump(f"privacy-{i}")
        seen.update(x for x in t if x)
        adb(f"input swipe {W // 2} {int(H * 0.7)} {W // 2} {int(H * 0.35)} 400"); time.sleep(1.5)
    INFO["privacy_in_development"] = any("In Development" in x for x in seen)
    check("privacy screen shows Export Backup", "Export Backup" in seen, sorted(seen)[:40])
    check("privacy screen: In Development rows (info)", True, INFO["privacy_in_development"], info=True)
lc = os.path.join(OUT, "logcat.txt")
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, lc)
bad = [l.rstrip()[:300] for l in open(lc, errors="replace") if re.search(r"FATAL EXCEPTION|Fatal signal|AndroidRuntime: Process: com.kin", l)]
check("no crash", not bad and bool(adb(f"pidof {PKG}")), bad[:6])
save("done")

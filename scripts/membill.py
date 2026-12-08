#!/usr/bin/env python3
"""membill: Athena's memory after open/close loops, and the Play billing connection lifecycle.

usage: membill.py --apk F --mapping F --variant before|after --flavor playstore|fdroid --mode mem|billing --list pro.txt --out DIR

mode mem (google_apis, root): HaGeZi Pro (adblock) pushed as the "Ad protection" list (files/hosts.json + the list file,
  as adsvs.py does), the VPN switched on with the shield button, then:
  s0_bg       10 s after HOME
  s1_back10   after 10x (am start MainActivity, 4 s, BACK, 3 s)       <- the requested measurement
  s2_rotate10 after 10 rotations with Athena in front (10 re-creations of the activity)
  s3_removed10 after 10x (am start, then its task removed as by a swipe in Recents: the activity finishes)
  heap dumps (am dumpheap -g) of s2/s3 with instance counts of MainActivity and the billing classes. On Android 12+
  BACK only moves the root activity to the back (it stays alive), and always_finish_activities needs a reboot, hence
  the rotation and task removal.
mode billing (google_apis_playstore, no root, no Google account): the same loops without lists, and per snapshot the
  bindings of the Play billing service (com.android.vending InAppBillingService) held by Athena; then
  s3_fg (app in front) / s4_home (6 s after HOME), and a purchase attempt from Settings > Lifetime Premium.
Every mode ends with a license check of a made-up key in About > Premium Code (the answer text is recorded).
Results: summary.json (+ raw meminfo, threads, service dumps, logcat, screenshots, ui dumps).
"""
import argparse, json, os, re, struct, subprocess, sys, threading, time

PKG = "com.kin.athena"
ACT = "com.kin.athena.presentation.MainActivity"
D = "/data/local/tmp/mb"
PRO = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
FAKE_KEY = "FARM-TEST-NOT-A-REAL-KEY-0000"

ap = argparse.ArgumentParser()
for a in ("apk", "mapping", "variant", "flavor", "mode", "list", "out"):
    ap.add_argument("--" + a, required=True)
A = ap.parse_args()
OUT = os.path.abspath(A.out)
for d in ("raw", "ui", "shots"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
RES = {"variant": A.variant, "flavor": A.flavor, "mode": A.mode, "api": os.environ.get("FARM_API"),
       "gh_run": os.environ.get("GITHUB_RUN_ID"), "snaps": {}, "events": []}


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    RES["status"] = status
    json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)


def finish(status):
    save(status); log(f"FINISH {status}"); sys.exit(0)


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbx(args, to=180, out=None):
    try:
        if out:
            with open(out, "wb") as f:
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb("su 0 sh -c '" + cmd.replace("'", "'\\''") + "'", to)


def raw(name, text):
    open(os.path.join(OUT, "raw", name), "w").write(text + "\n")


SHOT = [0]


def shot(tag):
    SHOT[0] += 1
    adbx(["exec-out", "screencap", "-p"], 30, os.path.join(OUT, "shots", f"{SHOT[0]:02d}-{tag}.png"))


# ---------------- UI ----------------
def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UI_I = [0]


def dump():
    UI_I[0] += 1
    for _ in range(3):
        if "dumped" in adb("uiautomator dump /sdcard/ui.xml 2>&1", 40):
            break
        time.sleep(1.5)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{UI_I[0]:03d}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def label(n):
    return (n.get("text") or n.get("content-desc") or "").replace("&amp;", "&").strip()


def find(nodes, texts, pkg=PKG, prefix=False):
    for t in texts:
        for n in nodes:
            if pkg and n.get("package") != pkg:
                continue
            l = label(n).lower()
            if l == t.lower() or (prefix and l.startswith(t.lower())):
                return n
    return None


def tap(n, why, owner=PKG):
    """taps only while the expected app has the focus"""
    f = focus()
    if owner not in f:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} '{label(n)[:40]}' at {(x1 + x2) // 2},{(y1 + y2) // 2}")
    return True


W, H = 1080, 2400


def screen():
    global W, H
    m = re.findall(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m[-1][0]), int(m[-1][1])


def swipe_up():
    adb(f"input swipe {W // 2} {int(H * 0.72)} {W // 2} {int(H * 0.30)} 350"); time.sleep(1.2)


def top_buttons(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] < H * 0.25
         and (n["b"][2] - n["b"][0]) < W * 0.3 and (n["b"][3] - n["b"][1]) < H * 0.15]
    if c:
        top = min((n["b"][1] + n["b"][3]) // 2 for n in c)
        c = [n for n in c if abs((n["b"][1] + n["b"][3]) // 2 - top) < 40]
    c.sort(key=lambda n: n["b"][0])
    return c


def launch():
    return adb(f"am start -W -n {PKG}/{ACT}", 60)


def vpn_up():
    return "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def system_dialogs(nodes, f):
    if "com.android.vpndialogs" in f:
        n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None) or find(nodes, ["OK", "Allow"], pkg=None)
        if n: tap(n, "vpn consent", "com.android.vpndialogs")
        return True
    if "GrantPermissions" in f or "permissioncontroller" in f:
        n = next((n for n in nodes if n.get("resource-id", "").endswith("permission_allow_button")), None) or find(nodes, ["Allow"], pkg=None)
        if n: tap(n, "permission", "permissioncontroller")
        return True
    if "RequestIgnoreBatteryOptimizations" in f:
        n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None)
        if n: tap(n, "battery", "com.android.settings")
        return True
    if any("isn't responding" in label(n) for n in nodes):
        RES["events"].append("ANR dialog")
        n = find(nodes, ["Wait"], pkg=None)
        if n:
            x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
        return True
    return False


def start_vpn():
    launch(); time.sleep(4)
    shield_taps = 0
    for i in range(40):
        f = focus()
        if vpn_up() and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up after {i} rounds"); return True
        nodes = dump()
        log(f"UI {i} focus={f[-80:]} texts={[label(n) for n in nodes if label(n)][:14]}")
        if system_dialogs(nodes, f):
            pass
        elif PKG in f:
            n = find(nodes, ["Use VPN"]) or find(nodes, ["Allow", "Continue", "Next", "Get started", "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(n, "athena")
            elif find(nodes, ["Disable Firewall"], prefix=True):
                n = find(nodes, ["Cancel"])
                if n: tap(n, "keep on")
            else:
                tb = top_buttons(nodes)
                if tb and shield_taps < 6:
                    shield_taps += 1; tap(tb[0], f"shield #{shield_taps}")
                    time.sleep(2)
        else:
            log("not in front: launch"); launch(); time.sleep(3)
        time.sleep(2.5)
    return vpn_up()


# ---------------- logcat ----------------
LOGF = os.path.join(OUT, "logcat.txt")
STOP = threading.Event()


def logcat_stream():
    with open(LOGF, "a") as f:
        while not STOP.is_set():
            p = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "main,system,crash"], stdout=f, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            while p.poll() is None and not STOP.is_set():
                time.sleep(0.5)
            if p.poll() is None:
                p.terminate()
            time.sleep(1)


# ---------------- measurements ----------------
def pid():
    return adb(f"pidof {PKG}").split()[0] if adb(f"pidof {PKG}").strip() else ""


def billing_bindings():
    """Athena's connections to the Play billing service, from the service's own record"""
    o = adb("dumpsys activity services com.android.vending", 60)
    blocks = re.split(r"\n(?=  \* ServiceRecord\{)", o)
    b = [x for x in blocks if "InAppBillingService" in x]
    txt = "\n".join(b)
    return txt, len(re.findall(r"ConnectionRecord\{[^}]*\}", txt)) if PKG in txt else 0, txt.count(PKG)


def snap(tag):
    time.sleep(1)
    p = pid()
    mi = adb(f"dumpsys meminfo {PKG}", 90)
    raw(f"{tag}-meminfo.txt", mi)
    g = lambda rx: (lambda m: int(m.group(1)) if m else None)(re.search(rx, mi))
    s = {"t": round(time.time(), 1), "pid": p,
         "pss_kb": g(r"TOTAL PSS:\s+(\d+)"), "rss_kb": g(r"TOTAL RSS:\s+(\d+)"),
         "java_heap_kb": g(r"Java Heap:\s+(\d+)"), "native_heap_kb": g(r"Native Heap:\s+(\d+)"),
         "code_kb": g(r"Code:\s+(\d+)"), "graphics_kb": g(r"Graphics:\s+(\d+)"),
         "native_alloc_kb": g(r"Native Heap\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)"),
         "activities": g(r"Activities:\s+(\d+)"), "views": g(r"Views:\s+(\d+)"), "viewroots": g(r"ViewRootImpl:\s+(\d+)"),
         "app_contexts": g(r"AppContexts:\s+(\d+)"), "proxy_binders": g(r"Proxy Binders:\s+(\d+)"),
         "local_binders": g(r"Local Binders:\s+(\d+)"),
         "sqlite_mem_kb": g(r"MEMORY_USED:\s+(\d+)"),
         "datatransport_db": "datatransport" in mi, "workdb": "androidx.work.workdb" in mi}
    if p:
        th = adb(f"ps -T -p {p}", 30)
        raw(f"{tag}-threads.txt", th)
        names = [l.split()[-1] for l in th.splitlines()[1:] if l.split()]
        s["threads"] = len(names)
        s["billing_threads"] = sum(1 for n in names if n.startswith("PlayBillingLib"))
        s["okhttp_threads"] = sum(1 for n in names if "OkHttp" in n or "Okio" in n)
        s["thread_names"] = sorted({re.sub(r"[-_ ]?\d+$", "", n) for n in names})
    acts = adb(f"dumpsys activity activities | grep -E 'ActivityRecord\\{{[^}}]*{PKG}'", 30)
    s["system_activity_records"] = len({m for m in re.findall(r"ActivityRecord\{(\w+)", acts)})
    if A.mode == "billing":
        txt, conns, mentions = billing_bindings()
        raw(f"{tag}-vending-billing-service.txt", txt)
        s["billing_service_connections"] = conns
        s["billing_service_mentions_athena"] = mentions
    s["vpn_up"] = vpn_up()
    RES["snaps"][tag] = s
    log(f"SNAP {tag} {json.dumps({k: v for k, v in s.items() if k != 'thread_names'})}")
    save("running")
    return s


def loop(tag, n=10, finish_each=False):
    if finish_each:
        adb("settings put global always_finish_activities 1")
    for i in range(n):
        launch(); time.sleep(4)
        if PKG not in focus():
            log(f"{tag} {i}: Athena not in front: {focus()}")
        adb("input keyevent KEYCODE_BACK"); time.sleep(3)
    if finish_each:
        adb("settings put global always_finish_activities 0")
    adb("input keyevent KEYCODE_HOME")
    time.sleep(10)


def rotate(r):
    adb("settings put system accelerometer_rotation 0"); adb(f"settings put system user_rotation {r}")
    adb(f"wm fixed-to-user-rotation enabled 2>&1; wm user-rotation lock {r} 2>&1 || cmd window user-rotation lock {r} 2>&1")
    time.sleep(3)


def rotate_loop(n=5):
    """2n re-creations of the activity by rotation, Athena in front"""
    launch(); time.sleep(4)
    for i in range(n):
        if PKG not in focus():
            log(f"rotate {i}: Athena not in front: {focus()}"); launch(); time.sleep(3)
        rotate(1); rotate(0)
    RES["rotation_check"] = adb("dumpsys input 2>/dev/null | grep -m1 -E 'SurfaceOrientation|orientation='")
    adb("input keyevent KEYCODE_HOME"); time.sleep(10)


def athena_tasks():
    o = adb("am stack list 2>&1", 30)
    ids = re.findall(r"taskId=(\d+): com\.kin\.athena/", o)
    return ids, o


def remove_loop(n=10):
    """n times: open the activity, then remove its task (as swiping it away in Recents), so the activity finishes"""
    how = []
    for i in range(n):
        launch(); time.sleep(4)
        ids, o = athena_tasks()
        if i == 0:
            raw("am-stack-list.txt", o)
        r = [adb(f"am stack remove {t} 2>&1", 30) for t in ids]
        time.sleep(2)
        if athena_tasks()[0]:
            # fallback: Recents, swipe the card away
            adb("input keyevent KEYCODE_APP_SWITCH"); time.sleep(2.5)
            adb(f"input swipe {W // 2} {int(H * 0.5)} {W // 2} {int(H * 0.05)} 150"); time.sleep(2)
            adb("input keyevent KEYCODE_HOME"); time.sleep(1)
            how.append("recents" if not athena_tasks()[0] else "failed")
        else:
            how.append("stack remove")
        time.sleep(2)
    RES["remove_how"] = how
    adb("input keyevent KEYCODE_HOME"); time.sleep(10)


CANARY = ["pagead2.googlesyndication.com", "googleads.g.doubleclick.net", "www.wikipedia.org"]


def canary(tag):
    r = {}
    for nm in CANARY:
        o = adb(f"ping -c 1 -W 3 {nm} 2>&1", 20)
        m = re.search(r"PING \S+ \(([^)]+)\)", o)
        r[nm] = m.group(1) if m else o.splitlines()[0][:60] if o else ""
    RES.setdefault("canary", {})[tag] = r
    log(f"CANARY {tag} {r}")


# ---------------- hprof ----------------
def hprof_counts(path, names):
    """instances per class name in an Android hprof (no GC done here; dump taken with -g)"""
    b = open(path, "rb").read()
    i = b.index(b"\0") + 1
    ids = struct.unpack(">I", b[i:i + 4])[0]; i += 12
    rid = (lambda o: struct.unpack(">I", b[o:o + 4])[0]) if ids == 4 else (lambda o: struct.unpack(">Q", b[o:o + 8])[0])
    strings, cls_name, counts = {}, {}, {}
    tsz = {2: ids, 4: 1, 5: 2, 6: 4, 7: 8, 8: 1, 9: 2, 10: 4, 11: 8}
    n = len(b)
    while i < n:
        tag = b[i]; ln = struct.unpack(">I", b[i + 5:i + 9])[0]; i += 9; end = i + ln
        if tag == 0x01:
            strings[rid(i)] = b[i + ids:end].decode("utf-8", "replace")
        elif tag == 0x02:
            cls_name[rid(i + 4)] = rid(i + 8 + ids)
        elif tag in (0x0C, 0x1C):
            j = i
            while j < end:
                st = b[j]; j += 1
                if st in (0xFF, 0x05, 0x07, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x90):
                    j += ids
                elif st == 0x01: j += 2 * ids
                elif st in (0x02, 0x03, 0x08, 0x8E): j += ids + 8
                elif st in (0x04, 0x06): j += ids + 4
                elif st == 0xFE: j += 4 + ids
                elif st == 0x20:
                    j += ids + 4 + 6 * ids + 4
                    cp = struct.unpack(">H", b[j:j + 2])[0]; j += 2
                    for _ in range(cp):
                        t = b[j + 2]; j += 3 + tsz[t]
                    sc = struct.unpack(">H", b[j:j + 2])[0]; j += 2
                    for _ in range(sc):
                        t = b[j + ids]; j += ids + 1 + tsz[t]
                    fc = struct.unpack(">H", b[j:j + 2])[0]; j += 2 + fc * (ids + 1)
                elif st == 0x21:
                    c = rid(j + ids + 4); l2 = struct.unpack(">I", b[j + 2 * ids + 4:j + 2 * ids + 8])[0]
                    counts[c] = counts.get(c, 0) + 1
                    j += 2 * ids + 8 + l2
                elif st == 0x22:
                    k = struct.unpack(">I", b[j + ids + 4:j + ids + 8])[0]; j += 2 * ids + 8 + k * ids
                elif st == 0x23:
                    k = struct.unpack(">I", b[j + ids + 4:j + ids + 8])[0]; t = b[j + ids + 8]; j += ids + 9 + k * tsz[t]
                elif st == 0xC3:
                    j += ids + 9
                else:
                    raise ValueError(f"hprof subtag {st:#x} at {j}")
        i = end
    byname = {}
    for c, s in cls_name.items():
        nm = strings.get(s, "").replace("/", ".")
        if nm in names:
            byname[nm] = byname.get(nm, 0) + counts.get(c, 0)
    return {names[k]: byname.get(k, 0) for k in names}


def obf_names():
    """original name -> class name in this build (R8 mapping)"""
    want = {ACT: "MainActivity", "com.kin.athena.data.service.billing.PlayStoreBillingManager": "PlayStoreBillingManager",
            "com.kin.athena.data.service.billing.FDroidBillingManager": "FDroidBillingManager",
            "com.android.billingclient.api.BillingClientImpl": "BillingClientImpl",
            "com.kin.athena.presentation.screens.settings.viewModel.SettingsViewModel": "SettingsViewModel"}
    m = {}
    for l in open(A.mapping, errors="replace"):
        if l.startswith((" ", "#")):
            continue
        o, _, r = l.strip().rstrip(":").partition(" -> ")
        if o in want:
            m[r] = want[o]
    m.setdefault(ACT, "MainActivity")
    return m


def heap(tag):
    p = pid()
    if not p:
        return
    f = f"{D}/{tag}.hprof"
    o = adb(f"am dumpheap -g {p} {f}", 180)
    time.sleep(8)
    loc = os.path.join(OUT, f"{tag}.hprof")
    adb(f"chmod 666 {f}")
    adbx(["pull", f, loc], 300)
    adb(f"rm -f {f}")
    if not os.path.exists(loc) or os.path.getsize(loc) < 1000:
        RES["snaps"][tag]["heap"] = f"no dump: {o[-200:]}"
        return
    try:
        RES["snaps"][tag]["heap"] = hprof_counts(loc, obf_names())
    except Exception as e:
        RES["snaps"][tag]["heap"] = f"parse error {e!r}"
    log(f"HEAP {tag} {RES['snaps'][tag]['heap']} ({os.path.getsize(loc)} bytes)")
    os.remove(loc)  # big; the counts are what is kept
    save("running")


# ---------------- UI flows ----------------
def goto_settings():
    for i in range(6):
        if PKG not in focus():
            launch(); time.sleep(3)
        nodes = dump()
        if find(nodes, ["Settings"]) and (find(nodes, ["About"]) or find(nodes, ["Colors & Styles"])):
            return True
        tb = top_buttons(nodes)
        if find(nodes, ["Tap the security icon"], prefix=True) and tb:
            tap(tb[0], "first-run overlay: shield"); time.sleep(2)
            nodes = dump()
            n = find(nodes, ["Cancel"])
            if n: tap(n, "keep the firewall on")
            elif find(nodes, ["Use VPN"]): adb("input keyevent KEYCODE_BACK")
            time.sleep(1.5); continue
        if find(nodes, ["Search"], prefix=True) and len(tb) >= 2:
            tap(tb[-1], "settings button"); time.sleep(2); continue
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
    return False


def purchase_attempt():
    r = {}
    launch(); time.sleep(3)
    if not goto_settings():
        r["result"] = "settings not reached"; return r
    shot("settings")
    n = None
    for _ in range(3):
        nodes = dump()
        n = find(nodes, ["Lifetime Premium"])
        if n:
            break
        swipe_up()
    r["price_text"] = [label(x) for x in nodes if "premium" in label(x).lower() or "support" in label(x).lower()][:6]
    if not n:
        r["result"] = "no Lifetime Premium row"; return r
    tap(n, "Lifetime Premium"); time.sleep(8)
    f = focus(); r["focus_after_tap"] = f
    shot("after-purchase-tap")
    nodes = dump()
    r["texts_after_tap"] = [label(x) for x in nodes if label(x)][:25]
    r["screen_owner"] = sorted({x.get("package") for x in nodes})
    for _ in range(4):
        if PKG in focus():
            break
        adb("input keyevent KEYCODE_BACK"); time.sleep(2)
    r["back_in_athena"] = PKG in focus()
    return r


def license_check():
    r = {}
    if not goto_settings():
        r["result"] = "settings not reached"; return r
    n = None
    for _ in range(5):
        nodes = dump()
        n = find(nodes, ["About"])
        if n:
            break
        swipe_up()
    if not n:
        r["result"] = "no About"; return r
    tap(n, "About"); time.sleep(2)
    for _ in range(5):
        nodes = dump()
        n = find(nodes, ["Premium Code"])
        if n:
            break
        swipe_up()
    if not n:
        r["result"] = "no Premium Code"; return r
    tap(n, "Premium Code"); time.sleep(2)
    nodes = dump()
    e = next((x for x in nodes if x.get("class", "").endswith("EditText") and x.get("package") == PKG), None)
    if not e:
        r["result"] = "no text field"; shot("license-no-field"); return r
    tap(e, "code field"); time.sleep(1)
    adb(f"input text {FAKE_KEY}"); time.sleep(1.5)
    nodes = dump()
    v = find(nodes, ["Verify"])
    if not v:
        r["result"] = "no Verify"; return r
    t0 = time.time()
    tap(v, "Verify")
    for _ in range(20):
        time.sleep(1.5)
        nodes = dump()
        if not find(nodes, ["Verifying..."]):
            break
    r["seconds"] = round(time.time() - t0, 1)
    shot("license-result")
    r["texts"] = [label(x) for x in nodes if label(x)][:20]
    r["message"] = next((label(x) for x in nodes if re.search(r"(?i)invalid|error|fail|server|network", label(x))), None)
    adb("input keyevent KEYCODE_BACK"); time.sleep(1)
    return r


# ================= run =================
log(f"START {json.dumps(RES)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "settings put global always_finish_activities 0"):
    adb(c)
screen()
RES["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                     ("fingerprint", "ro.build.fingerprint"), ("debuggable", "ro.debuggable"))}
RES["has_su"] = adb("su 0 id").startswith("uid=0")
RES["vending"] = adb("pm list packages com.android.vending")
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
if PKG not in adb(f"pm list packages {PKG}"):
    finish("fail: install")
RES["version"] = adb(f"dumpsys package {PKG} | grep -m1 versionName")
adb(f"mkdir -p {D} && chmod 777 {D}")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
adb(f"dumpsys deviceidle whitelist +{PKG}")
adb("logcat -b all -c")
threading.Thread(target=logcat_stream, daemon=True).start()

if A.mode == "mem":
    if not RES["has_su"]:
        finish("fail: no su")
    adb(f"am force-stop {PKG}")   # before the first start, as adsvs.py does
    enc = PRO.replace(":", "%3A").replace("/", "%2F")
    cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                     "items": [{"title": PRO, "location": PRO, "state": "DENY"}], "exceptions": []}}
    cp = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(cp, "w"))
    for local, rel in ((cp, "hosts.json"), (A.list, enc)):
        adbx(["push", local, f"{D}/put"], 300)
        dd = f"/data/data/{PKG}"
        log(f"put {rel}: " + root(f"mkdir -p {dd}/files && cp {D}/put {dd}/files/{rel} && chown $(stat -c %u:%g {dd}) {dd}/files {dd}/files/{rel} "
                                  f"&& chmod 660 {dd}/files/{rel} && chcon $(stat -c %C {dd}) {dd}/files/{rel} && rm {D}/put && ls -lnZ {dd}/files/{rel}")[-200:])

t_vpn = time.time()
RES["vpn_started"] = start_vpn()
RES["vpn_start_s"] = round(time.time() - t_vpn, 1)
shot("vpn")
if not RES["vpn_started"]:
    RES["events"].append("VPN did not start")

if A.mode == "mem":
    n = None
    for _ in range(60):
        m = re.findall(r"Domain rules loaded: (\d+) total", open(LOGF, errors="replace").read())
        if m:
            n = int(m[-1]); break
        time.sleep(5)
    RES["rules_loaded"] = n
    log(f"rules loaded: {n}")
    if not n or n < 100000:
        RES["events"].append(f"HaGeZi Pro not loaded ({n})")

adb("input keyevent KEYCODE_HOME"); time.sleep(10)
canary("start")
snap("s0_bg")
loop("back10")
snap("s1_back10")
canary("after_back10")
rotate_loop()
snap("s2_rotate10")
heap("s2_rotate10")
remove_loop()
snap("s3_removed10")
heap("s3_removed10")
snap("s3b_after_gc")      # meminfo again, right after the GC of the heap dump
time.sleep(60)
heap_tag = "s3c_60s_later"
RES["snaps"][heap_tag] = {}
heap(heap_tag)

if A.mode == "billing":
    launch(); time.sleep(6)
    snap("s4_fg")
    adb("input keyevent KEYCODE_HOME"); time.sleep(6)
    snap("s5_home")
    RES["purchase_attempt"] = purchase_attempt()
    log(f"purchase attempt: {RES['purchase_attempt']}")
    adb("input keyevent KEYCODE_HOME"); time.sleep(6)
    snap("s6_after_purchase_home")

launch(); time.sleep(3)
RES["license_check"] = license_check()
log(f"license check: {RES['license_check']}")
adb("input keyevent KEYCODE_HOME"); time.sleep(3)

L = open(LOGF, errors="replace").read()
RES["crashes"] = re.findall(r"FATAL EXCEPTION[^\n]*\n[^\n]*Process: com\.kin\.athena[^\n]*\n(?:[^\n]*\n){0,6}", L)[:3]
RES["athena_warn_err"] = [l[:300] for l in L.splitlines() if " Athena" in l and ("[ ! ]" in l) and ("illing" in l or "icense" in l or "Setup" in l or "Service disconnected" in l)][-40:]
RES["billing_lib_lines"] = [l[:300] for l in L.splitlines() if "BillingClient" in l or "BillingLogger" in l][-40:]
RES["vpn_up_end"] = vpn_up()
STOP.set()
finish("ok")

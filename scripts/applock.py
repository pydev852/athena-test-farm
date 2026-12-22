#!/usr/bin/env python3
"""applock: Athena's app lock against process death, system dialogs, file pickers and real backgrounding.

usage: applock.py --apk athena.apk --pkg com.kin.athena.debug --out DIR [--probe probe.apk] [--build TAG] [--only a,b]

English UI only. Every scenario clears Athena's data, writes the lock (passcode 111111 or pattern 1-2-3, and the
defaultRoute older builds read) into its DataStore, then drives the UI. Each scenario records screenshots + dumps and a
verdict in result.json -> scenarios[]. Animations are on (scale 1), so a screen shown on the way is seen.

Scenarios:
  death-pin / death-pattern  unlock, open Settings, Home, `am kill`, open from the launcher: the lock must show first
                             (screenrecord of the reopening as a frame strip), and after unlocking no saved screen
  background                 Home / recents / screen off then back: locked each time; rotation while unlocked: not
  wizard                     first run with a lock: shield -> Use VPN -> VPN consent, nearby devices, notifications,
                             battery: the wizard finishes, the VPN runs, no lock screen in between
  backup                     Privacy: export through the file picker (Save), then import (Settings unticked): both
                             finish ("Backup exported/imported successfully" in logcat), no lock screen in between
  settings-intent            Network > Kill switch opens Android's VPN settings; Back returns to Network, not the lock
  no-resume-lock             "Lock on resume" off: Home + reopen does not lock; Back out + reopen locks; process death locks
  set-in-session             no lock; set a PIN in Privacy; rotate: the lock screen must not show
"""
import argparse, json, os, re, subprocess, time

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--pkg", default="com.kin.athena")
ap.add_argument("--out", required=True)
ap.add_argument("--probe", default="")
ap.add_argument("--build", default="")
ap.add_argument("--only", default="")
A = ap.parse_args()

PKG = A.pkg
ACT = "com.kin.athena.presentation.MainActivity"
OUT = os.path.abspath(A.out)
os.makedirs(OUT, exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
API = int(float(os.environ.get("FARM_API", "34").split("-")[0]))
INFO = {"build": A.build, "api": API, "pkg": PKG, "gh_run": os.environ.get("GITHUB_RUN_ID"), "scenarios": []}
PIN = "111111"
LOCK_ROUTE = "subSettings/lock/null"
T_PIN = "Enter Password"
T_PATTERN = "Lock Pattern"
D = "/data/local/tmp/al"
try:
    from PIL import Image
except Exception:
    Image = None


def log(msg):
    l = f"{time.time() - T0:8.1f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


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
    return adb("su 0 sh -c '" + cmd.replace("'", "'\\''") + "'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1, ensure_ascii=False)


# ---------------- UI ----------------
W = [1080]; H = [2400]; DENS = [2.625]


def screen_size():
    o = adb("wm size"); m = re.findall(r"(\d+)x(\d+)", o)
    w, h = (int(m[-1][0]), int(m[-1][1])) if m else (1080, 2400)
    rot = adb("dumpsys input 2>/dev/null | grep -m1 -E 'SurfaceOrientation|orientation='")
    if re.search(r"SurfaceOrientation: [13]|orientation=[13]", rot):
        w, h = h, w
    W[0], H[0] = w, h
    d = re.findall(r"(\d+)", adb("wm density"))
    if d:
        DENS[0] = int(d[-1]) / 160


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def parse(x):
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def dump(path=None):
    x = ""
    for i in range(3):
        o = adb("uiautomator dump /sdcard/ui.xml 2>&1", 40)
        if "dumped" in o:
            x = adb("cat /sdcard/ui.xml", 30)
            break
        time.sleep(1.5)
    adb("rm -f /sdcard/ui.xml")
    if path:
        open(path, "w", encoding="utf-8").write(x + "\n")
    return parse(x)


def unesc(s):
    return s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&#10;", "\n").replace("&apos;", "'")


def label(n):
    return unesc(n.get("text") or n.get("content-desc") or "").strip()


def find(nodes, texts, exact=False, pkg=PKG):
    if isinstance(texts, str):
        texts = [texts]
    for t in texts:
        for n in nodes:
            if pkg and n.get("package") != pkg:
                continue
            if label(n).lower() == t.lower():
                return n
    if exact:
        return None
    for t in texts:
        for n in nodes:
            if pkg and n.get("package") != pkg:
                continue
            if label(n).lower().startswith(t.lower()) and len(t) >= 2:
                return n
    return None


def tap_xy(x, y, why):
    adb(f"input tap {x} {y}"); log(f"TAP {why} at {x},{y}")


def tapn(n, why):
    x1, y1, x2, y2 = n["b"]
    tap_xy((x1 + x2) // 2, (y1 + y2) // 2, f"{why} '{label(n)[:40]}'")


def key(k, why=""):
    adb(f"input keyevent {k}"); log(f"KEY {k} {why}")


def swipe_up():
    x = W[0] // 2
    adb(f"input swipe {x} {int(H[0] * 0.72)} {x} {int(H[0] * 0.30)} 350"); time.sleep(1.5)


def swipe_down(n=1):
    x = W[0] // 2
    for _ in range(n):
        adb(f"input swipe {x} {int(H[0] * 0.30)} {x} {int(H[0] * 0.80)} 200")
    time.sleep(1.5)


S = {}   # current scenario


def shot(name):
    i = len(S["shots"])
    base = f"{i:02d}-{name}"
    d = S["dir"]
    png = os.path.join(d, base + ".png")
    adbx(["exec-out", "screencap", "-p"], 60, png)
    f = base + ".png"
    if Image is not None and os.path.exists(png):
        try:
            Image.open(png).convert("RGB").save(os.path.join(d, base + ".jpg"), quality=80)
            os.remove(png); f = base + ".jpg"
        except Exception as e:
            log(f"jpeg: {e}")
    nodes = dump(os.path.join(d, base + ".xml"))
    fo = focus()
    rec = {"name": name, "file": f, "focus": fo[-90:], "pid": adb(f"pidof {PKG}"), "t": round(time.time() - T0, 1),
           "screen": screen_kind(nodes, fo), "texts": [label(n)[:60] for n in nodes if label(n)][:40]}
    S["shots"].append(rec)
    log(f"SHOT {S['name']}/{base} screen={rec['screen']} focus={fo[-60:]} texts={rec['texts'][:10]}")
    save("running")
    return nodes


def shs(name):
    """shot(), returning the kind of screen it shows."""
    shot(name)
    return S["shots"][-1]["screen"]


def screen_kind(nodes, fo=None):
    """lock / home / settings / privacy / network / other app / unknown"""
    fo = fo if fo is not None else focus()
    if PKG not in fo:
        if "vpndialogs" in fo: return "vpn-consent"
        if "permissioncontroller" in fo or "GrantPermissions" in fo: return "permission"
        if "documentsui" in fo.lower(): return "file-picker"
        if "RequestIgnoreBatteryOptimizations" in fo: return "battery"
        if "com.android.settings" in fo: return "android-settings"
        if "launcher" in fo.lower() or "Launcher" in fo: return "launcher"
        return "other:" + fo[-50:]
    t = [label(n) for n in nodes if n.get("package") == PKG]
    if T_PIN in t or T_PATTERN in t: return "lock"
    if "Setup Password" in t or "Enter the PIN again" in t: return "lock-setup"
    if "Choose Method" in t or "Use VPN" in t: return "wizard"
    if "Export Backup" in t or "Import Backup" in t or "Lock on Resume" in t or "App Lock" in t: return "privacy"
    if "Kill Switch" in t: return "network"
    if "Colors & Styles" in t or "About" in t: return "settings"
    if any(x.startswith("Search") for x in t) or "Firewall" in t: return "home"
    return "athena-unknown"


def now_screen():
    return screen_kind(dump())


def wait_focus(sub, secs=12):
    for _ in range(int(secs * 2)):
        if sub in focus():
            return True
        time.sleep(0.5)
    return False


def start(how="launcher"):
    if how == "launcher":
        o = adb(f"am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n {PKG}/{ACT}", 60)
    else:
        o = adb(f"am start -W -n {PKG}/{ACT}", 60)
    log("START " + " ".join(l for l in o.splitlines() if "Status" in l or "LaunchState" in l or "TotalTime" in l))
    time.sleep(3)


def pin_keys(nodes):
    k = {}
    for x in nodes:
        if x.get("package") == PKG and re.fullmatch(r"\d", label(x)):
            k[label(x)] = x
    return k


def enter_pin(pin=PIN):
    nodes = dump(); k = pin_keys(nodes)
    if len(k) < 10:
        log(f"keypad not found: {sorted(k)}"); return False
    for d in pin:
        x1, y1, x2, y2 = k[d]["b"]
        adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); time.sleep(0.35)
    log(f"PIN entered"); time.sleep(2.5)
    return True


def draw_pattern():
    """Draws 1-2-3 (the top row) on the pattern grid: a straight swipe through the three top cells."""
    nodes = dump()
    t = find(nodes, T_PATTERN, exact=True)
    if not t:
        log("pattern title not found"); return False
    dp = DENS[0]
    top = t["b"][3] + 16 * dp
    bottom = H[0] - 48 * dp - 36 * dp
    side = min(W[0], bottom - top, 300 * dp)
    cx, cy = W[0] / 2, (top + bottom) / 2
    x0, y0 = cx - side / 2, cy - side / 2
    y = int(y0 + side / 6)
    xa, xb = int(x0 + side / 6), int(x0 + 5 * side / 6)
    adb(f"input swipe {xa} {y} {xb} {y} 900")
    log(f"PATTERN swipe {xa},{y} -> {xb},{y} (side {side:.0f})")
    time.sleep(2.5)
    return True


def unlock(kind):
    return enter_pin() if kind == "pin" else draw_pattern()


def top_buttons(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] < H[0] * 0.25
         and (n["b"][2] - n["b"][0]) < W[0] * 0.3 and (n["b"][3] - n["b"][1]) < H[0] * 0.15]
    if c:
        top = min((n["b"][1] + n["b"][3]) // 2 for n in c)
        c = [n for n in c if abs((n["b"][1] + n["b"][3]) // 2 - top) < 40]
    c.sort(key=lambda n: n["b"][0])
    return c


def open_settings():
    nodes = dump()
    if screen_kind(nodes) != "home":
        log("open_settings: not on home"); return False
    tb = top_buttons(nodes)
    if len(tb) < 2:
        log("open_settings: no top buttons"); return False
    tapn(tb[-1], "settings button"); time.sleep(2.5)
    return now_screen() == "settings"


def find_scroll(texts, tries=6):
    for i in range(tries):
        n = find(dump(), texts)
        if n:
            return n
        swipe_up()
    log(f"NOT FOUND {texts}")
    return None


def open_sub(title):
    n = find_scroll(title)
    if not n:
        return False
    tapn(n, title); time.sleep(2.5)
    return True


def system_dialogs(rounds=10, tag="sys"):
    """Answers VPN consent, runtime permission and battery dialogs, a shot of each first. Returns what it answered."""
    seen = []
    for r in range(rounds):
        f = focus()
        nodes = dump()
        if "com.android.vpndialogs" in f or any(n.get("package") == "com.android.vpndialogs" for n in nodes):
            shot(f"{tag}-vpn-consent"); seen.append("vpn")
            n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None) or find(nodes, ["OK", "Allow"], pkg=None)
            if n: tapn(n, "vpn consent OK")
        elif "permissioncontroller" in f or "GrantPermissions" in f:
            shot(f"{tag}-permission"); seen.append("perm")
            n = next((n for n in nodes if n.get("resource-id", "").endswith("permission_allow_button")), None) \
                or next((n for n in nodes if n.get("resource-id", "").endswith("permission_allow_foreground_only_button")), None) \
                or find(nodes, ["Allow"], pkg=None)
            if n: tapn(n, "permission allow")
        elif "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "atter" in f):
            shot(f"{tag}-battery"); seen.append("battery")
            n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None) or find(nodes, ["Allow"], pkg=None)
            if n: tapn(n, "battery allow")
        elif any("isn't responding" in label(n) or "keeps stopping" in label(n) for n in nodes):
            shot(f"{tag}-anr-or-crash"); seen.append("anr/crash")
            n = find(nodes, ["Wait", "Close app", "Close"], pkg=None)
            if n: tapn(n, "anr/crash dialog")
        else:
            if r == 0:
                time.sleep(1.5)
                continue
            return seen
        time.sleep(2.5)
    return seen


def vpn_up():
    return "tun" in adb("ip -o addr show 2>/dev/null | grep tun")


def rotate(r):
    adb("settings put system accelerometer_rotation 0")
    adb(f"settings put system user_rotation {r}")
    adb(f"wm user-rotation lock {r} 2>&1 || cmd window user-rotation lock {r} 2>&1")
    time.sleep(3); screen_size()
    log(f"ROTATE {r} -> {W[0]}x{H[0]}")


def logcat_lines(pattern):
    o = adbx(["logcat", "-d", "-v", "time", "-s", "Athena:*"], 60)
    return [l for l in o.splitlines() if re.search(pattern, l)]


# ---------------- DataStore (Preferences protobuf) ----------------
def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s; s += 7
        if not c & 0x80:
            return r, i


def enc_varint(n):
    o = bytearray()
    while True:
        c = n & 0x7F; n >>= 7
        o.append(c | (0x80 if n else 0))
        if not n:
            return bytes(o)


def pb_entries(b):
    out = []; i = 0
    while i < len(b):
        tag, i = varint(b, i)
        n, i = varint(b, i); e = b[i:i + n]; i += n
        if tag >> 3 != 1:
            continue
        j = 0; k = v = None
        while j < len(e):
            t, j = varint(e, j); m, j = varint(e, j); x = e[j:j + m]; j += m
            if t >> 3 == 1:
                k = x.decode(errors="replace")
            elif t >> 3 == 2:
                v = x
        out.append((k, v))
    return out


def pb_build(entries):
    o = bytearray()
    for k, v in entries:
        kb = k.encode()
        e = b"\x0a" + enc_varint(len(kb)) + kb + b"\x12" + enc_varint(len(v)) + v
        o += b"\x0a" + enc_varint(len(e)) + e
    return bytes(o)


def pb_value(v):
    if isinstance(v, bool):
        return b"\x08" + (b"\x01" if v else b"\x00")
    s = str(v).encode()
    return b"\x2a" + enc_varint(len(s)) + s


def ds_dir():
    return f"/data/data/{PKG}/files/datastore"


def ds_set(changes):
    adb(f"am force-stop {PKG}"); time.sleep(1)
    p = ds_dir() + "/settings.preferences_pb"
    root(f"mkdir -p {D}; rm -f {D}/sp.cur; cp {p} {D}/sp.cur 2>/dev/null; chmod 666 {D}/sp.cur 2>/dev/null")
    lp = os.path.join(OUT, "sp.cur")
    if os.path.exists(lp):
        os.remove(lp)
    adbx(["pull", f"{D}/sp.cur", lp], 30)
    b = open(lp, "rb").read() if os.path.exists(lp) else b""
    ent = [(k, v) for k, v in pb_entries(b) if k not in changes]
    for k, v in changes.items():
        if v is not None:
            ent.append((k, pb_value(v)))
    np = os.path.join(OUT, "sp.new"); open(np, "wb").write(pb_build(ent))
    adbx(["push", np, f"{D}/sp.new"], 30)
    uid = root(f"stat -c %u /data/data/{PKG}")
    o = root(f"am force-stop {PKG}; mkdir -p {ds_dir()}; cat {D}/sp.new > {p} && chown -R {uid}:{uid} /data/data/{PKG}/files "
             f"&& restorecon -R /data/data/{PKG}/files; am force-stop {PKG}")
    log(f"DATASTORE {list(changes)}: {o[-100:]} keys={[k for k, _ in ent]}")


def fresh(lock=None, first_run=False, extra=None):
    """Clears Athena, opens it once (so its files exist), writes the lock into its settings."""
    adb(f"am force-stop {PKG}; pm clear {PKG}", 60)
    adb(f"appops set {PKG} ACTIVATE_VPN default; pm revoke {PKG} android.permission.POST_NOTIFICATIONS 2>&1")
    adb("logcat -c -b all")
    start("plain"); time.sleep(3)
    ch = {"isFirstTimeRunning": first_run}
    if lock == "pin":
        ch.update({"passcode": PIN, "defaultRoute": LOCK_ROUTE})
    elif lock == "pattern":
        ch.update({"pattern": "123", "defaultRoute": LOCK_ROUTE})
    ch.update(extra or {})
    ds_set(ch)
    adb("logcat -c -b all")


def kill_app(pid):
    """Process death as the low-memory killer does it: am kill (cached process), else SIGKILL. The task stays."""
    for i in range(6):
        adb(f"am kill {PKG}"); time.sleep(2)
        now = adb(f"pidof {PKG}")
        if now != pid:
            log(f"am kill: pid {pid} -> '{now}' (try {i + 1})")
            return now
    root(f"kill -9 {pid}"); time.sleep(2)
    now = adb(f"pidof {PKG}")
    log(f"kill -9: pid {pid} -> '{now}'")
    return now


def verdict(ok, why):
    S["ok"] = bool(ok)
    S["why"] = why
    log(f"VERDICT {S['name']}: {'PASS' if ok else 'FAIL'} - {why}")


def record_reopen(tag, seconds=6):
    """screenrecord while Athena is opened from the launcher; frames -> a strip of jpgs (if ffmpeg is there)."""
    adb("rm -f /sdcard/r.mp4")
    rec = subprocess.Popen(["adb", "shell", f"screenrecord --time-limit {seconds} --bit-rate 4000000 /sdcard/r.mp4"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    time.sleep(1.0)
    start("launcher")
    try:
        rec.wait(timeout=seconds + 15)
    except subprocess.TimeoutExpired:
        rec.kill()
    time.sleep(1)
    mp4 = os.path.join(S["dir"], f"{tag}.mp4")
    adbx(["pull", "/sdcard/r.mp4", mp4], 60)
    if os.path.exists(mp4) and os.path.getsize(mp4) > 0:
        fdir = os.path.join(S["dir"], f"{tag}-frames"); os.makedirs(fdir, exist_ok=True)
        r = subprocess.run(["ffmpeg", "-loglevel", "error", "-i", mp4, "-vf", "fps=10,scale=270:-1", os.path.join(fdir, "f%03d.jpg")],
                           capture_output=True, text=True)
        S[f"{tag}_frames"] = len(os.listdir(fdir))
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-pattern_type", "glob", "-i", os.path.join(fdir, "f*.jpg"),
                        "-vf", "tile=10x6", "-frames:v", "1", os.path.join(S["dir"], f"{tag}-strip.jpg")], capture_output=True)
        log(f"recorded {tag}: {os.path.getsize(mp4)} bytes, {S[f'{tag}_frames']} frames {r.stderr[-200:]}")
    else:
        S[f"{tag}_frames"] = 0
        log(f"recorded {tag}: no video")


# ---------------- scenarios ----------------
def sc_death(kind):
    fresh(kind)
    start("launcher")
    first = shs("start")
    unlock(kind)
    shot("unlocked")
    open_settings()
    shot("settings")
    key("KEYCODE_HOME", "leave"); time.sleep(3)
    pid_before = adb(f"pidof {PKG}")
    pid_after = kill_app(pid_before)
    log(f"am kill: pid {pid_before} -> '{pid_after}'")
    S["killed"] = pid_before != "" and pid_after != pid_before
    record_reopen("reopen")
    nodes = shot("reopened")
    reopened = S["shots"][-1]["screen"]
    unlock(kind)
    shot("after-unlock")
    after = S["shots"][-1]["screen"]
    S["summary"] = {"first": first, "killed": S["killed"], "reopened": reopened, "after_unlock": after}
    verdict(first == "lock" and S["killed"] and reopened == "lock" and after == "home",
            f"start={first} killed={S['killed']} reopened={reopened} after-unlock={after}")


def sc_background():
    fresh("pin")
    start("launcher"); shot("start"); enter_pin(); shot("unlocked")
    open_settings(); shot("settings")
    res = {}
    # Home
    key("KEYCODE_HOME", "home"); time.sleep(3)
    start("launcher"); res["home"] = shs("after-home")
    if res["home"] == "lock": enter_pin()
    open_settings()
    # recents
    # the overview alone keeps Athena as a live tile (not stopped): peek, then switch to another app and back
    key("KEYCODE_APP_SWITCH", "recents"); time.sleep(3); shot("recents")
    tap_xy(W[0] // 2, H[0] // 2, "the task in recents"); time.sleep(3)
    res["recents_peek"] = shs("after-recents-peek")
    if res["recents_peek"] == "lock": enter_pin(); open_settings()
    adb("am start -W -a android.settings.SETTINGS"); time.sleep(3); shot("other-app")
    key("KEYCODE_APP_SWITCH", "recents"); time.sleep(3); shot("recents-2")
    nodes = dump()
    card = [x for x in nodes if label(x) == "Athena" or label(x).startswith("Athena")]
    log(f"recents cards: {[(label(x), x.get('bounds')) for x in nodes if x.get('package', '').endswith('launcher') and label(x)][:12]}")
    swipe_x = int(W[0] * 0.15); adb(f"input swipe {swipe_x} {H[0] // 2} {int(W[0] * 0.85)} {H[0] // 2} 300"); time.sleep(2)
    shot("recents-scrolled")
    tap_xy(W[0] // 2, H[0] // 2, "Athena's task in recents"); time.sleep(3)
    res["recents"] = shs("after-recents-switch")
    if PKG not in focus():
        start("launcher"); res["recents"] = "via-launcher:" + shs("after-recents-fallback")
    if res["recents"].endswith("lock"): enter_pin()
    # screen off
    key("KEYCODE_SLEEP", "screen off"); time.sleep(4)
    key("KEYCODE_WAKEUP", "screen on"); time.sleep(2)
    adb("wm dismiss-keyguard"); time.sleep(2)
    if PKG not in focus():
        swipe_up(); time.sleep(1)
    res["screen_off"] = shs("after-screen-off")
    if res["screen_off"] == "lock": enter_pin()
    # rotation while unlocked on Settings: no lock
    open_settings(); shot("settings-before-rotation")
    rotate(1); res["rotation_land"] = shs("rotated-landscape")
    rotate(0); res["rotation_back"] = shs("rotated-back")
    S["summary"] = res
    verdict(res["home"] == "lock" and res["recents"].endswith("lock") and res["screen_off"] == "lock"
            and res["rotation_land"] not in ("lock",) and res["rotation_back"] not in ("lock",), json.dumps(res))


def sc_wizard():
    fresh("pin", first_run=True)
    start("launcher"); shot("start"); enter_pin(); nodes = shot("unlocked-first-run")
    tb = top_buttons(nodes)
    if not tb:
        verdict(False, "no shield button"); return
    tapn(tb[0], "shield"); time.sleep(2.5)
    nodes = shot("method-sheet")
    n = find(nodes, "Use VPN")
    if not n:
        verdict(False, "no Use VPN"); return
    tapn(n, "Use VPN"); time.sleep(2.5)
    screens = []
    seen = []
    for i in range(6):
        seen += system_dialogs(8, f"w{i}")
        time.sleep(2)
        sk = now_screen(); screens.append(sk)
        if sk == "lock":
            shot(f"lock-during-wizard-{i}")
            break
        if vpn_up():
            break
    time.sleep(4)
    shot("after-wizard")
    up = vpn_up()
    final = S["shots"][-1]["screen"]
    S["summary"] = {"dialogs": seen, "screens": screens, "vpn_up": up, "final": final}
    verdict(up and "lock" not in screens and final != "lock" and "vpn" in seen,
            f"dialogs={seen} screens={screens} vpn_up={up} final={final}")


def privacy():
    if not open_settings():
        return False
    swipe_down(3)
    return open_sub("Privacy & Security") and now_screen() == "privacy"


def picker_save():
    """In DocumentsUI's create-document screen: the Save button."""
    for i in range(8):
        nodes = dump()
        n = None
        for x in nodes:
            if "documentsui" in x.get("package", "") and label(x).lower() == "save":
                n = x
        if n:
            shot("picker-save")
            tapn(n, "picker save"); time.sleep(3)
            # "replace the file?"
            nodes = dump()
            m = find(nodes, ["OK", "Replace"], pkg=None)
            if m and "documentsui" in m.get("package", ""):
                tapn(m, "replace")
            return True
        time.sleep(1.5)
    shot("picker-no-save")
    return False


def picker_open(name_part):
    for i in range(8):
        nodes = dump()
        cand = [x for x in nodes if "documentsui" in x.get("package", "") and name_part in unesc(x.get("text", ""))]
        if cand:
            shot("picker-open")
            tapn(cand[0], "picker file"); time.sleep(3)
            return True
        if i == 3:
            # not in Recent: open the drawer's Downloads
            m = find(nodes, ["Show roots"], pkg=None)
            if m:
                tapn(m, "roots"); time.sleep(2)
                d = find(dump(), ["Downloads"], pkg=None)
                if d: tapn(d, "Downloads"); time.sleep(2.5)
        time.sleep(1.5)
    shot("picker-no-file")
    return False


def sc_backup():
    fresh("pin")
    root("rm -f /sdcard/Download/*.json")
    start("launcher"); shot("start"); enter_pin(); shot("unlocked")
    if not privacy():
        shot("no-privacy"); verdict(False, "could not open Privacy"); return
    shot("privacy")
    n = find_scroll("Export Backup")
    tapn(n, "export"); time.sleep(2)
    nodes = shot("export-dialog")
    c = find(nodes, "Confirm", exact=True)
    tapn(c, "confirm export"); time.sleep(3)
    wait_focus("documentsui", 10)
    saved = picker_save()
    time.sleep(4)
    shot("after-export")
    after_export = S["shots"][-1]["screen"]
    files = root("ls -l /sdcard/Download/ 2>&1")
    log("Download: " + files)
    exp_log = logcat_lines("Backup exported successfully|Failed to export backup")
    m = re.search(r"\s(\d+)\s+\S+\s+\S+\s+(\S+\.json)", files)
    size = int(m.group(1)) if m else -1
    fname = m.group(2) if m else ""
    # import, without the settings part (it would also remove the lock)
    if after_export == "lock":
        enter_pin(); privacy()
    n = find_scroll("Import Backup")
    tapn(n, "import"); time.sleep(2)
    nodes = shot("import-dialog")
    st = find(nodes, "Settings", exact=True)
    if st:
        tapn(st, "untick Settings"); time.sleep(1)
    nodes = shot("import-dialog-ticked")
    c = find(nodes, "Confirm", exact=True)
    tapn(c, "confirm import"); time.sleep(3)
    wait_focus("documentsui", 10)
    opened = picker_open(fname[:12] if fname else ".json")
    time.sleep(5)
    shot("after-import")
    after_import = S["shots"][-1]["screen"]
    imp_log = logcat_lines("Backup imported successfully|Failed to import backup")
    S["summary"] = {"saved": saved, "after_export": after_export, "export_log": exp_log[-2:], "file": fname, "size": size,
                    "opened": opened, "after_import": after_import, "import_log": imp_log[-2:]}
    logs_ok = not PKG.endswith(".debug") or (any("exported successfully" in l for l in exp_log)
                                            and any("imported successfully" in l for l in imp_log))
    verdict(after_export == "privacy" and size > 50 and opened and after_import == "privacy" and logs_ok, json.dumps(S["summary"]))


def sc_settings_intent():
    fresh("pin")
    start("launcher"); shot("start"); enter_pin(); shot("unlocked")
    open_settings(); swipe_down(3)
    if not open_sub("Network"):
        verdict(False, "no Network"); return
    shot("network")
    n = find_scroll("Kill Switch")
    tapn(n, "kill switch"); time.sleep(4)
    shot("android-vpn-settings")
    outside = S["shots"][-1]["screen"]
    key("KEYCODE_BACK", "back to Athena"); time.sleep(3)
    shot("back")
    back_to = S["shots"][-1]["screen"]
    S["summary"] = {"opened": outside, "back": back_to}
    verdict(outside == "android-settings" and back_to == "network", json.dumps(S["summary"]))


def sc_no_resume_lock():
    fresh("pin", extra={"lockImmediately": False})
    start("launcher"); first = shs("start")
    enter_pin(); shot("unlocked")
    key("KEYCODE_HOME", "home"); time.sleep(3)
    start("launcher"); after_home = shs("after-home")
    if after_home == "lock": enter_pin()
    key("KEYCODE_BACK", "back out of home"); time.sleep(3)
    start("launcher"); after_back = shs("after-back-out")
    if after_back == "lock": enter_pin()
    open_settings()
    key("KEYCODE_HOME", "home"); time.sleep(3)
    kill_app(adb(f"pidof {PKG}"))
    start("launcher"); after_death = shs("after-death")
    S["summary"] = {"first": first, "after_home": after_home, "after_back_out": after_back, "after_death": after_death}
    verdict(first == "lock" and after_home != "lock" and after_back == "lock" and after_death == "lock", json.dumps(S["summary"]))


def sc_set_in_session():
    fresh(None)
    start("launcher"); shot("start")
    if not privacy():
        verdict(False, "no Privacy"); return
    n = find_scroll("App Lock")
    tapn(n, "app lock"); time.sleep(2)
    nodes = shot("lock-types")
    p = find(nodes, "Passcode", exact=True)
    if not p:
        verdict(False, "no Passcode option"); return
    tapn(p, "passcode"); time.sleep(2.5)
    shot("setup")
    enter_pin(); shot("confirm"); enter_pin()
    nodes = shot("pin-set")
    set_to = S["shots"][-1]["screen"]
    rotate(1); land = shs("rotated")
    rotate(0); back = shs("rotated-back")
    # and a real Home + reopen locks
    key("KEYCODE_HOME", "home"); time.sleep(3)
    start("launcher"); reopen = shs("reopen")
    S["summary"] = {"after_set": set_to, "rotated": land, "rotated_back": back, "reopen": reopen}
    verdict(set_to != "lock" and land != "lock" and back != "lock" and reopen == "lock", json.dumps(S["summary"]))


SCENARIOS = [("death-pin", lambda: sc_death("pin")), ("death-pattern", lambda: sc_death("pattern")),
             ("background", sc_background), ("wizard", sc_wizard), ("backup", sc_backup),
             ("settings-intent", sc_settings_intent), ("no-resume-lock", sc_no_resume_lock),
             ("set-in-session", sc_set_in_session)]


def main():
    screen_size()
    log(f"api={API} pkg={PKG} screen={W[0]}x{H[0]} density={DENS[0]}")
    adb(f"mkdir -p {D}")
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        adb(f"settings put global {k} 1")
    adb("svc power stayon true; settings put system screen_off_timeout 1800000; locksettings set-disabled true 2>&1")
    INFO["install"] = adbx(["install", "-r", A.apk], 240)[-200:]
    if A.probe:
        log("probe: " + adbx(["install", "-r", A.probe], 120)[-80:])
    INFO["device"] = {"model": adb("getprop ro.product.model"), "release": adb("getprop ro.build.version.release")}
    only = [x for x in A.only.split(",") if x]
    global S
    for name, fn in SCENARIOS:
        if only and name not in only:
            continue
        S = {"name": name, "shots": [], "dir": os.path.join(OUT, name)}
        os.makedirs(S["dir"], exist_ok=True)
        INFO["scenarios"].append(S)
        log(f"===== {name}")
        try:
            rotate(0)
            fn()
        except Exception:
            import traceback
            S["error"] = traceback.format_exc()[-2000:]; log("ERROR " + S["error"])
            S.setdefault("ok", False)
        adbx(["logcat", "-d", "-v", "time"], 60, os.path.join(S["dir"], "logcat.txt"))
        crash = adbx(["logcat", "-d", "-b", "crash"], 60)
        S["crash"] = [l for l in crash.splitlines() if PKG in l or "FATAL" in l][:20]
        adb(f"am force-stop {PKG}")
        save("running")
    INFO["passed"] = [s["name"] for s in INFO["scenarios"] if s.get("ok")]
    INFO["failed"] = [s["name"] for s in INFO["scenarios"] if not s.get("ok")]
    save("ok")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        INFO["error"] = traceback.format_exc()[-3000:]
        log("FATAL " + INFO["error"])
        save("error")

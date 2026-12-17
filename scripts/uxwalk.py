#!/usr/bin/env python3
"""uxwalk: first-time-user UX walkthrough of Athena, task by task, with a screenshot after every user step.

usage: uxwalk.py --apk athena.apk --out DIR --passes JSON [--probes a.apk,b.apk] [--build TAG]

A pass (keys): name, night (dark mode), tasks (list of task ids, default all), deny_vpn_first (Cancel the first VPN
consent dialog), deny_notif (Don't allow notifications), root (su available: premium unlock via DataStore).
Every user action (tap, back, typing, scroll) is counted per task; every screen is a screenshot + uiautomator dump
under <pass>/<task>/<nn>-<name>.jpg|xml, listed in result.json -> passes[].tasks[].steps.
Setup actions that a user would not do (DataStore premium unlock, Chrome first-run skip) are logged as "setup".
"""
import argparse, json, os, re, subprocess, time

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = "com.kin.athena.debug"
ACT = "com.kin.athena.presentation.MainActivity"
CHROME = "com.android.chrome"

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--passes", required=True)
ap.add_argument("--job", default="")
ap.add_argument("--build", default="")
ap.add_argument("--probes", default="")
A = ap.parse_args()
PASSES = json.loads(A.passes)
OUT = os.path.abspath(A.out)
os.makedirs(OUT, exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
API = int(float(os.environ.get("FARM_API", "34").split("-")[0]))
INFO = {"build": A.build, "api": API, "job": A.job, "apk": os.path.basename(A.apk), "gh_run": os.environ.get("GITHUB_RUN_ID"), "passes": []}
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


# ---------------- UI dump helpers ----------------
W = [1080]; H = [2400]


def screen_size():
    o = adb("wm size"); m = re.findall(r"(\d+)x(\d+)", o)
    W[0], H[0] = (int(m[-1][0]), int(m[-1][1])) if m else (1080, 2400)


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
        time.sleep(1.2)
    adb("rm -f /sdcard/ui.xml")
    if path:
        open(path, "w", encoding="utf-8").write(x + "\n")
    return parse(x)


def unesc(s):
    return s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&#10;", "\n").replace("&apos;", "'")


def label(n):
    return unesc(n.get("text") or n.get("content-desc") or "").strip()


def texts_of(nodes, pkg=None):
    return [label(n)[:90] for n in nodes if label(n) and (pkg is None or n.get("package") == pkg)]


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
            if len(t) >= 2 and label(n).lower().startswith(t.lower()):
                return n
    return None


def find_rid(nodes, suffixes):
    for s in suffixes:
        for n in nodes:
            if n.get("resource-id", "").endswith(s):
                return n
    return None


def center(n):
    x1, y1, x2, y2 = n["b"]
    return (x1 + x2) // 2, (y1 + y2) // 2


def wait_for(texts, timeout=10, pkg=PKG, exact=False):
    t = time.time()
    while time.time() - t < timeout:
        nodes = dump()
        n = find(nodes, texts, exact, pkg)
        if n:
            return n, nodes
        time.sleep(1)
    return None, dump()


def top_buttons(nodes):
    """Clickable Athena nodes in the top bar (shield first, then the end buttons)."""
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] < H[0] * 0.2
         and (n["b"][2] - n["b"][0]) < W[0] * 0.3 and (n["b"][3] - n["b"][1]) < H[0] * 0.12]
    if c:
        top = min((n["b"][1] + n["b"][3]) // 2 for n in c)
        c = [n for n in c if abs((n["b"][1] + n["b"][3]) // 2 - top) < 40]
    c.sort(key=lambda n: n["b"][0])
    return c


# ---------------- task recording ----------------
P = {}
T = {}


def new_task(tid, title):
    global T
    T = {"id": tid, "title": title, "taps": 0, "backs": 0, "typed": 0, "scrolls": 0, "screens": 0, "steps": [],
         "notes": [], "stuck": [], "setup": [], "t0": round(time.time() - T0, 1)}
    T["dir"] = os.path.join(P["dir"], tid)
    os.makedirs(T["dir"], exist_ok=True)
    P["tasks"].append(T)
    log(f"=== TASK {tid}: {title}")
    adb(f"log -t UXWALK 'task {tid}'")
    return T


def step(kind, what):
    T["steps"].append({"t": round(time.time() - T0, 1), "kind": kind, "what": what})
    log(f"  {kind.upper()} {what}")


def note(msg):
    T["notes"].append(msg); log(f"  NOTE {msg}")


def stuck(msg):
    T["stuck"].append(msg); log(f"  STUCK {msg}")


def setup(msg):
    T["setup"].append(msg); step("setup", msg)


def snap(name, settle=0.8):
    time.sleep(settle)
    i = T["screens"]
    base = f"{i:02d}-{name}"
    png = os.path.join(T["dir"], base + ".png")
    adbx(["exec-out", "screencap", "-p"], 60, png)
    f = base + ".png"
    if Image is not None and os.path.exists(png):
        try:
            im = Image.open(png).convert("RGB")
            im.save(os.path.join(T["dir"], base + ".jpg"), quality=80)
            os.remove(png); f = base + ".jpg"
        except Exception as e:
            log(f"jpeg: {e}")
    nodes = dump(os.path.join(T["dir"], base + ".xml"))
    T["screens"] += 1
    tx = texts_of(nodes)
    rec = {"t": round(time.time() - T0, 1), "kind": "shot", "what": name, "file": f"{T['id']}/{f}", "focus": focus()[-80:], "texts": tx[:50],
           "other_texts": [x for x in texts_of(nodes) if x not in tx][:25] if not tx else []}
    if not tx:
        rec["other_texts"] = texts_of(nodes)[:40]
    T["steps"].append(rec)
    log(f"  SHOT {T['id']}/{base} {rec['focus'][-50:]} {tx[:10]}")
    save("running")
    return nodes


def ut(n, why):
    x, y = center(n)
    adb(f"input tap {x} {y}")
    T["taps"] += 1
    step("tap", f"{why} '{label(n)[:40]}' @{x},{y}")
    time.sleep(1.3)


def utxy(x, y, why):
    adb(f"input tap {x} {y}")
    T["taps"] += 1
    step("tap", f"{why} @{x},{y}")
    time.sleep(1.3)


def ulong(n, why):
    x, y = center(n)
    adb(f"input swipe {x} {y} {x} {y} 900")
    T["taps"] += 1
    step("longpress", f"{why} '{label(n)[:40]}'")
    time.sleep(1.3)


def uback(why):
    adb("input keyevent KEYCODE_BACK")
    T["backs"] += 1
    step("back", why)
    time.sleep(1.2)


def utype(s, why):
    q = s.replace(" ", "%s")
    adb(f"input text '{q}'")
    T["typed"] += len(s)
    step("type", f"{why}: {s}")
    time.sleep(1.2)


def uclear(n=40):
    adb("input keyevent KEYCODE_MOVE_END"); adb("input keyevent " + " ".join(["KEYCODE_DEL"] * n))


def uscroll(up=True):
    x = W[0] // 2
    if up:
        adb(f"input swipe {x} {int(H[0] * 0.75)} {x} {int(H[0] * 0.30)} 350")
    else:
        adb(f"input swipe {x} {int(H[0] * 0.30)} {x} {int(H[0] * 0.80)} 250")
    T["scrolls"] += 1
    step("scroll", "up" if up else "down")
    time.sleep(1.0)


def find_scroll(texts, tries=6, exact=False, pkg=PKG):
    for i in range(tries):
        nodes = dump()
        n = find(nodes, texts, exact, pkg)
        if n and n["b"][3] < H[0] * 0.95:
            return n
        uscroll(True)
    return None


def keyboard_up():
    return "mInputShown=true" in adb("dumpsys input_method | grep -m1 mInputShown")


def hide_keyboard():
    if keyboard_up():
        uback("hide keyboard")


# ---------------- app state helpers ----------------
def vpn_up():
    return "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def launch(why="tap Athena icon"):
    adb(f"am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n {PKG}/{ACT}", 60)
    T["taps"] += 1
    step("tap", why)
    time.sleep(3)


def is_home(nodes):
    """Home: Athena's search field at the top, two top-bar buttons, and none of the other search-bar screens' tabs."""
    if not any(n.get("class") == "android.widget.EditText" and n.get("package") == PKG and n["b"][1] < H[0] * 0.2 for n in nodes):
        return False
    if find(nodes, ["Packets", "Stats", "Blocklist", "Allowlist", "No IPs found", "Settings", "Logs"], exact=True):
        return False
    return len(top_buttons(nodes)) >= 2


def goto_home(count=False):
    """Back to Home (not counted unless count=True: a user would press Back too, the task says)."""
    for i in range(7):
        if PKG not in focus():
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2.5)
        nodes = dump()
        if is_home(nodes):
            if keyboard_up():
                adb("input keyevent KEYCODE_BACK"); time.sleep(1)
            return nodes
        if count:
            uback("back to Home")
        else:
            adb("input keyevent KEYCODE_BACK"); time.sleep(1.2)
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2.5)
    return dump()


def system_dialogs(rounds=6, tag="sys", deny_vpn=False, deny_notif=False):
    """Answers VPN consent / permission / battery dialogs, a shot of each first. Each answer is a user tap."""
    seen = []
    for r in range(rounds):
        f = focus()
        nodes = dump()
        if "com.android.vpndialogs" in f or any(n.get("package") == "com.android.vpndialogs" for n in nodes):
            snap(f"{tag}-vpn-consent")
            if deny_vpn:
                n = find_rid(nodes, ["android:id/button2"]) or find(nodes, ["Cancel"], pkg=None)
                if n: ut(n, "VPN consent: Cancel")
                deny_vpn = False
                seen.append("vpn-denied")
            else:
                n = find_rid(nodes, ["android:id/button1"]) or find(nodes, ["OK", "Allow"], pkg=None)
                if n: ut(n, "VPN consent: OK")
                seen.append("vpn")
        elif "permissioncontroller" in f or "GrantPermissions" in f:
            snap(f"{tag}-permission")
            if deny_notif:
                n = find_rid(nodes, ["permission_deny_button", "permission_deny_and_dont_ask_again_button"])
                if n: ut(n, "permission: Don't allow")
                seen.append("perm-denied")
            else:
                n = find_rid(nodes, ["permission_allow_button", "permission_allow_foreground_only_button"])
                if n: ut(n, "permission: Allow")
                seen.append("perm")
        elif "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "Battery" in f):
            snap(f"{tag}-battery")
            n = find_rid(nodes, ["android:id/button1"])
            if n: ut(n, "battery: Allow")
            seen.append("battery")
        elif any("isn't responding" in label(n) or "keeps stopping" in label(n) for n in nodes):
            snap(f"{tag}-anr-or-crash")
            note("system ANR/crash dialog: " + "; ".join(texts_of(nodes))[:300])
            n = find(nodes, ["Wait", "Close app", "Close"], pkg=None)
            if n: ut(n, "anr/crash dialog")
        else:
            break
        time.sleep(2)
    return seen


def notif_shade(name):
    adb("cmd statusbar expand-notifications"); time.sleep(2)
    nodes = snap(name)
    adb("cmd statusbar collapse"); time.sleep(1)
    return nodes


def open_settings_from_home():
    """Home -> Settings (gear, or the menu sheet when Logs are on). Counted."""
    for attempt in range(2):
        if _open_settings_from_home():
            return True
        log("open_settings_from_home failed, retry")
    stuck("Settings not reached from Home")
    snap("settings-not-reached")
    return False


def _open_settings_from_home():
    nodes = goto_home()
    tb = top_buttons(nodes)
    if len(tb) < 2:
        stuck("no settings button in the Home top bar"); return False
    ut(tb[-1], "Home top-bar end button (gear or menu)")
    nodes = dump()
    m = find(nodes, ["Settings"], exact=True)
    if m and not find(nodes, ["Colors & Styles", "Behavior"], exact=True):
        snap("menu-sheet")
        ut(m, "menu: Settings")
    n, nodes = wait_for(["Behavior", "Colors & Styles"], 6, exact=True)
    return n is not None


def open_section(title, alts=()):
    n = find_scroll([title] + list(alts), 5, exact=True)
    if not n:
        stuck(f"section '{title}' not found in Settings"); return False
    ut(n, f"Settings: {title}")
    return True


def tap_row(title, tries=6, why=None, exact=False):
    n = find_scroll([title], tries, exact)
    if not n:
        stuck(f"row '{title}' not found"); return None
    ut(n, why or f"row {title}")
    return n


def app_row(nodes, name):
    """(label node, row bounds, [toggle nodes]) for app `name` on Home."""
    cand = [n for n in nodes if n.get("class") != "android.widget.EditText" and n.get("package") == PKG
            and label(n).lower() == name.lower() and n["b"][1] > H[0] * 0.12]
    ln = cand[0] if cand else None
    if not ln:
        return None, None, []
    cx, cy = center(ln)
    rows = [n for n in nodes if n.get("package") == PKG and n.get("clickable") == "true" and n["b"][0] <= cx <= n["b"][2]
            and n["b"][1] <= cy <= n["b"][3] and (n["b"][2] - n["b"][0]) > W[0] * 0.5]
    rows.sort(key=lambda n: (n["b"][2] - n["b"][0]) * (n["b"][3] - n["b"][1]))
    rb = rows[0]["b"] if rows else (0, ln["b"][1] - 40, W[0], ln["b"][3] + 40)
    tg = [n for n in nodes if n.get("package") == PKG and label(n) in ("WiFi", "Wi-Fi", "Cellular", "VPN Bypassed")
          and rb[1] - 10 <= center(n)[1] <= rb[3] + 10]
    tg.sort(key=lambda n: n["b"][0])
    return ln, rb, tg


def search_home(q):
    nodes = goto_home()
    ed = [n for n in nodes if n.get("class") == "android.widget.EditText" and n.get("package") == PKG]
    if not ed:
        stuck("no search field on Home"); return nodes
    ut(ed[0], "Home search field")
    utype(q, "search")
    return dump()


def clear_search():
    """The user clears the search text (focus the field if needed, delete it: counted as one tap)."""
    nodes = dump()
    ed = [n for n in nodes if n.get("class") == "android.widget.EditText" and n.get("package") == PKG]
    if ed and not keyboard_up():
        x1, y1, x2, y2 = ed[0]["b"]; adb(f"input tap {x2 - 20} {(y1 + y2) // 2}"); time.sleep(1)
    uclear(20); time.sleep(0.5)
    T["taps"] += 1; step("tap", "clear search text")
    hide_keyboard()


# ---------------- setup (not user actions) ----------------
D = "/data/local/tmp/ux"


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


def ds_set(changes):
    p = f"/data/data/{PKG}/files/datastore/settings.preferences_pb"
    adb(f"am force-stop {PKG}"); time.sleep(1)
    root(f"mkdir -p {D}; cp {p} {D}/sp.cur && chmod 666 {D}/sp.cur")
    lp = os.path.join(OUT, "sp.cur")
    adbx(["pull", f"{D}/sp.cur", lp], 30)
    b = open(lp, "rb").read() if os.path.exists(lp) else b""
    ent = [(k, v) for k, v in pb_entries(b) if k not in changes]
    for k, v in changes.items():
        if v is not None:
            ent.append((k, b"\x08" + (b"\x01" if v else b"\x00")))
    np_ = os.path.join(OUT, "sp.new"); open(np_, "wb").write(pb_build(ent))
    adbx(["push", np_, f"{D}/sp.new"], 30)
    o = root(f"am force-stop {PKG}; cat {D}/sp.new > {p} && restorecon {p}; am force-stop {PKG}")
    log(f"DATASTORE {changes}: {o[-100:]}")


def restart_vpn_setup():
    """After a force-stop (setup): reopen Athena and turn the firewall on again through the shield (not counted)."""
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(4)
    for i in range(3):
        if vpn_up():
            break
        nodes = dump(); tb = top_buttons(nodes)
        if tb:
            x, y = center(tb[0]); adb(f"input tap {x} {y}"); time.sleep(2.5)
            nodes = dump(); n = find(nodes, ["Use VPN"])
            if n:
                x, y = center(n); adb(f"input tap {x} {y}"); time.sleep(2)
            f = focus()
            if "vpndialogs" in f:
                n = find_rid(dump(), ["android:id/button1"])
                if n:
                    x, y = center(n); adb(f"input tap {x} {y}")
            time.sleep(5)
    log(f"restart_vpn_setup vpn_up={vpn_up()}")


def unlock_premium(extra=None):
    if not P["cfg"].get("root", True):
        note("no root on this image: premium cannot be unlocked, rest of the task skipped"); return False
    ch = {"premiumUnlocked": True}
    ch.update(extra or {})
    ds_set(ch)
    setup(f"DataStore {ch} (stands in for a completed purchase); Athena force-stopped and reopened, firewall turned on again")
    restart_vpn_setup()
    P["premium"] = True
    return True


def chrome_setup():
    """Skip Chrome's first-run screens (debuggable image): command-line flags + debug app."""
    if CHROME not in adb(f"pm list packages {CHROME}"):
        INFO["chrome"] = False; return
    INFO["chrome"] = True
    adb("echo '_ --disable-fre --no-default-browser-check --no-first-run --disable-features=SigninPromo' > /data/local/tmp/chrome-command-line; chmod 644 /data/local/tmp/chrome-command-line")
    adb(f"am set-debug-app --persistent {CHROME}")
    adb("pm grant com.android.chrome android.permission.POST_NOTIFICATIONS 2>/dev/null")
    adb(f"am start -W -a android.intent.action.VIEW -d about:blank {CHROME}", 60); time.sleep(6)
    for i in range(6):
        nodes = dump()
        n = find(nodes, ["Accept & continue", "Use without an account", "No thanks", "No, thanks", "Got it", "Continue", "Skip"], pkg=CHROME)
        if not n:
            break
        x, y = center(n); adb(f"input tap {x} {y}"); time.sleep(3)
    os.makedirs(os.path.join(OUT, "setup"), exist_ok=True)
    adbx(["exec-out", "screencap", "-p"], 60, os.path.join(OUT, "setup", "chrome-after-fre.png"))
    INFO["chrome_texts"] = texts_of(dump())[:20]
    adb(f"am force-stop {CHROME}")


def chrome_open(url, name):
    """The user opens a page in Chrome (counted as 1 tap + typing the URL)."""
    adb(f"am start -W -a android.intent.action.VIEW -d '{url}' {CHROME}", 60)
    T["taps"] += 1; T["typed"] += len(url)
    step("tap", f"open {url} in Chrome")
    time.sleep(9)
    nodes = dump()
    n = find(nodes, ["Accept & continue", "No thanks", "No, thanks", "Got it"], pkg=CHROME)
    if n:
        x, y = center(n); adb(f"input tap {x} {y}"); time.sleep(4)
    nodes = snap(name)
    tx = " | ".join(texts_of(nodes, CHROME))[:300]
    note(f"Chrome after loading {url}: {tx}")
    return nodes


# ---------------- tasks ----------------
def t1_first_start():
    new_task("t1", "First start: from opening the app to protection on")
    t_start = time.time()
    launch("tap the Athena icon (first start)")
    nodes = snap("first-open")
    system_dialogs(2, "launch", deny_notif=P["cfg"].get("deny_notif"))
    nodes = dump()
    if find(nodes, ["Tap the security icon to continue"]):
        note("onboarding overlay up: 'Tap the security icon to continue'")
    tb = top_buttons(nodes)
    if not tb:
        stuck("no shield found"); return
    ut(tb[0], "shield (highlighted by the onboarding)")
    nodes = snap("after-shield")
    n = find(nodes, ["Use VPN"])
    if not n:
        stuck("method sheet did not open after the shield tap")
        for c in top_buttons(nodes):
            ut(c, "other top-bar button"); nodes = dump(); n = find(nodes, ["Use VPN"])
            if n: break
    if not n:
        return
    ut(n, "Use VPN")
    seen = system_dialogs(6, "start", deny_vpn=P["cfg"].get("deny_vpn_first"), deny_notif=P["cfg"].get("deny_notif"))
    if "vpn-denied" in seen:
        time.sleep(2)
        nodes = snap("after-vpn-consent-cancelled")
        note(f"after Cancel on VPN consent: vpn_up={vpn_up()} texts={texts_of(nodes)[:12]}")
        time.sleep(4); nodes = snap("after-vpn-consent-cancelled-6s")
        # the user tries again
        nodes = dump(); n = find(nodes, ["Use VPN"])
        if not n:
            tb = top_buttons(nodes)
            if tb:
                ut(tb[0], "shield again (retry)")
                nodes = snap("retry-after-shield"); n = find(nodes, ["Use VPN"])
        if n:
            ut(n, "Use VPN (retry)")
            seen += system_dialogs(6, "retry", deny_notif=P["cfg"].get("deny_notif"))
    for i in range(10):
        if vpn_up():
            break
        time.sleep(1.5)
    T["vpn_up"] = vpn_up()
    T["seconds_to_on"] = round(time.time() - t_start, 1)
    nodes = snap("home-after-start", 2)
    system_dialogs(2, "late", deny_notif=P["cfg"].get("deny_notif"))
    time.sleep(3)
    nodes = snap("home-5s-later")
    T["home_texts"] = texts_of(nodes)[:30]
    note(f"vpn_up={T['vpn_up']} dialogs={seen} shield bounds={[x.get('bounds') for x in top_buttons(nodes)][:1]}")
    notif_shade("notification-shade")
    T["notif_perm"] = adb(f"dumpsys package {PKG} | grep -m1 'POST_NOTIFICATIONS: granted'")


def t2_block_app():
    new_task("t2", "Block Chrome on Wi-Fi only, then on mobile data too, then undo")
    target = "Chrome" if INFO.get("chrome") else "FarmProbe"
    nodes = search_home(target.lower())
    snap("search-" + target.lower())
    ln, rb, tg = app_row(dump(), target)
    if not ln:
        stuck(f"'{target}' not in the Home list (search shows nothing)")
        note("user must find Settings > Behavior > Show System Apps")
        clear_search()
        goto_home()
        if open_settings_from_home():
            snap("settings")
            if open_section("Behavior"):
                snap("behavior")
                n = tap_row("Show System Apps")
                if n:
                    snap("behavior-system-apps-on")
            uback("back to Settings"); uback("back to Home")
        nodes = search_home(target.lower())
        snap("search-after-system-apps")
        ln, rb, tg = app_row(dump(), target)
    if not ln:
        stuck(f"'{target}' still not found"); clear_search(); return
    hide_keyboard()
    ln, rb, tg = app_row(dump(), target)
    T["toggles"] = [label(x) for x in tg]
    wifi = next((x for x in tg if label(x) in ("WiFi", "Wi-Fi")), None)
    cell = next((x for x in tg if label(x) == "Cellular"), None)
    if wifi:
        ut(wifi, "row Wi-Fi icon (block on Wi-Fi)")
        snap("row-wifi-blocked")
    else:
        stuck("no Wi-Fi toggle on the row")
    # Details
    nodes = dump(); ln, rb, tg = app_row(nodes, target)
    if ln:
        ut(ln, "app name (open Details)")
        nodes = snap("details-wifi-blocked")
        c = find(nodes, ["Cellular"], exact=True)
        if c:
            ut(c, "Details: Cellular (block mobile data too)")
            snap("details-both-blocked")
        else:
            stuck("no Cellular option in Details")
        uscroll(True); snap("details-scrolled"); uscroll(False)
        uback("back to Home")
        snap("home-both-blocked")
    if INFO.get("chrome") and target == "Chrome":
        chrome_open("http://example.com/", "chrome-blocked-page")
        goto_home()
    # undo, from Home like a user would (tap the icons again)
    nodes = search_home(target.lower()); hide_keyboard()
    ln, rb, tg = app_row(dump(), target)
    for x in tg:
        if label(x) in ("WiFi", "Wi-Fi", "Cellular"):
            ut(x, f"row {label(x)} icon (undo)")
    snap("home-undone")
    clear_search()
    snap("home-after-undo")


def t8_premium():
    new_task("t8", "Find premium features and how to buy them")
    if not open_settings_from_home():
        stuck("Settings not reached"); return
    nodes = snap("settings-top")
    T["settings_texts"] = texts_of(nodes)[:30]
    n = find(nodes, ["Lifetime Premium"])
    if n:
        ut(n, "Lifetime Premium row")
        time.sleep(3)
        nodes = snap("after-premium-row", 1.5)
        T["after_premium_focus"] = focus()
        if PKG not in focus():
            note(f"premium row left Athena: {focus()[-80:]}")
            time.sleep(3); snap("purchase-sheet-or-browser")
            uback("back from purchase flow")
            if PKG not in focus():
                uback("back again")
            snap("back-in-athena")
        else:
            nodes = dump()
            if find(nodes, ["Cancel", "Close", "Support via Ko-fi"]):
                snap("premium-dialog")
                uback("close dialog")
    else:
        stuck("no premium row on top of Settings")
    # premium-marked features
    if open_section("Behavior"):
        n = find_scroll(["Logs (Premium)", "Logs"], 4)
        nodes = snap("behavior-logs-row")
        if n:
            ut(n, "Logs (Premium) switch")
            time.sleep(2)
            nodes = snap("logs-premium-dialog")
            T["logs_dialog_texts"] = texts_of(nodes)[:25]
            b = find(nodes, ["Lifetime Premium", "All Premium Features", "Support via Ko-fi", "Get Premium"])
            if b:
                ut(b, "dialog: buy all premium")
                time.sleep(4)
                snap("after-dialog-buy", 1.5)
                T["after_dialog_buy_focus"] = focus()
                if PKG not in focus():
                    uback("leave purchase flow")
                    if PKG not in focus():
                        uback("leave purchase flow (2)")
                else:
                    nodes = dump()
                    if find(nodes, ["Cancel", "Close"]):
                        uback("close")
                snap("after-leaving-purchase")
            else:
                uback("close dialog")
        uback("back to Settings")
    # About: premium code
    goto_home()
    open_settings_from_home()
    n = find_scroll(["About"], 6, exact=True)
    if n:
        ut(n, "Settings: About")
        nodes = snap("about")
        uscroll(True); nodes = snap("about-p2")
        c = find(nodes, ["Premium Code"])
        if c:
            ut(c, "About: Premium Code"); snap("premium-code-dialog"); uback("close code dialog")
    goto_home()


def t3_logs():
    new_task("t3", "Find out why a page did not load (Logs)")
    target = "Chrome" if INFO.get("chrome") else "FarmProbe"
    # block Chrome on Wi-Fi again (state set via UI, counted as setup)
    nodes = search_home(target.lower()); hide_keyboard()
    ln, rb, tg = app_row(dump(), target)
    wifi = next((x for x in tg if label(x) in ("WiFi", "Wi-Fi")), None)
    if wifi:
        x, y = center(wifi); adb(f"input tap {x} {y}"); time.sleep(1.5)
        setup("Chrome blocked on Wi-Fi from its Home row (precondition)")
    clear_search()
    T["taps"] = 0; T["backs"] = 0; T["typed"] = 0; T["scrolls"] = 0
    if INFO.get("chrome"):
        chrome_open("http://example.com/", "chrome-page-did-not-load")
    launch("switch back to Athena")
    nodes = snap("home")
    tb = top_buttons(nodes)
    note(f"Home top bar end button labels: {[label(x) for x in tb]}")
    # free user: where are the logs?
    if not P.get("premium"):
        if open_settings_from_home():
            snap("settings")
            if open_section("Behavior"):
                n = find_scroll(["Logs (Premium)", "Logs"], 4)
                if n:
                    ut(n, "Logs (Premium) switch")
                    nodes = snap("logs-switch-premium-wall")
                    stuck("Logs need Premium: a free user cannot see why the page failed")
                    uback("close premium dialog")
        goto_home()
        if not unlock_premium():
            return
        T["taps_free_part"] = T["taps"]
    # premium user: turn logs on
    if open_settings_from_home():
        if open_section("Behavior"):
            n = find_scroll(["Logs (Premium)", "Logs"], 4)
            if n:
                ut(n, "Logs switch")
                snap("behavior-logs-on")
    goto_home()
    if INFO.get("chrome"):
        chrome_open("http://example.com/", "chrome-reload-with-logs")
        for i in range(2):
            adb(f"am start -a android.intent.action.VIEW -d 'http://example.org/' {CHROME}"); time.sleep(4)
    launch("switch back to Athena")
    nodes = snap("home-logs-on")
    tb = top_buttons(nodes)
    if len(tb) >= 2:
        ut(tb[-1], "Home top-bar end button (now a menu)")
        nodes = snap("menu-sheet")
        n = find(nodes, ["Logs"], exact=True)
        if n:
            ut(n, "menu: Logs")
            nodes = snap("logs", 1.5)
            T["logs_texts"] = texts_of(nodes)[:40]
            uscroll(True); snap("logs-scrolled"); uscroll(False)
            # filter for Chrome
            ed = [x for x in dump() if x.get("class") == "android.widget.EditText" and x.get("package") == PKG]
            if ed:
                ut(ed[0], "Logs filter field")
                utype("chrome", "filter")
                hide_keyboard()
                nodes = snap("logs-filter-chrome")
                T["filtered_texts"] = texts_of(nodes)[:40]
            rows = [x for x in dump() if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][1] > H[0] * 0.2
                    and (x["b"][2] - x["b"][0]) > W[0] * 0.6]
            rows.sort(key=lambda x: x["b"][1])
            if rows:
                ut(rows[0], "first log entry")
                nodes = snap("log-entry-detail", 1.5)
                T["detail_texts"] = texts_of(nodes)[:40]
                uscroll(True); snap("log-entry-detail-p2"); uscroll(False)
                uback("back to Logs")
            else:
                stuck("no log entry to open")
            for tab in ("DNS", "Stats"):
                nd = dump()
                cands = [x for x in nd if x.get("package") == PKG and label(x) == tab]
                cands.sort(key=lambda x: x["b"][1])
                t = cands[0] if cands else None
                if t:
                    ut(t, f"tab {tab}")
                    snap(f"logs-tab-{tab.lower()}")
        else:
            stuck("no Logs entry in the menu")
    goto_home()
    # undo the block (setup)
    nodes = search_home(target.lower()); hide_keyboard()
    ln, rb, tg = app_row(dump(), target)
    wifi = next((x for x in tg if label(x) in ("WiFi", "Wi-Fi")), None)
    if wifi:
        x, y = center(wifi); adb(f"input tap {x} {y}"); time.sleep(1.5); setup("Chrome allowed on Wi-Fi again")
    clear_search()


def t4_adblock():
    new_task("t4", "Ad blocking lists, a custom blocklist URL, a custom blocked and allowed domain")
    if not open_settings_from_home():
        return
    if not open_section("Filtering"):
        return
    nodes = snap("filtering")
    uscroll(True); snap("filtering-p2"); uscroll(True); snap("filtering-p3"); uscroll(False); uscroll(False); uscroll(False)
    n = find_scroll(["Ad Protection"], 3, exact=True)
    if n:
        ut(n, "Ad Protection")
        nodes = snap("ad-protection-tapped", 0.5)
        for i in range(12):
            time.sleep(2)
            nodes = dump()
            if not find(nodes, ["Downloading", "Please wait", "Processing", "Loading"]):
                break
        nodes = snap("ad-protection-after")
        T["after_ad_texts"] = texts_of(nodes)[:30]
        if find(nodes, ["Done", "OK", "Close"], exact=True) and find(nodes, ["Success", "Rules downloaded successfully", "Download Failed"]):
            ut(find(nodes, ["Done", "OK", "Close"], exact=True), "close download dialog")
    else:
        stuck("Ad Protection row not found")
    # custom blocklist
    n = find_scroll(["Custom Blocklist (Premium)", "Custom Blocklist"], 5)
    if n:
        ut(n, "Custom Blocklist")
        nodes = snap("custom-blocklist", 1.5)
        if find(nodes, ["Lifetime Premium", "Unlock", "Support via Ko-fi", "Just"]) and not P.get("premium"):
            stuck("Custom blocklist needs Premium")
            uback("close premium dialog")
            if not unlock_premium():
                return
            open_settings_from_home(); open_section("Filtering")
            n = find_scroll(["Custom Blocklist (Premium)", "Custom Blocklist"], 5)
            if n:
                ut(n, "Custom Blocklist (premium now)"); nodes = snap("custom-blocklist-premium", 1.5)
        nodes = dump()
        fab = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][1] > H[0] * 0.65
               and (x["b"][2] - x["b"][0]) < W[0] * 0.3]
        fab.sort(key=lambda x: -x["b"][3])
        if fab:
            ut(fab[0], "add (+) button")
            nodes = snap("add-blocklist-dialog")
            T["add_dialog_texts"] = texts_of(nodes)[:30]
            ed = [x for x in nodes if x.get("class") == "android.widget.EditText" and x.get("package") == PKG]
            if ed:
                ut(ed[0], "URL field")
                utype("https://adaway.org/hosts.txt", "blocklist URL")
                time.sleep(4)
                nodes = snap("url-typed")
                hide_keyboard()
                nodes = snap("url-typed-no-ime")
                v = find(nodes, ["Validate URL"], exact=True)
                if v:
                    ut(v, "Validate URL"); time.sleep(5); nodes = snap("validated")
                save_b = find(nodes, ["Custom Blocklist", "Add", "Save", "Done"], exact=True)
                if save_b and save_b["b"][1] > H[0] * 0.3:
                    ut(save_b, "confirm button")
                    for i in range(15):
                        time.sleep(2)
                        if not find(dump(), ["Downloading", "Please wait", "Processing"]):
                            break
                    nodes = snap("after-add-blocklist")
                    T["after_add_texts"] = texts_of(nodes)[:30]
                    d = find(nodes, ["Done", "OK", "Close"], exact=True)
                    if d: ut(d, "close")
                else:
                    stuck("no confirm button in the add-blocklist dialog")
            snap("custom-blocklist-list")
        else:
            stuck("no add button on Custom Blocklist")
        uback("back to Filtering")
    # domains
    goto_home(); open_settings_from_home(); open_section("Filtering")
    n = find_scroll(["Domain Management"], 5, exact=True)
    if n:
        ut(n, "Domain Management")
        nodes = snap("domain-management", 1.5)
        T["domain_texts"] = texts_of(nodes)[:30]
        for tab, dom in (("Blocklist", "ads.example.com"), ("Allowlist", "example.org")):
            nodes = dump()
            t = find(nodes, [tab], exact=True)
            if t:
                ut(t, f"tab {tab}")
            nodes = dump()
            add = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and not label(x) and x["b"][1] < H[0] * 0.2
                   and (x["b"][2] - x["b"][0]) < W[0] * 0.25]
            add.sort(key=lambda x: -x["b"][0])
            fab = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][1] > H[0] * 0.7
                   and (x["b"][2] - x["b"][0]) < W[0] * 0.3]
            btn = (fab or add or [None])[0]
            if not btn:
                stuck("no add-domain button"); continue
            ut(btn, f"add domain ({tab})")
            nodes = snap(f"add-domain-{tab.lower()}")
            ed = [x for x in nodes if x.get("class") == "android.widget.EditText" and x.get("package") == PKG]
            if ed:
                ut(ed[0], "domain field"); utype(dom, "domain")
                nodes = snap(f"add-domain-{tab.lower()}-typed")
                hide_keyboard()
                nodes = dump()
                d = find(nodes, ["Done", "Add", "Save"], exact=True)
                if d:
                    ut(d, "Done"); nodes = snap(f"domain-{tab.lower()}-added")
                else:
                    stuck(f"no Done button in add-domain dialog ({tab})")
                    uback("close")
    uback("back to Filtering"); uback("back to Settings")
    goto_home()


def t5_dns():
    new_task("t5", "Set a custom DNS server, then back to automatic")
    if not open_settings_from_home() or not open_section("Filtering"):
        return
    n = find_scroll(["Set your own DNS server"], 6, exact=True)
    if not n:
        stuck("DNS server row not found"); return
    nodes = snap("filtering-dns-row")
    ut(n, "Set your own DNS server")
    nodes = snap("dns-dialog")
    T["dns_dialog_texts"] = texts_of(nodes)[:30]
    c = find(nodes, ["Custom DNS"], exact=True) or find_scroll(["Custom DNS"], 3, exact=True)
    if c:
        ut(c, "Custom DNS")
        nodes = snap("custom-dns-fields")
        ed = [x for x in nodes if x.get("class") == "android.widget.EditText" and x.get("package") == PKG]
        T["custom_dns_fields"] = len(ed)
        if ed:
            ut(ed[0], "first DNS field"); utype("9.9.9.9", "IPv4 primary")
            nodes = snap("custom-dns-typed")
            hide_keyboard()
            nodes = dump()
            d = find(nodes, ["Done"], exact=True)
            if d:
                ut(d, "Done")
                nodes = snap("after-custom-dns-done")
                T["after_done_texts"] = texts_of(nodes)[:20]
            else:
                stuck("no Done button visible")
    else:
        stuck("no Custom DNS entry")
    goto_home(); open_settings_from_home(); open_section("Filtering")
    n = find_scroll(["Set your own DNS server"], 6, exact=True)
    nodes = snap("filtering-dns-row-after")
    T["dns_row_after"] = label(n) if n else None
    if n:
        ut(n, "Set your own DNS server (again)")
        nodes = snap("dns-dialog-again")
        a = find(nodes, ["Automatic (network DNS)"], exact=True)
        if a:
            ut(a, "Automatic (network DNS)")
            nodes = snap("after-automatic")
            if find(nodes, ["Automatic (network DNS)"], exact=True):
                uback("close dialog")
                snap("dialog-closed")
    goto_home()


def t6_bypass():
    new_task("t6", "Make an app bypass the VPN; what it means for blocking (issue 97)")
    target = "Chrome" if INFO.get("chrome") else "FarmProbe"
    nodes = search_home(target.lower()); hide_keyboard()
    ln, rb, tg = app_row(dump(), target)
    if not ln:
        stuck("target not on Home"); return
    # first block it on both networks (the issue's situation): row icons
    for x in tg:
        if label(x) in ("WiFi", "Wi-Fi", "Cellular"):
            ut(x, f"row {label(x)} (block)")
    snap("home-blocked-both")
    ln, rb, tg = app_row(dump(), target)
    ut(ln, "open Details")
    nodes = snap("details-blocked")
    b = find(nodes, ["Bypass VPN"], exact=True)
    if not b:
        stuck("no Bypass VPN option in Details"); return
    ut(b, "Bypass VPN")
    time.sleep(2)
    nodes = snap("details-bypass-on")
    T["details_bypass_texts"] = texts_of(nodes)[:30]
    time.sleep(4); snap("details-bypass-on-6s")
    uback("back to Home")
    nodes = snap("home-bypass-on")
    ln, rb, tg = app_row(dump(), target)
    T["row_controls_bypass"] = [label(x) for x in tg]
    if INFO.get("chrome"):
        chrome_open("http://example.com/", "chrome-blocked-and-bypassed")
        goto_home()
    # undo bypass
    nodes = search_home(target.lower()); hide_keyboard()
    ln, rb, tg = app_row(dump(), target)
    if ln:
        ut(ln, "open Details")
        b = find(dump(), ["Bypass VPN"], exact=True)
        if b:
            ut(b, "Bypass VPN off"); nodes = snap("details-bypass-off")
        uback("back")
    nodes = snap("home-bypass-off")
    ln, rb, tg = app_row(dump(), target)
    for x in tg:
        if label(x) in ("WiFi", "Wi-Fi", "Cellular"):
            x2, y2 = center(x); adb(f"input tap {x2} {y2}"); time.sleep(1)
    setup("Chrome allowed again on both networks")
    snap("home-restored")
    clear_search()


def keypad(nodes):
    k = {}
    for x in nodes:
        if x.get("package") == PKG and re.fullmatch(r"\d", label(x)):
            k[label(x)] = x
    return k


def enter_pin(pin, why):
    k = keypad(dump())
    if not all(d in k for d in pin):
        stuck(f"keypad digits missing: {sorted(k)}"); return False
    for d in pin:
        x, y = center(k[d]); adb(f"input tap {x} {y}"); time.sleep(0.35)
    T["taps"] += len(pin)
    step("tap", f"{why}: {len(pin)} digits")
    time.sleep(1.5)
    return True


def t7_pin():
    new_task("t7", "Protect Athena with a PIN, lock and unlock it")
    if not open_settings_from_home() or not open_section("Privacy & Security"):
        return
    nodes = snap("privacy")
    n = tap_row("App Lock")
    if not n:
        return
    nodes = snap("app-lock-dialog")
    p = find(nodes, ["Passcode"], exact=True)
    if not p:
        stuck("no Passcode option"); return
    ut(p, "Passcode")
    nodes = snap("passcode-setup")
    T["setup_texts"] = texts_of(nodes)[:20]
    enter_pin("135790", "PIN")
    nodes = snap("after-pin-entered")
    if keypad(nodes) and PKG in focus():
        note("keypad still shown after 6 digits (confirm step?)")
        enter_pin("135790", "PIN again (confirm)")
        nodes = snap("after-pin-confirm")
    T["after_pin_texts"] = texts_of(nodes)[:20]
    if keypad(nodes):
        uback("leave PIN screen")
    nodes = snap("privacy-after-pin")
    T["privacy_after_texts"] = texts_of(nodes)[:30]
    # lock: Home button and back
    adb("input keyevent KEYCODE_HOME"); T["taps"] += 1; step("tap", "Home button"); time.sleep(2)
    launch("reopen Athena from the launcher")
    nodes = snap("reopen-after-home")
    T["locked_after_home"] = bool(keypad(nodes))
    adb(f"am force-stop {PKG}"); setup("Athena closed (force-stop, as swiping it away)")
    launch("open Athena again (cold start)")
    nodes = snap("cold-start", 1.5)
    T["locked_after_cold"] = bool(keypad(nodes))
    T["lock_texts"] = texts_of(nodes)[:20]
    if keypad(nodes):
        enter_pin("000000", "wrong PIN")
        nodes = snap("wrong-pin")
        T["wrong_pin_texts"] = texts_of(nodes)[:20]
        time.sleep(2); snap("wrong-pin-2s")
        enter_pin("135790", "right PIN")
        nodes = snap("unlocked", 1.5)
    # remove the lock again (setup-free: a user would do the same)
    goto_home(); open_settings_from_home(); open_section("Privacy & Security")
    n = tap_row("App Lock")
    nodes = snap("app-lock-dialog-with-pin")
    p = find(nodes, ["Passcode"], exact=True)
    if p:
        ut(p, "Passcode (remove?)")
        nodes = snap("after-tapping-active-passcode")
        T["remove_texts"] = texts_of(nodes)[:20]
        if keypad(nodes):
            enter_pin("135790", "PIN to remove"); snap("after-remove-pin")
    goto_home()
    adb(f"am force-stop {PKG}")
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
    nodes = dump()
    if keypad(nodes):
        note("lock still on after the removal attempt"); enter_pin("135790", "unlock")
    restart_vpn_setup()


def t9_onoff():
    new_task("t9", "Turn Athena off and on (app, notification, system), find the permanent-notification setting")
    nodes = goto_home()
    tb = top_buttons(nodes)
    snap("home-on")
    if tb:
        ut(tb[0], "shield (to turn off)")
        nodes = snap("disable-sheet")
        d = find(nodes, ["Disable"], exact=True)
        if d:
            ut(d, "Disable")
            time.sleep(2)
        nodes = snap("home-off")
        T["off_vpn"] = vpn_up()
        notif_shade("shade-off")
        nodes = dump(); tb = top_buttons(nodes)
        ut(tb[0], "shield (to turn on)")
        nodes = snap("after-shield-on")
        n = find(nodes, ["Use VPN"])
        if n:
            note("turning on again shows the method sheet again")
            ut(n, "Use VPN")
        system_dialogs(3, "on")
        time.sleep(4)
        snap("home-on-again")
        T["on_again_vpn"] = vpn_up()
    # notification
    nodes = notif_shade("shade-on")
    T["shade_texts"] = texts_of(nodes, None)[:40]
    adb("cmd statusbar expand-notifications"); time.sleep(2)
    nodes = dump()
    n = find(nodes, ["Enforcing rules"], pkg=None)
    if n:
        ulong(n, "long-press the Athena notification")
        snap("notification-long-press")
        adb("input keyevent KEYCODE_BACK"); time.sleep(1)
        adb("cmd statusbar expand-notifications"); time.sleep(2)
        n = find(dump(), ["Enforcing rules"], pkg=None)
        if n:
            ut(n, "tap the Athena notification")
            snap("after-notification-tap", 1.5)
    else:
        stuck("no Athena notification in the shade")
        adb("cmd statusbar collapse")
    # system VPN settings: Disconnect
    adb("am start -a android.settings.VPN_SETTINGS"); T["taps"] += 3
    step("tap", "Android Settings > Network & internet > VPN (about 3 taps)")
    time.sleep(3)
    nodes = snap("android-vpn-settings")
    g = [x for x in nodes if x.get("package") == "com.android.settings" and x.get("clickable") == "true"
         and ("settings" in (x.get("content-desc") or "").lower() or x.get("resource-id", "").endswith("settings_button"))]
    if g:
        ut(g[0], "gear next to Athena")
        nodes = snap("android-vpn-athena")
        d = find(nodes, ["Disconnect"], pkg=None) or find(nodes, ["Forget VPN"], pkg=None)
        if d and label(d).lower().startswith("disconnect"):
            ut(d, "Disconnect")
            time.sleep(2); nodes = snap("android-vpn-disconnected")
            launch("back to Athena")
            time.sleep(2)
            nodes = snap("athena-after-system-disconnect")
            T["after_system_disconnect_vpn"] = vpn_up()
            time.sleep(5); snap("athena-after-system-disconnect-7s")
            notif_shade("shade-after-system-disconnect")
        else:
            adb("input keyevent KEYCODE_BACK")
    if not vpn_up():
        restart_vpn_setup()
    # QS tile
    o = adb(f"cmd statusbar add-tile {PKG}/com.kin.athena.service.tiles.DnsQuickSettingsTile 2>&1")
    setup(f"QS tile added for the walkthrough (a user would edit Quick Settings): {o[-80:]}")
    adb("cmd statusbar expand-settings"); time.sleep(2.5)
    nodes = snap("quick-settings")
    tile = find(nodes, ["DNS Blocking", "DNS Protection"], pkg=None)
    if not tile:
        adb(f"input swipe {W[0]//2} {int(H[0]*0.6)} {W[0]//8} {int(H[0]*0.6)} 300"); time.sleep(1.5)
        nodes = snap("quick-settings-page2"); tile = find(nodes, ["DNS Blocking", "DNS Protection"], pkg=None)
    if tile:
        T["tile_desc"] = [label(x) for x in nodes if "DNS" in label(x)]
        ut(tile, "QS tile DNS Protection")
        time.sleep(2); nodes = snap("tile-tapped")
        T["tile_after"] = [label(x) for x in nodes if "DNS" in label(x)]
        T["tile_vpn"] = vpn_up()
        tile = find(nodes, ["DNS Blocking", "DNS Protection"], pkg=None)
        if tile:
            ut(tile, "QS tile again"); time.sleep(2); snap("tile-tapped-again")
    adb("cmd statusbar collapse"); time.sleep(1)
    # permanent notification setting
    goto_home()
    if open_settings_from_home():
        found = None
        for sec in ("Notifications", "Behavior"):
            if open_section(sec):
                nodes = snap(f"section-{sec.lower()}")
                n = find_scroll(["Permanent Notification"], 4)
                if n:
                    found = sec; nodes = snap("permanent-notification-row")
                    ut(n, "Permanent Notification switch")
                    nodes = snap("permanent-notification-toggled")
                    notif_shade("shade-permanent-on")
                    adb("cmd statusbar expand-notifications"); time.sleep(2)
                    adb("cmd statusbar collapse"); time.sleep(1)
                    ut(find_scroll(["Permanent Notification"], 2) or n, "Permanent Notification switch (back)")
                    notif_shade("shade-permanent-off")
                    break
                uback(f"back from {sec}")
        T["permanent_in"] = found
    goto_home()


def t10_lang_theme():
    new_task("t10", "Change the app language and the theme")
    if not open_settings_from_home():
        return
    if not open_section("Colors & Styles"):
        return
    nodes = snap("colors")
    T["colors_texts"] = texts_of(nodes)[:30]
    n = find_scroll(["Language", "Change language"], 4)
    if n:
        lx, ly = center(n)
        ut(n, "Language")
        nodes = snap("language-dialog")
        T["languages"] = texts_of(nodes)[:30]
        g = find(nodes, ["Deutsch", "German"])
        if g:
            ut(g, "Deutsch")
            time.sleep(3)
            nodes = snap("after-german", 1.5)
            T["german_texts"] = texts_of(nodes)[:25]
            utxy(lx, ly, "Language row (Sprache) again")
            nodes = snap("language-dialog-german")
            e = find(nodes, ["English", "Systemsprache", "System Language"])
            if e:
                ut(e, "back to English"); time.sleep(3); nodes = snap("after-english", 1.5)
        else:
            uback("close language dialog")
    if API >= 33:
        T["app_locale"] = adb(f"cmd locale get-app-locales {PKG}")
    # theme
    nodes = dump()
    st = find_scroll(["System Theme"], 3, exact=True)
    nodes = snap("theme-rows")
    if st:
        ut(st, "System Theme (off)")
        nodes = snap("system-theme-off")
        d = find(nodes, ["Dark Theme"], exact=True)
        if d:
            ut(d, "Dark Theme")
            nodes = snap("dark-theme-toggled", 1.5)
            uback("back to Settings"); snap("settings-after-theme")
            goto_home(); snap("home-after-theme")
            open_settings_from_home(); open_section("Colors & Styles")
            st = find_scroll(["System Theme"], 3, exact=True)
        if st:
            ut(st, "System Theme (back on)"); snap("system-theme-on")
    goto_home()


TASKS = {"t1": t1_first_start, "t2": t2_block_app, "t8": t8_premium, "t3": t3_logs, "t4": t4_adblock, "t5": t5_dns,
         "t6": t6_bypass, "t7": t7_pin, "t9": t9_onoff, "t10": t10_lang_theme}
ORDER = ["t1", "t2", "t8", "t3", "t4", "t5", "t6", "t7", "t9", "t10"]


def logcat_pass():
    p = os.path.join(P["dir"], "logcat-crash.txt")
    adbx(["logcat", "-d", "-v", "time", "-b", "crash"], 60, p)
    ev = adbx(["logcat", "-d", "-v", "time", "-b", "events", "-e", "am_anr|am_crash"], 60)
    open(os.path.join(P["dir"], "logcat-events.txt"), "w").write(ev + "\n")
    adbx(["logcat", "-d", "-v", "time", "-b", "main,system"], 120, os.path.join(P["dir"], "logcat-main.txt"))
    P["anr"] = [l for l in ev.splitlines() if "am_anr" in l][:10]
    P["app_crash"] = [l for l in ev.splitlines() if "am_crash" in l][:10]


def run_pass(cfg):
    global P
    P = {"name": cfg["name"], "cfg": cfg, "tasks": [], "premium": False}
    P["dir"] = os.path.join(OUT, cfg["name"])
    os.makedirs(P["dir"], exist_ok=True)
    INFO["passes"].append(P)
    log(f"##### PASS {cfg}")
    adb("logcat -c -b all")
    adb(f"am force-stop {PKG}; pm clear {PKG}", 60)
    adb(f"appops set {PKG} ACTIVATE_VPN default; pm revoke {PKG} android.permission.POST_NOTIFICATIONS 2>&1; "
        f"pm clear-permission-flags {PKG} android.permission.POST_NOTIFICATIONS user-set user-fixed 2>&1")
    adb("cmd uimode night " + ("yes" if cfg.get("night") else "no"))
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        adb(f"settings put global {k} 0")
    adb("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; input keyevent KEYCODE_HOME")
    time.sleep(2)
    screen_size()
    for tid in cfg.get("tasks") or ORDER:
        try:
            TASKS[tid]()
        except Exception:
            import traceback
            e = traceback.format_exc()[-1500:]
            log("TASK ERROR " + e)
            if T:
                T["error"] = e
        T["elapsed_s"] = round(time.time() - T0 - T.get("t0", 0), 1)
        save("running")
    logcat_pass()


def main():
    log(f"api={API} job={A.job}")
    adb("mkdir -p " + D)
    o = adbx(["install", "-r", A.apk], 240)
    log(f"install: {o[-200:]}")
    for pa in [x for x in A.probes.split(",") if x]:
        log(f"probe {pa}: {adbx(['install', '-r', pa], 120)[-80:]}")
    INFO["device"] = {"model": adb("getprop ro.product.model"), "release": adb("getprop ro.build.version.release"),
                      "wm_size": adb("wm size"), "wm_density": adb("wm density"), "su": adb("su 0 id 2>&1")[:60],
                      "networks": adb("dumpsys connectivity | grep -m3 -E 'NetworkAgentInfo.*(WIFI|CELLULAR)' | cut -c1-160")}
    chrome_setup()
    log(f"chrome={INFO.get('chrome')} {INFO.get('chrome_texts')}")
    for cfg in PASSES:
        try:
            run_pass(cfg)
        except Exception:
            import traceback
            log("PASS ERROR " + traceback.format_exc()[-1500:])
    adb(f"am force-stop {PKG}")
    save("ok")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        INFO["error"] = traceback.format_exc()[-3000:]
        log("FATAL " + INFO["error"])
        save("error")

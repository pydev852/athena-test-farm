#!/usr/bin/env python3
"""uiaudit2: uiaudit.py extended for a second audit run (branch ui-audit-2): display cutout emulation, split-screen /
multi-window, Android's colour contrast level (API 34+), colour correction modes incl. greyscale, and extra steps:
Home long-press (pin), Details > Bypass VPN on/off, DNS > Domain management > Add domain dialog with the keyboard up,
Home with only the Wi-Fi of the first app blocked (blocked vs allowed icon side by side, Kin69/Athena#83).
Extra pass keys: cutout (tall|corner|double|hole|waterfall), split (true: Athena in the top half of a split screen),
contrast_level (float, secure contrast_level; 0 standard, 0.5 medium, 1 high).
Based on uimatrix.py; for a debug build (package com.kin.athena.debug) built in the workflow.

usage: uiaudit.py --apk athena.apk [--pseudo-apk p.apk --pseudo-res res.txt] --out DIR --passes JSON [--build TAG]

--passes is a JSON list of pass configs (keys below). A pass with "pseudo": true runs on the pseudo-locale build
(en-XA / ar-XB enabled); put those last in a job. A pass:
  1. resets the device settings, then applies the pass config (locale, force RTL, font scale, display size/density,
     bold text, high-contrast text, dark mode, landscape, animation scales);
  2. clears Athena's data (fresh first run) and opens it;
  3. tour, free tier: home (first run), shield -> permission sheet -> "Use VPN" -> system dialogs (VPN consent,
     notifications), home ON, home scrolled, an app's details, Settings and every sub-settings page (all pages of
     each), Network > Manage IPs, DNS > Domain management, DNS > Custom blocklist (premium dialog), Behavior > Logs
     switch (premium dialog), the premium row, the "Disable firewall" sheet;
  4. tour, premium: premiumUnlocked + logs set in DataStore, Athena reopened: home, the menu sheet, Logs, a log entry,
     Settings, DNS > Custom blocklist, Colors.
Every screen: a screenshot (JPEG if Pillow is there) and a uiautomator dump, listed in result.json -> passes[].shots.
Crashes/ANRs: logcat crash buffer and am_anr events per pass.
"""
import argparse, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = "com.kin.athena.debug"
ACT = "com.kin.athena.presentation.MainActivity"
S = json.load(open(os.path.join(HERE, "uistrings.json"), encoding="utf-8"))

# pass config keys: name, locale (app locale, API 33+), sysloc (system locale via setprop + framework restart, for
# API < 33), rtl (force RTL), font (font_scale), density, size ("WxH"), bold, contrast, invert (colour inversion),
# dalt (colour correction mode, 11/12/13), nav ("gesture"/"3button"), night (True/False/None), static_dark, land
# (rotation 1), anim (animation scale), pseudo (run on the pseudo-locale APK), stop_vpn (disable + re-enable via UI)

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--pseudo-apk", default="")
ap.add_argument("--pseudo-res", default="")
ap.add_argument("--out", required=True)
ap.add_argument("--passes", required=True)
ap.add_argument("--job", default="")
ap.add_argument("--build", default="")
ap.add_argument("--probes", default="")
A = ap.parse_args()
PASSES = json.loads(A.passes)


def load_pseudo(path):
    """en-XA strings from `aapt2 dump resources` of the pseudo APK, merged into S as locale 'en-XA'."""
    if not path or not os.path.exists(path):
        return 0
    cur = None; n = 0
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.search(r"resource 0x[0-9a-f]+ string/(\S+)", line)
        if m:
            cur = m.group(1); continue
        m = re.match(r'\s*\(([^)]*)\)\s+"(.*)"\s*$', line)
        if cur and m and m.group(1) in ("en-rXA", "en-XA"):
            v = m.group(2).replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
            S.setdefault(cur, {})["en-XA"] = v; n += 1
    return n


PSEUDO_N = load_pseudo(A.pseudo_res)

OUT = os.path.abspath(A.out)
os.makedirs(OUT, exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
API = int(float(os.environ.get("FARM_API", "34").split("-")[0]))
INFO = {"build": A.build, "api": API, "job": A.job, "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "pseudo_strings": PSEUDO_N, "passes": []}
try:
    from PIL import Image
except Exception:
    Image = None


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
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


# ---------------- strings ----------------
LOC = ["en"]


def st(key):
    """The key's text in the pass locale, plus English (fallback when a translation is missing)."""
    d = S.get(key, {})
    out = []
    for l in LOC + ["en"]:
        if d.get(l) and d[l] not in out:
            out.append(d[l])
    return out


# ---------------- UI helpers ----------------
W = [1080]; H = [2400]
REG = [0, 0, 1080, 2400]   # Athena's window on screen (the full screen unless split)


def ry(frac):
    return int(REG[1] + (REG[3] - REG[1]) * frac)


def rw():
    return REG[2] - REG[0]


def rh():
    return REG[3] - REG[1]


def screen_size():
    o = adb("wm size"); m = re.findall(r"(\d+)x(\d+)", o)
    w, h = (int(m[-1][0]), int(m[-1][1])) if m else (1080, 2400)
    rot = adb("dumpsys input 2>/dev/null | grep -m1 -E 'SurfaceOrientation|orientation='")
    if re.search(r"SurfaceOrientation: [13]|orientation=[13]", rot):
        w, h = h, w
    W[0], H[0] = w, h
    if P.get("split_method") in (None, "none"):
        REG[:] = [0, 0, w, h]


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
    for i in range(3):
        o = adb("uiautomator dump /sdcard/ui.xml 2>&1", 40)
        if "dumped" in o:
            break
        log(f"uiautomator dump failed: {o[-120:]}"); time.sleep(1.5)
    x = adb("cat /sdcard/ui.xml", 30)
    adb("rm -f /sdcard/ui.xml")
    if path:
        open(path, "w", encoding="utf-8").write(x + "\n")
    return parse(x)


def unesc(s):
    return s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&#10;", "\n").replace("&apos;", "'")


BIDI = re.compile("[‎‏‪-‮⁦-⁩؜]")


def label(n):
    # ar-XB wraps words in bidi controls; strip them so the English text matches
    return BIDI.sub("", unesc(n.get("text") or n.get("content-desc") or "")).strip()


def find(nodes, texts, exact=False, pkg=PKG):
    """First node whose text/desc equals (or starts with) one of texts. Exact matches win."""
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


def tapn(n, why):
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} '{label(n)[:40]}' at {(x1 + x2) // 2},{(y1 + y2) // 2}")


def back(why=""):
    adb("input keyevent KEYCODE_BACK"); log(f"BACK {why}"); time.sleep(SETTLE[0])


def swipe_up():
    x = (REG[0] + REG[2]) // 2
    adb(f"input swipe {x} {ry(0.72)} {x} {ry(0.30)} 350"); time.sleep(SETTLE[0])


def swipe_down(n=1):
    x = (REG[0] + REG[2]) // 2
    for _ in range(n):
        adb(f"input swipe {x} {ry(0.30)} {x} {ry(0.80)} 200")
    time.sleep(SETTLE[0])


SETTLE = [1.2]
P = {}   # current pass record
SEEN = {}


def shot(name, nodes_needed=True):
    """Screenshot + dump of the current screen as <pass>/<nn>-<name>."""
    i = len(P["shots"])
    base = f"{i:02d}-{name}"
    d = P["dir"]
    time.sleep(0.4)
    png = os.path.join(d, base + ".png")
    adbx(["exec-out", "screencap", "-p"], 60, png)
    f = base + ".png"
    if Image is not None and os.path.exists(png):
        try:
            im = Image.open(png).convert("RGB")
            im.save(os.path.join(d, base + ".jpg"), quality=82)
            os.remove(png); f = base + ".jpg"
        except Exception as e:
            log(f"jpeg: {e}")
    nodes = dump(os.path.join(d, base + ".xml"))
    fo = focus()
    alive = adb(f"pidof {PKG}")
    rec = {"name": name, "file": f, "xml": base + ".xml", "focus": fo, "pid": alive, "t": round(time.time() - T0, 1),
           "texts": [label(n)[:80] for n in nodes if label(n)][:60]}
    P["shots"].append(rec)
    log(f"SHOT {P['name']}/{base} focus={fo[-70:]} pid={alive} texts={rec['texts'][:12]}")
    save("running")
    return nodes


def ensure_app():
    if PKG not in focus():
        log("Athena not in front: relaunch")
        launch(); time.sleep(1)


def athena_task():
    o = adb(f"dumpsys activity activities 2>/dev/null | grep -E 'Task\\{{|TaskRecord\\{{' | grep {PKG}")
    m = re.search(r"#(\d+)", o)
    return m.group(1) if m else None


def athena_bounds():
    """Bounds of Athena's window from a dump: the outermost Athena node."""
    ns = [n for n in dump() if n.get("package") == PKG]
    if not ns:
        return None
    b = max(ns, key=lambda n: (n["b"][2] - n["b"][0]) * (n["b"][3] - n["b"][1]))["b"]
    return list(b)


def split_apply():
    """Athena in a split screen (top/left half), tried in this order: legacy split-screen-primary windowing mode
    (API <= 31), 12L+ WMShell moveToSideStage with Settings in the main stage, freeform window resized to half height.
    Sets REG to Athena's window; P['split_method'] says which one worked (or 'none')."""
    tries = []
    def ok():
        time.sleep(2.5)
        b = athena_bounds()
        area = ((b[2] - b[0]) * (b[3] - b[1])) / float(W[0] * H[0]) if b else 1
        good = bool(b) and 0.15 < area < 0.75
        tries.append({"bounds": b, "focus": focus()[-80:], "ok": good})
        if good:
            REG[:] = b
        return good
    if API <= 31:
        o = adb(f"am start -W --windowingMode 3 -n {PKG}/{ACT}", 60)
        tries.append({"m": "windowingMode3", "o": o[-120:]})
        if ok():
            P["split_method"] = "windowingMode3"; P["split_tries"] = tries; return True
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(1)
    tid = athena_task()
    adb("am start -W -n com.android.settings/.Settings", 60); time.sleep(1.5)
    for cmd in (f"dumpsys activity service SystemUIService WMShell moveToSideStage {tid} 0",
                f"dumpsys activity service SystemUIService WMShell splitscreen moveToSideStage {tid} 0"):
        o = adb(cmd, 30)
        tries.append({"m": cmd.split("WMShell ")[1], "o": o[-160:]})
        adb(f"am start -W -n {PKG}/{ACT}", 60)
        if ok():
            P["split_method"] = "WMShell moveToSideStage"; P["split_tries"] = tries; return True
    adb("settings put global enable_freeform_support 1; settings put global force_resizable_activities 1")
    o = adb(f"am start -W --windowingMode 5 -n {PKG}/{ACT}", 60)
    tid = athena_task()
    o2 = adb(f"am task resize {tid} 0 0 {W[0]} {H[0] // 2}", 30)
    tries.append({"m": "freeform", "o": (o + " | " + o2)[-200:]})
    if ok():
        P["split_method"] = "freeform-resize"; P["split_tries"] = tries; return True
    P["split_method"] = "none"; P["split_tries"] = tries
    REG[:] = [0, 0, W[0], H[0]]
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    return False


def launch():
    if P.get("cfg", {}).get("split"):
        if P.get("split_method") == "none":
            adb(f"am start -W -n {PKG}/{ACT}", 60)
        else:
            try:
                split_apply()
            except Exception as e:
                log(f"split_apply error {e}"); P["split_method"] = "none"; P["split_error"] = str(e)[:300]
                adb(f"am start -W -n {PKG}/{ACT}", 60)
        log(f"LAUNCH split {P.get('split_method')} REG={REG}")
    else:
        adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(2)


def top_buttons(nodes):
    """Clickable Athena nodes in the top bar, sorted from the start side."""
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] < ry(0.25)
         and (n["b"][2] - n["b"][0]) < rw() * 0.3 and (n["b"][3] - n["b"][1]) < rh() * 0.15]
    if c:
        # keep only the topmost row (the search bar), not the first list row's toggles
        top = min((n["b"][1] + n["b"][3]) // 2 for n in c)
        c = [n for n in c if abs((n["b"][1] + n["b"][3]) // 2 - top) < 40]
    c.sort(key=lambda n: n["b"][0], reverse=is_rtl())
    return c


def is_rtl():
    c = P.get("cfg", {})
    return bool(c.get("rtl")) or (c.get("locale") or c.get("sysloc") or "").split("-")[0] in ("ar", "he", "iw", "fa", "ur")


def pages(name, maxp=5):
    """Shot of the current screen and of every page below it (stops when the dump stops changing)."""
    nodes = shot(name)
    prev = [label(n) for n in nodes]
    for p in range(2, maxp + 1):
        swipe_up()
        nodes = shot(f"{name}-p{p}")
        cur = [label(n) for n in nodes]
        if cur == prev:
            P["shots"][-1]["dup"] = True
            break
        prev = cur
    swipe_down(6)
    return nodes


def find_scroll(keys, tries=6, exact=False):
    texts = []
    for k in keys:
        texts += st(k) if not k.startswith("=") else [k[1:]]
    for i in range(tries):
        nodes = dump()
        n = find(nodes, texts, exact)
        if n:
            return n
        swipe_up()
    log(f"NOT FOUND {keys} {texts}")
    P["missing"].append(keys[0])
    return None


def system_dialogs(rounds=8, tag="sys"):
    """Answers VPN consent, runtime permission and battery dialogs (shot of each first)."""
    for r in range(rounds):
        f = focus()
        nodes = dump()
        if "com.android.vpndialogs" in f or any(n.get("package") == "com.android.vpndialogs" for n in nodes):
            shot(f"{tag}-vpn-consent")
            if P["cfg"].get("rotate_consent") and not P.get("rotated_consent"):
                P["rotated_consent"] = True
                rotate(1); time.sleep(3); screen_size()
                nodes = shot(f"{tag}-vpn-consent-rotated")
                P["rotate_consent_note"] = "rotated to 1 while the VPN consent dialog was up, then OK"
            n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None) or find(nodes, ["OK", "Allow"], pkg=None)
            if n: tapn(n, "vpn consent")
        elif "permissioncontroller" in f or "GrantPermissions" in f:
            shot(f"{tag}-permission")
            n = next((n for n in nodes if n.get("resource-id", "").endswith("permission_allow_button")), None) \
                or next((n for n in nodes if n.get("resource-id", "").endswith("permission_allow_foreground_only_button")), None)
            if n: tapn(n, "permission allow")
        elif "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "Battery" in f):
            shot(f"{tag}-battery")
            n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None)
            if n: tapn(n, "battery allow")
        elif any("isn't responding" in label(n) or "keeps stopping" in label(n) for n in nodes):
            shot(f"{tag}-anr-or-crash")
            P["events"].append("system ANR/crash dialog: " + "; ".join(label(n) for n in nodes if label(n))[:300])
            n = find(nodes, ["Wait", "Close app", "Close"], pkg=None)
            if n: tapn(n, "anr/crash dialog")
        else:
            return
        time.sleep(2)


def vpn_up():
    return "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def tc_start():
    """Fallback when the UI path did not start the VPN: the debug-only adb TestControl receiver."""
    adb(f"appops set {PKG} ACTIVATE_VPN allow")
    o = adb(f"am broadcast -n {PKG}/com.kin.athena.service.utils.receiver.TestControlReceiver -a com.kin.athena.test.SET "
            "--es lists none --ez vpn true --ez restart true", 60)
    for _ in range(20):
        if vpn_up():
            break
        time.sleep(1.5)
    P["vpn_up"] = vpn_up()
    if P["vpn_up"] and not P.get("vpn_via"):
        P["vpn_via"] = "testcontrol"
    P.setdefault("events", []).append(f"testcontrol start: {o[-160:]} -> vpn_up={P['vpn_up']}")
    log(f"TESTCONTROL {o[-160:]} vpn_up={P['vpn_up']}")
    ensure_app(); time.sleep(2)


def home_search():
    """Home: type a query that matches one probe app, then one that matches nothing; keyboard up in both."""
    ensure_app()
    nodes = dump()
    ed = [n for n in nodes if n.get("class") == "android.widget.EditText" and n.get("package") == PKG]
    if not ed:
        P["missing"].append("home search field"); return
    tapn(ed[0], "search field"); time.sleep(1.5)
    adb("input text farm"); time.sleep(1.5)
    shot("home-search-results")
    adb("input keyevent KEYCODE_MOVE_END"); adb("input keyevent " + " ".join(["KEYCODE_DEL"] * 8)); time.sleep(0.5)
    adb("input text zzqxnomatch"); time.sleep(1.5)
    shot("home-search-empty")
    adb("input keyevent KEYCODE_MOVE_END"); adb("input keyevent " + " ".join(["KEYCODE_DEL"] * 14)); time.sleep(0.5)
    if "mInputShown=true" in adb("dumpsys input_method | grep -m1 mInputShown"):
        back("hide keyboard")
    ensure_app()


def first_row(nodes):
    rows = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] > ry(0.15)
            and (n["b"][2] - n["b"][0]) > rw() * 0.6 and (n["b"][3] - n["b"][1]) < rh() * 0.2]
    rows.sort(key=lambda n: n["b"][1])
    return rows[0] if rows else None


def row_point(r):
    x1, y1, x2, y2 = r["b"]
    return (x2 - (x2 - x1) // 4 if is_rtl() else x1 + (x2 - x1) // 4), (y1 + y2) // 2


def home_longpress():
    """Home: long-press the first app row (pins it; the only way to pin from Home)."""
    ensure_app()
    r = first_row(dump())
    if not r:
        P["missing"].append("longpress row"); return
    x, y = row_point(r)
    adb(f"input swipe {x} {y} {x} {y} 1100"); log(f"LONGPRESS first row at {x},{y}"); time.sleep(1.5)
    shot("home-longpress-pin")


def details_bypass():
    """Details: Bypass VPN on (shot), Home with the bypassed row (shot), back to Details, Bypass off again."""
    n = find(dump(), st("network_bypass_vpn"))
    if not n:
        P["missing"].append("network_bypass_vpn"); return
    tapn(n, "bypass on"); time.sleep(SETTLE[0] + 2); system_dialogs(2, "bypass")
    shot("details-bypass-on")
    back("details (bypass on)"); ensure_app(); time.sleep(1.5)
    shot("home-row-bypassed")
    r = first_row(dump())
    if r:
        x, y = row_point(r)
        adb(f"input tap {x} {y}"); time.sleep(SETTLE[0] + 1)
        n = find(dump(), st("network_bypass_vpn"))
        if n:
            tapn(n, "bypass off"); time.sleep(SETTLE[0] + 2); system_dialogs(2, "bypass-off")
            shot("details-bypass-off")
        back("details (bypass off)")


# ---------------- settings ----------------
def setting(ns, k, v):
    if v is None:
        adb(f"settings delete {ns} {k}")
    else:
        adb(f"settings put {ns} {k} {v}")


def rotate(r):
    """Lock the display rotation (settings alone are ignored on these emulators); checked via the screencap size."""
    setting("system", "accelerometer_rotation", "0")
    setting("system", "user_rotation", str(r))
    o = adb(f"wm fixed-to-user-rotation enabled 2>&1; wm user-rotation lock {r} 2>&1 || cmd window user-rotation lock {r} 2>&1")
    time.sleep(2)
    log(f"ROTATE {r}: {o[-80:]} display={adb('dumpsys input 2>/dev/null | grep -m1 -E \"SurfaceOrientation|orientation=\"')}")


CUTOUTS = ("tall", "corner", "double", "hole", "waterfall")


def set_cutout(kind):
    """Display cutout emulation overlay (developer option), or none."""
    for c in CUTOUTS:
        adb(f"cmd overlay disable com.android.internal.display.cutout.emulation.{c} 2>/dev/null")
    if kind:
        o = adb(f"cmd overlay enable-exclusive --category com.android.internal.display.cutout.emulation.{kind} 2>&1 "
                f"|| cmd overlay enable com.android.internal.display.cutout.emulation.{kind} 2>&1")
        time.sleep(3)
        return o
    return ""


def reset_device():
    adb("wm size reset; wm density reset")
    set_cutout(None)
    if API >= 34:
        setting("secure", "contrast_level", "0.0")
    setting("secure", "accessibility_display_daltonizer", None)
    setting("system", "font_scale", "1.0")
    setting("secure", "font_weight_adjustment", None)
    setting("secure", "high_text_contrast_enabled", "0")
    setting("global", "debug.force_rtl", "0")
    adb("setprop debug.force_rtl 0")
    adb("cmd uimode night no")
    setting("secure", "accessibility_display_inversion_enabled", "0")
    setting("secure", "accessibility_display_daltonizer_enabled", "0")
    setting("system", "accelerometer_rotation", "0")
    rotate(0)
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        setting("global", k, "0")
    if API >= 33:
        adb(f"cmd locale set-app-locales {PKG} --locales ''")
    if SYSLOC[0]:
        set_sysloc("en-US")


SYSLOC = [None]


def set_sysloc(loc):
    """System locale on API < 33 (no per-app locales): persist.sys.locale + framework restart."""
    o = root(f"setprop persist.sys.locale {loc}; setprop ctl.restart zygote")
    log(f"SYSLOC {loc}: {o[-80:]}")
    time.sleep(8)
    for _ in range(60):
        if adb("getprop sys.boot_completed") == "1" and "mCurrentFocus" in focus():
            break
        time.sleep(3)
    time.sleep(10)
    adb("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; input keyevent 82")
    SYSLOC[0] = None if loc == "en-US" else loc
    log(f"SYSLOC now {adb('getprop persist.sys.locale')} focus={focus()[-60:]}")


def set_nav(mode):
    if API < 29 or not mode:
        return ""
    ov = {"gesture": "com.android.internal.systemui.navbar.gestural",
          "3button": "com.android.internal.systemui.navbar.threebutton"}[mode]
    o = adb(f"cmd overlay enable-exclusive --category {ov} 2>&1")
    time.sleep(3)
    return o


def apply(cfg):
    if cfg.get("size"):
        adb(f"wm size {cfg['size']}")
    if cfg.get("density"):
        adb(f"wm density {cfg['density']}")
    if cfg.get("font"):
        setting("system", "font_scale", str(cfg["font"]))
    if cfg.get("bold"):
        setting("secure", "font_weight_adjustment", "300")
    if cfg.get("contrast"):
        setting("secure", "high_text_contrast_enabled", "1")
    if cfg.get("rtl"):
        setting("global", "debug.force_rtl", "1")
        adb("setprop debug.force_rtl 1")
    if cfg.get("invert"):
        setting("secure", "accessibility_display_inversion_enabled", "1")
    if cfg.get("cutout"):
        P["cutout_cmd"] = set_cutout(cfg["cutout"])
    if cfg.get("contrast_level") is not None:
        setting("secure", "contrast_level", str(cfg["contrast_level"]))
        time.sleep(4)
    if cfg.get("dalt") is not None:
        setting("secure", "accessibility_display_daltonizer", str(cfg["dalt"]))
        setting("secure", "accessibility_display_daltonizer_enabled", "1")
    set_nav(cfg.get("nav"))
    if cfg.get("sysloc"):
        set_sysloc(cfg["sysloc"])
    if cfg.get("night") is not None:
        adb("cmd uimode night " + ("yes" if cfg["night"] else "no"))
    if cfg.get("land"):
        rotate(1)
    a = cfg.get("anim", 0)
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        setting("global", k, str(a))
    SETTLE[0] = 2.5 if a else 1.2
    time.sleep(3)
    screen_size()
    st_ = {"wm_size": adb("wm size"), "wm_density": adb("wm density"), "font_scale": adb("settings get system font_scale"),
           "font_weight_adjustment": adb("settings get secure font_weight_adjustment"),
           "high_text_contrast": adb("settings get secure high_text_contrast_enabled"),
           "force_rtl": adb("settings get global debug.force_rtl") + "/" + adb("getprop debug.force_rtl"),
           "night": adb("cmd uimode night"), "user_rotation": adb("settings get system user_rotation") + " / " + adb("dumpsys window displays | grep -m1 -oE 'mCurRotation=[^ ]+|rotation=[0-9]'"),
           "anim": adb("settings get global animator_duration_scale"), "screen_px": f"{W[0]}x{H[0]}",
           "invert": adb("settings get secure accessibility_display_inversion_enabled"),
           "daltonizer": adb("settings get secure accessibility_display_daltonizer_enabled") + "/" + adb("settings get secure accessibility_display_daltonizer"),
           "nav_mode": adb("settings get secure navigation_mode"), "sys_locale": adb("getprop persist.sys.locale"),
           "cutout": adb("dumpsys window displays | grep -m1 -oE 'cutout=[^ ]*'"),
           "cutout_overlays": adb("cmd overlay list 2>/dev/null | grep cutout"),
           "contrast_level": adb("settings get secure contrast_level"),
           "uimode_contrast": adb("dumpsys uimode 2>/dev/null | grep -i contrast | head -3")}
    log(f"APPLIED {cfg} -> {st_}")
    return st_


# ---------------- DataStore (Preferences protobuf; as in shizuku.py) ----------------
D = "/data/local/tmp/ui"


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


def ds_path():
    return f"/data/data/{PKG}/files/datastore/settings.preferences_pb"


def ds_set(changes):
    adb(f"am force-stop {PKG}"); time.sleep(1)
    root(f"mkdir -p {D}; cp {ds_path()} {D}/sp.cur && chmod 666 {D}/sp.cur")
    lp = os.path.join(OUT, "sp.cur")
    adbx(["pull", f"{D}/sp.cur", lp], 30)
    b = open(lp, "rb").read() if os.path.exists(lp) else b""
    ent = [(k, v) for k, v in pb_entries(b) if k not in changes]
    for k, v in changes.items():
        if v is not None:
            ent.append((k, b"\x08" + (b"\x01" if v else b"\x00")))
    np = os.path.join(OUT, "sp.new"); open(np, "wb").write(pb_build(ent))
    adbx(["push", np, f"{D}/sp.new"], 30)
    o = root(f"am force-stop {PKG}; cat {D}/sp.new > {ds_path()} && restorecon {ds_path()}; am force-stop {PKG}")
    log(f"DATASTORE {changes}: {o[-100:]} keys={[k for k, _ in ent]}")


# ---------------- the tour ----------------
def tour_free():
    launch(); time.sleep(2 + SETTLE[0])
    system_dialogs(3, "launch")
    nodes = shot("home-first-run")
    # shield (start side of the top bar)
    tb = top_buttons(nodes)
    log(f"top bar buttons: {[n.get('bounds') for n in tb]}")
    if tb:
        tapn(tb[0], "shield"); time.sleep(SETTLE[0] + 1)
        nodes = dump(); n = find(nodes, st("method_use_vpn"))
        if not n:
            # first-run onboarding overlay still up: record it, then try the other top-bar hotspots
            shot("onboarding-after-shield-tap")
            P["onboarding_shield_tap_failed"] = True
            for c in tb[1:] + [x for x in top_buttons(nodes) if x not in tb]:
                tapn(c, "other top-bar hotspot"); time.sleep(SETTLE[0] + 1)
                nodes = dump(); n = find(nodes, st("method_use_vpn"))
                if n:
                    P["onboarding_exit"] = c.get("bounds"); break
                if PKG in focus() and find(nodes, st("common_settings"), exact=True):
                    back("settings opened by hotspot")
        nodes = shot("permission-sheet")
        n = find(nodes, st("method_use_vpn"))
        if not n:
            swipe_up(); nodes = shot("permission-sheet-scrolled"); n = find(nodes, st("method_use_vpn"))
        if n:
            tapn(n, "Use VPN"); time.sleep(2)
            for _ in range(4):
                system_dialogs(6, "start")
                if vpn_up():
                    break
                time.sleep(2)
                nodes = dump(); n = find(nodes, st("method_use_vpn"))
                if n:
                    shot("sheet-back-at-method"); tapn(n, "again"); time.sleep(6); shot("use-vpn-again-after-8s")
        else:
            P["missing"].append("method_use_vpn")
    P["vpn_up"] = vpn_up()
    log(f"VPN up: {P['vpn_up']}")
    P["vpn_via"] = "ui" if P["vpn_up"] else None
    if not P["vpn_up"]:
        shot("vpn-not-up-after-ui")
        tc_start()
    if P.get("rotated_consent"):
        nodes = shot("after-rotated-consent")
        P["rotate_consent_vpn_up"] = P["vpn_up"]
        rotate(1 if P["cfg"].get("land") else 0); time.sleep(3); screen_size()
    ensure_app(); time.sleep(2)
    system_dialogs(3, "home")
    nodes = shot("home-on")
    swipe_up(); shot("home-scrolled"); swipe_down(3)
    try:
        home_search()
    except Exception as e:
        log(f"home_search error {e}")
    try:
        home_longpress()
    except Exception as e:
        log(f"home_longpress error {e}")
    # an app's details: first app row (wide clickable in the list area)
    nodes = dump()
    rows = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] > ry(0.15)
            and (n["b"][2] - n["b"][0]) > rw() * 0.6 and (n["b"][3] - n["b"][1]) < rh() * 0.2]
    rows.sort(key=lambda n: n["b"][1])
    if rows:
        x1, y1, x2, y2 = rows[0]["b"]
        x = x2 - (x2 - x1) // 4 if is_rtl() else x1 + (x2 - x1) // 4
        adb(f"input tap {x} {(y1 + y2) // 2}"); log(f"TAP first app row at {x},{(y1 + y2) // 2}"); time.sleep(SETTLE[0] + 1)
        pages("details", 3)
        try:
            details_bypass()
        except Exception as e:
            log(f"details_bypass error {e}")
        back("details")
    else:
        P["missing"].append("app row")
    ensure_app()
    # the shield while ON: disable sheet
    nodes = dump(); tb = top_buttons(nodes)
    if tb and P["vpn_up"]:
        tapn(tb[0], "shield (ON)"); time.sleep(SETTLE[0] + 0.5)
        nodes = shot("disable-sheet")
        d = find(nodes, st("common_disable"), exact=True)
        if P["cfg"].get("stop_vpn", True) and d:
            # VPN stop state, then start it again from the shield
            tapn(d, "disable"); time.sleep(SETTLE[0] + 3)
            system_dialogs(2, "stop")
            shot("home-off-after-disable")
            P["vpn_after_disable"] = vpn_up()
            nodes = dump(); tb = top_buttons(nodes)
            if tb:
                tapn(tb[0], "shield (restart)"); time.sleep(SETTLE[0] + 1)
                nodes = shot("restart-after-shield")
                n = find(nodes, st("method_use_vpn"))
                if n:
                    tapn(n, "Use VPN (restart)"); time.sleep(3)
                system_dialogs(4, "restart")
                time.sleep(4)
                shot("home-restarted")
            P["vpn_after_restart"] = vpn_up()
            if not P["vpn_after_restart"]:
                close_dialogs(2); tc_start()
        else:
            n = find(nodes, st("common_cancel"))
            if n: tapn(n, "cancel"); time.sleep(SETTLE[0])
            else: back("disable sheet")
    # settings (end side of the top bar)
    ensure_app()
    nodes = dump(); tb = top_buttons(nodes)
    if len(tb) >= 2:
        tapn(tb[-1], "settings button"); time.sleep(SETTLE[0] + 0.5)
    settings_tour(premium=False)


def goto_settings():
    for i in range(6):
        ensure_app()
        nodes = dump()
        log(f"goto_settings {i}: {[label(x)[:20] for x in nodes if label(x)][:8]}")
        if find(nodes, st("common_settings"), exact=True) and not find(nodes, st("common_search"), exact=True):
            if find(nodes, st("settings_colors"), exact=True) or find(nodes, st("about_title"), exact=True):
                return True
            # a sub-screen whose title equals nothing we know: go up
        if find(nodes, st("common_search"), exact=True) and find(nodes, ["FarmProbe"], exact=True):   # home (maybe with the menu sheet)
            m = find(nodes, st("common_settings"), exact=True)
            if m:
                tapn(m, "menu settings")
            else:
                tb = top_buttons(nodes)
                if len(tb) >= 2:
                    tapn(tb[-1], "home end button")
            time.sleep(SETTLE[0] + 0.5)
            continue
        back("to settings")
    log("could not reach Settings"); P["missing"].append("goto settings")
    return False


def open_sub(key, name):
    if not goto_settings():
        return False
    swipe_down(4)
    n = find_scroll([key])
    if not n:
        return False
    tapn(n, name); time.sleep(SETTLE[0] + 0.5)
    return True


def sub_item(sub, key, name, tries=5):
    """From Settings: open the sub page, find the row key, tap it. True if tapped."""
    if not open_sub(sub, name + " (via " + sub + ")"):
        return False
    swipe_down(4)
    n = find_scroll([key], tries)
    if not n:
        return False
    tapn(n, name); time.sleep(SETTLE[0] + 1)
    return True


def close_dialogs(max_back=3):
    for i in range(max_back):
        nodes = dump()
        if any(x.get("class") == "android.widget.EditText" and x.get("package") == PKG for x in nodes) or \
                any(label(x) in ("Close sheet", "Drag handle") for x in nodes) or PKG not in focus():
            back("close dialog")
        else:
            return


def network_extra():
    if sub_item("settings_network", "network_manage_ips", "manage ips"):
        shot("network-manage-ips")


def dns_custom():
    if sub_item("settings_dns", "dns_set_custom", "custom dns", 3):
        nodes = shot("dns-custom-dialog")
        n = find_scroll(["dns_custom"], 4, exact=True)
        if n:
            tapn(n, "custom DNS entry"); time.sleep(SETTLE[0] + 1)
            nodes = shot("dns-custom-fields")
        eds = [x for x in nodes if x.get("class") == "android.widget.EditText" and x.get("package") == PKG]
        P["custom_dns_fields"] = len(eds)
        if eds:
            tapn(eds[-1], "last DNS field"); time.sleep(2.5); shot("dns-custom-dialog-ime")
        close_dialogs(4)


def dns_domains():
    if sub_item("settings_dns", "dns_domain_management_title", "domain mgmt"):
        pages("dns-domain-management", 2)
        tb = top_buttons(dump())
        if tb:
            tapn(tb[-1], "add domain (end of the search bar)"); time.sleep(SETTLE[0] + 0.5)
            nodes = shot("dns-add-domain-dialog")
            eds = [x for x in nodes if x.get("class") == "android.widget.EditText" and x.get("package") == PKG]
            P["add_domain_fields"] = len(eds)
            if eds:
                tapn(eds[0], "domain field"); time.sleep(2)
                adb("input text averyveryverylongsubdomainnamefortesting.example-domain.com"); time.sleep(1.5)
                shot("dns-add-domain-ime")
            close_dialogs(4)


def dns_blocklist():
    if sub_item("settings_dns", "blocklist_custom", "custom blocklist"):
        pages(("p-" if P["premium"] else "") + "dns-custom-blocklist", 2)
        close_dialogs(1)


def colors_language():
    if sub_item("settings_colors", "language_description", "language picker", 3):
        pages("colors-language-dialog", 2)
        close_dialogs(1)


def blocklist_add():
    if not P["premium"]:
        return
    if sub_item("settings_dns", "blocklist_custom", "custom blocklist (add)"):
        nodes = dump()
        fab = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and not label(x)
               and x["b"][1] > ry(0.6)]
        fab.sort(key=lambda x: -x["b"][3])
        if fab:
            tapn(fab[0], "add blocklist (FAB)"); time.sleep(SETTLE[0] + 0.5)
            nodes = shot("p-blocklist-add-dialog")
            n = find(nodes, st("blocklist_import_multiple"))
            if n:
                tapn(n, "import multiple"); time.sleep(SETTLE[0] + 1); pages("p-blocklist-import-presets", 3)
        close_dialogs(3)


def dns_autoupdate():
    if sub_item("settings_dns", "dns_auto_update_title", "auto update"):
        shot("dns-auto-update-dialog")
        close_dialogs(1)


def behavior_logs():
    if not P["premium"] and sub_item("settings_behavior", "common_logs", "logs switch", 2):
        shot("behavior-logs-premium-dialog")
        close_dialogs(1)


def privacy_lock(key, nm):
    """Privacy > App lock (dialog) > Passcode/Pattern: the setup screen."""
    if not sub_item("settings_privacy", "privacy_app_lock", "app lock", 3):
        return
    nodes = shot("privacy-app-lock-dialog") if "passcode" in nm else dump()
    n = find(nodes, st(key))
    if not n:
        P["missing"].append(key); close_dialogs(1); return
    tapn(n, nm); time.sleep(SETTLE[0] + 1)
    nodes = shot(nm)
    if "passcode" in nm:
        P["passcode_setup_keys"] = keypad(nodes)


def keypad(nodes):
    k = {}
    for x in nodes:
        if x.get("package") == PKG and re.fullmatch(r"\d", label(x)):
            b = x["b"]; k[label(x)] = {"bounds": x.get("bounds"), "on_screen": b[3] <= H[0] and b[1] >= 0 and b[3] > b[1]}
    return k


def passcode_flow():
    """Sets PIN 123456 on the setup screen, then reopens Athena: the lock screen is the start screen."""
    if not sub_item("settings_privacy", "privacy_app_lock", "app lock (pin)", 3):
        return
    n = find(dump(), st("privacy_passcode"))
    if not n:
        return
    tapn(n, "passcode"); time.sleep(SETTLE[0] + 1)
    nodes = dump(); k = keypad(nodes)
    for d in "123456":
        if d in k and k[d]["on_screen"]:
            x1, y1, x2, y2 = [int(v) for v in re.findall(r"-?\d+", k[d]["bounds"])]
            adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); time.sleep(0.4)
    time.sleep(1.5)
    shot("pin-set")
    adb(f"am force-stop {PKG}"); time.sleep(1)
    launch(); time.sleep(2 + SETTLE[0])
    nodes = shot("lock-screen-at-start")
    P["lock_screen_keys"] = keypad(nodes)
    P["lock_screen_texts"] = [label(x)[:40] for x in nodes if label(x)][:30]
    log(f"LOCK keys {P['lock_screen_keys']}")


def settings_tour(premium):
    pre = "p-" if premium else ""
    if goto_settings():
        pages(pre + "settings", 4)
    subs = [("settings_colors", "colors"), ("settings_behavior", "behavior"), ("settings_network", "network"),
            ("settings_dns", "dns"), ("settings_privacy", "privacy"), ("settings_notifications", "notifications"),
            ("about_title", "about")]
    extras = [behavior_logs, network_extra, dns_custom, dns_domains, dns_blocklist, dns_autoupdate,
              lambda: privacy_lock("privacy_passcode", "privacy-passcode-setup"),
              lambda: privacy_lock("privacy_pattern", "privacy-pattern-setup"), colors_language]
    if not premium:
        pass
    if premium:
        subs = [("settings_behavior", "behavior")]
        extras = [dns_blocklist, blocklist_add, passcode_flow]
    for key, name in subs:
        if open_sub(key, pre + name):
            pages(pre + name)
    for fn in extras:
        try:
            fn()
        except Exception as e:
            log(f"extra error {e}")
    if not premium and goto_settings():
        swipe_down(4)
        n = find_scroll(["premium_lifetime"], 2)
        if n:
            tapn(n, "premium row"); time.sleep(4); system_dialogs(2, "premium"); shot("premium-row-tapped")
            if PKG not in focus():
                back("premium")
    for i in range(4):
        ensure_app()
        if find(dump(), st("common_search"), exact=True):
            break
        back("to home")


def wizard_again():
    """VPN already granted, useRootMode=false (as the Behavior VPN option leaves it): shield -> sheet -> Use VPN."""
    ds_set({"useRootMode": False, "isFirstTimeRunning": False})
    launch(); time.sleep(2 + SETTLE[0])
    nodes = dump(); tb = top_buttons(nodes)
    if not tb:
        return
    tapn(tb[0], "shield (wizard again)"); time.sleep(SETTLE[0] + 1)
    nodes = dump(); n = find(nodes, st("method_use_vpn"))
    if not n:
        P["wizard_again"] = "no sheet"; shot("wizard-again-no-sheet"); return
    shot("wizard-again-sheet"); tapn(n, "Use VPN (granted already)"); time.sleep(2)
    system_dialogs(4, "wizard-again")
    time.sleep(8)
    shot("wizard-again-after-10s")
    P["wizard_again"] = {"vpn_up": vpn_up(), "sheet_texts": [label(x)[:60] for x in dump() if label(x)][:15]}
    log(f"WIZARD AGAIN {P['wizard_again']}")


def tour_premium():
    try:
        wizard_again()
    except Exception as e:
        log(f"wizard_again error {e}")
    ch = {"premiumUnlocked": True, "logs": True, "useRootMode": None}
    if P["cfg"].get("static_dark"):
        ch.update({"automaticTheme": False, "darkTheme": True, "dynamicTheme": False})
    ds_set(ch)
    for i in range(3):
        adb("ping -c 2 -W 2 1.1.1.1 >/dev/null 2>&1; ping -c 1 -W 2 example.com >/dev/null 2>&1", 30)
    launch(); time.sleep(2 + SETTLE[0])
    system_dialogs(3, "premium-launch")
    if not vpn_up():
        nodes = dump(); tb = top_buttons(nodes)
        if tb:
            tapn(tb[0], "shield (premium relaunch)"); time.sleep(3); system_dialogs(4, "premium-start")
    for i in range(2):
        adb("ping -c 2 -W 2 1.1.1.1 >/dev/null 2>&1; ping -c 1 -W 2 example.com >/dev/null 2>&1", 30)
    nodes = shot("p-home")
    # block the first app on Wi-Fi and mobile (shows the blocked icon colours)
    rows = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] > ry(0.15)
            and (n["b"][2] - n["b"][0]) > rw() * 0.6 and (n["b"][3] - n["b"][1]) < rh() * 0.2]
    rows.sort(key=lambda n: n["b"][1])
    if rows:
        r = rows[0]["b"]
        tg = [n for n in nodes if n.get("clickable") == "true" and n is not rows[0] and n["b"][1] >= r[1] - 2 and n["b"][3] <= r[3] + 2
              and n["b"][0] >= r[0] - 2 and n["b"][2] <= r[2] + 2]
        for i, t in enumerate(tg[:2]):
            tapn(t, "row toggle"); time.sleep(1.5)
            if i == 0:
                shot("p-home-one-network-blocked")
        nodes = shot("p-home-first-app-blocked")
    tb = top_buttons(nodes)
    if len(tb) >= 2:
        tapn(tb[-1], "menu button"); time.sleep(SETTLE[0] + 0.5)
        nodes = shot("p-menu-sheet")
        n = find(nodes, st("common_logs"), exact=True)
        if n:
            tapn(n, "logs"); time.sleep(SETTLE[0] + 1)
            nodes = pages("p-logs", 3)
            rows = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] > ry(0.15)
                    and (n["b"][2] - n["b"][0]) > rw() * 0.6]
            rows.sort(key=lambda n: n["b"][1])
            for k in ("logs_stats", "logs_packets"):
                t = find(dump(), st(k), exact=True)
                if t:
                    tapn(t, k); time.sleep(SETTLE[0] + 0.5); pages("p-" + k.replace("_", "-"), 2)
            t = find(dump(), st("logs_dns"), exact=True) if "logs_dns" in S else None
            if t:
                tapn(t, "dns tab"); time.sleep(SETTLE[0])
            nodes = dump()
            rows = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] > ry(0.15)
                    and (n["b"][2] - n["b"][0]) > rw() * 0.6]
            rows.sort(key=lambda n: n["b"][1])
            if rows:
                tapn(rows[0], "first log row"); time.sleep(SETTLE[0] + 0.5); pages("p-log-detail", 2); back("log detail")
            back("logs")
        else:
            P["missing"].append("menu logs"); back("menu")
        ensure_app()
        nodes = dump(); tb = top_buttons(nodes)
        tapn(tb[-1], "menu button"); time.sleep(SETTLE[0] + 0.5)
        nodes = dump(); n = find(nodes, st("common_settings"), exact=True)
        if n:
            tapn(n, "settings"); time.sleep(SETTLE[0] + 0.5)
            settings_tour(premium=True)
        else:
            back("menu")


def logcat_pass(tag):
    p = os.path.join(P["dir"], "logcat-crash.txt")
    adbx(["logcat", "-d", "-v", "time", "-b", "crash"], 60, p)
    ev = adbx(["logcat", "-d", "-v", "time", "-b", "events", "-e", "am_anr|am_crash|am_proc_died.*athena"], 60)
    main = adbx(["logcat", "-d", "-v", "time", "-b", "main,system", "-e", "FATAL|ANR in|AndroidRuntime|com.kin.athena.*(Exception|Error)"], 60)
    open(os.path.join(P["dir"], "logcat-events.txt"), "w").write(ev + "\n\n" + main[-20000:] + "\n")
    crash = open(p, errors="replace").read() if os.path.exists(p) else ""
    P["crash_lines"] = [l for l in crash.splitlines() if "com.kin.athena" in l or "FATAL" in l][:40]
    P["anr"] = [l for l in ev.splitlines() if "am_anr" in l][:10]
    P["app_crash"] = [l for l in ev.splitlines() if "am_crash" in l][:10]
    adb("logcat -c -b all")


def run_pass(cfg):
    global P
    P = {"name": cfg["name"], "cfg": cfg, "shots": [], "missing": [], "events": [], "premium": False}
    P["dir"] = os.path.join(OUT, cfg["name"])
    os.makedirs(P["dir"], exist_ok=True)
    INFO["passes"].append(P)
    loc = cfg.get("locale") or cfg.get("sysloc") or "en"
    LOC[:] = [{"de-DE": "de", "es-ES": "es", "fr-FR": "fr", "zh-CN": "zh-CN", "pt-BR": "pt-BR", "en-XA": "en-XA"}.get(loc, loc.split("-")[0])]
    log(f"===== PASS {cfg['name']} {cfg} loc={LOC}")
    want = "pseudo" if cfg.get("pseudo") else "plain"
    if want != APK_NOW[0]:
        o = adbx(["install", "-r", A.pseudo_apk if want == "pseudo" else A.apk], 240)
        log(f"install {want}: {o[-160:]}"); APK_NOW[0] = want
    P["apk"] = want
    adb("logcat -c -b all")
    adb(f"am force-stop {PKG}; pm clear {PKG}", 60)
    # forget the VPN consent and the notification grant of the previous pass, so the first-run sheet shows again
    P["appops_reset"] = adb(f"appops set {PKG} ACTIVATE_VPN default; pm revoke {PKG} android.permission.POST_NOTIFICATIONS 2>&1; "
                            f"pm clear-permission-flags {PKG} android.permission.POST_NOTIFICATIONS user-set user-fixed 2>&1")
    reset_device()
    P["device"] = apply(cfg)
    if cfg.get("locale"):
        if API >= 33:
            P["locale_set"] = adb(f"cmd locale set-app-locales {PKG} --locales {cfg['locale']}") or "ok"
            P["locale_get"] = adb(f"cmd locale get-app-locales {PKG}")
        else:
            P["locale_set"] = "unsupported below API 33"
    try:
        tour_free()
    except Exception as e:
        import traceback
        P["error_free"] = traceback.format_exc()[-1500:]; log("ERROR " + P["error_free"])
    P["premium"] = True
    try:
        tour_premium()
    except Exception as e:
        import traceback
        P["error_premium"] = traceback.format_exc()[-1500:]; log("ERROR " + P["error_premium"])
    logcat_pass(cfg["name"])
    adb(f"am force-stop {PKG}")
    save("running")


APK_NOW = ["plain"]


def main():
    log(f"api={API} job={A.job} pseudo_strings={PSEUDO_N}")
    adb("mkdir -p " + D)
    o = adbx(["install", "-r", A.apk], 240)
    log(f"install: {o[-200:]}")
    for pa in [x for x in A.probes.split(",") if x]:
        log(f"probe {pa}: {adbx(['install', '-r', pa], 120)[-80:]}")
    INFO["install"] = o[-200:]
    INFO["device"] = {"model": adb("getprop ro.product.model"), "release": adb("getprop ro.build.version.release"),
                      "wm_size": adb("wm size"), "wm_density": adb("wm density")}
    INFO["device"]["nav_mode"] = adb("settings get secure navigation_mode")
    for cfg in PASSES:
        try:
            run_pass(cfg)
        except Exception:
            import traceback
            log("PASS ERROR " + traceback.format_exc()[-1500:])
    reset_device()
    adb(f"am force-stop {PKG}")
    save("ok")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        INFO["error"] = traceback.format_exc()[-3000:]
        log("FATAL " + INFO["error"])
        try:
            reset_device()
        except Exception:
            pass
        save("error")

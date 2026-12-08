#!/usr/bin/env python3
"""ytadb.py: ads in the official YouTube app (logged out) under changes an adb shell (= Shizuku) can make.

One job = one emulator, one experiment. Videos are opened with a VIEW intent; while each plays, the script samples the
screen (uiautomator dump, dumpsys activity top, media session, screenshot) and marks the sample as an ad if YouTube's ad
UI is visible. Every command runs as the shell uid; root is used only to read facts (never to change anything).

  python3 -I scripts/ytadb.py --exp base --videos data/ytadb/videos.txt --watch 45 --out out/x
"""
import argparse, json, os, re, shlex, subprocess, sys, time

YT = "com.google.android.youtube"
ap = argparse.ArgumentParser()
ap.add_argument("--exp", required=True)
ap.add_argument("--videos", required=True)
ap.add_argument("--watch", type=int, default=45)
ap.add_argument("--n", type=int, default=10)
ap.add_argument("--fs", type=int, default=1, help="force-stop YouTube before every video (fresh process, fresh /player)")
ap.add_argument("--apk", default="")
ap.add_argument("--out", required=True)
A = ap.parse_args()
OUT = A.out
for d in ("shots", "ui", "top"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
RES = {"exp": A.exp, "videos": [], "setup": [], "notes": []}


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
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to,
                                      stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def sh_setup(cmd):
    """a change made as the shell uid, recorded with its output"""
    o = adb(cmd, 90)
    log(f"SETUP $ {cmd}\n{o[:3000]}")
    RES["setup"].append({"cmd": cmd, "out": o[:3000]})
    return o


def save(name, text):
    open(os.path.join(OUT, name), "w").write(text + "\n")


SHOT = [0]


def shot(tag):
    SHOT[0] += 1
    p = os.path.join(OUT, "shots", f"{SHOT[0]:04d}-{tag}.png")
    adbx(["exec-out", "screencap", "-p"], 30, p)
    return p


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UI_I = [0]


def uidump(tag):
    UI_I[0] += 1
    t0 = time.time()
    r = adb("uiautomator dump /sdcard/ui.xml 2>&1; echo; cat /sdcard/ui.xml; rm -f /sdcard/ui.xml", 25)
    dt = time.time() - t0
    open(os.path.join(OUT, "ui", f"{UI_I[0]:04d}-{tag}.xml"), "w").write(r + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", r):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes, dt, ("could not get idle" in r or "ERROR" in r[:200])


AD_TXT = re.compile(r"^(skip|skip ad|skip ads|sponsored|ad|ad ·.*|.*\bsponsored\b.*|visit advertiser|"
                    r"my ad center|why this ad.*|ad \d+ of \d+.*|.*\bad \d+ of \d+.*|video will play after ad.*)$", re.I)
AD_ID = re.compile(r"(?:^|/)(ad_progress_text|skip_ad_button|modern_skip_ad_text|skip_ad_text|ad_countdown|"
                   r"ad_badge|player_learn_more_button|ad_cta_button)$", re.I)


def ad_nodes(nodes):
    hits = []
    for n in nodes:
        t = (n.get("text", "") + "").strip()
        d = (n.get("content-desc", "") + "").strip()
        rid = n.get("resource-id", "")
        if (t and AD_TXT.match(t)) or (d and AD_TXT.match(d)) or AD_ID.search(rid):
            hits.append({"t": t[:60], "d": d[:60], "id": rid.split("/")[-1], "b": n.get("b")})
    return hits


TOP_ID = re.compile(r"app:id/((?:\w+_)?(?:skip|ads?|sponsored|instream|adchoices)(?:_\w+)?)\b", re.I)
# ids that are on screen only while an ad plays (seen with a "Sponsored" ad on 21.47.484); containers are not
STRONG = re.compile(r"^(ad_progress_text|skip_ad_button|modern_skip_ad_text|skip_ad_text|ad_countdown|ad_badge|"
                    r"player_learn_more_button|ad_cta_button|skip_ad.*|.*skip_ad.*)$")


def top_ids():
    """visible view ids that look ad related in dumpsys activity top (works while video plays, no idle wait)"""
    o = adb("dumpsys activity top 2>/dev/null | grep -E 'app:id/' ", 30)
    vis = set()
    for l in o.splitlines():
        m = TOP_ID.search(l)
        if not m:
            continue
        # View flags: the first char after '{hash ' is V (visible) / I / G
        f = re.search(r"\{[0-9a-f]+ ([VIG.])\S* \S+ (-?\d+),(-?\d+)-(-?\d+),(-?\d+)", l)
        if f and f.group(1) == "V" and int(f.group(4)) > int(f.group(2)) and int(f.group(5)) > int(f.group(3)):
            vis.add(m.group(1))
    strong = sorted(v for v in vis if STRONG.match(v))
    return sorted(vis), strong


def media():
    o = adb("dumpsys media_session 2>/dev/null", 30)
    st = re.findall(r"state=PlaybackState \{state=(\w+)\((\d+)\), position=(\d+)", o)
    meta = re.findall(r"metadata: size=\d+, description=([^\n]*)", o)
    return {"state": st[:3], "meta": [m[:120] for m in meta[:3]]}


def start_video(vid, extra=""):
    url = f"https://www.youtube.com/watch?v={vid}{extra}"
    return adb(f"am start -W -a android.intent.action.VIEW -d {shlex.quote(url)} {YT}", 60)


def tap_node(n, why):
    f = focus()
    if YT not in f:
        log(f"REFUSE tap {why}: focus={f}")
        return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2}")
    return True


FIRST_RUN = ["no thanks", "not now", "dismiss", "skip", "got it", "ok", "accept all", "reject all", "close",
             "continue", "allow", "don't allow", "no, thanks"]


def anr_wait(nodes):
    """the emulator's 'X isn't responding' dialog: tap Wait (system dialog, focus checked)"""
    if not any("isn't responding" in n.get("text", "") for n in nodes):
        return False
    f = focus()
    for n in nodes:
        if n.get("text", "").strip().lower() == "wait" and n.get("package") == "android":
            x1, y1, x2, y2 = n["b"]
            adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
            log(f"TAP ANR Wait ({f})")
            return True
    log(f"ANR dialog, no tap: {f}")
    return False


def clear_dialogs():
    """first-run screens of YouTube and permission dialogs (only taps when the focused window is YouTube or a
    permission dialog)"""
    for _ in range(4):
        nodes, _, _ = uidump("dlg")
        if anr_wait(nodes):
            time.sleep(2); continue
        f = focus()
        hit = None
        for want in FIRST_RUN:
            for n in nodes:
                if n.get("clickable") == "true" or n.get("class", "").endswith("Button"):
                    if n.get("text", "").strip().lower() == want or n.get("content-desc", "").strip().lower() == want:
                        hit = n; break
            if hit:
                break
        if not hit:
            return
        if YT in f or "permissioncontroller" in f or "PermissionController" in f:
            x1, y1, x2, y2 = hit["b"]
            adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
            log(f"TAP dialog '{hit.get('text') or hit.get('content-desc')}' ({f})")
            time.sleep(2)
        else:
            log(f"REFUSE dialog tap: focus={f}")
            return


# ---------------------------------------------------------------- experiments
# Each experiment: setup() once after YouTube is installed; before(vid) before each video; on_ad(vid, hits, nodes)
# while an ad is visible (returns an action label or None).
EXP = {}


def exp(name):
    def d(f):
        EXP[name] = f()
        return f
    return d


class Base:
    desc = "nothing changed"
    def setup(self): pass
    def before(self, vid): pass
    def on_ad(self, vid, hits, nodes, k): return None
    def on_clear(self): return None


@exp("base")
class _(Base):
    pass


@exp("pmclear")
class _(Base):
    desc = "pm clear YouTube (data + cache) before every video"
    def before(self, vid):
        log("pm clear: " + adb(f"am force-stop {YT}; pm clear {YT}; pm grant {YT} android.permission.POST_NOTIFICATIONS", 60))


@exp("cacheclear")
class _(Base):
    desc = "pm clear --cache-only YouTube (cache only, data kept) before every video"
    def before(self, vid):
        log("cache clear: " + adb(f"am force-stop {YT}; pm clear --cache-only {YT}", 60))


@exp("freshonce")
class _(Base):
    desc = "pm clear YouTube once, before the first video only"
    n = 0
    def before(self, vid):
        if self.n == 0:
            log("pm clear once: " + adb(f"am force-stop {YT}; pm clear {YT}; pm grant {YT} android.permission.POST_NOTIFICATIONS", 60))
        self.n += 1


@exp("trimcache")
class _(Base):
    desc = "pm trim-caches (all app caches) + force-stop before every video"
    def before(self, vid):
        log("trim: " + adb(f"am force-stop {YT}; pm trim-caches 999G", 60))


@exp("comp")
class _(Base):
    desc = "pm disable / disable-user of YouTube's ad-related components (as shell)"
    def setup(self):
        d = adb(f"pm dump {YT} 2>/dev/null", 60)
        save("pm-dump.txt", d)
        comps = sorted(set(re.findall(rf"{re.escape(YT)}/([\w.$]+)", d)))
        save("components.txt", "\n".join(comps))
        # the manifest of 21.47.484 has no ad component; the closest are Firebase measurement (analytics)
        ad = ["com.google.android.gms.measurement.AppMeasurementReceiver",
              "com.google.android.gms.measurement.AppMeasurementService",
              "com.google.android.gms.measurement.AppMeasurementJobService"]
        RES["notes"].append({"ad_components": ad})
        for c in ad[:40]:
            sh_setup(f"pm disable-user --user 0 {YT}/{c}")
            sh_setup(f"pm disable {YT}/{c}")
        sh_setup(f"pm dump {YT} | grep -A40 -i 'disabledComponents' | head -60")
        # the same for a Google Play services component (ad id service)
        sh_setup("pm disable com.google.android.gms/com.google.android.gms.ads.identifier.service.AdvertisingIdService")
        sh_setup("pm disable-user --user 0 com.google.android.gms/com.google.android.gms.ads.identifier.service.AdvertisingIdService")


@exp("appops")
class _(Base):
    desc = "app ops and permissions of YouTube denied (ad id, notifications, background, sensors) + ad id reset"
    def setup(self):
        for op in ["RUN_IN_BACKGROUND", "RUN_ANY_IN_BACKGROUND", "POST_NOTIFICATION", "READ_DEVICE_IDENTIFIERS",
                   "GET_USAGE_STATS", "COARSE_LOCATION", "FINE_LOCATION", "READ_CLIPBOARD", "WIFI_SCAN",
                   "READ_PHONE_STATE", "ACCESS_RESTRICTED_SETTINGS", "SYSTEM_ALERT_WINDOW", "WAKE_LOCK"]:
            sh_setup(f"appops set {YT} {op} ignore")
        for p in ["com.google.android.gms.permission.AD_ID", "android.permission.ACCESS_ADSERVICES_AD_ID",
                  "android.permission.ACCESS_ADSERVICES_ATTRIBUTION", "android.permission.ACCESS_ADSERVICES_TOPICS",
                  "android.permission.POST_NOTIFICATIONS", "android.permission.ACCESS_FINE_LOCATION",
                  "android.permission.ACCESS_COARSE_LOCATION", "android.permission.READ_PHONE_STATE"]:
            sh_setup(f"pm revoke {YT} {p}")
        sh_setup(f"dumpsys package {YT} | grep -E 'AD_ID|ADSERVICES' ")
        sh_setup("device_config put adservices global_kill_switch true; device_config put adservices "
                 "topics_kill_switch true; device_config put adservices measurement_kill_switch true; "
                 "device_config put adservices fledge_select_ads_kill_switch true; device_config list adservices | head -20")


@exp("locale")
class _(Base):
    desc = "per-app language of YouTube set to another locale (cmd locale set-app-locales)"
    def setup(self):
        sh_setup(f"cmd locale set-app-locales {YT} --user 0 --locales is-IS")
        sh_setup(f"cmd locale get-app-locales {YT} --user 0")


@exp("datasaver")
class _(Base):
    desc = "Data Saver on, Wi-Fi marked metered, YouTube background data restricted, app standby bucket restricted"
    def setup(self):
        sh_setup("cmd netpolicy set restrict-background true")
        uid = re.search(r"uid:(\d+)", adb(f"pm list packages -U {YT}"))
        if uid:
            sh_setup(f"cmd netpolicy add restrict-background-blacklist {uid.group(1)}")
        sh_setup('cmd netpolicy set metered-network "AndroidWifi" true')
        sh_setup(f"am set-standby-bucket {YT} restricted")
        sh_setup("cmd netpolicy get restrict-background; cmd netpolicy list restrict-background-blacklist")


@exp("webview")
class _(Base):
    desc = "WebView provider disabled for everyone (pm disable-user of the WebView package)"
    def setup(self):
        sh_setup("cmd webviewupdate list-webview-packages 2>&1; dumpsys webviewupdate | head -20")
        for p in ["com.google.android.webview", "com.android.webview"]:
            sh_setup(f"pm disable-user --user 0 {p}")
        sh_setup("dumpsys webviewupdate | head -20")


@exp("gms_ads")
class _(Base):
    desc = "Google Play services ad-related components disabled (as shell) and the ad id deleted where possible"
    def setup(self):
        d = adb("pm dump com.google.android.gms 2>/dev/null | grep -oE 'com.google.android.gms/[A-Za-z0-9_.$]+' | sort -u", 90)
        save("gms-components.txt", d)
        ad = [c for c in d.splitlines() if re.search(r"(?i)\.ads?\.|adid|advertis|AdRequest|adservice", c)]
        for c in ad[:30]:
            sh_setup(f"pm disable {c}")


@exp("reopen")
class _(Base):
    desc = "when an ad shows, open the same video again (am start VIEW, like a Shizuku app would)"
    def on_ad(self, vid, hits, nodes, k):
        if k > 2:
            return None
        start_video(vid)
        return "reopen"


@exp("restart")
class _(Base):
    desc = "when an ad shows, force-stop YouTube and open the same video again"
    def on_ad(self, vid, hits, nodes, k):
        if k > 2:
            return None
        adb(f"am force-stop {YT}")
        time.sleep(1)
        start_video(vid)
        return "restart"


@exp("skip")
class _(Base):
    desc = "when a Skip button shows, tap it (what an accessibility service could do)"
    def on_ad(self, vid, hits, nodes, k):
        for n in nodes:
            t = (n.get("text", "") + " " + n.get("content-desc", "")).strip().lower()
            if re.match(r"^skip( ad| ads)?$", t) or "skip_ad" in n.get("resource-id", ""):
                if tap_node(n, "skip"):
                    return "skip"
        return None


@exp("mediakeys")
class _(Base):
    desc = "when an ad shows, send media keys (fast-forward, then next) through cmd media_session dispatch"
    def on_ad(self, vid, hits, nodes, k):
        key = "fast-forward" if k < 3 else "next"
        return f"key {key}: " + adb(f"cmd media_session dispatch {key}", 20)[:100]


@exp("mute")
class _(Base):
    desc = "while an ad shows, appops PLAY_AUDIO ignore for YouTube (muted); allowed again when the ad is gone"
    muted = False
    def on_ad(self, vid, hits, nodes, k):
        if not self.muted:
            adb(f"appops set {YT} PLAY_AUDIO ignore"); self.muted = True
            return "mute: " + adb("dumpsys audio | grep -iE 'muted|PLAY_AUDIO' | grep -v '^$' | tail -4", 20)[:300]
        return None
    def on_clear(self):
        if self.muted:
            adb(f"appops set {YT} PLAY_AUDIO allow"); self.muted = False
            return "unmute"
        return None


class NetCut(Base):
    """Athena's Shizuku firewall (OEM_DENY_3 chain, one deny bit per uid) switched on for YouTube while an ad is on screen"""
    hold = 30.0     # max seconds of cut per ad
    t_cut = None
    def setup(self):
        sh_setup("cmd connectivity set-chain3-enabled true; cmd connectivity get-chain3-enabled")
    def cut(self, on):
        st = "false" if on else "true"
        o = adb(f"cmd connectivity set-package-networking-enabled {st} {YT}; cmd connectivity get-package-networking-enabled {YT}", 20)
        self.t_cut = time.time() if on else None
        return ("CUT " if on else "RESTORE ") + o[-80:]
    def before(self, vid):
        if self.t_cut:
            log(self.cut(False))
    def on_ad(self, vid, hits, nodes, k):
        if self.t_cut is None:
            return self.cut(True)
        if time.time() - self.t_cut > self.hold:
            return self.cut(False)
        return None
    def on_clear(self):
        if self.t_cut is not None:
            return self.cut(False)
        return None


@exp("netcut")
class _(NetCut):
    desc = "while an ad is on screen, YouTube's uid denied on every network (cmd connectivity chain3, Athena's Shizuku firewall); restored when the ad is gone or after 30 s"


@exp("netcut5")
class _(NetCut):
    desc = "when an ad appears, YouTube's uid denied for 5 s (cmd connectivity chain3), then restored"
    hold = 5.0
    done = False
    def before(self, vid):
        super().before(vid); self.done = False
    def on_ad(self, vid, hits, nodes, k):
        if self.t_cut is None and not self.done:
            self.done = True
            return self.cut(True)
        if self.t_cut is not None and time.time() - self.t_cut > self.hold:
            return self.cut(False)
        return None


@exp("probe")
class _(Base):
    desc = "which videos play at all from this IP (bot check), 20 s each"


MCTL = "app_process -Djava.class.path=/data/local/tmp/mctl.dex /system/bin MCtl " + YT


class Seek(Base):
    """MediaController transport controls on YouTube's session while an ad shows (shell has MEDIA_CONTENT_CONTROL)"""
    cmd = "seek 1000"
    def setup(self):
        log("push mctl: " + adbx(["push", "scripts/mctl/mctl.dex", "/data/local/tmp/mctl.dex"], 60))
        sh_setup(MCTL + " state")
    def on_ad(self, vid, hits, nodes, k):
        if k > 3:
            return None
        return f"mctl {self.cmd}: " + adb(f"{MCTL} {self.cmd}", 30).replace("\n", " | ")[-300:]


@exp("seek")
class _(Seek):
    desc = "while an ad shows, MediaController.seekTo(1 s) on YouTube's media session (shell = Shizuku)"


@exp("seekfwd")
class _(Seek):
    desc = "while an ad shows, MediaController.seekTo(position + 30 s) on YouTube's media session"
    cmd = "skip"


@exp("info")
class _(Base):
    desc = "facts only: package, signer, components, media session and accessibility of the ad UI"


# ---------------------------------------------------------------- main
def wait_boot(to=600):
    t0 = time.time()
    adbx(["wait-for-device"], to)
    while time.time() - t0 < to:
        if adb("getprop sys.boot_completed", 10).strip() == "1":
            time.sleep(8)
            return True
        time.sleep(4)
    return False


def remove_system_youtube():
    """Test-bench setup only (root, emulator started with -writable-system): the image's preinstalled YouTube is signed
    with another key, so the official APK cannot update it. Delete it from /product and reboot. Users' phones run the
    Play-updated official YouTube, so this step has no counterpart in the method being tested."""
    log("adb root: " + adbx(["root"], 60))
    time.sleep(4); adbx(["wait-for-device"], 120)
    r = adbx(["remount"], 120)
    log("remount: " + r[-300:])
    if "reboot" in r.lower():
        adbx(["reboot"], 60); wait_boot()
        log("adb root: " + adbx(["root"], 60)); time.sleep(4); adbx(["wait-for-device"], 120)
        log("remount 2: " + adbx(["remount"], 120)[-300:])
    log("rm: " + adb("rm -rf /product/app/YouTube /system/product/app/YouTube; ls /product/app | head -50", 60))
    adbx(["reboot"], 60)
    ok = wait_boot()
    adbx(["unroot"], 60); time.sleep(4); adbx(["wait-for-device"], 120); wait_boot(120)
    log(f"rebooted={ok} id={adb('id')} youtube path after removal: {adb(f'pm path {YT}')!r}")


def install_youtube():
    p = adb(f"pm path {YT}")
    v = adb(f"dumpsys package {YT} | grep -E 'versionName|versionCode|codePath' | head -4")
    log(f"preinstalled: {p} {v}")
    RES["preinstalled"] = {"path": p, "ver": v}
    if A.apk and os.path.isdir(A.apk) and os.listdir(A.apk):
        if p:
            remove_system_youtube()
        apks = sorted(os.path.join(A.apk, f) for f in os.listdir(A.apk) if f.endswith(".apk"))
        o = adbx(["install", "-r", "-g"] + apks, 600)
        log(f"install {apks}: {o[-300:]}")
        RES["install"] = o[-300:]
    v = adb(f"dumpsys package {YT} | grep -E 'versionName|versionCode|codePath' | head -4")
    RES["youtube"] = v
    log(f"youtube: {v}")
    if A.apk and "21." not in v:
        RES["status"] = "official YouTube not installed"
        json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
        sys.exit(0)
    # no notification prompt
    adb(f"pm revoke {YT} android.permission.POST_NOTIFICATIONS; appops set {YT} POST_NOTIFICATION ignore")


def main():
    E = EXP[A.exp]
    RES["desc"] = E.desc
    log(f"exp {A.exp}: {E.desc}")
    RES["device"] = adb("getprop ro.build.fingerprint") + " sdk " + adb("getprop ro.build.version.sdk")
    adb("settings put global stay_on_while_plugged_in 7; svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
    adb("settings put system screen_off_timeout 1800000")
    install_youtube()
    if not adb(f"pm path {YT}"):
        RES["status"] = "no youtube"
        json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
        return
    save("gms.txt", adb("dumpsys package com.google.android.gms | grep -E 'versionName|versionCode' | head -4"))
    E.setup()
    vids = [l.split()[0] for l in open(A.videos) if l.strip() and not l.startswith("#")][:A.n]
    # warm up: open YouTube once and clear first-run screens
    log("launch: " + adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30)[-120:])
    time.sleep(12)
    clear_dialogs()
    shot("home")
    uidump("home")
    for i, vid in enumerate(vids):
        if A.fs:
            adb(f"am force-stop {YT}")
            time.sleep(1)
        E.before(vid)
        log(f"VIDEO {i} {vid}: " + start_video(vid)[-200:])
        t0 = time.time()
        samples, k = [], 0
        while time.time() - t0 < A.watch:
            ts = round(time.time() - t0, 1)
            f = focus()
            obscured = YT not in f
            if obscured:
                # a dialog over YouTube (permission prompt after pm clear, ANR): the ad would be hidden from
                # dumpsys activity top; clear it first (round 1 pmclear was wrong because of this)
                log(f"OBSCURED {f}")
                clear_dialogs()
            t1 = time.time()
            tids, strong = top_ids()
            dtop = time.time() - t1
            md = media()
            ad = bool(strong)
            nodes, dt, idle_err, hits, bot = [], 0.0, False, [], False
            # uiautomator only when needed (it waits for idle and takes 2-8 s while video plays)
            if ad or len(samples) % 4 == 0 or not md["state"] or md["state"][0][0] != "PLAYING":
                nodes, dt, idle_err = uidump(f"v{i}")
                if anr_wait(nodes):
                    RES.setdefault("anr", 0); RES["anr"] += 1
                bot = any("not a bot" in n.get("text", "") for n in nodes)
                if bot:
                    RES.setdefault("bot_samples", 0); RES["bot_samples"] += 1
                    for n in nodes:
                        if n.get("text", "").strip().lower() == "cancel" and n.get("package") == YT:
                            tap_node(n, "bot dialog Cancel"); break
                hits = ad_nodes(nodes)
                ad = ad or bool([h for h in hits if h["t"] or h["id"]])
            p = shot(f"v{i}-{int(ts):03d}") if (ad or len(samples) % 3 == 0) else ""
            act = None
            if ad:
                act = E.on_ad(vid, hits, nodes, k)
                k += 1
            else:
                act = E.on_clear()
            s = {"t": ts, "ad": ad, "ui": hits[:6], "top": strong, "top_all": [x for x in tids if x not in strong][:6],
                 "top_s": round(dtop, 1), "dump_s": round(dt, 1), "idle_err": idle_err,
                 "n_nodes": len(nodes), "bot": bot, "obscured": obscured, "media": md, "act": act, "shot": os.path.basename(p)}
            samples.append(s)
            log(f"  {vid} t={ts} ad={ad} ui={[h['t'] or h['d'] or h['id'] for h in hits][:4]} top={strong[:4]} "
                f"top_s={dtop:.1f} dump={dt:.1f}s media={md['state'][:1]} act={act}")
            if A.exp == "info" and len(samples) in (2, 6, 12):
                tag = f"{i}-{len(samples)}-{'ad' if ad else 'noad'}"
                open(os.path.join(OUT, "top", f"top-{tag}.txt"), "w").write(adb("dumpsys activity top", 60) + "\n")
                open(os.path.join(OUT, "top", f"media-{tag}.txt"), "w").write(adb("dumpsys media_session", 60) + "\n")
                open(os.path.join(OUT, "top", f"audio-{tag}.txt"), "w").write(adb("dumpsys audio", 60) + "\n")
            time.sleep(max(0.0, 1.5 - (time.time() - t0 - ts)))
        # did the content play? the media session position at the end, and an error text on screen
        nodes, _, _ = uidump(f"v{i}-end")
        errs = [n.get("text") for n in nodes if re.search(r"(?i)(something went wrong|error|try again|"
                                                          r"no connection|offline|playback|sign in to confirm)",
                                                          n.get("text", ""))]
        ads = [s for s in samples if s["ad"]]
        playing = [s for s in samples if s["media"]["state"] and s["media"]["state"][0][0] == "PLAYING"]
        content = [s for s in playing if not s["ad"]]
        v = {"vid": vid, "ad_samples": len(ads), "samples": len(samples), "first_ad_t": ads[0]["t"] if ads else None,
             "last_ad_t": ads[-1]["t"] if ads else None,
             "playing_samples": len(playing), "content_samples": len(content),
             "first_content_t": content[0]["t"] if content else None, "errors": errs[:4], "end_media": media(),
             "actions": [s["act"] for s in samples if s["act"]], "detail": samples}
        RES["videos"].append(v)
        log(f"VIDEO {i} {vid} done: ad_samples={len(ads)}/{len(samples)} errors={errs[:2]}")
        adb("input keyevent KEYCODE_BACK")
        time.sleep(1)
    RES["status"] = "ok"
    RES["ads_videos"] = sum(1 for v in RES["videos"] if v["ad_samples"])
    RES["n_videos"] = len(RES["videos"])
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 120, os.path.join(OUT, "logcat.txt"))
    json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"DONE ads in {RES['ads_videos']}/{RES['n_videos']} videos")


try:
    main()
except Exception as e:
    import traceback
    RES["status"] = "crash " + repr(e)
    log(traceback.format_exc())
    json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)

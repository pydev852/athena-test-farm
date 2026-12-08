#!/usr/bin/env python3
"""skmrun.py: independent re-test of the "skip + mute" Shizuku helper against ads in the official YouTube app.

One job runs a list of trials. Every trial gets a fresh emulator (cold boot with -wipe-data), the official YouTube
APK, a warm-up launch, then ONE open of dQw4w9WgXcQ (the only video that plays from runner IPs). Arms:
  off  no helper; a passive viewer who never taps Skip
  on   helper.sh (shell uid, like a Shizuku user service) polls once a second, mutes, taps Skip, unmutes;
       afterwards a CPU-cost phase (helper on/off, YouTube in front and in the background)
  rob  helper in "mute" mode (no taps, so the ad stays on screen); restore checks mid-ad: user presses Home,
       YouTube force-stopped, helper SIGTERM, helper SIGKILL (+ reboot, + helper restart)
An observer (host, every 2 s) samples focus, the ad views (same parser), the media session and the PLAY_AUDIO app op.
Bench-only root use: the image's preinstalled YouTube (other signer) is deleted from /product so the official APK can
be installed; adb is unrooted again before YouTube is installed, so every helper step runs as the shell uid.
"""
import argparse, json, os, re, subprocess, sys, threading, time

YT = "com.google.android.youtube"
VID = "dQw4w9WgXcQ"
DEV = "/data/local/tmp/skm"
HERE = os.path.dirname(os.path.abspath(__file__))
SDK = os.environ.get("ANDROID_HOME", "/usr/local/lib/android/sdk")
EMU = os.path.join(SDK, "emulator", "emulator")
YTUID = "x"

ap = argparse.ArgumentParser()
ap.add_argument("--trials", required=True, help="comma list: off,on,rob[:order] ...")
ap.add_argument("--apk", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--window", type=int, default=150)
ap.add_argument("--job", default="j")
A = ap.parse_args()
os.makedirs(A.out, exist_ok=True)
LOGF = open(os.path.join(A.out, "job.log"), "a")
T0 = time.time()


def log(*a):
    s = f"[{time.time() - T0:7.1f}] " + " ".join(str(x) for x in a)
    print(s, flush=True)
    LOGF.write(s + "\n"); LOGF.flush()


def run(args, to=60):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=to, errors="replace")
        return (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adb(cmd, to=60):
    return run(["adb", "shell", cmd], to)


def adbx(args, to=60):
    return run(["adb"] + args, to)


def uptime_cs():
    o = adb("cat /proc/uptime", 10).split()
    try:
        return int(float(o[0]) * 100)
    except Exception:
        return -1


# ------------------------------------------------------------------ emulator
EMUP = None


def wait_boot(to=600):
    t = time.time()
    adbx(["wait-for-device"], 240 if EMUP is not None else to)
    while time.time() - t < to:
        if EMUP is not None and EMUP.poll() is not None:
            log("emulator exited"); return False
        if adb("getprop sys.boot_completed", 10).strip() == "1":
            time.sleep(6)
            return True
        time.sleep(3)
    return False


def emu_start(td):
    global EMUP
    adbx(["start-server"], 30)
    ef = open(os.path.join(td, "emulator.log"), "w")
    EMUP = subprocess.Popen([EMU, "-avd", "skm", "-no-window", "-gpu", "swiftshader_indirect", "-no-snapshot",
                             "-noaudio", "-no-boot-anim", "-accel", "on", "-writable-system", "-wipe-data"],
                            stdout=ef, stderr=subprocess.STDOUT)
    t = time.time()
    ok = wait_boot(600)
    log(f"boot ok={ok} in {time.time() - t:.0f} s")
    return ok


def emu_stop():
    global EMUP
    adbx(["emu", "kill"], 30)
    if EMUP:
        try:
            EMUP.wait(60)
        except Exception:
            EMUP.kill(); EMUP.wait(30)
    EMUP = None
    time.sleep(3)


def remove_system_youtube():
    """bench setup only (root): delete the image's preinstalled YouTube (other signer) from /product."""
    log("root:", adbx(["root"], 60)); time.sleep(3); adbx(["wait-for-device"], 60)
    r = adbx(["remount"], 180); log("remount:", r[-200:])
    if "reboot" in r.lower():
        adbx(["reboot"], 60); wait_boot()
        log("root:", adbx(["root"], 60)); time.sleep(3); adbx(["wait-for-device"], 60)
        log("remount2:", adbx(["remount"], 180)[-200:])
    log("rm:", adb("rm -rf /product/app/YouTube /system/product/app/YouTube; ls /product/app | tr '\\n' ' '", 60)[-300:])
    adbx(["reboot"], 60); wait_boot()
    log("unroot:", adbx(["unroot"], 60)); time.sleep(3); adbx(["wait-for-device"], 60); wait_boot(120)


def setup_device(td, res):
    adb("settings put global stay_on_while_plugged_in 7; svc power stayon true; settings put system screen_off_timeout 1800000;"
        " input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; settings put global window_animation_scale 0;"
        " settings put global transition_animation_scale 0; settings put global animator_duration_scale 0")
    p = adb(f"pm path {YT}")
    log("preinstalled:", p)
    if "/product/" in p or "/system/" in p:
        remove_system_youtube()
    log("id:", adb("id"))
    o = adbx(["install", "-r", "-g", os.path.join(A.apk, "yt.apk")], 600)
    log("install:", o[-200:])
    v = adb(f"dumpsys package {YT} | grep -E 'versionName|codePath' | head -3 | tr -s ' \\n' ' '")
    res["youtube"] = v
    res["fingerprint"] = adb("getprop ro.build.fingerprint")
    res["gms"] = adb("dumpsys package com.google.android.gms | grep -m1 versionName").strip()
    log("youtube:", v)
    if "21." not in v:
        return False
    adb(f"pm grant {YT} android.permission.POST_NOTIFICATIONS")
    adb(f"mkdir -p {DEV} /sdcard/skm")
    for f in ("helper.sh", "adparse.awk"):
        adbx(["push", os.path.join(HERE, f), f"{DEV}/{f}"], 30)
    adb(f"chmod 755 {DEV}/helper.sh")
    res["tools"] = adb("which awk setsid; date +%s.%N; id -u")
    global YTUID
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {YT} | grep -m1 userId="))
    YTUID = m.group(1) if m else "x"
    res["yt_uid"] = YTUID
    log("tools:", res["tools"].replace("\n", " | "))
    return True


# ------------------------------------------------------------------ UI helpers (taps gated on the focused window)
def focus():
    return adb("dumpsys window displays 2>/dev/null | grep -m1 mCurrentFocus", 15)


def uidump(name):
    p = f"/sdcard/skm/{name}.xml"
    t = time.time()
    adb(f"uiautomator dump {p}", 30)
    x = adb(f"cat {p}", 15)
    return x, time.time() - t


NODE = re.compile(r'<node [^>]*?text="([^"]*)" resource-id="([^"]*)"[^>]*?package="([^"]*)"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"')
DIALOG_WORDS = ["no thanks", "not now", "dismiss", "got it", "ok", "close", "allow", "wait", "cancel", "continue",
                "accept all", "reject all", "skip", "maybe later"]


def nodes(xml):
    return [dict(text=m[0], rid=m[1], pkg=m[2], b=tuple(int(v) for v in m[3:7])) for m in NODE.findall(xml)]


def safe_tap(x, y, why):
    f = focus()
    if not (f" {YT}/" in f or "permissioncontroller" in f or "Not Responding" in f):
        log(f"REFUSED tap ({why}): focus={f}")
        return False
    adb(f"input tap {x} {y}")
    log(f"tap {x},{y} ({why}) focus={f[-80:]}")
    return True


def clear_dialogs(tag, tries=3):
    """first-run screens, permission prompts and 'not responding' dialogs; never taps outside YouTube/system UI"""
    for i in range(tries):
        f = focus()
        if f" {YT}/" in f:
            return
        x, _ = uidump(f"dlg-{tag}-{i}")
        hit = None
        for n in nodes(x):
            if n["text"].strip().lower() in DIALOG_WORDS and n["pkg"] in (YT, "android", "com.android.permissioncontroller", "com.google.android.permissioncontroller"):
                if n["text"].strip().lower() == "skip" and n["pkg"] == YT:
                    continue
                hit = n; break
        if not hit:
            log(f"dialog {tag}: nothing to tap, focus={f[-100:]}")
            return
        b = hit["b"]
        safe_tap((b[0] + b[2]) // 2, (b[1] + b[3]) // 2, f"dialog '{hit['text']}' {hit['pkg']}")
        time.sleep(2)


def shot(td, name):
    adb(f"screencap -p /sdcard/skm/{name}.png", 20)


# ------------------------------------------------------------------ observer


class Observer(threading.Thread):
    CMD = ("read u _ </proc/uptime; echo U $u; dumpsys window displays | grep -m1 mCurrentFocus; "
           f"echo A $(dumpsys activity top | awk -f {DEV}/adparse.awk); "
           "dumpsys media_session | grep -E 'package=|state=PlaybackState|description=' | head -12; "
           f"echo O $(appops get {YT} PLAY_AUDIO)")

    def __init__(self, td, t_open_cs, arm, tag="o1"):
        super().__init__(daemon=True)
        self.td, self.t_open, self.arm, self.tag = td, t_open_cs, arm, tag
        self.samples = []
        self.stop_ev = threading.Event()
        self.pause_ev = threading.Event()
        self.shots_at = [3, 10, 20, 30, 45, 60, 90, 120, 150]
        self.first_ad = self.first_skip = False
        self.bot_checked = False

    def parse(self, o):
        s = {"t": None, "focus": "", "ad": 0, "prog": 0, "skip": 0, "c": None, "ms": None, "pos": None, "op": ""}
        lines = o.splitlines()
        inyt = False
        for ln in lines:
            if ln.startswith("U "):
                try:
                    s["t"] = (int(float(ln.split()[1]) * 100) - self.t_open) / 100
                except Exception:
                    pass
            elif "mCurrentFocus" in ln:
                s["focus"] = ln.strip().split()[-1].rstrip("}")
            elif ln.startswith("A "):
                f = ln.split()
                if len(f) >= 14:
                    s["yt"], s["prog"], s["skip"] = int(f[1]), int(f[2]), int(f[3])
                    s["ad"] = int(s["prog"] or s["skip"])
                    s["c"] = [int(f[5]), int(f[6])]; s["r"] = [int(v) for v in f[7:11]]; s["hit"] = f[12]
            elif "package=" in ln:
                inyt = YT in ln
            elif "state=PlaybackState" in ln and inyt and s["ms"] is None:
                m = re.search(r"state=(?:\w+\()?(\d+)\)?, position=(-?\d+)", ln)
                if m:
                    s["ms"], s["pos"] = int(m.group(1)), int(m.group(2))
            elif "description=" in ln and inyt and "desc" not in s:
                s["desc"] = ln.strip()[:80]
            elif ln.startswith("O "):
                s["op"] = ln[2:].strip()[:60]
        return s

    def run(self):
        while not self.stop_ev.is_set():
            if self.pause_ev.is_set():
                time.sleep(0.5); continue
            t = time.time()
            s = self.parse(adb(self.CMD, 20))
            s["host_dt"] = round(time.time() - t, 2)
            self.samples.append(s)
            ts = s["t"] if s["t"] is not None else -1
            if self.shots_at and ts >= self.shots_at[0]:
                while self.shots_at and ts >= self.shots_at[0]:
                    self.shots_at.pop(0)
                shot(self.td, f"{self.tag}-t{int(ts):03d}")
            if s["ad"] and not self.first_ad:
                self.first_ad = True
                shot(self.td, f"{self.tag}-ad-{int(ts):03d}")
            if s["skip"] and not self.first_skip:
                self.first_skip = True
                shot(self.td, f"{self.tag}-skip-{int(ts):03d}")
                if self.arm == "off":
                    # parser check: uiautomator bounds of the skip button vs the parser's (only without the helper)
                    raw = adb("dumpsys activity top", 30)
                    open(os.path.join(self.td, f"{self.tag}-top-skip.txt"), "w").write(raw)
                    x, dt = uidump(f"{self.tag}-skipcheck")
                    open(os.path.join(self.td, f"{self.tag}-ui-skip.xml"), "w").write(x)
                    sk = [n for n in nodes(x) if n["rid"].endswith(":id/skip_ad_button")]
                    s["uia_skip"] = sk[0]["b"] if sk else None
                    log(f"parser skip rect {s.get('r')} centre {s.get('c')} vs uiautomator {s['uia_skip']}")
            if ts > 25 and not self.bot_checked and s.get("ms") != 3 and not s["ad"]:
                self.bot_checked = True
                x, _ = uidump(f"{self.tag}-check-{int(ts)}")
                s["bot"] = "not a bot" in x
                if s["bot"]:
                    log("BOT WALL")
            if s["focus"] and YT not in s["focus"] and ts > 3 and self.arm != "rob":
                clear_dialogs(f"obs{int(ts)}", 1)
            time.sleep(max(0, 2.0 - (time.time() - t)))


# ------------------------------------------------------------------ helper control
def helper_start(mode, logname, per=100):
    adb(f"rm -f {DEV}/{logname}")
    adb(f"setsid nohup sh {DEV}/helper.sh {mode} {DEV}/{logname} {per} >/dev/null 2>&1 < /dev/null &", 15)
    for _ in range(20):
        m = re.search(r"START .*pid=(\d+)", adb(f"head -3 {DEV}/{logname}", 10))
        if m:
            return int(m.group(1))
        time.sleep(0.3)
    log("helper did not start")
    return None


def helper_stop(pid, sig="TERM"):
    if pid:
        adb(f"kill -{sig} {pid}")
        for _ in range(20):
            if not adb(f"[ -d /proc/{pid} ] && echo alive"):
                return True
            time.sleep(0.3)
    return False


def opmode():
    o = adb(f"appops get {YT} PLAY_AUDIO", 10)
    m = re.search(r"PLAY_AUDIO: (\w+)", o)
    return m.group(1) if m else ("default" if "No operations" in o else o[:40])


def open_video():
    t = uptime_cs()
    o = adb(f"am start -a android.intent.action.VIEW -d 'https://www.youtube.com/watch?v={VID}' {YT}", 30)
    log("open:", o[-120:].replace("\n", " "))
    return t


def warmup(td):
    log("launch:", adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30)[-80:])
    time.sleep(15)
    clear_dialogs("warm")
    shot(td, "warm")
    adb(f"am force-stop {YT}")
    time.sleep(2)


def cpu_snapshot(pids):
    """/proc/stat cpu line + utime/stime/cutime/cstime (ticks) of the given pids"""
    cmd = "head -1 /proc/stat; " + "; ".join(f"echo P{k} $(cut -d' ' -f14-17 /proc/{p}/stat 2>/dev/null)" for k, p in pids.items() if p)
    o = adb(cmd, 15)
    r = {"t": time.time()}
    for ln in o.splitlines():
        f = ln.split()
        if f and f[0] == "cpu":
            v = [int(x) for x in f[1:9]]
            r["busy"] = v[0] + v[1] + v[2] + v[5] + v[6] + v[7]; r["all"] = sum(v)
        elif f and f[0].startswith("P") and len(f) == 5:
            r[f[0][1:]] = sum(int(x) for x in f[1:])
    return r


def cpu_delta(a, b):
    # busy_core_pct: device CPU busy time in % of one core (the AVD has 3 cores)
    d = {"s": round(b["t"] - a["t"], 2), "busy_core_pct": round(300 * (b["busy"] - a["busy"]) / max(1, b["all"] - a["all"]), 2)}
    for k in b:
        if k not in ("t", "busy", "all") and k in a:
            d[k + "_ms"] = (b[k] - a[k]) * 10
    return d


def cost_phase(td, res):
    """helper off/on in 20 s segments: YouTube in front (whatever plays), then in the background (home screen)"""
    segs = []
    ss = adb("pidof system_server").split()[:1]
    time.sleep(10)
    for where, plan in (("fg", ["off", "on", "off", "on", "off", "on"]), ("bg", ["off", "on"])):
        if where == "bg":
            adb("input keyevent KEYCODE_HOME"); time.sleep(3)
        for p in plan:
            ytp = adb(f"pidof {YT}").split()[:1]
            pids = {"ss": ss[0] if ss else None, "yt": ytp[0] if ytp else None}
            hp = None
            if p == "on":
                hp = helper_start("full", f"cost-{where}-{len(segs)}.log")
                pids["h"] = hp
            a = cpu_snapshot(pids)
            time.sleep(20)
            b = cpu_snapshot(pids)
            if hp:
                helper_stop(hp)
                hl = adb(f"cat {DEV}/cost-{where}-{len(segs)}.log", 15)
                b["polls"] = hl.count(" P fg=")
                dts = [int(m) for m in re.findall(r" dt=(\d+)", hl)]
                b["poll_dt_cs"] = sorted(dts)
            d = cpu_delta(a, b)
            d.update(where=where, helper=p, focus=focus()[-60:])
            if hp:
                d["polls"] = b["polls"]; d["poll_dt_cs"] = b["poll_dt_cs"]
            segs.append(d)
            log("cost:", json.dumps(d)[:300])
    res["cost"] = segs


# ------------------------------------------------------------------ arms
def collect(td, extra_logs=()):
    open(os.path.join(td, "audio.txt"), "w").write(adb("dumpsys audio", 60))
    open(os.path.join(td, "media_session.txt"), "w").write(adb("dumpsys media_session", 30))
    run(["adb", "pull", "/sdcard/skm", os.path.join(td, "dev")], 120)
    run(["adb", "pull", DEV, os.path.join(td, "devtmp")], 60)
    lc = run(["adb", "logcat", "-d", "-v", "epoch", "-b", "main,system,crash,events"], 120)
    open(os.path.join(td, "logcat.txt"), "w").write(lc)


def watch_open(td, arm, tag):
    """one open of the video, observed until content has played 20 s with no ad (or A.window s)"""
    t_open = open_video()
    ob = Observer(td, t_open, arm, tag)
    ob.start()
    t = time.time()
    while time.time() - t < A.window:
        time.sleep(2)
        # the window ends early once content has played 20 s without an ad (both arms)
        if time.time() - t > 40:
            ss = ob.samples[-10:]
            if len(ss) >= 10 and all(s.get("ms") == 3 and not s["ad"] for s in ss):
                break
    ob.pause_ev.set(); time.sleep(2.5)
    o = {"tag": tag, "t_open_cs": t_open, "main_s": round(time.time() - t, 1), "samples": ob.samples, "op_end": opmode()}
    x, _ = uidump(f"{tag}-end")
    o["bot_end"] = "not a bot" in x
    shot(td, f"{tag}-end")
    open(os.path.join(td, f"audio-{tag}.txt"), "w").write(adb("dumpsys audio", 60))
    ob.stop_ev.set()
    return o


def trial_off_on(td, xarm, res):
    """open 1: first open on the fresh emulator (primary sample). Then after pm clear of YouTube + warm-up, more opens
    (secondary samples: a new visitor again, so another ad): 1 more for off/on, 3 more for onx (on without the cost
    phase, run to collect more skippable ads)"""
    arm = "on" if xarm.startswith("on") else "off"
    hp = None
    if arm == "on":
        hp = helper_start("full", "helper.log")
        res["helper_pid"] = hp
    res["opens"] = [watch_open(td, arm, "o1")]
    for k in range(2, (4 if xarm == "onx" else 2) + 1):
        log("pm clear:", adb(f"am force-stop {YT}; pm clear {YT}; pm grant {YT} android.permission.POST_NOTIFICATIONS", 60))
        warmup(td)
        res["opens"].append(watch_open(td, arm, f"o{k}"))
    if arm == "on":
        helper_stop(hp)
        res["helper_log"] = adb(f"cat {DEV}/helper.log", 30)
        res["op_after_helper_stop"] = opmode()
        if xarm == "on":
            cost_phase(td, res)
        res["op_end"] = opmode()


def wait_log(logname, word, n_before, to):
    t = time.time()
    while time.time() - t < to:
        if count(logname, word) > n_before:
            return round(time.time() - t, 1)
        time.sleep(0.5)
    return None


def count(logname, word):
    o = adb(f"grep -c ' {word}' {DEV}/{logname}", 10).strip()
    return int(o) if o.isdigit() else 0


def wait_op(want, to):
    t = time.time()
    while time.time() - t < to:
        if opmode() == want:
            return round(time.time() - t, 2)
        time.sleep(0.25)
    return None


def trial_rob(td, order, res):
    hp = helper_start("mute", "h1.log")
    t_open = open_video()
    res["t_open_cs"] = t_open
    ob = Observer(td, t_open, "rob")
    ob.start()
    sc = {}
    cur_log, nlog = "h1.log", 1
    w = wait_log(cur_log, "MUTE", 0, 60)
    log("first mute after", w)
    res["first_mute_s"] = w
    for name in order:
        r = {"ready": False}
        sc[name] = r
        if opmode() != "ignore":
            # need an ad on screen and a muted YouTube; reopen the video and wait for the helper to mute
            n0 = count(cur_log, "MUTE")
            open_video()
            w = wait_log(cur_log, "MUTE", n0, 45)
            r["reopen_mute_s"] = w
            if w is None:
                log(f"{name}: no ad after reopen, scenario not run"); continue
        time.sleep(2)
        if opmode() != "ignore":
            log(f"{name}: ad ended before the action"); continue
        r["ready"] = True
        shot(td, f"rob-{name}-before")
        if name == "home":
            adb("input keyevent KEYCODE_HOME")
            r["unmute_s"] = wait_op("allow", 10)
            time.sleep(2)
            n0 = count(cur_log, "MUTE")
            adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30)
            r["back_remute_s"] = wait_log(cur_log, "MUTE", n0, 15)
        elif name == "ytkill":
            adb(f"am force-stop {YT}")
            r["unmute_s"] = wait_op("allow", 10)
        elif name == "hterm":
            r["exited"] = helper_stop(hp, "TERM")
            r["unmute_s"] = wait_op("allow", 5)
            nlog += 1; cur_log = f"h{nlog}.log"
            hp = helper_start("mute", cur_log)
            r["restart_remute_s"] = wait_log(cur_log, "MUTE", 0, 10)
        elif name == "hkill":
            r["exited"] = helper_stop(hp, "KILL")
            time.sleep(5)
            r["op_after_kill_5s"] = opmode()
            # YouTube keeps running without the helper: is the content after the ad silent?
            time.sleep(25)
            r["op_after_kill_30s"] = opmode()
            r["audio_after_kill"] = adb(f"dumpsys audio | grep -E 'u/pid:{YTUID}/|muted updated' | tail -12", 30)
            ob.pause_ev.set()
            adbx(["reboot"], 60)
            r["reboot_ok"] = wait_boot()
            r["op_after_reboot"] = opmode()
            r["marker_after_reboot"] = adb(f"cat {DEV}/muted.marker 2>/dev/null")
            nlog += 1; cur_log = f"h{nlog}.log"
            hp = helper_start("mute", cur_log)
            r["restore_s"] = wait_op("allow", 10)
            r["restart_log"] = adb(f"head -5 {DEV}/{cur_log}", 10)
            ob.pause_ev.clear()
        shot(td, f"rob-{name}-after")
        log(f"rob {name}: {json.dumps(r)[:400]}")
    # final check: YouTube plays with sound after all of it (open again, 25 s, then the audio player state)
    open_video(); time.sleep(25)
    res["final_op"] = opmode()
    res["final_players"] = adb(f"dumpsys audio | grep -E 'u/pid:{YTUID}/' | tail -6", 30)
    ob.pause_ev.set(); time.sleep(2.5)
    ob.stop_ev.set()
    helper_stop(hp)
    res["scenarios"] = sc
    res["samples"] = ob.samples
    res["helper_logs"] = adb(f"for f in {DEV}/h*.log; do echo == $f; cat $f; done", 30)
    res["op_end"] = opmode()


def main():
    trials = A.trials.split(",")
    for i, tr in enumerate(trials):
        arm, _, order = tr.partition(":")
        tid = f"{A.job}-{i:02d}-{arm}"
        td = os.path.join(A.out, tid)
        os.makedirs(td, exist_ok=True)
        res = {"trial": tid, "arm": arm, "job": A.job, "start": time.strftime("%H:%M:%S")}
        log(f"===== trial {tid}")
        try:
            if not emu_start(td):
                res["status"] = "no boot"
            elif not setup_device(td, res):
                res["status"] = "youtube install failed"
            else:
                adb("logcat -c")
                warmup(td)
                if arm in ("off", "on", "onx"):
                    trial_off_on(td, arm, res)
                else:
                    trial_rob(td, (order or "home-ytkill-hterm").split("-"), res)
                res["status"] = "ok"
                collect(td)
        except Exception as e:
            import traceback
            res["status"] = "error " + repr(e)
            log(traceback.format_exc())
        json.dump(res, open(os.path.join(td, "res.json"), "w"), indent=1)
        log(f"trial {tid}: {res.get('status')}")
        emu_stop()


main()

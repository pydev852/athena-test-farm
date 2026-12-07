#!/usr/bin/env python3
"""YouTube app ads vs timing and connection tricks (research for Athena, logged out, no account).

One arm per emulator job: installs the official YouTube APK (signing certificate checked by the workflow), opens a fixed
list of videos one after another with VIEW intents and watches each for --watch seconds. Every ~1.5 s it records the
YouTube views that are visible (dumpsys activity top), the media session state, and every few seconds a screenshot, so
ads can be counted afterwards (ytsum.py). The emulator's own packet capture (-tcpdump) gives server names and bytes per
connection (ytpcap.py).

Arms (what is done to the YouTube app; root is used only to emulate what Athena's VPN could do):
  base          nothing
  quicoff       UDP 443 of the YouTube uid refused (ICMP port unreachable), so it falls back to TCP
  quicdrop      UDP 443 of the YouTube uid dropped silently
  reopen_ad     when an ad shows, the same video is opened again once (the "refresh skips the ad" effect)
  reopen_fast   the same video is opened again 2 s after the first open, ad or not
  rst_ad        when an ad shows, every TCP connection of the YouTube uid is reset (iptables tcp-reset for 2 s) and UDP
                443 dropped for 4 s: what an ad stream failing in the middle does
  athena:<mode> Athena (prototype APK, --athena) runs its VPN, and its trick <mode> is written to its files dir
"""
import argparse, json, os, re, shlex, subprocess, sys, threading, time

P = argparse.ArgumentParser()
P.add_argument("--arm", required=True)
P.add_argument("--yt", required=True, help="YouTube APK")
P.add_argument("--videos", required=True)
P.add_argument("--watch", type=int, default=45)
P.add_argument("--athena", default="")
P.add_argument("--out", required=True)
A = P.parse_args()

OUT = os.path.abspath(A.out)
for d in ("", "shots", "ui", "raw"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
YT = "com.google.android.youtube"
RES = {"arm": A.arm, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "videos": []}


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=40):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL,
                           errors="replace")
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb(f"su 0 sh -c {shlex.quote(cmd)}", to)


def adbx(args, to=300, out=None):
    try:
        if out:
            with open(out, "wb") as f:
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def finish(status):
    RES["status"] = status
    json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    sys.exit(0)


SHOT = [0]


def shot(tag):
    SHOT[0] += 1
    adbx(["exec-out", "screencap", "-p"], 30, os.path.join(OUT, "shots", f"{SHOT[0]:04d}-{tag}.png"))


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def uidump(tag):
    o = adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; cat /sdcard/ui.xml", 25)
    open(os.path.join(OUT, "ui", f"{tag}.xml"), "w").write(o + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", o):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def texts(nodes):
    return [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")]


VIEW_RX = re.compile(r"\{[0-9a-f]+ ([VIG])[^ ]* [^ ]+ (-?\d+),(-?\d+)-(-?\d+),(-?\d+)[^}]*?youtube:id/(\w+)")
ADISH = re.compile(r"(^|_)ads?(_|$)|skip|sponsor|advert|instream|countdown|promo|survey|companion|learn_more|ad_badge|adtext")


def sample():
    """visible YouTube view ids and the media session, in one adb call"""
    o = adb("dumpsys activity top | grep 'youtube:id/'; echo ===MS; dumpsys media_session | "
            "grep -E 'package=|state=PlaybackState|description=|active=' | head -30", 20)
    top, _, ms = o.partition("===MS")
    vis = []
    for l in top.splitlines():
        m = VIEW_RX.search(l)
        if m and m.group(1) == "V":
            x1, y1, x2, y2 = (int(m.group(i)) for i in range(2, 6))
            if x2 > x1 and y2 > y1:
                vis.append(m.group(6))
    st = re.search(r"state=PlaybackState \{state=(\d+), position=(-?\d+)", ms)
    desc = re.search(r"description=([^\n]*)", ms)
    return {"ids": sorted(set(vis)), "adish": sorted({v for v in vis if ADISH.search(v)}),
            "ps": int(st.group(1)) if st else None, "pos": int(st.group(2)) if st else None,
            "desc": desc.group(1)[:120] if desc else None}


def yt_uid():
    m = re.search(rf"package:{re.escape(YT)} uid:(\d+)", adb(f"pm list packages -U {YT}"))
    return m.group(1) if m else None


# ---------------- tricks ----------------
def ipt(args):
    out = []
    for t in ("iptables", "ip6tables"):
        out.append(root(f"{t} -w {args}"))
    return " | ".join(x for x in out if x)


def arm_setup(uid):
    if A.arm == "quicoff":
        log("quicoff: " + ipt(f"-I OUTPUT -m owner --uid-owner {uid} -p udp --dport 443 -j REJECT"))
    elif A.arm == "quicdrop":
        log("quicdrop: " + ipt(f"-I OUTPUT -m owner --uid-owner {uid} -p udp --dport 443 -j DROP"))


def rst_all(uid, why):
    a = ipt(f"-I OUTPUT -m owner --uid-owner {uid} -p tcp -j REJECT --reject-with tcp-reset")
    b = ipt(f"-I OUTPUT -m owner --uid-owner {uid} -p udp --dport 443 -j DROP")
    log(f"RST all YouTube TCP + drop QUIC ({why}) {a} {b}")
    def undo():
        time.sleep(2)
        ipt(f"-D OUTPUT -m owner --uid-owner {uid} -p tcp -j REJECT --reject-with tcp-reset")
        time.sleep(2)
        ipt(f"-D OUTPUT -m owner --uid-owner {uid} -p udp --dport 443 -j DROP")
        log("RST window over")
    threading.Thread(target=undo, daemon=True).start()


def open_video(vid):
    return adb(f"am start -W -a android.intent.action.VIEW -d {shlex.quote('https://www.youtube.com/watch?v=' + vid)} {YT}", 60)


def dismiss(nodes):
    """dialogs in front of the player: tap a harmless dismiss button inside YouTube only"""
    for want in ("No thanks", "Not now", "Dismiss", "Got it", "Skip trial", "Close", "Maybe later", "Continue"):
        for n in nodes:
            if (n.get("text") or n.get("content-desc") or "").strip().lower() == want.lower() and n.get("package") == YT:
                f = focus()
                if YT not in f:
                    log(f"REFUSE tap {want}: focus {f}"); return False
                x1, y1, x2, y2 = n["b"]
                adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
                log(f"TAP {want} ({f})")
                return True
    return False


def watch(idx, vid, uid):
    v = {"i": idx, "vid": vid, "samples": [], "events": []}
    t0 = time.time()
    log(f"VIDEO {idx} {vid} open: {open_video(vid)[-200:]}")
    reopened = rst = False
    next_shot = 0.0
    dumps = {6: False, 16: False}
    first_ad = None
    while time.time() - t0 < A.watch:
        dt = time.time() - t0
        s = sample()
        s["t"] = round(dt, 2)
        v["samples"].append(s)
        if s["adish"] and first_ad is None:
            first_ad = dt
            log(f"  ad-ish views at {dt:.1f}s: {s['adish']}")
        if dt >= next_shot and dt < 36:
            shot(f"v{idx:02d}-{int(dt):02d}s")
            next_shot = dt + 4
        for k in dumps:
            if not dumps[k] and dt >= k:
                dumps[k] = True
                nodes = uidump(f"v{idx:02d}-{k}s")
                tx = texts(nodes)
                v["events"].append({"t": round(dt, 1), "ui": tx[:40]})
                log(f"  ui {k}s: {tx[:25]}")
                if dismiss(nodes):
                    v["events"].append({"t": round(dt, 1), "dismissed": True})
        if A.arm == "reopen_ad" and first_ad is not None and not reopened and dt - first_ad >= 1.0:
            reopened = True
            v["events"].append({"t": round(dt, 1), "reopen": True})
            log(f"  reopen (ad seen {dt - first_ad:.1f}s): {open_video(vid)[-120:]}")
        if A.arm == "reopen_fast" and not reopened and dt >= 2.0:
            reopened = True
            v["events"].append({"t": round(dt, 1), "reopen": True})
            log(f"  reopen at {dt:.1f}s: {open_video(vid)[-120:]}")
        if A.arm == "rst_ad" and first_ad is not None and not rst and dt - first_ad >= 0.5:
            rst = True
            v["events"].append({"t": round(dt, 1), "rst": True})
            rst_all(uid, f"ad seen at {first_ad:.1f}s")
        time.sleep(0.6)
    RES["videos"].append(v)
    json.dump(v, open(os.path.join(OUT, "raw", f"v{idx:02d}.json"), "w"))
    ids = {}
    for s in v["samples"]:
        for a in s["adish"]:
            ids[a] = ids.get(a, 0) + 1
    log(f"VIDEO {idx} done: samples={len(v['samples'])} adish={ids} last={v['samples'][-1] if v['samples'] else None}")


# ---------------- main ----------------
log(f"arm {A.arm} api {RES['api']}")
log("getprop: " + adb("getprop ro.build.fingerprint"))
log("install YouTube: " + adbx(["install", "-r", "-g", A.yt], 600)[-300:])
uid = yt_uid()
RES["yt_uid"] = uid
RES["yt_version"] = re.findall(r"versionName=(\S+)", adb(f"dumpsys package {YT} | grep versionName"))
log(f"YouTube uid {uid} version {RES['yt_version']}")
log("gms: " + adb("dumpsys package com.google.android.gms | grep -m2 versionName"))
if not uid:
    finish("fail: YouTube not installed")
adb("settings put global stay_on_while_plugged_in 7; svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
adb(f"cmd appops set {YT} POST_NOTIFICATION ignore")

if A.arm.startswith("athena:"):
    finish("fail: athena arm not implemented in this version")
arm_setup(uid)

# first start: the home screen, a look at what it shows
log("first launch: " + adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30)[-120:])
time.sleep(12)
shot("first-launch")
n = uidump("first-launch")
log(f"first launch ui: {texts(n)[:30]} focus={focus()}")
for i in range(3):
    if not dismiss(n):
        break
    time.sleep(2); n = uidump(f"first-launch-{i}")
    log(f"after dismiss: {texts(n)[:30]}")

vids = [x for x in A.videos.split(",") if x]
for i, vid in enumerate(vids):
    watch(i, vid, uid)
    if YT not in focus():
        log("YouTube not in front: " + focus())

RES["iptables"] = root("iptables -S OUTPUT; ip6tables -S OUTPUT")
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 120, os.path.join(OUT, "logcat.txt"))
finish("ok")

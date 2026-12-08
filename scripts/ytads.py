"""ytads research job: play YouTube videos (logged out) and record what happens around ads.

--mode mitm   : rooted image; mitmproxy CA into the system store (tmpfs over /system/etc/security/cacerts), UDP 443
                refused so the app falls back to TCP (which the emulator's -http-proxy sends into mitmdump).
--mode raw    : no proxy, QUIC allowed; only the guest packet capture (-tcpdump) and the ad UI events.
--mode athena : an Athena APK (apk/athena.apk) with its VPN on (UI start), no root use; playback outcome recorded.

Per video: timeline.txt marks (VIDEO start/end), uievents.txt (accessibility events with host time, ad badges show
up there), media.txt (media_session state and position every few s), screenshots (shots/*.jpg).
Video list: data/ytads/<file>, one "id [start_s] [play_s]" per line; '#' comments. "search:<q>" lines add the first
long video of a YouTube search for <q> (fetched on the runner).
"""
import argparse, json, os, re, subprocess, sys, threading, time, urllib.parse, urllib.request

P = argparse.ArgumentParser()
P.add_argument("--mode", required=True)
P.add_argument("--videos", required=True)
P.add_argument("--out", required=True)
P.add_argument("--extra", default="")
A = P.parse_args()
OUT = A.out
os.makedirs(os.path.join(OUT, "shots"), exist_ok=True)
os.makedirs(os.path.join(OUT, "ui"), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
YT = "com.google.android.youtube"
ATH_ACT = "com.kin.athena.presentation.MainActivity"
INFO = {"mode": A.mode, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "extra": A.extra}
RES = {"videos": []}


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
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def finish(status):
    s = dict(INFO); s.update(RES); s["status"] = status
    json.dump(s, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    for c in ("logcat -d -b all", "dumpsys connectivity", "dumpsys media_session", "dumpsys netstats detail"):
        adbx(["shell", c], 120, os.path.join(OUT, re.sub(r"\W+", "_", c) + ".txt"))
    sys.exit(0)


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


# ---------------- UI ----------------
UI_I = [0]


def uidump(tag=""):
    UI_I[0] += 1
    adb("rm -f /sdcard/ui.xml; uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 25)
    x = adb("cat /sdcard/ui.xml 2>/dev/null", 20)
    open(os.path.join(OUT, "ui", f"ui-{UI_I[0]:03d}{tag}.xml"), "w").write(x + "\n")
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


def tap(pat, n, why):
    f = focus()
    if pat not in f:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


SHOT_I = [0]


def shot(tag):
    SHOT_I[0] += 1
    p = os.path.join(OUT, "shots", f"{SHOT_I[0]:04d}-{tag}.png")
    adbx(["exec-out", "screencap -p"], 30, p)
    try:
        from PIL import Image
        im = Image.open(p).convert("RGB")
        im.thumbnail((540, 1200))
        im.save(p[:-4] + ".jpg", quality=60)
        os.remove(p)
    except Exception as e:  # noqa
        log(f"shot convert: {e}")


class Events:
    """uiautomator events with host timestamps (only one UiAutomation client at a time, so dumps pause it)"""

    def __init__(self):
        self.p = None
        self.f = open(os.path.join(OUT, "uievents.txt"), "a", buffering=1)
        self.lock = threading.Lock()

    def start(self):
        if self.p:
            return
        self.p = subprocess.Popen(["adb", "shell", "uiautomator events"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, text=True, errors="replace")
        threading.Thread(target=self.rd, args=(self.p,), daemon=True).start()

    def rd(self, p):
        for l in p.stdout:
            l = l.strip()
            if l:
                with self.lock:
                    self.f.write(f"{time.time():.3f} {l}\n")

    def stop(self):
        if self.p:
            self.p.terminate()
            try:
                self.p.wait(5)
            except Exception:  # noqa
                self.p.kill()
            adb("pkill -f 'uiautomator events' 2>/dev/null; pkill -f uiautomator 2>/dev/null", 10)
            self.p = None
            time.sleep(0.5)


EV = Events()

DISMISS = ["Not now", "NOT NOW", "No thanks", "NO THANKS", "Dismiss", "Skip trial", "Got it", "GOT IT",
           "Accept all", "I agree", "Allow", "Continue", "OK"]


def clear_dialogs(tag):
    """stop events, dump, tap a known dismiss button in YouTube or the permission controller, restart events"""
    acted = []
    for _ in range(3):
        nodes = uidump(tag)
        f = focus()
        texts = [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")]
        log(f"UI {tag} focus={f} texts={texts[:30]}")
        if any("isn't responding" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Wait"])
            if n:
                x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
                acted.append("anr-wait"); time.sleep(1.5); continue
        if "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "Don't allow"])
            if n and tap("permissioncontroller", n, "perm " + t):
                acted.append(t); time.sleep(1.5); continue
        if YT in f:
            # never tap anything that is part of an ad (Skip, Visit advertiser...): only these dismiss labels
            n, t = find(nodes, DISMISS)
            if n and not any(k in (n.get("resource-id") or "") for k in ("ad_", "skip")):
                if tap(YT, n, "yt " + t):
                    acted.append(t); time.sleep(1.5); continue
        break
    return acted


def media():
    o = adb("dumpsys media_session 2>/dev/null", 20)
    st = re.findall(r"state=PlaybackState \{state=(\w+)\((\d+)\), position=(-?\d+), buffered position=(-?\d+), speed=([\d.]+), updated=(\d+)", o)
    md = re.findall(r"metadata: size=\d+, description=([^\n]*)", o)
    return {"t": time.time(), "state": st[:3], "meta": md[:3]}


# ---------------- videos ----------------
def search_long(q):
    try:
        u = "https://www.youtube.com/results?" + urllib.parse.urlencode({"search_query": q, "sp": "EgIYAg=="})
        req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0",
                                                 "Accept-Language": "en-US,en;q=0.8"})
        h = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
        ids = []
        for v in re.findall(r'"videoId":"([\w-]{11})"', h):
            if v not in ids:
                ids.append(v)
        return ids[:3]
    except Exception as e:  # noqa
        log(f"search {q}: {e}")
        return []


def load_videos():
    vs = []
    base = os.path.basename(A.videos)
    lines = [base[7:].replace("~", " ")] if base.startswith("inline-") else open(A.videos)
    for l in lines:
        l = l.split("#", 1)[0].strip()
        if not l:
            continue
        if l.startswith("search:"):
            q, _, rest = l[7:].partition("|")
            ids = search_long(q)
            log(f"search {q!r}: {ids}")
            for v in ids[:1]:
                for spec in (rest or "0 75").split(";"):
                    p = spec.split()
                    vs.append((v, int(p[0]), int(p[1]) if len(p) > 1 else 75))
            continue
        p = l.split()
        vs.append((p[0], int(p[1]) if len(p) > 1 else 0, int(p[2]) if len(p) > 2 else 75))
    return vs


POS = re.compile(r"(?:(\d+) hours? )?(\d+) minutes? (\d+) seconds? of (?:(\d+) hours? )?(\d+) minutes? (\d+) seconds?")
ADW = ("Sponsored", "Visit advertiser", "Skip ad", "Skip Ad", "LIKE AD", "My Ad Center", "Video will play after ad")
ADF = open(os.path.join(OUT, "adstate.jsonl"), "a", buffering=1)


def adstate(i):
    """one UI dump: ad shown?, player position text, bot wall"""
    t = time.time()
    adb("rm -f /sdcard/ui.xml; uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 20)
    x = adb("cat /sdcard/ui.xml 2>/dev/null", 15)
    texts = re.findall(r'(?:text|content-desc)="([^"]+)"', x)
    ad = [w for w in ADW if any(w in tx for tx in texts)]
    pos = None
    for tx in texts:
        m = POS.search(tx)
        if m:
            g = [int(v or 0) for v in m.groups()]
            pos = [g[0] * 3600 + g[1] * 60 + g[2], g[3] * 3600 + g[4] * 60 + g[5]]
            break
    d = {"t": t, "t_end": time.time(), "i": i, "ad": ad, "pos": pos, "ok": bool(x and "<hierarchy" in x),
         "bot": any("not a bot" in tx for tx in texts), "ids": sorted(set(re.findall(r'resource-id="com.google.android.youtube:id/([^"]*ad[^"]*)"', x)))[:12]}
    ADF.write(json.dumps(d) + "\n")
    return d


def fresh_visitor():
    """forget YouTube's visitor state: pm clear, then a first launch through any first-run screens"""
    adb(f"am force-stop {YT}; pm clear {YT}", 30)
    adb(f"pm grant {YT} android.permission.POST_NOTIFICATIONS")
    adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1", 30)
    time.sleep(8)
    for k in range(2):
        if not clear_dialogs(f"-clr{k}"):
            break


def play(i, vid, start, secs, how):
    url = f"https://www.youtube.com/watch?v={vid}" + (f"&t={start}s" if start else "")
    log(f"VIDEO_START {i} {vid} start={start} secs={secs} how={how}")
    rec = {"i": i, "vid": vid, "start": start, "secs": secs, "how": how, "t0": time.time(), "media": [], "dialogs": []}
    o = adb(f"am start -W -a android.intent.action.VIEW -d '{url}' {YT}", 60)
    rec["am"] = o[-300:]
    time.sleep(4)
    rec["dialogs"] += clear_dialogs(f"-v{i}a")
    shot(f"v{i}-a")
    t_end = time.time() + secs
    k = 0
    last_media = 0
    while time.time() < t_end:
        k += 1
        st = adstate(i)
        if st.get("bot"):
            rec["bot"] = True
        if time.time() - last_media > 10:
            last_media = time.time()
            m = media()
            rec["media"].append(m)
            log(f"MEDIA {i} {m['state']} {m['meta'][:1]} ad={st.get('ad')} pos={st.get('pos')}")
        if k % 8 == 0:
            shot(f"v{i}-{k}")
        time.sleep(1.5)
    rec["t1"] = time.time()
    shot(f"v{i}-z")
    log(f"VIDEO_END {i} {vid}")
    RES["videos"].append(rec)
    json.dump(RES, open(os.path.join(OUT, "progress.json"), "w"))


# ---------------- Athena ----------------
def athena_vpn_up(uid):
    o = adb("dumpsys connectivity 2>/dev/null", 30)
    return any("VPN" in l and (f"OwnerUid: {uid}" in l or f"EstablishingAppUid: {uid}" in l) for l in o.splitlines()
               if l.startswith("  NetworkAgentInfo{"))


def start_athena(pkg, uid):
    adb(f"appops set {pkg} ACTIVATE_VPN allow")
    adb(f"pm grant {pkg} android.permission.POST_NOTIFICATIONS")
    adb(f"am start -W -n {pkg}/{ATH_ACT}", 60)
    time.sleep(4)
    W, H = 1080, 2400
    shield = 0
    for i in range(50):
        f = focus()
        if athena_vpn_up(uid) and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"ATHENA VPN up ({f})"); return True
        nodes = uidump(f"-ath{i}")
        log(f"ATH UI {i} focus={f} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:20]}")
        if "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"]); n and tap("com.android.vpndialogs", n, "vpn " + t)
        elif "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "While using the app"]); n and tap("permissioncontroller", n, "perm " + t)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "OK"]); n and tap("com.android.settings", n, "battery " + t)
        elif pkg in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree",
                                "Agree", "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(pkg, n, "athena " + t)
            else:
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == pkg and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c and shield < 6:
                    shield += 1; tap(pkg, c[0], f"shield #{shield}"); time.sleep(3)
        else:
            adb(f"am start -W -n {pkg}/{ATH_ACT}", 60)
        time.sleep(2.5)
    return athena_vpn_up(uid)


# ================= main =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "svc wifi disable", "svc data enable"):
    adb(c)
# the emulator's -tcpdump sees the first NIC (cellular) only, so Wi-Fi stays off
time.sleep(8)
log("default net: " + adb("dumpsys connectivity 2>/dev/null | grep -m2 -E 'NetworkAgentInfo.*(MOBILE|WIFI|CELLULAR)' | cut -c1-160"))
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("type", "ro.build.type"))}
INFO["yt_preinstalled"] = adb(f"dumpsys package {YT} 2>/dev/null | grep -m2 -E 'versionName|codePath'")

if A.mode == "mitm":
    log("adb root: " + adbx(["root"], 30)); time.sleep(3); adbx(["wait-for-device"], 60)
    ca = open("apk/ca.txt").read().strip()
    name = os.path.basename(ca)
    adbx(["push", ca, f"/data/local/tmp/{name}"], 30)
    cmd = ("mkdir -p /data/local/tmp/cas && cp /system/etc/security/cacerts/* /data/local/tmp/cas/ && "
           "mount -t tmpfs tmpfs /system/etc/security/cacerts && cp /data/local/tmp/cas/* /system/etc/security/cacerts/ && "
           f"cp /data/local/tmp/{name} /system/etc/security/cacerts/ && chown root:root /system/etc/security/cacerts/* && "
           "chmod 644 /system/etc/security/cacerts/* && chcon u:object_r:system_file:s0 /system/etc/security/cacerts/* && "
           "chcon u:object_r:system_file:s0 /system/etc/security/cacerts")
    log("CA: " + adb(cmd, 60))
    log("CA check: " + adb(f"ls -la /system/etc/security/cacerts/{name}; ls /system/etc/security/cacerts | wc -l"))
    for t in ("iptables", "ip6tables"):
        log(t + ": " + adb(f"{t} -I OUTPUT -p udp --dport 443 -j REJECT && {t} -I OUTPUT -p udp --dport 80 -j REJECT && echo ok"))
    # the runner has no IPv6: mitmdump could not reach IPv6 servers, so the guest uses IPv4 only for TCP
    log("ip6 tcp: " + adb("ip6tables -I OUTPUT -p tcp ! -o lo -j REJECT --reject-with tcp-reset && echo ok"))
    # restart zygote-forked processes that may have read the old store
    adb(f"am force-stop {YT}")

if adb("id").startswith("uid=0") or "restarting" in adbx(["root"], 30) or adb("id").startswith("uid=0"):
    adbx(["wait-for-device"], 60)
    # the image's YouTube (/product/app/YouTube) has another signer: hide it and restart the framework so the
    # official APK installs as a new package
    sysdir = adb(f"pm path {YT} 2>/dev/null | head -1").replace("package:", "").rsplit("/", 1)[0]
    if sysdir.startswith(("/product", "/system")):
        log(f"hide {sysdir}: " + adb(f"mount -t tmpfs tmpfs {sysdir} && stop && sleep 2 && start && echo ok", 60))
        for _ in range(90):
            time.sleep(2)
            if adb("getprop sys.boot_completed") == "1" and "package:" in adb("pm path android 2>/dev/null"):
                break
        time.sleep(10)
        for c in ("svc power stayon true", "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard"):
            adb(c)
        log("after framework restart: " + adb(f"pm path {YT} 2>&1 | head -2"))
if A.mode == "athena":
    # Athena's run needs no root: adb root was only for swapping the image's YouTube
    log("unroot: " + adbx(["unroot"], 30)); time.sleep(4); adbx(["wait-for-device"], 60)
    for _ in range(30):
        if adb("getprop sys.boot_completed") == "1":
            break
        time.sleep(2)
    INFO["adb_id_after_unroot"] = adb("id")
o = adbx(["install", "-r", "-g", "apk/yt.apk"], 600)
log(f"yt install: {o[-200:]}")
INFO["yt_version"] = adb(f"dumpsys package {YT} 2>/dev/null | grep -m1 versionName")
INFO["yt_uid"] = pkg_uid(YT)
adb(f"pm grant {YT} android.permission.POST_NOTIFICATIONS")

if A.mode == "athena":
    o = adbx(["install", "-r", "-g", "apk/athena.apk"], 300)
    log(f"athena install: {o[-200:]}")
    pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
    if not pk:
        finish("fail: athena install")
    APKG = pk[0]; AUID = pkg_uid(APKG)
    INFO["athena"] = {"pkg": APKG, "uid": AUID, "ver": adb(f"dumpsys package {APKG} | grep -m1 versionName")}
    for tok in A.extra.split(","):
        if tok.startswith("policy="):
            pol = tok[7:].replace(":", " ")
            INFO["policy"] = pol
            log(f"policy {pol}: " + adb(f"run-as {APKG} sh -c 'mkdir -p files && echo \"{pol}\" > files/ytgate.txt && cat files/ytgate.txt'", 30))
    ok = start_athena(APKG, AUID)
    INFO["athena_vpn"] = ok
    if not ok:
        shot("athena-fail")
        finish("fail: athena vpn")
    adb(f"input keyevent KEYCODE_HOME")

adbx(["logcat", "-c"], 20)
LC = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "main,system,events"], stdout=open(os.path.join(OUT, "logcat.txt"), "w"),
                      stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

# first launch: get through any first-run screens
adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1", 30)
time.sleep(10)
for i in range(3):
    if not clear_dialogs(f"-first{i}"):
        break
shot("first")

vids = load_videos()
INFO["video_list"] = vids
t_stop = time.time() + float(os.environ.get("YT_BUDGET_S", "4800"))
for i, (vid, start, secs) in enumerate(vids):
    if time.time() > t_stop:
        log("time budget reached"); break
    how = "fresh" if (i % 3 == 0 or "fresh" in A.extra.split(",")) else "warm"
    if "clear" in A.extra.split(",") and i > 0:
        how = "clear"
        fresh_visitor()
    elif how == "fresh":
        adb(f"am force-stop {YT}")
        time.sleep(1)
    try:
        play(i, vid, start, secs, how)
    except Exception as e:  # noqa
        log(f"play {i} error {e}")
LC.terminate()
finish("ok")

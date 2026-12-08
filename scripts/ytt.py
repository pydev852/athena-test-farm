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
  h1            QUIC of the YouTube uid refused from the start; 10 s after content plays, its TCP to the addresses of
                youtubei.googleapis.com is refused with a reset until the video's watch ends (midroll ad_break fails)
  h1drop        the same with a silent drop instead of a reset
  quiconly_mid  QUIC refused from the start, nothing else (the control for h1)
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
P.add_argument("--runjson", default="data/ytt/run.json")
P.add_argument("--fresh", default="", help="clear: pm clear before each video; reinstall: uninstall + install before each video")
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


AD_TXT = re.compile(r"^(skip|skip ad|skip ads|sponsored|visit advertiser|my ad center|why this ad\??)$|"
                    r"\bad \d+ of \d+\b|^ad ?[\u00b7\u2022]|\bsponsored\b|skip ad|ad will end|video will play after ad", re.I)


AD_IDS = re.compile(r"^(ad_progress_text|ad_details_container_layout|player_learn_more_button|skip_ad\w*|modern_skip_ad\w*|"
                    r"ad_countdown\w*|\w*ad_badge\w*|ad_title\w*|ad_cta\w*|player_overlay_ad\w*|survey\w*|ad_text\w*)$")
AD_TXT_P = re.compile(r"^(skip|skip ad|skip ads|visit advertiser|my ad center|why this ad\??)$|\bad \d+ of \d+\b|^ad ?[\u00b7\u2022]|"
                      r"ad will end|video will play after ad", re.I)
SN = [0]


def sample():
    """YouTube's views (uiautomator) and the media session, in one adb call: in-player ad = ad view ids or ad texts"""
    o = adb("uiautomator dump /sdcard/u.xml >/dev/null 2>&1; cat /sdcard/u.xml; echo; echo ===MS; dumpsys media_session | "
            "grep -E 'package=|state=PlaybackState|description=|active=' | head -30; echo ===UP; cat /proc/uptime", 25)
    x, _, ms = o.partition("===MS")
    ms, _, up = ms.partition("===UP")
    ids, txt = set(), []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        at = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        rid = at.get("resource-id", "")
        if rid.startswith(YT + ":id/"):
            ids.add(rid.split("/", 1)[1])
        t = at.get("text") or at.get("content-desc")
        if t:
            txt.append(t)
    ad_ids = sorted(i for i in ids if AD_IDS.search(i))
    ad_txt = [t for t in txt if AD_TXT_P.search(t)][:6]
    st = re.search(r"state=PlaybackState \{state=(?:\w+\()?(\d+)\)?, position=(-?\d+)[^}]*?speed=([0-9.]+), updated=(\d+)", ms)
    if st is None:
        st = re.search(r"state=PlaybackState \{state=(?:\w+\()?(\d+)\)?, position=(-?\d+)", ms)
    desc = re.search(r"description=([^\n]*)", ms)
    epos = None
    try:
        if st and st.lastindex >= 4:
            now = float(up.split()[0]) * 1000
            epos = int(int(st.group(2)) + (now - int(st.group(4))) * float(st.group(3)))
        elif st:
            epos = int(st.group(2))
    except Exception:
        pass
    s = {"ids": sorted(ids)[:80], "epos": epos, "adish": sorted(set(ad_ids + (["txt:" + t[:30] for t in ad_txt]))),
         "ps": int(st.group(1)) if st else None, "pos": int(st.group(2)) if st else None,
         "desc": desc.group(1)[:120] if desc else None, "companion": any(t.startswith("Sponsored - ") for t in txt),
         "err": [t for t in txt if re.search(r"went wrong|tap to retry|no connection|offline|error|try again|not a bot|isn.t responding", t, re.I)][:3]}
    if any(re.search(r"isn.t responding", t) for t in txt):
        # a system ANR dialog over YouTube (System UI on the emulator): Wait
        for m in re.finditer(r"<node ([^>]*?)/?>", x):
            at = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
            b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", at.get("bounds", ""))
            if at.get("text") == "Wait" and b and at.get("package") == "android":
                x1, y1, x2, y2 = (int(v) for v in b.groups())
                adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
                log("TAP Wait on an ANR dialog")
                break
    SN[0] += 1
    if SN[0] <= 3 or (s["adish"] and SN[0] % 5 == 0):
        open(os.path.join(OUT, "ui", f"s{SN[0]:05d}.xml"), "w").write(x)
        open(os.path.join(OUT, "ui", f"s{SN[0]:05d}-ms.txt"), "w").write(ms)
    return s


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
    if A.arm in ("quicoff", "h1", "h1drop", "quiconly_mid"):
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
    v, _, t = vid.partition("@")
    url = "https://www.youtube.com/watch?v=" + v + (f"&t={t}s" if t else "")
    return adb(f"am start -W -a android.intent.action.VIEW -d {shlex.quote(url)} {YT}", 60)


API_HOST = "youtubei.googleapis.com"


def resolve(name):
    """addresses of name as the device and the runner see them"""
    ips = set()
    for c in (f"ping -c1 -W1 {name}", f"ping6 -c1 -W1 {name}"):
        m = re.search(r"PING [^ ]+ \(([0-9a-f.:]+)\)", adb(c, 10))
        if m:
            ips.add(m.group(1))
    try:
        import socket
        for fam, _, _, _, sa in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP):
            ips.add(sa[0])
    except Exception:
        pass
    return ips


def uid_conns(uid):
    """remote addresses of the uid's TCP sockets (/proc/net/tcp, tcp6)"""
    out = {}
    for f, six in (("/proc/net/tcp", 0), ("/proc/net/tcp6", 1)):
        for l in adb(f"cat {f}", 10).splitlines()[1:]:
            c = l.split()
            if len(c) < 8 or c[7] != str(uid):
                continue
            h, port = c[2].split(":")
            if six:
                b = bytes.fromhex(h)
                w = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
                import ipaddress
                a = ipaddress.IPv6Address(w)
                a = str(a.ipv4_mapped) if a.ipv4_mapped else str(a)
            else:
                a = ".".join(str(x) for x in bytes.fromhex(h)[::-1])
            k = f"{a}:{int(port, 16)}"
            out[k] = out.get(k, 0) + 1
    return out


class Block:
    """the uid's TCP to a set of addresses refused (tcp-reset) or dropped"""
    def __init__(self, uid, how):
        self.uid, self.how, self.ips = uid, how, set()

    def rule(self, ip):
        t = "ip6tables" if ":" in ip else "iptables"
        j = "REJECT --reject-with tcp-reset" if self.how == "reset" else "DROP"
        return t, f"OUTPUT -m owner --uid-owner {self.uid} -p tcp -d {ip} -j {j}"

    def add(self, ips):
        new = [i for i in ips if i not in self.ips]
        for ip in new:
            t, r = self.rule(ip)
            root(f"{t} -w -I {r}")
            self.ips.add(ip)
        return new

    def clear(self):
        cnt = root("iptables -w -L OUTPUT -v -n -x | grep -E 'REJECT|DROP' | head; ip6tables -w -L OUTPUT -v -n -x | grep -E 'REJECT|DROP' | head")
        for ip in self.ips:
            t, r = self.rule(ip)
            root(f"{t} -w -D {r}")
        n = len(self.ips)
        self.ips = set()
        return n, cnt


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


def fresh():
    if A.fresh == "reinstall":
        log("reinstall: " + adbx(["uninstall", YT], 120)[-80:] + " / " + adbx(["install", "-g", A.yt], 600)[-80:])
        u = yt_uid()
        if u != RES.get("yt_uid"):
            log(f"new YouTube uid {u}")
            RES["yt_uid"] = u
            arm_setup(u)
    else:
        adb(f"am force-stop {YT}; pm clear {YT}")
    adb(f"pm grant {YT} android.permission.POST_NOTIFICATIONS")
    adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30)
    time.sleep(8)
    n = uidump("fresh")
    for i in range(2):
        if not dismiss(n):
            break
        time.sleep(2); n = uidump("fresh")


def watch(idx, vid, uid):
    if A.fresh:
        fresh()
    v = {"i": idx, "vid": vid, "samples": [], "events": []}
    t0 = time.time()
    log(f"VIDEO {idx} {vid} open: {open_video(vid)[-200:]}")
    reopened = rst = False
    next_shot = 0.0
    dumps = {}
    next_dump = 36
    first_ad = None
    content_at = None
    calm = 0
    lastpos = None
    blk = Block(uid, "drop" if A.arm == "h1drop" else "reset") if A.arm in ("h1", "h1drop") else None
    next_res = 0.0
    while time.time() - t0 < A.watch:
        dt = time.time() - t0
        s = sample()
        s["t"] = round(dt, 2)
        v["samples"].append(s)
        playing = (s["ps"] == 3 and not s["adish"] and lastpos is not None and s["epos"] is not None and s["epos"] > lastpos + 300)
        lastpos = s["epos"]
        calm = calm + 1 if playing else 0
        if content_at is None and (calm >= 1 or (dt >= 45 and not s["adish"])):
            content_at = dt
            v["content_at"] = round(dt, 1)
            log(f"  content playing at {dt:.1f}s pos={s['pos']}")
        if blk is not None and content_at is not None and dt >= content_at + 10 and dt >= next_res:
            next_res = dt + 10
            ips = resolve(API_HOST)
            new = blk.add(ips)
            if new:
                v["events"].append({"t": round(dt, 1), "block": new})
                log(f"  {blk.how} {API_HOST} {new}; uid conns {uid_conns(uid)}")
        if s["adish"] and first_ad is None:
            first_ad = dt
            log(f"  ad-ish views at {dt:.1f}s: {s['adish']}")
        if dt >= next_shot:
            shot(f"v{idx:02d}-{int(dt):03d}s")
            next_shot = dt + (4 if dt < 36 else 20)
        for k in dumps:
            if not dumps[k] and dt >= k:
                dumps[k] = True
                nodes = uidump(f"v{idx:02d}-{k}s")
                tx = texts(nodes)
                adt = [x for x in tx if AD_TXT.search(x or "")]
                v["events"].append({"t": round(dt, 1), "ui": tx[:40], "ad_txt": adt[:8]})
                if adt:
                    log(f"  ad text at {dt:.1f}s: {adt[:6]}")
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
        time.sleep(0.3)
    if blk is not None:
        n, cnt = blk.clear()
        v["events"].append({"t": round(time.time() - t0, 1), "unblock": n, "counters": cnt})
        log(f"  unblock {n} addresses; counters: {cnt}")
    v["final_ui"] = texts(uidump(f"v{idx:02d}-end"))[:40]
    log(f"  end ui: {v['final_ui'][:20]}")
    RES["videos"].append(v)
    json.dump(v, open(os.path.join(OUT, "raw", f"v{idx:02d}.json"), "w"))
    ids = {}
    for s in v["samples"]:
        for a in s["adish"]:
            ids[a] = ids.get(a, 0) + 1
    log(f"VIDEO {idx} done: samples={len(v['samples'])} adish={ids} last={v['samples'][-1] if v['samples'] else None}")


# ---------------- Athena prototype ----------------
def system_dialog(nodes, f):
    def find(texts):
        for t in texts:
            for n in nodes:
                if (n.get("text") or n.get("content-desc") or "").strip().lower() == t.lower():
                    return n
    def tapn(n, why):
        x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log(f"TAP {why} ({f})")
    if "Application Not Responding" in f or any("isn't responding" in (n.get("text") or "") for n in nodes):
        n = find(["Wait"])
        if n: tapn(n, "Wait on an ANR dialog")
        return True
    if "com.android.vpndialogs" in f:
        n = find(["OK", "Allow"])
        if n: tapn(n, "vpn consent")
        return True
    if "GrantPermissions" in f or "permissioncontroller" in f:
        n = find(["Allow", "ALLOW", "While using the app"])
        if n: tapn(n, "permission")
        return True
    if "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "Settings$" not in f):
        n = find(["Allow", "ALLOW", "OK"])
        if n: tapn(n, "battery")
        else: adb("input keyevent KEYCODE_BACK")
        return True
    return False


def vpn_up(auid):
    o = adb("dumpsys connectivity | grep -E 'NetworkAgentInfo.*VPN'", 30)
    return f"OwnerUid: {auid}" in o or f"EstablishingAppUid: {auid}" in o


def athena_setup(yuid, preset):
    conf = json.load(open(A.runjson))["athena_confs"][preset]
    log("install Athena: " + adbx(["install", "-r", "-g", A.athena], 300)[-200:])
    pk = None
    for p in ("com.kin.athena.debug", "com.kin.athena"):
        m = re.search(rf"package:{re.escape(p)} uid:(\d+)", adb(f"pm list packages -U {p}"))
        if m:
            pk, auid = p, m.group(1)
            break
    if not pk:
        return None
    RES["athena"] = {"pkg": pk, "uid": auid, "preset": preset, "conf": conf}
    adb(f"dumpsys deviceidle whitelist +{pk}")
    act = "com.kin.athena.presentation.MainActivity"
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pk}/{act}", 60)
    time.sleep(4)
    taps = 0
    for i in range(50):
        f = focus()
        if vpn_up(auid) and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"Athena VPN up ({f})")
            break
        nodes = uidump(f"athena-{i:02d}")
        log(f"athena UI {i} {f} {texts(nodes)[:20]}")
        if system_dialog(nodes, f):
            pass
        elif pk in f:
            hit = None
            for t in ("Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                      "Got it", "OK", "Done", "Skip", "Start", "Enable"):
                for n in nodes:
                    if (n.get("text") or n.get("content-desc") or "").strip().lower() == t.lower():
                        hit = n; break
                if hit: break
            if hit:
                x1, y1, x2, y2 = hit["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log(f"TAP athena {hit.get('text') or hit.get('content-desc')}")
            else:
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == pk and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c and taps < 6:
                    taps += 1
                    x1, y1, x2, y2 = c[0]["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log(f"TAP shield #{taps}")
                    time.sleep(3)
        else:
            adb(f"am start -W -n {pk}/{act}", 60)
        time.sleep(2.5)
    if not vpn_up(auid):
        return None
    body = conf.replace("$UID", str(yuid))
    o = adb(f"run-as {pk} sh -c {shlex.quote('mkdir -p files && printf %s ' + shlex.quote(body) + ' > files/ytt.conf && cat files/ytt.conf')}", 30)
    log(f"ytt.conf written: {o!r}")
    time.sleep(3)
    log("ytt log: " + adb("logcat -d -s AthenaYTT | tail -3", 20))
    adb("input keyevent KEYCODE_HOME")
    return pk


# ---------------- main ----------------
log(f"arm {A.arm} api {RES['api']}")
log("getprop: " + adb("getprop ro.build.fingerprint"))
def drop_system_yt():
    """the image's own YouTube (an old system app with another signature) is hidden under a tmpfs, and the framework
    restarted, so the official APK installs as a normal app"""
    path = adb(f"pm path {YT}").replace("package:", "").strip()
    log(f"system YouTube at {path!r}")
    if not path.startswith(("/system", "/product", "/vendor", "/system_ext")):
        return
    d = os.path.dirname(path.splitlines()[0])
    log("hide: " + root(f"mount -t tmpfs tmpfs {d} && ls -la {d}; stop; sleep 2; start", 60))
    t = time.time()
    time.sleep(10)
    while time.time() - t < 240:
        if adb("pm path android", 10).startswith("package:") and "mCurrentFocus" in focus():
            break
        time.sleep(3)
    time.sleep(10)
    log(f"framework back after {time.time() - t:.0f}s, YouTube now: {adb(f'pm path {YT}')!r}")
    adb("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")


def anr_clear():
    for i in range(5):
        n = uidump(f"anr-{i}")
        if not any("isn't responding" in (x.get("text") or "") for x in n):
            return
        for x in n:
            if x.get("text") == "Wait":
                x1, y1, x2, y2 = x["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
                break
        time.sleep(3)


drop_system_yt()
anr_clear()
log("install YouTube: " + adbx(["install", "-r", "-g", A.yt], 600)[-300:])
adb(f"pm grant {YT} android.permission.POST_NOTIFICATIONS")
uid = yt_uid()
RES["yt_uid"] = uid
RES["yt_version"] = re.findall(r"versionName=(\S+)", adb(f"dumpsys package {YT} | grep versionName"))
log(f"YouTube uid {uid} version {RES['yt_version']}")
log("gms: " + adb("dumpsys package com.google.android.gms | grep -m2 versionName"))
if not uid:
    finish("fail: YouTube not installed")
adb("settings put global stay_on_while_plugged_in 7; svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
adb(f"cmd appops set {YT} POST_NOTIFICATION ignore")

LC = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-s", "AthenaYTT:*"], stdout=open(os.path.join(OUT, "ytt-logcat.txt"), "w"),
                      stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
ATH = None
if A.arm.startswith("athena:"):
    ATH = athena_setup(uid, A.arm.split(":", 1)[1])
    if not ATH:
        finish("fail: Athena VPN not up")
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
    watch(i, vid, RES.get('yt_uid') or uid)
    if YT not in focus():
        log("YouTube not in front: " + focus())

RES["iptables"] = root("iptables -S OUTPUT; ip6tables -S OUTPUT")
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 120, os.path.join(OUT, "logcat.txt"))
finish("ok")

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
P.add_argument("--rounds", type=int, default=2, help="feed arms: home/search/shorts rounds")
P.add_argument("--shorts", type=int, default=25, help="feed arms: Shorts swipes per round")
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


def watch(idx, vid, uid):
    v = {"i": idx, "vid": vid, "samples": [], "events": []}
    t0 = time.time()
    log(f"VIDEO {idx} {vid} open: {open_video(vid)[-200:]}")
    reopened = rst = False
    next_shot = 0.0
    dumps = {4: False, 9: False, 16: False, 24: False}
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
        playing = (s["ps"] == 3 and not s["adish"] and lastpos is not None and s["pos"] is not None and s["pos"] > lastpos)
        lastpos = s["pos"]
        calm = calm + 1 if playing else 0
        if content_at is None and (calm >= 2 or (dt >= 45 and not s["adish"])):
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
        if s["ps"] == 3 and v.get("first_play") is None:
            v["first_play"] = round(dt, 2)
            log(f"  first PLAYING at {dt:.1f}s")
        if v.get("first_play") is not None:
            if s["ps"] == 6:
                v["buf_samples"] = v.get("buf_samples", 0) + 1
                if v.get("_lastps") != 6:
                    v["stalls"] = v.get("stalls", 0) + 1
                    v.setdefault("stall_at", []).append(round(dt, 1))
                    log(f"  BUFFERING at {dt:.1f}s")
            v["_lastps"] = s["ps"]
        if s["adish"] and first_ad is None:
            first_ad = dt
            log(f"  ad-ish views at {dt:.1f}s: {s['adish']}")
        if dt >= next_shot:
            shot(f"v{idx:02d}-{int(dt):03d}s")
            next_shot = dt + (4 if dt < 36 else 20)
        if dt >= 36 and dt >= next_dump:
            next_dump = dt + 15
            dumps[int(dt)] = False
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
        time.sleep(0.6)
    if blk is not None:
        n, cnt = blk.clear()
        v["events"].append({"t": round(time.time() - t0, 1), "unblock": n, "counters": cnt})
        log(f"  unblock {n} addresses; counters: {cnt}")
    v["final_ui"] = texts(uidump(f"v{idx:02d}-end"))[:40]
    log(f"  end ui: {v['final_ui'][:20]}")
    if A.arm.startswith("athena:"):
        st = tctl("STATUS")
        m = re.search(r'"yt":(\{[^}]*\})', st)
        v["yt"] = m.group(1) if m else st[-300:]
        log(f"  athena yt: {v['yt']}")
        v["athena_vpn"] = bool(athena_vpn(RES.get("athena_uid")))
    v.pop("_lastps", None)
    v["first_ad"] = round(first_ad, 1) if first_ad is not None else None
    RES["videos"].append(v)
    json.dump(v, open(os.path.join(OUT, "raw", f"v{idx:02d}.json"), "w"))
    ids = {}
    for s in v["samples"]:
        for a in s["adish"]:
            ids[a] = ids.get(a, 0) + 1
    log(f"VIDEO {idx} done: samples={len(v['samples'])} adish={ids} last={v['samples'][-1] if v['samples'] else None}")



# ---------------- Athena (yt-midroll prototype, debug build) ----------------
ACT = "com.kin.athena.presentation.MainActivity"
ATH = "com.kin.athena.debug"
RCV = ATH + "/com.kin.athena.service.utils.receiver.TestControlReceiver"
YT_MODES = {
    "off": "--ez yt false",
    "timer": "--ez yt true --el ytDelayMs 10000 --el ytWindowMs 0 --el ytIdleMs 15000",
    # H5: QUIC to youtubei/googlevideo/youtube.com refused, no cut ever (the delay never comes)
    "quic": "--ez yt true --ez ytQuic true --el ytDelayMs 999999999 --el ytIdleMs 15000",
    # H8 (Shorts): cut youtubei 1.5 s after any googlevideo bytes and keep refusing it while video flows
    "cut": "--ez yt true --el ytDelayMs 1500 --el ytMinBytes 1 --el ytWindowMs 0 --el ytIdleMs 15000",
    "burst": "--ez yt true --el ytDelayMs 5000 --el ytBurstIdleMs 8000 --el ytWindowMs 3000 --el ytIdleMs 15000",
}


def netstate(to=30):
    o = adb("dumpsys connectivity", to)
    nets = {}
    for l in o.splitlines():
        if l.startswith("  NetworkAgentInfo{"):
            i = re.search(r"network\{(\d+)\}", l)
            if not i:
                continue
            tr = re.search(r"Transports: ([A-Z|]+)", l)
            ow = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
            dns = re.search(r"DnsAddresses: \[([^\]]*)\]", l)
            nets[i.group(1)] = {"tr": tr.group(1) if tr else "", "owner": ow.group(1) if ow else "",
                                "dns": [x.strip().lstrip("/") for x in dns.group(1).split(",")] if dns else [],
                                "validated": "VALIDATED" in l, "line": l[:600]}
    return nets


def athena_vpn(uid):
    n = netstate()
    return [k for k, v in n.items() if "VPN" in v["tr"] and v["owner"] in (uid, "")]


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


UI_I = [0]


def a_uidump():
    UI_I[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"athena-{UI_I[0]:03d}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def a_find(nodes, texts):
    for t in texts:
        for n in nodes:
            for k in ("text", "content-desc"):
                if n.get(k, "").strip().lower() == t.lower():
                    return n, t
    return None, None


def a_tap(pat, n, why, fg=""):
    f = focus()
    if pat not in f and pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


def start_vpn(pkg, uid):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pkg}/{ACT}", 60)
    time.sleep(3)
    shield_taps = relaunches = 0
    for i in range(60):
        f = focus()
        up = athena_vpn(uid)
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
            return True
        nodes = a_uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        log(f"UI {i} focus={f} fg={fg} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:20]}")
        anr, _ = a_find(nodes, ["Wait"])
        if anr and any("isn't responding" in n.get("text", "") for n in nodes):
            x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = a_find(nodes, ["OK", "Allow"])
            if n: a_tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = a_find(nodes, ["Allow", "ALLOW", "While using the app"])
            if n: tap("permissioncontroller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = a_find(nodes, ["Allow", "ALLOW", "OK"])
            if n: a_tap("com.android.settings", n, "battery " + t, fg)
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = a_find(nodes, ["Cancel"])
            if n: a_tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
        elif pkg in f:
            n, t = a_find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                a_tap(pkg, n, "athena " + t, fg)
            elif not up:
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == pkg and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c:
                    shield_taps += 1; a_tap(pkg, c[0], f"shield #{shield_taps} {c[0].get('bounds')}", fg)
                    time.sleep(3)
                else:
                    log("no shield candidate")
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{ACT}", 60)
        time.sleep(2.5)
    return bool(athena_vpn(uid))




def tctl(action, extra=""):
    return adb(f"am broadcast -n {RCV} -a com.kin.athena.test.{action} {extra}", 60)


LOGSTOP = threading.Event()


def logcat_stream():
    f = open(os.path.join(OUT, "logcat-yt.txt"), "w")
    p = subprocess.Popen(["adb", "logcat", "-v", "epoch"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                         errors="replace", stdin=subprocess.DEVNULL)
    for l in p.stdout:
        if "YT midroll" in l or "FATAL" in l or "AndroidRuntime" in l or "[Test]" in l:
            f.write(l); f.flush()
        if LOGSTOP.is_set():
            break
    p.kill()


def athena_setup(mode):
    if mode not in YT_MODES:
        finish(f"fail: unknown athena mode {mode}")
    if not A.athena:
        finish("fail: no Athena APK")
    log("install Athena: " + adbx(["install", "-r", "-g", A.athena], 300)[-200:])
    auid = pkg_uid(ATH)
    if not auid:
        finish("fail: Athena not installed")
    RES["athena_uid"] = auid
    adb(f"appops set {ATH} ACTIVATE_VPN allow")
    adb(f"pm grant {ATH} android.permission.POST_NOTIFICATIONS")
    threading.Thread(target=logcat_stream, daemon=True).start()
    ok = start_vpn(ATH, auid)
    RES["vpn_started"] = ok
    log(f"Athena VPN up: {ok}")
    if not ok:
        finish("fail: Athena VPN did not start")
    r = tctl("SET", YT_MODES[mode])
    log(f"yt SET {mode}: {r[-400:]}")
    RES["yt_set"] = r[-400:]
    if '"ok":true' not in r.replace(" ", ""):
        finish("fail: yt SET")
    adb("input keyevent KEYCODE_HOME")
    time.sleep(2)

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


drop_system_yt()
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

if A.arm.startswith("athena:"):
    athena_setup(A.arm.split(":", 1)[1])
elif A.arm.startswith("feed:"):
    athena_setup("cut" if A.arm == "feed:athena" else "off")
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

AD_FEED = re.compile(r"^(ad|sponsored)$|\bsponsored\b|^ad [\u00b7\u2022]|visit advertiser|why this ad|my ad center|"
                     r"\bad \d+ of \d+\b|^(shop now|install|learn more|sign up|get offer|book now|download)$", re.I)
ERR_TXT = re.compile(r"something went wrong|tap to retry|^retry$|you're offline|no connection|couldn't|try again|"
                     r"connect to the internet|error", re.I)


def screen():
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    return (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)


def feed_phase(name, uid, swipes, wait, block_at=None, swipe_kind="feed"):
    """swipe through one surface, dump the UI after each swipe and count ad labels, errors and new items"""
    W, H = screen()
    ph = {"name": name, "steps": [], "ads": [], "errors": [], "items": 0}
    seen = set()
    blk = Block(uid, "reset") if block_at is not None else None
    t0 = time.time()
    st0 = tctl("STATUS") if A.arm == "feed:athena" else ""
    for i in range(swipes + 1):
        dt = time.time() - t0
        if blk is not None and i >= block_at:
            new = blk.add(resolve(API_HOST))
            if new:
                log(f"  [{name}] block youtubei {new} (stand-in for an Athena per-uid SNI reset)")
                ph.setdefault("block", []).append({"i": i, "t": round(dt, 1), "ips": new})
        nodes = uidump(f"{name}-{i:02d}")
        nyt = [n for n in nodes if n.get("package") == YT]
        tx = [x.strip() for x in texts(nyt) if x and x.strip()]
        ads = sorted({x[:80] for x in tx if AD_FEED.search(x)})
        errs = sorted({x[:80] for x in tx if ERR_TXT.search(x)})
        new_items = [x for x in tx if len(x) > 25 and x not in seen]
        seen.update(new_items)
        ph["steps"].append({"i": i, "t": round(dt, 1), "ads": ads, "errors": errs, "new": len(new_items), "n": len(tx)})
        if ads:
            ph["ads"].append({"i": i, "ads": ads})
        if errs:
            ph["errors"].append({"i": i, "errors": errs})
        log(f"  [{name}] step {i} t={dt:.0f}s new={len(new_items)} ads={ads} errors={errs} sample={[x for x in tx if len(x) > 25][:3]}")
        if i % 3 == 0 or ads or errs:
            shot(f"{name}-{i:02d}")
        if i == swipes:
            break
        f = focus()
        if YT not in f:
            log(f"  [{name}] YouTube not in front ({f}); bringing it back")
            adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30); time.sleep(3)
            continue
        if swipe_kind == "shorts":
            adb(f"input swipe {W // 2} {int(H * 0.75)} {W // 2} {int(H * 0.25)} 200")
        else:
            adb(f"input swipe {W // 2} {int(H * 0.8)} {W // 2} {int(H * 0.3)} 350")
        time.sleep(wait)
    ph["items"] = len(seen)
    if blk is not None:
        n, cnt = blk.clear()
        ph["unblocked"] = n
        ph["counters"] = cnt
    if st0:
        m0 = re.search(r'"yt":(\{[^}]*\})', st0); m1 = re.search(r'"yt":(\{[^}]*\})', tctl("STATUS"))
        ph["yt_before"] = m0.group(1) if m0 else st0[-200:]
        ph["yt_after"] = m1.group(1) if m1 else ""
        log(f"  [{name}] athena yt after: {ph['yt_after']}")
    ph["ad_steps"] = len(ph["ads"])
    ph["error_steps"] = len(ph["errors"])
    log(f"PHASE {name}: steps={len(ph['steps'])} ad_steps={ph['ad_steps']} error_steps={ph['error_steps']} items={ph['items']}")
    return ph


def tap_text(want):
    nodes = uidump("tap-" + want.replace(" ", "_"))
    for n in nodes:
        if n.get("package") == YT and (n.get("text") or n.get("content-desc") or "").strip().lower() == want.lower():
            f = focus()
            if YT not in f:
                log(f"REFUSE tap {want}: focus {f}"); return False
            x1, y1, x2, y2 = n["b"]
            adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
            log(f"TAP {want} ({f})")
            return True
    log(f"no '{want}' to tap")
    return False


def feed_run(uid):
    how = A.arm.split(":", 1)[1]
    blk_at = 1 if how == "rst" else None
    RES["phases"] = []
    for rnd in range(A.rounds):
        # Home feed: launcher start, then scroll
        adb(f"am force-stop {YT}"); time.sleep(2)
        adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30); time.sleep(10)
        dismiss(uidump(f"home{rnd}-pre"))
        RES["phases"].append(feed_phase(f"home{rnd}", uid, 12, 3, blk_at))
        # search results (ad-heavy queries)
        q = ["car insurance", "vpn", "online casino", "credit card"][rnd % 4]
        log("search: " + adb(f"am start -W -a android.intent.action.VIEW -d {shlex.quote('https://www.youtube.com/results?search_query=' + q.replace(' ', '+'))} {YT}", 60)[-100:])
        time.sleep(8)
        RES["phases"].append(feed_phase(f"search{rnd}", uid, 10, 3, blk_at))
        # Shorts: the bottom-bar tab, then swipe up through the feed
        adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30); time.sleep(4)
        if not tap_text("Shorts"):
            adb(f"am start -W -a android.intent.action.VIEW -d https://www.youtube.com/shorts {YT}", 60)
        time.sleep(8)
        RES["phases"].append(feed_phase(f"shorts{rnd}", uid, A.shorts, 6, blk_at, "shorts"))
        json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)


if A.arm.startswith("feed:"):
    feed_run(uid)
    LOGSTOP.set()
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 120, os.path.join(OUT, "logcat.txt"))
    finish("ok")

vids = [x for x in A.videos.split(",") if x]
for i, vid in enumerate(vids):
    watch(i, vid, uid)
    if YT not in focus():
        log("YouTube not in front: " + focus())

LOGSTOP.set()
RES["iptables"] = root("iptables -S OUTPUT; ip6tables -S OUTPUT")
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 120, os.path.join(OUT, "logcat.txt"))
finish("ok")

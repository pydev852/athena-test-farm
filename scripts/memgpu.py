#!/usr/bin/env python3
"""mem-gpu: the memory Athena's process keeps after its UI was used, with the VPN on and HaGeZi Pro loaded
(workflow memgpu.yml). One fresh emulator per run.

usage: memgpu.py --fetch <lists-dir>                         (host only: download HaGeZi Pro once per run)
       memgpu.py --apk F --variant NAME --lists DIR --out DIR
       memgpu.py --merge <dir with the downloaded mem-* artifacts>

Per run: install Athena -> "Ad protection" (HaGeZi Pro, adblock format) written as root before the first start, as
the ads-vs harness does -> VPN started with the shield button -> wait until ad names are blocked -> the main list
(scrolled) and Settings opened -> Home -> 45 s -> dumpsys meminfo (+ gfxinfo, threads, GL/driver mappings) -> the
same again at 90 s. Then a second cycle (UI reopened, list, Settings, Home, 45 s). Then checks: VPN up, ads blocked,
the quick-settings tile toggles DNS blocking off and on, the VPN stopped and started again from the UI, and finally
the APK reinstalled so MY_PACKAGE_REPLACED restarts the VPN without any UI ("noui", the floor of a process that never
drew), measured 45 s after the ad names are blocked again.
"""
import argparse, glob, hashlib, json, os, re, shlex, statistics, subprocess, sys, threading, time, urllib.request

UA = "athena-test-farm (CI for github.com/Kin69/Athena)"
PRO_ABP = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
PKG = "com.kin.athena"
ACT = "com.kin.athena.presentation.MainActivity"
TIP = "Tap the security icon to continue"
TILE = "com.kin.athena/com.kin.athena.service.tiles.DnsQuickSettingsTile"
D = "/data/local/tmp/mg"
# names in HaGeZi Pro that resolve without a blocker; each check takes fresh ones, so netd's cache never answers
ADS = ["pagead2.googlesyndication.com", "googleads.g.doubleclick.net", "securepubads.g.doubleclick.net",
       "tpc.googlesyndication.com", "ad.doubleclick.net", "stats.g.doubleclick.net", "static.doubleclick.net",
       "www.googleadservices.com", "ib.adnxs.com", "app.adjust.com", "ads.pubmatic.com", "c.amazon-adsystem.com",
       "aax.amazon-adsystem.com", "s.amazon-adsystem.com", "cm.g.doubleclick.net", "pubads.g.doubleclick.net",
       "partner.googleadservices.com", "adservice.google.com", "fastlane.rubiconproject.com", "pixel.rubiconproject.com",
       "ads.yahoo.com", "sb.scorecardresearch.com", "b.scorecardresearch.com", "track.adform.net", "ads.linkedin.com",
       "an.facebook.com", "rtb.openx.net", "us-u.openx.net", "hbopenbid.pubmatic.com", "image6.pubmatic.com",
       "eus.rubiconproject.com", "match.adsrvr.org", "insight.adsrvr.org", "ads.stickyadstv.com", "bidder.criteo.com",
       "static.criteo.net", "gum.criteo.com", "sslwidget.criteo.com", "x.bidswitch.net", "secure.adnxs.com",
       "acdn.adnxs.com", "prebid.adnxs.com", "mb.moatads.com", "z.moatads.com", "px.moatads.com", "geo.moatads.com",
       "js.adsrvr.org", "ads.servenobid.com", "ap.lijit.com", "c.lijit.com", "cdn.taboola.com", "trc.taboola.com"]
CONTROL = ["www.google.com", "www.wikipedia.org", "github.com", "www.cloudflare.com", "www.mozilla.org", "example.com"]
BAD_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
GLRX = re.compile(r"(?i)(gles|egl|vulkan|gralloc|goldfish|opengl|swiftshader|gfxstream|render_?control|libhwui|mali|adreno|"
                  r"/dev/(dri|kgsl|mali|goldfish)|dmabuf|address_space|kgsl|GLES_|libGLES)")


def jenc(s):
    """java.net.URLEncoder.encode(s, "UTF-8"): Athena's file name for a downloaded list"""
    o = []
    for b in s.encode():
        c = chr(b)
        if c.isascii() and (c.isalnum() or c in ".-*_"):
            o.append(c)
        elif c == " ":
            o.append("+")
        else:
            o.append("%%%02X" % b)
    return "".join(o)


def fetch(d):
    os.makedirs(d, exist_ok=True)
    f = os.path.join(d, jenc(PRO_ABP))
    for i in range(4):
        try:
            req = urllib.request.Request(PRO_ABP, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r, open(f + ".part", "wb") as o:
                o.write(r.read())
            os.rename(f + ".part", f)
            break
        except Exception as e:
            print(f"fetch try {i}: {e!r}", flush=True)
            time.sleep(10)
    b = open(f, "rb").read()
    head = b[:3000].decode("utf-8", "replace")
    meta = {"url": PRO_ABP, "file": os.path.basename(f), "bytes": len(b), "lines": b.count(b"\n"),
            "sha256": hashlib.sha256(b).hexdigest(),
            "header": re.findall(r"(?im)^[#!]\s*((?:Version|Last modified|Number of[^:]*)\s*:.*)$", head)[:4]}
    json.dump(meta, open(os.path.join(d, "meta.json"), "w"), indent=1)
    print(meta, flush=True)


# ---------------- merge (host, after the run) ----------------
KEYS = ["total_pss", "java_heap", "native_heap", "code", "stack", "graphics", "private_other", "system", "total_rss",
        "gl_mtrack", "egl_mtrack", "gfx_dev", "other_mtrack", "so_mmap", "native_alloc", "threads", "gfx_threads",
        "gl_maps_pss", "activities", "viewroots"]


def merge(d):
    rows = []
    for s in sorted(glob.glob(os.path.join(d, "**", "summary.json"), recursive=True)):
        j = json.load(open(s))
        for tag, m in j.get("mem", {}).items():
            rows.append((j.get("variant"), j.get("api"), tag, j.get("rep"), m))
    groups = {}
    for v, api, tag, rep, m in rows:
        groups.setdefault((v, api, tag), []).append(m)
    out = ["| variant | API | point | n | " + " | ".join(KEYS) + " |", "|" + "---|" * (len(KEYS) + 4)]
    for (v, api, tag), ms in sorted(groups.items(), key=lambda x: (str(x[0][1]), x[0][2], str(x[0][0]))):
        cells = []
        for k in KEYS:
            vals = [m[k] for m in ms if isinstance(m.get(k), (int, float))]
            if not vals:
                cells.append("-")
                continue
            med = statistics.median(vals)
            cells.append(f"{med:g}" + (f" ({min(vals):g}-{max(vals):g})" if len(vals) > 1 else ""))
        out.append(f"| {v} | {api} | {tag} | {len(ms)} | " + " | ".join(cells) + " |")
    checks = []
    for s in sorted(glob.glob(os.path.join(d, "**", "summary.json"), recursive=True)):
        j = json.load(open(s))
        checks.append(f"{j.get('variant')} api{j.get('api')} r{j.get('rep')}: status={j.get('status')} " +
                      json.dumps(j.get("checks", {})))
    txt = "\n".join(out) + "\n\nchecks:\n" + "\n".join(checks) + "\n"
    print(txt)
    open(os.path.join(d, "merged.md"), "w").write(txt)


ap = argparse.ArgumentParser()
ap.add_argument("--fetch")
ap.add_argument("--merge")
ap.add_argument("--apk")
ap.add_argument("--variant")
ap.add_argument("--lists")
ap.add_argument("--out")
ap.add_argument("--dummies", default="", help="directory of dummy APKs (dummyapks.py) installed before Athena")
ap.add_argument("--dummy-n", type=int, default=100)
A = ap.parse_args()
if A.fetch:
    fetch(A.fetch)
    sys.exit(0)
if A.merge:
    merge(A.merge)
    sys.exit(0)

OUT = os.path.abspath(A.out)
for sub in ("", "ui", "shots", "raw"):
    os.makedirs(os.path.join(OUT, sub), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
RES = {"variant": A.variant, "api": os.environ.get("FARM_API"), "rep": (re.search(r"-r(\d+)$", OUT) or [None, None])[1],
       "gh_run": os.environ.get("GITHUB_RUN_ID"), "mem": {}, "checks": {}}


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


def root(cmd, to=60):
    return adb(f"su 0 sh -c {shlex.quote(cmd)}", to)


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
    RES["status"] = status
    try:
        adb("logcat -b crash -d > /sdcard/crash.txt", 30)
        open(os.path.join(OUT, "crash.txt"), "w").write(adb("cat /sdcard/crash.txt", 30) + "\n")
    except Exception:
        pass
    STOP.set()
    json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    time.sleep(1)
    sys.exit(0)


SHOT = [0]


def shot(tag):
    SHOT[0] += 1
    adbx(["exec-out", "screencap", "-p"], 30, os.path.join(OUT, "shots", f"{SHOT[0]:02d}-{tag}.png"))


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UI_I = [0]


def uidump():
    UI_I[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{UI_I[0]:03d}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def texts(nodes):
    return [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")]


def find(nodes, want):
    for t in want:
        for n in nodes:
            for k in ("text", "content-desc"):
                if n.get(k, "").strip().lower() == t.lower():
                    return n, t
    return None, None


def tap(pat, n, why):
    """taps only while [pat] has the focus"""
    f = focus()
    if pat not in f:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


W, H = 1080, 2400


def screen():
    global W, H
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))


def netstate():
    nets = {}
    for l in adb("dumpsys connectivity", 30).splitlines():
        if l.startswith("  NetworkAgentInfo{"):
            i = re.search(r"network\{(\d+)\}", l)
            tr = re.search(r"Transports: ([A-Z|]+)", l)
            ow = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
            if i:
                nets[i.group(1)] = {"tr": tr.group(1) if tr else "", "owner": ow.group(1) if ow else ""}
    return nets


def vpn_up():
    return [k for k, v in netstate().items() if "VPN" in v["tr"] and v["owner"] in (UID, "")]


def resolve(name):
    """netd's answer for the shell uid (inside Athena's VPN): an address, 'blocked' or 'fail'"""
    o = adb(f"ping -c 1 -W 2 {name} 2>&1 | head -2", 20)
    m = re.search(r"PING \S+ \(([^)]+)\)", o)
    if m:
        if m.group(1) in BAD_IPS:
            BLOCK_KINDS[m.group(1)] = BLOCK_KINDS.get(m.group(1), 0) + 1
            return "blocked"
        return m.group(1)
    if "unknown host" in o:
        BLOCK_KINDS["unknown host"] = BLOCK_KINDS.get("unknown host", 0) + 1
        return "blocked"
    return "fail:" + o[:60]


BLOCK_KINDS = {}
POOL = []


def build_pool(listfile):
    """the ADS names HaGeZi Pro blocks (a ||name^ rule for the name or a parent, no @@ exception)"""
    blk, allow = set(), set()
    for l in open(listfile, errors="replace"):
        l = l.strip()
        m = re.fullmatch(r"(@@)?\|\|([a-z0-9._-]+)\^", l)
        if m:
            (allow if m.group(1) else blk).add(m.group(2))
    def hit(n, st):
        parts = n.split(".")
        return any(".".join(parts[i:]) in st for i in range(len(parts) - 1))
    pool = [n for n in ADS if hit(n, blk) and not hit(n, allow)]
    RES["ad_pool"] = {"blocked_by_list": pool, "not_in_list": [n for n in ADS if n not in pool]}
    return pool


def ads_blocked(k=3):
    """k fresh ad names; True if all are blocked, with the answers"""
    if len(POOL) < k:
        POOL.extend(RES["ad_pool"]["blocked_by_list"])
    names = [POOL.pop(0) for _ in range(k)]
    r = {n: resolve(n) for n in names}
    return all(v == "blocked" for v in r.values()) and bool(r), r


def control_ok():
    r = {n: resolve(n) for n in CONTROL[:3]}
    return sum(1 for v in r.values() if v not in ("blocked",) and not v.startswith("fail")) >= 2, r


def pid():
    return adb(f"pidof {PKG}").split()[0] if adb(f"pidof {PKG}").strip() else None


def system_dialog(nodes, f):
    if any("isn't responding" in (n.get("text") or "") for n in nodes):
        n, _ = find(nodes, ["Wait"])
        if n:
            x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
            RES["checks"]["anr_dialogs"] = RES["checks"].get("anr_dialogs", 0) + 1
            return True
    if "com.android.vpndialogs" in f:
        n, t = find(nodes, ["OK", "Allow"])
        if n: tap("com.android.vpndialogs", n, "vpn-consent " + t)
        return True
    if "GrantPermissions" in f or "permissioncontroller" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "While using the app"])
        if n: tap("permissioncontroller", n, "permission " + t)
        return True
    if "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "Settings$" not in f):
        n, t = find(nodes, ["Allow", "ALLOW", "OK"])
        if n:
            tap("com.android.settings", n, "battery " + t)
        else:
            adb("input keyevent KEYCODE_BACK"); log("BACK out of settings")
        return True
    return False


def top_buttons(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] >= H * 0.02
         and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: n["b"][0])
    return c


def open_app():
    log("am start: " + adb(f"am start -W -n {PKG}/{ACT}", 60)[-200:])
    time.sleep(4)


def shield(want_on):
    """the shield in the top bar; when on it opens the Disable Firewall sheet"""
    for i in range(40):
        f = focus()
        up = bool(vpn_up())
        nodes = uidump()
        tip = any(TIP in (n.get("text") or "") for n in nodes)
        if up == want_on and not tip and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN {'up' if up else 'down'} focus={f}")
            return True
        log(f"UI shield {i} want_on={want_on} vpn={up} focus={f} texts={texts(nodes)[:16]}")
        if system_dialog(nodes, f):
            pass
        elif PKG in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"] if want_on else ["Disable"])
            if n: tap(PKG, n, "disable sheet " + t)
        elif PKG in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "Got it",
                                "OK", "Done", "Skip", "Start", "Enable"])
            if n and want_on:
                tap(PKG, n, "athena " + t)
            else:
                tb = top_buttons(nodes)
                if tb:
                    tap(PKG, tb[0], f"shield {tb[0].get('bounds')}"); time.sleep(3)
        else:
            log(f"unexpected focus {f}; reopening")
            open_app()
        time.sleep(2.5)
    return bool(vpn_up()) == want_on


def wait_blocked(to=480):
    t0 = time.time()
    while time.time() - t0 < to:
        ok, r = ads_blocked(2)
        log(f"ads blocked? {ok} {r}")
        if ok:
            return round(time.time() - t0, 1)
        time.sleep(10)
    return None


def use_ui(tag):
    """the main list (scrolled down and up), then Settings, as a user would; True if Settings showed"""
    nodes = uidump()
    if PKG not in focus():
        open_app(); nodes = uidump()
    shot(f"{tag}-list")
    for _ in range(3):
        adb(f"input swipe {W // 2} {int(H * 0.8)} {W // 2} {int(H * 0.3)} 300"); time.sleep(1)
    for _ in range(3):
        adb(f"input swipe {W // 2} {int(H * 0.3)} {W // 2} {int(H * 0.8)} 300"); time.sleep(1)
    nodes = uidump()
    RES["checks"][f"{tag}_list_rows"] = sum(1 for n in nodes if n.get("package") == PKG and n.get("text"))
    ok = False
    for i in range(4):
        nodes = uidump()
        if find(nodes, ["Settings"])[0] and not find(nodes, ["Search"])[0]:
            ok = True; break
        m, _ = find(nodes, ["Settings"])
        if m:
            tap(PKG, m, "menu Settings")
        else:
            tb = top_buttons(nodes)
            if len(tb) >= 2:
                tap(PKG, tb[-1], "top bar end button")
        time.sleep(3)
    shot(f"{tag}-settings")
    log(f"{tag}: settings shown={ok} texts={texts(uidump())[:12]}")
    RES["checks"][f"{tag}_settings_shown"] = ok
    return ok


def home():
    adb("input keyevent KEYCODE_HOME")
    log("HOME")


def num(rx, s):
    m = re.search(rx, s, re.M)
    return int(m.group(1)) if m else None


def measure(tag):
    p = pid()
    mi = adb(f"dumpsys meminfo {PKG}", 60)
    gfx = adb(f"dumpsys gfxinfo {PKG}", 60)
    open(os.path.join(OUT, "raw", f"meminfo-{tag}.txt"), "w").write(mi + "\n")
    open(os.path.join(OUT, "raw", f"gfxinfo-{tag}.txt"), "w").write(gfx + "\n")
    m = {"t": round(time.time(), 1), "pid": p}
    m["total_pss"] = num(r"TOTAL PSS:\s+(\d+)", mi) or num(r"^\s+TOTAL:\s+(\d+)", mi)
    m["total_rss"] = num(r"TOTAL RSS:\s+(\d+)", mi)
    for k, rx in (("java_heap", r"Java Heap:\s+(\d+)"), ("native_heap", r"^\s+Native Heap:\s+(\d+)"), ("code", r"^\s+Code:\s+(\d+)"),
                  ("stack", r"^\s+Stack:\s+(\d+)"), ("graphics", r"^\s+Graphics:\s+(\d+)"), ("private_other", r"Private Other:\s+(\d+)"),
                  ("system", r"^\s+System:\s+(\d+)"), ("gl_mtrack", r"^\s+GL mtrack\s+(\d+)"), ("egl_mtrack", r"^\s+EGL mtrack\s+(\d+)"),
                  ("gfx_dev", r"^\s+Gfx dev\s+(\d+)"), ("other_mtrack", r"^\s+Other mtrack\s+(\d+)"), ("so_mmap", r"^\s+\.so mmap\s+(\d+)"),
                  ("activities", r"Activities:\s+(\d+)"), ("viewroots", r"ViewRootImpl:\s+(\d+)"), ("views", r"Views:\s+(\d+)"),
                  ("app_contexts", r"AppContexts:\s+(\d+)")):
        m[k] = num(rx, mi)
    nh = re.search(r"^\s+Native Heap\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", mi, re.M)
    if nh:
        m["native_heap_size"], m["native_alloc"] = int(nh.group(8)), int(nh.group(9))
    if p:
        th = root(f"for t in /proc/{p}/task/*; do cat $t/comm; done", 30).splitlines()
        open(os.path.join(OUT, "raw", f"threads-{tag}.txt"), "w").write("\n".join(th) + "\n")
        m["threads"] = len(th)
        m["gfx_threads"] = sum(1 for t in th if re.search(r"(?i)RenderThread|hwui|GPU|gralloc|goldfish|vulkan|gles|mali|swiftshader|Gfx|emuGL|render", t))
        sm = root(f"cat /proc/{p}/smaps", 60)
        gl, name, per = 0, "", {}
        for l in sm.splitlines():
            hm = re.match(r"^[0-9a-f]+-[0-9a-f]+ \S+ \S+ \S+ \S+\s*(.*)$", l)
            if hm:
                name = hm.group(1).strip()
                continue
            pm = re.match(r"^Pss:\s+(\d+) kB", l)
            if pm and GLRX.search(name):
                gl += int(pm.group(1)); per[name] = per.get(name, 0) + int(pm.group(1))
        m["gl_maps_pss"] = gl
        open(os.path.join(OUT, "raw", f"glmaps-{tag}.txt"), "w").write(
            "\n".join(f"{v:7d} {k}" for k, v in sorted(per.items(), key=lambda x: -x[1])) + "\n")
        open(os.path.join(OUT, "raw", f"rollup-{tag}.txt"), "w").write(root(f"cat /proc/{p}/smaps_rollup", 30) + "\n")
    m["gfx_caches"] = [l.strip() for l in gfx.splitlines() if re.search(r"(?i)total|context|cache|usage", l)][:20]
    RES["mem"][tag] = m
    log(f"MEASURE {tag}: " + json.dumps({k: m.get(k) for k in KEYS}))
    return m


STOP = threading.Event()


def logcat_stream():
    f = open(os.path.join(OUT, "logcat-athena.txt"), "a")
    while not STOP.is_set():
        p = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "main,system,crash", "Athena:V", "AndroidRuntime:E",
                              "ActivityManager:I", "ActivityTaskManager:I", "libc:F", "DEBUG:F", "*:S"],
                             stdout=f, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        while p.poll() is None and not STOP.is_set():
            time.sleep(0.5)
        if p.poll() is None:
            p.terminate()
        time.sleep(1)


# ================= main =================
log(f"START {json.dumps(RES)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
    adb(c)
if not adb("su 0 id").startswith("uid=0"):
    finish("fail: no su on this image")
t0 = time.time()
while adb("getprop sys.boot_completed") != "1" and time.time() - t0 < 300:
    time.sleep(3)
log(f"boot completed after {time.time() - t0:.0f} s; broadcast idle: {adb('am wait-for-broadcast-idle', 300)[-80:]}")
time.sleep(20)
fs = sorted(f for f in os.listdir(A.dummies) if f.endswith(".apk"))[:A.dummy_n] if A.dummies and os.path.isdir(A.dummies) else []
if fs:
    t1 = time.time()
    adb("rm -rf /data/local/tmp/dum && mkdir -p /data/local/tmp/dum")
    for f in fs:
        adbx(["push", os.path.join(A.dummies, f), "/data/local/tmp/dum/"], 60)
    o = adb("n=0; f=0; for a in /data/local/tmp/dum/*.apk; do if pm install -r -t \"$a\" >/dev/null 2>&1; then n=$((n+1)); "
            "else f=$((f+1)); fi; done; echo ok=$n fail=$f; rm -rf /data/local/tmp/dum", 1800)
    RES["dummies"] = {"files": len(fs), "install": o[-60:], "user_pkgs": len(adb("pm list packages -3", 60).splitlines()),
                      "secs": round(time.time() - t1, 1)}
    log(f"dummies: {RES['dummies']}; broadcast idle: {adb('am wait-for-broadcast-idle', 300)[-80:]}")
RES["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                      ("fingerprint", "ro.build.fingerprint"), ("hwui", "debug.hwui.renderer"),
                                                      ("egl", "ro.hardware.egl"), ("lowram", "ro.config.low_ram"))}
screen()
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
m = re.search(rf"package:{re.escape(PKG)} uid:(\d+)", adb(f"pm list packages -U {PKG}"))
if not m:
    finish("fail: install")
UID = m.group(1)
RES["version"] = adb(f"dumpsys package {PKG} | grep -m1 versionName").strip()
RES["apk_sha256"] = hashlib.sha256(open(A.apk, "rb").read()).hexdigest()
adb(f"mkdir -p {D} && chmod 777 {D}")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
adb(f"dumpsys deviceidle whitelist +{PKG}")

# "Ad protection": HaGeZi Pro, the list file the switch downloads and its entry in files/hosts.json
meta = json.load(open(os.path.join(A.lists, "meta.json")))
RES["list"] = meta
POOL.extend(build_pool(os.path.join(A.lists, meta["file"])))
log(f"ad pool: {RES['ad_pool']}")
cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                 "items": [{"title": PRO_ABP, "location": PRO_ABP, "state": "DENY"}], "exceptions": []}}
hj = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(hj, "w"))
dd = f"/data/data/{PKG}"
own = root(f"stat -c %u:%g {dd}")
ctx = root(f"stat -c %C {dd}")
for rel, local in (("files/hosts.json", hj), ("files/" + jenc(PRO_ABP), os.path.join(A.lists, meta["file"]))):
    adbx(["push", local, f"{D}/put"], 300)
    log(f"put {rel}: " + root(f"mkdir -p {dd}/files && cp {D}/put {dd}/{rel} && chown {own} {dd}/files {dd}/{rel} && chmod 660 {dd}/{rel} "
                             f"&& chcon -R {ctx} {dd}/files && rm {D}/put && ls -lnZ {dd}/{rel}")[-200:])

adb("logcat -b all -c")
threading.Thread(target=logcat_stream, daemon=True).start()

# ---- VPN on from the UI ----
open_app()
t0 = time.time()
if not shield(True):
    finish("fail: VPN not started")
RES["checks"]["vpn_start_s"] = round(time.time() - t0, 1)
ready = wait_blocked()
RES["checks"]["blocked_after_s"] = ready
if ready is None:
    finish("fail: ads not blocked")

# ---- cycle 1: list, Settings, Home, 45 s (+ 90 s) ----
use_ui("c1")
home(); t_home = time.time()
time.sleep(max(0, 45 - (time.time() - t_home)))
measure("bg45")
time.sleep(max(0, 90 - (time.time() - t_home)))
measure("bg90")

# ---- cycle 2: the UI opened again ----
open_app()
f = focus()
nodes = uidump()
RES["checks"]["c2_reopened"] = PKG in f and bool(find(nodes, ["Search"])[0] or len([n for n in nodes if n.get("package") == PKG and n.get("text")]) > 5)
log(f"reopen: focus={f} ok={RES['checks']['c2_reopened']} texts={texts(nodes)[:12]}")
shot("c2-reopened")
use_ui("c2")
home(); t_home = time.time()
time.sleep(max(0, 45 - (time.time() - t_home)))
measure("bg45_c2")

# ---- checks with the UI gone ----
RES["checks"]["vpn_up_bg"] = bool(vpn_up())
RES["checks"]["ads_blocked_bg"], r = ads_blocked(3); log(f"ads in bg: {r}")
RES["checks"]["control_ok_bg"], r = control_ok(); log(f"control in bg: {r}")
# the tile: DNS blocking off, then on again, without opening the UI
log("add tile: " + adb(f"cmd statusbar add-tile {TILE}"))
time.sleep(3)
log("click tile: " + adb(f"cmd statusbar click-tile {TILE}"))
time.sleep(5)
off, r = ads_blocked(2); log(f"after tile click 1 (expect allowed): blocked={off} {r}")
RES["checks"]["tile_turns_dns_off"] = (not off) and all(not v.startswith("fail") for v in r.values())
log("click tile: " + adb(f"cmd statusbar click-tile {TILE}"))
time.sleep(5)
on, r = ads_blocked(2); log(f"after tile click 2 (expect blocked): blocked={on} {r}")
RES["checks"]["tile_turns_dns_on"] = on
adb("cmd statusbar collapse")
# stop and start from the UI
open_app()
RES["checks"]["ui_stop"] = shield(False)
RES["checks"]["ui_start"] = shield(True)
RES["checks"]["ads_blocked_after_restart_s"] = wait_blocked(300)
home()
time.sleep(30)

# ---- noui: the VPN restarted by MY_PACKAGE_REPLACED, no UI in the new process ----
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"reinstall: {o[-200:]}")
t0 = time.time()
while time.time() - t0 < 120 and not vpn_up():
    time.sleep(3)
RES["checks"]["noui_vpn_up"] = bool(vpn_up())
RES["checks"]["noui_blocked_after_s"] = wait_blocked(300)
time.sleep(45)
mm = measure("noui")
RES["checks"]["noui_no_activity"] = mm.get("activities") == 0
RES["checks"]["block_answer_kinds"] = BLOCK_KINDS
finish("ok")

#!/usr/bin/env python3
"""Blocklist load test (Play crash #2 family: Scudo VMA exhaustion under ICU regex while parsing DNS blocklists).

usage: blocklist.py --fetch <lists-dir> --profile P            (host only: download / generate the list files)
       blocklist.py --apk <file> --build <name> --profile P --lists <lists-dir> --out <dir> [--rounds 3 --burst 3]

Per job: install the APK -> write hosts.json (Athena's blocklist config, files/hosts.json) with the profile's lists as
DENY and push each list file to files/<URLEncoder(url)>, as root, before the app's first start -> DNS baseline (no VPN)
-> start the VPN through the UI (VPN start parse + MainActivity.refresh() worker + the periodic worker = round 0) ->
--rounds rounds of --burst MainActivity re-creations (each enqueues a RuleDatabaseUpdateWorker, as on every Activity
creation) plus `cmd jobscheduler run -f` of the app's jobs -> wait until the app's CPU is idle -> DNS check through the
VPN as an app uid (listed ad domain must not resolve, normal domain must) -> logcat, tombstones, dropbox, summary.json.
A sampler reads pid, CPU, VmRSS, VmSwap, RssAnon, threads, fds, /proc/<pid>/maps lines (VMAs) every 2 s as root, and
Pss from smaps_rollup every 5th sample while the map count is below 50000.

Profiles:
  real   9 real lists: blocklistproject porn (built-in Adult, hosts), small.oisd (built-in Ads, ABP), goodbyeads (built-in
         Ads extreme, hosts), big.oisd, nsfw.oisd, hagezi ultimate, hagezi tif, 1Hosts Xtra (all ABP), EasyList
  synth  research/gen-scudo-list.py exact: 14,000 retained 60-set /regex/ lines, then 6,000 pairs of that line and a
         127-label ABP line (deterministic VMA growth on 1.80), plus a 3-line check list
  abp    3 lists of 13,000 127-label ABP lines (1.65 M Pattern+Matcher pairs each on 1.80, nothing retained) plus the
         check list
  builtin  the 3 built-in lists above (Adult, Ads, Ads extreme)
  hostsbig crash #3 field form, hosts only: Dan Pollock, then Adult (blocklistproject porn, 0.0.0.0 hosts), goodbyeads,
         1Hosts Xtra hosts, StevenBlack fgps, synthetic 3M hosts
  builtin7 all eight 1.80 built-in toggle URLs in toggle order
  abphosts2 small/big/nsfw oisd, then Adult, goodbyeads, 1Hosts Xtra hosts, synthetic 1.5M hosts
  abphosts real ABP lists first (small/big/nsfw oisd, HaGeZi Ultimate), then the hostsbig hosts lists
  rx<R>-c3|-hosts[-late]  crash #3 engineered: Dan Pollock, then R retained 60-set /regex/ lines (fill Scudo classes
         0x450 up with live blocks), then c3: 2500 cycles of 1 retained 10-set /regex/ + 100 "0.0.0.0 <420 x>" lines
         (UChar[] copy over 800 B -> Secondary from parseHostsFormat), or hosts: 1Hosts Xtra hosts + synthetic 1.5M hosts.
         -late: tiny placeholder files at the VPN start (round 0), the real files are copied in before round 1
"""
import argparse, json, os, re, subprocess, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
D = "/data/local/tmp/p2f"
ACT = "com.kin.athena.presentation.MainActivity"
UA = "athena-test-farm (CI for github.com/Kin69/Athena)"

REAL = [
    ("Adult Protection", "https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt"),
    ("Ad Protection", "https://small.oisd.nl"),
    ("Ads Extreme", "https://blokada.org/mirror/v5/goodbyeads/standard/hosts.txt"),
    ("oisd big", "https://big.oisd.nl"),
    ("oisd nsfw", "https://nsfw.oisd.nl"),
    ("HaGeZi Ultimate", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt"),
    ("HaGeZi TIF", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt"),
    ("1Hosts Xtra", "https://badmojr.github.io/1Hosts/Xtra/adblock.txt"),
    ("EasyList", "https://easylist.to/easylist/easylist.txt"),
]
# hosts-format lists ("0.0.0.0 host" / "127.0.0.1 host": parseHostsFormat, split(Regex("\\s+")) per line on 1.80, the
# crash #3 path when the update worker loads the 2nd+ list); Dan Pollock's small list goes first so the big ones are list 2+
FIRST = ("Dan Pollock", "https://someonewhocares.org/hosts/zero/hosts")
HOSTS = [
    ("StevenBlack unified", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    ("StevenBlack fakenews-gambling-porn-social", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts"),
    ("1Hosts Xtra hosts", "https://badmojr.github.io/1Hosts/Xtra/hosts.txt"),
]
CHECK = ("Check list", "https://example.invalid/athena-check.txt")
CHECK_BODY = "||googleadservices.com^\n||doubleclick.net^\n||pagead2.googlesyndication.com^\n"
BLOCK_DOMAINS = ["googleadservices.com", "doubleclick.net"]
ALLOW_DOMAINS = ["example.com", "www.wikipedia.org"]
# easylist profile: does EasyList's cosmetic "site.com##..." / "site.com#@#..." turn into a blocked host "site.com"?
EL_DOMAINS = ["youtube.com", "www.youtube.com", "google.com", "www.google.com", "reddit.com", "yahoo.com", "msn.com", "stackoverflow.com"]
# httphost profile: plain HTTP to the baseline address of each name, with that name in Host (curl --resolve), through the
# VPN: listed names must get no answer (http_host.c), others and captive portal checks (listed here) must
HTTP_CHECK_BODY = CHECK_BODY + "||example.org^\n||connectivitycheck.gstatic.com^\n"
HTTP_PROBES = [("doubleclick.net", "/", "blocked"), ("example.org", "/", "blocked"), ("example.com", "/", "allowed"),
               ("connectivitycheck.gstatic.com", "/generate_204", "captive")]
# ipblock profile: the same plain-HTTP probes after the names were looked up through the VPN (blocked, so Athena looks them
# up itself): a listed name on its own server must get no answer (address of a blocked name), a listed name on a big CDN
# (Cloudflare) and an allowed name must
IPB_CHECK_BODY = CHECK_BODY + "||example.org^\n||a.applovin.com^\n||adx.ads.vungle.com^\n"
IPB_PROBES = [("a.applovin.com", "/", "blocked"), ("adx.ads.vungle.com", "/", "blocked"), ("example.org", "/", "cdn"),
              ("example.com", "/", "allowed")]
SETS = ["[ab]", "[cd]", "[ef]", "[gh]", "[jk]", "[mn]", "[pq]", "[rs]", "[tu]", "[vw]"]


def regex_line(sets):
    return "/" + "".join(SETS[i % len(SETS)] for i in range(sets)) + "/"


def abp_line(labels):
    return "||" + ".".join(chr(ord("a") + i % 26) for i in range(labels)) + "^"


def synth_hosts(n, tag):
    def g(f):
        with open(f, "w") as o:
            o.writelines(f"0.0.0.0 h{(i * 2654435761) % 4294967296:08x}{i}.{tag}.example\n" for i in range(n))
    return g


def c3_hosts(f, cycles=1500, per=100, chars=420, small_sets=10):
    """research/gen-crash3-lists.py list2 (hosts): per cycle one small retained /regex/ + `per` 0.0.0.0 lines with a
    420-char token (its UChar[] copy is over 800 B, so it reaches Scudo's Secondary from the hosts path on 1.80)"""
    block = regex_line(small_sets) + "\n" + ("0.0.0.0 " + "x" * chars + "\n") * per
    with open(f, "w") as o:
        for _ in range(cycles):
            o.write(block)


def retained(n, sets=60):
    def g(f):
        r = regex_line(sets) + "\n"
        with open(f, "w") as o:
            o.writelines(r for _ in range(n))
    return g


def profile_lists(p):
    """[(title, url, generator or None)]; generator(path) writes a synthetic file"""
    first = [(FIRST[0], FIRST[1], None)]
    hosts = [(t, u, None) for t, u in HOSTS]
    big = [("Adult Protection", REAL[0][1], None), ("Ads Extreme", REAL[2][1], None), hosts[2], hosts[1],
           ("Synthetic hosts 3M", "https://example.invalid/hosts3m.txt", synth_hosts(3000000, "b"))]
    m = re.fullmatch(r"rx(\d+)-(c3|hosts)(-late)?", p)
    if m:
        n = int(m.group(1))
        l1 = (f"Synthetic retained {n}", f"https://example.invalid/rx{n}.txt", retained(n))
        if m.group(2) == "c3":
            l2 = [("Synthetic crash3 hosts 2500", "https://example.invalid/c3-hosts-2500.txt", lambda f: c3_hosts(f, cycles=2500))]
        else:
            l2 = [hosts[2], ("Synthetic hosts 1.5M", "https://example.invalid/hosts15m.txt", synth_hosts(1500000, "s"))]
        return first + [l1] + l2
    if p == "builtin7":  # every 1.80 built-in toggle URL, in toggle order (AppConstants.kt:52-71)
        return [("Malware Protection", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt", None),
                ("Ad Protection", REAL[1][1], None), ("Ads Extreme", REAL[2][1], None),
                ("Privacy Protection", "https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt", None),
                ("Privacy Android", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/android-tracking.txt", None),
                ("Gambling Protection", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts", None),
                ("Adult Protection", REAL[0][1], None),
                ("Social Protection", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts", None)]
    if p == "abphosts2":  # research recipe 2: ABP first, then the hosts-heavy lists
        return first + [(t, u, None) for t, u in REAL if t in ("Ad Protection", "oisd big", "oisd nsfw")] + \
            [("Adult Protection", REAL[0][1], None), ("Ads Extreme", REAL[2][1], None), hosts[2],
             ("Synthetic hosts 1.5M", "https://example.invalid/hosts15m.txt", synth_hosts(1500000, "s"))]
    if p == "hostsbig":
        return first + big
    if p == "abphosts":
        return first + [(t, u, None) for t, u in REAL if t in ("Ad Protection", "oisd big", "oisd nsfw", "HaGeZi Ultimate")] + big
    if p == "real":
        return first + [(t, u, None) for t, u in REAL] + hosts + [("Synthetic hosts 1.5M", "https://example.invalid/hosts15m.txt", synth_hosts(1500000, "s"))]
    if p == "hosts":
        return first + hosts + [("Synthetic hosts 1.5M", "https://example.invalid/hosts15m.txt", synth_hosts(1500000, "s"))]
    if p == "easylist":
        return [(t, u, None) for t, u in REAL if t == "EasyList"]
    if p == "builtin":
        return [(t, u, None) for t, u in REAL[:3]]
    if p == "httphost":
        return [(t, u, None) for t, u in REAL[:3]] + [(CHECK[0], CHECK[1], lambda f: open(f, "w").write(HTTP_CHECK_BODY))]
    if p == "ipblock":
        return [(t, u, None) for t, u in REAL[:3]] + [(CHECK[0], CHECK[1], lambda f: open(f, "w").write(IPB_CHECK_BODY))]
    chk = (CHECK[0], CHECK[1], lambda f: open(f, "w").write(CHECK_BODY))
    if p == "synth":
        def g(f):
            r, b = regex_line(60), abp_line(127)
            with open(f, "w") as o:
                o.writelines(r + "\n" for _ in range(14000))
                o.writelines(r + "\n" + b + "\n" for _ in range(6000))
        return first + [("Synthetic exact", "https://example.invalid/scudo-exact.txt", g), chk,
                        ("Synthetic crash3 hosts", "https://example.invalid/c3-hosts.txt", c3_hosts), hosts[0]]
    if p == "abp":
        def g(f):
            b = abp_line(127) + "\n"
            with open(f, "w") as o:
                o.writelines(b for _ in range(13000))
        return first + [(f"Synthetic ABP {i}", f"https://example.invalid/abp{i}.txt", g) for i in (1, 2, 3)] + [chk, hosts[0],
                        ("Synthetic hosts 1M", "https://example.invalid/hosts1m.txt", synth_hosts(1000000, "a"))]
    raise SystemExit(f"unknown profile {p}")


def jenc(s):
    """java.net.URLEncoder.encode(s, "UTF-8"), the cache file name Athena uses (FileHelper.getItemFile)"""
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


def fetch(d, p):
    os.makedirs(d, exist_ok=True)
    meta = []
    for t, u, g in profile_lists(p):
        f = os.path.join(d, jenc(u))
        if not os.path.exists(f):
            if g:
                g(f)
            else:
                for i in range(4):
                    try:
                        req = urllib.request.Request(u, headers={"User-Agent": UA})
                        with urllib.request.urlopen(req, timeout=120) as r, open(f + ".part", "wb") as o:
                            o.write(r.read())
                        os.rename(f + ".part", f)
                        break
                    except Exception as e:
                        print(f"fetch {u} try {i}: {e!r}", flush=True)
                        time.sleep(10)
        n = sum(1 for _ in open(f, errors="replace")) if os.path.exists(f) else 0
        b = os.path.getsize(f) if os.path.exists(f) else 0
        txt = open(f, errors="replace").read() if os.path.exists(f) else ""
        has = {dm: bool(re.search(rf"(?m)^(\|\|)?((0\.0\.0\.0|127\.0\.0\.1)\s+)?{re.escape(dm)}(\^)?\s*$", txt)) for dm in BLOCK_DOMAINS + ALLOW_DOMAINS}
        if p == "easylist":  # cosmetic lines that start with the exact name (first host of the line before '#')
            for dm in EL_DOMAINS:
                ls = re.findall(rf"(?m)^{re.escape(dm)}(?=[#,])[^\n]*", txt)
                has["cosmetic:" + dm] = {"n": len(ls), "first": ls[:2]}
        meta.append({"title": t, "url": u, "file": os.path.basename(f), "lines": n, "bytes": b, "synthetic": bool(g), "contains": has})
        print(f"list {t}: {n} lines {b} bytes contains={[k for k, v in has.items() if v]}", flush=True)
    json.dump(meta, open(os.path.join(d, f"meta-{p}.json"), "w"), indent=1)
    return meta


ap = argparse.ArgumentParser()
ap.add_argument("--fetch")
ap.add_argument("--apk")
ap.add_argument("--build")
ap.add_argument("--profile", default="real")
ap.add_argument("--lists")
ap.add_argument("--out")
ap.add_argument("--rounds", type=int, default=3)
ap.add_argument("--burst", type=int, default=3, help="MainActivity re-creations per round")
ap.add_argument("--gap", type=float, default=3, help="seconds between re-creations")
ap.add_argument("--round-timeout", type=int, default=480)
ap.add_argument("--pkg", help="Athena package (default: the one com.kin.athena* installed; give it when several are)")
ap.add_argument("--no-force", action="store_true", help="no `cmd jobscheduler run -f` in the rounds (only the re-creations enqueue workers)")
ap.add_argument("--client-pkg", default="com.android.chrome,com.google.android.youtube,com.google.android.apps.maps")
A = ap.parse_args()
if A.fetch:
    fetch(A.fetch, A.profile)
    sys.exit(0)

OUT = os.path.abspath(A.out)
for d in ("", "ui", "tombstones"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
LATE = A.profile.endswith("-late")
INFO = {"build": A.build, "profile": A.profile, "late": LATE, "no_force": A.no_force, "api": os.environ.get("FARM_API"), "ram_mb": os.environ.get("FARM_RAM"),
        "rep": os.environ.get("FARM_REP") or None, "gh_run": os.environ.get("GITHUB_RUN_ID"), "rounds_n": A.rounds, "burst": A.burst}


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


RES = {}


def finish(status):
    s = dict(INFO); s.update(RES); s["status"] = status
    json.dump(s, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    sys.exit(0)


# ---------------- network / UI helpers (as boot.py) ----------------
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
            nets[i.group(1)] = {"tr": tr.group(1) if tr else "", "owner": ow.group(1) if ow else ""}
    return nets


def athena_vpn(uid):
    n = netstate()
    return [k for k, v in n.items() if "VPN" in v["tr"] and v["owner"] in (uid, "")]


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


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


def find(nodes, texts):
    for t in texts:
        for n in nodes:
            for k in ("text", "content-desc"):
                if n.get(k, "").strip().lower() == t.lower():
                    return n, t
    return None, None


def tap(pat, n, why, fg=""):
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
        nodes = uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        log(f"UI {i} focus={f} fg={fg} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:20]}")
        anr, _ = find(nodes, ["Wait"])
        if anr and any("isn't responding" in n.get("text", "") for n in nodes):
            x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app"])
            if n: tap("permissioncontroller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "OK"])
            if n: tap("com.android.settings", n, "battery " + t, fg)
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
        elif pkg in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(pkg, n, "athena " + t, fg)
            elif not up:
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == pkg and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c:
                    shield_taps += 1; tap(pkg, c[0], f"shield #{shield_taps} {c[0].get('bounds')}", fg)
                    time.sleep(3)
                else:
                    log("no shield candidate")
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{ACT}", 60)
        time.sleep(2.5)
    return bool(athena_vpn(uid))


# ================= main =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
    adb(c)
ROOT = adb("su 0 id").startswith("uid=0")
INFO["su"] = ROOT
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("abi", "ro.product.cpu.abi"))}
INFO["max_map_count"] = adb("cat /proc/sys/vm/max_map_count 2>/dev/null || su 0 cat /proc/sys/vm/max_map_count")
INFO["meminfo"] = adb("grep -E '^(MemTotal|SwapTotal)' /proc/meminfo").replace("\n", "; ")
INFO["heap"] = {k: adb(f"getprop {k}") for k in ("dalvik.vm.heapgrowthlimit", "dalvik.vm.heapsize")}
if not ROOT:
    finish("fail: no su on this image")
adb("su 0 setprop persist.logd.size 16777216")
time.sleep(3)

o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p) and (not A.pkg or p == A.pkg)]
if not mm:
    finish("fail: install")
PKG, UID = mm[0]
INFO["pkg"], INFO["uid"] = PKG, UID
INFO["version"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip()
INFO["version_code"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionCode").strip()
adb(f"mkdir -p {D} && chmod 777 {D}")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")

CLIENT = ("shell", "2000", "")
for cp in A.client_pkg.split(","):
    cu = pkg_uid(cp)
    if cu and adb(f"su {cu} id").startswith(f"uid={cu}"):
        CLIENT = (cp, cu, f"su {cu} "); break
INFO["dns_client"] = CLIENT[0]

# ---- configure the lists (Athena's hosts.json + the downloaded files), as root, before the first start ----
meta = json.load(open(os.path.join(A.lists, f"meta-{A.profile}.json")))
RES["lists"] = meta
cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                 "items": [{"title": m["title"], "location": m["url"], "state": "DENY"} for m in meta], "exceptions": []}}
hj = os.path.join(OUT, "hosts.json")
json.dump(cfg, open(hj, "w"))
F = f"/data/data/{PKG}/files"
adbx(["push", hj, f"{D}/hosts.json"], 60)
for m in meta:
    r = adbx(["push", os.path.join(A.lists, m["file"]), f"{D}/{m['file']}"], 300)
    log(f"push {m['title']}: {r[-120:]}")
own = adb(f"su 0 stat -c %u:%g /data/data/{PKG}")
cmd = f"mkdir -p {F} && cp {D}/hosts.json {F}/hosts.json"
if LATE:  # tiny files for the VPN start; the real ones are copied in before round 1 (swap_in)
    adb(f"echo '0.0.0.0 placeholder.invalid' > {D}/placeholder.txt")
for i, m in enumerate(meta):
    src = f"{D}/placeholder.txt" if LATE and i > 0 else f"{D}/{m['file']}"
    cmd += f" && cp {src} {F}/{m['file']}"
cmd += f" && chown -R {own} {F} && chmod 700 {F} && chmod 600 {F}/* && restorecon -R {F}"
log(f"configure: {adb(f'su 0 sh -c {chr(39)}{cmd}{chr(39)}', 120)}")
log(f"files: {adb(f'su 0 ls -laZ {F}', 30)}")


# ---- DNS check ----
def dns_check(label):
    vp = athena_vpn(UID)
    for n in vp:
        adb(f"su 0 ndc resolver flushnet {n}", 15)
    r = {}
    for d in BLOCK_DOMAINS + ALLOW_DOMAINS:
        t1 = time.time()
        o = adb(f"ping -c 1 -W 2 {d} 2>&1 | head -3", 20)  # shell uid 2000 goes through the VPN; su <app uid> lacks DNS
        m = re.search(r"PING \S+ \(([^)]+)\)", o)
        r[d] = m.group(1) if m else ("unknown host" if "unknown host" in o else o[:80])
        r[d] += f" ({time.time() - t1:.1f}s)"
    ip = lambda v: re.match(r"^(\d+\.\d+\.\d+\.\d+) ", v)
    blocked_ok = all(not ip(r[d]) or ip(r[d]).group(1) in ("0.0.0.0", "127.0.0.1") for d in BLOCK_DOMAINS)
    allow_ok = all(ip(r[d]) and ip(r[d]).group(1) not in ("0.0.0.0", "127.0.0.1") for d in ALLOW_DOMAINS)
    res = {"label": label, "vpn": vp, "results": r, "ad_blocked": blocked_ok, "normal_resolves": allow_ok, "t": round(time.time() - T0, 1)}
    if A.profile == "easylist":
        el = {}
        for who, pre in (("shell", ""),):
            for d in EL_DOMAINS:
                t1 = time.time()
                o = adb(f"{pre}ping -c 1 -W 3 {d} 2>&1 | head -3", 20)
                m = re.search(r"PING \S+ \(([^)]+)\)", o)
                el[f"{who}:{d}"] = (m.group(1) if m else ("unknown host" if "unknown host" in o else o[:80])) + f" ({time.time() - t1:.1f}s)"
        res["easylist_names"] = el
    log(f"DNS {label}: {json.dumps(res)}")
    return res


for i in range(4):  # the emulator's network can still be coming up
    RES["dns_baseline"] = dns_check("baseline-no-vpn")
    if RES["dns_baseline"]["normal_resolves"]:
        break
    time.sleep(10)


# ---- plain HTTP by Host (httphost profile) ----
HTTPHOST = os.path.join(HERE, "httphost")  # built in the job (scripts/httphost.c)
HTTP_IPS = {}


def http_check(label):
    """Each probe whole and split, to the address the name had before the VPN (its DNS may be blocked now)"""
    res = {"label": label, "vpn": athena_vpn(UID), "results": {}, "t": round(time.time() - T0, 1)}
    if A.profile == "ipblock" and res["vpn"]:
        # The apps ask for the names (blocked answers through the VPN): Athena learns their addresses in the background
        for n in res["vpn"]:
            adb(f"su 0 ndc resolver flushnet {n}", 15)
        res["lookups"] = {name: adb(f"ping -c 1 -W 2 {name} 2>&1 | head -2", 20)[:120] for name, _, _ in PROBES}
        time.sleep(3)
    for name, path, kind in PROBES:
        ip = HTTP_IPS.get(name)
        for mode in ("whole", "split"):
            o = adb(f"{D}/httphost {ip} {name} {path} {mode} 2>&1", 30) if ip else "no address"
            res["results"][f"{name}:{mode}"] = o
    got = res["results"]
    answered = lambda k: " status=" in got[k]
    res["blocked_ok"] = all(not answered(f"{n}:{m}") for n, _, k in PROBES if k == "blocked" for m in ("whole", "split"))
    res["allowed_ok"] = all(answered(f"{n}:{m}") for n, _, k in PROBES if k in ("allowed", "cdn") for m in ("whole", "split"))
    res["captive_ok"] = all(" status=204 " in got[f"{n}:{m}"] + " " for n, _, k in PROBES if k == "captive" for m in ("whole", "split"))
    log(f"HTTP {label}: {json.dumps(res)}")
    return res


PROBES = IPB_PROBES if A.profile == "ipblock" else HTTP_PROBES
if A.profile in ("httphost", "ipblock") and os.path.exists(HTTPHOST):
    adbx(["push", HTTPHOST, f"{D}/httphost"], 30)
    adb(f"chmod 755 {D}/httphost")
    for name, _, _ in PROBES:
        o = adb(f"ping -c 1 -W 2 {name} 2>&1 | head -2", 20)
        m = re.search(r"PING \S+ \((\d+\.\d+\.\d+\.\d+)\)", o)
        if m:
            HTTP_IPS[name] = m.group(1)
    RES["http_ips"] = HTTP_IPS
    RES["http_baseline"] = http_check("baseline-no-vpn")

# ---- logcat stream ----
adb("logcat -b all -c")
LOGF = os.path.join(OUT, "logcat.txt")
STOP = threading.Event()


def logcat_stream():
    with open(LOGF, "a") as f:
        while not STOP.is_set():
            p = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "all"], stdout=f, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            while p.poll() is None and not STOP.is_set():
                time.sleep(0.5)
            if p.poll() is None:
                p.terminate()
            f.write(f"--- logcat stream ended {time.time():.3f}\n"); f.flush()
            time.sleep(1)


threading.Thread(target=logcat_stream, daemon=True).start()

# ---- sampler ----
SAMP = r'''W=$1; P=$(pidof %s | cut -d' ' -f1); [ -z "$P" ] && { echo "pid=none $(grep -E '^(MemAvailable|SwapFree)' /proc/meminfo | tr -s ' ' | tr '\n' ' ')"; exit 0; }
set -- $(cat /proc/$P/stat) ; c=$(( ${14} + ${15} )); m=$(wc -l < /proc/$P/maps); f=$(ls /proc/$P/fd 2>/dev/null | wc -l)
s=$(grep -E '^(VmRSS|VmSwap|RssAnon|Threads):' /proc/$P/status | tr -s ' \t' ' ' | tr '\n' ' ')
x=""; [ "$W" = 1 ] && [ "$m" -lt 50000 ] && x="Pss: $(grep -m1 '^Pss:' /proc/$P/smaps_rollup | tr -s ' ' | cut -d' ' -f2)"
echo "pid=$P cpu=$c maps=$m fds=$f $s $x $(grep -E '^(MemAvailable|SwapFree)' /proc/meminfo | tr -s ' ' | tr '\n' ' ')"
''' % PKG
open(os.path.join(OUT, "blsamp.sh"), "w").write(SAMP)
adbx(["push", os.path.join(OUT, "blsamp.sh"), f"{D}/blsamp.sh"], 30)
SAMPLES = []
SF = open(os.path.join(OUT, "samples.txt"), "a")
PEAK = {"maps": 0, "rss_kb": 0, "swap_kb": 0, "rss_swap_kb": 0, "pss_kb": 0, "rssanon_kb": 0, "fds": 0, "threads": 0}
PIDS = []


def num(s, k):
    m = re.search(rf"{k}:? ?=?(\d+)", s)
    return int(m.group(1)) if m else None


def sampler():
    k = 0
    while not STOP.is_set():
        t = time.time()
        k += 1
        o = adb(f"su 0 sh {D}/blsamp.sh {1 if k % 5 == 0 else 0}", 15)
        line = o.splitlines()[-1] if o else ""
        e = {"t": round(t - T0, 1), "raw": line}
        m = re.search(r"pid=(\d+)", line)
        if m:
            e.update(pid=int(m.group(1)), cpu=num(line, "cpu"), maps=num(line, "maps"), fds=num(line, "fds"),
                     rss_kb=num(line, "VmRSS"), swap_kb=num(line, "VmSwap"), rssanon_kb=num(line, "RssAnon"),
                     threads=num(line, "Threads"), pss_kb=num(line, "Pss"), avail_kb=num(line, "MemAvailable"))
            if not PIDS or PIDS[-1]["pid"] != e["pid"]:
                PIDS.append({"pid": e["pid"], "t": e["t"]}); log(f"PID {e['pid']} at {e['t']}")
            for kk in ("maps", "rss_kb", "swap_kb", "pss_kb", "rssanon_kb", "fds", "threads"):
                if e.get(kk) and e[kk] > PEAK[kk]:
                    PEAK[kk] = e[kk]; PEAK[kk + "_t"] = e["t"]
            rs = (e.get("rss_kb") or 0) + (e.get("swap_kb") or 0)
            if rs > PEAK["rss_swap_kb"]:
                PEAK["rss_swap_kb"] = rs
        SAMPLES.append(e)
        SF.write(json.dumps(e) + "\n"); SF.flush()
        time.sleep(max(0.2, 2 - (time.time() - t)))


threading.Thread(target=sampler, daemon=True).start()


def wait_idle(label, t_start, timeout, idle_s=14, min_s=25):
    """first time after t_start (+min_s) when the app's CPU stayed under 0.2 cores for idle_s; returns (idle onset, timed_out)"""
    while time.time() - T0 - t_start < timeout:
        time.sleep(2)
        now = time.time() - T0
        if now - t_start < min_s:
            continue
        w = [e for e in SAMPLES if e["t"] >= now - idle_s - 1 and e.get("cpu") is not None]
        if len(w) < 5 or len({e["pid"] for e in w}) != 1:
            continue
        rate = (w[-1]["cpu"] - w[0]["cpu"]) / 100 / max(1, w[-1]["t"] - w[0]["t"])
        if rate < 0.2:
            log(f"IDLE {label}: cpu {rate:.2f} cores over {w[-1]['t'] - w[0]['t']:.0f} s")
            return round(w[0]["t"] - t_start, 1), False
    log(f"IDLE {label}: timeout after {timeout} s")
    return None, True


def jobs():
    o = adb("dumpsys jobscheduler 2>/dev/null | grep -E 'JOB #' ", 60)
    return sorted({int(m.group(1)) for m in re.finditer(rf"JOB #\S+/(\d+): \S+ {re.escape(PKG)}/", o)})


def swap_in():
    c = " && ".join(f"cp {D}/{m['file']} {F}/{m['file']}.new && chown {own} {F}/{m['file']}.new && chmod 600 {F}/{m['file']}.new && "
                    f"mv {F}/{m['file']}.new {F}/{m['file']}" for m in meta[1:])
    c += f" && restorecon -R {F}"
    log(f"LATE swap-in of the real list files: {adb(f'su 0 sh -c {chr(39)}{c}{chr(39)}', 300)}")
    log(f"files: {adb(f'su 0 ls -laZ {F}', 30)}")


ROUNDS = []
t = round(time.time() - T0, 1)
log("ROUND 0: start the VPN through the UI (VPN start parse + startup workers)")
ok = start_vpn(PKG, UID)
adb("input keyevent KEYCODE_HOME")
RES["vpn_started"] = ok
idle, to = wait_idle("r0", t, A.round_timeout)
ROUNDS.append({"round": 0, "t": t, "trigger": "vpn start via UI", "idle_after_s": idle, "timeout": to})

for r in range(1, A.rounds + 1):
    if r == 1 and LATE:
        swap_in()
    t = round(time.time() - T0, 1)
    for b in range(A.burst):
        o = adb(f"am start -n {PKG}/{ACT} -f 0x10008000", 30)
        log(f"ROUND {r} relaunch {b + 1}: {o[-120:]}")
        time.sleep(A.gap)
    js = [] if A.no_force else jobs()
    for j in js:
        adb(f"cmd jobscheduler run -f {PKG} {j}", 20)
    log(f"ROUND {r}: forced jobs {js}")
    adb("input keyevent KEYCODE_HOME")
    idle, to = wait_idle(f"r{r}", t, A.round_timeout)
    ROUNDS.append({"round": r, "t": t, "trigger": f"{A.burst} MainActivity re-creations + jobscheduler run -f {js}", "idle_after_s": idle, "timeout": to})

RES["vpn_at_end"] = bool(athena_vpn(UID))
if not RES["vpn_at_end"]:
    log("VPN down at the end: one UI start attempt before the DNS check")
    start_vpn(PKG, UID); adb("input keyevent KEYCODE_HOME")
    RES["vpn_restarted_for_dns"] = bool(athena_vpn(UID))
RES["dns_end"] = dns_check("end-through-vpn")
if HTTP_IPS:
    RES["http_end"] = http_check("end-through-vpn")
time.sleep(3)
STOP.set()
time.sleep(2)

# ---- artifacts ----
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logcat-dump.txt"))
for k in ("data_app_native_crash", "data_app_crash", "SYSTEM_TOMBSTONE"):
    open(os.path.join(OUT, f"dropbox-{k}.txt"), "w").write(adb(f"dumpsys dropbox --print {k}", 120) + "\n")
tl = adb("su 0 ls /data/tombstones", 30).split()
tomb_text = []
for tn in tl:
    if tn.endswith(".pb"):
        continue
    x = adb(f"su 0 cat /data/tombstones/{tn}", 60)
    if PKG in x[:3000]:
        open(os.path.join(OUT, "tombstones", tn + ".txt"), "w").write(x + "\n")
        tomb_text.append((tn, x))
open(os.path.join(OUT, "meminfo-end.txt"), "w").write(adb(f"dumpsys meminfo {PKG}", 60) + "\n")
open(os.path.join(OUT, "workmanager-jobs.txt"), "w").write(adb(f"dumpsys jobscheduler | grep -B2 -A12 '{PKG}/'", 60) + "\n")

# ---- analysis ----
L = open(LOGF, errors="replace").read().splitlines()
crash_lines = [l for l in L if re.search(r"Fatal signal|Abort message|Scudo ERROR|Can't populate|reportMapError|"
                                         r"am_crash|FATAL EXCEPTION|OutOfMemoryError|lowmemorykiller|am_kill.*kin\.athena|"
                                         r"am_proc_died.*kin\.athena|terminating with uncaught|std::bad_alloc|Out of memory", l)]
crash_lines = [l for l in crash_lines if "kin.athena" in l or "DEBUG" in l or "scudo" in l.lower() or "lowmemorykiller" in l or "lmkd" in l]
open(os.path.join(OUT, "crash-lines.txt"), "w").write("\n".join(crash_lines) + "\n")
fatal = [l for l in L if re.search(r"Fatal signal \d+ \(\w+\).*\((?:com\.kin\.athena|in\.athena|kin\.athena)", l) or
         (re.search(r"Fatal signal", l) and PKG[-15:] in l)]
jcrash = [l for l in L if "am_crash" in l and PKG in l]
lmk = [l for l in L if re.search(r"(lowmemorykiller|lmkd).*(kin\.athena)|am_kill.*kin\.athena", l)]
sig = []
for tn, x in tomb_text:
    am = re.search(r"Abort message: '([^']*)'", x)
    si = re.search(r"signal \d+ \((\w+)\)", x)
    bt = x.split("backtrace:", 1)[1].splitlines()[1:14] if "backtrace:" in x else []
    fr = [re.sub(r"^\s*#\d+ pc [0-9a-f]+\s+", "", f).strip() for f in bt if "#" in f]
    mc = len([l for l in x.splitlines() if re.match(r"^\s+[0-9a-f']+-[0-9a-f']+ ", l)])
    fa = [re.sub(r"^\s*#\d+ pc [0-9a-f]+\s+", "", f).strip() for f in (x.split("backtrace:", 1)[1].split("\n\n", 1)[0].splitlines() if "backtrace:" in x else []) if "#" in f]
    jf = [m.group(1) for f in fa for m in [re.search(r"\((?:[\w$]+\.)*([\w$<>]+\.[\w$<>]+\+\d+)\)", f)] if m and ("jit-code-cache" in f or "com.kin.athena" in f or "java." in f or "Pattern" in f or "Matcher" in f)]
    path = ("hosts" if any(j.startswith("hT.D+") for j in jf) else "abp" if any(j.startswith(("hT.z+", "hT.C+")) for j in jf)
            else "parseLine" if any(j.startswith("hT.") for j in jf) else "RuleDatabase" if any(j.startswith("L20.") for j in jf) else "other")
    leaf = next((re.sub(r"^\S*/", "", re.sub(r"\s*\(BuildId.*", "", f))[:100] for f in fa if not re.search(r"libc\.so \((abort|scudo|malloc|operator new|je_|__)", f) and "libc.so (scudo" not in f), None)
    sig.append({"tombstone": tn, "signal": si.group(1) if si else None, "abort": am.group(1)[:200] if am else None,
                "frames": fr[:12], "java_frames": jf[:16], "path": path, "leaf": leaf, "x50": any(j.startswith("K20.invokeSuspend") for j in jf),
                "maps_in_tombstone": mc})
loads = []
for l in L:
    m = re.search(r"Domain rules loaded: (\d+) total \((\d+) domains", l)
    if m:
        loads.append({"t": round(float(l.split()[0]) - T0, 1), "total": int(m.group(1)), "domains": int(m.group(2)), "line": l[l.find("Domain"):][:220]})
list_loads = [{"t": round(float(l.split()[0]) - T0, 1), "tid": l.split()[2], "line": l[l.find("[ + ]") + 6:][:160]}
              for l in L if re.search(r"Athena\s*: \[ \+ \] .+: Loaded \d+ domains", l)]
worker_reload = [round(float(l.split()[0]) - T0, 1) for l in L if "Reloading domain rules from downloaded files" in l]
starts = [round(float(l.split()[0]) - T0, 1) for l in L if re.search(r"DNS blocklist (manual update|auto-update) started", l)]
wres = [l for l in L if "WM-WorkerWrapper" in l and "Worker result" in l]
wres_rd = [l for l in wres if "RuleDatabase" in l]
oom = [l for l in L if "Out of memory loading the domain rules" in l or ("OutOfMemoryError" in l and "kin.athena" in l)]
for rr in ROUNDS:
    nxt = [x["t"] for x in ROUNDS if x["t"] > rr["t"]]
    end = nxt[0] if nxt else 1e9
    ld = [x for x in loads if rr["t"] <= x["t"] < end]
    rr["loads"] = len(ld)
    rr["last_load_after_s"] = round(ld[-1]["t"] - rr["t"], 1) if ld else None
    rr["worker_results"] = len([l for l in wres_rd if rr["t"] <= float(l.split()[0]) - T0 < end])
    rr["pids"] = sorted({e["pid"] for e in SAMPLES if rr["t"] <= e["t"] < end and e.get("pid")})
    rr["peak_maps"] = max([e["maps"] for e in SAMPLES if rr["t"] <= e["t"] < end and e.get("maps")] or [0])
RES.update({
    "rounds": ROUNDS, "peak": PEAK, "pids": PIDS, "restarts": max(0, len(PIDS) - 1),
    "native_crashes": len(fatal), "fatal_lines": fatal[:10], "java_crashes": len(jcrash), "java_crash_lines": jcrash[:5],
    "lmk_kills": len(lmk), "lmk_lines": lmk[:5], "tombstones": sig,
    "scudo_errors": len([l for l in L if "Scudo ERROR" in l]), "cant_populate": len([l for l in L if "Can't populate" in l]),
    "oom_lines": oom[:5], "list_loads_n": len(list_loads), "list_loads": list_loads[:80], "worker_reloads": worker_reload,
    "abort_msgs": sorted({l.split("Abort message:", 1)[1].strip()[:160] for l in L if "Abort message:" in l})[:5], "domain_loads": loads, "update_starts": starts, "worker_results_rd": len(wres_rd),
    "worker_result_lines": [l[-160:] for l in wres_rd][:20],
    "blocked_names_logged": sorted({m.group(1) for l in L for m in [re.search(r"Athena.*Blocked (\S+)", l)] if m and m.group(1).rstrip(".") in EL_DOMAINS + BLOCK_DOMAINS}),
    "blocked_log_lines": len([l for l in L if re.search(r"Athena.*Blocked (googleadservices|doubleclick)", l)]),
})
RES["crash"] = bool(fatal or jcrash or sig)
RES["cant_populate_seq"] = [[round(float(l.split()[0]) - T0, 1), l.split()[2], int(m.group(1))] for l in L
                            for m in [re.search(r"Can't populate more pages for size class (\d+)", l)] if m][:200]
RES["loading_seq"] = [[round(float(l.split()[0]) - T0, 1), l.split()[2], l.split("Loading rules from", 1)[1].strip()[:40]] for l in L if "Loading rules from" in l][:300]
RES["paths"] = sorted({t["path"] for t in sig})
RES["hosts_path"] = any(t["path"] == "hosts" for t in sig)
RES["ipblock_lines"] = [l[-220:] for l in L if re.search(r"an address of|address of a blocked name|Blocked addresses|of the blocked", l)][:40]
finish("ok")

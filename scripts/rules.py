#!/usr/bin/env python3
"""rules: Athena's VPN on one rooted emulator: a download, a custom-domain DNS block and an app rule that must survive
updates (adb install -r with Athena's UI alive and dead) and a reinstall under a new uid while Athena was stopped.

usage: rules.py --apk athena.apk --probe-apk probe-v1.apk --probe-apk2 probe-v2.apk --build TAG --out DIR
                [--server 203.0.113.1 --http-port 8080 --blob /blob.bin --blob-size N --blob-sha SHA]

The probe app (org.athenafarm.probe) has only the INTERNET permission and no code. Its "traffic" is netprobe run as
its uid with su, so Athena attributes the sockets to the probe app. Rules are written into Athena's Room database with
Athena stopped (pulled, edited with sqlite3 on the runner, pushed back with the app's owner and SELinux label).

Steps
  base    VPN on (UI), shell download (sha256), probe uid TCP allowed, DNS of the test names through 198.18.0.1
  rule    Athena stopped; the probe row set to Wi-Fi and mobile blocked + pinned; custom block domains tiktok.com and
          example.org; VPN on again: probe uid TCP must fail, shell TCP must pass, the blocked names must get no
          address (exact name and subdomain), example.com must still resolve
  upd1    MainActivity open then HOME (UI alive), adb install -r of probe v2: row unchanged, probe still blocked
  upd2    MainActivity finished (UI dead), adb install -r of probe v2 again: row unchanged, probe still blocked
  reuid   Athena stopped, probe uninstalled and installed again (new uid), VPN on: the row follows the new uid and the
          probe is still blocked (FIX10 reconcile, fail closed)
  rm      VPN on, real uninstall of the probe: the row is deleted (FIX10 decision 1), informational
"""
import argparse, hashlib, json, os, re, sqlite3, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
PROBE = "org.athenafarm.probe"
D = "/data/local/tmp/rl"
BLOCK_DOMAINS = ["tiktok.com", "example.org"]
DNS_NAMES = {"tiktok.com": True, "www.tiktok.com": True, "example.org": True, "www.example.org": True,
             "example.com": False, "www.google.com": False}  # name -> expected blocked once the rule is in

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--probe-apk", required=True)
ap.add_argument("--probe-apk2", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--server", default="203.0.113.1")
ap.add_argument("--http-port", type=int, default=8080)
ap.add_argument("--blob", default="/blob.bin")
ap.add_argument("--blob-size", type=int, default=0)
ap.add_argument("--blob-sha", default="")
ap.add_argument("--easylist", action="store_true", help="only base + EasyList: enable only EasyList and resolve big sites through the VPN")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "db"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "steps": {}, "checks": []}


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
    return adb(f"su 0 sh -c '{cmd}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    INFO["pass"] = all(c["ok"] for c in INFO["checks"] if not c.get("info"))
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)
    log(f"SAVE {status}")


def check(step, name, ok, detail, info=False):
    INFO["checks"].append({"step": step, "name": name, "ok": bool(ok), "detail": detail, "info": info})
    log(f"CHECK {step} {name} {'OK' if ok else 'FAIL'}{' (info)' if info else ''}: {detail}")
    save("running")


# ---------------- VPN state and start (focus-gated taps, as in tunfault.py) ----------------
def vpns():
    o = adb("dumpsys connectivity", 30)
    nets = {}
    for l in o.splitlines():
        if l.startswith("  NetworkAgentInfo{"):
            i = re.search(r"network\{(\d+)\}", l)
            tr = re.search(r"Transports: ([A-Z|]+)", l)
            ow = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
            if i and tr and "VPN" in tr.group(1):
                nets[i.group(1)] = ow.group(1) if ow else ""
            elif i and re.search(r"type: VPN", l):  # API 24-25 format
                nets[i.group(1)] = ""
    return nets


def vpn_up():
    v = vpns()
    if any(o == UID for o in v.values()):
        return True
    svc = "ServiceRecord" in adb(f"dumpsys activity services {PKG} | grep -m1 ServiceRecord")
    if v and svc:
        return True
    return svc and "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
    return m.group(1) if m else None


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UIN = [0]


def uidump():
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{i:02d}.xml"), "w").write(x + "\n")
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


def tap(pkg_pat, n, why, fg=""):
    f = focus()
    if pkg_pat not in f and pkg_pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


def start_vpn(pkg):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pkg}/{ACT}", 60)
    time.sleep(3)
    shield_taps = 0; relaunches = 0
    for i in range(60):
        f = focus()
        up = vpn_up()
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up focus={f}")
            adb("input keyevent KEYCODE_HOME")
            return True
        nodes = uidump()
        pk = {}
        for n in nodes:
            pk[n.get("package", "")] = pk.get(n.get("package", ""), 0) + 1
        fg = max(pk, key=pk.get) if pk else ""
        if fg and fg not in f:
            f = f + " dump=" + fg
        log(f"UI {i} focus={f} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:25]}")
        anr, _ = find(nodes, ["Wait"])
        if anr and any("isn't responding" in n.get("text", "") for n in nodes):
            x1, y1, x2, y2 = anr["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f or "packageinstaller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
            if n: tap("permission" if "permission" in f else "packageinstaller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "OK", "Yes", "YES"])
            if n: tap("com.android.settings", n, "battery " + t, fg)
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am force-stop {pkg}"); time.sleep(1); adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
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
                    if fg != pkg and relaunches < 3:
                        relaunches += 1; shield_taps = 0
                        adb(f"am force-stop {pkg}"); time.sleep(1); adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{ACT}", 60)
        time.sleep(2.5)
    return vpn_up()


# ---------------- Athena's database ----------------
def db_pull(tag):
    dd = f"/data/data/{PKG}/databases"
    root(f"rm -rf {D}/db; mkdir -p {D}/db; for f in packages packages-wal packages-shm; do "
         f"[ -f {dd}/$f ] && cp {dd}/$f {D}/db/; done; chmod 777 {D}/db; chmod 666 {D}/db/*")
    local = os.path.join(OUT, "db", tag)
    os.makedirs(local, exist_ok=True)
    for f in ("packages", "packages-wal", "packages-shm"):
        adbx(["pull", f"{D}/db/{f}", os.path.join(local, f)], 60)
    return os.path.join(local, "packages")


def row(tag):
    p = db_pull(tag)
    try:
        c = sqlite3.connect(p)
        r = c.execute("SELECT package_id, uid, internet_access, cellular_access, bypass_vpn, is_pinned, last_updated "
                      "FROM applications WHERE package_id=?", (PROBE,)).fetchone()
        doms = c.execute("SELECT domain, is_allowlist, is_regex, is_enabled FROM custom_domains").fetchall()
        c.close()
    except sqlite3.Error as e:
        log(f"db read {tag}: {e}"); return None, None
    d = dict(zip(("pkg", "uid", "wifi", "cell", "bypass", "pinned", "last_updated"), r)) if r else None
    log(f"ROW {tag}: {d} custom={doms}")
    return d, doms


def db_write(tag, uid):
    adb(f"am force-stop {PKG}")
    time.sleep(2)
    p = db_pull(tag)
    c = sqlite3.connect(p)
    now = int(time.time() * 1000)
    n = c.execute("UPDATE applications SET internet_access=0, cellular_access=0, is_pinned=1 WHERE package_id=?", (PROBE,)).rowcount
    if n == 0:
        c.execute("INSERT INTO applications (package_id, uid, system_app, internet_access, cellular_access, bypass_vpn, "
                  "uses_google_play_services, display_name, last_updated, requires_network, is_pinned) "
                  "VALUES (?, ?, 0, 0, 0, 0, 0, 'FarmProbe', ?, 1, 1)", (PROBE, int(uid), now))
    INFO["steps"]["rule"] = {"row_existed": n > 0}
    for dom in BLOCK_DOMAINS:
        c.execute("INSERT INTO custom_domains (domain, description, is_regex, is_allowlist, created_at, is_enabled) "
                  "VALUES (?, 'farm', 0, 0, ?, 1)", (dom, now))
    c.commit()
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c.close()
    for f in ("-wal", "-shm"):
        if os.path.exists(p + f):
            os.remove(p + f)
    log(f"push db: {adbx(['push', p, f'{D}/db/packages.new'], 60)}")
    dd = f"/data/data/{PKG}/databases"
    own = root(f"stat -c %u:%g {dd}").strip()
    # a scheduled job can restart Athena's process right after a force-stop (seen on API 37): stop it again in the same
    # shell right before and after the swap, so no process keeps the old database file open
    o = root(f"am force-stop {PKG}; cp {D}/db/packages.new {dd}/packages && rm -f {dd}/packages-wal {dd}/packages-shm && "
             f"chown {own} {dd}/packages && chmod 660 {dd}/packages && restorecon {dd}/packages; am force-stop {PKG}; ls -lZ {dd}")
    log(f"db write {tag} (row existed: {n > 0}, owner {own}): {o}")



# easylist: only EasyList enabled (as Athena suggests it), then big sites resolved through the VPN. EasyList's cosmetic
# rules like "youtube.com###x" may be read as the host "youtube.com" (cut at '#'): bare names blocked, www. names not
EASY = "https://easylist.to/easylist/easylist.txt"
EASY_NAMES = ["youtube.com", "www.youtube.com", "google.com", "www.google.com", "reddit.com", "www.reddit.com", "yahoo.com",
              "msn.com", "bing.com", "amazon.com", "stackoverflow.com", "duckduckgo.com", "example.com"]


def easylist_step():
    INFO["easylist"] = {"before": {}, "after": {}}
    for name in EASY_NAMES:
        a, resolved, o, p = dns(name)
        INFO["easylist"]["before"][name] = {"answers": a, "ping_resolved": resolved}
    adb(f"am force-stop {PKG}"); time.sleep(2)
    cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                     "items": [{"title": "EasyList", "location": EASY, "state": "DENY"}], "exceptions": []}}
    tmp = os.path.join(OUT, "hosts.json")
    json.dump(cfg, open(tmp, "w"))
    adbx(["push", tmp, f"{D}/hosts.json"], 30)
    fd = f"/data/data/{PKG}/files"
    own = root(f"stat -c %u:%g {fd}").strip()
    log(f"hosts.json: {root(f'am force-stop {PKG}; cp {D}/hosts.json {fd}/hosts.json && rm -f {fd}/hosts.json.bak && chown {own} {fd}/hosts.json && chmod 600 {fd}/hosts.json && restorecon {fd}/hosts.json; cat {fd}/hosts.json')}")
    adb("logcat -c")
    if not start_vpn(PKG):
        athena_log("easylist"); save("fail: vpn not started with EasyList"); sys.exit(0)
    loaded = None
    for i in range(120):  # the list is downloaded by the update worker MainActivity enqueues, then loaded
        l = adb("logcat -d -s Athena:* | grep -E 'easylist.txt: Loaded|Domain rules loaded' | tail -3", 20)
        if "easylist.txt: Loaded" in l and "Domain rules loaded" in l.split("easylist.txt: Loaded")[-1]:
            loaded = l; break
        time.sleep(3)
    log(f"EasyList loaded: {loaded}")
    INFO["easylist"]["loaded"] = loaded
    time.sleep(5)
    for name in EASY_NAMES:
        a, resolved, o, p = dns(name)
        blk = adb(f"logcat -d -s Athena:* | grep -c 'Blocked {name}$'", 20)
        INFO["easylist"]["after"][name] = {"answers": a, "ping_resolved": resolved, "athena_blocked_lines": blk}
        log(f"EASYLIST {name}: {'BLOCKED' if a <= 0 and not resolved else 'resolves'} answers={a} ping={resolved} athena_blocked={blk}")
    athena_log("easylist")

# ---------------- probes ----------------
def probe_tcp(uid, label):
    o = adb(f"su {uid} {D}/netprobe tcp {A.server} {A.http_port}", 30)
    log(f"PROBE tcp {label} uid={uid}: {o}")
    return o.rstrip().endswith("PASS"), o


def dns(name):
    o = adb(f"{D}/netprobe dns 198.18.0.1 {name}", 30)
    m = re.search(r"answers (-?\d+)", o)
    a = int(m.group(1)) if m else -1
    p = adb(f"ping -c1 -W2 {name} 2>&1 | head -1", 20)
    resolved = bool(re.search(r"PING \S+ \(\d+\.\d+\.\d+\.\d+\)", p))
    log(f"DNS {name}: {o} | ping: {p}")
    return a, resolved, o, p


def dns_checks(step, expect_rules):
    for name, blocked in DNS_NAMES.items():
        a, resolved, o, p = dns(name)
        exp_block = blocked and expect_rules
        ok = (a <= 0 and not resolved) if exp_block else (a > 0 and resolved)
        check(step, f"dns {name} {'blocked' if exp_block else 'resolves'}", ok, f"{o} | {p}")


def download(step):
    if not A.blob_size:
        return
    t = time.time()
    o = adb(f"cd {D} && rm -f body.bin && TOTAL={A.blob_size + 4096} STALL_S=20 OUT={D}/body.bin ./slowread {A.server} "
            f"{A.http_port} {A.server} {A.blob} fast | tail -3", 300)
    lp = os.path.join(OUT, "body.bin")  # old toyboxes have no sha256sum: hash on the runner
    adbx(["pull", f"{D}/body.bin", lp], 120)
    sha = ""
    if os.path.exists(lp):
        b = open(lp, "rb").read()
        sha = hashlib.sha256(b[-A.blob_size:]).hexdigest() if len(b) >= A.blob_size else ""
        os.remove(lp)
    m = re.search(r"RESULT total=(\d+) secs=([\d.]+)", o)
    check(step, "download sha256", sha == A.blob_sha, f"{round(time.time() - t, 1)} s, {m.group(0) if m else o[-200:]}")


def athena_log(tag):
    p = os.path.join(OUT, f"logcat-{tag}.txt")
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, p)
    keep = []
    with open(p, errors="replace") as f:
        for l in f:
            if re.search(r"\[(Pkg|Rules|UI)\]|Reconcil|CustomDomain|DNS_BLOCKED|FATAL EXCEPTION|Fatal signal", l):
                keep.append(l.rstrip()[:300])
    open(os.path.join(OUT, f"athena-{tag}.txt"), "w").write("\n".join(keep) + "\n")
    crash = sum(1 for l in keep if re.search(r"FATAL EXCEPTION|Fatal signal", l))
    INFO.setdefault("crash_lines", 0)
    INFO["crash_lines"] += crash
    adb("logcat -c")
    return keep


def ui_alive():
    return "MainActivity" in adb("dumpsys activity activities | grep -E 'Hist|ActivityRecord' | grep MainActivity")


def blocked_checks(step, uid, row0):
    r, _ = row(step)
    keep = bool(r) and r["wifi"] == 0 and r["cell"] == 0 and r["pinned"] == 1
    check(step, "row kept (wifi=0 cell=0 pinned=1)", keep, str(r))
    if r and uid:
        check(step, "row uid = package uid", str(r["uid"]) == str(uid), f"row {r['uid']} pm {uid}")
    ok, o = probe_tcp(uid, step)
    check(step, "probe app blocked", not ok and o.startswith("tcp "), o)
    if PKG.endswith(".debug"):  # Athena itself dropped the SYN (and not, e.g., Android's background network block)
        l = [x for x in adb(f"logcat -d -s Athena:D | grep 'TCP uid={uid} '", 60).splitlines() if "-> " in x]
        check(step, "Athena dropped the probe SYN by AppRule", any("DROP by=AppRule" in x for x in l) and not any("ACCEPT" in x for x in l[-2:]),
              (l[-1][-140:] if l else "no [Pkt] line for the probe uid"))
    ok, o = probe_tcp(2000, step + "-shell")
    check(step, "shell allowed", ok, o)
    check(step, "VPN up", vpn_up(), "")
    return r


# ================= main =================
log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("abi", "ro.product.cpu.abi"))}
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "input keyevent 82", "logcat -G 16M"):
    adb(c)
INFO["root"] = adb("su 0 id").startswith("uid=0")
if not INFO["root"]:
    save("fail: no su on this image"); sys.exit(0)
adb(f"mkdir -p {D} && chmod 777 {D}")
for b in ("slowread", "netprobe"):
    log(f"push {b}: {adbx(['push', os.path.join(HERE, b), f'{D}/{b}'], 60)}")
    adb(f"chmod 755 {D}/{b}")
log(f"install athena: {adbx(['install', '-r', '-g', A.apk], 300)[-200:]}")
log(f"install probe: {adbx(['install', '-r', A.probe_apk], 120)[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    save("fail: install"); sys.exit(0)
PKG, UID = mm[0]
P1 = pkg_uid(PROBE)
adb(f"dumpsys deviceidle whitelist +{PROBE}")  # Android 15+ blocks the network of a never-started app in the background
INFO.update(pkg=PKG, uid=UID, probe_uid1=P1, version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip())
log(f"athena {PKG} uid {UID}, probe uid {P1}")
for c in (f"appops set {PKG} ACTIVATE_VPN allow", f"dumpsys deviceidle whitelist +{PKG}",
          f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow", f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
    adb(c)
log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 120)[-120:]}")
time.sleep(3)
adb("logcat -c")

# base: VPN on, nothing blocked yet
if not start_vpn(PKG):
    athena_log("base"); save("fail: vpn not started"); sys.exit(0)
time.sleep(6)
INFO["route"] = adb(f"ip route get {A.server} uid 2000 2>&1 | head -1")
INFO["tun"] = adb("ip -o -4 addr show | grep tun")
log(f"route {INFO['route']} tun {INFO['tun']}")
download("base")
ok, o = probe_tcp(P1, "base")
check("base", "probe app allowed before the rule", ok, o)
dns_checks("base", False)
r0, _ = row("base")
INFO["steps"]["base"] = {"row": r0}
athena_log("base")
if A.easylist:
    easylist_step()
    save("done"); sys.exit(0)

# rule: probe blocked + pinned, custom block domains, VPN on again
db_write("rule", P1)
time.sleep(2)
if not start_vpn(PKG):
    athena_log("rule"); save("fail: vpn not restarted after the db write"); sys.exit(0)
time.sleep(6)
blocked_checks("rule", P1, r0)
dns_checks("rule", True)
download("rule")
athena_log("rule")

# upd1: UI alive (MainActivity open, then HOME), adb install -r of probe v2
adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(4); adb("input keyevent KEYCODE_HOME"); time.sleep(2)
INFO["steps"]["upd1"] = {"ui_alive": ui_alive()}
log(f"upd1 ui alive={INFO['steps']['upd1']['ui_alive']}: install -r {adbx(['install', '-r', A.probe_apk2], 120)[-120:]}")
time.sleep(10)
blocked_checks("upd1", pkg_uid(PROBE), r0)
INFO["steps"]["upd1"]["log"] = [l for l in athena_log("upd1") if PROBE in l][-12:]

# upd2: UI dead (BACK until MainActivity finished), adb install -r again
adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
for i in range(5):
    adb("input keyevent KEYCODE_BACK"); time.sleep(0.8)
    f = focus()
    if PKG not in f and "Disable Firewall" not in f:
        break
time.sleep(2)
INFO["steps"]["upd2"] = {"ui_alive": ui_alive(), "pid": adb(f"pidof {PKG}")}
log(f"upd2 ui alive={INFO['steps']['upd2']['ui_alive']}: install -r {adbx(['install', '-r', A.probe_apk2], 120)[-120:]}")
time.sleep(10)
blocked_checks("upd2", pkg_uid(PROBE), r0)
INFO["steps"]["upd2"]["log"] = [l for l in athena_log("upd2") if PROBE in l][-12:]

# reuid: Athena stopped, probe uninstalled + installed (new uid), VPN on
adb(f"am force-stop {PKG}"); time.sleep(2)
log(f"reuid uninstall: {adbx(['uninstall', PROBE], 120)}")
log(f"reuid install: {adbx(['install', A.probe_apk], 120)[-120:]}")
P2 = pkg_uid(PROBE)
adb(f"dumpsys deviceidle whitelist +{PROBE}")
INFO["probe_uid2"] = P2
log(f"probe uid {P1} -> {P2}")
if not start_vpn(PKG):
    athena_log("reuid"); save("fail: vpn not restarted for reuid"); sys.exit(0)
time.sleep(6)
check("reuid", "new uid differs", P2 != P1, f"{P1} -> {P2}", info=True)
blocked_checks("reuid", P2, r0)
INFO["steps"]["reuid"] = {"log": [l for l in athena_log("reuid") if re.search(r"Reconcil|" + re.escape(PROBE), l)][-12:]}

# rm: real uninstall while the VPN runs: the row goes (informational)
log(f"rm uninstall: {adbx(['uninstall', PROBE], 120)}")
time.sleep(8)
r, _ = row("rm")
check("rm", "row deleted on a real uninstall", r is None, str(r), info=True)
check("rm", "VPN up at the end", vpn_up(), "")
INFO["pid_end"] = adb(f"pidof {PKG}")
athena_log("rm")
save("ok")

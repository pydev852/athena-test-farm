#!/usr/bin/env python3
"""upgraderun: is the firewall still running after an update, on one rooted google_apis emulator?

usage: upgraderun.py --old OLD.apk|"" --new NEW.apk --probe-dir DIR --scenario S --out DIR [--shizuku-apk APK]

The old build is installed and set up through its own UI (shield -> "Use VPN" / "Use Root" / "Use Shizuku (Limited)"),
with two probe apps: pa allowed, pb blocked on Wi-Fi and mobile data (rows written into its database). Then the new
build is installed over it with `adb install -r` (MY_PACKAGE_REPLACED, as a Play update) while Athena is in the
background. Checked: the firewall state after the update without opening Athena (VPN up / root rules / chain 3),
pb's real traffic (netprobe tcp to the runner as pb's uid), Settings.firewallRunning(+Unknown), the root rules during
the update (sampled every ~0.2 s: the jump to EasyApps never missing), and after opening Athena the shield.

Scenarios ("<old>-<mode>-<state>"):
  old180-vpn-on / old180-vpn-off      1.80 in VPN mode, firewall on / on then off
  old180-root-on / old180-root-off    1.80 in root mode (farmsu, writable systemless hosts), on / on then off
  old180-shizuku-on / -off            1.80 in Shizuku mode (Shizuku 13.6.0 started over adb), on / on then off
  main-vpn-on / main-vpn-off          main ec81167 (already saves firewallRunning) in VPN mode
  fresh                               only the new build: first start, nothing migrated, firewall off
"""
import argparse, json, os, re, sqlite3, subprocess, sys, threading, time

ACT = "com.kin.athena.presentation.MainActivity"
PKG = "com.kin.athena"
SZ = "moe.shizuku.privileged.api"
SERVER = "203.0.113.1"; PORT = 8080
D = "/data/local/tmp/sz"
PROBES = {"pa": "ProbeA", "pb": "ProbeB"}

ap = argparse.ArgumentParser()
ap.add_argument("--old", default="")
ap.add_argument("--new", required=True)
ap.add_argument("--probe-dir", required=True)
ap.add_argument("--scenario", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--shizuku-apk", default="")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "shot", "ipt"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
SC = A.scenario
MODE = "root" if "-root-" in SC else ("shizuku" if "-shizuku-" in SC else "vpn")
WANT_ON = SC.endswith("-on")
INFO = {"scenario": SC, "mode": MODE, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"),
        "checks": [], "steps": {}}
UID = None
UIDS = {}


def log(msg):
    l = f"{time.time() - T0:8.1f} {time.strftime('%H:%M:%S')} {msg}"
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
    q = cmd.replace("'", "'\\''")
    return adb(f"su 0 sh -c '{q}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


def check(name, ok, detail, expect=""):
    INFO["checks"].append({"name": name, "ok": bool(ok), "expect": expect, "detail": detail})
    log(f"CHECK {name} {'PASS' if ok else 'FAIL'}: {detail}")
    save("running")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def screen():
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    return (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)


UIN = [0]


def uidump(tag=""):
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{i:03d}{('-' + tag) if tag else ''}.xml"), "w").write(x + "\n")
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


def find(nodes, ts, contains=False):
    for t in ts:
        for n in nodes:
            for k in ("text", "content-desc"):
                v = n.get(k, "").strip().lower()
                if (t.lower() in v) if contains else (v == t.lower()):
                    return n, t
    return None, None


def tapn(n, why):
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2}")


SHOTS = [0]


def shot(tag):
    SHOTS[0] += 1
    p = os.path.join(OUT, "shot", f"{SHOTS[0]:02d}-{tag}.png")
    adbx(["exec-out", "screencap", "-p"], 30, p)
    return p


def open_athena():
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(3)


def home():
    adb("input keyevent KEYCODE_HOME"); time.sleep(1)


def shield_node(nodes):
    W, H = screen()
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def shield_class(nodes, p):
    n = shield_node(nodes)
    if not n:
        return "no-shield", None
    try:
        from PIL import Image
        im = Image.open(p).convert("RGB")
        x1, y1, x2, y2 = n["b"]
        bg = im.getpixel((x1 + 2, y1 + 2))
        px = [im.getpixel((x, y)) for x in range(x1, x2, 2) for y in range(y1, y2, 2)]
        px = [q for q in px if sum(abs(q[i] - bg[i]) for i in range(3)) > 60]
        if not px:
            return "flat", bg
        px.sort(key=lambda q: max(q) - min(q), reverse=True)
        top = px[:max(5, len(px) // 5)]
        rgb = tuple(sum(q[i] for q in top) // len(top) for i in range(3))
        r, g, b = rgb
        return ("red" if r > g + 50 and r > b + 30 else ("grey" if max(rgb) - min(rgb) < 25 else "colour")), rgb
    except Exception as e:
        return f"pil-error {e}", None


def handle_common(nodes, f):
    anr, _ = find(nodes, ["Wait"])
    if anr and any("isn't responding" in (n.get("text") or "") for n in nodes):
        tapn(anr, "ANR Wait"); return True
    if SZ in f or any(n.get("package") == SZ for n in nodes):
        n, t = find(nodes, ["Allow all the time", "Allow", "ALLOW ALL THE TIME", "ALLOW"])
        if n:
            tapn(n, "shizuku permission " + t); return True
    if "GrantPermissions" in f or "permissioncontroller" in f or "packageinstaller" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
        if n:
            tapn(n, "permission " + t); return True
    if "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "OK", "Yes", "YES"])
        if n:
            tapn(n, "battery " + t); return True
    if "com.android.vpndialogs" in f:
        n, t = find(nodes, ["OK", "Allow"])
        if n:
            tapn(n, "vpn consent " + t); return True
    return False


# ---------------- state ----------------
def vpn_up():
    o = adb("dumpsys connectivity 2>/dev/null | grep -E 'NetworkAgentInfo.*VPN' | head -3", 30)
    return bool(o.strip()) and ("tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun") or (UID and UID in o))


def easy():
    """(EasyApps lines v4, jumps from OUTPUT v4, EasyApps-both chain present = the new format)"""
    o = root("iptables -w -S 2>/dev/null", 30)
    lines = o.splitlines()
    return (sum("EasyApps" in l for l in lines), sum(l.startswith("-A OUTPUT -j EasyApps") for l in lines),
            any(l.startswith("-N EasyApps-both") for l in lines))


def ipt(tag):
    o = root("for t in iptables ip6tables; do echo @@$t; $t -w -S; echo @@$t-nat; $t -w -t nat -S; done", 90)
    open(os.path.join(OUT, "ipt", f"{tag}.txt"), "w").write(o + "\n")
    return o


def chain():
    o = adb("cmd connectivity get-chain3-enabled 2>&1", 30)
    if re.search(r"Unknown command|unknown command", o):
        m = re.search(r"ownerMatch configuration: *\d*([^\n]*)", adb("dumpsys connectivity trafficcontroller 2>&1 | grep -m1 'ownerMatch configuration'", 30))
        if m:
            return "enabled" if "OEM_DENY_3_MATCH" in m.group(1).split() else "disabled"
        return "unknown"
    return "enabled" if re.search(r"enabled|true", o.splitlines()[-1] if o else "", re.I) and "disabled" not in o.lower() else "disabled"


def pkg_net(p):
    o = adb(f"cmd connectivity get-package-networking-enabled org.athenafarm.{p} 2>&1", 30)
    return o.splitlines()[-1][:60] if o else "(empty)"


def probe(p):
    """real TCP + HTTP GET from probe p's uid to the runner: open / blocked"""
    u = UIDS[p]
    o = adb(f"su {u},{u},3003 {D}/netprobe tcp {SERVER} {PORT} 2>&1", 40)
    if not o.rstrip().endswith("PASS") and "in progress" in o:
        time.sleep(3)
        o = adb(f"su {u},{u},3003 {D}/netprobe tcp {SERVER} {PORT} 2>&1", 40)
    return "open" if o.rstrip().endswith("PASS") else "blocked", o[-80:]


def fw_on():
    if MODE == "vpn":
        return vpn_up()
    if MODE == "root":
        return easy()[1] > 0
    # 1.80 enables chain 3 at start and denies an app only when its row is toggled while on
    return chain() == "enabled"


# ---------------- DataStore / DB ----------------
def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s; s += 7
        if not c & 0x80:
            return r, i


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


def settings(tag):
    p = f"/data/data/{PKG}/files/datastore/settings.preferences_pb"
    root(f"cp {p} {D}/sp.{tag} 2>/dev/null && chmod 666 {D}/sp.{tag}")
    lp = os.path.join(OUT, f"settings-{tag}.pb")
    adbx(["pull", f"{D}/sp.{tag}", lp], 30)
    r = {}
    if os.path.exists(lp):
        for k, v in pb_entries(open(lp, "rb").read()):
            if v and v[0] == 0x08:
                r[k] = bool(v[1])
            elif v and v[0] == 0x2a:
                r[k] = v[2:].decode(errors="replace")[:40]
            else:
                r[k] = (v or b"").hex()[:16]
    keys = {k: r.get(k, "(missing)") for k in ("firewallRunning", "firewallRunningUnknown", "useRootMode", "useShizukuMode",
                                                 "rootRulesInstalled", "rootBootId", "shizukuOwnedAppIds", "startOnBoot")}
    log(f"SETTINGS {tag}: {keys} ({len(r)} keys)")
    INFO["steps"].setdefault(tag, {})["settings"] = keys
    return r


def db_dir():
    return f"/data/data/{PKG}/databases"


def db_write_rules():
    """pb blocked on Wi-Fi and mobile data, pa allowed"""
    adb(f"am force-stop {PKG}"); time.sleep(2)
    root(f"rm -rf {D}/db; mkdir -p {D}/db; for f in packages packages-wal packages-shm; do "
         f"[ -f {db_dir()}/$f ] && cp {db_dir()}/$f {D}/db/; done; chmod 777 {D}/db; chmod 666 {D}/db/*")
    local = os.path.join(OUT, "db"); os.makedirs(local, exist_ok=True)
    for f in ("packages", "packages-wal", "packages-shm"):
        adbx(["pull", f"{D}/db/{f}", os.path.join(local, f)], 60)
    p = os.path.join(local, "packages")
    c = sqlite3.connect(p)
    now = int(time.time() * 1000)
    for pk, (wifi, cell) in {"pa": (1, 1), "pb": (0, 0)}.items():
        pkg = f"org.athenafarm.{pk}"
        n = c.execute("UPDATE applications SET internet_access=?, cellular_access=? WHERE package_id=?", (wifi, cell, pkg)).rowcount
        if n == 0:
            c.execute("INSERT INTO applications (package_id, uid, system_app, internet_access, cellular_access, bypass_vpn, "
                      "uses_google_play_services, display_name, last_updated, requires_network, is_pinned) "
                      "VALUES (?, ?, 0, ?, ?, 0, 0, ?, ?, 1, 0)", (pkg, int(UIDS[pk]), wifi, cell, PROBES[pk], now))
        log(f"DB rule {pkg} wifi={wifi} cell={cell} (row existed: {n > 0})")
    c.commit(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
    for f in ("-wal", "-shm"):
        if os.path.exists(p + f):
            os.remove(p + f)
    adbx(["push", p, f"{D}/db/packages.new"], 60)
    own = root(f"stat -c %u:%g {db_dir()}").strip()
    o = root(f"am force-stop {PKG}; cp {D}/db/packages.new {db_dir()}/packages && rm -f {db_dir()}/packages-wal {db_dir()}/packages-shm && "
             f"chown {own} {db_dir()}/packages && chmod 660 {db_dir()}/packages && restorecon {db_dir()}/packages; am force-stop {PKG}")
    log(f"DB write: {o[-200:]}")


def db_rules(tag):
    root(f"rm -rf {D}/dbr; mkdir -p {D}/dbr; for f in packages packages-wal packages-shm; do "
         f"[ -f {db_dir()}/$f ] && cp {db_dir()}/$f {D}/dbr/; done; chmod 777 {D}/dbr; chmod 666 {D}/dbr/*")
    local = os.path.join(OUT, "db-" + tag); os.makedirs(local, exist_ok=True)
    for f in ("packages", "packages-wal", "packages-shm"):
        adbx(["pull", f"{D}/dbr/{f}", os.path.join(local, f)], 60)
    try:
        c = sqlite3.connect(os.path.join(local, "packages"))
        r = {pk: c.execute("SELECT internet_access, cellular_access FROM applications WHERE package_id=?",
                           (f"org.athenafarm.{pk}",)).fetchone() for pk in PROBES}
        c.close()
    except sqlite3.Error as e:
        r = {"error": str(e)}
    log(f"DB {tag}: {r}")
    return r


def logcat(tag):
    p = os.path.join(OUT, f"logcat-{tag}.txt")
    adbx(["logcat", "-d", "-v", "time", "-b", "all"], 180, p)
    keep = []
    try:
        for l in open(p, errors="replace"):
            if re.search(r"Athena|FATAL|AndroidRuntime|ActivityManager.*(athena|Killing|Start proc)|PackageManager.*athena", l):
                keep.append(l.rstrip()[:400])
    except OSError:
        pass
    open(os.path.join(OUT, f"athena-{tag}.txt"), "w").write("\n".join(keep) + "\n")
    fatal = [l for l in keep if re.search(r"FATAL EXCEPTION|Fatal signal|Process: com\.kin\.athena", l)][:10]
    INFO.setdefault("fatal", {})[tag] = fatal
    return keep


# ---------------- root / Shizuku setup ----------------
def su_install():
    here = os.path.dirname(os.path.abspath(__file__))
    adbx(["push", os.path.join(here, "farmsu"), f"{D}/farmsu"], 60)
    adb(f"chmod 755 {D}/farmsu")
    out = {"selinux": adb("su 0 setenforce 0 2>&1; getenforce")}
    out["daemon"] = adb(f"su 0 {D}/farmsu --daemon {D} 2>&1", 30)
    out["mount"] = adb(f"su 0 sh -c 'rm -rf {D}/xbin; mkdir {D}/xbin; cp -a /system/xbin/. {D}/xbin/; rm -f {D}/xbin/su; "
                       f"cp {D}/farmsu {D}/xbin/su; chown -R 0:0 {D}/xbin; chmod 755 {D}/xbin {D}/xbin/su; "
                       f"chcon -R u:object_r:system_file:s0 {D}/xbin; mount -o bind {D}/xbin /system/xbin' 2>&1", 30)
    zp = adb("pidof zygote64 || pidof zygote").split()
    if zp:
        vis = adb(f"su 0 sh -c 'grep -c \" /system/xbin \" /proc/{zp[0]}/mountinfo' 2>&1")
        if vis.strip() in ("", "0"):
            out["nsenter"] = adb(f"su 0 sh -c 'nsenter -t {zp[0]} -m -- mount -o bind {D}/xbin /system/xbin' 2>&1")
    # 1.80 refuses root mode with a blocklist when /system/etc/hosts can't be written: a "systemless hosts" mount
    out["hosts"] = root(f"cp /system/etc/hosts {D}/hosts.rw && chmod 644 {D}/hosts.rw && chcon u:object_r:system_file:s0 {D}/hosts.rw && "
                        f"mount -o bind {D}/hosts.rw /system/etc/hosts; echo rc=$?")
    out["daemon_up"] = "@farmsu" in adb("cat /proc/net/unix 2>/dev/null | grep -m1 @farmsu")
    out["app_su"] = adb(f"su {UIDS['pa']} /system/xbin/su -c id 2>&1", 30)[:80]
    INFO["su"] = out
    log(f"SU install: {out}")
    return out["daemon_up"] and "uid=0" in out["app_su"]


def sz_server_pid():
    for l in adb("ps -A -o PID,USER,NAME 2>/dev/null").splitlines():
        if "shizuku_server" in l:
            return l.split()[0]
    return None


def sz_start():
    comp = adb(f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {SZ} | tail -1")
    adb(f"am start -W -n {comp}", 60); time.sleep(5)
    home()
    if not sz_server_pid():
        lib = re.search(r"legacyNativeLibraryDir=(\S+)", adb(f"dumpsys package {SZ} | grep -m1 legacyNativeLibraryDir"))
        abi = adb("getprop ro.product.cpu.abi")
        if lib:
            adb(f"{lib.group(1)}/{abi}/libshizuku.so", 120)
    time.sleep(3)
    pid = sz_server_pid()
    log(f"SHIZUKU server pid={pid}")
    return pid


# ---------------- start / stop through the UI ----------------
def start_fw(why):
    label = {"vpn": "Use VPN", "root": "Use Root", "shizuku": "Use Shizuku"}[MODE]
    log(f"START {MODE} ({why})")
    open_athena()
    tapped = 0; picked = False; last_tap = -10
    for i in range(36):
        if fw_on():
            time.sleep(3)
            if MODE == "root":
                wait_rules()
            log(f"START {MODE}: on after {i} rounds")
            return True
        f = focus(); nodes = uidump("start"); tx = texts(nodes)
        log(f"UI {i} focus={f[-70:]} texts={tx[:14]}")
        if handle_common(nodes, f):
            time.sleep(2.5); continue
        if PKG not in f:
            open_athena(); continue
        n, t = find(nodes, [label], contains=True)
        if n:
            tapn(n, "sheet " + t); picked = True; time.sleep(4); continue
        if any("Disable Firewall" in t for t in tx):
            n, _ = find(nodes, ["Cancel"])
            if n:
                tapn(n, "keep on: Cancel"); time.sleep(2); continue
        n, t = find(nodes, ["Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Got it", "OK", "Done", "Skip"])
        if n and not any("Use VPN" in x for x in tx):
            tapn(n, "athena " + t); time.sleep(2); continue
        if tapped < 4 and i - last_tap >= 4:
            s = shield_node(nodes)
            if s:
                tapped += 1; last_tap = i; tapn(s, f"shield #{tapped}"); time.sleep(4); continue
        time.sleep(3)
    log(f"START {MODE} gave up picked={picked}")
    return fw_on()


def wait_rules(budget=120):
    t0 = time.time(); last = None; same = 0
    while time.time() - t0 < budget:
        c = easy()
        if c == last and c[1] > 0:
            same += 1
            if same >= 3:
                break
        else:
            same = 0
        last = c
        time.sleep(2)
    log(f"RULES settled: {last} after {round(time.time() - t0, 1)} s")


def stop_fw(why):
    log(f"STOP ({why})")
    open_athena()
    tapped = False
    for i in range(10):
        if not fw_on():
            break
        nodes = uidump("stop"); f = focus(); tx = texts(nodes)
        if handle_common(nodes, f):
            time.sleep(2); continue
        if any("Disable Firewall" in t for t in tx):
            n, t = find(nodes, ["Disable", "Confirm", "OK", "Yes"])
            if n:
                tapn(n, "disable: " + t); time.sleep(4); continue
        if not tapped or i % 4 == 3:
            s = shield_node(nodes)
            if s:
                tapn(s, "shield (stop)"); tapped = True; time.sleep(3); continue
        time.sleep(2)
    t0 = time.time()
    while time.time() - t0 < 40 and fw_on():
        time.sleep(2)
    off = not fw_on()
    log(f"STOP done: off={off}")
    return off


# ---------------- the update ----------------
class Sampler(threading.Thread):
    """root mode: the jump to EasyApps in OUTPUT and pb's rule, every ~0.2 s on the device, during the update"""

    def __init__(self):
        super().__init__(daemon=True)
        self.proc = None

    def run(self):
        sh = (f"rm -f {D}/samp.txt {D}/samp.stop\nwhile [ ! -f {D}/samp.stop ]; do\n"
              f"  t=$(date +%s.%N)\n  j=$(iptables -w -S OUTPUT 2>/dev/null | grep -c 'j EasyApps')\n"
              f"  b=$(iptables -w -S 2>/dev/null | grep -c 'EasyApps-both')\n  echo \"$t $j $b\" >> {D}/samp.txt\n  sleep 0.2\ndone\n")
        lp = os.path.join(OUT, "samp.sh"); open(lp, "w").write(sh)
        adbx(["push", lp, f"{D}/samp.sh"], 30)
        self.proc = subprocess.Popen(["adb", "shell", f"su 0 sh {D}/samp.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def finish(self):
        root(f"touch {D}/samp.stop"); time.sleep(1)
        if self.proc:
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        o = root(f"cat {D}/samp.txt")
        open(os.path.join(OUT, "root-samples.txt"), "w").write(o + "\n")
        rows = [l.split() for l in o.splitlines() if len(l.split()) == 3]
        return rows


def update_and_watch():
    """adb install -r of the new build with Athena in the background; the state until 60 s after"""
    home()
    samp = None
    if MODE == "root":
        samp = Sampler(); samp.start(); time.sleep(2)
    adb("logcat -c")
    t = time.time()
    o = adbx(["install", "-r", "-g", A.new], 300)
    took = round(time.time() - t, 1)
    log(f"UPDATE install -r: {o[-120:]} in {took} s")
    INFO["update"] = {"install": o[-200:], "s": took}
    first_on = None; hist = []
    t1 = time.time()
    while time.time() - t1 < 60:
        on = fw_on()
        hist.append((round(time.time() - t1, 1), on))
        if on and first_on is None:
            first_on = round(time.time() - t1, 1)
        if first_on is not None and time.time() - t1 > first_on + 10:
            break
        time.sleep(2)
    INFO["update"]["first_on_s"] = first_on
    INFO["update"]["hist"] = hist[-15:]
    log(f"UPDATE watch: first on at {first_on} s after the install; hist={hist[-8:]}")
    if MODE == "root":
        time.sleep(5)
        rows = samp.finish()
        js = [int(r[1]) for r in rows]
        new_at = next((i for i, r in enumerate(rows) if int(r[2]) > 0), None)
        INFO["update"]["root_samples"] = {"n": len(rows), "min_jumps": min(js) if js else None,
                                          "zero_jump_samples": sum(1 for j in js if j == 0),
                                          "new_format_from_sample": new_at,
                                          "span_s": round(float(rows[-1][0]) - float(rows[0][0]), 1) if rows else None}
        log(f"ROOT samples during the update: {INFO['update']['root_samples']}")
    return first_on


def shield_after_open(tag):
    open_athena(); time.sleep(4)
    nodes = uidump(tag); f = focus()
    if handle_common(nodes, f):
        time.sleep(2); nodes = uidump(tag)
    p = shot(tag)
    cls, rgb = shield_class(nodes, p)
    log(f"SHIELD {tag}: {cls} {rgb} texts={texts(nodes)[:12]}")
    return cls, rgb


# ================= main =================
def setup():
    global UID
    adbx(["wait-for-device"], 120)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"))}
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
        adb(c)
    adb(f"mkdir -p {D} && chmod 777 {D}")
    adbx(["push", os.path.join(os.path.dirname(os.path.abspath(__file__)), "netprobe"), f"{D}/netprobe"], 60)
    adb(f"chmod 755 {D}/netprobe")
    for pk in PROBES:
        log(f"install {pk}: {adbx(['install', '-r', os.path.join(A.probe_dir, f'{pk}-v1.apk')], 120)[-60:]}")
        UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
        adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    INFO["uids"] = dict(UIDS)
    INFO["baseline_probe"] = {p: probe(p) for p in PROBES}
    log(f"baseline traffic: {INFO['baseline_probe']}")
    if MODE == "root" and not su_install():
        save("fail: farmsu"); sys.exit(0)
    if MODE == "shizuku":
        log(f"install shizuku: {adbx(['install', '-r', A.shizuku_apk], 300)[-80:]}")
        if not sz_start():
            save("fail: shizuku did not start"); sys.exit(0)


def athena_prep():
    global UID
    UID = pkg_uid(PKG)
    for c in (f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow",
              f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
        adb(c)


def main():
    setup()
    if SC == "fresh":
        log(f"install new: {adbx(['install', '-r', '-g', A.new], 300)[-80:]}")
        athena_prep()
        open_athena(); time.sleep(12)
        shot("fresh-first")
        home(); time.sleep(5)
        s = settings("fresh")
        lc = logcat("fresh")
        mig = [l for l in lc if "Settings from before firewallRunning" in l]
        check("fresh: firewallRunning not set to true", s.get("firewallRunning") in (None, False), f"firewallRunning={s.get('firewallRunning', '(missing)')}",
              "missing or false")
        check("fresh: no 1.80 migration", not mig and not s.get("firewallRunningUnknown"), f"migration lines={mig[:2]} unknown={s.get('firewallRunningUnknown')}")
        check("fresh: firewall off", not vpn_up(), f"vpn_up={vpn_up()}")
        check("fresh: no crash", not INFO["fatal"].get("fresh"), str(INFO["fatal"].get("fresh"))[:200])
        save("done"); return

    log(f"install old: {adbx(['install', '-r', '-g', A.old], 300)[-80:]}")
    athena_prep()
    INFO["old_version"] = adb(f"dumpsys package {PKG} | grep -m1 versionName").strip()
    open_athena(); time.sleep(12)
    shot("old-first")
    home()
    db_write_rules()
    ok = start_fw("old")
    shot("old-started")
    check("old: firewall started", ok, f"mode={MODE} on={fw_on()}")
    if not ok:
        logcat("old-start"); save("fail: old did not start"); return
    if MODE == "root":
        ipt("old-on")
    if MODE == "shizuku":
        # What 1.80's setAppNetworking runs when pb's row is toggled while on (its start does not apply stored rows)
        log(f"1.80 deny of pb: {adb('cmd connectivity set-package-networking-enabled false org.athenafarm.pb 2>&1')}")
        INFO["steps"]["old-on"] = {"chain": chain(), "pb": pkg_net("pb"), "pa": pkg_net("pa")}
    INFO["steps"].setdefault("old-on", {})["traffic"] = {p: probe(p) for p in PROBES}
    log(f"old on: {INFO['steps']['old-on']}")
    if not WANT_ON:
        off = stop_fw("old")
        check("old: firewall stopped", off, f"on={fw_on()}")
        if MODE == "root":
            ipt("old-off")
    home(); time.sleep(5)
    settings("old")
    db_rules("old")
    logcat("old")

    first_on = update_and_watch()
    on_bg = fw_on()
    s = settings("new-bg")
    INFO["steps"].setdefault("new-bg", {})["traffic"] = {p: probe(p) for p in PROBES}
    if MODE == "root":
        ipt("new-bg")
        INFO["steps"]["new-bg"]["easy"] = easy()
        svc = adb(f"dumpsys activity services {PKG}/.service.root.service.RootConnectionService | grep -c ServiceRecord")
        INFO["steps"]["new-bg"]["root_service"] = svc.strip()
        check("root: RootConnectionService running after the update" if WANT_ON else "root: RootConnectionService not running",
              (svc.strip() not in ("", "0")) == WANT_ON, f"ServiceRecords={svc.strip()}")
    if MODE == "shizuku":
        INFO["steps"]["new-bg"].update(chain=chain(), pb=pkg_net("pb"), pa=pkg_net("pa"))
    lc = logcat("new-bg")
    mig = [l[-200:] for l in lc if "Settings from before firewallRunning" in l or "run state of 1.80" in l]
    boot = [l[-200:] for l in lc if "[Boot]" in l or "Firewall not started" in l]
    INFO["migration_lines"] = mig[:6]; INFO["boot_lines"] = boot[:6]
    log(f"migration lines: {mig[:6]}")
    tr = INFO["steps"]["new-bg"]["traffic"]
    old_main = SC.startswith("main-")
    if WANT_ON:
        check("after update: firewall running again without opening Athena", on_bg, f"on={on_bg} first_on_s={first_on}")
        check("after update: firewallRunning=true", s.get("firewallRunning") is True and not s.get("firewallRunningUnknown"),
              f"firewallRunning={s.get('firewallRunning', '(missing)')} unknown={s.get('firewallRunningUnknown', '(missing)')}")
        check("after update: pb (blocked) still blocked, pa open", tr["pb"][0] == "blocked" and tr["pa"][0] == "open", str(tr))
    else:
        check("after update: firewall stays off", not on_bg, f"on={on_bg} first_on_s={first_on}")
        check("after update: firewallRunning=false", s.get("firewallRunning") is False and not s.get("firewallRunningUnknown"),
              f"firewallRunning={s.get('firewallRunning', '(missing)')} unknown={s.get('firewallRunningUnknown', '(missing)')}")
        check("after update: both probes open", tr["pb"][0] == "open" and tr["pa"][0] == "open", str(tr))
    if old_main:
        check("main -> new: no 1.80 migration ran", not mig, str(mig[:2]))
    else:
        check("1.80 -> new: the migration ran", bool(mig), str(mig[:3]))
    if MODE == "root":
        rs = INFO["update"].get("root_samples", {})
        e = INFO["steps"]["new-bg"]["easy"]
        if WANT_ON:
            check("root: the jump to EasyApps never missing during the update", rs.get("zero_jump_samples") == 0 and rs.get("n", 0) > 10,
                  str(rs))
            check("root: 1.80's rules replaced by the new format", e[2] and e[1] == 1, f"easy={e}")
        else:
            check("root: no Athena rules left", e[0] == 0, f"easy={e}")
    if MODE == "shizuku" and WANT_ON:
        check("shizuku: chain on, pb denied", INFO["steps"]["new-bg"]["chain"] == "enabled" and re.search(r"false|deny", INFO["steps"]["new-bg"]["pb"].lower()) is not None,
              str(INFO["steps"]["new-bg"]))
    cls, rgb = shield_after_open("new-open")
    time.sleep(3)
    on_open = fw_on()
    INFO["steps"]["new-open"] = {"shield": cls, "rgb": rgb, "on": on_open, "settings": settings("new-open")}
    if WANT_ON:
        check("after opening: shield not red (on), firewall on", cls not in ("red", "no-shield") and on_open, f"shield={cls} {rgb} on={on_open}")
    else:
        check("after opening: shield red (off), firewall off", cls == "red" and not on_open, f"shield={cls} {rgb} on={on_open}")
    db = db_rules("new")
    check("rules kept (pb blocked, pa allowed)", db.get("pb") == (0, 0) and db.get("pa") == (1, 1), str(db))
    home()
    lc = logcat("new-open")
    fatal = sum((v for v in INFO["fatal"].values()), [])
    check("no crash", not fatal, str(fatal)[:300])
    save("done")


try:
    main()
except Exception as e:
    import traceback
    log("EXCEPTION " + traceback.format_exc())
    INFO["exception"] = traceback.format_exc()[-2000:]
    save("exception")

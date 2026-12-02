#!/usr/bin/env python3
"""enginerepro: tries to reproduce the Play crashes of Athena's native VPN engine on one rooted google_apis emulator
(handle_events SIGSEGV/SIGABRT, get_receive_window SIGSEGV, filter_udp_packet SIGABRT, fdsan aborts, the SIGABRT in
VpnConnectionServer.closeResources) and checks whether a build survives the same load.

usage: enginerepro.py --apk app.apk --build TAG --out DIR [--scenarios a,b] [--reps 3] [--server 203.0.113.1]

Traffic (scripts/loadgen.c, shell uid, through the VPN) runs during every scenario: fast and slow downloads that end
with close/RST/half-close/abandon, uploads into a slow reader on the runner (data stays queued in the engine), short
connection churn, UDP to an echo server and DNS bursts. Scenarios, each repeated --reps times:
  stress     heavy load only, 120 s
  toggle_am  40 fast VPN stop/start cycles through Athena's own client service (am startservice as root,
             ACTION_STOP_VPN / START_VPN, the same calls the UI makes), random gaps 0.05-1 s
  toggle_ui  40 fast off/on cycles through the UI (shield, "Disable", shield), as the S20 reproduction of #4
  clear      200 ACTION_CLEAR_SESSIONS (root am, the 1.80 network-change path) ~5/s under upload-heavy load
  wifi       12 Wi-Fi off/on and 4 mobile data off/on switches under load
  rules      40 live rule changes for the shell uid (1.80: the server's ACTION_TOGGLE_*; main: the install
             notification receiver), ending allowed
  mixed      90 s of random stop/start, clears, Wi-Fi flaps and rule changes under load
  stop5      #5 trigger from the backup's st5f.sh: per cycle a fresh process, VPN up, event thread idle in
             epoll_wait, libathena code paged out (--widen), then ACTION_STOP_VPN on the server (--cycles)
  stop4      #4 trigger from the backup's S20 run: fast server stop / client start under queued uploads, code paged
             out every other cycle (--widen) (--cycles)
  leak       fd/thread census around fast stop/start (--cycles, default 60): A_STOP then A_START with 0-0.4 s gaps under
             load; Athena's fds (total, tun, pipe, socket, anon), threads and tun links every 10 cycles and at the end
  leakui     as leak through the UI (shield, Disable, shield; FirewallManager stop/start); leakuislow waits for tun0
  monkey     6000 monkey events in Athena (seeded, no system keys/rotation) under light load
  dpadstart  M5: keys right after a new MainActivity starts (touch mode left first, as monkey's trackball does): a letter
             and 40 DPAD_DOWN while the splash screen still holds the first frame, 40 tries with 0-0.35 s delays, new
             task or monkey's launcher flags, 3/4 without an IME, two CPU spinners and light traffic
  dpadtf     M5: DPAD and editing keys in every text field reachable from Settings (home search, Network IPv4/IPv6
             dialogs, Manage IPs search, Filtering dialogs), with prefilled, typed, cleared and just-changed text
  L_<mix>    120 s of one load mix only, e.g. L_up8-many4 (kinds dl slow up many udp dns), then the TCP probe
  leakslow   as leak, but each stop waits for tun0 to go down and each start for tun0 up plus 3-5 s (no overlap)
  malformed  crafted packets written into tun0 (scripts/pktinj.c, AF_PACKET as root) for each RFC-audit case; after
             each case a TCP probe checks that the engine still forwards; a dead engine is a HANG (thread stacks with
             debuggerd), then a clear is sent to see whether the main thread blocks (ANR), and the app is restarted
A crash is any of: a Fatal signal / FATAL EXCEPTION / fdsan / abort line for Athena in the crash buffer, a new
tombstone of Athena, "ANR in" Athena, or Athena's pid changing without an lmkd kill.
"""
import argparse, json, os, random, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
CLIENT = "com.kin.athena.service.vpn.service.VpnConnectionClient"
SERVER = "com.kin.athena.service.vpn.service.VpnConnectionServer"
RECEIVER = "com.kin.athena.service.utils.receiver.InstallActionReceiver"
A_START = "com.kin.athena.START_VPN"
A_STOP = "com.kin.athena.vpn.controller.ACTION_STOP_VPN"
A_CLEAR = "com.kin.athena.vpn.controller.ACTION_CLEAR_SESSIONS"
A_TWIFI = "com.kin.athena.vpn.controller.ACTION_TOGGLE_WIFI"
X_ALLOWED = "com.kin.athena.vpn.controller.EXTRA_ALLOWED"
D = "/data/local/tmp/er"
LOAD = "dl:4 slow:3 up:6 many:8 udp:3 dns:2"
LOAD_UP = "dl:2 slow:2 up:10 many:4 udp:2 dns:1"
MAL_CASES = [("frag", 120), ("ihl", 80), ("ws", 60), ("flags", 140), ("udplen", 120), ("icmp", 80), ("doff4", 50),
             ("doff6", 100), ("v6ext", 40), ("fuzz", 3000), ("optzero", 3)]

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--server", default="203.0.113.1")
ap.add_argument("--scenarios", default="stress,toggle_am,toggle_ui,clear,wifi,rules,mixed,malformed")
ap.add_argument("--reps", type=int, default=3)
ap.add_argument("--cycles", type=int, default=30, help="cycles of stop5/stop4")
ap.add_argument("--widen", type=int, default=1, help="page out libathena code before each stop (stop5/stop4)")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "crash", "logs"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "runs": []}


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL,
                           errors="replace")
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbx(args, to=120, out=None):
    try:
        if out:
            with open(out, "wb") as f:
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL, errors="replace")
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb(f"su 0 sh -c '{cmd}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


# ---------------- VPN state and the UI start (focus-gated taps, as in tunfault.py) ----------------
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
    return nets


def vpn_up():
    return [k for k, o in vpns().items() if o in (UID, "")]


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
    if i < 200:
        open(os.path.join(OUT, "ui", f"ui-{i:03d}.xml"), "w").write(x + "\n")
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


def center(n):
    x1, y1, x2, y2 = n["b"]
    return (x1 + x2) // 2, (y1 + y2) // 2


def tap(pkg_pat, n, why, fg=""):
    f = focus()
    if pkg_pat not in f and pkg_pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x, y = center(n)
    adb(f"input tap {x} {y}")
    log(f"TAP {why} at {x},{y} ({f})")
    return True


W, H = 1080, 2400


def shield_node(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def start_vpn_ui():
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(3)
    shield_taps = 0; relaunches = 0
    for i in range(60):
        f = focus()
        up = vpn_up()
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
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
            x, y = center(anr); adb(f"input tap {x} {y}"); log("TAP Wait on an ANR dialog")
        elif "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: tap("com.android.vpndialogs", n, "vpn-consent " + t, fg)
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
            if n: tap("permissioncontroller", n, "permission " + t, fg)
        elif "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "OK"])
            if n: tap("com.android.settings", n, "battery " + t, fg)
        elif PKG in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(PKG, n, "keep firewall on: Cancel", fg)
        elif PKG in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am force-stop {PKG}"); time.sleep(1); adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(5)
        elif PKG in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(PKG, n, "athena " + t, fg)
            elif not up:
                s = shield_node(nodes)
                if s:
                    shield_taps += 1; tap(PKG, s, f"shield #{shield_taps} {s.get('bounds')}", fg)
                    time.sleep(3)
                else:
                    log("no shield candidate")
                    if fg != PKG and relaunches < 3:
                        relaunches += 1; shield_taps = 0
                        adb(f"am force-stop {PKG}"); time.sleep(1); adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(5)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {PKG}/{ACT}", 60)
        time.sleep(2.5)
    return bool(vpn_up())


def am_client(action):
    return root(f"am startservice -n {PKG}/{CLIENT} -a {action}", 30)


def ensure_vpn(why):
    if vpn_up():
        return True
    o = am_client(A_START)
    for _ in range(20):
        time.sleep(1)
        if vpn_up():
            log(f"VPN up again via am START_VPN ({why})")
            return True
    log(f"am START_VPN did not bring the VPN up ({why}): {o[-200:]}; trying the UI")
    ok = start_vpn_ui()
    adb("input keyevent KEYCODE_HOME")
    return ok


# ---------------- crash detection ----------------
def dev_now():
    o = adb("date +%s")
    return o if o.isdigit() else str(int(time.time()))


def tombstones():
    o = root("ls /data/tombstones 2>/dev/null")
    return set(l.strip() for l in o.splitlines() if l.strip().startswith("tombstone_"))


class Watch:
    """everything that can show a crash of Athena between begin() and end()"""

    def begin(self, label):
        self.label = label
        self.t = dev_now()
        self.pid = adb(f"pidof {PKG}")
        self.tomb = tombstones()
        adb("logcat -b crash -c")

    def end(self):
        lab = self.label
        r = {"pid0": self.pid, "pid1": adb(f"pidof {PKG}")}
        crash_txt = adb(f"logcat -b crash -d -v epoch", 60)
        open(os.path.join(OUT, "crash", f"{lab}-crashbuf.txt"), "w").write(crash_txt + "\n")
        evts = adb(f"logcat -b main,system,events -d -v epoch -T {self.t}.000 2>/dev/null | grep -E "
                   f"'fdsan|ANR in |am_anr|Fatal signal|FATAL EXCEPTION|am_crash|lowmemorykiller|lmkd|am_kill|am_proc_died|"
                   f"has died|HandleUsingDestroyedMutex|destroyed mutex|AssertNoPendingException|JNI DETECTED'", 90)
        open(os.path.join(OUT, "crash", f"{lab}-events.txt"), "w").write(evts + "\n")
        crashes = parse_crashes(crash_txt)
        anrs = [l for l in evts.splitlines() if re.search(rf"ANR in {re.escape(PKG)}\b|am_anr.*{re.escape(PKG)}", l)]
        fdsan = [l for l in (crash_txt + "\n" + evts).splitlines() if "fdsan" in l and ("athena" in l or "Abort message" in l)]
        lmk = [l for l in evts.splitlines() if re.search(r"lowmemorykiller|lmkd|am_kill", l) and PKG in l]
        new_t = sorted(tombstones() - self.tomb)
        tomb_hits = []
        for t in new_t:
            txt = root(f"cat /data/tombstones/{t}", 60) if not t.endswith(".pb") else ""
            if txt and f">>> {PKG}" in txt:
                p = os.path.join(OUT, "crash", f"{lab}-{t}.txt")
                open(p, "w").write(txt + "\n")
                fr = re.findall(r"#\d\d pc \S+\s+(\S+)(?: \(([^)]*)\))?", txt)
                tomb_hits.append({"file": t, "frames": [f"{os.path.basename(a)}:{b}" for a, b in fr[:8]],
                                  "signal": (re.search(r"signal \d+ \((\w+)\)", txt) or [None, None])[1],
                                  "abort": (re.search(r"Abort message: '([^']*)'", txt) or [None, None])[1]})
        r.update(crashes=crashes, anrs=anrs[:10], fdsan=fdsan[:10], lmk=lmk[:5], tombstones=tomb_hits)
        died = r["pid0"] != r["pid1"]
        r["pid_changed"] = died
        r["crashed"] = bool(crashes or tomb_hits or anrs or fdsan)
        if died and r["pid0"] and not (crashes or tomb_hits or anrs or fdsan or lmk):
            r["pid_change_unexplained"] = True
        return r


def parse_crashes(txt):
    """Athena's crashes from the crash buffer: signal, abort message and the top frames"""
    out = []
    cur = None
    for l in txt.splitlines():
        m = re.search(r"Fatal signal (\d+) \((\w+)\).*?(?:in tid \d+ \(([^)]*)\))?, pid \d+ \(([^)]*)\)", l)
        if m:
            cur = {"kind": "native", "signal": m.group(2), "thread": m.group(3), "frames": [], "abort": None, "pkg": m.group(4)}
            out.append(cur); continue
        m = re.search(r"FATAL EXCEPTION: (.*)", l)
        if m:
            cur = {"kind": "java", "signal": None, "thread": m.group(1), "frames": [], "abort": None, "pkg": None}
            out.append(cur); continue
        if cur is None:
            continue
        m = re.search(r">>> (\S+) <<<", l)
        if m:
            cur["pkg"] = m.group(1)
        m = re.search(r"Process: (\S+), PID", l)
        if m:
            cur["pkg"] = m.group(1)
        m = re.search(r"Abort message: '([^']*)'", l)
        if m:
            cur["abort"] = m.group(1)[:300]
        m = re.search(r"#\d\d pc \S+\s+(\S+)(?: \(([^)]*)\))?", l)
        if m and len(cur["frames"]) < 10:
            cur["frames"].append(f"{os.path.basename(m.group(1))}:{(m.group(2) or '').split(' (BuildId')[0]}")
        m = re.search(r"AndroidRuntime: (.*)", l)
        if m and cur["kind"] == "java" and len(cur["frames"]) < 10 and not re.match(r"(FATAL EXCEPTION|Process: )", m.group(1)):
            cur["frames"].append(m.group(1).strip()[:160])
        m = re.search(r"Cmdline: (\S+)", l)
        if m and not cur["pkg"]:
            cur["pkg"] = m.group(1)
    return [c for c in out if (c["pkg"] or "").startswith(PKG) or (c["thread"] and "athena" in (c["pkg"] or ""))]


# ---------------- load ----------------
def load_start(secs, spec=LOAD):
    return subprocess.Popen(["adb", "shell", f"cd {D} && ./loadgen {int(secs)} {A.server} {spec}"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace")


def load_end(p):
    try:
        o = p.communicate(timeout=120)[0]
    except subprocess.TimeoutExpired:
        p.kill(); o = p.communicate()[0] + " (loadgen killed)"
        adb("pkill -f loadgen")
    st = {}
    for m in re.finditer(r"LOADGEN kind=(\w+) ops=(\d+) ok=(\d+) fail=(\d+) bytes=(\d+)", o):
        st[m.group(1)] = {"ops": int(m.group(2)), "ok": int(m.group(3)), "fail": int(m.group(4)), "bytes": int(m.group(5))}
    return st


def probe_tcp():
    o = adb(f"cd {D} && ./netprobe tcp {A.server} 8080", 30)
    return o.endswith("PASS"), o


# ---------------- scenarios ----------------
def sc_stress(r):
    p = load_start(120, "dl:6 slow:4 up:8 many:12 udp:4 dns:3")
    t = time.time()
    while time.time() - t < 125:
        time.sleep(5)
        if not adb(f"pidof {PKG}"):
            log("athena process gone during stress"); break
    r["load"] = load_end(p)


def sc_toggle_am(r, cycles=40):
    p = load_start(cycles * 3 + 30)
    time.sleep(3)
    downs = ups = 0
    for i in range(cycles):
        am_client(A_STOP)
        time.sleep(random.uniform(0.05, 1.0))
        if i < 3 and not vpn_up(): downs += 1
        am_client(A_START)
        time.sleep(random.uniform(0.3, 1.5))
        if i < 3:
            time.sleep(1.5)
            if vpn_up(): ups += 1
        if not adb(f"pidof {PKG}"):
            log(f"athena process gone at cycle {i}")
            time.sleep(2)
    r["verified_first3"] = {"down": downs, "up": ups}
    r["cycles"] = cycles
    r["load"] = load_end(p)


UI_XY = {}


def learn_ui():
    """shield and the dialog's Disable button, learned with uiautomator once per job"""
    if UI_XY:
        return True
    if not ensure_vpn("learn ui"):
        return False
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
    nodes = uidump()
    s = shield_node(nodes)
    if not s or PKG not in focus():
        log(f"learn_ui: no shield (focus {focus()})"); return False
    tap(PKG, s, "learn shield")
    time.sleep(1.5)
    nodes = uidump()
    d, t = find(nodes, ["Disable"])
    if not d:
        log(f"learn_ui: no Disable button: {[n.get('text') for n in nodes if n.get('text')][:20]}")
        n, _ = find(nodes, ["Cancel"])
        if n: tap(PKG, n, "cancel")
        return False
    tap(PKG, d, "learn Disable")
    time.sleep(2)
    down = not vpn_up()
    tap(PKG, s, "learn shield on")
    time.sleep(4)
    up = bool(vpn_up())
    log(f"learn_ui: shield {center(s)} disable {center(d)} down={down} up={up}")
    if down and up:
        UI_XY.update(shield=center(s), disable=center(d))
        return True
    return False


def sc_toggle_ui(r, cycles=40):
    if not learn_ui():
        r["skipped"] = "UI coordinates not learned"; return
    p = load_start(cycles * 3 + 30)
    sx, sy = UI_XY["shield"]; dx, dy = UI_XY["disable"]
    refused = 0
    for i in range(cycles):
        f = focus()
        if PKG not in f:
            refused += 1
            log(f"toggle_ui cycle {i}: focus {f}, relaunching instead of tapping")
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2)
            continue
        adb(f"input tap {sx} {sy}; sleep 0.5; input tap {dx} {dy}; sleep {random.choice(['0.15', '0.25', '0.6'])}; input tap {sx} {sy}; sleep 0.45")
        if not adb(f"pidof {PKG}"):
            log(f"athena process gone at cycle {i}"); time.sleep(2)
    r["cycles"] = cycles; r["refused"] = refused
    r["load"] = load_end(p)
    adb("input keyevent KEYCODE_HOME")


def sc_clear(r, n=200):
    p = load_start(n * 0.6 + 30, LOAD_UP)
    time.sleep(4)
    o = root(f"i=0; while [ $i -lt {n} ]; do am startservice -n {PKG}/{SERVER} -a {A_CLEAR} >/dev/null 2>&1; "
             f"i=$((i+1)); done; echo sent $i", n * 2 + 60)
    r["clears"] = o[-40:]
    r["load"] = load_end(p)


def sc_wifi(r):
    p = load_start(150)
    time.sleep(3)
    for i in range(12):
        adb("svc wifi disable"); time.sleep(random.uniform(0.8, 4)); adb("svc wifi enable"); time.sleep(random.uniform(3, 6))
    for i in range(4):
        adb("svc data disable"); time.sleep(random.uniform(1, 3)); adb("svc data enable"); time.sleep(random.uniform(3, 5))
    adb("svc wifi enable"); adb("svc data enable")
    r["load"] = load_end(p)


def rule_change(i):
    if NEW_RULES:
        allowed = "true" if i % 2 else "false"
        return root(f"am broadcast -n {PKG}/{RECEIVER} -a {A_TWIFI} -d package:com.android.shell --ez {X_ALLOWED} {allowed}", 30)
    return root(f"am startservice -n {PKG}/{SERVER} -a {A_TWIFI} --es packageName com.android.shell", 30)


def sc_rules(r, n=40):
    p = load_start(n * 1.5 + 30)
    time.sleep(3)
    outs = []
    for i in range(n):  # even count: 1.80 flips, main sets false/true alternately and ends allowed
        outs.append(rule_change(i)[-80:])
        time.sleep(random.uniform(0.2, 1.0))
    r["rule_out"] = outs[:2]
    r["load"] = load_end(p)


def sc_mixed(r, secs=90):
    p = load_start(secs + 30)
    t = time.time(); acts = {}; rc = 0
    while time.time() - t < secs:
        a = random.choice(["stopstart", "clear", "clear", "wifi", "rule"])
        acts[a] = acts.get(a, 0) + 1
        if a == "stopstart":
            am_client(A_STOP); time.sleep(random.uniform(0.05, 0.8)); am_client(A_START)
        elif a == "clear":
            root(f"am startservice -n {PKG}/{SERVER} -a {A_CLEAR}")
        elif a == "wifi":
            adb("svc wifi disable"); time.sleep(random.uniform(0.5, 2)); adb("svc wifi enable")
        else:
            rule_change(rc); rc += 1
        time.sleep(random.uniform(0.1, 1.2))
    if rc % 2:
        rule_change(rc)
    adb("svc wifi enable")
    r["actions"] = acts
    r["load"] = load_end(p)


def tun_info():
    o = adb("ip -o -4 addr show 2>/dev/null | grep tun")
    m = re.search(r"\d+: (tun\d+)\s+inet (\d+\.\d+\.\d+\.\d+)", o)
    return (m.group(1), m.group(2)) if m else (None, None)


def sc_malformed(r):
    cases = []
    for c, count in MAL_CASES:
        ensure_vpn(f"before {c}")
        ifn, src = tun_info()
        if not ifn:
            cases.append({"case": c, "error": "no tun"}); continue
        ok0, _ = probe_tcp()
        pid = adb(f"pidof {PKG}")
        o = root(f"{D}/pktinj {ifn} {src} {A.server} 8080 {c} {count}", 300)
        time.sleep(2)
        ok1, po = probe_tcp()
        if not ok1:
            time.sleep(3); ok1, po = probe_tcp()
        e = {"case": c, "inj": o[-160:], "alive_before": ok0, "alive_after": ok1, "pid_same": adb(f"pidof {PKG}") == pid, "probe": po[-120:]}
        if ok0 and not ok1 and e["pid_same"] and pid:
            # engine thread stuck: thread stacks, then a clear to see whether the main thread blocks behind it
            st = root(f"debuggerd -b {pid}", 120)
            open(os.path.join(OUT, "crash", f"{r['label']}-{c}-stacks.txt"), "w").write(st + "\n")
            hot = [l.strip() for l in st.splitlines() if "libathena.so" in l][:12]
            e["hang"] = True; e["athena_frames"] = hot
            cpu = adb(f"top -b -n 1 -H -p {pid} 2>/dev/null | head -14")
            e["top"] = cpu.splitlines()[-8:]
            t_clear = time.time()
            root(f"am startservice -n {PKG}/{SERVER} -a {A_CLEAR}")
            time.sleep(30)
            anr = adb(f"logcat -b main,system,events -d -v epoch -T {int(t_clear)}.000 2>/dev/null | grep -E 'ANR in {PKG}|am_anr' | head -5")
            e["anr_after_clear"] = anr.splitlines()[:3]
            if any(PKG in l for l in anr.splitlines()):
                st2 = root(f"debuggerd -j {pid} 2>/dev/null | head -400", 120)
                open(os.path.join(OUT, "crash", f"{r['label']}-{c}-anr-java.txt"), "w").write(st2 + "\n")
            adb(f"am force-stop {PKG}")
            r["forced_restart"] = True
            time.sleep(2)
            ensure_vpn(f"after hang in {c}")
        log(f"MAL {c}: {e}")
        cases.append(e)
    r["cases"] = cases



def stop_server():
    """firewall stop the way the UI's off and #5's field trigger do it: ACTION_STOP_VPN on the server (closeResources)"""
    return root(f"am startservice -n {PKG}/{SERVER} -a {A_STOP}", 30)


def tun_up():
    return "LOWER_UP" in adb("ip link show tun0 2>/dev/null")


def wait_tun(up, secs):
    t = time.time()
    while time.time() - t < secs:
        if tun_up() == up:
            return True
        time.sleep(0.1)
    return False


def epoll_idle(pid):
    """event threads (DefaultDispatch) parked in epoll_wait, as st5f.sh checks before the stop"""
    o = root(f"for t in /proc/{pid}/task/*; do read n < $t/comm; case $n in DefaultDispatch*) read w < $t/wchan; echo $w;; esac; done", 30)
    return sum(1 for l in o.splitlines() if "epoll" in l)


def cold(pid):
    return root(f"{D}/coldlib {pid}", 30) if A.widen else "off"


def sc_stop5(r, cycles=None):
    """#5 (handle_events SIGABRT, destroyed mutex): backup st5f.sh. Each cycle a fresh process with the app open, the VPN
    up and the event thread idle in epoll_wait, then the server's stop. With --widen the libathena code is paged out
    first, so the woken thread is slow to reach the lock that jni_done destroys."""
    cycles = cycles or A.cycles
    stops = idle = 0; cold_out = ""
    for i in range(cycles):
        adb(f"am force-stop {PKG}"); time.sleep(0.5)
        adb(f"am start -n {PKG}/{ACT}"); time.sleep(2)
        am_client(A_START)
        if not wait_tun(True, 15):
            log(f"stop5 cycle {i}: tun0 not up"); continue
        time.sleep(5)
        adb(f"am start -f 0x04000000 -n {PKG}/{ACT}"); time.sleep(1)
        pid = adb(f"pidof {PKG}")
        if epoll_idle(pid): idle += 1
        cold_out = cold(pid)
        stop_server()
        if wait_tun(False, 4): stops += 1
        time.sleep(0.6)
    r.update(cycles=cycles, stops_seen=stops, epoll_idle=idle, cold=cold_out[-80:])


def sc_stop4(r, cycles=None):
    """#4 (handle_events SIGSEGV, freed session walked without the lock): the S20 trigger, fast firewall off/on under
    queued uploads, done with the same server stop and client start the UI uses. Sessions are alive at every stop."""
    cycles = cycles or A.cycles
    p = load_start(cycles * 4 + 60, LOAD_UP)
    time.sleep(3)
    stops = ups = restarts = 0; cold_out = ""
    for i in range(cycles):
        if not tun_up():
            am_client(A_START)
            if wait_tun(True, 15): ups += 1
        time.sleep(random.uniform(0.4, 2.0))
        pid = adb(f"pidof {PKG}")
        if pid and i % 2 == 0:
            cold_out = cold(pid)
        stop_server()
        if wait_tun(False, 4): stops += 1
        time.sleep(random.uniform(0.05, 0.8))
        am_client(A_START)
        if wait_tun(True, 5):
            ups += 1
        else:  # a build that ignores START_VPN after the server's stop: start it the way stop5 does
            restarts += 1
            adb(f"am force-stop {PKG}"); time.sleep(0.5)
            adb(f"am start -n {PKG}/{ACT}"); time.sleep(1.5)
            am_client(A_START)
            if wait_tun(True, 15): ups += 1
    r.update(cycles=cycles, stops_seen=stops, ups=ups, restarts=restarts, cold=cold_out[-80:])
    r["load"] = load_end(p)

def fd_census():
    pid = (adb(f"pidof {PKG}").split() or [""])[0]
    c = {"pid": pid, "t": round(time.time() - T0, 1)}
    if not pid:
        return c
    fds = root(f"ls -l /proc/{pid}/fd 2>/dev/null").splitlines()
    c["fds"] = sum(1 for l in fds if "->" in l)
    for k, pat in (("tun", "/dev/tun"), ("pipe", "pipe:"), ("socket", "socket:"), ("anon", "anon_inode:")):
        c[k] = sum(1 for l in fds if pat in l)
    c["threads"] = len(root(f"ls /proc/{pid}/task 2>/dev/null").split())
    c["tun_links"] = sum(1 for l in adb("ip -o link show 2>/dev/null").splitlines() if " tun" in l)
    return c


def sc_leak(r, cycles=None, slow=False):
    cycles = A.cycles if cycles is None else cycles
    p = load_start(cycles * 2 + 90)
    time.sleep(3)
    series = [fd_census()]
    for i in range(cycles):
        am_client(A_STOP)
        if slow:  # the VPN fully down, then fully up and settled, before the next stop
            wait_tun(False, 8); time.sleep(1.0)
        else:
            time.sleep(random.uniform(0.0, 0.4))
        am_client(A_START)
        if slow:
            wait_tun(True, 10); time.sleep(random.uniform(3.0, 5.0))
        else:
            time.sleep(random.uniform(0.2, 1.2))
        if i % 10 == 9:
            time.sleep(3)
            ensure_vpn(f"leak cycle {i}")
            series.append(fd_census())
            log(f"leak census after {i + 1} cycles: {series[-1]}")
    time.sleep(5)
    ensure_vpn("leak end")
    time.sleep(3)
    series.append(fd_census())
    r.update(cycles=cycles, slow=slow, fd_series=series, fd_before=series[0], fd_after=series[-1])
    r["load"] = load_end(p)


def sc_leakui(r, cycles=None, slow=False):
    """leak census around UI off/on (shield, Disable, shield), the user's own path (FirewallManager.stop/startFirewall)"""
    cycles = A.cycles if cycles is None else cycles
    if not learn_ui():
        r["skipped"] = "UI coordinates not learned"; return
    p = load_start(cycles * (10 if slow else 3) + 90)
    sx, sy = UI_XY["shield"]; dx, dy = UI_XY["disable"]
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
    series = [fd_census()]
    refused = 0
    for i in range(cycles):
        if PKG not in focus():
            refused += 1
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2)
            continue
        if slow:
            adb(f"input tap {sx} {sy}; sleep 0.6; input tap {dx} {dy}")
            wait_tun(False, 8); time.sleep(1.0)
            adb(f"input tap {sx} {sy}")
            wait_tun(True, 10); time.sleep(random.uniform(3.0, 5.0))
        else:
            adb(f"input tap {sx} {sy}; sleep 0.5; input tap {dx} {dy}; sleep {random.choice(['0.15', '0.25', '0.6'])}; input tap {sx} {sy}; sleep 0.45")
        if i % 10 == 9:
            time.sleep(3)
            series.append(fd_census())
            log(f"leakui census after {i + 1} cycles: {series[-1]}")
    time.sleep(5)
    series.append(fd_census())
    r.update(cycles=cycles, slow=slow, refused=refused, fd_series=series, fd_before=series[0], fd_after=series[-1])
    r["load"] = load_end(p)
    adb("input keyevent KEYCODE_HOME")


def sc_load(r, name):
    """L_<kind><n>[-<kind><n>...]: 120 s of only that load mix (e.g. L_up8-many4), to find which part of `stress` hurts"""
    spec = " ".join(f"{m.group(1)}:{m.group(2)}" for m in re.finditer(r"([a-z]+)(\d+)", name[2:]))
    r["spec"] = spec
    ss = lambda: (lambda pid: len(root(f"ls /proc/{pid}/fd 2>/dev/null").split()) if pid else None)((adb("pidof system_server").split() or [""])[0])
    r["sysfd_before"] = ss()
    p = load_start(120, spec)
    t = time.time()
    while time.time() - t < 125:
        time.sleep(5)
        if not adb(f"pidof {PKG}"):
            log(f"athena process gone during {name}"); break
    r["load"] = load_end(p)
    time.sleep(3)
    r["sysfd_after"] = ss()
    r["athena_fd"] = fd_census()
    log(f"{name}: system_server fds {r['sysfd_before']} -> {r['sysfd_after']}, athena {r['athena_fd']}")


def sc_cell_load(r, name):
    """C_<kind><n>[-...]: like L_<mix>, but with Wi-Fi off, so the load runs on the emulator's cellular network"""
    adb("svc wifi disable"); time.sleep(8)
    r["net_during"] = adb("dumpsys connectivity | grep -m1 -E 'Active default network|NetworkAgentInfo.*CELLULAR' | head -c 200")
    try:
        sc_load(r, "L_" + name[2:])
    finally:
        adb("svc wifi enable"); time.sleep(10)


VOIPGEN = None


def voipgen():
    """scripts/voipgen.c, built on the runner and pushed on first use (V_call)"""
    global VOIPGEN
    if VOIPGEN is None:
        b = os.path.join(HERE, "voipgen")
        if not os.path.exists(b):
            subprocess.run(["gcc", "-O2", "-static", "-o", b, os.path.join(HERE, "voipgen.c")], check=True)
        log(f"push voipgen: {adbx(['push', b, f'{D}/voipgen'], 60)}")
        adb(f"chmod 755 {D}/voipgen")
        VOIPGEN = f"{D}/voipgen"
    return VOIPGEN


def dev_ms():
    try:
        return float(adb(f"{voipgen()} now"))
    except ValueError:
        return None


def voip_analyze(path, events, t_end):
    """Per switch window [event, next event): loss of the packets sent in it, the longest gap between echo replies,
    the time from the switch until replies come back after the outage it caused, and whether the same socket still
    gets replies at the end of the window. Plus per stream loss, RTT and jitter (mean |transit difference|)."""
    T, R, S, E = {}, {}, {}, {}
    for l in open(path, errors="replace"):
        f = l.split()
        if not f:
            continue
        if f[0] == "T":
            T[int(f[1])] = (float(f[2]), int(f[3]) / 1000.0)
        elif f[0] == "R":
            R.setdefault(int(f[1]), {})[int(f[2])] = (float(f[3]), float(f[4]))
        elif f[0] == "S":
            S[int(f[1])] = int(f[2])
        elif f[0] == "E":
            E.setdefault(int(f[1]), []).append((float(f[2]), int(f[3])))
    out = {"streams": {}, "switches": []}
    for s in sorted(T):
        rep = R.get(s, {}); n = S.get(s, 0)
        rtts = sorted(v[1] - v[0] for v in rep.values())
        seqs = sorted(rep); jit = []
        for a, b in zip(seqs, seqs[1:]):
            jit.append(abs((rep[b][1] - rep[a][1]) - (rep[b][0] - rep[a][0])))
        out["streams"][s] = {"kind": "voip" if s < 2 else "quic", "sent": n, "replies": len(rep),
                             "loss_pct": round(100.0 * (n - len(rep)) / n, 2) if n else None,
                             "rtt_p50": round(rtts[len(rtts) // 2], 1) if rtts else None,
                             "rtt_p99": round(rtts[int(len(rtts) * 0.99)], 1) if rtts else None,
                             "jitter_ms": round(sum(jit) / len(jit), 2) if jit else None,
                             "errors": len(E.get(s, [])), "errnos": sorted(set(e for _, e in E.get(s, [])))}
    for i, (label, t) in enumerate(events):
        if t is None:
            continue
        tn = events[i + 1][1] if i + 1 < len(events) and events[i + 1][1] else t_end
        w = {"event": label, "t": round(t, 1), "len_ms": round(tn - t)}
        for s in sorted(T):
            t0, per = T[s]; rep = R.get(s, {})
            k0, k1 = max(0, int((t - t0) / per) + 1), int((tn - t0) / per)
            tot = max(0, k1 - k0 + 1); lost = sum(1 for k in range(k0, k1 + 1) if k not in rep)
            recv = sorted(v[1] for v in rep.values() if t - 1000 <= v[1] <= tn)
            pts = recv + [tn]
            gaps = [(a, b) for a, b in zip([t - 1000] + recv, pts)]
            big = max(gaps, key=lambda g: g[1] - g[0]) if gaps else (t, tn)
            # Recovery: the first outage (> 300 ms without a reply) that starts within 15 s of the switch, to the first
            # reply after it, searched over the whole run (an outage can outlast a short window); None = never
            allr = sorted(v[1] for v in rep.values())
            ag = [(a, b) for a, b in zip([t - 1000] + [x for x in allr if x >= t - 1000], [x for x in allr if x >= t - 1000] + [t_end])]
            hit = [g for g in ag if g[1] - g[0] > 300 and t - 1000 <= g[0] < t + 15000 and g[1] > t]
            rec = (None if hit[0][1] >= t_end else round(hit[0][1] - t)) if hit else 0
            w[s] = {"loss_pct": round(100.0 * lost / tot, 1) if tot else None, "max_gap_ms": round(big[1] - big[0]),
                    "recovery_ms": rec, "socket_ok_at_end": any(x >= tn - 5000 for x in recv)}
        out["switches"].append(w)
    return out


def sc_call(r, cycles=3, away=30, back=30):
    """V_call: paced call-like UDP (voipgen: 2 VoIP streams of 50 pkt/s, 1 QUIC-like stream of 300 pkt/s, one
    connected socket each) while the network changes as when leaving home: Wi-Fi off -> cellular only for `away` s ->
    Wi-Fi back for `back` s, `cycles` times, then a Wi-Fi re-join with mobile data off (no network for a moment).
    Per switch: loss, longest reply gap, recovery time, same socket still working; VPN state sampled every 2 s,
    'disconnect' in notifications, Athena's reportNetworkConnectivity and default-network switches from logcat."""
    vg = voipgen()
    adb("svc wifi enable"); adb("svc data enable"); time.sleep(3)
    secs = 15 + cycles * (away + back) + 40
    dstart = adb("date +%s")
    out = f"{D}/voip.txt"
    adb(f"rm -f {out}")
    p = subprocess.Popen(["adb", "shell", f"{vg} {secs} {A.server} 9001 {out}"], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    samples, notif = [], []
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            samples.append((dev_ms(), bool(vpn_up())))
            stop.wait(2)
    th = threading.Thread(target=sample, daemon=True); th.start()
    notif.append(adb("dumpsys notification --noredact 2>/dev/null | grep -iE 'disconnect' | head -3", 30)[:300])
    events = [("start", dev_ms())]
    time.sleep(15)
    for i in range(cycles):
        events.append((f"wifi_off_{i + 1}", dev_ms())); adb("svc wifi disable")
        time.sleep(away / 2)
        notif.append(adb("dumpsys notification --noredact 2>/dev/null | grep -iE 'disconnect' | head -3", 30)[:300])
        time.sleep(away / 2)
        events.append((f"wifi_on_{i + 1}", dev_ms())); adb("svc wifi enable")
        time.sleep(back)
    adb("svc data disable"); time.sleep(3)
    events.append(("rejoin_off", dev_ms())); adb("svc wifi disable"); time.sleep(3)
    events.append(("rejoin_on", dev_ms())); adb("svc wifi enable"); time.sleep(25)
    events.append(("data_on", dev_ms())); adb("svc data enable")
    try:
        p.communicate(timeout=secs + 60)
    except subprocess.TimeoutExpired:
        p.kill(); adb("pkill -f voipgen")
    t_end = dev_ms()
    stop.set(); th.join(5)
    adb("svc wifi enable"); adb("svc data enable")
    local = os.path.join(OUT, "logs", f"voip-{r['label']}.txt")
    adbx(["pull", out, local], 60)
    try:
        r["voip"] = voip_analyze(local, events, t_end)
    except Exception as ex:
        r["voip"] = {"error": repr(ex)}
    downs = [t for (t, up), (_, prev) in zip(samples[1:], samples) if prev and not up]
    r["vpn_samples"] = len(samples)
    r["vpn_down_samples"] = sum(1 for _, up in samples if not up)
    r["vpn_down_events"] = len(downs)
    r["notif_disconnect"] = notif
    lc = adb(f"logcat -d -v epoch -b main,system -T {dstart}.000 2>/dev/null | grep -E "
             f"'Forcing reevaluation for UID {UID}|Switching to new default network|registerNetworkAgent.*ni.VPN' ", 60)
    r["athena_reports"] = lc.count(f"Forcing reevaluation for UID {UID}")
    r["default_switches"] = lc.count("Switching to new default network")
    r["vpn_agents_registered"] = len(re.findall(r"registerNetworkAgent.*ni.VPN", lc))
    v = r["voip"]
    if "streams" in v:
        sw = [w for w in v["switches"] if w["event"] != "start"]
        voip = [w[s] for w in sw for s in (0, 1) if s in w]
        quic = [w[2] for w in sw if 2 in w]
        recs = [x["recovery_ms"] for x in voip]
        kinds = {}
        for kind, pre in (("wifi_off", "wifi_off"), ("wifi_on", "wifi_on"), ("rejoin", "rejoin_off")):
            ws = [w for w in sw if w["event"].startswith(pre)]
            vs = [w[s] for w in ws for s in (0, 1) if s in w]
            rr = [x["recovery_ms"] for x in vs]
            kinds[kind] = {"voip_loss_pct": round(sum(x["loss_pct"] or 0 for x in vs) / len(vs), 2) if vs else None,
                           "voip_max_gap_ms": max((x["max_gap_ms"] for x in vs), default=None),
                           "voip_max_recovery_ms": None if None in rr else max(rr, default=None),
                           "quic_max_gap_ms": max((w[2]["max_gap_ms"] for w in ws if 2 in w), default=None)}
        r["by_kind"] = kinds
        r["summary"] = {
            "voip_loss_pct": round(sum(v["streams"][s]["loss_pct"] for s in (0, 1)) / 2, 2),
            "quic_loss_pct": v["streams"][2]["loss_pct"],
            "voip_max_gap_ms": max(x["max_gap_ms"] for x in voip),
            "quic_max_gap_ms": max(x["max_gap_ms"] for x in quic),
            "voip_max_recovery_ms": None if None in recs else max(recs),
            "voip_never_recovered": sum(1 for x in recs if x is None),
            "voip_socket_dead_at_end": sum(1 for x in voip if not x["socket_ok_at_end"]),
            "voip_jitter_ms": max(v["streams"][s]["jitter_ms"] or 0 for s in (0, 1)),
            "voip_rtt_p99": max(v["streams"][s]["rtt_p99"] or 0 for s in (0, 1))}
    log(f"V_call: {r.get('summary')} by_kind={r.get('by_kind')} reports={r['athena_reports']} switches={r['default_switches']} "
        f"vpn_down_events={r['vpn_down_events']} vpn_agents={r['vpn_agents_registered']} notif={notif}")


def sc_monkey(r, events=6000):
    """UI fuzzing: `monkey -p <pkg>` (touches, motions, navigation, rotations off, no system keys) with light load; crashes
    and ANRs of Athena are caught by Watch like in every scenario; monkey itself keeps going after a crash"""
    p = load_start(400, "dl:1 many:2 udp:1 dns:1")
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2)
    seed = random.randint(1, 10 ** 6)
    o = adb(f"monkey -p {PKG} -s {seed} --throttle 40 --pct-syskeys 0 --pct-rotation 0 --pct-anyevent 0 "
            f"--ignore-crashes --ignore-timeouts --ignore-security-exceptions --monitor-native-crashes -v {events} 2>&1 | tail -25", 420)
    r["seed"] = seed
    r["monkey_tail"] = o[-1500:]
    r["monkey_crash_lines"] = [l for l in o.splitlines() if "CRASH" in l or "ANR" in l or "NOT RESPONDING" in l][:10]
    adb("input keyevent KEYCODE_HOME")
    r["load"] = load_end(p)
    # ANR traces of this rep (Watch counts ANRs but keeps no thread dump)
    names = [n for n in root("ls -t /data/anr 2>/dev/null").split() if n][:6]
    kept = []
    for n in names:
        if n in ANR_SEEN:
            continue
        ANR_SEEN.add(n)
        t = root(f"cat /data/anr/{n}", 60)
        if PKG in t:
            fn = os.path.join(OUT, "crash", f"monkey-{r.get('rep')}-{n}.txt")
            open(fn, "w").write(t); kept.append(n)
    r["anr_traces"] = kept


def crash_count():
    return len(re.findall(r"FATAL EXCEPTION|Fatal signal", adb("logcat -b crash -d", 60)))


def sc_dpadstart(r, tries=40):
    """M5: a key typed into the auto-focused search field and DPAD keys while the splash screen of a new MainActivity
    still cancels its draws (Compose lays text out only in draw then); Android 9 gives that window key focus before its
    first frame. Three in four tries without an IME (letters reach the field at once), two CPU spinners and light traffic
    so the app list (and the splash) takes longer"""
    imes = [l.strip() for l in adb("ime list -s").splitlines() if "/" in l]
    cur = adb("settings get secure default_input_method")
    p = load_start(300, "dl:1 many:2 udp:1 dns:1")
    adb(f"for i in 1 2; do (timeout 600 sh -c 'while :; do :; done' &) ; done")
    tries_out = []
    keys = "KEYCODE_A " + " ".join(["KEYCODE_DPAD_DOWN"] * 40)
    try:
        for i in range(tries):
            noime = i % 4 != 0
            for m in imes:
                adb(f"ime {'disable' if noime else 'enable'} {m}")
            if not noime and cur and "/" in cur:
                adb(f"ime set {cur}")
            d = [0.0, 0.05, 0.1, 0.2, 0.35][i % 5]
            flags = "0x10008000" if i % 2 == 0 else "0x10200000"
            pid0 = adb(f"pidof {PKG}"); c0 = crash_count()
            adb("input keyevent KEYCODE_DPAD_UP")  # leave touch mode, as a trackball or keyboard does
            t = time.time()
            adb(f"am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f {flags} -n {PKG}/{ACT} >/dev/null; "
                f"sleep {d}; input keyevent {keys}", 90)
            keys_s = round(time.time() - t, 2)
            time.sleep(2.5)
            pid1 = adb(f"pidof {PKG}"); c1 = crash_count()
            tries_out.append({"i": i, "delay": d, "flags": flags, "ime": not noime, "keys_done_s": keys_s, "crashes": c1 - c0,
                              "pid": f"{pid0}->{pid1}"})
            log(f"dpadstart {i}: delay {d} flags {flags} ime {not noime} keys done {keys_s}s crashes {c1 - c0} pid {pid0}->{pid1}")
            adb("input keyevent KEYCODE_ESCAPE")
            if not pid1:
                adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2)
    finally:
        for m in imes:
            adb(f"ime enable {m}")
        if cur and "/" in cur:
            adb(f"ime set {cur}")
        adb("pkill -f 'while :; do :; done'")
        r["load"] = load_end(p)
    adb(f"am start -W -n {PKG}/{ACT} -f 0x10008000", 60)
    r["tries"] = tries_out
    r["crash_tries"] = sum(1 for t in tries_out if t["crashes"])
    r["crash_tries_ime"] = sum(1 for t in tries_out if t["crashes"] and t["ime"])


TF_KEYS = [
    ("prefilled", "input keyevent KEYCODE_DPAD_DOWN KEYCODE_DPAD_UP KEYCODE_DPAD_LEFT KEYCODE_DPAD_RIGHT KEYCODE_PAGE_DOWN KEYCODE_PAGE_UP"),
    ("typed", "input text ab.c1; input keyevent KEYCODE_DPAD_DOWN KEYCODE_DPAD_UP KEYCODE_DPAD_LEFT KEYCODE_DPAD_RIGHT "
              "KEYCODE_MOVE_HOME KEYCODE_DPAD_DOWN KEYCODE_MOVE_END KEYCODE_DPAD_UP KEYCODE_PAGE_DOWN KEYCODE_PAGE_UP"),
    ("type-then-dpad", "input keyevent KEYCODE_X KEYCODE_DPAD_DOWN KEYCODE_Y KEYCODE_DPAD_UP KEYCODE_DEL KEYCODE_DPAD_DOWN"),
    ("cleared", "input keyevent KEYCODE_MOVE_END " + " ".join(["KEYCODE_DEL"] * 40) +
                " KEYCODE_DPAD_DOWN KEYCODE_DPAD_UP KEYCODE_DPAD_LEFT KEYCODE_DPAD_RIGHT KEYCODE_PAGE_DOWN KEYCODE_FORWARD_DEL"),
    ("multiline", "input keyevent KEYCODE_A KEYCODE_ENTER KEYCODE_B KEYCODE_DPAD_UP KEYCODE_DPAD_DOWN KEYCODE_DPAD_DOWN KEYCODE_MOVE_HOME KEYCODE_DPAD_UP"),
    ("longpress", "input keyevent KEYCODE_C; input keyevent --longpress KEYCODE_DPAD_DOWN; "
                       "input keyevent KEYCODE_MOVE_HOME KEYCODE_FORWARD_DEL KEYCODE_FORWARD_DEL KEYCODE_DPAD_DOWN"),
]


def tf_nodes():
    return [n for n in uidump() if n.get("class") == "android.widget.EditText" and n.get("package") == PKG]


def tf_settings():
    nodes = uidump()
    w = max([x["b"][2] for x in nodes] or [W]); h = max([x["b"][3] for x in nodes] or [H])
    c = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][3] <= h * 0.16
         and x["b"][0] >= w * 0.7]
    c.sort(key=lambda x: -x["b"][0])
    return tap(PKG, c[0], "settings button") if c else False


def tf_home():
    """back to the home screen: the search field near the top"""
    for _ in range(6):
        nodes = uidump()
        if any(n.get("class") == "android.widget.EditText" and n["b"][3] <= H * 0.16 for n in nodes):
            return nodes
        if find(nodes, ["Tap the security icon to continue"])[0]:
            # first-run overlay over the whole screen: its cutout is the shield (opens the disable sheet when on)
            c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] - n["b"][0] < W // 3]
            if c and tap(PKG, c[0], "onboarding cutout"):
                time.sleep(2); adb("input keyevent KEYCODE_BACK"); time.sleep(1)
                ensure_vpn("after onboarding cutout")
                # the overlay of this activity stays until a new MainActivity reads the stored setting
                adb(f"am start -W -n {PKG}/{ACT} -f 0x10008000", 60); time.sleep(2.5)
            continue
        if PKG not in focus():
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2.5); continue
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.2)
    return uidump()


def tf_path(path):
    """home, then Settings, then each text of path in turn (a step already passed is skipped); True when the last
    step was tapped"""
    tf_home()
    if not path:
        return True
    if not tf_settings():
        return False
    time.sleep(1.5)
    for k, t in enumerate(path):
        n = None
        for _ in range(4):
            nodes = uidump()
            n, _x = find(nodes, [t])
            if n:
                break
            if k + 1 < len(path) and find(nodes, [path[k + 1]])[0]:
                break
            adb(f"input swipe {W // 2} {int(H * 0.7)} {W // 2} {int(H * 0.3)} 300"); time.sleep(1)
        if not n:
            if k + 1 < len(path):
                continue
            return False
        if not tap(PKG, n, f"'{t}'"):
            return False
        time.sleep(1.5)
    return True


TF_TARGETS = [("home search", []), ("ipv4 dialog", ["Network", "Interface IPv4"]), ("ipv6 dialog", ["Network", "Interface IPv6"]),
              ("manage ips", ["Network", "Manage IPs"]), ("custom dns", ["Filtering", "Custom DNS"]),
              ("blocked domains", ["Filtering", "Blocked Domains"]), ("domain management", ["Filtering", "Domain Management"]),
              ("custom blocklist", ["Filtering", "Custom Blocklist"])]


def sc_dpadtf(r):
    """M5: DPAD and editing keys in every text field reachable from Settings (hardware keys, Android TV / keyboards)"""
    out = []
    for name, path in TF_TARGETS:
        ok = tf_path(path)
        fields = tf_nodes() if ok else []
        res = {"target": name, "reached": ok, "fields": len(fields), "runs": []}
        for fi in range(len(fields)):
            for kname, cmd in TF_KEYS:
                fs = tf_nodes()
                if fi >= len(fs):
                    tf_path(path); fs = tf_nodes()
                if fi >= len(fs):
                    res["runs"].append({"field": fi, "keys": kname, "skipped": "field gone"}); continue
                pid0 = adb(f"pidof {PKG}"); c0 = crash_count()
                if not tap(PKG, fs[fi], f"{name} field {fi}"):
                    break
                time.sleep(0.8)
                adb(cmd, 60); time.sleep(1.2)
                c1 = crash_count(); pid1 = adb(f"pidof {PKG}")
                res["runs"].append({"field": fi, "keys": kname, "crashes": c1 - c0, "pid": f"{pid0}->{pid1}"})
                log(f"dpadtf {name} field {fi} {kname}: crashes {c1 - c0} pid {pid0}->{pid1}")
                if c1 != c0 or pid0 != pid1:
                    tf_path(path)
        out.append(res)
        log(f"dpadtf {name}: reached={ok} fields={len(fields)} crashes={sum(x.get('crashes', 0) for x in res['runs'])}")
        adb("input keyevent KEYCODE_ESCAPE")
    tf_home()
    r["targets"] = out
    r["crash_runs"] = sum(1 for t in out for x in t["runs"] if x.get("crashes"))


ANR_SEEN = set()
SC = {"stress": sc_stress, "toggle_am": sc_toggle_am, "toggle_ui": sc_toggle_ui, "clear": sc_clear, "wifi": sc_wifi,
      "rules": sc_rules, "mixed": sc_mixed, "malformed": sc_malformed, "stop5": sc_stop5, "stop4": sc_stop4, "leak": sc_leak, "leakslow": lambda r: sc_leak(r, slow=True),
      "leakui": sc_leakui, "monkey": sc_monkey, "dpadstart": sc_dpadstart, "dpadtf": sc_dpadtf, "leakuislow": lambda r: sc_leakui(r, slow=True)}

# ================= main =================
log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"))}
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data enable"):
    adb(c)
m = re.search(r"(\d+)x(\d+)", adb("wm size"))
if m:
    W, H = int(m.group(1)), int(m.group(2))
INFO["root"] = adb("su 0 id").startswith("uid=0")
if not INFO["root"]:
    save("fail: no su on this image"); sys.exit(0)
adb(f"mkdir -p {D} && chmod 777 {D}")
for b in ("loadgen", "pktinj", "netprobe", "coldlib"):
    log(f"push {b}: {adbx(['push', os.path.join(HERE, b), f'{D}/{b}'], 60)}")
    adb(f"chmod 755 {D}/{b}")
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    save("fail: install"); sys.exit(0)
PKG, UID = mm[0]
INFO.update(pkg=PKG, uid=UID, version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip())
NEW_RULES = "InstallActionReceiver" in adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 InstallActionReceiver")
INFO["rules_path"] = "receiver" if NEW_RULES else "server-toggle"
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"dumpsys deviceidle whitelist +{PKG}")
adb(f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 120)[-120:]}")
time.sleep(5)
ok = start_vpn_ui()
INFO["vpn_started"] = ok
adb("input keyevent KEYCODE_HOME")
if not ok:
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logs", "logcat-start.txt"))
    save("fail: vpn not started"); sys.exit(0)
time.sleep(5)
route = adb(f"ip route get {A.server} uid 2000 2>&1 | head -1")
INFO["route"] = route
ok0, po = probe_tcp()
INFO["probe0"] = po
log(f"route {route}; probe {po}")
save("running")

for rep in range(1, A.reps + 1):
    for sc in [s.strip() for s in A.scenarios.split(",") if s.strip()]:
        label = f"{sc}-{rep}"
        up = ensure_vpn(f"before {label}")
        r = {"scenario": sc, "rep": rep, "label": label, "vpn_up_before": up}
        w = Watch(); w.begin(label)
        t = time.time()
        log(f"=== {label} (vpn {up}, pid {w.pid})")
        try:
            SC[sc](r) if sc in SC else sc_load(r, sc) if sc.startswith("L_") else sc_cell_load(r, sc) if sc.startswith("C_") else sc_call(r) if sc.startswith("V_") else SC[sc](r)
        except Exception as ex:  # keep going: a broken scenario must not hide the others
            r["error"] = repr(ex)
            log(f"scenario error {label}: {ex!r}")
        time.sleep(3)
        r["secs"] = round(time.time() - t, 1)
        r.update(w.end())
        r["vpn_up_after"] = bool(vpn_up())
        ok1, po = probe_tcp()
        r["probe_after"] = ok1
        sig = [f"{c['signal'] or 'java'} {' < '.join(c['frames'][:4])}" for c in r["crashes"]]
        log(f"=== {label} done: crashed={r['crashed']} pid {r['pid0']}->{r['pid1']} crashes={sig} anrs={len(r['anrs'])} "
            f"fdsan={len(r['fdsan'])} tomb={len(r['tombstones'])} probe_after={ok1} load={r.get('load')}")
        INFO["runs"].append(r)
        save("running")
        if r["crashed"]:
            adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logs", f"logcat-{label}.txt"))

adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logs", "logcat-end.txt"))
open(os.path.join(OUT, "logs", "dropbox.txt"), "w").write(adb("dumpsys dropbox --print data_app_native_crash 2>/dev/null | head -400", 60) + "\n"
                                                          + adb("dumpsys dropbox 2>/dev/null | grep -E 'data_app|SYSTEM_TOMBSTONE' | tail -60", 60) + "\n")
save("ok")

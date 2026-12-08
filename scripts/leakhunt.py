#!/usr/bin/env python3
"""leakhunt: dynamic memory / fd / thread / JNI-ref leak hunt of Athena on one rooted google_apis emulator (workflow
leakhunt.yml). The APK is a debug build of Athena with LeakCanary and two debug-only hooks (LeakHuntConfig,
LeakHuntReceiver: GC and LeakCanary DUMP over a DUMP-guarded broadcast), made in a local worktree only.

usage: leakhunt.py --mode java|native|plain --apk F --libdir DIR --out DIR [--server 203.0.113.1] [--soak 60]
                   [--dummies DIR] [--probeapp APK] [--scale 1.0] [--budget 320]

Modes (one per job):
  java    LeakCanary on (dump as soon as 1 object is retained), Java heap dumps (am dumpheap) at every checkpoint,
          class histograms diffed (scripts/hprofhist.py); every stress phase
  native  malloc debug for Athena only (wrap.<pkg> LIBC_DEBUG_MALLOC_OPTIONS=backtrace), LeakCanary heap dumps off;
          native heap dumps (am dumpheap -n) and dumpsys meminfo --unreachable at every checkpoint (scripts/nheap.py);
          the engine phases (VPN cycles, list reloads, network changes, soak)
  plain   neither: clean meminfo / fd / thread numbers for every phase (no dumps, LeakCanary dumps off)
Every mode samples every 30 s: dumpsys meminfo (Java/native heap, PSS, Objects: Activities, AppContexts, binders,
death recipients), fds by type, threads by name; at checkpoints also JNI global refs (debuggerd -j) after a GC and a
60 s pause of the traffic.

Traffic (shell uid and the probe app's uid, through the VPN): scripts/loadgen.c against the runner's servers on
--server (bulk downloads/uploads ending in close/RST/half-close/abandon, connection churn, UDP echo, DNS), and
scripts/flowgen.c (RSTs, SYNs to TEST-NET that never answer, idle connections, cut TLS ClientHellos and HTTP headers,
UDP without answers, random and junk DNS over UDP/TCP, junk QUIC, connection bursts); adprobe DNS/TLS/QUIC to the
internet as the probe app (blocked and allowed names) when it is there.
"""
import argparse, glob, gzip, json, os, random, re, shutil, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
CLIENT = "com.kin.athena.service.vpn.service.VpnConnectionClient"
RECEIVER = "com.kin.athena.service.utils.receiver.InstallActionReceiver"
TC = "com.kin.athena.service.utils.receiver.TestControlReceiver"
LH = "com.kin.athena.leakhunt.LeakHuntReceiver"
A_START = "com.kin.athena.START_VPN"
A_STOP = "com.kin.athena.vpn.controller.ACTION_STOP_VPN"
A_TWIFI = "com.kin.athena.vpn.controller.ACTION_TOGGLE_WIFI"
X_ALLOWED = "com.kin.athena.vpn.controller.EXTRA_ALLOWED"
D = "/data/local/tmp/lh"
LOAD = "dl:2 slow:1 up:2 many:3 udp:2 dns:2"

ap = argparse.ArgumentParser()
ap.add_argument("--mode", required=True, choices=["java", "native", "plain"])
ap.add_argument("--apk", required=True)
ap.add_argument("--libdir", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--server", default="203.0.113.1")
ap.add_argument("--soak", type=int, default=60)
ap.add_argument("--dummies", default="")
ap.add_argument("--probeapp", default="")
ap.add_argument("--adprobe", default="")
ap.add_argument("--scale", type=float, default=1.0)
ap.add_argument("--logs", default="off", choices=["on", "off"], help="Athena's packet logs (Settings > Behavior > Logs)")
ap.add_argument("--budget", type=float, default=320, help="minutes; later phases are skipped past it")
A = ap.parse_args()
MODE = A.mode
OUT = os.path.abspath(A.out)
for d in ("", "ui", "ck", "logs"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
SAMPLES = open(os.path.join(OUT, "samples.jsonl"), "a")
T0 = time.time()
INFO = {"mode": MODE, "logs": A.logs, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "phases": [], "checkpoints": []}
PHASE = ["setup"]
LOCK = threading.Lock()


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} +{(time.time() - T0) / 60:.1f}m [{PHASE[0]}] {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL, errors="replace")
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
    return adb("su 0 sh -c " + "'" + cmd.replace("'", "'\\''") + "'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_min"] = round((time.time() - T0) / 60, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


def elapsed_min():
    return (time.time() - T0) / 60


# ---------------- device state ----------------
def vpns():
    o = adb("dumpsys connectivity", 30)
    nets = {}
    for l in o.splitlines():
        if l.startswith("  NetworkAgentInfo{"):
            i = re.search(r"network\{(\d+)\}", l)
            tr = re.search(r"Transports: ([A-Z|]+)", l)
            ow = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
            dns = re.search(r"DnsAddresses: \[([^\]]*)\]", l)
            if i and tr and "VPN" in tr.group(1):
                nets[i.group(1)] = {"owner": ow.group(1) if ow else "",
                                    "dns": [x.strip().lstrip("/") for x in dns.group(1).split(",") if x.strip()] if dns else []}
    return nets


def vpn_up():
    return [k for k, v in vpns().items() if v["owner"] in (UID, "")]


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


def pid():
    return (adb(f"pidof {PKG}").split() or [""])[0]


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def tun_up():
    return " tun" in adb("ip -o link show 2>/dev/null | grep tun")


def wait_tun(up, secs):
    t = time.time()
    while time.time() - t < secs:
        if tun_up() == up:
            return True
        time.sleep(0.5)
    return False


UIN = [0]
W, H = 1080, 2400


def uidump():
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    if i < 120:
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


def tap(n, why):
    """every tap checks first that Athena is in front"""
    f = focus()
    if PKG not in f:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x, y = center(n)
    adb(f"input tap {x} {y}")
    log(f"TAP {why} at {x},{y}")
    return True


def shield_node(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def topright_node(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][0] >= W * 0.65
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], -n["b"][0]))
    return c[0] if c else None


def start_vpn_ui():
    adb(f"am start -W -n {PKG}/{ACT}", 90)
    time.sleep(4)
    shield_taps = 0
    for i in range(50):
        f = focus()
        up = vpn_up()
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
            return True
        nodes = uidump()
        log(f"UI {i} focus={f} vpn={up} texts={[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:25]}")
        if "com.android.vpndialogs" in f:
            n, t = find(nodes, ["OK", "Allow"])
            if n: x, y = center(n); adb(f"input tap {x} {y}"); log("TAP vpn consent")
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app"])
            if n: x, y = center(n); adb(f"input tap {x} {y}"); log("TAP permission")
        elif PKG in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(n, "keep firewall on: Cancel")
        elif PKG in f:
            n, t = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip", "Start", "Enable"])
            if n:
                tap(n, "athena " + t)
            elif not up:
                s = shield_node(nodes)
                if s and shield_taps < 6:
                    shield_taps += 1; tap(s, f"shield #{shield_taps}"); time.sleep(4)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {PKG}/{ACT}", 90)
        time.sleep(2.5)
    return bool(vpn_up())


def am_client(action):
    return root(f"am startservice -n {PKG}/{CLIENT} -a {action}", 30)


def ensure_vpn(why):
    if vpn_up():
        return True
    am_client(A_START)
    for _ in range(30):
        time.sleep(1)
        if vpn_up():
            log(f"VPN up again via START_VPN ({why})"); return True
    log(f"START_VPN did not bring the VPN up ({why}); trying the UI")
    ok = start_vpn_ui()
    adb("input keyevent KEYCODE_HOME")
    return ok


def bcast(comp, action, extra=""):
    o = adb(f"am broadcast -n {PKG}/{comp} -a {action} {extra}", 120)
    m = re.search(r'data="(.*)"', o, re.S)
    return m.group(1) if m else o[-300:]


def tc_status():
    o = bcast(TC, "com.kin.athena.test.STATUS")
    try:
        return json.loads(o.replace('\\"', '"'))
    except ValueError:
        return {"raw": o[-300:]}


def tc_set(extra, why, timeout=600):
    o = bcast(TC, "com.kin.athena.test.SET", extra)
    t = time.time()
    st = {}
    while time.time() - t < timeout:
        time.sleep(3)
        st = tc_status()
        if st.get("ready"):
            if A.logs == "off":  # SET turns the packet logs on; the hook turns them off as the Behavior switch does
                lo = bcast(LH, "com.kin.athena.leakhunt.LOGS", "--ez on false")
            else:
                lo = "on"
            log(f"SET {extra} ({why}) ready after {time.time() - t:.0f} s; logs {lo}")
            return True
        s = st.get("set") or {}
        if s.get("state") == "failed":
            log(f"SET {extra} ({why}) failed: {s.get('error')}"); return False
    log(f"SET {extra} ({why}) not ready after {timeout} s: {st.get('notReady')} {o[-200:]}")
    return False


# ---------------- measurements ----------------
MI_ROWS = {"native_pss": r"^\s*Native Heap\s+(\d+)", "dalvik_pss": r"^\s*Dalvik Heap\s+(\d+)"}


def meminfo(p):
    mi = adb(f"dumpsys meminfo {p}", 180)
    r = {}
    for k, rx in (("java_heap_kb", r"Java Heap:\s+(\d+)"), ("native_heap_kb", r"Native Heap:\s+(\d+)"),
                  ("code_kb", r"Code:\s+(\d+)"), ("graphics_kb", r"Graphics:\s+(\d+)"), ("stack_kb", r"Stack:\s+(\d+)"),
                  ("private_other_kb", r"Private Other:\s+(\d+)"), ("pss_kb", r"TOTAL PSS:\s+(\d+)"),
                  ("rss_kb", r"TOTAL RSS:\s+(\d+)"), ("swap_kb", r"TOTAL SWAP[^:]*:\s+(\d+)")):
        m = re.search(rx, mi)
        if m: r[k] = int(m.group(1))
    # the table rows: Pss Total, Private Dirty, Private Clean, Swap Dirty, Rss Total, Heap Size, Heap Alloc, Heap Free
    for k, name in (("native", "Native Heap"), ("dalvik", "Dalvik Heap")):
        m = re.search(rf"^\s*{name}((?:\s+\d+)+)\s*$", mi, re.M)
        if m:
            v = [int(x) for x in m.group(1).split()]
            if len(v) >= 3:
                r[f"{k}_heap_size_kb"], r[f"{k}_heap_alloc_kb"], r[f"{k}_heap_free_kb"] = v[-3], v[-2], v[-1]
    for k in ("Views", "ViewRootImpl", "AppContexts", "Activities", "Assets", "AssetManagers", "Local Binders",
              "Proxy Binders", "Parcel memory", "Parcel count", "Death Recipients", "WebViews", "OpenSSL Sockets"):
        m = re.search(rf"\b{k}:\s+(\d+)", mi)
        if m: r["obj_" + k.lower().replace(" ", "_")] = int(m.group(1))
    m = re.search(r"MEMORY_USED:\s+(\d+)", mi)
    if m: r["sql_memory_used_kb"] = int(m.group(1))
    return r, mi


def fds(p):
    o = root(f"ls -l /proc/{p}/fd 2>/dev/null")
    kinds = {}
    tot = 0
    for l in o.splitlines():
        if "->" not in l:
            continue
        tot += 1
        t = l.split("->", 1)[1].strip()
        if t.startswith("socket:"): k = "socket"
        elif t.startswith("pipe:"): k = "pipe"
        elif t.startswith("anon_inode:"): k = "anon:" + t.split(":", 1)[1].strip("[]")
        elif t.startswith("/dev/"): k = t
        elif t.startswith("/data/"): k = "data:" + re.sub(r"/data/(user/0|data)/[^/]+/", "", t)[:60]
        elif t.startswith("/apex/") or t.startswith("/system/") or t.endswith(".apk"): k = "sys-file"
        else: k = t[:40]
        kinds[k] = kinds.get(k, 0) + 1
    return tot, kinds, o


def threads(p):
    o = root(f"for t in /proc/{p}/task/*; do cat $t/comm; done 2>/dev/null")
    names = {}
    for l in o.splitlines():
        k = re.sub(r"\d+", "#", l.strip())
        names[k] = names.get(k, 0) + 1
    return sum(names.values()), names


def socket_states(p):
    """the app's sockets by protocol and TCP state (/proc/net of the app's net namespace)"""
    o = root(f"cat /proc/{p}/net/tcp /proc/{p}/net/tcp6 2>/dev/null | awk 'NR>0{{print $4, $8}}'")
    st = {}
    names = {"01": "EST", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_W1", "05": "FIN_W2", "06": "TIME_W", "07": "CLOSE",
             "08": "CLOSE_W", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}
    for l in o.splitlines():
        f = l.split()
        if len(f) == 2 and f[1] == UID:
            st[names.get(f[0], f[0])] = st.get(names.get(f[0], f[0]), 0) + 1
    u = root(f"cat /proc/{p}/net/udp /proc/{p}/net/udp6 2>/dev/null | awk '{{print $8}}'")
    st["UDP"] = sum(1 for l in u.splitlines() if l.strip() == UID)
    return st


def sample(full=False, tag=""):
    p = pid()
    s = {"t": round(time.time() - T0, 1), "phase": PHASE[0], "pid": p, "tag": tag}
    if p:
        mi, raw = meminfo(p)
        s.update(mi)
        s["fds"], s["fd_kinds"], fdraw = fds(p)
        s["threads"], tn = threads(p)
        st = root(f"grep -E 'VmRSS|VmHWM|Threads' /proc/{p}/status")
        for k, v in re.findall(r"(VmRSS|VmHWM):\s+(\d+)", st):
            s[k.lower() + "_kb"] = int(v)
        s["sockets"] = socket_states(p)
        if full:
            s["thread_names"] = tn
            return s, raw, fdraw
    with LOCK:
        SAMPLES.write(json.dumps(s) + "\n"); SAMPLES.flush()
    return s, None, None


class Sampler(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True); self.stop = threading.Event(); self.paused = threading.Event()

    def run(self):
        while not self.stop.is_set():
            if not self.paused.is_set():
                try:
                    s, _, _ = sample()
                    if MODE == "java" and not HIGHWATER and s.get("java_heap_kb", 0) > 100000:
                        HIGHWATER.append(s["t"]); highwater_dump(s["pid"])
                except Exception as e:
                    log(f"sample error {e!r}")
            self.stop.wait(30)


# ---------------- traffic ----------------
class Traffic(threading.Thread):
    """rounds of 60 s: loadgen + flowgen as the shell uid, flowgen + adprobe as the probe app's uid"""

    def __init__(self):
        super().__init__(daemon=True)
        self.on = threading.Event(); self.stop = threading.Event(); self.rounds = 0; self.stats = {}
        self.procs = []

    def run(self):
        while not self.stop.is_set():
            if not self.on.is_set():
                self.stop.wait(1); continue
            secs = 60
            ps = [subprocess.Popen(["adb", "shell", f"cd {D} && ./loadgen {secs} {A.server} {LOAD}"], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace"),
                  subprocess.Popen(["adb", "shell", f"cd {D} && ./flowgen {secs} {VDNS} {A.server} 4"], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace")]
            if PU:
                ps.append(subprocess.Popen(["adb", "shell", f"su {PU},{PU},3003 sh -c 'cd {D} && ./flowgen {secs} {VDNS} {A.server} 2'"],
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace"))
                if HAVE_ADPROBE:
                    names = random.sample(NAMES, min(60, len(NAMES))) + [f"lh{random.getrandbits(40):x}.{random.choice(['example.com', 'doubleclick.net', 'invalid'])}" for _ in range(60)]
                    open(os.path.join(OUT, "logs", "names.in"), "w").write("\n".join(names) + "\n")
                    adbx(["push", os.path.join(OUT, "logs", "names.in"), f"{D}/names.in"], 30)
                    adb(f"chmod 644 {D}/names.in")
                    tls = bool(TLS_TARGETS)
                    cmd = (f"cd {D} && SSL_CERT_DIR=/system/etc/security/cacerts timeout {secs} ./adprobe dns -s {VDNS}:53 -c 16 -t 3s names.in >/dev/null 2>&1; "
                           f"timeout 20 ./adprobe dns -tcp -s {VDNS}:53 -c 4 -t 3s names.in >/dev/null 2>&1; "
                           + (f"timeout 30 ./adprobe tls -c 8 -t 5s tls.in >/dev/null 2>&1; timeout 30 ./adprobe quic -c 4 tls.in >/dev/null 2>&1; " if tls else "")
                           + "echo adprobe-done")
                    ps.append(subprocess.Popen(["adb", "shell", f"su {PU},{PU},3003 sh -c '{cmd}'"], stdout=subprocess.PIPE,
                                               stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace"))
            self.procs = ps
            for p in ps:
                try:
                    o = p.communicate(timeout=secs + 150)[0]
                except subprocess.TimeoutExpired:
                    p.kill(); o = p.communicate()[0]
                for m in re.finditer(r"(LOADGEN|FLOWGEN) kind=(\w+) ops=(\d+) ok=(\d+) fail=(\d+)", o or ""):
                    k = m.group(1).lower() + ":" + m.group(2)
                    s = self.stats.setdefault(k, [0, 0, 0])
                    s[0] += int(m.group(3)); s[1] += int(m.group(4)); s[2] += int(m.group(5))
            self.procs = []
            self.rounds += 1

    def pause(self):
        self.on.clear()
        root("pkill -f loadgen; pkill -f flowgen; pkill -f adprobe", 20)
        for p in list(self.procs):
            try:
                p.wait(10)
            except Exception:
                pass

    def resume(self):
        self.on.set()


# ---------------- checkpoints ----------------
HPROF_JSON, NHEAP_JSON, CK = [], [], []
HIGHWATER = []


def highwater_dump(p):
    # One Java heap dump and thread dump while the heap is high (no GC, traffic keeps running)
    d = os.path.join(OUT, "highwater"); os.makedirs(d, exist_ok=True)
    log(f"highwater: Java heap over 100 MB, dumping pid {p}")
    _, tr = jni_globals(p)
    with gzip.open(os.path.join(d, "traces.txt.gz"), "wt") as f:
        f.write(tr)
    f = f"{D}/h-highwater.hprof"
    o = adb(f"am dumpheap {p} {f}", 600)
    time.sleep(2)
    lp = os.path.join(d, "heap.hprof")
    adbx(["pull", f, lp], 600)
    adb(f"rm -f {f}")
    if os.path.exists(lp) and os.path.getsize(lp) > 1000:
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "hprofhist.py"), "hist", lp, os.path.join(d, "hist.json")], capture_output=True, text=True, timeout=900)
        log(f"highwater hprof: {os.path.getsize(lp)} B; {r.stdout.strip()[-300:]} {r.stderr.strip()[-300:]}")
    else:
        log(f"highwater hprof: no file ({o[-200:]})")


def jni_globals(p):
    o = root(f"debuggerd -j {p} 2>/dev/null", 120)
    m = re.search(r"globals=(\d+) \(plus (\d+) weak\)", o)
    return (int(m.group(1)), int(m.group(2))) if m else (None, None), o


def checkpoint(label, quiet=60):
    PHASE[0] = "ck-" + label
    TR.pause()
    SM.paused.set()
    time.sleep(quiet)
    p = pid()
    c = {"label": label, "t_min": round(elapsed_min(), 1), "pid": p}
    if not p:
        log(f"checkpoint {label}: no Athena process"); INFO["checkpoints"].append(c); SM.paused.clear(); TR.resume(); return c
    c["gc"] = bcast(LH, "com.kin.athena.leakhunt.GC")
    time.sleep(5)
    s, mi_raw, fd_raw = sample(full=True, tag=label)
    c.update({k: v for k, v in s.items() if k not in ("t", "phase", "tag")})
    d = os.path.join(OUT, "ck", label)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "meminfo.txt"), "w").write(mi_raw or "")
    open(os.path.join(d, "fds.txt"), "w").write(fd_raw or "")
    (g, w), tr = jni_globals(p)
    c["jni_globals"], c["jni_weak_globals"] = g, w
    with gzip.open(os.path.join(d, "traces.txt.gz"), "wt") as f:
        f.write(tr)
    c["retained"] = bcast(LH, "com.kin.athena.leakhunt.RETAINED")
    c["smaps_rollup"] = root(f"cat /proc/{p}/smaps_rollup 2>/dev/null")[-900:]
    if MODE == "java":
        f = f"{D}/h-{label}.hprof"
        o = adb(f"am dumpheap {p} {f}", 600)
        time.sleep(2)
        lp = os.path.join(d, "heap.hprof")
        adbx(["pull", f, lp], 600)
        adb(f"rm -f {f}")
        if os.path.exists(lp) and os.path.getsize(lp) > 1000:
            jp = os.path.join(OUT, "ck", f"hist-{len(HPROF_JSON):02d}-{label}.json")
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "hprofhist.py"), "hist", lp, jp], capture_output=True, text=True, timeout=900)
            log(f"hprof {label}: {os.path.getsize(lp)} B; {r.stdout.strip()[-300:]} {r.stderr.strip()[-300:]}")
            if os.path.exists(jp):
                HPROF_JSON.append(jp)
                j = json.load(open(jp)); c["app_heap"] = j["heaps"].get("app"); c["hprof_roots"] = j["roots"]
            if len(HPROF_JSON) > 1 and HPROF_JSON[-2] != HPROF_JSON[0]:
                prev = os.path.join(os.path.dirname(HPROF_JSON[-2]), os.path.basename(HPROF_JSON[-2]).split("-", 2)[2][:-5], "heap.hprof")
                if os.path.exists(prev):
                    os.remove(prev)  # keep the first and the latest hprof only
        else:
            log(f"hprof {label}: no file ({o[-200:]})")
    if MODE == "native":
        f = f"{D}/n-{label}.txt"
        o = adb(f"am dumpheap -n {p} {f}", 1500)
        time.sleep(3)
        lp = os.path.join(d, "native.txt")
        adbx(["pull", f, lp], 600)
        adb(f"rm -f {f}")
        if os.path.exists(lp) and os.path.getsize(lp) > 100:
            jp = os.path.join(OUT, "ck", f"nheap-{len(NHEAP_JSON):02d}-{label}.json")
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "nheap.py"), "parse", lp, jp], capture_output=True, text=True, timeout=900)
            log(f"native dump {label}: {os.path.getsize(lp)} B; {r.stdout.strip()[-300:]} {r.stderr.strip()[-300:]}")
            if os.path.exists(jp):
                NHEAP_JSON.append(jp)
                j = json.load(open(jp)); c["malloc_live_bytes"], c["malloc_live_allocs"] = j["bytes"], j["allocs"]
                for lib in j.get("lib_paths", []):
                    b = os.path.basename(lib)
                    if b != "libathena.so" and not os.path.exists(os.path.join(OUT, "syslibs", b)) and \
                            any(x in b for x in ("libc.so", "libc++", "libart.so", "libandroid_runtime", "libbinder", "libutils",
                                                 "libnetd_client", "liblog", "libandroid.so", "libjavacore", "libopenjdk", "libhwui",
                                                 "libandroidfw", "libsqlite", "libssl", "libcrypto")):
                        os.makedirs(os.path.join(OUT, "syslibs"), exist_ok=True)
                        adbx(["pull", lib, os.path.join(OUT, "syslibs", b)], 120)
            with gzip.open(lp + ".gz", "wt") as g2:
                g2.write(open(lp, errors="replace").read())
            os.remove(lp)
        else:
            log(f"native dump {label}: no file ({o[-200:]})")
        u = adb(f"dumpsys meminfo --unreachable {p}", 900)
        open(os.path.join(d, "unreachable.txt"), "w").write(u + "\n")
        m = re.search(r"(\d+) bytes in (\d+) unreachable allocation", u)
        c["unreachable_bytes"], c["unreachable_allocs"] = (int(m.group(1)), int(m.group(2))) if m else (None, None)
    log(f"CHECKPOINT {label}: " + json.dumps({k: c.get(k) for k in ("pid", "native_heap_alloc_kb", "dalvik_heap_alloc_kb", "pss_kb",
                                                                    "fds", "threads", "jni_globals", "obj_activities", "obj_appcontexts",
                                                                    "obj_proxy_binders", "obj_death_recipients", "app_heap",
                                                                    "malloc_live_bytes", "unreachable_bytes", "retained")}))
    INFO["checkpoints"].append(c)
    save("running")
    SM.paused.clear()
    TR.resume()
    return c


# ---------------- phases ----------------
def phase(name, fn, *a):
    if elapsed_min() > A.budget:
        log(f"SKIP phase {name}: past the budget of {A.budget} min"); INFO["phases"].append({"name": name, "skipped": True}); return
    PHASE[0] = name
    t = time.time(); p0 = pid()
    log(f"=== phase {name}")
    r = {"name": name}
    try:
        fn(r, *a)
    except Exception as e:
        r["error"] = repr(e); log(f"phase {name} error {e!r}")
    r["secs"] = round(time.time() - t, 1); r["pid_before"], r["pid_after"] = p0, pid()
    if r["pid_before"] != r["pid_after"]:
        log(f"Athena pid changed in {name}: {p0} -> {r['pid_after']}")
    ensure_vpn("after " + name)
    INFO["phases"].append(r); save("running")


def n(x):
    return max(1, int(round(x * A.scale)))


def ph_warm(r, secs=300):
    time.sleep(secs)


def ph_vpn(r, cycles):
    """VPN off/on through FirewallManager.stopFirewall/startFirewall (TestControl SET, the shield's path), each step
    waited for (tun down, then up and ONLINE)"""
    ok = 0
    for i in range(cycles):
        d = tc_set("--es lists ad --ez vpn false", f"vpn off {i}", 120)
        time.sleep(random.uniform(0.5, 2))
        u = tc_set("--es lists ad --ez vpn true --ez restart false", f"vpn on {i}", 120)
        time.sleep(random.uniform(2, 4))
        ok += d and u
        if not u:
            ensure_vpn(f"vpn cycle {i}")
    r.update(cycles=cycles, clean=ok)


def ph_lists(r, cycles):
    ok = 0
    for i in range(cycles):
        lists = "ad,extreme" if i % 2 == 0 else "ad"
        dl = "true" if i % 5 == 4 else "false"
        ok += tc_set(f"--es lists {lists} --ez restart false --ez download {dl}", f"reload {i}", 600)
    r.update(cycles=cycles, ok=ok)


def ui_path(i):
    """MainActivity -> menu/settings -> sub screens -> back to home -> back (Activity finished) -> launcher"""
    adb(f"am start -W -n {PKG}/{ACT}", 90); time.sleep(3)
    steps = []
    nodes = uidump()
    t = topright_node(nodes)
    if t and tap(t, "top-right button"):
        time.sleep(1.5); nodes = uidump()
        s, _ = find(nodes, ["Settings"])
        if s and tap(s, "Settings"):
            time.sleep(2); steps.append("settings")
            for name in (["Filtering", "Network", "Behavior", "Notifications"] if i % 2 == 0 else ["Colors & Styles", "Privacy & Security", "About"]):
                nodes = uidump()
                e, _ = find(nodes, [name])
                if e and tap(e, name):
                    time.sleep(2.5); steps.append(name)
                    if i % 5 == 0 and name in ("Filtering", "About"):
                        adb("settings put system accelerometer_rotation 0; settings put system user_rotation 1"); time.sleep(3)
                        adb("settings put system user_rotation 0"); time.sleep(3); steps.append("rotate")
                    adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
                    if PKG not in focus():
                        break
            adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
    if PKG in focus():
        nodes = uidump()
        rows = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][1] > H * 0.3 and x["b"][3] < H * 0.8
                and (x["b"][2] - x["b"][0]) > W * 0.6]
        if rows and tap(rows[i % len(rows)], "app row"):
            time.sleep(2.5); steps.append("details")
            adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
    for _ in range(3):
        if PKG not in focus():
            break
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.2)
    adb("input keyevent KEYCODE_HOME"); time.sleep(1)
    return steps


def dismiss_help():
    """the first-run overlay 'Tap the security icon to continue': a tap on the shield (VPN on: the Disable dialog,
    then Cancel) sets dontShowHelp"""
    adb(f"am start -W -n {PKG}/{ACT}", 90); time.sleep(3)
    for _ in range(4):
        nodes = uidump()
        if not any("Tap the security icon" in (x.get("text") or "") for x in nodes):
            if any("Disable Firewall" in (x.get("text") or "") for x in nodes):
                c, _ = find(nodes, ["Cancel"])
                if c: tap(c, "Cancel"); time.sleep(1.5); continue
            adb("input keyevent KEYCODE_HOME"); return True
        s = shield_node(nodes)
        if s: tap(s, "shield (help overlay)"); time.sleep(2)
        nodes = uidump()
        c, _ = find(nodes, ["Cancel"])
        if c: tap(c, "Cancel"); time.sleep(1.5)
    adb("input keyevent KEYCODE_HOME")
    return False


def ph_ui(r, cycles):
    st = {}
    for i in range(cycles):
        for s in ui_path(i):
            st[s] = st.get(s, 0) + 1
    r.update(cycles=cycles, steps=st)


def ph_net(r, cycles):
    for i in range(cycles):
        if i % 5 == 4:
            adb("cmd connectivity airplane-mode enable"); time.sleep(random.uniform(3, 6))
            adb("cmd connectivity airplane-mode disable"); adb("svc wifi enable"); adb("svc data enable"); time.sleep(12)
        elif i % 3 == 2:
            adb("svc data disable"); time.sleep(random.uniform(2, 4)); adb("svc data enable"); time.sleep(8)
        else:
            adb("svc wifi disable"); time.sleep(random.uniform(2, 6)); adb("svc wifi enable"); time.sleep(random.uniform(8, 12))
    adb("svc wifi enable"); adb("svc data enable"); time.sleep(5)
    r.update(cycles=cycles)


def ph_screen(r, cycles):
    for i in range(cycles):
        adb("input keyevent KEYCODE_SLEEP"); time.sleep(random.uniform(4, 8))
        if i % 10 == 9:
            adb("dumpsys battery unplug"); o = adb("dumpsys deviceidle force-idle"); time.sleep(30)
            adb("dumpsys deviceidle unforce"); adb("dumpsys battery reset"); log(f"force-idle: {o[-80:]}")
        adb("input keyevent KEYCODE_WAKEUP"); adb("wm dismiss-keyguard"); time.sleep(random.uniform(2, 4))
    adb("input keyevent KEYCODE_WAKEUP"); adb("wm dismiss-keyguard")
    r.update(cycles=cycles)


def ph_installs(r, cycles):
    """dummy app installs (PACKAGE_ADDED), replacements (PACKAGE_REPLACED) and removals (PACKAGE_REMOVED)"""
    apks = sorted(glob.glob(os.path.join(A.dummies, "*.apk"))) if A.dummies else []
    k = min(6, len(apks))
    for i, a in enumerate(apks[:k]):
        adbx(["push", a, f"{D}/d{i}.apk"], 60)
    ev = {"added": 0, "replaced": 0, "removed": 0, "fail": 0}
    lst = lambda: set(l.replace("package:", "").strip() for l in adb("pm list packages org.splfarm").splitlines() if l.strip())
    for i in range(cycles):
        if k:
            before = lst()
            o = adb(f"pm install -r {D}/d{i % k}.apk", 120)
            new = lst() - before
            if "Success" not in o:
                ev["fail"] += 1
            elif new:
                ev["added"] += 1
            else:
                ev["replaced"] += 1
            time.sleep(4)
            if new and i % 2 == 0:
                for p in new:
                    adb(f"pm uninstall {p}", 60); ev["removed"] += 1
                time.sleep(3)
        if A.probeapp and i % 4 == 3:
            adbx(["install", "-r", "-g", A.probeapp], 120); ev["replaced"] += 1; time.sleep(3)
    for p in lst():
        adb(f"pm uninstall {p}", 60); ev["removed"] += 1
    r.update(cycles=cycles, events=ev, dummies=len(apks))


def ph_rules(r, cycles):
    for i in range(cycles):
        allowed = "true" if i % 2 else "false"
        root(f"am broadcast -n {PKG}/{RECEIVER} -a {A_TWIFI} -d package:{INFO.get('probe_pkg') or 'com.android.shell'} --ez {X_ALLOWED} {allowed}", 30)
        time.sleep(random.uniform(0.5, 1.5))
    r.update(cycles=cycles)


def ph_soak(r, minutes, label):
    step = 20
    t = 0
    while t < minutes:
        m = min(step, minutes - t)
        time.sleep(m * 60); t += m
        checkpoint(f"{label}{t}m")
        PHASE[0] = "soak"
    r.update(minutes=minutes)


# ================= main =================
log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"))}
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data enable",
          "settings put system accelerometer_rotation 0"):
    adb(c)
m = re.search(r"(\d+)x(\d+)", adb("wm size"))
if m:
    W, H = int(m.group(1)), int(m.group(2))
INFO["root"] = adb("su 0 id").startswith("uid=0")
if not INFO["root"]:
    save("fail: no su"); sys.exit(0)
adb(f"mkdir -p {D} && chmod 777 {D}")
for b in ("loadgen", "flowgen"):
    log(f"push {b}: {adbx(['push', os.path.join(HERE, b), f'{D}/{b}'], 60)}")
    adb(f"chmod 755 {D}/{b}")
HAVE_ADPROBE = bool(A.adprobe and os.path.exists(A.adprobe))
if HAVE_ADPROBE:
    adbx(["push", A.adprobe, f"{D}/adprobe"], 60); adb(f"chmod 755 {D}/adprobe")
PU = None
if A.probeapp:
    log("probe app: " + adbx(["install", "-r", "-g", A.probeapp], 120)[-80:])
    PU = pkg_uid(re.search(r"package: name='([^']+)'", subprocess.run(["aapt2", "dump", "badging", A.probeapp], capture_output=True, text=True).stdout or "").group(1)) \
        if shutil.which("aapt2") else None
    if not PU:
        for l in adb("pm list packages -3 -U").splitlines():
            if "kin.athena" not in l:
                mm = re.search(r"package:(\S+) uid:(\d+)", l)
                if mm: PU = mm.group(2); INFO["probe_pkg"] = mm.group(1)
INFO["probe_uid"] = PU
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    save("fail: install"); sys.exit(0)
PKG, UID = mm[0]
INFO.update(pkg=PKG, uid=UID, version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip())
for c in (f"appops set {PKG} ACTIVATE_VPN allow", f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow",
          f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
    adb(c)
if MODE in ("native", "plain"):
    log("no-LeakCanary flag: " + adb(f"run-as {PKG} sh -c 'mkdir -p files && touch files/leakhunt-noleakcanary && ls files'"))
if MODE == "native":
    log("wrap: " + root(f"setprop wrap.{PKG} LIBC_DEBUG_MALLOC_OPTIONS=backtrace=24; getprop wrap.{PKG}"))
adb(f"am force-stop {PKG}")  # the next start reads the flag and the wrap property
INFO["checkjni"] = adb("getprop dalvik.vm.checkjni") + "/" + adb("getprop ro.kernel.android.checkjni")

# logcat (info and up, plus LeakCanary and our hooks), streamed to a file
adb("logcat -b all -c")
LOGF = os.path.join(OUT, "logs", "logcat.txt")
STOP = threading.Event()


def logcat_stream():
    with open(LOGF, "a") as f:
        while not STOP.is_set():
            p = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "main,system,crash,events", "*:I", "LeakCanary:D", "LeakHunt:V",
                                  "malloc_debug:V"], stdout=f, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            while p.poll() is None and not STOP.is_set():
                time.sleep(0.5)
            if p.poll() is None:
                p.terminate()
            f.write(f"--- logcat stream ended {time.time():.3f}\n"); f.flush()
            time.sleep(1)


threading.Thread(target=logcat_stream, daemon=True).start()
log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 120)[-80:]}")
ok = start_vpn_ui()
INFO["vpn_started"] = ok
adb("input keyevent KEYCODE_HOME")
if not ok:
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logs", "logcat-start.txt"))
    save("fail: vpn not started"); sys.exit(0)
time.sleep(5)
INFO["wrap_check"] = root(f"cat /proc/{pid()}/environ 2>/dev/null | tr '\\0' '\\n' | grep -i malloc")
log(f"pid {pid()} environ malloc: {INFO['wrap_check']}")
INFO["set_lists"] = tc_set("--es lists ad --ez restart false", "initial lists", 900)
if A.logs == "off":
    INFO["logs_off"] = bcast(LH, "com.kin.athena.leakhunt.LOGS", "--ez on false")
INFO["help_dismissed"] = dismiss_help()
nets = vpns()
vd = [d for k, v in nets.items() if v["owner"] in (UID, "") for d in v["dns"] if re.match(r"^\d+\.\d+\.\d+\.\d+$", d)]
VDNS = vd[0] if vd else "198.18.0.1"
INFO["vpn_dns"] = VDNS
INFO["route"] = adb(f"ip route get {A.server} uid 2000 2>&1 | head -1")
NAMES = ["pagead2.googlesyndication.com", "googleads.g.doubleclick.net", "securepubads.g.doubleclick.net", "ib.adnxs.com",
         "ads.pubmatic.com", "app.adjust.com", "www.google.com", "www.wikipedia.org", "example.com", "www.cloudflare.com",
         "github.com", "graph.facebook.com", "connectivitycheck.gstatic.com", "play.googleapis.com", "www.youtube.com",
         "i.ytimg.com", "ad.doubleclick.net", "stats.g.doubleclick.net", "analytics.google.com", "www.bing.com"]
TLS_TARGETS = []
if HAVE_ADPROBE and PU:
    # addresses from the network's own DNS (8.8.8.8) once, for the TLS/QUIC probes with blocked and allowed SNIs
    open(os.path.join(OUT, "logs", "r.in"), "w").write("www.google.com\nwww.cloudflare.com\nwww.wikipedia.org\n")
    adbx(["push", os.path.join(OUT, "logs", "r.in"), f"{D}/r.in"], 30); adb(f"chmod 644 {D}/r.in")
    o = adb(f"cd {D} && ./adprobe dns -s 8.8.8.8:53 r.in", 60)
    ips = []
    for l in o.splitlines():
        try:
            j = json.loads(l); ips += [a for a in j.get("a") or [] if ":" not in a][:1]
        except ValueError:
            pass
    TLS_TARGETS = [(nm, ip) for ip in ips for nm in NAMES[:12]]
    open(os.path.join(OUT, "logs", "tls.in"), "w").write("".join(f"{a} {b}\n" for a, b in TLS_TARGETS))
    adbx(["push", os.path.join(OUT, "logs", "tls.in"), f"{D}/tls.in"], 30); adb(f"chmod 644 {D}/tls.in")
    INFO["tls_targets"] = len(TLS_TARGETS)
log(f"VPN DNS {VDNS}; route {INFO['route']}; tls targets {len(TLS_TARGETS)}; probe uid {PU}")
save("running")

SM = Sampler(); SM.start()
TR = Traffic(); TR.start(); TR.resume()

phase("warm", ph_warm, 300)
checkpoint("c00-warm")
phase("vpn50", ph_vpn, n(50))
checkpoint("c01-vpn50")
phase("lists20", ph_lists, n(20))
checkpoint("c02-lists20")
if MODE != "native":
    phase("ui50", ph_ui, n(50))
    checkpoint("c03-ui50")
phase("net30", ph_net, n(30))
checkpoint("c04-net30")
if MODE != "native":
    phase("screen30", ph_screen, n(30))
    checkpoint("c05-screen30")
    phase("installs20", ph_installs, n(20))
    phase("rules40", ph_rules, n(40))
    checkpoint("c06-installs-rules")
phase("soak", ph_soak, A.soak, "c07-soak")
phase("vpn50b", ph_vpn, n(50))
checkpoint("c08-vpn50b")
if MODE == "java":
    PHASE[0] = "final"
    TR.pause()
    log("LeakCanary DUMP: " + bcast(LH, "com.kin.athena.leakhunt.DUMP"))
    for _ in range(40):  # analysis on the emulator can take minutes
        time.sleep(15)
        if "HEAP ANALYSIS RESULT" in open(LOGF, errors="replace").read()[-2000000:]:
            time.sleep(20); break
TR.stop.set(); TR.pause(); SM.stop.set()
INFO["traffic"] = {"rounds": TR.rounds, "stats": TR.stats}

# ---------------- reports ----------------
STOP.set(); time.sleep(2)
L = open(LOGF, errors="replace").read()
lc = [l for l in L.splitlines() if " LeakCanary" in l or "LeakCanary:" in l]
open(os.path.join(OUT, "leakcanary.txt"), "w").write("\n".join(lc) + "\n")
INFO["leakcanary_results"] = len(re.findall(r"HEAP ANALYSIS RESULT", L))
INFO["leakcanary_leaks"] = re.findall(r"(\d+ APPLICATION LEAKS|\d+ LIBRARY LEAKS)", L)[-6:]
INFO["jni_errors"] = [l[-220:] for l in L.splitlines() if re.search(r"JNI DETECTED ERROR|JNI WARNING|local reference table|global reference table|fdsan", l)][:40]
INFO["crash_lines"] = [l[-220:] for l in L.splitlines() if re.search(r"FATAL EXCEPTION|Fatal signal|AndroidRuntime: Process|am_crash|am_anr", l)][:40]
INFO["proc_deaths"] = [l[-200:] for l in L.splitlines() if re.search(rf"(Process {re.escape(PKG)} .*has died|am_proc_died.*{re.escape(PKG)})", l)][:40]
adbx(["exec-out", "run-as", PKG, "cat", "databases/leaks.db"], 120, os.path.join(OUT, "leaks.db"))
if MODE == "java" and len(HPROF_JSON) >= 2:
    subprocess.run([sys.executable, "-I", os.path.join(HERE, "hprofhist.py"), "series", os.path.join(OUT, "hprof-series.md")] + HPROF_JSON, timeout=600)
    with open(os.path.join(OUT, "hprof-diffs.txt"), "w") as f:
        for a, b in [(HPROF_JSON[0], HPROF_JSON[-1])] + list(zip(HPROF_JSON, HPROF_JSON[1:])):
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "hprofhist.py"), "diff", a, b, "30"], capture_output=True, text=True, timeout=600)
            f.write(f"===== {os.path.basename(a)} -> {os.path.basename(b)}\n{r.stdout}{r.stderr}\n")
    for h in glob.glob(os.path.join(OUT, "ck", "*", "heap.hprof")):
        with open(h, "rb") as src, gzip.open(h + ".gz", "wb", 6) as dst:
            shutil.copyfileobj(src, dst)
        os.remove(h)
if MODE == "native" and len(NHEAP_JSON) >= 2:
    sym = shutil.which("llvm-symbolizer") or next(iter(sorted(glob.glob(os.path.expanduser(os.environ.get("ANDROID_HOME", "/usr/local/lib/android/sdk")) + "/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-symbolizer"))), None)
    libdir = os.path.join(OUT, "syslibs"); os.makedirs(libdir, exist_ok=True)
    shutil.copy(os.path.join(A.libdir, "libathena.so"), os.path.join(libdir, "libathena.so"))
    INFO["symbolizer"] = sym
    if sym:
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "nheap.py"), "report", os.path.join(OUT, "nheap-report.md"), libdir, sym] + NHEAP_JSON, timeout=1200)
        for u in glob.glob(os.path.join(OUT, "ck", "*", "unreachable.txt")):
            subprocess.run([sys.executable, "-I", os.path.join(HERE, "nheap.py"), "unreach", u, u.replace(".txt", "-sym.txt"), libdir, sym], timeout=600)
    os.remove(os.path.join(libdir, "libathena.so"))
with gzip.open(LOGF + ".gz", "wt") as g:
    g.write(L)
os.remove(LOGF)
save("ok")
log("DONE")

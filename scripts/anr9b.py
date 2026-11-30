#!/usr/bin/env python3
"""Play ANR #9 of Athena 1.80 (d6f045cc, 720e1ef5, 22982411, a6de15e9: main idle in nativePollOnce, 7-8 DefaultDispatcher
threads inside the blocklist parser, others waiting for a blocking GC) without cloning WorkManager rows: the real 1.80 parse
callers are made to overlap by repeated cold starts on a slow, rooted google_apis emulator.

usage: anr9b.py --apk <file> --build <name> --profile builtin7 --lists <dir> --out <dir> [--pin 1] [--heap 128] [--spin 0]

Setup: optional low-end heap (dalvik.vm.heapgrowthlimit=<heap>m, heapsize=2x, framework restart), install, the profile's
lists as DENY in files/hosts.json with the list files in place (as blocklist.py), VPN on through the UI.
Cycles (until --cycles or --budget s), alternating:
  cold  am force-stop -> START_VPN to VpnConnectionClient (am startservice as root, as 1.80's VpnManager.start: DomainCache parse),
        MainActivity (refresh() worker), BOOT_COMPLETED to BootReceiver (root broadcast, foreground), 2 MainActivity
        re-creations, `cmd jobscheduler run -f` of every app job (periodic auto-update and WorkManager's jobs)
  kill  the same triggers without the force-stop, then kill -9 once >= 2 DefaultDispatcher threads are busy (mid-parse),
        then cold start again (MainActivity + START_VPN + BOOT_COMPLETED + forced jobs): WorkManager re-runs the
        interrupted work next to the new parses
During every cycle: a key event every --key-every s while Athena has focus (an input ANR needs a key waiting > 5 s) and
every 15 s a foreground BOOT_COMPLETED broadcast plus a START_VPN service start (broadcast/service deadlines).
anr9bmon (root, static) samples the main thread's syscall every 0.2 s and every 1 s per thread CPU: busy DefaultDispatcher
threads = concurrent parsers (+ downloads); --pin <mask> also pins every app thread to those CPUs (fewer cores for the app
than for the system). The logcat gives 1.80's parse starts/ends per process (release logs them at INFO), blocking-GC waits,
ANRs (am_anr) and the /data/anr traces (main thread top, DefaultDispatcher threads in Athena/regex frames, GC waiters).
"""
import argparse, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
D = "/data/local/tmp/p2f"
ACT = "com.kin.athena.presentation.MainActivity"
CLIENT = "com.kin.athena.service.vpn.service.VpnConnectionClient"
BOOT = "com.kin.athena.data.service.BootReceiver"
START_VPN = "com.kin.athena.START_VPN"
IDLE_SYSCALLS = {"232", "281", "7", "271"}  # x86_64 epoll_wait, epoll_pwait, poll, ppoll
PARSE_START = ("Reloading domain rules from downloaded files", "DomainCache: Starting background domain initialization")
PARSE_END = ("Domain rules loaded:", "DomainCache: Failed to initialize")

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--lists", required=True)
ap.add_argument("--profile", default="builtin7")
ap.add_argument("--cycles", type=int, default=10)
ap.add_argument("--cycle-secs", type=int, default=150)
ap.add_argument("--budget", type=int, default=2700, help="stop starting cycles after this many s since the script start")
ap.add_argument("--pin", type=int, default=0)
ap.add_argument("--heap", type=int, default=0)
ap.add_argument("--spin", type=int, default=0)
ap.add_argument("--key-every", type=float, default=1.0)
ap.add_argument("--stop-after-anrs", type=int, default=3)
ap.add_argument("--variant", default="")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("", "ui", "anr"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": "anr9", "variant": A.variant, "api": os.environ.get("FARM_API"), "ram_mb": os.environ.get("FARM_RAM"),
        "cores": os.environ.get("FARM_CORES"), "rep": os.environ.get("FARM_REP"), "gh_run": os.environ.get("GITHUB_RUN_ID"),
        "profile": A.profile, "pin": A.pin, "heap": A.heap, "spin": A.spin}
RES = {}
PKG = UID = None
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


def su(cmd, to=40):
    return adb("su 0 sh -c " + "'" + cmd.replace("'", "'\\''") + "'", to)


# ---------------- network / UI (as blocklist.py) ----------------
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
    return [k for k, v in netstate().items() if "VPN" in v["tr"] and v["owner"] in (uid, "")]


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


def dismiss_anr_dialog():
    """an "isn't responding" dialog: tap Wait (keeps the process, the run goes on)"""
    if "Application Not Responding" not in focus() and "isn't responding" not in adb("dumpsys window 2>/dev/null | grep -m3 -i 'responding'"):
        return False
    nodes = uidump()
    n, _ = find(nodes, ["Wait"])
    if n and any("isn't responding" in (x.get("text") or "") for x in nodes):
        x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP Wait on an ANR dialog")
        return True
    return False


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


def finish(status):
    s = dict(INFO); s.update(RES); s["status"] = status
    json.dump(s, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    sys.exit(0)


def bg(cmd):
    """root shell command in the background on the device (am broadcast / service starts can block while the app stalls)"""
    su(f"setsid nohup sh -c '{cmd}' >> {D}/bg.log 2>&1 < /dev/null &", 15)


def wait_boot(to=600):
    t = time.time()
    while time.time() - t < to:
        if adb("getprop sys.boot_completed", 10).strip() == "1" and "package:" in adb("pm path android", 20):
            return True
        time.sleep(3)
    return False


def jobs():
    o = adb("dumpsys jobscheduler 2>/dev/null | grep -E 'JOB #'", 60)
    return sorted({int(m.group(1)) for m in re.finditer(rf"JOB #\S+/(\d+): \S+ {re.escape(PKG)}/", o)})


def kill9():
    p = adb(f"pidof {PKG}")
    if re.match(r"^[\d ]+$", p or ""):
        su(f"kill -9 {p}")
    for _ in range(20):
        if not adb(f"pidof {PKG}").strip():
            return True
        time.sleep(0.5)
    return False




# ================= setup =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
ROOT = adb("su 0 id").startswith("uid=0")
INFO["su"] = ROOT
if not ROOT:
    finish("fail: no su on this image")
if A.heap:  # a low-end phone's heap: dalvik.vm.heapgrowthlimit (zygote reads it at start)
    su(f"setprop dalvik.vm.heapgrowthlimit {A.heap}m; setprop dalvik.vm.heapsize {2 * A.heap}m; setprop sys.boot_completed 0; stop; sleep 2; start", 60)
    log(f"heap {A.heap}m: framework restarted, boot={wait_boot()}")
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data enable"):
    adb(c)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("hw_timeout_multiplier", "ro.hw_timeout_multiplier"),
                                                       ("heapgrowthlimit", "dalvik.vm.heapgrowthlimit"), ("heapsize", "dalvik.vm.heapsize"))}
INFO["cpus"] = adb("nproc")
INFO["meminfo"] = adb("grep -E '^(MemTotal|SwapTotal)' /proc/meminfo").replace("\n", "; ")
su("setprop persist.logd.size 16777216")
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    finish("fail: install")
PKG, UID = mm[0]
INFO["pkg"], INFO["uid"] = PKG, UID
INFO["version"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip()
adb(f"mkdir -p {D} && chmod 777 {D}")
log(f"push anr9bmon: {adbx(['push', os.path.join(HERE, 'anr9bmon'), f'{D}/anr9bmon'], 60)}")
adb(f"chmod 755 {D}/anr9bmon")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")

meta = json.load(open(os.path.join(A.lists, f"meta-{A.profile}.json")))
RES["lists"] = [{"title": m["title"], "lines": m["lines"]} for m in meta]
RES["list_lines"] = sum(m["lines"] for m in meta)
cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                 "items": [{"title": m["title"], "location": m["url"], "state": "DENY"} for m in meta], "exceptions": []}}
hj = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(hj, "w"))
F = f"/data/data/{PKG}/files"
adbx(["push", hj, f"{D}/hosts.json"], 60)
for m in meta:
    adbx(["push", os.path.join(A.lists, m["file"]), f"{D}/{m['file']}"], 300)
own = su(f"stat -c %u:%g /data/data/{PKG}")
cmd = f"mkdir -p {F} && cp {D}/hosts.json {F}/hosts.json"
for m in meta:
    cmd += f" && cp {D}/{m['file']} {F}/{m['file']}"
cmd += f" && chown -R {own} {F} && chmod 700 {F} && chmod 600 {F}/* && restorecon -R {F}"
log(f"configure: {su(cmd, 120)}")
su("rm -f /data/anr/*")
adb("logcat -b all -c")

# ---- logcat stream, parsed on the fly ----
LOGF = os.path.join(OUT, "logcat.txt")
STOP = threading.Event()
EV = {"anr": [], "parse": [], "gc": [], "procstart": [], "crash": [], "lines": 0}
APP_PIDS = set()
GCW = re.compile(r"WaitForGcToComplete blocked (\S+) on (\S+) for ([\d.]+)(us|ms|s)\b")
U = {"us": 1e-6, "ms": 1e-3, "s": 1.0}


def on_line(l):
    m = re.match(r"^\s*(\d{9,}\.\d+)\s+(\d+)\s+(\d+)\s+\w\s", l)
    if not m:
        return
    t, pid = float(m.group(1)), m.group(2)
    if "am_proc_start" in l and PKG in l:
        p = re.search(r"am_proc_start: \[\d+,(\d+),\d+," + re.escape(PKG) + r",([^,]*),", l)
        if p:
            APP_PIDS.add(p.group(1)); EV["procstart"].append((t, p.group(1), p.group(2)))
    elif ("am_anr" in l and PKG in l) or f"ANR in {PKG}" in l:
        EV["anr"].append((t, l.rstrip()[:500]))
        log(f"ANR LOG: {l.strip()[:300]}")
    elif ("am_crash" in l and PKG in l) or ("Fatal signal" in l and pid in APP_PIDS):
        EV["crash"].append(l.rstrip()[:300])
    elif pid in APP_PIDS:
        if "WaitForGcToComplete" in l:
            g = GCW.search(l)
            if g:
                EV["gc"].append((t, pid, float(g.group(3)) * U[g.group(4)], g.group(1), g.group(2), m.group(3)))
        elif any(s in l for s in PARSE_START):
            EV["parse"].append((t, pid, +1, l.split(": ", 1)[-1][:80]))
        elif any(s in l for s in PARSE_END):
            EV["parse"].append((t, pid, -1, l.split(": ", 1)[-1][:80]))


def logcat_stream():
    with open(LOGF, "a") as f:
        while not STOP.is_set():
            p = subprocess.Popen(["adb", "logcat", "-v", "epoch", "-b", "all"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 stdin=subprocess.DEVNULL, text=True, errors="replace")
            for l in p.stdout:
                f.write(l); EV["lines"] += 1
                try:
                    on_line(l)
                except Exception as e:
                    print(f"on_line: {e!r}", flush=True)
                if STOP.is_set():
                    break
            if p.poll() is None:
                p.terminate()
            f.write(f"--- logcat stream ended {time.time():.3f}\n"); f.flush()
            time.sleep(1)


threading.Thread(target=logcat_stream, daemon=True).start()

# ---- anr9bmon (main-thread syscall 5/s, thread CPU 1/s, optional pinning) ----
su(f"rm -f {D}/mon.stop {D}/mon.txt; setsid nohup {D}/anr9bmon {PKG} {D}/mon.txt {D}/mon.stop {A.pin} > /dev/null 2>&1 < /dev/null &", 15)
time.sleep(1)
log(f"anr9bmon: {adb(f'tail -1 {D}/mon.txt')}")


def mon_last():
    """last S line -> dict"""
    x = adb(f"grep '^S ' {D}/mon.txt | tail -1", 15)
    d = dict(re.findall(r"(\w+)=([\d.]+)", x))
    p = x.split()
    if len(p) > 2:
        d["t"], d["pid"] = p[1], p[2]
    return d


# ---- key injector ----
KEYS = {"on": False, "sent": 0, "skipped": 0}


def keyer():
    while not STOP.is_set():
        if KEYS["on"]:
            f = focus()
            if PKG in f and "Not Responding" not in f:
                adb("input keyevent KEYCODE_SHIFT_LEFT", 15); KEYS["sent"] += 1
            else:
                KEYS["skipped"] += 1
                if "Not Responding" in f or "Application Error" in f:
                    dismiss_anr_dialog()
        time.sleep(A.key_every)


threading.Thread(target=keyer, daemon=True).start()


def spin(n):
    for i in range(n):
        su(f"setsid nohup sh -c 'while :; do :; done' >/dev/null 2>&1 < /dev/null & echo $! >> {D}/spin.pids", 10)
    if n:
        log(f"SPIN {n} busy loops: {adb(f'cat {D}/spin.pids')}")


ANR_SEEN = set()


def anr_traces(label):
    got = []
    for fn in su("ls /data/anr 2>/dev/null", 20).split():
        if fn in ANR_SEEN:
            continue
        ANR_SEEN.add(fn)
        x = su(f"cat /data/anr/{fn}", 60)
        if f"Cmd line: {PKG}" not in x:
            continue
        open(os.path.join(OUT, "anr", f"{label}-{fn}.txt"), "w").write(x + "\n")
        sec = x[x.find(f"Cmd line: {PKG}"):]
        sec = sec[:sec.find("----- end")] if "----- end" in sec else sec
        subj = (re.search(r"^Subject: (.*)$", x, re.M) or [None, ""])[1]
        blocks = re.split(r"\n\s*\n", sec)
        main = next((b for b in blocks if b.lstrip().startswith('"main"')), "")
        mf = [l.strip() for l in main.splitlines() if l.strip().startswith(("at ", "native:", "#"))][:14]
        dd = []
        for b in blocks:
            h = b.lstrip()
            if not h.startswith('"DefaultDispatcher'):
                continue
            st = (re.search(r"\b(Runnable|Native|Waiting|Sleeping|TimedWaiting|Blocked|WaitingForGcToComplete|Suspended|Monitor)\b", h.splitlines()[0]) or [None, "?"])[1]
            fr = [l.strip()[3:] for l in b.splitlines() if l.strip().startswith("at ")]
            kin = [f for f in fr if f.startswith("com.kin") or "Regex" in f or "regex" in f or re.match(r"^[A-Za-z0-9]{1,4}\.\w+\((RuleDatabase|BlocklistParser|SourceFile)", f)]
            gcw = "WaitForGcToComplete" in b or "WaitForGc" in b
            if kin or gcw:
                dd.append({"name": h.splitlines()[0][:50], "state": st, "kin": bool(kin), "gc_wait": gcw, "top": fr[:3]})
        gcw = sum(1 for b in blocks if "WaitForGcToComplete" in b)
        htd = next((b.splitlines()[0][:80] for b in blocks if b.lstrip().startswith('"HeapTaskDaemon"')), "")
        got.append({"file": fn, "subject": subj[:300], "main": mf, "main_pollonce": any("nativePollOnce" in l for l in mf[:6]),
                    "dd_parser_threads": sum(1 for d in dd if d["kin"]), "dd_runnable": sum(1 for d in dd if d["kin"] and d["state"] == "Runnable"),
                    "dd_threads": dd[:16], "gc_waiters": gcw, "heap_task_daemon": htd})
        log(f"ANR TRACE {label} {fn}: {subj[:160]} | main={mf[:3]} | dd_parser={sum(1 for d in dd if d['kin'])} gc_waiters={gcw}")
    return got


def mon_rows(t_from, t_to):
    x = adb(f"cat {D}/mon.txt", 90)
    M, S = [], []
    for l in x.splitlines():
        p = l.split()
        try:
            t = float(p[1])
        except (IndexError, ValueError):
            continue
        if not (t_from <= t <= t_to):
            continue
        if p[0] == "M" and len(p) == 4:
            M.append((t, p[2], p[3]))
        elif p[0] == "S":
            d = {k: float(v) for k, v in re.findall(r"(\w+)=([\d.]+)", l)}
            d["t"], d["pid"] = t, p[2]
            S.append(d)
    return M, S


def main_stall(M):
    best = {"max_s": 0.0, "at": None, "syscalls": None}
    cur = None
    for t, pid, s in M:
        busy = pid != "0" and s not in IDLE_SYSCALLS
        if cur and (not busy or pid != cur[0]):
            d = round(t - cur[1], 2)
            if d > best["max_s"]:
                best = {"max_s": d, "at": round(cur[1] - T0, 1), "syscalls": sorted(cur[2])[:6]}
            cur = None
        if busy:
            if cur is None:
                cur = (pid, t, set())
            cur[2].add(s)
    return best


def parse_conc(t_from, t_to):
    """1.80 log-based concurrent parses per process (start markers minus end markers; a process death resets)"""
    cur, best, starts = {}, 0, 0
    for t, pid, d, _ in sorted(EV["parse"]):
        if t > t_to:
            break
        cur[pid] = max(0, cur.get(pid, 0) + d)
        if t >= t_from:
            if d > 0:
                starts += 1
            best = max(best, cur[pid])
    return best, starts


PH = []


def phase_end(name, t0, extra=None):
    t1 = time.time()
    time.sleep(4)
    tr = anr_traces(name)
    M, S = mon_rows(t0, t1)
    an = [a for a in EV["anr"] if t0 <= a[0] <= t1 + 4]
    reasons = []
    for _, l in an:
        m = re.search(r"am_anr\s*:?\s*\[\d+,\d+,[^,]+,\d+,(.*)\]", l)
        if m:
            reasons.append(m.group(1)[:200])
    gc = [g for g in EV["gc"] if t0 <= g[0] <= t1]
    pc, ps = parse_conc(t0, t1)
    e = {"phase": name, "t0": round(t0 - T0, 1), "t1": round(t1 - T0, 1), "anr": len(reasons), "reasons": reasons,
         "anr_log_lines": [l for _, l in an][:6], "traces": tr, "main": main_stall(M),
         "dd_busy_max": int(max((s.get("ddbusy", 0) for s in S), default=0)),
         "dd_busy_ge4_s": sum(1 for s in S if s.get("ddbusy", 0) >= 4),
         "busy_threads_max": int(max((s.get("busy", 0) for s in S), default=0)),
         "rss_max_mb": round(max((s.get("rss", 0) for s in S), default=0) / 1024),
         "swap_max_mb": round(max((s.get("swap", 0) for s in S), default=0) / 1024),
         "gc_waits": len(gc), "gc_waits_ge5s": sum(1 for g in gc if g[2] >= 5), "gc_wait_max_s": round(max((g[2] for g in gc), default=0), 2),
         "parsers_log_max": pc, "parse_starts": ps, "pids": len({s["pid"] for s in S})}
    if extra:
        e.update(extra)
    PH.append(e)
    log(f"PHASE {name}: anr={e['anr']} {reasons[:2]} main_stall={e['main']['max_s']} dd_busy_max={e['dd_busy_max']} "
        f"parsers_log_max={pc} starts={ps} rss_max={e['rss_max_mb']}MB gc>=5s={e['gc_waits_ge5s']} max={e['gc_wait_max_s']}")
    return e


def triggers(tag):
    """the cold-start parse callers: START_VPN (DomainCache), MainActivity (refresh worker), BOOT_COMPLETED, forced jobs"""
    bg(f"am startservice -n {PKG}/{CLIENT} -a {START_VPN}")
    adb(f"am start -n {PKG}/{ACT}", 30)
    bg(f"am broadcast -f 0x10000020 -a android.intent.action.BOOT_COMPLETED -n {PKG}/{BOOT}")
    time.sleep(3)
    for _ in range(2):
        adb(f"am start -n {PKG}/{ACT} -f 0x10008000", 30)
        time.sleep(3)
    js = jobs()
    for j in js:
        bg(f"cmd jobscheduler run -f {PKG} {j}")
    log(f"{tag}: triggers sent, forced jobs {js}")
    return js


def deadlines():
    bg(f"am broadcast -f 0x10000020 -a android.intent.action.BOOT_COMPLETED -n {PKG}/{BOOT}")
    bg(f"am startservice -n {PKG}/{CLIENT} -a {START_VPN}")


# ================= run =================
spin(A.spin)
t0 = time.time()
RES["vpn_started"] = start_vpn(PKG, UID)
phase_end("vpn-start", t0)
KEYS["on"] = True
for c in range(1, A.cycles + 1):
    if time.time() - T0 > A.budget:
        log(f"budget reached before cycle {c}"); break
    kind = "cold" if c % 2 == 1 else "kill"
    tc = time.time()
    ex = {"kind": kind}
    if kind == "cold":
        adb(f"am force-stop {PKG}", 30); time.sleep(1)
        ex["jobs"] = triggers(f"cycle {c} cold")
    else:
        ex["jobs"] = triggers(f"cycle {c} kill-pre")
        hot = 0; tk = time.time()
        while time.time() - tk < 90:
            d = mon_last()
            hot = hot + 1 if float(d.get("ddbusy", 0)) >= 2 else 0
            if hot >= 2:
                break
            time.sleep(1.5)
        ex["killed_at_ddbusy"] = d.get("ddbusy")
        ex["killed"] = kill9()
        log(f"cycle {c}: kill -9 mid-parse (ddbusy={d.get('ddbusy')}) -> {ex['killed']}")
        time.sleep(1)
        triggers(f"cycle {c} kill-post")
    last_dl = time.time()
    while time.time() - tc < A.cycle_secs:
        time.sleep(2)
        f = focus()
        if "Not Responding" in f or "isn't responding" in f:
            dismiss_anr_dialog()
        elif PKG not in f:
            adb(f"am start -n {PKG}/{ACT}", 30)
        if time.time() - last_dl >= 15:
            deadlines(); last_dl = time.time()
    e = phase_end(f"c{c}-{kind}", tc, ex)
    if sum(1 for p in PH for r in p["reasons"] if "startForeground" not in r) >= A.stop_after_anrs:
        log("enough ANRs"); break
KEYS["on"] = False

# ================= collect =================
STOP.set()
su(f"touch {D}/mon.stop; kill -9 $(cat {D}/spin.pids) 2>/dev/null; rm -f {D}/spin.pids")
time.sleep(2)
adbx(["pull", f"{D}/mon.txt", os.path.join(OUT, "mon.txt")], 120)
adbx(["pull", f"{D}/bg.log", os.path.join(OUT, "bg.log")], 60)
open(os.path.join(OUT, "dropbox-anr.txt"), "w").write(adb("dumpsys dropbox --print data_app_anr", 120) + "\n")
RES["proc_starts"] = [(round(t - T0, 1), p, k) for t, p, k in EV["procstart"]][:60]
RES["crash"] = EV["crash"][:6]
RES["phases"] = PH
RES["keys"] = dict(KEYS)
RES["anr_total"] = sum(p["anr"] for p in PH)
RES["anr_all_log"] = [l for _, l in EV["anr"]][:20]
RES["main_stall_max_s"] = max((p["main"]["max_s"] for p in PH), default=None)
RES["dd_busy_max"] = max((p["dd_busy_max"] for p in PH), default=None)
RES["parsers_log_max"] = max((p["parsers_log_max"] for p in PH), default=None)
RES["rss_max_mb"] = max((p["rss_max_mb"] for p in PH), default=None)
RES["gc_waits"] = len(EV["gc"])
RES["gc_waits_ge5s"] = sum(1 for g in EV["gc"] if g[2] >= 5)
RES["gc_wait_max_s"] = round(max((g[2] for g in EV["gc"]), default=0), 2)
RES["gc_main_waits_ge1s"] = sum(1 for g in EV["gc"] if g[2] >= 1 and g[5] == g[1])
RES["logcat_lines"] = EV["lines"]
finish("ok")

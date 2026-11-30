#!/usr/bin/env python3
"""ANR reproduction for the Play 1.80 ANR clusters (nativePollOnce, input dispatching, AutoUpdateManager, jni_clear_sessions,
DnsQuickSettingsTile, SystemJobService) on a rooted google_apis emulator.

usage: anrrepro.py --apk <file> --build <name> --scenario AU|BL|CS --out <dir> [--lists <dir> --profile real] [--spin N]

Every scenario counts real ANRs of Athena: "am_anr" / "ANR in <pkg>" in the system log, dropbox data_app_anr and the
/data/anr trace of Athena's process (main thread top, subject). A root sampler reads the syscall of Athena's main thread
(/proc/<pid>/task/<pid>/syscall) every 0.2 s: main idle = epoll_pwait/epoll_wait; the longest stretch outside it is
"main_stall_max_s" (a main thread that cannot get back to its Looper for 5 s gives an input ANR).

Scenarios
  AU  App.onCreate -> AutoUpdateManager.initializeAutoUpdate waits on WorkManager's tag query (Play a0ae8f9f, 1ed4497c,
      510cf664, 0a12d2ba, cf000c44; also the cold-start part of 381228e5 tile and 5f5b83cd job ANRs). FORCED: WorkManager's
      database lock file (<cache>/.../androidx.work.workdb.lck) is held with an fcntl write lock by `anrload hold`, which
      stands in for a slow worker/disk (nothing holds it on real phones). The process is killed (kill -9, no stopped state)
      and cold-started through: control (no lock, activity), activity, the DNS quick-settings tile (cmd statusbar
      click-tile) and the app's WorkManager job (cmd jobscheduler run -f). Up to --au-wait s per attempt for an ANR.
  BL  Blocklist load (Play 720e1ef5, 22982411, a6de15e9, fbbab1ac, df0e1dd1: DefaultDispatcher threads in BlocklistParser /
      RuleDatabaseItemUpdate, many waiting for a blocking GC, main idle): the profile's lists as DENY (as blocklist.py),
      VPN on via the UI, then --rounds rounds of 3 MainActivity re-creations (each enqueues RuleDatabaseUpdateWorker on 1.80)
      plus `cmd jobscheduler run -f` of the app's jobs, with Athena in the foreground and a key event every 1.5 s
      (focus-gated) so a stalled main thread turns into an input ANR. --spin N adds N busy shell loops (a slower phone; a
      test trick, said so in the summary).
  CS  jni_clear_sessions (Play cbb6ae0f, 156d646a, 70bdadbb, dfd38c3d: main in onStartCommand -> clearSessions ->
      jni_clear_sessions waiting for the engine mutex while the packet thread is in handle_udp/handle_tcp): a UDP flood
      through the VPN (anrload udpflood to the runner's echo on --probe) while ACTION_CLEAR_SESSIONS is sent every 3 s
      (am startservice as root, the intent 1.80's CONNECTIVITY_ACTION receiver sends) and Wi-Fi is toggled every 30 s;
      Athena in the foreground with key events.
"""
import argparse, json, os, re, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
D = "/data/local/tmp/p2f"
ACT = "com.kin.athena.presentation.MainActivity"
TILE = "com.kin.athena.service.tiles.DnsQuickSettingsTile"
SERVER = "com.kin.athena.service.vpn.service.VpnConnectionServer"
CLEAR = "com.kin.athena.vpn.controller.ACTION_CLEAR_SESSIONS"
IDLE_SYSCALLS = {"232", "281", "7", "271"}  # x86_64 epoll_wait, epoll_pwait, poll, ppoll

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--scenario", required=True, choices=["AU", "BL", "CS"])
ap.add_argument("--out", required=True)
ap.add_argument("--lists")
ap.add_argument("--profile", default="real")
ap.add_argument("--rounds", type=int, default=3)
ap.add_argument("--round-timeout", type=int, default=420)
ap.add_argument("--spin", type=int, default=0)
ap.add_argument("--au-wait", type=int, default=100)
ap.add_argument("--cs-secs", type=int, default=240)
ap.add_argument("--probe", default="203.0.113.1:9001")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("", "ui", "anr"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": A.scenario, "api": os.environ.get("FARM_API"), "ram_mb": os.environ.get("FARM_RAM"),
        "cores": os.environ.get("FARM_CORES"), "rep": os.environ.get("FARM_REP"), "gh_run": os.environ.get("GITHUB_RUN_ID"),
        "spin": A.spin, "profile": A.profile if A.scenario == "BL" else None}
RES = {}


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


def finish(status):
    s = dict(INFO); s.update(RES); s["status"] = status
    json.dump(s, open(os.path.join(OUT, "summary.json"), "w"), indent=1)
    log(f"FINISH {status}")
    sys.exit(0)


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


# ================= setup =================
log(f"START {json.dumps(INFO)}")
adbx(["wait-for-device"], 120)
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data enable"):
    adb(c)
ROOT = adb("su 0 id").startswith("uid=0")
INFO["su"] = ROOT
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("abi", "ro.product.cpu.abi"), ("hw_timeout_multiplier", "ro.hw_timeout_multiplier"),
                                                       ("heapgrowthlimit", "dalvik.vm.heapgrowthlimit"))}
INFO["cpus"] = adb("nproc")
INFO["meminfo"] = adb("grep -E '^(MemTotal|SwapTotal)' /proc/meminfo").replace("\n", "; ")
if not ROOT:
    finish("fail: no su on this image")
su("setprop persist.logd.size 16777216")
time.sleep(3)
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    finish("fail: install")
PKG, UID = mm[0]
INFO["pkg"], INFO["uid"] = PKG, UID
INFO["version"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip()
INFO["version_code"] = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionCode").strip()
adb(f"mkdir -p {D} && chmod 777 {D}")
log(f"push anrload: {adbx(['push', os.path.join(HERE, 'anrload'), f'{D}/anrload'], 60)}")
adb(f"chmod 755 {D}/anrload")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
su("rm -f /data/anr/*")
adb("logcat -b all -c")

# ---- logcat stream ----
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

# ---- main-thread sampler (device side, root) ----
MM = f"""P0=""
while [ ! -f {D}/mm.stop ]; do
  P=$(pidof {PKG} | cut -d' ' -f1)
  if [ -n "$P" ]; then s=$(cut -d' ' -f1 /proc/$P/task/$P/syscall 2>/dev/null); else s=none; P=0; fi
  echo "$(date +%s.%N | cut -c1-14) $P ${{s:-x}}"
  sleep 0.2
done
"""
open(os.path.join(OUT, "mm.sh"), "w").write(MM)
adbx(["push", os.path.join(OUT, "mm.sh"), f"{D}/mm.sh"], 30)
su(f"rm -f {D}/mm.stop {D}/mm.txt; setsid nohup sh {D}/mm.sh > {D}/mm.txt 2>/dev/null < /dev/null &", 15)
log(f"main sampler: {adb(f'sleep 1; tail -2 {D}/mm.txt')}")

# ---- key injector: Athena focused -> one key event every 1.5 s (a stalled main thread turns into an input ANR) ----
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
        time.sleep(1.5)


threading.Thread(target=keyer, daemon=True).start()

SPIN = []


def spin(n):
    if n <= 0:
        return
    for i in range(n):
        su(f"setsid nohup sh -c 'while :; do :; done' >/dev/null 2>&1 < /dev/null & echo $! >> {D}/spin.pids", 10)
    log(f"SPIN {n} busy loops: {adb(f'cat {D}/spin.pids')}")


def unspin():
    su(f"kill -9 $(cat {D}/spin.pids) 2>/dev/null; rm -f {D}/spin.pids", 10)


ANR_SEEN = set()


def anr_traces(label):
    """new /data/anr files with Athena's process: subject + main thread + threads with com.kin frames"""
    got = []
    for fn in su("ls /data/anr 2>/dev/null", 20).split():
        if fn in ANR_SEEN:
            continue
        x = su(f"cat /data/anr/{fn}", 60)
        if f"Cmd line: {PKG}\n" not in x and f"Cmd line: {PKG}" not in x:
            ANR_SEEN.add(fn); continue
        ANR_SEEN.add(fn)
        open(os.path.join(OUT, "anr", f"{label}-{fn}.txt"), "w").write(x + "\n")
        sec = x[x.find(f"Cmd line: {PKG}"):]
        sec = sec[:sec.find("----- end")] if "----- end" in sec else sec
        subj = (re.search(r"^Subject: (.*)$", x, re.M) or [None, ""])[1]
        blocks = [b for b in re.split(r'\n(?=")', sec)]
        main = next((b for b in blocks if b.startswith('"main"')), "")
        mf = [l.strip() for l in main.splitlines() if l.strip().startswith(("at ", "native:", "#"))][:14]
        kin = []
        for b in blocks:
            if b.startswith('"') and "com.kin.athena" in b and not b.startswith('"main"'):
                nm = b.strip().splitlines()[0][:60]
                fr = [l.strip()[3:] for l in b.splitlines() if l.strip().startswith("at com.kin")][:2]
                kin.append(f"{nm} | {' < '.join(fr)[:200]}")
        gcw = sum(1 for b in blocks if "WaitForGcToComplete" in b)
        got.append({"file": fn, "subject": subj[:300], "main": mf, "kin_threads": kin[:12], "gc_waiters": gcw,
                    "main_au": any("AutoUpdateManager" in l for l in mf) or (any("App.onCreate" in l for l in mf) and any("park" in l or ".get(" in l for l in mf[:4])), "main_clear": any("clear_sessions" in l or "clearSessions" in l for l in mf),
                    "main_pollonce": any("nativePollOnce" in l for l in mf[:6])})
        log(f"ANR TRACE {label} {fn}: {subj[:160]} | main={mf[:3]}")
    return got


def anr_lines(t_from, t_to=None):
    out = []
    try:
        for l in open(LOGF, errors="replace"):
            m = re.match(r"^\s*(\d{9,}\.\d+)", l)
            if not m:
                continue
            t = float(m.group(1))
            if t < t_from or (t_to and t > t_to):
                continue
            if ("am_anr" in l and PKG in l) or (f"ANR in {PKG}" in l):
                out.append(l.rstrip()[:400])
    except FileNotFoundError:
        pass
    return out


def anr_reasons(t_from, t_to=None):
    rs = []
    for l in anr_lines(t_from, t_to):
        m = re.search(r"am_anr\s*:?\s*\[\d+,\d+,[^,]+,\d+,(.*)\]", l)
        if m:
            rs.append(m.group(1)[:200])
    return rs


def mm_stats(t_from, t_to):
    """longest stretch of Athena's main thread outside epoll/poll between t_from and t_to (per pid); first 8 s of a pid
    (process start) reported separately"""
    x = adb(f"cat {D}/mm.txt", 60)
    rows = []
    for l in x.splitlines():
        p = l.split()
        if len(p) == 3:
            try:
                rows.append((float(p[0]), p[1], p[2]))
            except ValueError:
                pass
    rows = [r for r in rows if t_from <= r[0] <= t_to]
    first_seen = {}
    best = {"max_s": 0.0, "at": None, "max_steady_s": 0.0, "steady_at": None, "samples": len(rows), "pids": 0, "max_gap_s": 0.0,
            "syscall_at_max": None}
    cur = None  # (pid, start time, syscalls seen)
    prev = None

    def close(end):
        pid, st, sc = cur
        d = round(end - st, 2)
        if d > best["max_s"]:
            best["max_s"], best["at"], best["syscall_at_max"] = d, round(st - T0, 1), sorted(sc)[:6]
        if st - first_seen.get(pid, st) > 8 and d > best["max_steady_s"]:
            best["max_steady_s"], best["steady_at"] = d, round(st - T0, 1)

    for t, pid, s in rows:
        first_seen.setdefault(pid, t)
        if prev is not None:
            best["max_gap_s"] = max(best["max_gap_s"], round(t - prev, 2))
        busy = pid != "0" and s not in IDLE_SYSCALLS
        if cur and (not busy or pid != cur[0]):
            close(t); cur = None
        if busy:
            if cur is None:
                cur = (pid, t, set())
            cur[2].add(s)
        prev = t
    if cur and prev:
        close(prev)
    best["pids"] = len([p for p in first_seen if p != "0"])
    return best


def jobs():
    o = adb(f"dumpsys jobscheduler 2>/dev/null | grep -E '{PKG}/'", 60)
    return sorted({int(m.group(1)) for m in re.finditer(rf"#u?\d*a?\d+/(\d+): \S+ {re.escape(PKG)}/", o)})


def shape(on):
    """slow uplink (tc tbf with a deep queue) on every real interface: Athena's blocking UDP sendto then waits for buffer
    space while 1.80's packet thread holds the engine mutex"""
    r = {}
    for l in su("ip -o link", 20).splitlines():
        m = re.match(r"^\d+:\s+([^:@\s]+)", l)
        if not m or re.match(r"^(lo|tun|dummy|sit|ip6|ifb|gre|erspan|ip_vti|ip6_vti)", m.group(1)):
            continue
        i = m.group(1)
        if not on:
            r[i] = su(f"tc qdisc del dev {i} root 2>&1", 15); continue
        for q in ("tbf rate 256kbit burst 16kb limit 16mb", "netem rate 256kbit limit 100000"):
            o = su(f"tc qdisc replace dev {i} root {q} 2>&1 && tc qdisc show dev {i} 2>&1", 15)
            r[i] = f"{q.split()[0]}: {o[-160:]}"
            if q.split()[0] in o and "rror" not in o:
                break
    log(f"SHAPE {on}: {r}")
    return r


def kill9():
    p = adb(f"pidof {PKG}")
    if re.match(r"^[\d ]+$", p or ""):
        su(f"kill -9 {p}")
    for _ in range(20):
        if not adb(f"pidof {PKG}").strip():
            return True
        time.sleep(0.5)
    return False


# ================= scenarios =================
PH = []  # phases: {name, t0, t1, anr_lines, reasons, traces, mm}


def phase_end(name, t0, extra=None):
    t1 = time.time()
    time.sleep(4)
    tr = anr_traces(name)
    e = {"phase": name, "t0": round(t0 - T0, 1), "t1": round(t1 - T0, 1), "anr": len(anr_reasons(t0, t1 + 4)),
         "reasons": anr_reasons(t0, t1 + 4), "anr_log_lines": anr_lines(t0, t1 + 4)[:6], "traces": tr, "main": mm_stats(t0, t1)}
    if extra:
        e.update(extra)
    PH.append(e)
    log(f"PHASE {name}: anr={e['anr']} reasons={e['reasons'][:2]} main_stall_max={e['main']['max_s']} steady={e['main']['max_steady_s']} traces={len(tr)}")
    return e


if A.scenario == "AU":
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    lck = ""
    for _ in range(40):
        lck = su(f"find /data/user/0/{PKG}/cache /data/user/0/{PKG}/no_backup -name 'androidx.work.workdb.lck' 2>/dev/null | head -1", 20).strip()
        if lck.startswith("/"):
            break
        time.sleep(1.5)
    RES["lock_file"] = lck
    RES["work_db"] = su(f"ls -la /data/user/0/{PKG}/no_backup 2>&1 | head", 20)
    time.sleep(6)
    js = jobs()
    RES["jobs"] = js
    tile = f"{PKG}/{TILE}"
    RES["add_tile"] = adb(f"cmd statusbar add-tile {tile}", 20)
    RES["qs_tiles"] = adb("settings get secure sysui_qs_tiles", 10)[-300:]
    RES["jobs_dump"] = adb(f"dumpsys jobscheduler 2>/dev/null | grep -E '{PKG}' | head -8", 60)[-800:]
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    log(f"AU lock={lck!r} jobs={js} add-tile={RES['add_tile']!r}")
    att = []
    for name, lock, how in (("control-activity", False, "activity"), ("lock-activity", True, "activity"),
                            ("lock-tile", True, "tile"), ("lock-job", True, "job")):
        kill9(); time.sleep(2)
        r = {"name": name}
        if lock:
            if not lck.startswith("/"):
                r["invalid"] = "no lock file"; att.append(r); continue
            su(f"rm -f {D}/hold.log; setsid nohup {D}/anrload hold {lck} {A.au_wait + 30} > {D}/hold.log 2>&1 < /dev/null &", 15)
            time.sleep(1)
            h = adb(f"cat {D}/hold.log")
            r["hold"] = h
            if "locked" not in h:
                r["invalid"] = "lock not held"; att.append(r); continue
        t0 = time.time()
        if how == "activity":
            r["trigger"] = adb(f"am start -n {PKG}/{ACT}", 30)
        elif how == "tile":
            adb("cmd statusbar expand-settings", 10); time.sleep(2)
            r["trigger"] = adb(f"cmd statusbar click-tile {tile}", 30)
            adb("cmd statusbar collapse", 10)
        else:
            js = jobs()
            r["trigger"] = " ; ".join(f"{j}: " + adb(f"cmd jobscheduler run -f {PKG} {j}", 20) for j in (js[:3] or [0, 1]))
        got = None
        while time.time() - t0 < A.au_wait:
            if anr_reasons(t0):
                got = time.time(); break
            time.sleep(2)
        r["anr_after_s"] = round(got - t0, 1) if got else None
        r["pid_started"] = bool(adb(f"pidof {PKG}").strip())
        su(f"pkill -f 'anrload hold'", 10)
        dismiss_anr_dialog()
        e = phase_end(name, t0, {"trigger": r.get("trigger", "")[:200]})
        r.update({"anr": e["anr"], "reasons": e["reasons"], "main_au": any(t["main_au"] for t in e["traces"]),
                  "trace_main": e["traces"][0]["main"][:8] if e["traces"] else []})
        att.append(r)
        log(f"AU {name}: {json.dumps(r)[:600]}")
        adb("input keyevent KEYCODE_HOME"); time.sleep(3)
    RES["attempts"] = att

elif A.scenario == "BL":
    meta = json.load(open(os.path.join(A.lists, f"meta-{A.profile}.json")))
    RES["lists"] = [{"title": m["title"], "lines": m["lines"]} for m in meta]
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
    spin(A.spin)
    t0 = time.time()
    ok = start_vpn(PKG, UID)
    RES["vpn_started"] = ok
    KEYS["on"] = True
    for r in range(1, A.rounds + 1):
        tr0 = time.time()
        for b in range(3):
            o = adb(f"am start -n {PKG}/{ACT} -f 0x10008000", 30)
            time.sleep(3)
        js = jobs()
        for j in js:
            adb(f"cmd jobscheduler run -f {PKG} {j}", 20)
        log(f"BL round {r}: 3 re-creations, forced jobs {js}")
        # keep Athena in front while the workers download and parse; until its CPU is idle or the round timeout
        idle = 0; last = None
        while time.time() - tr0 < A.round_timeout:
            time.sleep(5)
            if PKG not in focus():
                adb(f"am start -n {PKG}/{ACT}", 30)
            p = adb(f"pidof {PKG}").split()
            if not p:
                continue
            st = su(f"cat /proc/{p[0]}/stat", 10).split()
            c = int(st[13]) + int(st[14]) if len(st) > 15 else None
            if c is not None and last is not None and (c - last) / 100 / 5 < 0.15:
                idle += 1
            else:
                idle = 0
            last = c
            if idle >= 3 and time.time() - tr0 > 40:
                break
        log(f"BL round {r} done after {time.time() - tr0:.0f} s")
    KEYS["on"] = False
    unspin()
    phase_end("blocklist", t0, {"keys": dict(KEYS), "vpn_at_end": bool(athena_vpn(UID))})

elif A.scenario == "CS":
    ok = start_vpn(PKG, UID)
    RES["vpn_started"] = ok
    time.sleep(5)
    ip, port = A.probe.split(":")
    RES["udp_check"] = adb(f"{D}/anrload udpflood {ip} {port} 2 3 200", 20)
    log(f"UDP check through the VPN: {RES['udp_check']}")
    adb(f"am start -n {PKG}/{ACT}", 30)
    KEYS["on"] = True
    RES["shape"] = shape(True)
    t0 = time.time()
    adb(f"rm -f {D}/flood.log; setsid nohup {D}/anrload udpflood {ip} {port} 64 {A.cs_secs} 1200 > {D}/flood.log 2>&1 < /dev/null &", 15)
    n_clear = n_flap = 0; last_flap = time.time()
    while time.time() - t0 < A.cs_secs:
        o = su(f"am startservice -n {PKG}/{SERVER} -a {CLEAR}", 20)
        n_clear += 1
        if n_clear <= 2:
            log(f"clear intent: {o[-160:]}")
        if time.time() - last_flap > 30:
            adb("svc wifi disable"); time.sleep(4); adb("svc wifi enable"); n_flap += 1; last_flap = time.time()
            time.sleep(4); shape(True)
        if PKG not in focus():
            adb(f"am start -n {PKG}/{ACT}", 30)
        time.sleep(3)
    KEYS["on"] = False
    shape(False)
    time.sleep(3)
    RES["flood"] = adb(f"cat {D}/flood.log", 20)[-400:]
    phase_end("clear-sessions", t0, {"clear_intents": n_clear, "wifi_flaps": n_flap, "keys": dict(KEYS),
                                     "vpn_at_end": bool(athena_vpn(UID))})

# ================= collect =================
STOP.set()
su(f"touch {D}/mm.stop")
time.sleep(2)
adbx(["pull", f"{D}/mm.txt", os.path.join(OUT, "mainthread.txt")], 60)
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logcat-dump.txt"))
open(os.path.join(OUT, "dropbox-anr.txt"), "w").write(adb("dumpsys dropbox --print data_app_anr", 120) + "\n")
L = open(LOGF, errors="replace").read().splitlines()
pid_lines = [l for l in L if re.search(rf"am_proc_start.*{re.escape(PKG)}|am_proc_died.*{re.escape(PKG)}|am_kill.*{re.escape(PKG)}", l)]
RES["proc_events"] = len(pid_lines)
RES["crash"] = [l[:300] for l in L if ("am_crash" in l and PKG in l) or ("Fatal signal" in l and PKG[-12:] in l)][:5]
RES["blocking_gc_waits"] = sum(1 for l in L if "Waiting for a blocking GC" in l)
sus = []
for l in L:
    m = re.search(r"Suspending all threads took: ([\d.]+)(ms|s|us)", l)
    if m:
        v = float(m.group(1)) * {"ms": 1e-3, "s": 1.0, "us": 1e-6}[m.group(2)]
        sus.append(v)
RES["suspend_all_max_s"] = round(max(sus), 3) if sus else None
RES["suspend_all_n"] = len(sus)
cd, st = [], None
for l in L:  # 1.80 logs both around the blocking jni_clear_sessions call on the main thread
    m = re.match(r"^\s*(\d{9,}\.\d+)", l)
    if not m or " Athena" not in l:
        continue
    if "Clearing all active sessions due to" in l:
        st = float(m.group(1))
    elif "All sessions cleared successfully" in l and st:
        cd.append(float(m.group(1)) - st); st = None
cd.sort()
RES["clear_calls"] = {"n": len(cd), "max_s": round(cd[-1], 3) if cd else None, "p90_s": round(cd[int(len(cd) * 0.9)], 3) if cd else None,
                      "over_1s": sum(1 for v in cd if v > 1), "unfinished_at_end": st is not None}
RES["phases"] = PH
RES["anr_total"] = sum(p["anr"] for p in PH)
RES["anr_all_log"] = anr_lines(T0)[:20]
RES["main_stall_max_s"] = max((p["main"]["max_s"] for p in PH), default=None)
RES["main_stall_steady_max_s"] = max((p["main"]["max_steady_s"] for p in PH), default=None)
finish("ok")

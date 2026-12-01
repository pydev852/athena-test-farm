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
  TR  #14 triggers left in main (research/bug14/code_analysis.md): big lists (--extra lp, default real) as DENY, low-end
      heap (heap=128 -> dalvik.vm.heapgrowthlimit, framework restart), app pinned to mask, VPN on via the UI, then for secs:
      a rotation every rot s (each MainActivity creation enqueues 1-2 non-unique refresh workers), uimode night every
      night-th cycle, and every dnsn-th cycle Settings > Filtering (cancel + immediate re-enqueue of the periodic job) with
      quick on/off toggles of Malware/Ad Protection (tog=1); key events focus-gated. Counts WorkManager rows of the update
      worker (workrows.json), explicit GCs, rule loads (debug builds), OOM lines, GC waits, ANR traces.
  TF  functional check of the blocklist update paths (--extra lp, default builtin, plus a list file only this script changes):
      VPN start loads the lists, the startup refresh loads a list file changed on disk, a Malware Protection toggle downloads
      and loads its list (and off unloads it), DNS screen visits keep one periodic job, a forced periodic run (jobscheduler
      run -f) loads the changed list again. DNS through the VPN as shell uid; results in tf_checks / tf_ok.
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
ap.add_argument("--scenario", required=True, choices=["AU", "BL", "CS", "PO", "TR", "TF"])
ap.add_argument("--out", required=True)
ap.add_argument("--lists")
ap.add_argument("--profile", default="real")
ap.add_argument("--rounds", type=int, default=3)
ap.add_argument("--round-timeout", type=int, default=420)
ap.add_argument("--spin", type=int, default=0)
ap.add_argument("--au-wait", type=int, default=100)
ap.add_argument("--cs-secs", type=int, default=240)
ap.add_argument("--probe", default="203.0.113.1:9001")
ap.add_argument("--extra", default="", help="PO knobs k=v,...: w workers, lp list profile (synNkM or a blocklist.py profile), "
                "mask taskset mask, nice spinner nice, secs watch, mode bg|fg, gap launch-to-HOME s, memhigh, vpn 0|1, boot 0|1, nkey")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("", "ui", "anr"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": A.scenario, "api": os.environ.get("FARM_API"), "ram_mb": os.environ.get("FARM_RAM"),
        "cores": os.environ.get("FARM_CORES"), "rep": os.environ.get("FARM_REP"), "gh_run": os.environ.get("GITHUB_RUN_ID"),
        "spin": A.spin, "profile": A.profile if A.scenario in ("BL", "PO") else None, "extra": A.extra}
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
        dd = [b for b in blocks if b.startswith('"DefaultDispatcher')]
        PARSE = re.compile(r"BlocklistParser|RuleDatabase|HostsParser|parseHosts|DomainCache|kotlin\.text\.Regex|java\.util\.regex|com\.kin\.athena")
        ddp = [b for b in dd if PARSE.search(b)]
        ddsum = []
        for b in dd:
            h = b.splitlines()[0]
            st = (re.search(r"\b(Runnable|Native|Waiting|TimedWaiting|Blocked|Sleeping|Suspended|WaitingForGcToComplete|WaitingPerformingGc)\b", h) or [None, "?"])[1]
            fr = [l.strip()[3:] for l in b.splitlines() if l.strip().startswith("at ")]
            k = [f for f in fr if "com.kin" in f][:1]
            ddsum.append(f"{h[1:h.find(chr(34), 1)]} {st} {'GCWAIT ' if 'WaitForGcToComplete' in b else ''}| {(fr[0] if fr else '')[:90]} | {(k[0] if k else '')[:110]}")
        hd = next((b for b in blocks if b.startswith('"HeapTaskDaemon')), "")
        got.append({"file": fn, "subject": subj[:300], "main": mf, "kin_threads": kin[:12], "gc_waiters": gcw,
                    "main_au": any("AutoUpdateManager" in l for l in mf) or (any("App.onCreate" in l for l in mf) and any("park" in l or ".get(" in l for l in mf[:4])), "main_clear": any("clear_sessions" in l or "clearSessions" in l for l in mf),
                    "main_pollonce": "nativePollOnce" in next((l for l in mf if l.startswith("at ")), ""),
                    "dd_threads": len(dd), "dd_parser": len(ddp), "dd_runnable": sum(1 for b in dd if "Runnable" in b.splitlines()[0]),
                    "dd_gcwait": sum(1 for b in dd if "WaitForGcToComplete" in b), "dd": ddsum[:16],
                    "heaptask": " ".join(hd.splitlines()[:1])[:120] + " | " + " / ".join(l.strip()[:70] for l in hd.splitlines()[1:12] if "native:" in l or "at " in l)[:300]})
        log(f"ANR TRACE {label} {fn}: {subj[:160]} | main={mf[:3]} | DefaultDispatcher={len(dd)} parser={len(ddp)} gcwait={gcw}")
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

elif A.scenario == "PO":
    # Backup recipe repro/anr-pollonce-vm.sh + device/anr-e3.sh + device/anr-arm.sh on the farm (low-end emulator)
    X = {"w": "9", "lp": "syn300k3", "mask": "1", "nice": "0", "secs": "300", "mode": "bg", "gap": "4", "memhigh": "", "vpn": "0",
         "nkey": "20"}
    for kv in filter(None, A.extra.split(",")):
        k, _, v = kv.partition("=")
        X[k.strip()] = v.strip()
    RES["po"] = dict(X)
    NW, MASK, SECS = int(X["w"]), X["mask"], int(X["secs"])
    # ---- lists: synthetic "syn<K>k<N>" (N lists of K thousand hosts lines, as the backup's big.txt) or a blocklist.py profile
    m = re.fullmatch(r"syn(\d+)k(\d+)", X["lp"])
    if m:
        k, n = int(m.group(1)), int(m.group(2))
        os.makedirs(A.lists or "lists", exist_ok=True)
        f = os.path.join(A.lists or "lists", f"syn{k}k.txt")
        if not os.path.exists(f):
            import random
            random.seed(7)
            with open(f, "w") as o:
                o.write("# synthetic hosts list\n")
                for i in range(k * 1000):
                    o.write("0.0.0.0 ad%d-%s.tracker%d.example\n" % (i, "".join(random.choice("abcdefghijklmnop") for _ in range(8)), i % 997))
        meta = [{"title": f"list{i}", "url": f"https://example.invalid/list{i}.txt", "file": f"https%3A%2F%2Fexample.invalid%2Flist{i}.txt",
                 "src": f, "lines": k * 1000 + 1} for i in range(1, n + 1)]
    else:
        meta = json.load(open(os.path.join(A.lists, f"meta-{X['lp']}.json")))
        for mm_ in meta:
            mm_["src"] = os.path.join(A.lists, mm_["file"])
    RES["lists"] = [{"title": m_["title"], "lines": m_["lines"]} for m_ in meta]
    F = f"/data/data/{PKG}/files"
    # ---- first start: creates WorkManager's rows (the one-time RuleDatabaseUpdateWorker we clone)
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(14)
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    adb(f"am force-stop {PKG}"); time.sleep(2)
    # ---- lists as DENY (setlist.sh)
    cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                     "items": [{"title": m_["title"], "location": m_["url"], "state": "DENY"} for m_ in meta], "exceptions": []}}
    hj = os.path.join(OUT, "hosts.json"); json.dump(cfg, open(hj, "w"))
    adbx(["push", hj, f"{D}/hosts.json"], 60)
    pushed = set()
    for m_ in meta:
        if m_["src"] not in pushed:
            adbx(["push", m_["src"], f"{D}/{os.path.basename(m_['src'])}"], 300); pushed.add(m_["src"])
    own = su(f"stat -c %u:%g /data/data/{PKG}")
    cmd = f"mkdir -p {F} && cp {D}/hosts.json {F}/hosts.json"
    for m_ in meta:
        cmd += f" && cp {D}/{os.path.basename(m_['src'])} '{F}/{m_['file']}'"
    cmd += f" && chown -R {own} {F} && chmod 700 {F} && chmod 600 {F}/hosts.json {F}/https%3A* && restorecon -R {F} && ls -l {F} | head -20"
    log(f"configure: {su(cmd, 180)[-600:]}")
    # ---- arm: N pending clones of the one-time update worker row (anr-arm.sh), edited on the host with sqlite3
    import sqlite3, uuid
    wdir = os.path.join(OUT, "workdb"); os.makedirs(wdir, exist_ok=True)
    DB = f"/data/data/{PKG}/no_backup/androidx.work.workdb"
    su(f"rm -rf {D}/wdb; mkdir {D}/wdb; for x in '' -wal -shm; do [ -f {DB}$x ] && cp {DB}$x {D}/wdb/; done; chmod -R 777 {D}/wdb", 30)
    for x in ("", "-wal"):  # no -shm: sqlite rebuilds the WAL index on the host
        adbx(["pull", f"{D}/wdb/androidx.work.workdb{x}", os.path.join(wdir, f"androidx.work.workdb{x}")], 60)
    arm = {}
    try:
        c = sqlite3.connect(os.path.join(wdir, "androidx.work.workdb"))
        cols = [r[1] for r in c.execute("pragma table_info('WorkSpec')")]
        arm["workers"] = [list(r) for r in c.execute("select worker_class_name, interval_duration, state, count(*) from WorkSpec group by 1,2,3")]
        src = c.execute("select id, worker_class_name from WorkSpec where interval_duration=0 and (worker_class_name like '%RuleDatabase%' "
                        "or worker_class_name like '%locklist%' or worker_class_name like '%Hosts%Update%') order by rowid desc limit 1").fetchone()
        if src:
            sid, wcls = src
            arm["class"] = wcls
            oth = [x for x in cols if x != "id"]
            now = int(time.time() * 1000)
            sets = ["state=0", "run_attempt_count=0", "schedule_requested_at=-1", "initial_delay=0"]
            sets.append(f"last_enqueue_time={now}" if "last_enqueue_time" in cols else f"period_start_time={now}")
            if "next_schedule_time_override" in cols:
                sets.append("next_schedule_time_override=9223372036854775807")
            c.execute(f"update WorkSpec set state=2 where worker_class_name=? and interval_duration=0 and state in (0,1)", (wcls,))
            for i in range(NW):
                u = str(uuid.uuid4())
                c.execute(f"insert into WorkSpec (id,{','.join(oth)}) select ?,{','.join(oth)} from WorkSpec where id=?", (u, sid))
                c.execute(f"update WorkSpec set {', '.join(sets)} where id=?", (u,))
                for (tg,) in c.execute("select tag from WorkTag where work_spec_id=?", (sid,)).fetchall():
                    c.execute("insert into WorkTag(tag, work_spec_id) values(?,?)", (tg, u))
            c.commit()
            c.execute("pragma wal_checkpoint(TRUNCATE)")
            arm["pending"] = c.execute("select count(*) from WorkSpec where worker_class_name=? and interval_duration=0 and state=0", (wcls,)).fetchone()[0]
        else:
            arm["error"] = "no one-time update worker row"
        c.close()
        adbx(["push", os.path.join(wdir, "androidx.work.workdb"), f"{D}/wdb/new.db"], 60)
        arm["install"] = su(f"chmod 644 {D}/wdb/new.db; cp {D}/wdb/new.db {DB} && rm -f {DB}-wal {DB}-shm && chown {own} {DB} && chmod 660 {DB} && restorecon {DB} && echo ok", 30)
    except Exception as e:
        arm["error"] = repr(e)[:300]
    RES["arm"] = arm
    log(f"ARM {json.dumps(arm)[:800]}")
    # ---- low-end CPU: spinners pinned to the app's CPU mask, app pinned to it after every (re)start
    SPN = A.spin
    for i in range(SPN):
        pre = f"taskset {MASK} " if MASK != "0" else ""
        su(f"setsid nohup {pre}nice -n {X['nice']} sh -c 'while :; do :; done' >/dev/null 2>&1 < /dev/null & echo $! >> {D}/spin.pids", 10)
    if SPN:
        log(f"SPIN {SPN} busy loops mask={MASK} nice={X['nice']}: {adb(f'cat {D}/spin.pids')}")
    UQ = UID
    SAMP = f"""P=$(pidof {PKG} | cut -d' ' -f1); [ -n "$P" ] || {{ echo none; exit 0; }}
[ "{MASK}" != 0 ] && taskset -ap {MASK} $P >/dev/null 2>&1
[ -n "{X['memhigh']}" ] && for g in /sys/fs/cgroup/apps/uid_{UQ} /sys/fs/cgroup/uid_{UQ}; do [ -d $g ] && echo {X['memhigh']} > $g/memory.high 2>/dev/null; done
nd=0; nr=0; for t in /proc/$P/task/*; do read n < $t/comm; case "$n" in DefaultDispatch*) nd=$((nd+1)); read st < $t/stat; case "$st" in *") R "*) nr=$((nr+1));; esac;; esac; done
echo "$P $(ls /proc/$P/task | wc -l) $nd $nr $(grep -E '^(VmRSS|VmHWM|VmSwap)' /proc/$P/status | tr -s ' \\t' ' ' | cut -d' ' -f2 | tr '\\n' ' ')$(cut -d' ' -f14,15 /proc/$P/stat)"
"""
    open(os.path.join(OUT, "samp.sh"), "w").write(SAMP)
    adbx(["push", os.path.join(OUT, "samp.sh"), f"{D}/samp.sh"], 30)
    S = []

    def sample():
        o = su(f"sh {D}/samp.sh", 20).split()
        if len(o) >= 9:
            try:
                r = {"t": round(time.time() - T0, 1), "pid": o[0], "thr": int(o[1]), "dd": int(o[2]), "dd_r": int(o[3]), "rss": int(o[4]) // 1024,
                     "hwm": int(o[5]) // 1024, "swap": int(o[6]) // 1024, "cpu": int(o[7]) + int(o[8])}
                S.append(r); return r
            except ValueError:
                pass
        S.append({"t": round(time.time() - T0, 1), "pid": None}); return None

    def top():
        return PKG + "/" in adb("dumpsys activity activities 2>/dev/null | grep -m1 -E 'topResumedActivity|mResumedActivity'")

    TRIG = []
    t0 = time.time()
    if X["vpn"] == "1":
        RES["vpn_started"] = start_vpn(PKG, UID)
    else:
        adb(f"am start -n {PKG}/{ACT}", 30)
    sample()
    time.sleep(float(X["gap"]))
    if X["mode"] == "bg":
        adb("input keyevent KEYCODE_HOME")
    KEYS["on"] = True
    tk = 0
    while time.time() - t0 < SECS:
        r = sample()
        if r and len(S) % 3 == 0:
            log(f"PO t={r['t']} pid={r['pid']} thr={r['thr']} dd={r['dd']} dd_run={r['dd_r']} rss={r['rss']}M hwm={r['hwm']}M swap={r['swap']}M")
        tk += 1
        k = tk % 5
        if k == 4 and X.get("boot", "1") == "0":
            k = 1  # no BOOT_COMPLETED (1.80 then starts the VPN service from the background: a crash on API < 34)
        if k == 1:
            adb("input keyevent KEYCODE_SLEEP"); time.sleep(2); adb("input keyevent KEYCODE_WAKEUP"); adb("wm dismiss-keyguard")
            TRIG.append("screen")
        elif k == 2:
            o = adb(f"cmd jobscheduler timeout -u 0 {PKG}", 20); TRIG.append("jobto")
        elif k == 3:
            adb(f"am start -n {PKG}/{ACT}", 30); time.sleep(2)
            n = 0
            for _ in range(int(X["nkey"])):
                if PKG in focus():
                    adb("input keyevent KEYCODE_DPAD_DOWN", 15); n += 1
                time.sleep(1)
            TRIG.append(f"ui{n}")
            if X["mode"] == "bg":
                time.sleep(6); adb("input keyevent KEYCODE_HOME")
        elif k == 4:  # foreground broadcast (10 s timeout) to the app's receivers, as the system would send it
            o = su(f"am broadcast -f 0x10000000 -a android.intent.action.BOOT_COMPLETED -p {PKG} 2>&1 | tail -1", 20)
            TRIG.append("boot")
        if X["mode"] == "fg" and PKG not in focus():
            adb(f"am start -n {PKG}/{ACT}", 30)
        time.sleep(5)
    KEYS["on"] = False
    unspin()
    live = [x for x in S if x.get("pid")]
    RES["samples"] = {"n": len(S), "alive": len(live), "pids": sorted({x["pid"] for x in live}),
                      "dd_max": max((x["dd"] for x in live), default=0), "dd_running_max": max((x["dd_r"] for x in live), default=0),
                      "rss_max_mb": max((x["rss"] for x in live), default=0), "hwm_max_mb": max((x["hwm"] for x in live), default=0),
                      "swap_max_mb": max((x["swap"] for x in live), default=0),
                      "busy_s": round(sum(max(0, b["cpu"] - a["cpu"]) for a, b in zip(live, live[1:]) if a["pid"] == b["pid"]) / 100, 1)}
    json.dump(S, open(os.path.join(OUT, "samples.json"), "w"))
    RES["triggers"] = TRIG
    phase_end("pollonce", t0, {"keys": dict(KEYS), "samples": RES["samples"]})

elif A.scenario == "TR":
    # #14 remaining triggers in main (research/bug14/code_analysis.md): Activity re-creation (every MainActivity creation
    # enqueues 1-2 non-unique full refresh workers), DNS screen visits (cancel + re-enqueue of the periodic job, which runs at
    # once), quick blocklist toggles, big lists near a low-end heap limit; VPN on so every worker reloads the rules in-process
    X = {"lp": "real", "mask": "1", "heap": "128", "secs": "420", "rot": "4", "dnsn": "3", "tog": "1", "night": "10"}
    for kv in filter(None, A.extra.split(",")):
        k, _, v = kv.partition("=")
        X[k.strip()] = v.strip()
    RES["tr"] = dict(X)
    MASK, SECS, ROT = X["mask"], int(X["secs"]), float(X["rot"])
    if X["heap"] not in ("", "0"):  # low-end heap: zygote reads heapgrowthlimit at start
        h = int(X["heap"])
        su(f"setprop dalvik.vm.heapgrowthlimit {h}m; setprop dalvik.vm.heapsize {2 * h}m; setprop sys.boot_completed 0; stop; sleep 2; start", 60)
        t_b = time.time()
        while time.time() - t_b < 600 and adb("getprop sys.boot_completed").strip() != "1":
            time.sleep(3)
        time.sleep(10)
        for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "input keyevent KEYCODE_WAKEUP",
                  "wm dismiss-keyguard"):
            adb(c)
        RES["heap_set"] = {"boot_s": round(time.time() - t_b, 1), "heapgrowthlimit": adb("getprop dalvik.vm.heapgrowthlimit")}
        log(f"TR heap {RES['heap_set']}")
    meta = json.load(open(os.path.join(A.lists, f"meta-{X['lp']}.json")))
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
    log(f"configure: {su(cmd, 120)[-300:]}")
    SAMP = f"""P=$(pidof {PKG} | cut -d' ' -f1); [ -n "$P" ] || {{ echo none; exit 0; }}
[ "{MASK}" != 0 ] && taskset -ap {MASK} $P >/dev/null 2>&1
nd=0; nr=0; for t in /proc/$P/task/*; do read n < $t/comm; case "$n" in DefaultDispatch*) nd=$((nd+1)); read st < $t/stat; case "$st" in *") R "*) nr=$((nr+1));; esac;; esac; done
echo "$P $(ls /proc/$P/task | wc -l) $nd $nr $(grep -E '^(VmRSS|VmHWM|VmSwap)' /proc/$P/status | tr -s ' \\t' ' ' | cut -d' ' -f2 | tr '\\n' ' ')$(cut -d' ' -f14,15 /proc/$P/stat)"
"""
    open(os.path.join(OUT, "samp.sh"), "w").write(SAMP)
    adbx(["push", os.path.join(OUT, "samp.sh"), f"{D}/samp.sh"], 30)
    S = []

    def sample():
        o = su(f"sh {D}/samp.sh", 20).split()
        if len(o) >= 9:
            try:
                r = {"t": round(time.time() - T0, 1), "pid": o[0], "thr": int(o[1]), "dd": int(o[2]), "dd_r": int(o[3]), "rss": int(o[4]) // 1024,
                     "hwm": int(o[5]) // 1024, "swap": int(o[6]) // 1024, "cpu": int(o[7]) + int(o[8])}
                S.append(r); return r
            except ValueError:
                pass
        S.append({"t": round(time.time() - T0, 1), "pid": None}); return None

    import sqlite3
    WDB = f"/data/data/{PKG}/no_backup/androidx.work.workdb"
    wq = os.path.join(OUT, "workdb"); os.makedirs(wq, exist_ok=True)
    WQ = []

    def work_rows():
        """RuleDatabaseUpdateWorker rows by WorkManager state (0 enqueued, 1 running, 2 succeeded, 3 failed, 4 blocked, 5 cancelled)"""
        su(f"rm -rf {D}/wq; mkdir {D}/wq; for x in '' -wal; do [ -f {WDB}$x ] && cp {WDB}$x {D}/wq/; done; chmod -R 777 {D}/wq", 30)
        for x in ("", "-wal"):
            p = os.path.join(wq, f"androidx.work.workdb{x}")
            if os.path.exists(p):
                os.remove(p)
            adbx(["pull", f"{D}/wq/androidx.work.workdb{x}", p], 60)
        r = {"t": round(time.time() - T0, 1)}
        try:
            c = sqlite3.connect(os.path.join(wq, "androidx.work.workdb"))
            for cls, iv, st, n in c.execute("select worker_class_name, interval_duration, state, count(*) from WorkSpec group by 1,2,3"):
                if "RuleDatabase" in cls or "locklist" in cls:
                    r[f"{'per' if iv else 'one'}{st}"] = n
            c.close()
        except Exception as e:
            r["err"] = repr(e)[:120]
        WQ.append(r)
        return r

    W_, H_ = 1080, 2400
    m_ = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m_:
        W_, H_ = int(m_.group(1)), int(m_.group(2))
    NAV = {"dns_ok": 0, "dns_fail": 0, "toggles": 0, "settings_btn_miss": 0}

    def ensure_front():
        if PKG not in focus():
            adb(f"am start -n {PKG}/{ACT}", 30); time.sleep(2)

    def go_dns():
        adb("settings put system user_rotation 0; wm user-rotation lock 0 >/dev/null 2>&1"); time.sleep(1.5)  # portrait for the taps (also one more re-creation)
        ensure_front()
        nodes = uidump()
        n, _ = find(nodes, ["Filtering"])
        if not n:
            w = max([x["b"][2] for x in nodes] or [W_]); h = max([x["b"][3] for x in nodes] or [H_])
            c = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][3] <= h * 0.16
                 and x["b"][0] >= w * 0.7]
            c.sort(key=lambda x: -x["b"][0])
            if not c:
                NAV["settings_btn_miss"] += 1; return False
            tap(PKG, c[0], "settings button"); time.sleep(1.5)
            nodes = uidump()
            n, _ = find(nodes, ["Filtering"])
        if not n:
            NAV["dns_fail"] += 1; return False
        tap(PKG, n, "Filtering (DNS screen)"); time.sleep(1.5)
        NAV["dns_ok"] += 1
        return True

    def toggle_lists():
        nodes = uidump()
        for t in ("Malware Protection", "Ad Protection"):
            n, _ = find(nodes, [t])
            if n:
                tap(PKG, n, f"toggle {t}"); time.sleep(0.6); tap(PKG, n, f"toggle back {t}"); NAV["toggles"] += 2
                time.sleep(0.6)

    adb("settings put system accelerometer_rotation 0")
    t0 = time.time()
    RES["vpn_started"] = start_vpn(PKG, UID)
    work_rows()
    KEYS["on"] = True
    TRIG = {"rotate": 0, "night": 0, "dns": 0}
    rot = 0; cyc = 0; last_wq = time.time(); mi = []
    while time.time() - t0 < SECS:
        cyc += 1
        ensure_front()
        rot ^= 1
        adb(f"settings put system user_rotation {rot}; wm user-rotation lock {rot} >/dev/null 2>&1"); TRIG["rotate"] += 1  # API 34 ignores the setting alone
        if X["night"] != "0" and cyc % int(X["night"]) == 0:
            adb(f"cmd uimode night {'yes' if (cyc // int(X['night'])) % 2 else 'no'}"); TRIG["night"] += 1
        time.sleep(ROT)
        if X["dnsn"] != "0" and cyc % int(X["dnsn"]) == 0:
            rot = 0
            if go_dns():
                TRIG["dns"] += 1
                if X["tog"] == "1":
                    toggle_lists()
                time.sleep(1)
            adb("input keyevent KEYCODE_BACK"); time.sleep(0.8); adb("input keyevent KEYCODE_BACK"); time.sleep(0.5)
        r = sample()
        if r and cyc % 3 == 0:
            log(f"TR t={r['t']} pid={r['pid']} thr={r['thr']} dd={r['dd']} dd_run={r['dd_r']} rss={r['rss']}M hwm={r['hwm']}M trig={TRIG}")
        if time.time() - last_wq > 30:
            last_wq = time.time()
            log(f"TR work rows {work_rows()}")
            mi.append({"t": round(time.time() - T0, 1), "mem": adb(f"dumpsys meminfo {PKG} 2>/dev/null | grep -E '^ *(Java Heap|Native Heap|TOTAL PSS)' | head -3", 60)})
    KEYS["on"] = False
    adb("settings put system user_rotation 0; wm user-rotation lock 0 >/dev/null 2>&1"); adb("cmd uimode night no")
    time.sleep(20)
    work_rows()
    live = [x for x in S if x.get("pid")]
    RES["samples"] = {"n": len(S), "alive": len(live), "pids": sorted({x["pid"] for x in live}),
                      "dd_max": max((x["dd"] for x in live), default=0), "dd_running_max": max((x["dd_r"] for x in live), default=0),
                      "rss_max_mb": max((x["rss"] for x in live), default=0), "hwm_max_mb": max((x["hwm"] for x in live), default=0),
                      "busy_s": round(sum(max(0, b["cpu"] - a["cpu"]) for a, b in zip(live, live[1:]) if a["pid"] == b["pid"]) / 100, 1)}
    json.dump(S, open(os.path.join(OUT, "samples.json"), "w"))
    json.dump(WQ, open(os.path.join(OUT, "workrows.json"), "w"))
    json.dump(mi, open(os.path.join(OUT, "meminfo.json"), "w"))
    tot = WQ[-1] if WQ else {}
    RES["work"] = {"final": tot, "pending_max": max((sum(v for k, v in w.items() if k[:3] in ("one", "per") and k[3:] in ("0", "1", "4")) for w in WQ), default=None),
                   "one_time_total": sum(v for k, v in tot.items() if k.startswith("one"))}
    RES["triggers"] = TRIG
    RES["nav"] = NAV
    phase_end("triggers", t0, {"keys": dict(KEYS), "samples": RES["samples"], "triggers": TRIG})
    L_ = open(LOGF, errors="replace").read().splitlines()
    pids_ = set(RES["samples"]["pids"])
    mine = [l for l in L_ if len(l.split()) > 2 and l.split()[1] in pids_]
    RES["tr_log_creates"] = sum(1 for l in L_ if "wm_on_create_called" in l and "MainActivity" in l)
    RES["tr_log"] = {"explicit_gc": sum(1 for l in mine if "Explicit concurrent" in l),
                     "rules_loaded": sum(1 for l in mine if "Domain rules loaded" in l),
                     "skip_covered": sum(1 for l in mine if "Skipping rebuild" in l),
                     "update_started": sum(1 for l in mine if "DNS blocklist" in l and "started" in l),
                     "oom_rules": sum(1 for l in mine if "Out of memory loading the domain rules" in l),
                     "oom_any": sum(1 for l in mine if "OutOfMemoryError" in l)}
    log(f"TR log {RES['tr_log']} work {RES['work']}")

elif A.scenario == "TF":
    # Functional check of the blocklist update paths (bug14 fixes): the VPN start loads the lists; the startup refresh loads
    # a list file that changed on disk although no download changed; a skip when nothing changed (debug log); a list
    # toggle downloads and loads its list and turns the switch on/off; DNS screen visits keep exactly one periodic job;
    # a forced run of the periodic job loads a changed list again. DNS answers through the VPN (ping as shell uid).
    X = {"lp": "builtin", "visits": "3"}
    for kv in filter(None, A.extra.split(",")):
        k, _, v = kv.partition("=")
        X[k.strip()] = v.strip()
    RES["tf"] = dict(X)
    meta = json.load(open(os.path.join(A.lists, f"meta-{X['lp']}.json")))
    RES["lists"] = [{"title": m["title"], "lines": m["lines"]} for m in meta]
    CU = "https://example.invalid/athena-fn.txt"  # never downloads: its file is changed only by this script
    CFN = "https%3A%2F%2Fexample.invalid%2Fathena-fn.txt"
    MAL = "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt"
    WIKI, CTRL = "www.wikipedia.org", "example.com"
    # Fresh names per check, so no resolver cache answers: <x>.198-51-100-N.sslip.io resolves to 198.51.100.N unless blocked
    import random
    RND = "%06x" % random.randrange(1 << 24)

    def fresh(tag, n):
        return f"tf{tag}-{RND}.198-51-100-{n}.sslip.io"
    AD = next((d for d in ("doubleclick.net", "googleadservices.com") if any(m.get("contains", {}).get(d) for m in meta)), "doubleclick.net")
    items = [{"title": m["title"], "location": m["url"], "state": "DENY"} for m in meta] + [{"title": "Fn list", "location": CU, "state": "DENY"}]
    hj = os.path.join(OUT, "hosts.json")
    json.dump({"hosts": {"enabled": True, "automaticRefresh": False, "items": items, "exceptions": []}}, open(hj, "w"))
    open(os.path.join(OUT, CFN), "w").write("0.0.0.0 placeholder.invalid\n")
    F = f"/data/data/{PKG}/files"
    adbx(["push", hj, f"{D}/hosts.json"], 60)
    adbx(["push", os.path.join(OUT, CFN), f"{D}/{CFN}"], 60)
    for m in meta:
        adbx(["push", os.path.join(A.lists, m["file"]), f"{D}/{m['file']}"], 300)
    own = su(f"stat -c %u:%g /data/data/{PKG}")
    cmd = f"mkdir -p {F} && cp {D}/hosts.json {F}/hosts.json && cp {D}/{CFN} {F}/{CFN}"
    for m in meta:
        cmd += f" && cp {D}/{m['file']} {F}/{m['file']}"
    cmd += f" && chown -R {own} {F} && chmod 700 {F} && chmod 600 {F}/* && restorecon -R {F}"
    log(f"configure: {su(cmd, 120)[-300:]}")
    import sqlite3
    WDB = f"/data/data/{PKG}/no_backup/androidx.work.workdb"
    wq = os.path.join(OUT, "workdb"); os.makedirs(wq, exist_ok=True)
    CHK = {}

    def check(name, ok, **detail):
        CHK[name] = {"ok": bool(ok), **detail}
        log(f"TF CHECK {name}: {'OK' if ok else 'FAIL'} {json.dumps(detail)[:400]}")

    def wrows():
        """update-worker rows: one-time counts by state, periodic rows (state, period_count, interval min)"""
        su(f"rm -rf {D}/wq; mkdir {D}/wq; for x in '' -wal; do [ -f {WDB}$x ] && cp {WDB}$x {D}/wq/; done; chmod -R 777 {D}/wq", 30)
        for x in ("", "-wal"):
            p = os.path.join(wq, f"androidx.work.workdb{x}")
            if os.path.exists(p):
                os.remove(p)
            adbx(["pull", f"{D}/wq/androidx.work.workdb{x}", p], 60)
        r = {"t": round(time.time() - T0, 1), "one": {}, "per": []}
        try:
            c = sqlite3.connect(os.path.join(wq, "androidx.work.workdb"))
            for cls, iv, st, pc in c.execute("select worker_class_name, interval_duration, state, period_count from WorkSpec"):
                if "RuleDatabase" not in cls:
                    continue
                if iv:
                    r["per"].append([st, pc, iv // 60000])
                else:
                    r["one"][str(st)] = r["one"].get(str(st), 0) + 1
            c.close()
        except Exception as e:
            r["err"] = repr(e)[:120]
        return r

    def busy(r):
        return sum(v for k, v in r["one"].items() if k in ("0", "1", "4")) + sum(1 for p in r["per"] if p[0] == 1)

    def wait_work(label, timeout=300, settle=8):
        t1 = time.time(); time.sleep(6); r = wrows()
        while busy(r) and time.time() - t1 < timeout:
            time.sleep(5); r = wrows()
        time.sleep(settle)
        log(f"TF work {label} after {time.time() - t1:.0f}s: {r}")
        return r

    def resolve(d):
        for n in athena_vpn(UID):
            adb(f"su 0 ndc resolver flushnet {n}", 15)
        o = adb(f"ping -c 1 -W 2 {d} 2>&1 | head -3", 20)
        m = re.search(r"PING \S+ \(([^)]+)\)", o)
        return m.group(1) if m else ("unknown host" if "unknown host" in o else o[:60])

    def is_ip(v):
        return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", v)) and v not in ("0.0.0.0", "127.0.0.1")

    def dns(label):
        r = {d: resolve(d) for d in (CTRL, WIKI, AD)}
        log(f"TF DNS {label}: {r}")
        return r

    def mylog():
        """Athena's own log lines of the app pids seen so far (debug builds log the rule loads)"""
        L_ = open(LOGF, errors="replace").read().splitlines()
        pids_ = set(re.findall(rf"Start proc (\d+):{re.escape(PKG)}/", "\n".join(L_))) | {adb(f"pidof {PKG}").strip()}
        return [l for l in L_ if len(l.split()) > 2 and l.split()[1] in pids_ and " Athena" in l]

    def counts():
        ml = mylog()
        tot = [int(m.group(1)) for l in ml for m in [re.search(r"Domain rules loaded: (\d+) total", l)] if m]
        return {"loaded": sum(1 for l in ml if "Domain rules loaded:" in l), "skip": sum(1 for l in ml if "Skipping rebuild" in l),
                "skip_unchanged": sum(1 for l in ml if "no list file or exception changed" in l),
                "auto_started": sum(1 for l in ml if "auto-update started" in l), "manual_started": sum(1 for l in ml if "manual update started" in l),
                "oom": sum(1 for l in ml if "Out of memory loading the domain rules" in l), "last_total": tot[-1] if tot else None}

    def put_fn(body, mtime_now=True):
        open(os.path.join(OUT, CFN), "w").write(body)
        adbx(["push", os.path.join(OUT, CFN), f"{D}/{CFN}"], 60)
        log(f"TF fn list <- {body.strip()}: " + su(f"cp {D}/{CFN} {F}/{CFN}.new && chown {own} {F}/{CFN}.new && chmod 600 {F}/{CFN}.new && "
                                                    f"mv {F}/{CFN}.new {F}/{CFN} && restorecon {F}/{CFN} && ls -la {F}/{CFN}", 30))

    def reopen(label):
        # a new MainActivity without saved state, as when the app is opened again
        adb(f"am start -W -n {PKG}/{ACT} -f 0x10008000", 60); time.sleep(3)
        log(f"TF reopen {label}: focus={focus()}")

    def go_dns():
        adb("settings put system user_rotation 0"); time.sleep(1)
        if PKG not in focus():
            adb(f"am start -n {PKG}/{ACT}", 30); time.sleep(2)
        nodes = uidump()
        n, _ = find(nodes, ["Filtering"])
        if not n:
            w = max([x["b"][2] for x in nodes] or [1080]); h = max([x["b"][3] for x in nodes] or [2400])
            c = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][3] <= h * 0.16 and x["b"][0] >= w * 0.7]
            c.sort(key=lambda x: -x["b"][0])
            if not c:
                return False
            tap(PKG, c[0], "settings button"); time.sleep(2)
            nodes = uidump()
            n, _ = find(nodes, ["Filtering"])
        if not n:
            return False
        tap(PKG, n, "Filtering (DNS screen)"); time.sleep(2.5)
        return True

    def switch_of(title):
        """(title node, checked) of the switch in the same row as the title"""
        nodes = uidump()
        n, _ = find(nodes, [title])
        if not n:
            return None, None
        cy = (n["b"][1] + n["b"][3]) // 2
        sw = [x for x in nodes if x.get("checkable") == "true" and x["b"][1] - 80 <= cy <= x["b"][3] + 80]
        return n, (sw[0].get("checked") == "true") if sw else None

    def scroll_to(title):
        for _ in range(4):
            n, st = switch_of(title)
            if n:
                return n, st
            adb("input swipe 540 1700 540 900 400"); time.sleep(1)
        return None, None

    adb("settings put system accelerometer_rotation 0")
    t0 = time.time()
    for i in range(4):
        b0 = {d: resolve(d) for d in (CTRL, WIKI)}
        if is_ip(b0[CTRL]):
            break
        time.sleep(10)
    RES["dns_baseline"] = b0; log(f"TF DNS baseline (no VPN): {b0}")
    # 1. VPN start loads the lists
    RES["vpn_started"] = start_vpn(PKG, UID)
    w = wait_work("vpn start"); c1 = counts(); d1 = dns("vpn on")
    check("vpn_starts_and_lists_load", RES["vpn_started"] and is_ip(d1[CTRL]) and not is_ip(d1[AD]) and is_ip(d1[WIKI]), dns=d1, counts=c1, work=w)
    # 2. a list file changed on disk: the startup refresh (downloads unchanged or failed) must load it again
    B2, K2 = fresh("b2", 2), fresh("k2", 3)
    put_fn(f"0.0.0.0 {B2}\n")
    reopen("after the list file changed"); w = wait_work("startup refresh 1"); c2 = counts()
    d2 = {B2: resolve(B2), K2: resolve(K2), CTRL: resolve(CTRL)}; log(f"TF DNS fn list b2: {d2}")
    check("changed_file_loaded_by_startup_refresh", is_ip(d2[K2]) and not is_ip(d2[B2]), dns=d2, counts=c2, work=w)
    # 3. nothing changed: the next startup refresh skips the load (debug log only; informational)
    reopen("nothing changed"); w = wait_work("startup refresh 2"); c3 = counts()
    K3 = fresh("k3", 4); d3 = {K3: resolve(K3)}
    check("unchanged_refresh_ok", is_ip(d3[K3]), dns=d3, loads_added=c3["loaded"] - c2["loaded"],
          skips_unchanged_added=c3["skip_unchanged"] - c2["skip_unchanged"], work=w)
    # 4. list toggle: Malware Protection on (download + load), then off
    ok_dns = go_dns()
    n, st = scroll_to("Malware Protection")
    files0 = su(f"ls -la {F}", 20)
    tog = {"dns_screen": ok_dns, "found": bool(n), "before": st}
    if n and st is False:
        tap(PKG, n, "toggle Malware Protection on"); time.sleep(3)
        w = wait_work("toggle on", timeout=300, settle=10)
        nodes = uidump()
        tog["dialog"] = [x.get("text") for x in nodes if x.get("text")][:12]
        b, _ = find(nodes, ["OK", "Done", "Close", "Continue"])  # the download dialog, if it is still open
        if b:
            tap(PKG, b, "close the download dialog"); time.sleep(1.5)
        if not switch_of("Malware Protection")[0]:
            adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
            if not switch_of("Malware Protection")[0]:
                go_dns()
        n2, st2 = scroll_to("Malware Protection"); c4 = counts()
        mf = su(f"ls -la {F}/" + "https%3A%2F%2Fraw.githubusercontent.com%2FDandelionSprout%2Fadfilt%2Fmaster%2FAlternate%2520versions%2520Anti-Malware%2520List%2FAntiMalwareHosts.txt", 20)
        tog.update({"after_on": st2, "file": mf[-160:], "counts": c4, "work": w})
        check("toggle_on_downloads_and_loads", st2 is True and "No such file" not in mf and (c4["last_total"] is None or c4["last_total"] > (c3["last_total"] or 0)),
              **tog)
        if n2:
            tap(PKG, n2, "toggle Malware Protection off"); time.sleep(12)
            n3, st3 = scroll_to("Malware Protection"); c5 = counts()
            check("toggle_off_unloads", st3 is False and (c5["last_total"] is None or c5["last_total"] < (c4["last_total"] or 1 << 40)),
                  after_off=st3, counts=c5)
    else:
        check("toggle_on_downloads_and_loads", False, **tog, files=files0[-300:])
    # 5. DNS screen visits: one periodic job stays, no restart per visit
    vis = []
    for i in range(int(X["visits"])):
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
        ok = go_dns(); time.sleep(4)
        r = wrows(); vis.append({"ok": ok, "per": r["per"], "counts": counts()})
        log(f"TF visit {i + 1}: {vis[-1]}")
    act = [p for p in vis[-1]["per"] if p[0] in (0, 1, 4)] if vis else []
    RES["tf_auto_started_during_visits"] = (vis[-1]["counts"]["auto_started"] - vis[0]["counts"]["auto_started"]) if vis else None
    check("dns_visits_keep_one_periodic", len(act) == 1, visits=vis,
          auto_started_during_visits=(vis[-1]["counts"]["auto_started"] - vis[0]["counts"]["auto_started"]) if vis else None)
    adb("input keyevent KEYCODE_BACK"); time.sleep(1); adb("input keyevent KEYCODE_BACK"); time.sleep(1)
    # 6. periodic schedule: the list file changes back; the clock moves past the interval (WorkManager does not run a
    # periodic job before its time even when JobScheduler is forced) and the job is forced
    B6, K6 = fresh("b6", 6), fresh("k6", 7)
    put_fn(f"0.0.0.0 {B6}\n")
    r6 = wrows(); pc0 = max((p[1] for p in r6["per"]), default=None); c5_auto = counts()["auto_started"]
    iv = max((p[2] for p in r6["per"]), default=24 * 60)
    dev_now = int(re.sub(r"\D", "", adb("date +%s")) or time.time())
    adb("settings put global auto_time 0")
    su("date -u " + time.strftime("%m%d%H%M%Y.%S", time.gmtime(dev_now + (iv + 90) * 60)), 20)
    log(f"TF clock +{iv + 90} min (interval {iv} min): {adb('date')}")
    time.sleep(3)
    jl = adb(f"dumpsys jobscheduler 2>/dev/null | grep -E 'JOB #.*{PKG}/'", 60)
    log(f"TF jobs: {jl[:600]}")
    js = sorted({int(m.group(1)) for m in re.finditer(r"#u?\d*a?\d+/(\d+): \S+ \S+/\S*SystemJobService", jl)}) or jobs()
    for j in js:
        log(f"TF jobscheduler run -f {j}: {adb(f'cmd jobscheduler run -f {PKG} {j}', 20)}")
    w = wait_work("periodic run", timeout=300, settle=10); c6 = counts()
    d6 = {B6: resolve(B6), K6: resolve(K6)}; log(f"TF DNS after the periodic run: {d6}")
    pc1 = max((p[1] for p in w["per"]), default=None)
    su("date -u " + time.strftime("%m%d%H%M%Y.%S", time.gmtime(time.time())), 20); adb("settings put global auto_time 1")
    log(f"TF clock restored: {adb('date')}")
    check("periodic_run_reloads_changed_list", is_ip(d6[K6]) and not is_ip(d6[B6]) and c6["auto_started"] > c5_auto, dns=d6, jobs=js,
          period_count=[pc0, pc1], counts=c6, work=w)
    RES["tf_checks"] = CHK
    RES["tf_ok"] = all(v["ok"] for v in CHK.values())
    RES["tf_counts_end"] = counts()
    phase_end("functional", t0, {"checks": {k: v["ok"] for k, v in CHK.items()}})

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
pids = set(re.findall(rf"Start proc (\d+):{re.escape(PKG)}/", "\n".join(L))) | set(re.findall(rf"am_proc_start[^\n]*?\[\d+,(\d+),\d+,{re.escape(PKG)}[,\]]", "\n".join(L)))
pids |= set(RES.get("samples", {}).get("pids", []))
W = []
for l in L:
    m = re.search(r"blocked (\S+) on (\S+) for ([0-9.]+)(ms|s)\b", l)
    f = l.split()
    if m and len(f) > 2 and f[1] in pids:
        W.append((float(m.group(3)) * (1 if m.group(4) == "s" else 0.001), f[1] == f[2], m.group(1), m.group(2)))
W.sort(reverse=True)
RES["gc_waits"] = {"n": len(W), "ge5s": sum(1 for w in W if w[0] >= 5), "max_s": round(W[0][0], 2) if W else None,
                   "main_max_s": round(max([w[0] for w in W if w[1]] or [0]), 2), "top": [f"{w[0]:.1f}s {w[2]} on {w[3]}{' MAIN' if w[1] else ''}" for w in W[:5]]}
RES["app_pids"] = sorted(pids)
def _pl(l):
    f = l.split()
    return len(f) > 2 and f[1] in pids


RES["parse_log"] = {"update_started": sum(1 for l in L if "update started" in l and _pl(l)),
                    "rules_loaded": sum(1 for l in L if "Domain rules loaded" in l and _pl(l))}
RES["lmk_kills"] = [l[:200] for l in L if ("am_kill" in l or "lowmemorykiller" in l.lower() or "lmkd" in l) and PKG in l][:5]
RES["phases"] = PH
RES["anr_total"] = sum(p["anr"] for p in PH)
RES["anr_all_log"] = anr_lines(T0)[:20]
RES["main_stall_max_s"] = max((p["main"]["max_s"] for p in PH), default=None)
RES["main_stall_steady_max_s"] = max((p["main"]["max_steady_s"] for p in PH), default=None)
finish("ok")

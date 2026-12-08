#!/usr/bin/env python3
"""memlogs: Athena packet logs under heavy traffic (memory audit finding #6), one APK per job.

usage: memlogs.py --mode perf|upgrade --apk A.apk [--old OLD.apk] --out DIR --build NAME --traffic memtraffic
                  --names names.txt --probeapp probeapp.apk [--minutes 25]

perf: Athena installed fresh, premium + packet logs on (DataStore, as root), the probe app blocked (Room row, as root),
the VPN started from the UI. Traffic (scripts/memtraffic.c): the shell uid (allowed) and the probe app's uid (blocked),
DNS/TCP/UDP flows. Timeline: Logs screen open (2 min idle + 6 min scrolling, frame stats of each), Athena in the
background (12 min), Logs screen again (2 min idle + 3 min scrolling). Every 60 s: logs row count/min/max id, DB +
WAL size, dumpsys meminfo (PSS, Java/native heap), CPU ticks of Athena's process. End: dumpsys cpuinfo.

upgrade: --old installed and set up as in perf, 3 min of traffic, then airplane mode (no new rows). The Logs screen
(Packets, DNS, a search) and the probe app's details ("Most Established Connections") are read with the old build,
then --apk is installed over it (adb install -r) and the same screens are read again; rows, settings (DataStore) and
the app's rule are compared.
"""
import argparse, json, os, re, sqlite3, subprocess, sys, threading, time

PKG = "com.kin.athena"
ACT = "com.kin.athena.presentation.MainActivity"
PROBE = "org.athenafarm.probeapp"
D = "/data/local/tmp/ml"

ap = argparse.ArgumentParser()
ap.add_argument("--mode", required=True)
ap.add_argument("--apk", required=True)
ap.add_argument("--old")
ap.add_argument("--out", required=True)
ap.add_argument("--build", default="")
ap.add_argument("--traffic", required=True)
ap.add_argument("--names", required=True)
ap.add_argument("--probeapp", required=True)
ap.add_argument("--probelabel", default="")
ap.add_argument("--minutes", type=float, default=25)
A = ap.parse_args()

OUT = os.path.abspath(A.out)
os.makedirs(os.path.join(OUT, "ui"), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
API = int(float(os.environ.get("FARM_API", "34")))
INFO = {"build": A.build, "mode": A.mode, "api": API, "gh_run": os.environ.get("GITHUB_RUN_ID"), "samples": [], "phases": [],
        "events": []}


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} +{time.time() - T0:.0f}s {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbx(args, to=120):
    try:
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb("su 0 sh -c '" + cmd.replace("'", "'\\''") + "'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


# ---------------- UI ----------------
W = [1080]; H = [2400]


def screen_size():
    m = re.findall(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W[0], H[0] = int(m[-1][0]), int(m[-1][1])


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def parse(x):
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            nodes.append(a)
    return nodes


def dump(name=None):
    x = ""
    for i in range(3):
        o = adb("uiautomator dump /sdcard/ui.xml 2>&1", 40)
        if "dumped" in o:
            x = adb("cat /sdcard/ui.xml", 30)
            break
        time.sleep(1.5)
    adb("rm -f /sdcard/ui.xml")
    if name:
        open(os.path.join(OUT, "ui", name + ".xml"), "w", encoding="utf-8").write(x + "\n")
    return parse(x)


def unesc(s):
    return s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&#10;", "\n").replace("&apos;", "'")


def label(n):
    return unesc(n.get("text") or n.get("content-desc") or "").strip()


def texts(nodes):
    return [label(n) for n in nodes if label(n) and n.get("package") == PKG]


def find(nodes, ts, exact=True):
    for t in ts:
        for n in nodes:
            if n.get("package") == PKG and label(n).lower() == t.lower():
                return n
    if not exact:
        for t in ts:
            for n in nodes:
                if n.get("package") == PKG and label(n).lower().startswith(t.lower()):
                    return n
    return None


def tapn(n, why):
    # taps only into Athena (or a system dialog we expect), never blind
    f = focus()
    if PKG not in f and "vpndialogs" not in f and "permissioncontroller" not in f and "com.android.settings" not in f:
        log(f"NO TAP {why}: focus {f}")
        return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} '{label(n)[:40]}' at {(x1 + x2) // 2},{(y1 + y2) // 2}")
    return True


def shot(name):
    p = os.path.join(OUT, "ui", name + ".png")
    with open(p, "wb") as f:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, stderr=subprocess.DEVNULL, timeout=60)


def back(why=""):
    adb("input keyevent KEYCODE_BACK"); log(f"BACK {why}"); time.sleep(1.2)


def swipe(up=True, ms=300):
    x = W[0] // 2
    a, b = (int(H[0] * 0.75), int(H[0] * 0.35)) if up else (int(H[0] * 0.35), int(H[0] * 0.75))
    adb(f"input swipe {x} {a} {x} {b} {ms}")


def top_buttons(nodes):
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][1] < H[0] * 0.25
         and (n["b"][2] - n["b"][0]) < W[0] * 0.3 and (n["b"][3] - n["b"][1]) < H[0] * 0.15]
    if c:
        top = min((n["b"][1] + n["b"][3]) // 2 for n in c)
        c = [n for n in c if abs((n["b"][1] + n["b"][3]) // 2 - top) < 40]
    c.sort(key=lambda n: n["b"][0])
    return c


def system_dialogs(rounds=6):
    for r in range(rounds):
        f = focus()
        nodes = dump()
        if "com.android.vpndialogs" in f or any(n.get("package") == "com.android.vpndialogs" for n in nodes):
            n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None)
            if n: tapn(n, "vpn consent")
        elif "permissioncontroller" in f or "GrantPermissions" in f:
            n = next((n for n in nodes if n.get("resource-id", "").endswith("permission_allow_button")), None)
            if n: tapn(n, "permission allow")
        elif "RequestIgnoreBatteryOptimizations" in f or ("com.android.settings" in f and "Settings$" not in f):
            n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None) \
                or next((n for n in nodes if label(n) in ("Allow", "ALLOW", "OK")), None)
            if n: tapn(n, "battery allow")
            else: back("settings")
        elif any("isn't responding" in label(n) or "keeps stopping" in label(n) for n in nodes):
            INFO["events"].append("system dialog: " + "; ".join(label(n) for n in nodes if label(n))[:300])
            shot(f"sysdialog-{int(time.time() - T0)}")
            n = next((n for n in nodes if label(n) in ("Wait", "Close app", "Close")), None)
            if n:
                adb(f"input tap {(n['b'][0] + n['b'][2]) // 2} {(n['b'][1] + n['b'][3]) // 2}")
        else:
            return
        time.sleep(2)


def vpn_up():
    return "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def launch():
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(4)
    system_dialogs(3)


def start_vpn():
    for attempt in range(4):
        if vpn_up():
            return True
        launch()
        if vpn_up():
            return True
        nodes = dump(); tb = top_buttons(nodes)
        if not tb:
            log(f"no top bar: {texts(nodes)[:15]}"); continue
        tapn(tb[0], "shield"); time.sleep(2.5)
        nodes = dump(); n = find(nodes, ["Use VPN"], exact=False)
        if n:
            tapn(n, "Use VPN"); time.sleep(3)
        system_dialogs(4)
        for i in range(10):
            if vpn_up():
                break
            time.sleep(1)
    up = vpn_up()
    log(f"VPN up: {up}")
    return up


def open_logs():
    """Home -> menu (last top-bar button) -> Logs; True when the Packets tab is there"""
    for attempt in range(3):
        nodes = dump()
        if find(nodes, ["Packets"]) and find(nodes, ["Stats"]):
            return True
        if PKG not in focus():
            launch(); nodes = dump()
        tb = top_buttons(nodes)
        if len(tb) >= 2:
            tapn(tb[-1], "menu"); time.sleep(1.5)
            n = find(dump(), ["Logs"])
            if n:
                tapn(n, "Logs"); time.sleep(3)
                if find(dump(), ["Packets"]):
                    return True
            else:
                back("menu without Logs")
        else:
            back("not home")
    return False


def logs_tab(name):
    # the tab buttons under the search bar, not a log row with the same text (a row's port name can be "DNS")
    n = find([x for x in dump() if x["b"][3] < H[0] * 0.3], [name])
    if n:
        tapn(n, name + " tab"); time.sleep(2.5)
    return n is not None


# ---------------- device state ----------------
def ds_path():
    return f"/data/data/{PKG}/files/datastore/settings.preferences_pb"


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s; s += 7
        if not c & 0x80:
            return r, i


def enc_varint(n):
    o = bytearray()
    while True:
        c = n & 0x7F; n >>= 7
        o.append(c | (0x80 if n else 0))
        if not n:
            return bytes(o)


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


def pb_build(entries):
    o = bytearray()
    for k, v in entries:
        kb = k.encode()
        e = b"\x0a" + enc_varint(len(kb)) + kb + b"\x12" + enc_varint(len(v)) + v
        o += b"\x0a" + enc_varint(len(e)) + e
    return bytes(o)


def ds_read():
    root(f"cp {ds_path()} {D}/sp.cur 2>/dev/null; chmod 666 {D}/sp.cur")
    lp = os.path.join(OUT, "sp.cur")
    if os.path.exists(lp):
        os.remove(lp)
    adbx(["pull", f"{D}/sp.cur", lp], 30)
    return open(lp, "rb").read() if os.path.exists(lp) else b""


def ds_set(changes):
    adb(f"am force-stop {PKG}"); time.sleep(1)
    b = ds_read()
    ent = [(k, v) for k, v in pb_entries(b) if k not in changes]
    for k, v in changes.items():
        if v is not None:
            ent.append((k, b"\x08" + (b"\x01" if v else b"\x00")))
    np = os.path.join(OUT, "sp.new"); open(np, "wb").write(pb_build(ent))
    adbx(["push", np, f"{D}/sp.new"], 30)
    dd = f"/data/data/{PKG}"
    o = root(f"am force-stop {PKG}; own=$(stat -c %u:%g {dd}); mkdir -p {dd}/files/datastore; cat {D}/sp.new > {ds_path()} && "
             f"chown $own {dd}/files {dd}/files/datastore {ds_path()} && chmod 660 {ds_path()} && restorecon -R {dd}/files; "
             f"am force-stop {PKG}; ls -lnZ {ds_path()}")
    log(f"DATASTORE {changes}: {o[-160:]}")


def db_copy(tag):
    """a consistent copy of Athena's Room DB (packages + WAL), local path or None"""
    dd = f"/data/data/{PKG}/databases"
    root(f"rm -f {D}/db.*; cp {dd}/packages {D}/db.main; [ -f {dd}/packages-wal ] && cp {dd}/packages-wal {D}/db.main-wal; chmod 666 {D}/db.*")
    lp = os.path.join(OUT, f"db-{tag}")
    for s in ("", "-wal", "-shm"):
        if os.path.exists(lp + s):
            os.remove(lp + s)
    adbx(["pull", f"{D}/db.main", lp], 120)
    if "No such file" not in adb(f"ls {D}/db.main-wal"):
        adbx(["pull", f"{D}/db.main-wal", lp + "-wal"], 120)
    return lp if os.path.exists(lp) else None


def db_query(lp, sql):
    c = sqlite3.connect(lp)
    try:
        return c.execute(sql).fetchall()
    finally:
        c.close()


def db_stats():
    dd = f"/data/data/{PKG}/databases"
    sz = root(f"stat -c '%n %s' {dd}/packages {dd}/packages-wal 2>/dev/null")
    sizes = {os.path.basename(l.split()[0]): int(l.split()[1]) for l in sz.splitlines() if len(l.split()) == 2 and l.split()[1].isdigit()}
    r = {"db_bytes": sizes.get("packages"), "wal_bytes": sizes.get("packages-wal")}
    for i in range(3):
        try:
            lp = db_copy("sample")
            row = db_query(lp, "SELECT COUNT(*), MIN(id), MAX(id), MIN(packet_time), MAX(packet_time) FROM logs")[0]
            st = db_query(lp, "SELECT packet_status, COUNT(*) FROM logs GROUP BY packet_status")
            r.update({"rows": row[0], "min_id": row[1], "max_id": row[2], "span_s": round((row[4] - row[3]) / 1000) if row[3] else None,
                      "by_status": dict(st)})
            break
        except Exception as e:
            r["db_error"] = repr(e)[:200]; time.sleep(1)
    return r


def pids():
    o = adb(f"pidof {PKG}")
    return o.split() if o and "TIMEOUT" not in o else []


def cpu_ticks():
    t = 0
    for p in pids():
        l = root(f"cat /proc/{p}/stat", 20)
        f = l.rsplit(")", 1)
        if len(f) == 2:
            x = f[1].split()
            t += int(x[11]) + int(x[12])
    return t


def meminfo():
    mi = adb(f"dumpsys meminfo {PKG}", 60)
    g = lambda rx: (lambda m: int(m.group(1)) if m else None)(re.search(rx, mi))
    return {"pss_kb": g(r"TOTAL PSS:\s+(\d+)") or g(r"\n\s*TOTAL\s+(\d+)"), "rss_kb": g(r"TOTAL RSS:\s+(\d+)"),
            "java_heap_kb": g(r"Java Heap:\s+(\d+)"), "native_heap_kb": g(r"Native Heap:\s+(\d+)"),
            "objects_views": g(r"Views:\s+(\d+)"), "sqlite_mem_kb": g(r"MEMORY_USED:\s+(\d+)")}


def gfx_reset():
    adb(f"dumpsys gfxinfo {PKG} reset", 30)


def gfx_read():
    o = adb(f"dumpsys gfxinfo {PKG}", 30)
    g = lambda rx: (lambda m: m.group(1) if m else None)(re.search(rx, o))
    r = {"frames": g(r"Total frames rendered: (\d+)"), "janky": g(r"Janky frames: (\d+)"), "janky_pct": g(r"Janky frames: \d+ \(([\d.]+)%\)"),
         "p50_ms": g(r"50th percentile: (\d+)ms"), "p90_ms": g(r"90th percentile: (\d+)ms"), "p95_ms": g(r"95th percentile: (\d+)ms"),
         "p99_ms": g(r"99th percentile: (\d+)ms"), "slow_ui": g(r"Number Slow UI thread: (\d+)"),
         "frame_deadline_missed": g(r"Number Frame deadline missed: (\d+)")}
    return {k: (float(v) if v and "." in v else int(v) if v else None) for k, v in r.items()}


# ---------------- traffic ----------------
PU = [None]
TRAFFIC = []


def traffic_start(seconds, rate_allowed=15, rate_blocked=5):
    adb(f"pkill -f {D}/memtraffic")
    allowed = f"{D}/memtraffic 198.18.0.1 {int(seconds)} {rate_allowed} {D}/names.txt 1 > {D}/traffic-allowed.txt 2>&1"
    blocked = f"su {PU[0]},{PU[0]},3003 sh -c '{D}/memtraffic 198.18.0.1 {int(seconds)} {rate_blocked} {D}/names.txt 2 > {D}/traffic-blocked.txt 2>&1'"
    for c in (allowed, blocked):
        p = subprocess.Popen(["adb", "shell", c], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        TRAFFIC.append(p)
    log(f"traffic started for {seconds:.0f} s (shell uid allowed {rate_allowed}/s, probe uid {PU[0]} blocked {rate_blocked}/s)")


def traffic_stop():
    adb(f"pkill -f {D}/memtraffic; su 0 pkill -f {D}/memtraffic")
    for p in TRAFFIC:
        try:
            p.wait(10)
        except Exception:
            p.kill()
    TRAFFIC.clear()
    INFO["traffic"] = {"allowed": adb(f"cat {D}/traffic-allowed.txt")[-600:], "blocked": adb(f"cat {D}/traffic-blocked.txt")[-600:]}
    log(f"traffic stopped: {INFO['traffic']}")


SAMPLING = threading.Event()
PHASE = ["setup"]


def sampler():
    while not SAMPLING.is_set():
        try:
            s = {"t": round(time.time() - T0, 1), "phase": PHASE[0], "cpu_ticks": cpu_ticks(), "pids": pids()}
            s.update(meminfo())
            s.update(db_stats())
            INFO["samples"].append(s)
            log(f"SAMPLE {s}")
            save("running")
        except Exception as e:
            log(f"sample failed {e!r}")
        SAMPLING.wait(60)


# ---------------- setup ----------------
def setup(apk):
    adbx(["wait-for-device"], 120)
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", f"mkdir -p {D}", f"chmod 777 {D}"):
        adb(c)
    if not adb("su 0 id").startswith("uid=0"):
        raise SystemExit("no su")
    screen_size()
    INFO["device"] = {"release": adb("getprop ro.build.version.release"), "sdk": adb("getprop ro.build.version.sdk"),
                      "fingerprint": adb("getprop ro.build.fingerprint"), "wm_size": adb("wm size")}
    log("probe app: " + adbx(["install", "-r", A.probeapp], 120)[-80:])
    m = re.search(rf"package:{re.escape(PROBE)} uid:(\d+)", adb(f"pm list packages -U {PROBE}"))
    PU[0] = m.group(1) if m else None
    for c in (f"dumpsys deviceidle whitelist +{PROBE}", f"am set-standby-bucket {PROBE} active",
              f"cmd netpolicy add restrict-background-whitelist {PU[0]}", f"cmd package set-stopped-state {PROBE} false"):
        adb(c)
    adbx(["push", A.traffic, f"{D}/memtraffic"], 60); adbx(["push", A.names, f"{D}/names.txt"], 60)
    adb(f"chmod 755 {D}/memtraffic; chmod 644 {D}/names.txt")
    o = adbx(["install", "-r", "-g", apk], 300)
    log(f"install {os.path.basename(apk)}: {o[-120:]}")
    INFO["version"] = adb(f"dumpsys package {PKG} | grep -m2 -E 'versionName|versionCode'")
    # no ACTIVATE_VPN appop: with the VPN already allowed, Athena's permission sheet waits forever (VpnService.prepare
    # returns null and nothing moves on), so the consent dialog is answered instead
    adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
    adb(f"dumpsys deviceidle whitelist +{PKG}")
    # first start: Athena creates its DB and its app list
    launch(); time.sleep(8)
    ds_set({"premiumUnlocked": True, "logs": True, "isFirstTimeRunning": False, "useRootMode": False, "dontShowHelp": True,
            "showDialog": False})
    block_probe()


def block_probe():
    """the probe app's Wi-Fi and mobile access off in Athena's applications table (Athena stopped)"""
    for i in range(3):
        adb(f"am force-stop {PKG}"); time.sleep(1)
        lp = db_copy("rules")
        n = 0
        if lp:
            c = sqlite3.connect(lp)
            n = c.execute("UPDATE applications SET internet_access = 0, cellular_access = 0 WHERE uid = ?", (int(PU[0]),)).rowcount
            c.commit(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
        if n:
            adbx(["push", lp, f"{D}/db.new"], 120)
            dd = f"/data/data/{PKG}/databases"
            o = root(f"am force-stop {PKG}; own=$(stat -c %u:%g {dd}/packages); cat {D}/db.new > {dd}/packages && rm -f {dd}/packages-wal {dd}/packages-shm "
                     f"&& chown $own {dd}/packages && restorecon -R {dd}; ls -ln {dd}")
            log(f"probe uid {PU[0]} blocked in Athena's rules (rows={n}): {o[-200:]}")
            INFO["probe_blocked"] = True
            return
        log(f"probe app not in Athena's applications table yet (try {i})")
        launch(); time.sleep(10)
    INFO["probe_blocked"] = False


# ---------------- perf ----------------
def phase(name, seconds, scroll):
    PHASE[0] = name
    t1 = time.time()
    c1 = cpu_ticks()
    gfx_reset()
    end = t1 + seconds
    up = True; k = 0
    while time.time() < end:
        if scroll and PKG in focus():
            swipe(up, 250); k += 1
            if k % 4 == 0:
                up = not up
            time.sleep(3)
        else:
            time.sleep(min(5, max(0, end - time.time())))
    rec = {"name": name, "s": round(time.time() - t1), "cpu_ticks": cpu_ticks() - c1, "gfx": gfx_read(), "focus": focus()[-80:]}
    INFO["phases"].append(rec)
    log(f"PHASE {rec}")
    save("running")


def perf():
    setup(A.apk)
    if not start_vpn():
        save("fail: vpn"); return
    total = A.minutes * 60
    threading.Thread(target=sampler, daemon=True).start()
    traffic_start(total + 60)
    s = A.minutes / 25.0   # the 25 min timeline, scaled
    if not open_logs():
        INFO["events"].append("Logs screen not reached (1)")
    shot("logs-start")
    phase("logs-idle", 2 * 60 * s, False)
    phase("logs-scroll", 6 * 60 * s, True)
    shot("logs-before-bg")
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    phase("background", 12 * 60 * s, False)
    adb(f"am start -n {PKG}/{ACT}"); time.sleep(3)
    if not open_logs():
        INFO["events"].append("Logs screen not reached (2)")
    shot("logs-back")
    phase("logs-idle-2", 2 * 60 * s, False)
    phase("logs-scroll-2", 3 * 60 * s, True)
    shot("logs-end")
    PHASE[0] = "end"
    traffic_stop()
    SAMPLING.set(); time.sleep(2)
    s = {"t": round(time.time() - T0, 1), "phase": "end", "cpu_ticks": cpu_ticks(), "pids": pids()}
    s.update(meminfo()); s.update(db_stats())
    INFO["samples"].append(s)
    INFO["cpuinfo"] = [l for l in adb("dumpsys cpuinfo", 60).splitlines() if PKG in l or "TOTAL" in l or "Load" in l][:10]
    INFO["crashes"] = adb("logcat -d -b crash", 60)[-4000:]
    INFO["process_deaths"] = [l for l in adb("logcat -d -b events", 60).splitlines()
                              if PKG in l and re.search(r"am_kill|am_proc_died|am_low_memory|am_crash|am_anr", l)][-40:]
    INFO["lmk"] = [l for l in adb("logcat -d -b main,system", 60).splitlines() if "lowmemorykiller" in l and PKG in l][-20:]
    INFO["pid_changes"] = sum(1 for a, b in zip(INFO["samples"], INFO["samples"][1:]) if a.get("pids") != b.get("pids"))
    INFO["athena_errors"] = [l for l in adb("logcat -d -s Athena:W", 60).splitlines()][-80:]
    save("ok")


# ---------------- upgrade ----------------
def merge(a, b):
    """b appended to a without the overlap of a's end and b's start (pages of a scrolled list)"""
    for k in range(min(len(a), len(b)), 0, -1):
        if a[-k:] == b[:k]:
            return a + b[k:]
    return a + ["<gap>"] + b


def list_texts(nodes):
    # the list rows only, not the search bar and tabs
    return [label(n) for n in nodes if label(n) and n.get("package") == PKG and n["b"][1] > H[0] * 0.3]


def pages_merged(name, n=6):
    """the list's texts over n pages, scrolled slowly, overlaps removed; scrolled back to the top after"""
    out = list_texts(dump())
    for i in range(n):
        swipe(True, 1500); time.sleep(1.5)
        out = merge(out, list_texts(dump()))
    for i in range(n + 2):
        swipe(False, 200)
    time.sleep(1.5)
    return out


def read_screens(tag):
    """texts of the Logs screen (Packets first two pages, DNS, a search) and the probe app's top connections"""
    r = {}
    adb(f"am force-stop {PKG}"); time.sleep(1)
    launch()
    if not open_logs():
        r["error"] = "no Logs screen"; return r
    time.sleep(3)
    logs_tab("Packets"); time.sleep(2)
    r["packets"] = texts(dump(f"{tag}-packets")); shot(f"{tag}-packets")
    r["packets_pages"] = pages_merged(f"{tag}-packets")
    logs_tab("DNS"); time.sleep(2)
    r["dns"] = texts(dump(f"{tag}-dns")); shot(f"{tag}-dns")
    r["dns_pages"] = pages_merged(f"{tag}-dns")
    logs_tab("Stats"); time.sleep(2)
    r["stats"] = texts(dump(f"{tag}-stats"))
    logs_tab("Packets"); time.sleep(1)
    nodes = dump()
    e = next((n for n in nodes if n.get("package") == PKG and "EditText" in n.get("class", "")), None)
    if e and tapn(e, "search"):
        time.sleep(1); adb("input text TCP"); time.sleep(4)
        adb("input keyevent KEYCODE_BACK"); time.sleep(1)   # keyboard away
        r["search_tcp"] = texts(dump(f"{tag}-search")); shot(f"{tag}-search")
    adb(f"am force-stop {PKG}"); time.sleep(1)
    launch()
    lbl = A.probelabel or "Probe App"
    found = None
    for i in range(12):
        nodes = dump()
        found = find(nodes, [lbl]) if lbl else None
        if found:
            break
        swipe(True, 400); time.sleep(1.2)
    if found:
        tapn(found, "probe app row"); time.sleep(3)
        for i in range(6):
            nodes = dump()
            if find(nodes, ["Most Established Connections"]):
                break
            swipe(True, 500); time.sleep(1.5)
        swipe(True, 500); time.sleep(1.5)
        r["details"] = texts(dump(f"{tag}-details")); shot(f"{tag}-details")
    else:
        r["details_error"] = f"row '{lbl}' not found"
    return r


def upgrade():
    setup(A.old)
    if not start_vpn():
        save("fail: vpn"); return
    traffic_start(180)
    time.sleep(185)
    traffic_stop()
    time.sleep(5)
    adb("cmd connectivity airplane-mode enable"); time.sleep(5)
    adb(f"am force-stop {PKG}"); time.sleep(2)
    lp = db_copy("before")
    INFO["before"] = {"rows": db_query(lp, "SELECT COUNT(*), MIN(id), MAX(id) FROM logs")[0],
                      "user_version": db_query(lp, "PRAGMA user_version")[0][0],
                      "probe_rule": db_query(lp, f"SELECT internet_access, cellular_access FROM applications WHERE uid = {PU[0]}"),
                      "rules": db_query(lp, "SELECT COUNT(*), SUM(internet_access), SUM(cellular_access) FROM applications"),
                      "settings": {k: (v or b"").hex() for k, v in pb_entries(ds_read())}}
    log(f"BEFORE {INFO['before']}")
    INFO["screens_old"] = read_screens("old")
    adb(f"am force-stop {PKG}"); time.sleep(2)
    lp = db_copy("before2")
    INFO["before2_rows"] = db_query(lp, "SELECT COUNT(*), MIN(id), MAX(id) FROM logs")[0]
    o = adbx(["install", "-r", A.apk], 300)
    log(f"upgrade install: {o[-200:]}")
    INFO["version_after"] = adb(f"dumpsys package {PKG} | grep -m2 -E 'versionName|versionCode'")
    INFO["screens_new"] = read_screens("new")
    time.sleep(5)
    adb(f"am force-stop {PKG}"); time.sleep(2)
    lp = db_copy("after")
    INFO["after"] = {"rows": db_query(lp, "SELECT COUNT(*), MIN(id), MAX(id) FROM logs")[0],
                     "user_version": db_query(lp, "PRAGMA user_version")[0][0],
                     "probe_rule": db_query(lp, f"SELECT internet_access, cellular_access FROM applications WHERE uid = {PU[0]}"),
                     "rules": db_query(lp, "SELECT COUNT(*), SUM(internet_access), SUM(cellular_access) FROM applications"),
                     "settings": {k: (v or b"").hex() for k, v in pb_entries(ds_read())}}
    log(f"AFTER {INFO['after']}")
    b, a = INFO["before"]["settings"], INFO["after"]["settings"]
    INFO["settings_changed"] = {k: [b.get(k), a.get(k)] for k in set(a) | set(b) if a.get(k) != b.get(k)}
    so, sn = INFO["screens_old"], INFO["screens_new"]
    INFO["screens_equal"] = {k: so.get(k) == sn.get(k) for k in set(so) | set(sn)}
    INFO["crashes"] = adb("logcat -d -b crash", 60)[-4000:]
    adb("cmd connectivity airplane-mode disable")
    save("ok")


if __name__ == "__main__":
    try:
        perf() if A.mode == "perf" else upgrade()
    except BaseException:
        import traceback
        INFO["error"] = traceback.format_exc()[-3000:]
        log("FATAL " + INFO["error"])
        save("error")
    finally:
        SAMPLING.set()
        try:
            traffic_stop() if TRAFFIC else None
            with open(os.path.join(OUT, "logcat.txt"), "w") as f:
                subprocess.run(["adb", "logcat", "-d", "-b", "main,system,crash"], stdout=f, stderr=subprocess.DEVNULL, timeout=120)
        except Exception:
            pass

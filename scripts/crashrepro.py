#!/usr/bin/env python3
"""crashrepro: try to reproduce Play Console crashes of Athena 1.80 (306) on one rooted emulator, the same way for an
old and a new build, and record for every attempt whether the crash came (logcat crash buffer, am_crash/am_anr events,
dropbox data_app_crash/data_app_anr) plus the evidence that the trigger happened.

usage: crashrepro.py --apk athena.apk --build TAG --scenario NS|UI|FD|FDL|LOG|CS|SPL|SPD --out DIR [--reps 3]

Scenarios
  NS   7325d552 ForegroundServiceStartNotAllowedException in NetworkSpeedMonitorService.onCreate (startForeground)
       syn   no VPN, ACTIVATE_VPN default, process frozen, root `am startservice` of the service (a plain start record that
             never reached startForeground), held 12 s, kill -9: the sticky restart runs onCreate in the background
       kill  networkSpeedMonitor on, the app starts the service itself (MainActivity), no VPN, ACTIVATE_VPN default,
             HOME, 15 s, kill -9: sticky restart
       crash the same with `am crash` (an app crash, not a kill)
       boot  once per job: networkSpeedMonitor + startOnBoot on, VPN consent, VPN up, reboot, watch 150 s
  UI   f67eb10e / 1fd8c7de Compose IllegalArgumentException (Constraints from TextField intrinsics in SearchBarLayout):
       Home (Material3 SearchBar) relaunched at narrower and narrower window widths (wm size), the crash width noted
  FD   7738912f DeadObjectException in addToDisplayAsUser ("Adding window failed") and, on API <= 30, 7689768d / d7e1c23c /
       2572ce27 CursorWindowAllocationException: VPN up, underlying network off, TCP SYN flood through the VPN (each
       failed upstream connect may leak an fd), Athena's fd count watched up to its limit, then WorkManager jobs forced
       and MainActivity re-created
  FDL  #15 libc abort `Could not make wake event fd` in android::Looper::Looper (fd table full when a new Looper is made;
       Play: RenderThread creation in RenderProxy::preload <- handleLaunchActivity, or HandlerThread.run). Once per job a
       census at normal fd counts: threads and fd kinds before/after each trigger (which triggers make a new Looper).
       Per rep and variant (--fdl-variants): a 500-SYN probe offline (fd growth per connection, and 30 s later), then
       the FD flood and single-SYN top-ups until the table is full, then triggers one by one (alive, fd, new threads):
       bg  VPN started without UI (root am startservice START_VPN after the onboarding, so no RenderThread), then
           MainActivity launched (RenderThread's Looper needs the first new fds), then forced jobs
       ht  VPN from the UI (RenderThread exists), HOME, then --fdl-ht-steps (idle, forced jobs, screen off/on, VPN
           stop/start through the client service, network back, MainActivity)
       Hit (#15) = our crash with "Could not make wake event fd"; "Could not create epoll instance" / Looper::Looper =
       #15-epoll (same constructor, one fd later); DeadObjectException / Adding window failed = #10; others = other.
       Tombstones newer than the attempt start are copied to crash/.
  CS   3c806825 (#11) / 27926cc2 (#7) SIGSEGV get_receive_window < check_tcp_socket < handle_events: the app made to run
       uncompiled (cmd package compile -m verify, as right after an install, which gives #11's interpreted frames),
       VPN on, uploads through tun0 while ACTION_CLEAR_SESSIONS is sent in a tight loop (scripts/cs/cl7.sh)
  LOG  1308a29c OutOfMemoryError in LogDao.getAllLogs: logs on, the logs table filled with N rows (scaled to the heap
       limit), VPN on, Home > menu > Logs
  SPD  7325d552 (#13) natural trigger: speed monitor on, firewall off, no VPN consent; the app's own FGS start; battery
       "Restricted" (appops RUN_ANY_IN_BACKGROUND ignore, what Settings writes) demotes the FGS when the app is in the
       background; restriction lifted ("Optimized"); `am kill` (background kill, cannot kill an FGS process); the sticky
       restart runs onCreate -> startForeground with the allow state reset. Variants rs-bg, rs-top, rs-keep and controls
       ctl-free (no restriction), ctl-consent (ACTIVATE_VPN allow), ctl-allowlist (battery exemption before the kill),
       ctl-nokill (no kill: idle stop). No root in the trigger; root only writes the networkSpeedMonitor setting.
  SPL  ANR #12 "Input dispatching timed out ... No focused window": MainActivity keeps the splash
       (setKeepOnScreenCondition) until the installed-app list is loaded, and on Android 12+ a window gets input focus
       only after its first frame. --spl-dir dummy APKs (scripts/dummyapks.py, a phone-like app count) are installed
       before Athena. Per rep (variants in --spl-variants): ctl = Settings launched the same way (environment baseline),
       first = pm clear + launch, cold = kill -9 + launch, BACK at --spl-offs s after `am start` (ungated, as a user);
       cold-w = `am start -W`, then BACK (negative control); *-gated = one BACK once `dumpsys input` FocusedWindows shows
       MainActivity (negative control); cold-p = as cold with a plain `am start -n`. Each attempt is one device script (scripts/spl/spl.sh, device times); timings
       from logcat -b all: START, am_proc_start, wm_on_create/resume, viewroot_draw_event "Canceling draw", Displayed,
       input_focus "Focus request"/"Focus entering". E = launch -> Focus entering; W_i = focus - key_i; predicted ANR
       when a W_i >= 5 s x ro.hw_timeout_multiplier. Hit = am_anr for Athena with "No focused window" / "does not have a
       focused window"; no-focus ANRs of other packages in the attempt = noise.
"""
import argparse, json, os, re, sqlite3, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
D = "/data/local/tmp/cr"

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--scenario", required=True, choices=["NS", "UI", "FD", "FDL", "LOG", "CS", "SPL", "SPD"])
ap.add_argument("--spd-variants", default="rs-bg,rs-top,rs-keep,ctl-free,ctl-consent,ctl-allowlist,ctl-nokill")
ap.add_argument("--spd-loop", type=int, default=150, help="SPD: s to watch for the loop's 2nd crash (rep 1 of a hit)")
ap.add_argument("--out", required=True)
ap.add_argument("--reps", type=int, default=3)
ap.add_argument("--rows", type=int, default=0, help="LOG: rows (0 = scale 1,000,000 to the heap growth limit / 192 MB)")
ap.add_argument("--flood-secs", type=int, default=420)
ap.add_argument("--fd-limit", type=int, default=0, help="FD: lower Athena's open-files limit to N (both builds alike) so the leak reaches it sooner")
ap.add_argument("--fd-back", type=int, default=0, help="FD: 1 = destroy the activity (BACK) before the flood, so the relaunch's first new fd is the window's InputChannel (#10 path)")
ap.add_argument("--fdl-variants", default="bg,ht", help="FDL: variants per rep (bg, ht)")
ap.add_argument("--fdl-ht-steps", default="idle,jobs,screen,vpnrestart,net,activity", help="FDL ht: triggers after the table is full")
ap.add_argument("--fdl-bg-start", default="auto", choices=["auto", "boot", "service"], help="FDL bg: UI-less VPN start (auto = boot on API <= 34)")
ap.add_argument("--fdl-idle", type=int, default=60, help="FDL: s of the idle step")
ap.add_argument("--fdl-census", type=int, default=1, help="FDL: 1 = once per job, threads and fd kinds around each trigger at normal fd counts")
ap.add_argument("--cs-secs", type=int, default=300, help="CS: seconds of the clear-sessions loop per attempt")
ap.add_argument("--spl-dir", default="", help="SPL: directory of dummy APKs to install before Athena")
ap.add_argument("--spl-apps", type=int, default=300, help="SPL: how many of them")
ap.add_argument("--spl-spin", type=int, default=0, help="SPL: busy shell loops during the attempts (a slower phone)")
ap.add_argument("--spl-offs", default="1 3 5 7 9 11", help="SPL: BACK offsets (s) after am start, ungated variants")
ap.add_argument("--spl-variants", default="ctl,first,first-gated,cold,cold-p,cold-w,cold-gated")
ap.add_argument("--spl-tmax", type=int, default=45, help="SPL: s to wait for Displayed after the launch")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "crash", "db"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": A.scenario, "api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "attempts": []}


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


def adbbin(args, to=30):
    try:
        return subprocess.run(["adb"] + args, capture_output=True, timeout=to, stdin=subprocess.DEVNULL).stdout
    except subprocess.TimeoutExpired:
        return b""


def root(cmd, to=60):
    return adb(f"su 0 sh -c '{cmd}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)
    log(f"SAVE {status}")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
    return m.group(1) if m else None


def pid():
    return adb(f"pidof {PKG}").split()[0] if adb(f"pidof {PKG}") else ""


# ---------------- crash evidence ----------------
def dropbox_count(tag):
    o = adb(f"dumpsys dropbox {tag} 2>/dev/null", 60)
    return len(re.findall(rf"^\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d.*{tag}", o, re.M))


def evidence_begin():
    adb("logcat -c -b crash; logcat -c -b events; logcat -c -b main; logcat -c -b system", 30)
    return {"t": time.time(), "db_crash": dropbox_count("data_app_crash"), "db_anr": dropbox_count("data_app_anr")}


def evidence(tag, ev0):
    """crash buffer blocks of our package, am_crash/am_anr events, new dropbox entries; files kept under crash/"""
    base = os.path.join(OUT, "crash", tag)
    cb = adb("logcat -d -b crash -v threadtime", 60)
    open(base + "-crashbuf.txt", "w").write(cb + "\n")
    evs = [l for l in adb("logcat -d -b events -v threadtime", 60).splitlines()
           if re.search(r"am_crash|am_anr|am_proc_died|am_kill|am_proc_start", l) and PKG in l]
    open(base + "-events.txt", "w").write("\n".join(evs) + "\n")
    blocks, cur = [], None
    for l in cb.splitlines():
        if "FATAL EXCEPTION" in l or "Fatal signal" in l:
            cur = [l]; blocks.append(cur)
        elif cur is not None and re.search(r" [EF] (AndroidRuntime|DEBUG|libc|crash_dump\d*) *:", l):
            cur.append(l)
        else:
            cur = None
    ours = ["\n".join(b) for b in blocks if f"Process: {PKG}," in "\n".join(b) or ("Fatal signal" in b[0] and f"({PKG})" in b[0])]
    new = {}
    for k in ("data_app_crash", "data_app_anr"):
        n = dropbox_count(k)
        new[k] = n - ev0["db_" + ("crash" if k.endswith("crash") else "anr")]
        if new[k] > 0:
            p = adb(f"dumpsys dropbox --print {k} 2>/dev/null | tail -c 60000", 90)
            open(base + f"-dropbox-{k}.txt", "w").write(p + "\n")
    res = []
    for txt in ours:
        lines = [re.sub(r"^.*?(AndroidRuntime|DEBUG|libc) *: ?", "", l) for l in txt.splitlines()]
        exc = next((l.strip() for l in lines if re.match(r"\s*[\w.$]+(Exception|Error)\b", l) or "Fatal signal" in l), "")
        causes = [l.strip() for l in lines if l.strip().startswith("Caused by")]
        frames = [l.strip() for l in lines if l.strip().startswith("at ")]
        abort = next((l.split("Abort message:", 1)[1].strip() for l in lines if "Abort message:" in l), "")
        bt = [re.sub(r"\s*\(BuildId: \w+\)", "", l.strip())[:200] for l in lines if re.match(r"\s*#\d+ pc ", l)][:30]
        res.append({"exc": exc[:300], "causes": [c[:300] for c in causes], "frames": frames[:40], "raw_head": lines[:6],
                    "abort": abort[:300], "bt": bt})
    out = {"crashes": res, "am_crash": [e[-260:] for e in evs if "am_crash" in e], "am_anr": [e[-260:] for e in evs if "am_anr" in e],
           "dropbox_new": new}
    if res or out["am_crash"] or out["am_anr"]:
        log(f"EVIDENCE {tag}: {len(res)} crash blocks, am_crash={len(out['am_crash'])} am_anr={len(out['am_anr'])} dropbox={new} "
            f"first={res[0]['exc'] if res else ''} {res[0]['causes'][:2] if res else ''}")
    else:
        log(f"EVIDENCE {tag}: no crash, dropbox={new}")
    return out


def attempt(variant, rep, trigger, ev, match, native=False):
    """native: the match also sees the abort message and the native backtrace"""
    hit = any(match("\n".join([c["exc"]] + c["causes"] + c["frames"] + ([c.get("abort", "")] + c.get("bt", []) if native else [])))
              for c in ev["crashes"])
    a = {"variant": variant, "rep": rep, "t": round(time.time() - T0, 1), "trigger": trigger, "crash": bool(ev["crashes"] or ev["am_crash"]),
         "match": hit, "evidence": ev}
    INFO["attempts"].append(a)
    log(f"ATTEMPT {variant} rep{rep}: crash={a['crash']} match={hit} trigger={json.dumps(trigger)[:400]}")
    save("running")
    return a


# ---------------- UI (focus-gated taps) ----------------
def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UIN = [0]


def uidump():
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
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


def tap(pkg_pat, n, why, fg=""):
    f = focus()
    if pkg_pat not in f and pkg_pat not in fg:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} ({f})")
    return True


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
    v = vpns()
    if any(o == UID for o in v.values()):
        return True
    svc = "ServiceRecord" in adb(f"dumpsys activity services {PKG} | grep -m1 ServiceRecord")
    if v and svc:
        return True
    return svc and "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def start_vpn():
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {PKG}/{ACT}", 60)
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
                c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
                     and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                if c:
                    shield_taps += 1; tap(PKG, c[0], f"shield #{shield_taps} {c[0].get('bounds')}", fg)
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
    return vpn_up()


def home_ready(tries=8):
    """Athena's Home drawn and focused (the onboarding is passed with the same taps as start_vpn)"""
    for i in range(tries):
        f = focus()
        nodes = uidump()
        if PKG in f and any(PKG == n.get("package") for n in nodes):
            n, t = find(nodes, ["Use VPN", "Continue", "Next", "Get started", "Get Started", "Accept", "Got it", "OK", "Done", "Skip"])
            if n:
                tap(PKG, n, "athena " + t); time.sleep(2); continue
            return nodes
        time.sleep(2)
    return None


# ---------------- DataStore (Preferences protobuf), root write ----------------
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


def ds_path():
    return f"/data/data/{PKG}/files/datastore/settings.preferences_pb"


def ds_read():
    p = ds_path()
    if "yes" in adb(f"su 0 sh -c 'test -f {p} && echo yes'"):
        return adbbin(["exec-out", f"su 0 cat {p}"])
    return b""


def ds_decode(b):
    try:
        return {k: (v[1:].hex() if v else None) for k, v in pb_entries(b or b"")}
    except Exception as e:
        return {"_error": str(e)}


def ds_set_bools(vals):
    """app stopped; later entries win, the whole file is rewritten with our keys replaced"""
    adb(f"am force-stop {PKG}"); time.sleep(1)
    b = ds_read()
    ent = [(k, v) for k, v in pb_entries(b) if k not in vals]
    for k, val in vals.items():
        ent.append((k, b"\x08" + (b"\x01" if val else b"\x00")))
    tmp = os.path.join(OUT, "settings.preferences_pb.new")
    open(tmp, "wb").write(pb_build(ent))
    adbx(["push", tmp, f"{D}/sp.pb"], 30); adb(f"chmod 644 {D}/sp.pb")
    p = ds_path(); dd = os.path.dirname(p)
    r = root(f"am force-stop {PKG}; mkdir -p {dd} && cat {D}/sp.pb > {p} && chown -R {UID}:{UID} /data/data/{PKG}/files && "
             f"chmod 600 {p} && restorecon -R /data/data/{PKG}/files; ls -lZ {p}")
    got = ds_decode(ds_read())
    log(f"datastore set {vals}: {r} -> {got}")
    return all(got.get(k) == ("01" if v else "00") for k, v in vals.items())


# ---------------- setup ----------------
def wait_boot(boot_id, limit=600):
    t = time.time()
    while time.time() - t < limit:
        if adbx(["get-state"], 10).strip() == "device":
            bid = adb("cat /proc/sys/kernel/random/boot_id", 10)
            if re.match(r"^[0-9a-f-]{36}$", bid) and bid != boot_id and adb("getprop sys.boot_completed", 10) == "1":
                return round(time.time() - t, 1)
        time.sleep(2)
    return None


def prep_device():
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "input keyevent 82", "logcat -G 16M",
              "settings put global window_animation_scale 0", "settings put global transition_animation_scale 0",
              "settings put global animator_duration_scale 0"):
        adb(c)


def spl_install_dummies():
    """before Athena is installed, so its package receivers see none of it"""
    fs = sorted(f for f in os.listdir(A.spl_dir) if f.endswith(".apk"))[:A.spl_apps] if A.spl_dir and os.path.isdir(A.spl_dir) else []
    t = time.time()
    before = len(adb("pm list packages -3", 60).splitlines())
    if fs:
        adb("rm -rf /data/local/tmp/spl && mkdir -p /data/local/tmp/spl")
        for f in fs:
            adbx(["push", os.path.join(A.spl_dir, f), "/data/local/tmp/spl/"], 60)
        o = adb("n=0; f=0; for a in /data/local/tmp/spl/*.apk; do if pm install -r -t \"$a\" >/dev/null 2>&1; then n=$((n+1)); "
                "else f=$((f+1)); fi; done; echo ok=$n fail=$f; rm -rf /data/local/tmp/spl", 2400)
    else:
        o = "no dummy APKs"
    after = len(adb("pm list packages -3", 60).splitlines())
    INFO["spl_dummies"] = {"files": len(fs), "install": o[-80:], "user_pkgs_before": before, "user_pkgs_after": after,
                           "all_pkgs": len(adb("pm list packages", 60).splitlines()), "secs": round(time.time() - t, 1)}
    log(f"SPL dummies: {INFO['spl_dummies']}")
    log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 300)[-120:]}")


log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
prep_device()
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("abi", "ro.product.cpu.abi"),
                                                       ("heapgrowthlimit", "dalvik.vm.heapgrowthlimit"), ("heapsize", "dalvik.vm.heapsize"))}
SDK = int(INFO["device"]["sdk"] or 0)
INFO["root"] = adb("su 0 id").startswith("uid=0")
if not INFO["root"]:
    save("fail: no su on this image"); sys.exit(0)
adb(f"mkdir -p {D} && chmod 777 {D}")
if os.path.exists(os.path.join(HERE, "synflood")):
    log(f"push synflood: {adbx(['push', os.path.join(HERE, 'synflood'), f'{D}/synflood'], 60)}")
    adb(f"chmod 755 {D}/synflood")
if A.scenario == "SPL":
    spl_install_dummies()
log(f"install: {adbx(['install', '-r', '-g', A.apk], 300)[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    save("fail: install"); sys.exit(0)
PKG, UID = mm[0]
INFO.update(pkg=PKG, uid=UID, version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip())
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
log(f"athena {PKG} uid {UID} {INFO['version']} sdk {SDK}")
log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 120)[-120:]}")
time.sleep(3)


# ================= NS =================
SVC_NAME = ".service.utils.notifications.NetworkSpeedMonitorService"


def svc_dump():
    return adb(f"dumpsys activity services {PKG}/{SVC_NAME}", 30)


def ns_match(t):
    return "ForegroundServiceStartNotAllowedException" in t and "NetworkSpeedMonitorService" in t


def sysam():
    return [l for l in adb("logcat -d -b system -v threadtime", 60).splitlines()
            if "NetworkSpeedMonitorService" in l or ("Disallow" in l and PKG in l) or ("Background start not allowed" in l)]


def wait_ns_crash(secs):
    t = time.time()
    while time.time() - t < secs:
        time.sleep(3)
        if "NetworkSpeedMonitorService" in adb("logcat -d -b crash", 30):
            time.sleep(2); return round(time.time() - t, 1)
    return None


def ns():
    INFO["ns"] = {}
    # syn: the earlier research's synthetic record (VPN never started, speed monitor setting off)
    for rep in range(1, A.reps + 1):
        adb(f"am force-stop {PKG}"); adb(f"appops set {PKG} ACTIVATE_VPN allow")
        adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(10)
        tun = bool(vpns())
        adb(f"appops set {PKG} ACTIVATE_VPN default")
        adb("input keyevent KEYCODE_HOME"); time.sleep(4)
        top = focus()
        n_svc = len(re.findall(r"ServiceRecord\{", adb(f"dumpsys activity services {PKG}")))
        p = pid()
        trig = {"vpn_up": tun, "focus_after_home": top[-120:], "services_before": n_svc, "pid": p}
        if tun or PKG in top or n_svc or not p:
            trig["invalid"] = "precondition (vpn up, app on top, a service running or no process)"
            attempt("syn", rep, trig, {"crashes": [], "am_crash": [], "am_anr": [], "dropbox_new": {}}, ns_match); continue
        ev0 = evidence_begin()
        root(f"kill -STOP {p}")
        trig["startservice"] = root(f"am startservice -n {PKG}/{SVC_NAME} -a com.kin.athena.START_NETWORK_SPEED_MONITOR")[-200:]
        time.sleep(12)
        rec = svc_dump()
        trig["record_pending"] = "callStart=false" in rec and "startRequested=true" in rec
        trig["record"] = [l.strip() for l in rec.splitlines() if re.search(r"callStart|startRequested|isForeground|createTime|restartCount", l)][:8]
        root(f"kill -9 {p}")
        trig["crash_after_s"] = wait_ns_crash(75)
        trig["restarted"] = [l[-200:] for l in sysam() if "Start proc" in l or "Scheduling restart" in l][:6]
        trig["am_lines"] = [l[-220:] for l in sysam()][:12]
        attempt("syn", rep, trig, evidence(f"ns-syn-{rep}", ev0), ns_match)
        adb(f"am force-stop {PKG}"); adb(f"appops set {PKG} ACTIVATE_VPN allow"); time.sleep(2)

    # kill / crash: the app's own start (MainActivity, setting on), then the process dies in the background
    ok = ds_set_bools({"networkSpeedMonitor": True})
    INFO["ns"]["setting_written"] = ok
    for how in ("kill", "crash"):
        for rep in range(1, A.reps + 1):
            adb(f"am force-stop {PKG}"); adb(f"appops set {PKG} ACTIVATE_VPN default")
            ev0 = evidence_begin()
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(10)
            rec = svc_dump()
            trig = {"started_by_app": "ServiceRecord" in rec, "isForeground": "isForeground=true" in rec, "vpn_up": bool(vpns())}
            adb("input keyevent KEYCODE_HOME"); time.sleep(15)
            p = pid(); trig["pid"] = p; trig["focus"] = focus()[-100:]
            if not trig["started_by_app"] or not p:
                trig["invalid"] = "service not started by the app or no process"
                attempt(how, rep, trig, evidence(f"ns-{how}-{rep}", ev0), ns_match); continue
            trig["kill"] = root(f"kill -9 {p}") if how == "kill" else adb(f"am crash {PKG}")
            trig["crash_after_s"] = wait_ns_crash(90)
            trig["after"] = [l.strip() for l in svc_dump().splitlines() if re.search(r"ServiceRecord|isForeground|restartCount|crashCount", l)][:6]
            trig["am_lines"] = [l[-220:] for l in sysam()][:12]
            attempt(how, rep, trig, evidence(f"ns-{how}-{rep}", ev0), ns_match)
            adb(f"am force-stop {PKG}"); time.sleep(2)

    # boot: setting on, start on boot, then a reboot; once with VPN consent and the VPN up, once without consent
    # (the state of a root-mode user or of one whose consent went to another VPN app)
    for mode in ("consent", "noconsent"):
        adb(f"appops set {PKG} ACTIVATE_VPN allow")
        ok = ds_set_bools({"networkSpeedMonitor": True, "startOnBoot": True})
        if mode == "consent":
            up = start_vpn()
        else:
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(8); adb("input keyevent KEYCODE_HOME"); up = False
            adb(f"am force-stop {PKG}"); adb(f"appops set {PKG} ACTIVATE_VPN default")
        rec = svc_dump()
        trig = {"mode": mode, "setting_written": ok, "vpn_up": up, "speed_service_running": "ServiceRecord" in rec,
                "appop": adb(f"appops get {PKG} ACTIVATE_VPN")}
        if PKG in adb("dumpsys deviceidle whitelist"):
            adb(f"dumpsys deviceidle whitelist -{PKG}")
        adb("appops write-settings"); time.sleep(6)
        db0 = {"t": time.time(), "db_crash": dropbox_count("data_app_crash"), "db_anr": dropbox_count("data_app_anr")}
        bid = adb("cat /proc/sys/kernel/random/boot_id")
        log(f"REBOOT {mode} {adb('su 0 svc power reboot', 30)}")
        time.sleep(10)
        trig["boot_s"] = wait_boot(bid)
        if trig["boot_s"] is None:
            attempt("boot-" + mode, 1, trig, {"crashes": [], "am_crash": [], "am_anr": [], "dropbox_new": {}}, ns_match); return
        prep_device()
        time.sleep(150)
        rec = svc_dump()
        trig.update(vpn_after=bool(vpns()), speed_service_after="ServiceRecord" in rec, appop_after=adb(f"appops get {PKG} ACTIVATE_VPN"),
                    after=[l.strip() for l in rec.splitlines() if re.search(r"ServiceRecord|isForeground|restartCount|crashCount", l)][:6],
                    am_lines=[l[-220:] for l in sysam()][:15],
                    athena_boot=[l[-220:] for l in adb("logcat -d -v threadtime", 60).splitlines()
                                 if re.search(r"boot|NetworkSpeed|ForegroundService", l, re.I) and (PKG in l or "Athena" in l)][:15])
        # dropbox survives the reboot: entries after the pre-reboot count are new
        attempt("boot-" + mode, 1, trig, evidence(f"ns-boot-{mode}", db0), ns_match)
        adb(f"am force-stop {PKG}")


# ================= SPD (bug #13, natural trigger) =================
RUNANY = "RUN_ANY_IN_BACKGROUND"
SPD_RESTRICT = {"rs-bg", "rs-top", "rs-keep", "ctl-consent", "ctl-allowlist", "ctl-nokill"}


def spd_match(t):
    return ns_match(t) and "startForeground" in t and "onCreate" in t


def spd_state():
    """the speed service's ServiceRecord fields; {} when there is no record (isForeground is printed only when true or
    foregroundId != 0, so a missing key means false)"""
    o = svc_dump()
    if "ServiceRecord{" not in o:
        return {}
    def g(k):
        m = re.search(rf"(?:^|\s){k}=(\S+)", o, re.M)
        return m.group(1) if m else None
    return {"isForeground": g("isForeground") or "false", "startRequested": g("startRequested"),
            "startForegroundCount": g("startForegroundCount"), "crashCount": g("crashCount"),
            "restartCount": g("restartCount"), "app": (g("app") or "")[:60],
            "allow": [l.strip()[:170] for l in o.splitlines() if re.search(r"[Aa]llowStart|infoAllowStartForeground", l)][:5]}


def spd_sys():
    pat = (r"NetworkSpeedMonitorService|Background started FGS|not allowed due to bg restriction|Stopping service due to app idle"
           r"|Scheduling restart|bg-restricted app|Service crashed")
    return [l[-240:] for l in adb("logcat -d -b system -v threadtime", 60).splitlines()
            if re.search(pat, l) and (PKG in l or "NetworkSpeed" in l)][:25]


def spd_fatals():
    return len(re.findall(r"Unable to create service \S*NetworkSpeedMonitorService", adb("logcat -d -b crash", 30)))


def spd_wait(secs, n=1, until_restart=False):
    """s until n FATALs of the service are in the crash buffer (or, with until_restart, until its process restarted)"""
    t = time.time()
    while time.time() - t < secs:
        time.sleep(3)
        if spd_fatals() >= n:
            time.sleep(2); return round(time.time() - t, 1)
        if until_restart and any(re.search(r"Start proc .*NetworkSpeedMonitorService", l) for l in spd_sys()):
            time.sleep(5); return round(time.time() - t, 1)
    return None


def spd_kill(trig, key):
    p = pid()
    trig[key + "_cmd"] = adb(f"am kill {PKG}")[-120:]
    time.sleep(2)
    trig[key] = bool(p) and pid() != p
    return trig[key]


def spd_attempt(variant, rep):
    consent = variant == "ctl-consent"
    adb(f"am force-stop {PKG}")
    adb(f"appops set {PKG} {RUNANY} allow"); adb(f"dumpsys deviceidle whitelist -{PKG}")
    adb(f"appops set {PKG} ACTIVATE_VPN {'allow' if consent else 'default'}")
    time.sleep(2)
    ev0 = evidence_begin()
    trig = {"fas_enabled": adb("settings get global forced_app_standby_enabled"),
            "appop_vpn": adb(f"appops get {PKG} ACTIVATE_VPN")[-60:]}

    def give_up(why):
        trig["invalid"] = why
        return attempt(variant, rep, trig, evidence(f"spd-{variant}-{rep}", ev0), spd_match)

    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(10)
    trig["after_launch"] = s = spd_state(); trig["vpn_up"] = bool(vpns())
    if not s or s["isForeground"] != "true" or trig["vpn_up"]:
        return give_up("precondition: speed FGS not up after launch, or a VPN is up")
    if variant == "rs-top":
        adb(f"appops set {PKG} {RUNANY} ignore"); time.sleep(2)        # Battery > Restricted while Athena is on top
    adb("input keyevent KEYCODE_HOME"); time.sleep(8)                  # past the 5 s visibility grace
    trig["focus"] = focus()[-100:]
    if variant in SPD_RESTRICT and variant != "rs-top":
        adb(f"appops set {PKG} {RUNANY} ignore"); time.sleep(4)        # Battery > Restricted from Settings, Athena in bg
    trig["after_restrict"] = s = spd_state()
    if variant in SPD_RESTRICT and (not s or s["isForeground"] == "true"):
        return give_up("not demoted (record gone or still foreground)")
    if variant != "rs-keep" and variant in SPD_RESTRICT:
        adb(f"appops set {PKG} {RUNANY} allow")                        # back to Optimized
    if variant == "ctl-allowlist":
        adb(f"dumpsys deviceidle whitelist +{PKG}")                    # Unrestricted
    time.sleep(2)
    trig["runany"] = adb(f"appops get {PKG} {RUNANY}")[-60:]

    if variant == "ctl-nokill":
        trig["crash_after_s"] = spd_wait(100)
    elif variant == "rs-keep":
        # phase 1: killed while still Restricted; the restart's startForeground should be silently ignored
        if not spd_kill(trig, "killed1"):
            return give_up("am kill did not kill the demoted process")
        trig["phase1_s"] = spd_wait(45, until_restart=True)
        trig["phase1_fatals"] = spd_fatals(); trig["phase1_state"] = spd_state(); trig["phase1_sys"] = spd_sys()
        adb(f"appops set {PKG} {RUNANY} allow"); time.sleep(3)         # phase 2: Optimized, then the next kill
        if not spd_kill(trig, "killed"):
            return give_up("phase 2: no process to kill (service gone after phase 1)")
        trig["crash_after_s"] = spd_wait(90, n=trig["phase1_fatals"] + 1)
    else:
        killed = spd_kill(trig, "killed")
        if not killed and variant != "ctl-free":
            return give_up("am kill did not kill the process")
        trig["crash_after_s"] = spd_wait(90)
    if trig.get("crash_after_s") and rep == 1 and A.spd_loop:
        trig["second_crash_after_s"] = spd_wait(A.spd_loop, n=spd_fatals() + 1)
    trig["end_state"] = spd_state()
    trig["sys"] = spd_sys()
    trig["athena"] = [l[-200:] for l in adb("logcat -d -b main -v threadtime", 60).splitlines()
                      if re.search(r"NetworkSpeedMonitorService|not allowed to start in foreground", l)][:10]
    trig["proc_events"] = [l[-160:] for l in adb("logcat -d -b events -v threadtime", 60).splitlines()
                           if PKG in l and re.search(r"am_proc_start|am_kill|am_crash|am_stop_idle_service", l)][:12]
    a = attempt(variant, rep, trig, evidence(f"spd-{variant}-{rep}", ev0), spd_match)
    adb(f"am force-stop {PKG}"); adb(f"appops set {PKG} {RUNANY} allow"); adb(f"dumpsys deviceidle whitelist -{PKG}")
    return a


def spd():
    ok = ds_set_bools({"networkSpeedMonitor": True, "startOnBoot": False})
    INFO["spd"] = {"setting_written": ok, "sdk": SDK}
    if not ok:
        save("fail: networkSpeedMonitor not written"); return
    for v in [x.strip() for x in A.spd_variants.split(",") if x.strip()]:
        for rep in range(1, A.reps + 1):
            spd_attempt(v, rep)
            time.sleep(3)
    adb(f"appops set {PKG} ACTIVATE_VPN allow")


# ================= UI =================
def ui_match(t):
    # release frames are obfuscated: the Constraints() message identifies it ("maxWidth(-N) must be >= than minWidth(0)")
    return ("IllegalArgumentException" in t) and re.search(r"maxWidth\(-\d+\)|minIntrinsic|NodeMeasuringIntrinsics", t) is not None


def ui():
    if not start_vpn():
        log("VPN not started; the Home screen is still what the test needs")
    m = re.search(r"Physical size: (\d+)x(\d+)", adb("wm size"))
    W, H = (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)
    dens = re.search(r"(\d+)", adb("wm density"))
    dpi = int(dens.group(1)) if dens else 420
    INFO["ui"] = {"physical": [W, H], "dpi": dpi}
    widths = [w for w in (W, 720, 600, 480, 420, 360, 320, 280, 240, 200, 160) if w <= W]
    for rep in range(1, A.reps + 1):
        res = []
        crashed_at = None
        for w in widths:
            adb(f"wm size {w}x{H}"); time.sleep(2)
            ev0 = evidence_begin()
            adb(f"am start -W -n {PKG}/{ACT} -f 0x10008000", 60); time.sleep(7)
            nodes = uidump()
            search = any(re.search(r"search", (n.get("text") or "") + (n.get("content-desc") or ""), re.I) for n in nodes if n.get("package") == PKG)
            ev = evidence(f"ui-r{rep}-w{w}", ev0)
            r = {"width_px": w, "width_dp": round(w * 160 / dpi), "home_search_drawn": search, "focus": focus()[-100:],
                 "crash": bool(ev["crashes"]), "match": any(ui_match("\n".join([c["exc"]] + c["causes"] + c["frames"])) for c in ev["crashes"])}
            res.append(r)
            log(f"UI rep{rep} {r}")
            if ev["crashes"]:
                crashed_at = r; attempt("narrow", rep, {"sweep": res}, ev, ui_match); break
        if not crashed_at:
            attempt("narrow", rep, {"sweep": res}, {"crashes": [], "am_crash": [], "am_anr": [], "dropbox_new": {}}, ui_match)
        adb("wm size reset"); adb(f"am force-stop {PKG}"); time.sleep(2)


# ================= FD =================
# ---------------- CS (get_receive_window, #7 / #11) ----------------
def cs_match(t):
    return "get_receive_window" in t and "check_tcp_socket" in t


def cs():
    T_ = "/data/local/tmp"
    for f in ("cl7.sh", "route.sh", "unroute.sh", "tcpload"):
        adbx(["push", os.path.join(HERE, "cs", f), f"{T_}/{f}"])
    root(f"chmod 755 {T_}/cl7.sh {T_}/route.sh {T_}/unroute.sh {T_}/tcpload")
    for rep in range(1, A.reps + 1):
        adb(f"am force-stop {PKG}"); time.sleep(1)
        comp = adb(f"cmd package compile -m verify -f {PKG}", 180).strip()
        dex = adb(f"dumpsys package dexopt | grep -A3 {PKG} | grep -m1 -oE 'status=[a-z-]+'", 60).strip()
        up = start_vpn()
        trig = {"vpn_up": up, "compile": comp[-60:], "dexopt": dex, "pid": pid(), "secs": A.cs_secs}
        if not up:
            trig["invalid"] = "VPN not up"
            attempt("cs", rep, trig, {"crashes": [], "am_crash": [], "am_anr": [], "dropbox_new": {}}, cs_match); continue
        ev0 = evidence_begin()
        lb = f"r{rep}"
        root(f"rm -f {T_}/cl7.done; cd {T_} && sh cl7.sh {lb} {A.cs_secs} 30000 40 32 1000 >/dev/null 2>&1", A.cs_secs + 400)
        summ = root(f"cat {T_}/r7-{lb}.txt", 30)
        open(os.path.join(OUT, "crash", f"cs-{rep}-summary.txt"), "w").write(summ + "\n")
        trig["summary"] = [l for l in summ.splitlines() if re.match(r"(start|CRASH|finished|signal|Abort|  #0[0-6])", l)][:60]
        ev = evidence(f"cs-{rep}", ev0)
        # the tombstones cl7.sh copied are the reliable record of native crashes
        names = [n for n in root(f"ls {T_}/t7-{lb} 2>/dev/null").split() if n]
        for n in names:
            tb = root(f"cat {T_}/t7-{lb}/{n}", 60)
            open(os.path.join(OUT, "crash", f"cs-{rep}-{n}.txt"), "w").write(tb + "\n")
            head = tb.split("--- --- ---")[0]
            sig = next((l.strip() for l in head.splitlines() if l.startswith("signal ")), "")
            bt = []
            on = False
            for l in head.splitlines():
                if l.startswith("backtrace:"):
                    on = True; continue
                if on:
                    if not l.strip():
                        break
                    bt.append(re.sub(r" +\(BuildId.*", "", l.strip()))
            ev["crashes"].append({"exc": sig[:300], "causes": [], "frames": bt[:12], "raw_head": [n]})
        trig["tombstones"] = len(names)
        trig["interpreted"] = sum(1 for c in ev["crashes"] if cs_match("\n".join(c["frames"])) and any("nterp" in f for f in c["frames"]))
        attempt("cs", rep, trig, ev, cs_match)

def fdcount(p):
    o = root(f"ls /proc/{p}/fd 2>/dev/null | wc -l")
    return int(o) if o.strip().isdigit() else -1


def fd_match(t):
    return "DeadObjectException" in t or "Adding window failed" in t or "CursorWindowAllocationException" in t


def jobs():
    o = adb("dumpsys jobscheduler 2>/dev/null | grep -E 'JOB #' ", 60)
    return sorted({int(m.group(1)) for m in re.finditer(rf"JOB #\S+/(\d+): \S+ {re.escape(PKG)}/", o)})


def netoff(off):
    if off:
        adb("svc wifi disable; svc data disable")
    else:
        adb("svc wifi enable; svc data enable")
    time.sleep(8)
    o = adb("dumpsys connectivity | grep -E '^Active default network|^  NetworkAgentInfo' | cut -c1-220", 30)
    return o


def fd():
    INFO["fd"] = {}
    for rep in range(1, A.reps + 1):
        netoff(False)
        adb(f"am force-stop {PKG}"); time.sleep(2)
        up = start_vpn()
        time.sleep(5)
        p = pid()
        lim = adb(f"su 0 grep -i \"open files\" /proc/{p}/limits")
        m = re.search(r"open files\s+(\d+)\s+(\d+)", lim)
        soft = int(m.group(1)) if m else 32768
        fd0 = fdcount(p)
        trig = {"vpn_up": up, "pid": p, "limit": lim.strip()[-80:], "fd_start": fd0}
        trig["mode"] = "offline"
        trig["net_off"] = netoff(True)
        trig["vpn_after_netoff"] = vpn_up()
        trig["pid_after_netoff"] = pid()
        if up and (not trig["vpn_after_netoff"] or pid() != p):
            # the VPN did not survive the network loss: network back, VPN on, and only Athena's own upstream connects
            # made to fail at once (a route rule for Athena's uid), which is what no network does to them
            trig["mode"] = "uid-unreachable"
            netoff(False)
            up = start_vpn(); time.sleep(5); p = pid(); fd0 = fdcount(p)
            trig.update(vpn_up2=up, pid2=p, fd_start2=fd0)
            trig["ip_rule"] = root(f"ip rule add pref 5 uidrange {UID}-{UID} unreachable; ip -6 rule add pref 5 uidrange {UID}-{UID} unreachable; ip rule | head -3")
        if A.fd_limit and p:
            trig["fd_limit_set"] = root(f"prlimit --pid {p} --nofile={A.fd_limit}:{A.fd_limit} 2>&1 || toybox ulimit -P {p} -n {A.fd_limit} 2>&1; grep -i 'open files' /proc/{p}/limits")[-120:]
            soft = A.fd_limit
        if A.fd_back and p:
            # finish MainActivity, keep the process (the VPN service runs): the relaunch then needs a new window
            adb(f"am start -W -n {PKG}/{ACT}", 30); time.sleep(2)
            if PKG in adb("dumpsys window | grep -m1 mCurrentFocus"):
                adb("input keyevent KEYCODE_BACK")
            time.sleep(3)
            trig["after_back"] = {"focus": adb("dumpsys window | grep -m1 mCurrentFocus")[-120:], "alive": pid() == p,
                                  "activities": adb(f"dumpsys activity activities | grep -c '{PKG}/{ACT}'")}
        trig["route"] = adb("ip route get 45.1.2.3 2>&1 | head -1")
        if not p or not up:
            trig["invalid"] = "VPN not up"
            attempt("fd", rep, trig, {"crashes": [], "am_crash": [], "am_anr": [], "dropbox_new": {}}, fd_match); continue
        ev0 = evidence_begin()
        fl = subprocess.Popen(["adb", "shell", f"{D}/synflood 400000 900 3500 {A.flood_secs} 443"], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, stdin=subprocess.DEVNULL)
        out = []
        th = threading.Thread(target=lambda: out.extend(fl.stdout), daemon=True); th.start()
        series = []; t = time.time(); best = fd0; best_t = t
        while time.time() - t < A.flood_secs + 30:
            time.sleep(5)
            c = fdcount(p)
            alive = pid() == p
            series.append((round(time.time() - t), c))
            if c > best:
                best, best_t = c, time.time()
            if not alive or c >= soft - 1500 or (time.time() - best_t > 90 and time.time() - t > 120) or fl.poll() is not None:
                break
        if fl.poll() is None:
            adb("pkill -f synflood"); time.sleep(2); fl.kill()
        th.join(5)
        # phase 2: single SYNs (one socket, closed at once: about one leaked fd each) until the table is exactly full
        topups = []
        for k in range(12):
            c = fdcount(p)
            if pid() != p or c < 0 or c >= soft or c < soft - 3000:  # no top-up when the flood did not leak
                break
            n = soft - c if soft - c < 400 else int((soft - c) * 0.9)
            adb(f"{D}/synflood {n} 1 0 120 443", 180)
            time.sleep(4)
            topups.append((n, fdcount(p)))
        best = max(best, fdcount(p))
        trig["topups"] = topups
        trig["fd_before_trigger"] = fdcount(p)
        trig.update(fd_series=series[::max(1, len(series) // 40)], fd_max=best, soft_limit=soft,
                    flood=[l.strip() for l in out if l.startswith(("START", "DONE"))] + [l.strip() for l in out if l.startswith("PROGRESS")][-2:],
                    alive_after_flood=pid() == p)
        log(f"FD rep{rep}: fd {fd0} -> {best} (limit {soft}) flood={trig['flood']}")
        # triggers: WorkManager query (API <= 30 CursorWindow is an ashmem fd) and a new activity window
        order = ["jobs", "activity"] if SDK <= 30 else ["activity", "jobs"]
        trig["steps"] = []
        for s in order:
            if pid() != p:
                break
            if s == "jobs":
                js = jobs()
                for j in js:
                    adb(f"cmd jobscheduler run -f {PKG} {j}", 20)
                trig["steps"].append({"jobs": js}); time.sleep(20)
            else:
                flags = "" if A.fd_back else " -f 0x10008000"
                trig["steps"].append({"activity": adb(f"am start -W -n {PKG}/{ACT}{flags}", 60)[-200:]}); time.sleep(12)
            trig["steps"][-1]["alive"] = pid() == p
            trig["steps"][-1]["fd"] = fdcount(p) if pid() == p else None
        trig["athena_log"] = [l[-200:] for l in adb("logcat -d -v threadtime", 60).splitlines()
                              if PKG in l or re.search(r"Too many open files|EMFILE|Could not make wake event fd|Adding window", l)][-20:]
        attempt("fd", rep, trig, evidence(f"fd-{rep}", ev0), fd_match)
        root(f"ip rule del pref 5 uidrange {UID}-{UID} unreachable; ip -6 rule del pref 5 uidrange {UID}-{UID} unreachable")
        netoff(False)
        adb(f"am force-stop {PKG}"); time.sleep(3)


# ================= FDL (bug #15: Looper wake eventfd abort at fd exhaustion) =================
CLIENT = "com.kin.athena.service.vpn.service.VpnConnectionClient"
A_START = "com.kin.athena.START_VPN"
A_STOP = "com.kin.athena.vpn.controller.ACTION_STOP_VPN"


def fdl_match(t):
    return "Could not make wake event fd" in t


def fdl_class(c):
    t = "\n".join([c["exc"]] + c["causes"] + c["frames"] + [c.get("abort", "")] + c.get("bt", []))
    if "Could not make wake event fd" in t:
        return "#15"
    if "Could not create epoll instance" in t or "Looper::Looper" in t:
        return "#15-epoll"
    if fd_match(t):
        return "#10"
    return "other"


def threads(p):
    return [l.strip() for l in root(f"cat /proc/{p}/task/*/comm 2>/dev/null", 30).splitlines() if l.strip()]


def fdkinds(p):
    k = {}
    for l in root(f"ls -l /proc/{p}/fd 2>/dev/null", 90).splitlines():
        if "->" not in l:
            continue
        t = l.split("->", 1)[1].strip()
        t = ("eventfd" if "eventfd" in t else "epoll" if "eventpoll" in t else "socket" if t.startswith("socket:") else
             "pipe" if t.startswith("pipe:") else "anon:" + t[11:].strip("[]")[:20] if t.startswith("anon_inode:") else
             "dev" if t.startswith("/dev/") else "file")
        k[t] = k.get(t, 0) + 1
    return k


def tdiff(a, b):
    """thread names in b that are not in a (multiset)"""
    left = list(a); new = []
    for x in b:
        if x in left:
            left.remove(x)
        else:
            new.append(x)
    return new


BOOTRX = "com.kin.athena.data.service.BootReceiver"


def start_vpn_boot():
    """UI-less start as after a reboot: startOnBoot on, BOOT_COMPLETED to BootReceiver (root, foreground, stopped
    package); on API <= 34 1.80 runs FirewallManager.startFirewall(), which also binds VpnConnectionServer"""
    out = [f"startOnBoot written: {ds_set_bools({'startOnBoot': True})}"]
    adb(f"am force-stop {PKG}"); time.sleep(2)
    # a real boot puts BOOT_COMPLETED receivers on the temp allowlist (service starts from the background allowed)
    out.append(adb(f"cmd deviceidle tempwhitelist -d 60000 {PKG}", 20)[-60:])
    out.append(root(f"am broadcast -f 0x10000020 -a android.intent.action.BOOT_COMPLETED -n {PKG}/{BOOTRX}", 40)[-120:])
    for i in range(15):
        time.sleep(2)
        if pid() and vpn_up():
            time.sleep(6)
            if pid() and vpn_up():
                out.append(f"boot: up after {2 * i + 8} s")
                return True, out
    out.append("boot: VPN not up")
    return False, out


def start_vpn_bg():
    """the VPN client service started as 1.80's VpnManager does, no activity: the process has no RenderThread.
    1.80 stops its server right after a UI-less START_VPN when CONNECTIVITY_ACTION reaches its NetworkChangeReceiver
    (ACTION_CLEAR_SESSIONS -> stopSelf with nothing bound; at once on API 34 here). --fdl-bg-start boot (default on API
    <= 34) starts it as BootReceiver does (startFirewall binds the server); otherwise, or if that fails: START_VPN,
    then STOP_VPN + START_VPN in the same UI-less process, or a new cold start; up = still up 6 s later"""
    out = []
    if A.fdl_bg_start == "boot" or (A.fdl_bg_start == "auto" and SDK <= 34):
        up, o = start_vpn_boot()
        if up:
            return True, o
        out += o
    for k in range(6):
        out.append(adb(f"cmd deviceidle tempwhitelist -d 60000 {PKG}", 20)[-60:])
        if k % 2 == 1 and pid():
            out.append("stop+start " + root(f"am startservice -n {PKG}/{CLIENT} -a {A_STOP}", 30)[-60:]); time.sleep(4)
        elif k > 0:
            adb(f"am force-stop {PKG}"); time.sleep(2); out.append("cold")
        o = root(f"am startservice -n {PKG}/{CLIENT} -a {A_START}", 30)
        out.append(o[-160:])
        for i in range(8):
            time.sleep(2)
            if pid() and vpn_up():
                time.sleep(6)
                if pid() and vpn_up():
                    out.append(f"up after try {k + 1}")
                    return True, out
    return vpn_up(), out


def fd_fill(p, soft, fd0, trig):
    """the FD flood, then single SYNs until the table is full; fd series kept in trig"""
    fl = subprocess.Popen(["adb", "shell", f"{D}/synflood 400000 900 3500 {A.flood_secs} 443"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, stdin=subprocess.DEVNULL)
    out = []
    th = threading.Thread(target=lambda: out.extend(fl.stdout), daemon=True); th.start()
    series = []; t = time.time(); best = fd0; best_t = t
    while time.time() - t < A.flood_secs + 30:
        time.sleep(5)
        c = fdcount(p)
        alive = pid() == p
        series.append((round(time.time() - t), c))
        if c > best:
            best, best_t = c, time.time()
        if not alive or c >= soft - 1500 or (time.time() - best_t > 90 and time.time() - t > 120) or fl.poll() is not None:
            break
    if fl.poll() is None:
        adb("pkill -f synflood"); time.sleep(2); fl.kill()
    th.join(5)
    topups = []
    for k in range(12):
        c = fdcount(p)
        if pid() != p or c < 0 or c >= soft or c < soft - 3000:  # no top-up when the flood did not leak
            break
        n = soft - c if soft - c < 400 else int((soft - c) * 0.9)
        adb(f"{D}/synflood {n} 1 0 120 443", 180)
        time.sleep(4)
        topups.append((n, fdcount(p)))
        series.append((round(time.time() - t), topups[-1][1]))
    best = max(best, fdcount(p))
    trig.update(topups=topups, fd_series=series[::max(1, len(series) // 60)], fd_max=best, soft_limit=soft,
                flood=[l.strip() for l in out if l.startswith(("START", "DONE"))] + [l.strip() for l in out if l.startswith("PROGRESS")][-2:],
                alive_after_flood=pid() == p, fd_before_trigger=fdcount(p) if pid() == p else None)
    return best


def tombstones():
    """text tombstones written after the attempt's mark"""
    return [x.rsplit("/", 1)[1] for x in root(f"find /data/tombstones -type f -newer {D}/tbmark 2>/dev/null", 20).split()
            if "/tombstone_" in x and not x.endswith(".pb")]


def fdl_step(name, p):
    if name == "idle":
        time.sleep(A.fdl_idle); return f"idle {A.fdl_idle}s"
    if name == "jobs":
        js = jobs()
        for j in js:
            adb(f"cmd jobscheduler run -f {PKG} {j}", 20)
        time.sleep(20); return f"jobs {js}"
    if name == "screen":
        adb("input keyevent KEYCODE_SLEEP"); time.sleep(5); adb("input keyevent KEYCODE_WAKEUP"); adb("wm dismiss-keyguard"); time.sleep(8)
        return "screen off/on"
    if name == "vpnrestart":
        o = root(f"am startservice -n {PKG}/{CLIENT} -a {A_STOP}", 30)[-100:]; time.sleep(5)
        o += " | " + root(f"am startservice -n {PKG}/{CLIENT} -a {A_START}", 30)[-100:]; time.sleep(15)
        return o
    if name == "net":
        o = netoff(False); time.sleep(10); return "network on: " + o[-120:]
    if name == "activity":
        o = adb(f"am start -W -n {PKG}/{ACT}", 60)[-160:]; time.sleep(12); return o
    return "unknown step"


def fdl_census():
    """normal fd counts: which trigger makes new threads / eventfds (a new Looper)"""
    netoff(False)
    adb(f"am force-stop {PKG}"); time.sleep(2)
    res = {}
    start_vpn(); time.sleep(5)
    adb(f"am force-stop {PKG}"); time.sleep(2)
    up, how = start_vpn_bg(); time.sleep(5); p = pid()
    th = threads(p)
    res["bg_start"] = {"vpn_up": up, "how": how, "pid": p, "threads": sorted(set(th)), "render_thread": "RenderThread" in th,
                       "fd": fdcount(p), "kinds": fdkinds(p)}
    log(f"FDL census bg start: {json.dumps(res['bg_start'])[:800]}")
    for s in ["activity", "idle", "jobs", "screen", "vpnrestart", "net"]:
        if pid() != p:
            res[s] = {"dead": True}; break
        t0, k0 = threads(p), fdkinds(p)
        if s == "idle":
            time.sleep(20); r = "idle 20s"
        elif s == "net":
            netoff(True); r = "off/on " + fdl_step("net", p)[-80:]
        else:
            r = fdl_step(s, p)
        if s == "activity":
            adb("input keyevent KEYCODE_HOME"); time.sleep(3)
        t1, k1 = threads(p), fdkinds(p)
        res[s] = {"out": r[-160:], "alive": pid() == p, "new_threads": tdiff(t0, t1), "gone_threads": tdiff(t1, t0),
                  "fd_delta": {k: k1.get(k, 0) - k0.get(k, 0) for k in set(k0) | set(k1) if k1.get(k, 0) != k0.get(k, 0)}}
        log(f"FDL census {s}: {json.dumps(res[s])[:600]}")
    INFO["fdl_census"] = res
    save("running")


def fdl_attempt(v, rep):
    netoff(False)
    adb(f"am force-stop {PKG}"); time.sleep(2)
    trig = {"variant": v}
    if v == "bg":
        start_vpn(); time.sleep(3)  # onboarding and consent through the UI, then a new process without UI
        adb(f"am force-stop {PKG}"); time.sleep(2)
        up, trig["bg_start"] = start_vpn_bg()
    else:
        up = start_vpn()
    time.sleep(5)
    p = pid()
    lim = adb(f"su 0 grep -i \"open files\" /proc/{p}/limits")
    m = re.search(r"open files\s+(\d+)\s+(\d+)", lim)
    soft = int(m.group(1)) if m else 32768
    th0 = threads(p)
    trig.update(vpn_up=up, pid=p, limit=lim.strip()[-80:], fd_start=fdcount(p), render_thread="RenderThread" in th0, n_threads=len(th0))
    trig["mode"] = "offline"
    trig["net_off"] = netoff(True)[-200:]
    trig["vpn_after_netoff"] = vpn_up()
    if up and (not trig["vpn_after_netoff"] or pid() != p):
        trig["mode"] = "uid-unreachable"
        netoff(False)
        if v == "bg":
            adb(f"am force-stop {PKG}"); time.sleep(2); up, _ = start_vpn_bg()
        else:
            up = start_vpn()
        time.sleep(5); p = pid()
        trig.update(vpn_up2=up, pid2=p, fd_start2=fdcount(p), render_thread2="RenderThread" in threads(p))
        trig["ip_rule"] = root(f"ip rule add pref 5 uidrange {UID}-{UID} unreachable; ip -6 rule add pref 5 uidrange {UID}-{UID} unreachable; ip rule | head -3")
    if not p or not up:
        trig["invalid"] = "VPN not up"
        attempt(f"fdl-{v}", rep, trig, {"crashes": [], "am_crash": [], "am_anr": [], "dropbox_new": {}}, fdl_match, True)
        netoff(False); return
    if A.fd_limit:
        trig["fd_limit_set"] = root(f"prlimit --pid {p} --nofile={A.fd_limit}:{A.fd_limit} 2>&1 || toybox ulimit -P {p} -n {A.fd_limit} 2>&1; grep -i 'open files' /proc/{p}/limits")[-120:]
        soft = A.fd_limit
    ev0 = evidence_begin()
    root(f"touch {D}/tbmark"); time.sleep(1)
    # fd growth per connection: 500 single SYNs (one socket each, closed at once), counted now and 30 s later
    a0 = fdcount(p); t_ = time.time()
    adb(f"{D}/synflood 500 1 0 120 443", 180); time.sleep(4)
    a1 = fdcount(p); time.sleep(30); a2 = fdcount(p)
    trig["probe"] = {"syns": 500, "fd_before": a0, "fd_after": a1, "fd_after_30s": a2, "per_syn": round((a1 - a0) / 500, 3),
                     "secs": round(time.time() - t_, 1), "kinds": fdkinds(p)}
    log(f"FDL {v} rep{rep}: probe {trig['probe']}")
    best = fd_fill(p, soft, a2, trig)
    if pid() == p:
        trig["kinds_full"] = fdkinds(p)
    log(f"FDL {v} rep{rep}: fd {trig['fd_start']} -> {best} (limit {soft}) alive={pid() == p} flood={trig['flood']}")
    steps = ["activity", "jobs"] if v == "bg" else A.fdl_ht_steps.split(",")
    trig["steps"] = []
    thp = threads(p)
    for s in steps:
        if pid() != p:
            break
        fb = fdcount(p); t1 = time.time()
        r = fdl_step(s, p)
        alive = pid() == p
        th1 = threads(p) if alive else []
        trig["steps"].append({"step": s, "out": r[-200:], "fd_before": fb, "alive": alive, "fd": fdcount(p) if alive else None,
                              "new_threads": tdiff(thp, th1) if alive else None, "secs": round(time.time() - t1, 1)})
        thp = th1 or thp
        log(f"FDL {v} rep{rep} step {trig['steps'][-1]}")
    trig["died_in_step"] = next((x["step"] for x in trig["steps"] if not x["alive"]), None)
    trig["died_before_steps"] = pid() != p and not trig["steps"]
    time.sleep(5)
    trig["athena_log"] = [l[-220:] for l in adb("logcat -d -v threadtime", 60).splitlines()
                          if re.search(r"Too many open files|EMFILE|Could not make wake event fd|Could not create epoll|Adding window", l)][-20:]
    new_tb = tombstones()[:3]
    trig["tombstones"] = []
    for x in new_tb:
        txt = root(f"head -c 60000 /data/tombstones/{x}", 60)
        open(os.path.join(OUT, "crash", f"fdl-{v}-{rep}-{x}.txt"), "w").write(txt + "\n")
        hd = {}
        for k in ("Cmdline", "Abort message"):
            mm = re.search(rf"{k}: (.*)", txt)
            hd[k] = mm.group(1)[:200] if mm else ""
        mm = re.search(r"pid: \d+, tid: \d+, name: (\S+)", txt)
        hd["thread"] = mm.group(1) if mm else ""
        hd["looper"] = "Looper::Looper" in txt
        hd["path"] = ("RenderThread" if "RenderProxy::preload" in txt or "RenderThread::RenderThread" in txt else
                      "HandlerThread" if "HandlerThread.run" in txt else "")
        trig["tombstones"].append({"name": x, **hd})
    ev = evidence(f"fdl-{v}-{rep}", ev0)
    a = attempt(f"fdl-{v}", rep, trig, ev, fdl_match, True)
    a["class"] = [fdl_class(c) for c in ev["crashes"]]
    tbs = [t for t in trig["tombstones"] if PKG in t.get("Cmdline", "")]
    if not a["class"] and tbs:
        a["class"] = ["#15" if "wake event fd" in t["Abort message"] else "#15-epoll" if t["looper"] else "other" for t in tbs]
        a["match"] = a["match"] or "#15" in a["class"]
        a["crash"] = True
    log(f"FDL {v} rep{rep}: class={a['class']} died_in={trig['died_in_step']} tombstones={trig['tombstones']}")
    save("running")
    root(f"ip rule del pref 5 uidrange {UID}-{UID} unreachable; ip -6 rule del pref 5 uidrange {UID}-{UID} unreachable")
    netoff(False)
    adb(f"am force-stop {PKG}"); time.sleep(3)


def fdl():
    if A.fdl_census:
        try:
            fdl_census()
        except Exception as e:
            log(f"FDL census failed: {e!r}")
    for rep in range(1, A.reps + 1):
        for v in A.fdl_variants.split(","):
            fdl_attempt(v, rep)


# ================= LOG =================
def log_match(t):
    return ("OutOfMemoryError" in t and re.search(r"CursorWindow|LogDao|getAllLogs|ArrayList", t) is not None) or "CursorWindowAllocationException" in t


def fill_logs(rows):
    adb(f"am force-stop {PKG}"); time.sleep(2)
    dd = f"/data/data/{PKG}/databases"
    root(f"am force-stop {PKG}; rm -rf {D}/db; mkdir -p {D}/db; for f in packages packages-wal packages-shm; do "
         f"[ -f {dd}/$f ] && cp {dd}/$f {D}/db/; done; chmod 777 {D}/db; chmod 666 {D}/db/*")
    local = os.path.join(OUT, "db")
    for f in ("packages", "packages-wal", "packages-shm"):
        adbx(["pull", f"{D}/db/{f}", os.path.join(local, f)], 120)
    pth = os.path.join(local, "packages")
    c = sqlite3.connect(pth)
    cols = [r[1] for r in c.execute("PRAGMA table_info(logs)")]
    log(f"logs columns {cols}")
    c.execute("DELETE FROM logs"); c.execute("DELETE FROM sqlite_sequence WHERE name='logs'")
    c.execute(f"""WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM x WHERE n<{rows})
INSERT INTO logs(packet_time,protocol,uid,source_ip,source_address,source_port,destination_ip,destination_port,packet_status)
SELECT 1760000000000+n*2000, CASE WHEN n%5=0 THEN 'TCP' ELSE 'UDP' END, CASE WHEN n%2=0 THEN 1000 ELSE {UID} END,
 '10.0.10.1', 'edge-'||(n%997)||'.cdn-'||(n%613)||'.example-host.net', ''||(32768+n%28000),
 '142.'||(n%250)||'.'||((n*7)%250)||'.'||((n*13)%250), CASE WHEN n%5=0 THEN '443' ELSE '53' END,
 CASE WHEN n%4=0 THEN 'DROP' ELSE 'ACCEPT' END FROM x""")
    c.commit()
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    n = c.execute("SELECT count(*) FROM logs").fetchone()[0]
    c.close()
    for f in ("-wal", "-shm"):
        if os.path.exists(pth + f):
            os.remove(pth + f)
    size = os.path.getsize(pth)
    log(f"filled {n} rows, {size} bytes; push {adbx(['push', pth, f'{D}/db/packages.new'], 600)[-120:]}")
    own = root(f"stat -c %u:%g {dd}").strip()
    o = root(f"am force-stop {PKG}; cp {D}/db/packages.new {dd}/packages && rm -f {dd}/packages-wal {dd}/packages-shm && "
             f"chown {own} {dd}/packages && chmod 660 {dd}/packages && restorecon {dd}/packages; am force-stop {PKG}; ls -lZ {dd}; rm -f {D}/db/packages.new", 120)
    log(f"db swap: {o}")
    os.remove(pth)
    return n, size


def open_logs():
    """Home > menu (top-right button of the search bar) > Logs; returns a reason string if a step failed"""
    nodes = home_ready()
    if not nodes:
        return "home not shown"
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    W, H = (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][0] >= W * 0.6 and n["b"][3] <= H * 0.2]
    c.sort(key=lambda n: -n["b"][0])
    if not c:
        return "no menu button"
    tap(PKG, c[0], f"menu {c[0].get('bounds')}"); time.sleep(2)
    nodes = uidump()
    n, t = find(nodes, ["Logs"])
    if not n:
        return "no Logs item in the menu: " + str([x.get("text") for x in nodes if x.get("text")][:20])
    if not tap(PKG, n, "Logs"):
        return "focus lost"
    return ""


def logs():
    adb(f"am force-stop {PKG}")
    ok = ds_set_bools({"logs": True})
    up = start_vpn()
    hg = re.search(r"(\d+)", INFO["device"].get("heapgrowthlimit") or "192")
    hgm = int(hg.group(1)) if hg else 192
    rows = A.rows or min(3_500_000, max(1_000_000, int(1_000_000 * hgm / 192)))
    n, size = fill_logs(rows)
    INFO["log"] = {"setting_written": ok, "vpn_first": up, "rows": n, "db_bytes": size, "heapgrowthlimit_mb": hgm}
    for rep in range(1, A.reps + 1):
        adb(f"am force-stop {PKG}"); time.sleep(2)
        up = start_vpn()
        ev0 = evidence_begin()
        adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(4)
        why = open_logs()
        p = pid()
        trig = {"vpn_up": up, "rows": n, "opened_logs": why == "", "why": why, "pid": p}
        died = None; t = time.time()
        if not why:
            while time.time() - t < 150:
                time.sleep(5)
                if "FATAL EXCEPTION" in adb("logcat -d -b crash", 30) or pid() != p:
                    died = round(time.time() - t, 1); time.sleep(3); break
        trig["died_after_s"] = died
        trig["art"] = [l[-220:] for l in adb("logcat -d -v threadtime", 60).splitlines() if re.search(r"OutOfMemory|growth limit|Throwing OutOfMemory|Clamp target", l)][:6]
        if died is None and not why:
            trig["meminfo"] = [l.strip() for l in adb(f"dumpsys meminfo {PKG}", 60).splitlines() if re.search(r"Java Heap|TOTAL PSS|Native Heap", l)][:4]
        attempt("logs", rep, trig, evidence(f"log-{rep}", ev0), log_match)


# ================= SPL (ANR #12, no focused window behind the splash hold) =================
NOFOCUS = re.compile(r"(does not have a focused window|No focused window)", re.I)
TSRE = re.compile(r"^\s*(\d{9,}\.\d+)\s+(\d+)\s+(\d+)\s+")


def spl_anr_traces(seen, base):
    got = []
    for fn in root("ls /data/anr 2>/dev/null", 20).split():
        if fn in seen:
            continue
        seen.add(fn)
        x = root(f"cat /data/anr/{fn}", 60)
        subj = (re.search(r"^Subject: (.*)$", x, re.M) or [None, ""])[1]
        if f"Cmd line: {PKG}" not in x:
            got.append({"file": fn, "subject": subj[:300], "athena": False}); continue
        open(f"{base}-{fn}.txt", "w").write(x + "\n")
        sec = x[x.find(f"Cmd line: {PKG}"):]
        sec = sec[:sec.find("----- end")] if "----- end" in sec else sec
        blocks = re.split(r'\n(?=")', sec)
        main = next((b for b in blocks if b.startswith('"main"')), "")
        mf = [l.strip() for l in main.splitlines() if l.strip().startswith(("at ", "native:", "#"))][:16]
        kin = []
        for b in blocks:
            if b.startswith('"') and "com.kin.athena" in b and not b.startswith('"main"'):
                fr = [l.strip()[3:] for l in b.splitlines() if l.strip().startswith("at com.kin")][:2]
                kin.append(f"{b.strip().splitlines()[0][:60]} | {' < '.join(fr)[:200]}")
        got.append({"file": fn, "subject": subj[:300], "athena": True, "main_state": main.splitlines()[0][:120] if main else "",
                    "main": mf, "kin_threads": kin[:10]})
    return got


def spl_parse(lines, tl, target):
    """timings of one attempt from logcat -b all -v epoch; tl = device time of `am start`"""
    if target == "settings":
        tp, wpat = "com.android.settings", re.compile(r"com\.android\.settings")
    else:
        tp, wpat = PKG, re.compile(r"com\.kin\.athena.*MainActivity|VRI\[MainActivity\]")
    m = {"start": None, "proc_start": None, "pid": None, "on_create": None, "on_resume": None, "focus_req": None, "focus_in": None,
         "displayed": None, "displayed_ms": None, "cancel_n": 0, "cancel_first": None, "cancel_last": None, "draw_after_cancel": None,
         "waits": [], "drops": 0, "launch_timeout": False, "anr": [], "anr_in": [], "loadpackages": 0, "athena_lines": [], "skipped": []}
    for l in lines:
        t = TSRE.match(l)
        if not t:
            continue
        ts = float(t.group(1)); pid_ = t.group(2)
        if ts < tl - 3:
            continue
        if m["start"] is None and "START u0" in l and tp in l:
            m["start"] = ts
        elif m["proc_start"] is None and target != "settings" and (("am_proc_start" in l and f",{PKG}," in l) or f":{PKG}/" in l and "Start proc" in l):
            m["proc_start"] = ts
            p = re.search(r"am_proc_start: \[\d+,(\d+),", l) or re.search(r"Start proc (\d+):", l)
            m["pid"] = p.group(1) if p else None
        if "wm_on_create_called" in l and wpat.search(l) and m["on_create"] is None:
            m["on_create"] = ts
        elif "wm_on_resume_called" in l and wpat.search(l) and m["on_resume"] is None:
            m["on_resume"] = ts
        elif "input_focus" in l and wpat.search(l):
            if "Focus request" in l and m["focus_req"] is None:
                m["focus_req"] = ts
            elif "Focus entering" in l and m["focus_in"] is None:
                m["focus_in"] = ts
        elif "viewroot_draw_event" in l and wpat.search(l):
            if "Canceling draw" in l and m["draw_after_cancel"] is None and m["displayed"] is None:  # first instance only
                m["cancel_n"] += 1; m["cancel_last"] = ts
                m["cancel_first"] = m["cancel_first"] or ts
            elif "after cancel" in l and m["draw_after_cancel"] is None:
                m["draw_after_cancel"] = ts
        elif "Displayed " in l and tp in l and m["displayed"] is None:
            m["displayed"] = ts
            d = re.search(r": \+(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?", l)
            if d:
                m["displayed_ms"] = int(d.group(1) or 0) * 60000 + int(d.group(2) or 0) * 1000 + int(d.group(3) or 0)
        elif "Waiting because no window has focus" in l:
            m["waits"].append((ts, l[t.end():][-200:]))
        elif "Dropping KEY event because there is no focused window" in l:
            m["drops"] += 1
        elif "Launch timeout has expired" in l and tp in l:
            m["launch_timeout"] = True
        if "am_anr" in l:
            a = re.search(r"am_anr\s*:?\s*\[\d+,(\d+),([^,]+),\d+,(.*)\]", l)
            if a:
                m["anr"].append({"t": ts, "pid": a.group(1), "pkg": a.group(2), "reason": a.group(3)[:240]})
        elif re.search(r"\bANR in \S+", l):
            m["anr_in"].append((ts, l[t.end():][-200:]))
        if "loadPackages() called" in l:
            m["loadpackages"] += 1
        if re.search(r"PackageLoader: (Found|Inserting|Updating display names)|Loaded \d+ apps|ApplicationListState", l):
            m["athena_lines"].append(f"{ts - tl:+.3f} {l[t.end():][-160:]}")
        if m["pid"] and pid_ == m["pid"] and "Skipped" in l and "frames" in l:
            n = re.search(r"Skipped (\d+) frames", l)
            if n:
                m["skipped"].append(int(n.group(1)))
    return m


def spl_attempt(variant, rep, T, seen):
    target = "settings" if variant == "ctl" else "athena"
    mode = "gated" if variant.endswith("-gated") else "waitw" if variant.endswith("-w") else "plain" if variant.endswith("-p") else "keys"
    offs = "0" if mode == "waitw" else A.spl_offs
    snap = 1 if rep == 1 and mode != "gated" else 0
    pre = {}
    # state
    adb("input keyevent KEYCODE_HOME"); time.sleep(1)
    if variant == "ctl":
        adb("am force-stop com.android.settings")
    elif variant.startswith("first"):
        adb(f"am force-stop {PKG}")
        pre["pm_clear"] = adb(f"pm clear {PKG}", 60)
        adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"); adb(f"appops set {PKG} ACTIVATE_VPN allow")
    else:
        p = pid()
        pre["killed"] = p
        if p:
            root(f"kill -9 {p}")
    time.sleep(6)
    pre["loadavg"] = adb("cat /proc/loadavg")
    pre["pid_before"] = pid()
    ev0 = evidence_begin()
    adb("logcat -c", 30)
    tag = f"spl-{variant}-r{rep}"
    out = adb(f"sh {D}/spl.sh {target} {mode} '{offs}' {A.spl_tmax} {snap} {PKG} {ACT}", A.spl_tmax + 90)
    T_ = {}
    keys = []
    for l in out.splitlines():
        x = re.match(r"T (\d+\.\d+) (\S+)(?: (\S+))?", l)
        if x:
            if x.group(2).startswith("key") and x.group(3) == "send":
                keys.append(float(x.group(1)))
            else:
                T_.setdefault(x.group(2), float(x.group(1)))
    tl = T_.get("launch") or time.time()
    last_key = max(keys) if keys else tl
    # wait for the first frame (or tmax), then the no-focus timeout of the last key, then the ANR dump
    t = time.time()
    while time.time() - t < A.spl_tmax:
        c = "com.android.settings" if target == "settings" else PKG
        if f"Displayed {c}" in adb(f"logcat -d -b system 2>/dev/null | grep -m1 'Displayed {c}'", 20):
            break
        time.sleep(2)
    dev_now = float(adb("date +%s.%N | cut -c1-14") or 0) or tl
    rest = last_key + T + 6 - dev_now
    if rest > 0:
        time.sleep(min(rest, 40))
    time.sleep(4)
    lc = os.path.join(OUT, "crash", f"{tag}-logcat.txt")
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 120, lc)
    lines = open(lc, errors="replace").read().splitlines()
    m = spl_parse(lines, tl, target)
    tr = spl_anr_traces(seen, os.path.join(OUT, "crash", tag))
    ev = evidence(tag, ev0)
    t0 = m["start"] or tl
    focus = m["focus_in"]
    rel = lambda v: round(v - t0, 3) if v else None
    W = [round(focus - k, 3) if focus else None for k in keys]
    pred = any(w is not None and w >= T for w in W) or (focus is None and bool(keys))
    mine = [a for a in m["anr"] if a["pkg"] == (PKG if target == "athena" else "com.android.settings")]
    hit = any(NOFOCUS.search(a["reason"]) for a in mine)
    noise = [a for a in m["anr"] if a not in mine and NOFOCUS.search(a["reason"])]
    mainact = any(re.search(re.escape(PKG) + r"/(com\.kin\.athena)?\.presentation\.MainActivity", x[1]) for x in m["anr_in"])
    cls = "hit" if hit else "other" if mine else "noise" if noise else "none"
    rec = {"target": target, "mode": mode, "pre": pre, "script": {k: round(v - t0, 3) for k, v in T_.items()},
           "keys": [round(k - t0, 3) for k in keys], "W": W, "T": T, "pred_hit": pred,
           "E": rel(focus), "E_src": "input_focus" if focus else None,
           "phases": {"proc_start": rel(m["proc_start"]), "on_create": rel(m["on_create"]), "on_resume": rel(m["on_resume"]),
                      "focus_req": rel(m["focus_req"]), "cancel_first": rel(m["cancel_first"]), "cancel_last": rel(m["cancel_last"]),
                      "draw_after_cancel": rel(m["draw_after_cancel"]), "displayed": rel(m["displayed"]), "focus_in": rel(focus)},
           "displayed_ms": m["displayed_ms"], "cancel_draws": m["cancel_n"],
           "hold_s": round((m["draw_after_cancel"] or m["cancel_last"]) - m["cancel_first"], 3) if m["cancel_first"] else None,
           "nofocus_waits": [(round(a - t0, 3), b) for a, b in m["waits"]][:6], "key_drops": m["drops"], "launch_timeout": m["launch_timeout"],
           "anr": [dict(a, t=round(a["t"] - t0, 3)) for a in m["anr"]], "anr_in": [(round(a - t0, 3), b) for a, b in m["anr_in"]][:4],
           "anr_in_mainactivity": mainact, "cls": cls, "noise": len(noise), "loadpackages_called": m["loadpackages"],
           "athena_lines": m["athena_lines"][:12], "skipped_frames": m["skipped"][:8], "traces": tr,
           "snap": [l[5:] for l in out.splitlines() if l.startswith("SNAP")][:24],
           "diag": [l[5:] for l in out.splitlines() if l.startswith("DIAG")][:100], "gate": [l for l in out.splitlines() if "gate-" in l]}
    if rec["E"] is None and m["displayed"]:
        rec["E_src"] = "no input_focus event"
    open(os.path.join(OUT, "crash", f"{tag}-keylines.txt"), "w").write("\n".join(
        l for l in lines if re.search(r"START u0|am_proc_start|wm_on_(create|resume)_called|input_focus|viewroot_draw_event|Displayed |"
                                      r"Waiting because no window|Dropping KEY|am_anr|ANR in |Launch timeout|loadPackages|PackageLoader|"
                                      r"Loaded \d+ apps|Reason: Input|Subject:", l)) + "\n" + out + "\n")
    a = {"variant": variant, "rep": rep, "t": round(time.time() - T0, 1), "trigger": rec, "crash": bool(mine), "match": hit, "evidence": ev}
    INFO["attempts"].append(a)
    log(f"ATTEMPT {variant} rep{rep}: cls={cls} pred={pred} E={rec['E']} displayed_ms={m['displayed_ms']} hold={rec['hold_s']} "
        f"cancels={m['cancel_n']} keys={rec['keys']} W={W} anr={[x['pkg'] + ': ' + x['reason'][:90] for x in m['anr']]} "
        f"loadPackages={m['loadpackages']} phases={rec['phases']}")
    save("running")
    # leave: HOME, Athena's process killed with kill -9 (no stopped state; an ANR dialog goes with it)
    adb("input keyevent KEYCODE_HOME"); time.sleep(1)
    if target == "athena" and pid():
        root(f"kill -9 {pid()}")
    return a


def spl_prime():
    """one full launch so the list is in the DB before cold starts"""
    adb(f"am start -n {PKG}/{ACT}", 60)
    t = time.time(); ok = False
    while time.time() - t < A.spl_tmax:
        if re.search(r"name='.*" + re.escape(PKG) + r"/.*MainActivity", adb("dumpsys input 2>/dev/null | grep -m1 -A1 'FocusedWindows:'", 30)):
            ok = True; break
        time.sleep(1)
    time.sleep(10)
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    if pid():
        root(f"kill -9 {pid()}")
    log(f"SPL prime: focused={ok} after {round(time.time() - t, 1)} s")
    return ok


def spl():
    adbx(["push", os.path.join(HERE, "spl", "spl.sh"), f"{D}/spl.sh"], 30)
    mult = adb("getprop ro.hw_timeout_multiplier").strip()
    T = 5.0 * (float(mult) if re.match(r"^\d+(\.\d+)?$", mult) else 1.0)
    INFO["spl"] = {"hw_timeout_multiplier": mult, "T": T, "cpus": adb("nproc"), "spin": A.spl_spin, "offs": A.spl_offs,
                   "variants": A.spl_variants, "dexopt": adb(f"dumpsys package dexopt | grep -A3 {PKG} | grep -m1 -oE 'status=[a-z-]+'", 60).strip()}
    root("rm -f /data/anr/* 2>/dev/null")
    seen = set()
    if A.spl_spin:
        for i in range(A.spl_spin):
            root(f"setsid nohup sh -c \"while :; do :; done\" >/dev/null 2>&1 < /dev/null & echo $! >> {D}/spin.pids", 10)
        log(f"SPIN {A.spl_spin}: {adb(f'cat {D}/spin.pids')}")
    log(f"SPL {INFO['spl']}")
    vs = [v.strip() for v in A.spl_variants.split(",") if v.strip()]
    try:
        for rep in range(1, A.reps + 1):
            primed = False
            for v in vs:
                if v.startswith("cold") and not primed:
                    spl_prime(); primed = True
                spl_attempt(v, rep, T, seen)
                if v.startswith("first"):
                    primed = False
    finally:
        if A.spl_spin:
            root(f"kill -9 $(cat {D}/spin.pids) 2>/dev/null; rm -f {D}/spin.pids", 10)


try:
    {"NS": ns, "UI": ui, "FD": fd, "FDL": fdl, "LOG": logs, "CS": cs, "SPL": spl, "SPD": spd}[A.scenario]()
    save("done")
except Exception as e:
    import traceback
    log(f"ERROR {traceback.format_exc()}")
    save(f"error: {e!r}")
finally:
    adbx(["logcat", "-d", "-v", "threadtime", "-b", "all"], 180, os.path.join(OUT, "logcat-end.txt"))
    for k in ("data_app_crash", "data_app_anr"):
        open(os.path.join(OUT, "crash", f"dropbox-all-{k}.txt"), "w").write(adb(f"dumpsys dropbox --print {k} 2>/dev/null | tail -c 200000", 120) + "\n")
    adb("wm size reset")

#!/usr/bin/env python3
"""shizuku: Athena in Shizuku mode on one rooted google_apis emulator.

usage: shizuku.py --apk athena.apk --shizuku-apk shizuku.apk --probe-dir DIR --build TAG --scenario S --out DIR

Shizuku (the official manager app) is started over adb as the shell uid, the way users start it (wireless debugging or
a PC). Athena's Shizuku mode is chosen in its own UI (shield -> "Use Shizuku (Limited)" -> Shizuku's permission
dialog). Each probe app (INTERNET permission only, no code) gets its traffic from netprobe run as its uid with su:
  pa no rule (control), pw Wi-Fi blocked only, pc mobile blocked only, pb both blocked (these three rows written into
  Athena's database before Shizuku mode is turned on), pu blocked in Athena's UI while Shizuku mode runs (v2 = update),
  pn installed while Shizuku mode runs.
After every step: `cmd connectivity get-chain3-enabled`, `get-package-networking-enabled` per probe, dumpsys
connectivity trafficcontroller / netpolicy, Shizuku server and Athena processes/services, Athena's shield (debug log
line "[Fw] Status", screenshot colour of the shield when the UI is up), probe traffic on the current network.

Scenarios
  basic   pre-saved rules at start, Wi-Fi and mobile, UI block, logs table, new app, update of a blocked app, stop (and
          60 s later), start again, switch to VPN mode, back to Shizuku mode
  bg      UI block, HOME, sampled every minute for --bg-minutes, then a background kill (am kill), then force-stop
  reboot  UI block, reboot: Athena without Shizuku, then Shizuku started again (re-applied?), then the shield
  killsz  UI block, Shizuku server killed, Athena's reaction, Shizuku started again, a new UI block
  bug1    code-audit #1 (start never applies the stored rules) with 20 extra probe apps m01..m20 and px/py:
          S1 rules saved before the first start (DB) and a UI block while OFF, then start; S2 UI blocks of m01..m20
          while ON; S3 stop + start --cycles times (kernel bits lost per cycle, the lost ones put back with the same
          shell command between cycles); S4 user service killed, a UI block while it is dead, Shizuku restarted,
          stop + start; S5 reboot, Shizuku started, shield on. Each step: DB rows, OEM_DENY_3 uids in the kernel,
          parallel traffic probes, chain3, shield (INFO["b1"])
"""
import argparse, glob, json, os, re, sqlite3, subprocess, sys, time

ACT = "com.kin.athena.presentation.MainActivity"
SZ = "moe.shizuku.privileged.api"
SERVER = "203.0.113.1"; PORT = 8080
D = "/data/local/tmp/sz"
PROBES = {"pa": "ProbeA", "pw": "ProbeW", "pc": "ProbeC", "pb": "ProbeB", "pu": "ProbeU", "pn": "ProbeN"}
PRE_RULES = {"pw": (0, 1), "pc": (1, 0), "pb": (0, 0)}  # (internet_access = Wi-Fi, cellular_access)
MASS = [f"m{i:02d}" for i in range(1, 21)]  # bug1: blocked in the UI while ON
EXTRA = MASS + ["px", "py"]  # px: UI block while the user service is dead; py: spare

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--shizuku-apk", required=True)
ap.add_argument("--probe-dir", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--scenario", required=True)
ap.add_argument("--bg-minutes", type=int, default=10)
ap.add_argument("--cycles", type=int, default=3)
ap.add_argument("--out", required=True)
A = ap.parse_args()
if A.scenario.startswith("bug1"):
    PROBES.update({m: "ProbeM" + m[1:] for m in MASS})
    PROBES.update({"px": "ProbeX", "py": "ProbeY"})

OUT = os.path.abspath(A.out)
for d in ("ui", "db", "dump", "shot"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": A.scenario, "api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "steps": [], "checks": []}
PKG = UID = None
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
    return adb(f"su 0 sh -c '{cmd}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


def check(step, name, ok, detail, expect=""):
    """ok = the behaviour a user expects from a firewall; expect = what that is, in words"""
    INFO["checks"].append({"step": step, "name": name, "ok": bool(ok), "expect": expect, "detail": detail})
    log(f"CHECK {step} {name} {'OK' if ok else 'BUG'}: {detail}")
    save("running")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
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
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2} focus={focus()[-90:]}")


def shot(tag):
    p = os.path.join(OUT, "shot", f"{len(INFO['steps']):02d}-{tag}.png")
    adbx(["exec-out", "screencap", "-p"], 30, p)
    return p


def logcat_lines(pat):
    return [l for l in adb(f"logcat -d -v time -s Athena:* | grep -E '{pat}'", 60).splitlines() if l.strip()]


def fw_status_log():
    """debug builds only: last '[Fw] Status A -> B' line"""
    l = logcat_lines(r"\[Fw\] Status")
    return l[-1].split("[Fw] Status", 1)[1].strip()[:80] if l else None


# ---------------- Athena UI ----------------
def open_athena():
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(3)


def shield_node(nodes):
    W, H = screen()
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def shield_colour(tag):
    """Opens Athena, screenshots it, returns (classification, rgb, png). red = OFFLINE (error colour)"""
    open_athena()
    nodes = uidump("shield-" + tag)
    n = shield_node(nodes)
    p = shot("shield-" + tag)
    if not n:
        return "no-shield", None, p
    try:
        from PIL import Image
        im = Image.open(p).convert("RGB")
        x1, y1, x2, y2 = n["b"]
        bg = im.getpixel((x1 + 2, y1 + 2))
        px = [im.getpixel((x, y)) for x in range(x1, x2, 2) for y in range(y1, y2, 2)]
        px = [q for q in px if sum(abs(q[i] - bg[i]) for i in range(3)) > 60]
        if not px:
            return "flat", bg, p
        # the most saturated pixels are the icon
        px.sort(key=lambda q: max(q) - min(q), reverse=True)
        top = px[:max(5, len(px) // 5)]
        rgb = tuple(sum(q[i] for q in top) // len(top) for i in range(3))
        r, g, b = rgb
        cls = "red" if r > g + 50 and r > b + 30 else ("grey" if max(rgb) - min(rgb) < 25 else "colour")
        return cls, rgb, p
    except Exception as e:
        return f"pil-error {e}", None, p


def handle_common(nodes, f):
    """System dialogs on the way: Shizuku permission, runtime permissions, battery, ANR. True if one was tapped."""
    anr, _ = find(nodes, ["Wait"])
    if anr and any("isn't responding" in (n.get("text") or "") for n in nodes):
        tapn(anr, "ANR Wait"); INFO.setdefault("anr_dialogs", 0); INFO["anr_dialogs"] += 1; return True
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


def sz_online():
    """Athena's Shizuku firewall looks started: debug status line, or its user service process + chain on"""
    st = fw_status_log()
    if st is not None:
        return bool(re.search(r"-> ONLINE\b", st)), f"log:{st}"
    us = userservice_up()
    ch = chain()
    return us and chain_on(ch), f"userservice={us} chain={ch}"


def userservice_up():
    return adb(f"ps -A -o NAME 2>/dev/null | grep -c '{PKG}:firewall_service'").strip() not in ("", "0")


def chain_on(ch):
    return "nknown" not in ch and bool(re.search(r"chain:enabled|enabled:true|\btrue\b|: *enabled", ch, re.I))


def start_mode(mode, why):
    """Turn the firewall on through the shield. mode = 'shizuku' or 'vpn' (choice in the permission sheet)."""
    log(f"START {mode} ({why})")
    open_athena()
    time.sleep(3)  # Shizuku's binder reaches Athena's provider shortly after the process starts
    taps = 0; picked = False; tried_at = None
    for i in range(40):
        f = focus()
        if mode == "shizuku":
            on, how = sz_online()
        else:
            on, how = vpn_up(), "vpn"
        nodes = uidump(f"start-{mode}")
        # Shizuku mode: once a start was tried and Athena's user service runs, the status will not change by itself
        if mode == "shizuku" and not on and tried_at is not None and i - tried_at >= 3 and userservice_up() \
                and PKG in f and not any(n.get("package") == SZ for n in nodes):
            log(f"START {mode}: tried, user service up, firewall not on ({how}): giving up after {i} rounds")
            shot("start-not-on")
            return False
        if on and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery|" + SZ, f) \
                and not any(n.get("package") == SZ for n in nodes):
            log(f"START {mode} done after {i} rounds ({how}) focus={f[-80:]}")
            return True
        log(f"UI {i} on={on} {how} focus={f[-80:]} texts={texts(nodes)[:20]}")
        if handle_common(nodes, f):
            time.sleep(2.5); continue
        if PKG in f:
            if mode == "shizuku":
                n, t = find(nodes, ["Use Shizuku"], contains=True)
            else:
                n, t = find(nodes, ["Use VPN"], contains=True)
            if n:
                tapn(n, "sheet " + t); picked = True; tried_at = i; time.sleep(3); continue
            if any("Disable Firewall" in (n.get("text") or "") for n in nodes):
                n, t = find(nodes, ["Cancel"])
                if n:
                    tapn(n, "keep on: Cancel"); time.sleep(2); continue
            n, t = find(nodes, ["Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Agree",
                                "Got it", "OK", "Done", "Skip"])
            if n:
                tapn(n, "athena " + t); time.sleep(2); continue
            if not on and (taps < 3 or i % 6 == 5):
                s = shield_node(nodes)
                if s:
                    taps += 1; tapn(s, f"shield #{taps}"); tried_at = i if tried_at is None else tried_at; time.sleep(4); continue
            time.sleep(3)
        else:
            if not on:
                open_athena()
            time.sleep(2)
    on, how = sz_online() if mode == "shizuku" else (vpn_up(), "vpn")
    log(f"START {mode} gave up: on={on} {how} picked={picked}")
    return on


def stop_fw(why):
    log(f"STOP ({why})")
    open_athena()
    for i in range(8):
        nodes = uidump("stop")
        f = focus()
        if handle_common(nodes, f):
            time.sleep(2); continue
        if any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Confirm", "Disable", "OK", "Yes"])
            if n:
                tapn(n, "disable: " + t); time.sleep(3); return True
        s = shield_node(nodes)
        if s and i == 0:
            tapn(s, "shield (stop)"); time.sleep(2.5); continue
        time.sleep(2)
    return False


def search_set(text, nodes=None):
    """Athena's home search field: clear it (it keeps the last query), then type text (empty = just clear)"""
    nodes = nodes or uidump("search")
    s = [n for n in nodes if n.get("class", "").endswith("EditText")]
    if not s:
        return False
    tapn(s[0], f"search field ('{text}')"); time.sleep(0.8)
    adb("input keyevent KEYCODE_MOVE_END " + " ".join(["KEYCODE_DEL"] * 40)); time.sleep(0.5)
    if text:
        adb(f"input text {text}")
    time.sleep(1.5)
    return True


def row_toggle(pkg, why):
    """Shizuku mode shows one network icon per app row on the home list: tap it."""
    label = PROBES[pkg]
    open_athena()
    W, H = screen()
    for attempt in range(4):
        nodes = uidump("row-" + pkg)
        lab = [n for n in nodes if (n.get("text") or "").strip() == label]
        if not lab:
            # search for it
            if attempt < 2 and search_set(label, nodes):
                continue
            adb(f"input swipe {W // 2} {int(H * 0.8)} {W // 2} {int(H * 0.35)} 300"); time.sleep(1.5)
            continue
        l = lab[0]; cy = (l["b"][1] + l["b"][3]) // 2
        c = [n for n in nodes if n.get("clickable") == "true" and n["b"][0] > W * 0.6 and n["b"][1] - 20 <= cy <= n["b"][3] + 20
             and (n["b"][2] - n["b"][0]) < W * 0.3]
        c.sort(key=lambda n: -n["b"][0])
        if c:
            tapn(c[0], f"row icon {label} ({why}) {c[0].get('bounds')}")
        else:
            x = W - int(36 * 2.625); adb(f"input tap {x} {cy}"); log(f"TAP row icon {label} by position {x},{cy} ({why})")
        time.sleep(3)
        uidump("row-after-" + pkg); shot("row-" + pkg)
        return True
    log(f"ROW {label} not found")
    return False


def vpn_nets():
    """VPN networks in dumpsys connectivity (any app): Shizuku mode should hold no VPN slot"""
    o = adb("dumpsys connectivity 2>/dev/null | grep -E '^  NetworkAgentInfo' | grep VPN", 30)
    return [re.sub(r".*(network\{\d+\}).*?(OwnerUid: \d+)?.*", r"\1 \2", l)[:60] for l in o.splitlines() if l.strip()]


def vpn_up():
    o = adb("dumpsys connectivity 2>/dev/null | grep -E 'NetworkAgentInfo.*VPN' | head -3", 30)
    return bool(o.strip()) and UID is not None and (UID in o or "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun"))


# ---------------- Shizuku ----------------
def sz_alive():
    o = adb("ps -A -o PID,USER,NAME 2>/dev/null | grep -i shizuku")
    return [l.strip() for l in o.splitlines() if "shizuku_server" in l or "moe.shizuku" in l], o


def sz_server_pid():
    for l in adb("ps -A -o PID,USER,NAME 2>/dev/null").splitlines():
        if "shizuku_server" in l:
            return l.split()[0]
    return None


def sz_start(why):
    comp = adb(f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {SZ} | tail -1")
    adb(f"am start -W -n {comp}", 60); time.sleep(5)
    nodes = uidump("shizuku-app")
    log(f"Shizuku app texts: {texts(nodes)[:15]}")
    adb("input keyevent KEYCODE_HOME")
    sh = f"/storage/emulated/0/Android/data/{SZ}/start.sh"
    o = ""; how = "already running" if sz_server_pid() else "none"
    if "yes" in adb(f"test -f {sh} && echo yes"):
        o = adb(f"sh {sh}", 120)
        how = "start.sh"
    if not sz_server_pid():
        lib = re.search(r"legacyNativeLibraryDir=(\S+)", adb(f"dumpsys package {SZ} | grep -m1 legacyNativeLibraryDir"))
        abi = adb("getprop ro.product.cpu.abi")
        p = f"{lib.group(1)}/{abi}/libshizuku.so" if lib else ""
        o += "\n--- libshizuku.so ---\n" + adb(p, 120)
        how = "libshizuku.so"
    time.sleep(3)
    pid = sz_server_pid()
    log(f"SHIZUKU start ({why}) via {how}: pid={pid} out={o[-400:]}")
    INFO.setdefault("shizuku_starts", []).append({"why": why, "how": how, "pid": pid, "out": o[-600:]})
    return pid


# ---------------- state ----------------
def chain():
    o = adb("cmd connectivity get-chain3-enabled 2>&1", 30)
    return o.splitlines()[-1][:120] if o else "(empty)"


def pkg_net(pkg):
    o = adb(f"cmd connectivity get-package-networking-enabled {pkg} 2>&1", 30)
    return o.splitlines()[-1][:120] if o else "(empty)"


def net_blocked_by_chain(s):
    return bool(re.search(r"disabled|false|denied|prevented", s, re.I)) and "nknown" not in s


def probe(pkg):
    uid = UIDS.get(pkg)
    if not uid:
        return None, "no uid"
    o = adb(f"su {uid} {D}/netprobe tcp {SERVER} {PORT}", 30)
    return o.rstrip().endswith("PASS"), o


def network():
    o = adb(f"ip route get {SERVER} uid 2000 2>&1 | head -1")
    m = re.search(r"dev (\S+)", o)
    return m.group(1) if m else o[:60]


def set_wifi(on):
    adb(f"svc wifi {'enable' if on else 'disable'}")
    for i in range(30):
        time.sleep(2)
        n = network()
        if (n.startswith("wlan") if on else (not n.startswith("wlan") and n != "")) and probe_shell()[0]:
            log(f"wifi {'on' if on else 'off'}: dev {n} after {2 * (i + 1)} s"); return n
    log(f"wifi {'on' if on else 'off'}: not settled, dev {network()}")
    return network()


def probe_shell():
    o = adb(f"{D}/netprobe tcp {SERVER} {PORT}", 30)
    return o.rstrip().endswith("PASS"), o


def athena_proc():
    o = adb(f"ps -A -o PID,NAME 2>/dev/null | grep {PKG}")
    return {l.split()[1]: l.split()[0] for l in o.splitlines() if len(l.split()) >= 2}


def athena_services():
    o = adb(f"dumpsys activity services {PKG} 2>/dev/null", 30)
    sv = re.findall(r"ServiceRecord\{[^}]*?/(\S+?)\}", o)
    fg = re.findall(r"isForeground=(\w+)", o)
    return {"services": sorted(set(s.split(".")[-1] for s in sv)), "foreground": fg[:4]}


def dumps(tag):
    i = len(INFO["steps"])
    for name, cmd in (("trafficcontroller", "dumpsys connectivity trafficcontroller"), ("netpolicy", "dumpsys netpolicy"),
                      ("services", f"dumpsys activity services {PKG}"), ("procs", "ps -A -o PID,USER,NAME")):
        open(os.path.join(OUT, "dump", f"{i:02d}-{tag}-{name}.txt"), "w").write(adb(cmd, 60) + "\n")
    tc = open(os.path.join(OUT, "dump", f"{i:02d}-{tag}-trafficcontroller.txt")).read()
    rel = {}
    for p, u in UIDS.items():
        ls = [l.strip() for l in tc.splitlines() if re.search(rf"\b{u}\b", l)]
        rel[p] = ls[:3]
    oem = [l.strip() for l in tc.splitlines() if re.search(r"oem_deny_3|OEM_DENY_3|sConfigurationMap|configuration", l, re.I)][:6]
    return rel, oem


def state(tag, net_label=None, expect=None, ui=False):
    """Snapshot after a step. expect: {probe: True(blocked)/False(allowed)} -> checks"""
    s = {"tag": tag, "t": round(time.time() - T0, 1), "net": net_label or network(), "chain3": chain(),
         "pkgnet": {p: pkg_net(f"org.athenafarm.{p}") for p in UIDS}, "shizuku_pid": sz_server_pid(), "athena": athena_proc(),
         "svc": athena_services(), "fwlog": fw_status_log(), "vpn": vpn_nets(),
         "userservice": adb(f"ps -A -o PID,USER,NAME 2>/dev/null | grep firewall_service").strip()[:120]}
    s["probe"] = {}
    for p in UIDS:
        ok, o = probe(p)
        s["probe"][p] = "PASS" if ok else ("FAIL " + o.split(": ", 1)[-1][:70] if ok is not None else o)
    s["shell"] = "PASS" if probe_shell()[0] else "FAIL"
    s["uidmap"], s["oem"] = dumps(tag)
    if ui:
        cls, rgb, p = shield_colour(tag)
        s["shield"] = {"class": cls, "rgb": rgb, "png": os.path.basename(p)}
        adb("input keyevent KEYCODE_HOME")
    INFO["steps"].append(s)
    log(f"STATE {tag}: net={s['net']} chain3={s['chain3']} sz={s['shizuku_pid']} athena={s['athena']} svc={s['svc']} "
        f"fw={s['fwlog']} vpn={s['vpn']} us={s['userservice']} shield={s.get('shield')}")
    for p in UIDS:
        log(f"   {p}: traffic={s['probe'][p]} | pkgnet={s['pkgnet'][p]} | map={s['uidmap'].get(p)}")
    if expect:
        for p, blk in expect.items():
            if p not in UIDS:
                continue
            got_blk = s["probe"][p] != "PASS"
            check(tag, f"{p} {'blocked' if blk else 'allowed'} on {s['net']}", got_blk == blk,
                  f"traffic {s['probe'][p]}; chain3 {s['chain3']}; pkgnet {s['pkgnet'][p]}",
                  expect=f"{p} {'blocked' if blk else 'allowed'}")
    save("running")
    return s


# ---------------- Athena database ----------------
def db_dir():
    return f"/data/data/{PKG}/databases"


def db_pull(tag):
    root(f"rm -rf {D}/db; mkdir -p {D}/db; for f in packages packages-wal packages-shm; do "
         f"[ -f {db_dir()}/$f ] && cp {db_dir()}/$f {D}/db/; done; chmod 777 {D}/db; chmod 666 {D}/db/*")
    local = os.path.join(OUT, "db", tag); os.makedirs(local, exist_ok=True)
    for f in ("packages", "packages-wal", "packages-shm"):
        adbx(["pull", f"{D}/db/{f}", os.path.join(local, f)], 60)
    return os.path.join(local, "packages")


def db_rows(tag):
    p = db_pull(tag)
    out = {"rows": {}, "logs": {}}
    try:
        c = sqlite3.connect(p)
        for pk in PROBES:
            r = c.execute("SELECT uid, internet_access, cellular_access FROM applications WHERE package_id=?",
                          (f"org.athenafarm.{pk}",)).fetchone()
            out["rows"][pk] = r
        try:
            for uid, st, n in c.execute("SELECT uid, packet_status, count(*) FROM logs GROUP BY uid, packet_status"):
                inv = {v: k for k, v in UIDS.items()}
                out["logs"][f"{inv.get(str(uid), uid)}:{st}"] = n
        except sqlite3.Error as e:
            out["logs"]["error"] = str(e)
        c.close()
    except sqlite3.Error as e:
        out["error"] = str(e)
    log(f"DB {tag}: {out}")
    return out


def db_write_rules(rules):
    adb(f"am force-stop {PKG}"); time.sleep(2)
    p = db_pull("pre-write")
    c = sqlite3.connect(p)
    now = int(time.time() * 1000)
    for pk, (wifi, cell) in rules.items():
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


# ---------------- DataStore (Preferences protobuf), for the mode switch ----------------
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
    root(f"cp {ds_path()} {D}/sp.cur && chmod 666 {D}/sp.cur")
    lp = os.path.join(OUT, "sp.cur")
    adbx(["pull", f"{D}/sp.cur", lp], 30)
    return open(lp, "rb").read() if os.path.exists(lp) else b""


def ds_decode(b):
    try:
        r = {}
        for k, v in pb_entries(b):
            if v and v[0] == 0x08:
                r[k] = bool(v[1])
            elif v and v[0] == 0x2a:
                r[k] = v[2:].decode(errors="replace")
            else:
                r[k] = (v or b"").hex()[:20]
        return r
    except Exception as e:
        return {"_error": str(e)}


def ds_set(changes):
    """changes: key -> bool or None (remove). Athena must be stopped."""
    adb(f"am force-stop {PKG}"); time.sleep(1)
    b = ds_read()
    ent = [(k, v) for k, v in pb_entries(b) if k not in changes]
    for k, v in changes.items():
        if v is not None:
            ent.append((k, b"\x08" + (b"\x01" if v else b"\x00")))
    lp = os.path.join(OUT, "sp.new"); open(lp, "wb").write(pb_build(ent))
    adbx(["push", lp, f"{D}/sp.new"], 30)
    o = root(f"am force-stop {PKG}; cat {D}/sp.new > {ds_path()} && restorecon {ds_path()}; am force-stop {PKG}")
    got = ds_decode(ds_read())
    log(f"DATASTORE set {changes}: {o[-100:]} -> {{k: got.get(k) for k in changes}} = {({k: got.get(k) for k in changes})}")
    return got


def save_logcat(tag):
    p = os.path.join(OUT, f"logcat-{tag}.txt")
    adbx(["logcat", "-d", "-v", "time", "-b", "all"], 180, p)
    keep = []
    try:
        for l in open(p, errors="replace"):
            if re.search(r"Athena|Shizuku|shizuku|FATAL|AndroidRuntime|ActivityManager.*(athena|Killing|Stopping service)", l):
                keep.append(l.rstrip()[:400])
    except OSError:
        pass
    open(os.path.join(OUT, f"athena-{tag}.txt"), "w").write("\n".join(keep) + "\n")
    INFO.setdefault("fatal", [])
    INFO["fatal"] += [l for l in keep if re.search(r"FATAL EXCEPTION|Fatal signal|Process: com\.kin", l)][:10]


def athena_log_lines(pat, n=15):
    return [l[-220:] for l in logcat_lines(pat)][-n:]


# ================= common setup =================
def setup():
    global PKG, UID
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                           ("fingerprint", "ro.build.fingerprint"))}
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
        adb(c)
    INFO["root"] = adb("su 0 id").startswith("uid=0")
    adb(f"mkdir -p {D} && chmod 777 {D}")
    log(f"push netprobe: {adbx(['push', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'netprobe'), f'{D}/netprobe'], 60)}")
    adb(f"chmod 755 {D}/netprobe")
    log(f"install athena: {adbx(['install', '-r', '-g', A.apk], 300)[-120:]}")
    log(f"install shizuku: {adbx(['install', '-r', A.shizuku_apk], 300)[-120:]}")
    for pk in ("pa", "pw", "pc", "pb", "pu"):
        log(f"install {pk}: {adbx(['install', '-r', os.path.join(A.probe_dir, f'{pk}-v1.apk')], 120)[-80:]}")
        UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
        adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    if A.scenario.startswith("bug1"):
        fs = [os.path.join(A.probe_dir, f"{pk}-v1.apk") for pk in EXTRA]
        o = adbx(["install-multi-package"] + fs, 600)
        log(f"install-multi-package {len(fs)}: {o[-160:]}")
        for pk, f in zip(EXTRA, fs):
            UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
            if not UIDS[pk]:
                log(f"install {pk}: {adbx(['install', '-r', f], 120)[-80:]}")
                UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
        adb("; ".join(f"dumpsys deviceidle whitelist +org.athenafarm.{pk} >/dev/null" for pk in EXTRA), 120)
    pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
    if not pk:
        save("fail: install"); sys.exit(0)
    PKG = pk[0]; UID = pkg_uid(PKG)
    INFO.update(pkg=PKG, uid=UID, uids=dict(UIDS), version=adb(f"dumpsys package {PKG} | grep -m1 versionName").strip())
    for c in (f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow",
              f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
        adb(c)
    INFO["cmd_help"] = [l.strip() for l in adb("cmd connectivity help 2>&1", 30).splitlines() if "chain" in l or "package-networking" in l][:10]
    log(f"athena {PKG} uid {UID}; probes {UIDS}; cmd connectivity: {INFO['cmd_help']}")
    # first run: Athena fills its app list
    open_athena(); time.sleep(12)
    nodes = uidump("first")
    log(f"first run texts: {texts(nodes)[:25]}")
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    if not sz_start("setup"):
        save("fail: shizuku did not start"); save_logcat("fail"); sys.exit(0)


def baseline():
    set_wifi(True)
    state("baseline-wifi", expect={p: False for p in UIDS})


def start_shizuku_mode(why):
    ok = start_mode("shizuku", why)
    INFO.setdefault("starts", []).append({"why": why, "ok": ok})
    time.sleep(8)
    log(f"Shizuku lines: {athena_log_lines('Shizuku|chain|setPackageNetworking|Fw. Status', 25)}")
    return ok


# ================= scenarios =================
def sc_basic():
    db_write_rules(PRE_RULES)
    ds = ds_decode(ds_read()); INFO["datastore_before"] = ds
    baseline()
    ok = start_shizuku_mode("pre-saved rules")
    check("start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    INFO["datastore_on"] = ds_decode(ds_read())
    # pre-saved rules: Shizuku mode cannot tell Wi-Fi from mobile; a firewall should at least block both-blocked apps,
    # Wi-Fi-blocked apps on Wi-Fi and mobile-blocked apps on mobile
    state("on-wifi", expect={"pa": False, "pw": True, "pc": False, "pb": True}, ui=True)
    set_wifi(False)
    state("on-cell", expect={"pa": False, "pw": False, "pc": True, "pb": True})
    set_wifi(True)
    db_rows("on")
    # UI block of pu
    row_toggle("pu", "block")
    time.sleep(3)
    r = db_rows("ui-block")
    state("ui-block-wifi", expect={"pu": True, "pa": False})
    set_wifi(False)
    state("ui-block-cell", expect={"pu": True, "pa": False})
    set_wifi(True)
    log(f"setPackageNetworking lines: {athena_log_lines('setPackageNetworking|updateRules|package networking', 10)}")
    # "works only after tapping the icon twice": pw was saved Wi-Fi-blocked before Shizuku mode; tap it twice
    row_toggle("pw", "tap 1 of 2"); time.sleep(2); row_toggle("pw", "tap 2 of 2"); time.sleep(3)
    db_rows("pw-double-tap")
    state("pw-double-tap", expect={"pw": True, "pa": False})
    check("vpn-slot", "no VPN network while Shizuku mode runs", not INFO["steps"][-1]["vpn"], str(INFO["steps"][-1]["vpn"]),
          expect="no VPN")
    # logging: Settings.logs is off by default; the Shizuku service logs anyway?
    time.sleep(5)
    r = db_rows("logs")
    INFO["logs_rows"] = r["logs"]; INFO["logs_setting"] = INFO["datastore_on"].get("logs")
    check("logs", "no connection log rows while the Logs setting is off", not r["logs"] or INFO["logs_setting"] is True,
          f"logs={INFO['logs_setting']} rows={r['logs']}", expect="nothing logged with logging off")
    dropped = {k: v for k, v in r["logs"].items() if k.split(":")[0] in ("pu", "pb", "pw", "pc")}
    INFO["logs_blocked_probes"] = dropped
    # new app while active
    log(f"install pn: {adbx(['install', '-r', os.path.join(A.probe_dir, 'pn-v1.apk')], 120)[-80:]}")
    UIDS["pn"] = pkg_uid("org.athenafarm.pn"); adb("dumpsys deviceidle whitelist +org.athenafarm.pn")
    time.sleep(8)
    uidump("after-pn-install")
    state("new-app", expect={"pn": False, "pu": True})
    # update of the UI-blocked app
    log(f"update pu v2: {adbx(['install', '-r', os.path.join(A.probe_dir, 'pu-v2.apk')], 120)[-80:]}")
    time.sleep(8)
    state("update-pu", expect={"pu": True, "pa": False})
    # stop: every app should get its network back
    stop_fw("user stop")
    time.sleep(2)
    state("stop+2s", expect={p: False for p in UIDS}, ui=True)
    time.sleep(60)
    state("stop+60s", expect={p: False for p in UIDS})
    log(f"stop lines: {athena_log_lines('disable|unblock|Unblock|chain|stopService|Status', 20)}")
    # start again: rules back?
    ok = start_shizuku_mode("restart")
    check("restart", "Shizuku mode on again", ok, f"{sz_online()}", expect="firewall on")
    state("restart", expect={"pu": True, "pb": True, "pa": False}, ui=True)
    # switch to VPN mode (Athena stopped, mode in DataStore as the Behavior screen writes it)
    stop_fw("before VPN mode")
    time.sleep(20)
    state("stopped-before-vpn")
    ds_set({"useShizukuMode": None, "useRootMode": None})
    adb(f"appops set {PKG} ACTIVATE_VPN allow")
    ok = start_mode("vpn", "switch to VPN")
    check("vpn", "VPN mode on", ok, "", expect="firewall on")
    time.sleep(6)
    db_rows("vpn-mode")
    state("vpn-mode", expect={"pa": False, "pu": True, "pb": True, "pw": True, "pc": False}, ui=True)
    stop_fw("leave VPN mode"); time.sleep(5)
    ds_set({"useShizukuMode": True, "useRootMode": None})
    ok = start_shizuku_mode("back to Shizuku")
    check("back", "Shizuku mode on after VPN mode", ok, f"{sz_online()}", expect="firewall on")
    state("back-shizuku", expect={"pa": False, "pu": True, "pb": True}, ui=True)


def ui_block_setup():
    baseline()
    ok = start_shizuku_mode("scenario start")
    check("start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    row_toggle("pu", "block")
    time.sleep(3)
    db_rows("ui-block")
    return state("ui-block", expect={"pu": True, "pa": False}, ui=True)


def sc_bg():
    ui_block_setup()
    adb("input keyevent KEYCODE_HOME")
    for m in range(A.bg_minutes):
        time.sleep(60)
        s = state(f"bg-{m + 1}min", expect={"pu": True, "pa": False})
        log(f"bg {m + 1} min: oom/proc {adb(f'dumpsys activity processes {PKG} | grep -m3 -E \"procState|oom|lastPss\"')[:200]}")
    save_logcat("bg")
    # background kill as the low-memory killer would do it
    log(f"am kill: {adb(f'am kill {PKG}')}")
    time.sleep(5)
    if athena_proc():
        log(f"still alive, kill -9: {root('kill -9 ' + ' '.join(athena_proc().values()))}")
    time.sleep(60)
    state("after-bg-kill", expect={"pu": True, "pa": False}, ui=True)
    # block another app now: does the new rule reach Shizuku?
    row_toggle("pb", "block after kill")
    time.sleep(3)
    db_rows("after-kill-block")
    state("block-after-kill", expect={"pb": True, "pu": True})
    log(f"rule lines: {athena_log_lines('updateFirewallRules|updateRules|setPackageNetworking|Cannot update', 10)}")
    # force-stop
    adb(f"am force-stop {PKG}"); time.sleep(10)
    state("force-stop", expect={"pu": True, "pb": True, "pa": False})
    state("force-stop-ui", expect={"pu": True, "pb": True}, ui=True)


def sc_rebootv():
    """VPN mode used first (consent granted), then Shizuku mode: which firewall comes back after a reboot?"""
    baseline()
    adb(f"appops set {PKG} ACTIVATE_VPN allow")
    ok = start_mode("vpn", "VPN mode first")
    check("vpn-first", "VPN mode on", ok, "", expect="firewall on")
    state("vpn-first")
    stop_fw("leave VPN mode"); time.sleep(5)
    ds_set({"useShizukuMode": True, "useRootMode": None})
    ok = start_shizuku_mode("Shizuku after VPN")
    check("start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    row_toggle("pu", "block"); time.sleep(3)
    state("ui-block", expect={"pu": True, "pa": False}, ui=True)
    sc_reboot(setup=False)


def sc_reboot(setup=True):
    if setup:
        ui_block_setup()
    INFO["datastore_on"] = ds_decode(ds_read())
    save_logcat("pre-reboot")
    log(f"reboot: {adbx(['reboot'], 60)}")
    time.sleep(20)
    adbx(["wait-for-device"], 300)
    for i in range(90):
        if adb("getprop sys.boot_completed") == "1":
            break
        time.sleep(4)
    time.sleep(25)
    for c in ("input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "svc power stayon true"):
        adb(c)
    for pk in UIDS:
        adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    adb(f"mkdir -p {D}")
    log(f"boot lines: {athena_log_lines('Boot|Shizuku|Fw', 20)}")
    time.sleep(60)  # WorkManager boot start on 15+
    log(f"boot lines: {athena_log_lines('Boot|Shizuku|Fw|Vpn|VPN', 25)}")
    state("after-reboot", expect={"pu": True, "pa": False})
    check("after-reboot", "no VPN started in Shizuku mode", not INFO["steps"][-1]["vpn"], str(INFO["steps"][-1]["vpn"]), expect="no VPN")
    state("after-reboot-ui", expect={"pu": True, "pa": False}, ui=True)
    sz_start("after reboot")
    time.sleep(30)
    state("shizuku-again", expect={"pu": True, "pa": False}, ui=True)
    log(f"lines: {athena_log_lines('Shizuku|Fw|chain', 20)}")
    # the user turns the shield on (if it is off)
    on, how = sz_online()
    if not on:
        start_shizuku_mode("after reboot")
    state("shield-on-after-reboot", expect={"pu": True, "pa": False}, ui=True)


def sc_killsz():
    ui_block_setup()
    pid = sz_server_pid()
    log(f"kill shizuku_server {pid}: {adb(f'kill {pid}')}")
    time.sleep(5)
    if sz_server_pid():
        log(f"kill -9: {root('kill -9 ' + str(sz_server_pid()))}")
    time.sleep(20)
    state("shizuku-killed", expect={"pu": True, "pa": False}, ui=True)
    log(f"lines: {athena_log_lines('Shizuku|disconnected|Fw', 20)}")
    row_toggle("pb", "block while Shizuku dead")
    time.sleep(3)
    state("block-shizuku-dead", expect={"pb": True, "pu": True})
    sz_start("after kill")
    time.sleep(30)
    state("shizuku-restarted", expect={"pu": True, "pb": True, "pa": False}, ui=True)
    row_toggle("pc", "block after Shizuku restart")
    time.sleep(3)
    state("block-after-restart", expect={"pc": True, "pu": True, "pa": False})


# ================= bug1: stored rules vs what the kernel enforces =================
def deny_uids(tag):
    tc = adb("dumpsys connectivity trafficcontroller", 60)
    open(os.path.join(OUT, "dump", f"b1-{len(INFO.get('b1', [])):02d}-{tag}-trafficcontroller.txt"), "w").write(tc + "\n")
    return {m.group(1) for m in re.finditer(r"^\s*(\d+) [^\n]*OEM_DENY_3_MATCH", tc, re.M)}


def probe_all(names):
    """TCP probe from every probe app's uid at once (5 s connect timeout each, run in parallel)"""
    names = [p for p in names if UIDS.get(p)]
    cmd = " ".join(f"(su {UIDS[p]} {D}/netprobe tcp {SERVER} {PORT} 2>&1 | sed 's/^/{p} /') &" for p in names) + " wait"
    o = adb(cmd, 90)
    res = {}
    for l in o.splitlines():
        p, _, rest = l.strip().partition(" ")
        if p in names and p not in res:
            res[p] = "PASS" if rest.rstrip().endswith("PASS") else "FAIL " + rest.split(": ", 1)[-1][:60]
    for p in names:
        res.setdefault(p, "NO OUTPUT")
    return res


def db_access(tag):
    p = db_pull("b1-" + tag)
    out = {}
    try:
        c = sqlite3.connect(p)
        for pk in PROBES:
            out[pk] = c.execute("SELECT internet_access, cellular_access FROM applications WHERE package_id=?",
                                (f"org.athenafarm.{pk}",)).fetchone()
        c.close()
    except sqlite3.Error as e:
        out["_error"] = str(e)
    return out


def db_blocked(row):
    """Shizuku mode allows an app only when Wi-Fi and mobile are both allowed (ShizukuConnectionService.kt:453)"""
    return bool(row) and not (row[0] and row[1])


def kstate(tag, ui=False, db=True):
    """DB rule vs kernel OEM_DENY_3 bit vs real traffic, for every probe app"""
    t = round(time.time() - T0, 1)
    ch = chain()
    deny = deny_uids(tag)
    tr = probe_all(list(PROBES))
    shell_ok = probe_shell()[0]
    dbr = db_access(tag) if db else (INFO["b1"][-1]["db"] if INFO.get("b1") else {})
    per = {}
    for p in PROBES:
        if not UIDS.get(p):
            continue
        per[p] = {"db_blocked": db_blocked(dbr.get(p)), "kernel_deny": UIDS[p] in deny, "traffic_blocked": tr[p] != "PASS"}
    dbb = sorted(p for p, v in per.items() if v["db_blocked"])
    rec = {"tag": tag, "t": t, "chain3": ch, "chain_on": chain_on(ch), "fw": fw_status_log(), "userservice": userservice_up(),
           "shizuku_pid": sz_server_pid(), "athena": athena_proc(), "vpn": vpn_nets(), "shell": "PASS" if shell_ok else "FAIL",
           "deny_uids_total": len(deny), "db": {k: v for k, v in dbr.items()}, "per": per, "traffic": tr,
           "db_blocked": dbb,
           "kernel_deny_of_db_blocked": sorted(p for p in dbb if per[p]["kernel_deny"]),
           "enforced_of_db_blocked": sorted(p for p in dbb if per[p]["traffic_blocked"]),
           "blocked_not_in_db": sorted(p for p, v in per.items() if not v["db_blocked"] and v["traffic_blocked"]),
           "kernel_deny_not_in_db": sorted(p for p, v in per.items() if not v["db_blocked"] and v["kernel_deny"])}
    if ui:
        cls, rgb, png = shield_colour("b1-" + tag)
        rec["shield"] = {"class": cls, "rgb": rgb, "png": os.path.basename(png)}
        adb("input keyevent KEYCODE_HOME")
    INFO.setdefault("b1", []).append(rec)
    m = [p for p in MASS if p in per]
    log(f"B1 {tag}: chain3={ch} fw={rec['fw']} us={rec['userservice']} sz={rec['shizuku_pid']} shell={rec['shell']} "
        f"shield={rec.get('shield', {}).get('class')} deny_total={len(deny)} | DB-blocked {len(dbb)}: kernel {len(rec['kernel_deny_of_db_blocked'])}, "
        f"traffic-blocked {len(rec['enforced_of_db_blocked'])} | mass DB {sum(per[p]['db_blocked'] for p in m)}/{len(m)} "
        f"kernel {sum(per[p]['kernel_deny'] for p in m)} traffic {sum(per[p]['traffic_blocked'] for p in m)} | "
        f"extra blocked {rec['blocked_not_in_db']} kernel-not-db {rec['kernel_deny_not_in_db']}")
    for p in [x for x in PROBES if x not in MASS and x in per]:
        log(f"   {p}: db={dbr.get(p)} kernel={'deny' if per[p]['kernel_deny'] else '-'} traffic={tr[p]}")
    save("running")
    return rec


def mass_toggle(pks, why):
    """Tap the network icon of each listed probe on Athena's home list, found through the search field, one at a time."""
    done = []
    open_athena()
    W, H = screen()
    for p in pks:
        label = PROBES[p]
        for attempt in range(3):
            f = focus()
            if PKG not in f:
                nodes = uidump("mass-other")
                if not handle_common(nodes, f):
                    open_athena()
                continue
            nodes = uidump("mass")
            if not search_set(label, nodes):
                continue
            nodes = uidump("mass-" + p)
            lab = [n for n in nodes if (n.get("text") or "").strip() == label and n.get("class", "").endswith("TextView")]
            if not lab:
                continue
            cy = (lab[0]["b"][1] + lab[0]["b"][3]) // 2
            c = [x for x in nodes if x.get("clickable") == "true" and x["b"][0] > W * 0.6 and x["b"][1] - 20 <= cy <= x["b"][3] + 20
                 and (x["b"][2] - x["b"][0]) < W * 0.3]
            if c:
                tapn(sorted(c, key=lambda x: -x["b"][0])[0], f"mass icon {label} ({why})"); done.append(p); time.sleep(1.5)
                break
    search_set("")
    adb("input keyevent KEYCODE_BACK")
    shot("mass-" + why.replace(" ", "_"))
    log(f"MASS toggled {len(done)}/{len(pks)} ({why}): {done}")
    return done


def unblock_loop_lines():
    """debug builds: what the stop's 'unblock every package' loop got through before the user service died"""
    ls = adb(f"logcat -d -v time -s Athena:* | grep -E 'set-package-networking-enabled true|Found [0-9]+ packages|destroy\\(\\) called|"
             f"Finished unblocking|cannot disable chain|disableFirewallChain|stopService called|Unblocked|Failed to unblock'", 90).splitlines()
    called = [l for l in ls if "executeCommand(cmd connectivity set-package-networking-enabled true" in l]
    pk = [re.sub(r".*enabled true (\S+?)\).*", r"\1", l) for l in called]
    return {"lines": len(ls), "unblock_cmds_started": len(called), "first": called[0][:60] if called else None,
            "last": called[-1][:60] if called else None, "last_pkg": pk[-1] if pk else None,
            "found": [l[-60:] for l in ls if "Found" in l][-1:], "destroy": [l[:40] for l in ls if "destroy() called" in l][-1:],
            "finished": [l[-80:] for l in ls if "Finished unblocking" in l][-1:],
            "no_service": [l[-80:] for l in ls if "cannot disable chain" in l][-1:],
            "probe_pkgs_reached": sorted(p for p in PROBES if f"org.athenafarm.{p}" in pk)}


def pm_order():
    pk = re.findall(r"package:(\S+)", adb("pm list packages", 60))
    INFO["pm_list"] = {"total": len(pk), "probe_index": {p: pk.index(f"org.athenafarm.{p}") for p in PROBES if f"org.athenafarm.{p}" in pk}}
    # how long one unblock command takes here (the stop loop runs one per package)
    t = time.time(); adb(f"for i in 1 2 3 4 5; do cmd connectivity set-package-networking-enabled true org.athenafarm.pa >/dev/null 2>&1; done", 60)
    INFO["pm_list"]["cmd_ms_via_adb"] = round((time.time() - t) * 1000 / 5)
    log(f"pm list: {INFO['pm_list']}")


def b1_check(rec, name, want, expect):
    """want: list of probes a firewall must block now"""
    got = [p for p in want if rec["per"].get(p, {}).get("traffic_blocked")]
    check(rec["tag"], name, len(got) == len(want), f"{len(got)}/{len(want)} blocked; kernel {sum(rec['per'][p]['kernel_deny'] for p in want if p in rec['per'])}/{len(want)}; "
          f"open: {[p for p in want if p not in got][:24]}; chain3 {rec['chain3']}", expect=expect)


def sc_bug1():
    pm_order()
    # S1: rules saved while the firewall was off (pb both, pw Wi-Fi, pc mobile), then the first start
    db_write_rules(PRE_RULES)
    set_wifi(True)
    kstate("S0-baseline")
    ok = start_shizuku_mode("S1 first start, rules saved before")
    check("S1-start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("S1-first-start", ui=True)
    b1_check(r, "rules saved before the start are enforced", ["pb", "pw", "pc"], "pb, pw, pc blocked (Shizuku mode: wifi && cell)")
    stop_fw("S1 stop"); time.sleep(20)
    kstate("S1-off")
    # S1b: UI block while the firewall is OFF, then start
    adb("logcat -c")
    row_toggle("pu", "block while OFF"); time.sleep(3)
    search_set(""); adb("input keyevent KEYCODE_BACK")
    r = kstate("S1-toggled-while-off")
    INFO["s1_off_toggle_log"] = athena_log_lines(r"apply on next start|updateRules|setPackageNetworking", 6)
    ok = start_shizuku_mode("S1 start after a block while OFF")
    check("S1b-start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("S1-start-after-off-toggle", ui=True)
    b1_check(r, "app blocked while OFF is enforced after start", ["pu"], "pu blocked")
    b1_check(r, "rules saved before the first start are enforced after a second start", ["pb", "pw", "pc"], "pb, pw, pc blocked")
    # S2: UI blocks while ON
    got = mass_toggle(MASS, "block while ON")
    d = db_access("after-mass")
    miss = [p for p in MASS if not db_blocked(d.get(p))]
    if miss:
        log(f"MASS not blocked in DB after the first pass: {miss}; second pass")
        mass_toggle(miss, "block while ON, retry")
    time.sleep(3)
    r = kstate("S2-blocked-while-on", ui=True)
    INFO["s2_db_blocked_mass"] = sum(r["per"][p]["db_blocked"] for p in MASS)
    b1_check(r, "apps blocked while ON are enforced", [p for p in MASS if r["per"][p]["db_blocked"]], "every app blocked while ON is blocked")
    # S3: stop + start cycles
    INFO["s3"] = []
    for c in range(1, A.cycles + 1):
        pre = kstate(f"S3c{c}-pre")
        pre_k = [p for p in MASS if pre["per"][p]["kernel_deny"]]
        adb("logcat -c")
        stop_fw(f"S3 cycle {c}")
        r2 = kstate(f"S3c{c}-stop+2s", db=False)
        time.sleep(30)
        r30 = kstate(f"S3c{c}-stop+30s", db=False, ui=True)
        loop = unblock_loop_lines()
        log(f"S3 cycle {c} unblock loop: {loop}")
        ok = start_shizuku_mode(f"S3 cycle {c} start")
        r = kstate(f"S3c{c}-start", ui=True)
        cyc = {"cycle": c, "start_ok": ok, "pre_kernel_mass": len(pre_k),
               "kept_kernel_mass_after_stop": [p for p in pre_k if r30["per"][p]["kernel_deny"]],
               "blocked_mass_after_start": [p for p in MASS if r["per"][p]["traffic_blocked"]],
               "chain_after_stop": r30["chain3"], "userservice_after_stop": r30["userservice"], "loop": loop,
               "db_blocked_total": len(r["db_blocked"]), "enforced_db_blocked_total": len(r["enforced_of_db_blocked"])}
        INFO["s3"].append(cyc)
        log(f"S3 cycle {c}: {len(pre_k)} mass bits before stop, {len(cyc['kept_kernel_mass_after_stop'])} kept, "
            f"{len(cyc['blocked_mass_after_start'])} blocked after start: {cyc['blocked_mass_after_start']}")
        b1_check(r, f"cycle {c}: every DB-blocked app enforced after stop+start", r["db_blocked"], "all DB-blocked apps blocked")
        # put the lost bits back (same command Athena sends) so every cycle starts from 20/20
        lost = [p for p in MASS if r["per"][p]["db_blocked"] and not r["per"][p]["kernel_deny"]]
        if lost and c < A.cycles:
            adb("; ".join(f"cmd connectivity set-package-networking-enabled false org.athenafarm.{p} >/dev/null 2>&1" for p in lost), 120)
            cyc["restored_by_harness"] = lost
            log(f"S3 cycle {c}: restored {lost}")
        save("running")
    # S4: user service killed while ON
    r = kstate("S4-pre", ui=True)
    pids = athena_proc()
    usp = [v for k, v in pids.items() if k.endswith(":firewall_service")]
    log(f"S4 kill user service {usp}: {root('kill -9 ' + ' '.join(usp)) if usp else 'not running'}")
    time.sleep(10)
    kstate("S4-userservice-killed", ui=True)
    row_toggle("px", "block while the user service is dead"); time.sleep(3)
    search_set(""); adb("input keyevent KEYCODE_BACK")
    r = kstate("S4-toggle-while-dead")
    b1_check(r, "app blocked while the user service is dead is enforced", ["px"], "px blocked (or the UI says the firewall is down)")
    pid = sz_server_pid()
    log(f"S4 kill shizuku_server {pid}: {root('kill -9 ' + str(pid)) if pid else '-'}")
    time.sleep(3)
    sz_start("S4 restart"); time.sleep(30)
    r = kstate("S4-shizuku-restarted", ui=True)
    b1_check(r, "after Shizuku restart every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    stop_fw("S4 stop"); time.sleep(20)
    r = kstate("S4-stopped", ui=True, db=False)
    check("S4-stopped", "stop turns the chain off", not r["chain_on"], r["chain3"], expect="chain disabled, nothing blocked")
    ok = start_shizuku_mode("S4 start")
    r = kstate("S4-start", ui=True)
    b1_check(r, "after stop+start every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    # S5: reboot
    save_logcat("pre-reboot")
    log(f"reboot: {adbx(['reboot'], 60)}")
    time.sleep(20)
    adbx(["wait-for-device"], 300)
    for i in range(90):
        if adb("getprop sys.boot_completed") == "1":
            break
        time.sleep(4)
    time.sleep(25)
    for c in ("input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "svc power stayon true", f"mkdir -p {D}"):
        adb(c)
    adb("; ".join(f"dumpsys deviceidle whitelist +org.athenafarm.{pk} >/dev/null" for pk in UIDS), 120)
    time.sleep(40)
    kstate("S5-after-boot", ui=True)
    sz_start("S5 after reboot"); time.sleep(30)
    r = kstate("S5-shizuku-started", ui=True)
    on, how = sz_online()
    if not on:
        ok = start_shizuku_mode("S5 shield on after reboot")
        check("S5-start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("S5-shield-on", ui=True)
    b1_check(r, "after reboot + Shizuku + shield ON every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    INFO["b1_summary"] = {x["tag"]: {"db_blocked": len(x["db_blocked"]), "kernel": len(x["kernel_deny_of_db_blocked"]),
                                     "traffic_blocked": len(x["enforced_of_db_blocked"]), "chain3": x["chain3"],
                                     "shield": x.get("shield", {}).get("class"), "fw": x["fw"]} for x in INFO["b1"]}


try:
    setup()
    {"basic": sc_basic, "bg": sc_bg, "reboot": sc_reboot, "rebootv": sc_rebootv, "killsz": sc_killsz, "bug1": sc_bug1}[A.scenario]()
    INFO["datastore_end"] = ds_decode(ds_read())
    save_logcat("end")
    save("ok")
except SystemExit:
    raise
except Exception as e:
    import traceback
    log("EXCEPTION " + traceback.format_exc())
    INFO["exception"] = traceback.format_exc()[-1500:]
    save_logcat("exception")
    save("exception")

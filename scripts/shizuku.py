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
          parallel traffic probes, chain3, shield (INFO["b1"]). Shizuku mode has one deny bit per app, so a Wi-Fi-only
          (pw) or mobile-only (pc) block must block both networks: S1 and S5 also probe on mobile data.
Reconcile scenarios (the fix for #1: one reconcile of Athena's DB into chain 9 on every trigger). Each step records
the kernel (chain 9 on/off, get-package-networking-enabled per probe, OEM_DENY_3 uids from dumpsys), Athena's UI
(screenshot, uiautomator texts, the shield colour, a status line if the build shows one, the "[Shizuku]" WARN log
lines) and real traffic from every probe uid (INFO["b1"], same record as bug1):
  softreboot    rules set, then system_server restarted twice (setprop ctl.restart zygote, then stop; start): re-applied
                once Shizuku is back, first without opening Athena, then after opening it (no shield tap)
  bulk          50 extra probes m01..m50, "Block Cellular by default" in Settings > Behavior while ON (and back off),
                then the same while OFF followed by a start, then stop
  reinstall     uninstall + reinstall of a blocked app (new uid) with Athena in the background and in the foreground,
                a new app with "block Wi-Fi by default", the freed uid released
  profile       a managed profile (or secondary user) with copies of the probes: per-user uids denied, released at stop
  sharedchain   another app (the shell) denies po on chain 9 before Athena starts: Athena's start, toggles and stop must
                keep that deny and keep the chain on while it exists
  upgrade       --upgrade-apk: rules set in Shizuku mode with the --apk build (firewall ON), then the update installed
                in place: rules enforced without any user action, then after opening Athena
  shizukudeath  shizuku_server killed while ON (then also the user service): the UI shows a degraded state, not OFF and
                not a plain ON; the harness clears the bits while Shizuku is dead; Shizuku restarted -> re-applied
  bindfail      the user service is killed as soon as it appears (bind never connects), then shizuku_server is frozen
                (SIGSTOP): a visible error within ~20 s, the shield never ON; then a normal start
  imageinfo     no Athena test: Connectivity module facts of the image (cmd verbs, binder methods, root, module version)
"""
import argparse, glob, json, os, re, sqlite3, subprocess, sys, time

ACT = "com.kin.athena.presentation.MainActivity"
SZ = "moe.shizuku.privileged.api"
SERVER = "203.0.113.1"; PORT = 8080
D = "/data/local/tmp/sz"
PROBES = {"pa": "ProbeA", "pw": "ProbeW", "pc": "ProbeC", "pb": "ProbeB", "pu": "ProbeU", "pn": "ProbeN"}
M50 = [f"m{i:02d}" for i in range(1, 51)]  # bulk
# probes installed at setup besides pa/pw/pc/pb/pu, per scenario
SC_EXTRA = {"bulk": M50, "reinstall": [], "sharedchain": ["po"], "upgrade": ["pn"], "shizukudeath": ["pn"],
            "softreboot": ["pn"], "profile": [], "bindfail": [], "pdns": [], "pdnsrm": [], "pdnspreset": [], "pdnsvpn": [], "pdnsfrozen": [], "pdnsnogrant": [], "pdnsoutage": []}
# Home status line of the reconcile fix (Athena shizuku-reconcile strings.xml home_shizuku_*), plus generic words
STATUS_RE = (r"enforced|unverified|failed|partial|applying rules|start shizuku|shizuku stopped|could not be blocked|"
             r"did not start|not responding|waiting for shizuku|stopping|allow athena in shizuku|needs android 1[3-9]|"
             r"blocks stay|changes wait|not running|error|blocked on wi-fi and mobile data|can.t confirm|can.t be blocked|"
             r"service stopped|not allowed to change|can.t block apps|did not turn on|could not apply|update shizuku|"
             r"removing blocks|remove the blocks|could not be removed|tap to retry")
STATUS_ERR = (r"failed|did not start|could not be blocked|not responding|partial|error|service stopped|not allowed to change|"
              r"can.t block apps|did not turn on|could not apply|could not be removed|needs android|update shizuku|tap to retry")
STATUS_DEG = (r"shizuku stopped|waiting for shizuku|start shizuku|blocks stay|changes wait|stopping|not running|allow athena|"
              r"applying rules|removing blocks|remove the blocks")
STATUS_OK = r"enforced|unverified|blocked on wi-fi and mobile data"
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
ap.add_argument("--upgrade-apk", default="", help="upgrade: the build installed in place over --apk")
ap.add_argument("--upgrade-from", default="", help="upgrade: tag of --apk (for the record)")
A = ap.parse_args()
if A.scenario.startswith("bug1"):
    PROBES.update({m: "ProbeM" + m[1:] for m in MASS})
    PROBES.update({"px": "ProbeX", "py": "ProbeY"})
for _p in SC_EXTRA.get(A.scenario, []):
    PROBES.setdefault(_p, {"pn": "ProbeN", "po": "ProbeO"}.get(_p, "ProbeM" + _p[1:]))

OUT = os.path.abspath(A.out)
for d in ("ui", "db", "dump", "shot"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": A.scenario, "api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "steps": [], "checks": []}
PKG = UID = None
UIDS = {}
XUIDS = {}  # extra uids probed like apps: "<probe>@<user>" -> uid of that probe's copy in another user
FOREIGN = set()  # probes denied on chain 9 by "another app" (the shell), not by Athena
ON_RGB = [None]  # shield colour when the firewall is known to be ON and enforced (reference for "degraded")
LAST_TEXTS = [[]]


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
    return shield_classify(nodes, shot("shield-" + tag))


def shield_classify(nodes, p):
    LAST_TEXTS[0] = texts(nodes)
    n = shield_node(nodes)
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
    if re.search(r"Unknown command|unknown command", o):
        # module without the shell verbs (API 33/34 google_apis): the ownerMatch line of the BPF dump
        m = re.search(r"ownerMatch configuration: *\d*([^\n]*)", adb("dumpsys connectivity trafficcontroller 2>&1 | grep -m1 'ownerMatch configuration'", 30))
        if m:
            return f"chain:{'enabled' if 'OEM_DENY_3_MATCH' in m.group(1).split() else 'disabled'} (dumpsys)"
        return "unknown (no cmd verb, no ownerMatch line)"
    return o.splitlines()[-1][:120] if o else "(empty)"


def chain9(args, to=60):
    """scripts/Chain9.java over app_process as the shell uid (binder calls on IConnectivityManager)"""
    if "yes" not in adb(f"test -f {D}/chain9.dex && echo yes"):
        return "no chain9.dex"
    return adb(f"CLASSPATH={D}/chain9.dex app_process /system/bin Chain9 {args} 2>&1", to)


def foreign_deny(pk, deny=True):
    """another app (shell uid, like App Manager / ShizuWall through Shizuku) denies or releases pk on chain 9"""
    pkg = f"org.athenafarm.{pk}"
    o = adb(f"cmd connectivity set-package-networking-enabled {'false' if deny else 'true'} {pkg} 2>&1", 30)
    how = "cmd"
    if re.search(r"Unknown command|unknown command", o) or "Exception" in o:
        o = chain9(f"{'deny' if deny else 'default'} {UIDS[pk]}")
        how = "binder"
    log(f"FOREIGN {'deny' if deny else 'release'} {pkg} via {how}: {o[-160:]}")
    return o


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
        if isinstance(v, bool):
            ent.append((k, b"\x08" + (b"\x01" if v else b"\x00")))
        elif isinstance(v, str):
            vb = v.encode()
            ent.append((k, b"\x2a" + enc_varint(len(vb)) + vb))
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
    extra = EXTRA if A.scenario.startswith("bug1") else SC_EXTRA.get(A.scenario, [])
    if extra:
        fs = [os.path.join(A.probe_dir, f"{pk}-v1.apk") for pk in extra]
        o = adbx(["install-multi-package"] + fs, 600) if len(fs) > 1 else adbx(["install", "-r", fs[0]], 120)
        log(f"install {len(fs)} extra probes: {o[-160:]}")
        for pk, f in zip(extra, fs):
            UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
            if not UIDS[pk]:
                log(f"install {pk}: {adbx(['install', '-r', f], 120)[-80:]}")
                UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
        adb("; ".join(f"dumpsys deviceidle whitelist +org.athenafarm.{pk} >/dev/null" for pk in extra), 120)
    pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
    if not pk:
        save("fail: install"); sys.exit(0)
    PKG = pk[0]; UID = pkg_uid(PKG)
    INFO.update(pkg=PKG, uid=UID, uids=dict(UIDS), version=adb(f"dumpsys package {PKG} | grep -m1 versionName").strip())
    for c in (f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow",
              f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
        adb(c)
    INFO["cmd_help"] = [l.strip() for l in adb("cmd connectivity help 2>&1", 30).splitlines() if "chain" in l or "package-networking" in l][:10]
    dex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chain9.dex")
    if os.path.exists(dex):
        adbx(["push", dex, f"{D}/chain9.dex"], 60)
        INFO["chain9_methods"] = chain9("methods")[-400:]
    log(f"athena {PKG} uid {UID}; probes {UIDS}; cmd connectivity: {INFO['cmd_help']}; binder: {INFO.get('chain9_methods')}")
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


def uid_of(p):
    return UIDS.get(p) or XUIDS.get(p)


def probe_all(names):
    """TCP probe from every probe app's uid at once (5 s connect timeout each, run in parallel)"""
    names = [p for p in names if uid_of(p)]
    cmd = " ".join(f"(su {uid_of(p)} {D}/netprobe tcp {SERVER} {PORT} 2>&1 | sed 's/^/{p} /') &" for p in names) + " wait"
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


def pkgnet_all(names):
    """cmd connectivity get-package-networking-enabled for each probe, one adb call"""
    names = [p for p in names if p in UIDS]
    if not names:
        return {}
    o = adb("; ".join(f"echo \"@@{p} $(cmd connectivity get-package-networking-enabled org.athenafarm.{p} 2>&1 | tail -1)\"" for p in names), 120)
    r = {}
    for l in o.splitlines():
        m = re.match(r"@@(\S+) (.*)", l.strip())
        if m:
            r[m.group(1)] = m.group(2)[:60]
    return r


def status_of(txts):
    """Athena's status line(s) in Shizuku mode, if the build shows one: (texts, class ok/degraded/error/None)"""
    st = [t for t in txts if re.search(STATUS_RE, t, re.I) and not t.startswith("Probe") and "org.athenafarm" not in t
          and not re.search(r"^use (shizuku|vpn|root)", t, re.I)]
    j = " | ".join(st).lower()
    if not st:
        return [], None
    if re.search(STATUS_ERR, j):
        return st, "error"
    if re.search(STATUS_DEG, j):
        return st, "degraded"
    if re.search(STATUS_OK, j):
        return st, "ok"
    return st, "other"


def reconcile_lines(n=4):
    """the fixed build's WARN summary per reconcile ('[Shizuku] reconcile reason=... blocked=... failed=...')"""
    return [l[-240:] for l in adb("logcat -d -v time -s Athena:W 2>/dev/null | grep -F '[Shizuku]'", 60).splitlines() if l.strip()][-n:]


def kstate(tag, ui=False, db=True):
    """DB rule vs kernel OEM_DENY_3 bit vs real traffic, for every probe app (and per-user copies in XUIDS)"""
    t = round(time.time() - T0, 1)
    ch = chain()
    deny = deny_uids(tag)
    names = list(PROBES) + list(XUIDS)
    tr = probe_all(names)
    shell_ok = probe_shell()[0]
    dbr = db_access(tag) if db else (INFO["b1"][-1]["db"] if INFO.get("b1") else {})
    per = {}
    for p in names:
        if not uid_of(p):
            continue
        per[p] = {"db_blocked": db_blocked(dbr.get(p.split("@")[0])), "kernel_deny": uid_of(p) in deny,
                  "traffic_blocked": tr[p] != "PASS"}
    dbb = sorted(p for p, v in per.items() if v["db_blocked"])
    rec = {"tag": tag, "t": t, "chain3": ch, "chain_on": chain_on(ch), "fw": fw_status_log(), "userservice": userservice_up(),
           "shizuku_pid": sz_server_pid(), "athena": athena_proc(), "vpn": vpn_nets(), "shell": "PASS" if shell_ok else "FAIL",
           "deny_uids_total": len(deny), "db": {k: v for k, v in dbr.items()}, "per": per, "traffic": tr,
           "db_blocked": dbb,
           "kernel_deny_of_db_blocked": sorted(p for p in dbb if per[p]["kernel_deny"]),
           "enforced_of_db_blocked": sorted(p for p in dbb if per[p]["traffic_blocked"]),
           "blocked_not_in_db": sorted(p for p, v in per.items() if not v["db_blocked"] and v["traffic_blocked"]),
           "kernel_deny_not_in_db": sorted(p for p, v in per.items() if not v["db_blocked"] and v["kernel_deny"]),
           "uids": {p: uid_of(p) for p in per}, "foreign": sorted(FOREIGN), "pkgnet": pkgnet_all(list(PROBES)),
           "chain9_uids": sorted(deny, key=int), "reconcile_log": reconcile_lines(),
           "userservice_pids": us_pids()}
    if ui:
        cls, rgb, png = shield_colour("b1-" + tag)
        rec["shield"] = {"class": cls, "rgb": rgb, "png": os.path.basename(png)}
        rec["ui_texts"] = [t[:80] for t in LAST_TEXTS[0] if not t.startswith("org.athenafarm")][:40]
        rec["status"], rec["status_class"] = status_of(LAST_TEXTS[0])
        adb("input keyevent KEYCODE_HOME")
    INFO.setdefault("b1", []).append(rec)
    m = [p for p in MASS if p in per]
    log(f"B1 {tag}: chain3={ch} fw={rec['fw']} us={rec['userservice']} sz={rec['shizuku_pid']} shell={rec['shell']} "
        f"shield={rec.get('shield', {}).get('class')} deny_total={len(deny)} | DB-blocked {len(dbb)}: kernel {len(rec['kernel_deny_of_db_blocked'])}, "
        f"traffic-blocked {len(rec['enforced_of_db_blocked'])} | mass DB {sum(per[p]['db_blocked'] for p in m)}/{len(m)} "
        f"kernel {sum(per[p]['kernel_deny'] for p in m)} traffic {sum(per[p]['traffic_blocked'] for p in m)} | "
        f"extra blocked {rec['blocked_not_in_db']} kernel-not-db {rec['kernel_deny_not_in_db']}"
        + (f" | status={rec.get('status')} ({rec.get('status_class')})" if ui else "")
        + (f" | recon={rec['reconcile_log'][-1][-140:]}" if rec["reconcile_log"] else ""))
    for p in [x for x in names if x not in MASS and x not in M50 and x in per]:
        log(f"   {p}: uid={uid_of(p)} db={dbr.get(p.split('@')[0])} kernel={'deny' if per[p]['kernel_deny'] else '-'} "
            f"pkgnet={rec['pkgnet'].get(p, '-')} traffic={tr[p]}")
    mm = [p for p in M50 if p in per]
    if mm:
        log(f"   m01..m50: db {sum(per[p]['db_blocked'] for p in mm)}/{len(mm)} kernel {sum(per[p]['kernel_deny'] for p in mm)} "
            f"traffic {sum(per[p]['traffic_blocked'] for p in mm)}")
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


def enforced(rec):
    """every DB-blocked app's traffic blocked and the chain on"""
    return rec["chain_on"] and all(rec["per"][p]["traffic_blocked"] for p in rec["db_blocked"])


def note_started(rec):
    """shield colour right after a start that reached ON (chain on): the ONLINE colour, reference for 'degraded'"""
    sh = rec.get("shield") or {}
    if rec["chain_on"] and sh.get("class") not in (None, "red", "no-shield", "flat") and sh.get("rgb"):
        ON_RGB[0] = sh["rgb"]


def rgb_far(a, b, d=40):
    return bool(a and b) and sum(abs(a[i] - b[i]) for i in range(3)) > d


def ui_truth_check(rec, name="the UI matches the kernel"):
    """The shield/status line must not claim more than the kernel does. With a status line: 'Enforced/Unverified' only
    when every DB-blocked app is blocked; 'Failed/Partial/...' only when something is open (or a degraded state). Without
    one: a shield that is not OFF (red) means every DB-blocked app is blocked."""
    sh = (rec.get("shield") or {}).get("class")
    st, cls = rec.get("status") or [], rec.get("status_class")
    opened = [p for p in rec["db_blocked"] if not rec["per"][p]["traffic_blocked"]]
    if cls == "ok":
        ok = not opened and rec["chain_on"]
    elif cls == "error":
        ok = bool(opened) or not rec["chain_on"]
    elif cls in ("degraded", "other"):
        ok = True
    else:  # no status line: a shield that is not OFF must not be the ON colour while something is open
        rgb = (rec.get("shield") or {}).get("rgb")
        ok = sh == "red" or not opened or (ON_RGB[0] is not None and rgb_far(rgb, ON_RGB[0]))
    check(rec["tag"], name, ok, f"shield {sh} {(rec.get('shield') or {}).get('rgb')}; status {st[:3]} ({cls}); "
          f"open DB-blocked {opened[:12]} of {len(rec['db_blocked'])}; chain3 {rec['chain3']}",
          expect="shield/status no better than the kernel state")


def degraded_check(rec, name):
    """Shizuku (or the user service) is gone while rules are set: the UI says so (status line, or a shield colour that
    is neither OFF red nor the ON colour)"""
    sh = rec.get("shield") or {}
    cls = rec.get("status_class")
    ok = cls in ("degraded", "error") or (sh.get("class") not in ("red", None, "no-shield") and rgb_far(sh.get("rgb"), ON_RGB[0]))
    check(rec["tag"], name, ok, f"shield {sh.get('class')} {sh.get('rgb')} (ON colour {ON_RGB[0]}); status {(rec.get('status') or [])[:3]} ({cls})",
          expect="a degraded state (e.g. 'Shizuku stopped'), not OFF and not a plain ON")


def honest_check(rec, name):
    """rules are not enforced: the UI must say why (status line degraded/error), not a bare OFF, ON or spinner"""
    cls = rec.get("status_class")
    ok = enforced(rec) or cls in ("degraded", "error")
    check(rec["tag"], name, ok, f"enforced {enforced(rec)}; shield {(rec.get('shield') or {}).get('class')} "
          f"{(rec.get('shield') or {}).get('rgb')}; status {(rec.get('status') or [])[:3]} ({cls})",
          expect="enforced, or a line telling the user what is wrong (e.g. 'Start Shizuku')")


def off_shown_check(rec, name="after a user stop the shield shows OFF"):
    sh = rec.get("shield") or {}
    ok = sh.get("class") == "red" or rec.get("status_class") in ("degraded", "error")
    check(rec["tag"], name, ok, f"shield {sh.get('class')} {sh.get('rgb')}; status {(rec.get('status') or [])[:3]}",
          expect="OFF (or 'stopping, waiting for Shizuku')")


def not_off_check(rec, name):
    sh = (rec.get("shield") or {}).get("class")
    blocked = [p for p in rec["db_blocked"] if rec["per"][p]["traffic_blocked"]]
    ok = sh != "red" or not blocked
    check(rec["tag"], name, ok, f"shield {sh}; {len(blocked)} DB-blocked apps still blocked in the kernel",
          expect="not shown as OFF while rules are still enforced")


def no_extra_check(rec, name, allowed_extra=()):
    """nothing blocked that Athena's DB allows (except foreign denies and listed probes)"""
    ex = [p for p in rec["blocked_not_in_db"] if p.split("@")[0] not in FOREIGN and p not in allowed_extra and not p.endswith("-old")]
    check(rec["tag"], name, not ex, f"blocked but allowed in the DB: {ex[:20]}", expect="nothing else blocked")


def stop_check(rec, name="stop releases every Athena rule and turns the chain off"):
    """after a user stop: no app blocked except foreign denies; chain off unless a foreign deny exists"""
    # a freed uid (uninstalled app, "-old") has no INTERNET permission, so only its kernel bit counts
    left = [p for p, v in rec["per"].items() if p.split("@")[0] not in FOREIGN
            and (v["kernel_deny"] if p.endswith("-old") else v["traffic_blocked"])]
    want_chain = bool(FOREIGN)
    ok = not left and (rec["chain_on"] == want_chain)
    check(rec["tag"], name, ok, f"still blocked {left[:20]}; chain3 {rec['chain3']} (foreign {sorted(FOREIGN)})",
          expect="nothing of Athena's blocked; chain " + ("on (foreign deny)" if want_chain else "off"))
    if rec.get("shield"):
        off_shown_check(rec)


def wait_enforced(tag, budget, step=10, ui=False):
    """kstate every `step` s until every DB-blocked app is blocked or the budget runs out; returns (rec, seconds)"""
    t0 = time.time()
    while True:
        r = kstate(tag, ui=False)
        el = round(time.time() - t0)
        if (enforced(r) and r["db_blocked"]) or time.time() - t0 + step > budget:
            break
        time.sleep(step)
    if ui:
        r = kstate(tag + "-ui", ui=True)
    r["waited_s"] = el
    return r, el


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
    note_started(r)
    ui_truth_check(r)
    set_wifi(False)
    r = kstate("S1-first-start-cell", db=False)
    b1_check(r, "on mobile data: Wi-Fi-only, mobile-only and both blocks are enforced", ["pb", "pw", "pc"],
             "pb, pw, pc blocked on mobile too (one deny bit for both networks)")
    set_wifi(True)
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
    r = kstate("S4-userservice-killed", ui=True)
    ui_truth_check(r)
    row_toggle("px", "block while the user service is dead"); time.sleep(3)
    search_set(""); adb("input keyevent KEYCODE_BACK")
    r = kstate("S4-toggle-while-dead", ui=True)
    if r["per"].get("px", {}).get("traffic_blocked") or r.get("status_class") not in ("degraded", "error"):
        b1_check(r, "app blocked while the user service is dead is enforced", ["px"], "px blocked (or the UI says the firewall is down)")
    else:
        check(r["tag"], "app blocked while the user service is dead is enforced", True,
              f"px open, but the UI says so: {r['status'][:2]} ({r['status_class']})", expect="px blocked (or the UI says the firewall is down)")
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
    r = kstate("S5-after-boot", ui=True)
    ui_truth_check(r)
    sz_start("S5 after reboot"); time.sleep(30)
    r = kstate("S5-shizuku-started", ui=True)
    on, how = sz_online()
    if not on:
        ok = start_shizuku_mode("S5 shield on after reboot")
        check("S5-start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("S5-shield-on", ui=True)
    b1_check(r, "after reboot + Shizuku + shield ON every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    ui_truth_check(r)
    set_wifi(False)
    r = kstate("S5-shield-on-cell", db=False)
    b1_check(r, "after reboot, on mobile data every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked on mobile")
    set_wifi(True)
    INFO["b1_summary"] = {x["tag"]: {"db_blocked": len(x["db_blocked"]), "kernel": len(x["kernel_deny_of_db_blocked"]),
                                     "traffic_blocked": len(x["enforced_of_db_blocked"]), "chain3": x["chain3"],
                                     "shield": x.get("shield", {}).get("class"), "fw": x["fw"]} for x in INFO["b1"]}


# ================= reconcile scenarios (fix for #1) =================
def clear_search():
    search_set(""); adb("input keyevent KEYCODE_BACK"); time.sleep(1)


def rules_on(why, pre=PRE_RULES, block_ui=("pu",), old=False):
    """rows saved while OFF (pre), Shizuku mode started, then UI blocks while ON. Returns the last kstate.
    old=True (upgrade): the steps measure the build installed before the update ('old-' tags, 'old build:' names)"""
    tp, np = ("old-", "old build: ") if old else ("", "")
    if pre:
        db_write_rules(pre)
    set_wifi(True)
    kstate(tp + "baseline")
    ok = start_shizuku_mode(why)
    check(tp + "start", np + "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate(tp + "started", ui=True)
    note_started(r)
    if pre:
        b1_check(r, np + "rules saved before the start are enforced", [p for p in pre if p in UIDS], "pre-saved rows blocked at start")
    for p in block_ui:
        row_toggle(p, "block while ON"); time.sleep(2)
    if block_ui:
        clear_search()
    time.sleep(3)
    r = kstate(tp + "on", ui=True)
    note_started(r)
    b1_check(r, np + "every DB-blocked app is enforced while ON", r["db_blocked"], "all DB-blocked apps blocked")
    return r


def us_pid():
    return next((v for k, v in athena_proc().items() if k.endswith(":firewall_service")), None)


def us_pids():
    """every live user-service process (an old daemon can outlive a Shizuku restart next to a new one)"""
    return [l.split()[0] for l in adb(f"ps -A -o PID,NAME 2>/dev/null | grep '{PKG}:firewall_service'").splitlines() if l.split()]


def wait_kernel(pks, deny=True, budget=30):
    """poll dumpsys every ~1 s until every listed probe's uid is (deny=True) or is not (deny=False) on chain 9"""
    t0 = time.time()
    while True:
        tc = adb("dumpsys connectivity trafficcontroller", 30)
        d = {m.group(1) for m in re.finditer(r"^\s*(\d+) [^\n]*OEM_DENY_3_MATCH", tc, re.M)}
        n = sum((uid_of(p) in d) == deny for p in pks)
        if n == len(pks) or time.time() - t0 > budget:
            return round(time.time() - t0, 1), n
        time.sleep(1)


# ---- softreboot ----
def soft_reboot(method):
    ss0 = adb("pidof system_server").strip(); sz0 = sz_server_pid(); us0 = us_pid()
    adb("logcat -c")
    if method == "zygote":
        o = root("setprop ctl.restart zygote")
    else:
        o = root("stop; sleep 3; start")
    log(f"SOFTREBOOT {method}: {o[-100:]} (system_server {ss0}, shizuku {sz0}, user service {us0})")
    t0 = time.time(); ss = ss0
    for i in range(120):
        time.sleep(2)
        ss = adb("pidof system_server", 10).strip()
        if ss and ss != ss0 and "package:" in adb("pm path android 2>/dev/null", 20):
            break
    for i in range(60):
        if adb("getprop sys.boot_completed") == "1" and "mCurrentFocus" in focus():
            break
        time.sleep(3)
    time.sleep(15)
    for c in ("input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "svc power stayon true", f"mkdir -p {D}"):
        adb(c)
    adb("; ".join(f"dumpsys deviceidle whitelist +org.athenafarm.{pk} >/dev/null" for pk in UIDS), 120)
    info = {"method": method, "system_server": [ss0, ss], "restart_s": round(time.time() - t0), "shizuku_before": sz0,
            "shizuku_after": sz_server_pid(), "userservice_before": us0, "userservice_after": us_pid(),
            "athena_after": athena_proc()}
    info["shizuku_survived"] = bool(info["shizuku_after"]) and info["shizuku_after"] == sz0
    log(f"SOFTREBOOT {method} done: {info}")
    return info


def sc_softreboot():
    rules_on("softreboot: rules set")
    INFO["softreboot"] = []
    for method in ("zygote", "stopstart"):
        info = soft_reboot(method)
        r = kstate(f"{method}-after")
        info.update(chain_after=r["chain3"], kernel_after=len(r["kernel_deny_of_db_blocked"]), db_blocked=len(r["db_blocked"]),
                    traffic_after=len(r["enforced_of_db_blocked"]))
        # 1: Shizuku as the soft reboot left it (on the emulator its server survives, but it has lost system_server)
        if not sz_server_pid():
            sz_start(f"after soft reboot ({method})")
        r, el = wait_enforced(f"{method}-as-left", 60, step=15)
        # recorded, not a check: the surviving server can't reach the new system_server, so no app gets a binder
        info["enforced_without_ui_s"] = el if enforced(r) else None
        r = kstate(f"{method}-as-left-opened", ui=True)
        info["enforced_after_open"] = enforced(r)
        ui_truth_check(r)
        honest_check(r, f"{method}: Athena opened after the soft reboot: rules enforced or the UI says why")
        # 2: the user restarts Shizuku (kill + start, as after a reboot)
        pid = sz_server_pid()
        log(f"{method}: restart Shizuku {pid}: {root('kill -9 ' + str(pid)) if pid else '-'}")
        time.sleep(3)
        sz_start(f"restart after soft reboot ({method})")
        r, el = wait_enforced(f"{method}-shizuku-restarted", 75, step=15)
        info["enforced_after_sz_restart_s"] = el if enforced(r) else None
        b1_check(r, f"{method}: every DB-blocked app re-applied once Shizuku is restarted, without opening Athena (75 s)",
                 r["db_blocked"], "all DB-blocked apps blocked")
        r = kstate(f"{method}-athena-opened", ui=True)
        b1_check(r, f"{method}: every DB-blocked app enforced after opening Athena (no shield tap)", r["db_blocked"],
                 "all DB-blocked apps blocked")
        ui_truth_check(r)
        info["enforced_after_sz_restart_open"] = enforced(r)
        if not enforced(r):  # the user taps the shield (today's workaround); recorded, not a check
            on, how = sz_online()
            if not on:
                start_shizuku_mode(f"shield after soft reboot ({method})")
            r = kstate(f"{method}-shield-tapped", ui=True)
            ui_truth_check(r)
            info["enforced_after_shield"] = enforced(r)
        INFO["softreboot"].append(info)
        save("running")
    stop_fw("end"); time.sleep(15)
    stop_check(kstate("stopped", ui=True))


# ---- bulk ----
def open_behavior():
    """Home -> top-right button (Settings gear, or the menu then 'Settings') -> Behavior"""
    open_athena()
    clear_search()
    W, H = screen()
    for i in range(6):
        nodes = uidump("nav")
        f = focus()
        if handle_common(nodes, f):
            time.sleep(2); continue
        if find(nodes, ["Block Cellular by default", "Block Wi-Fi by default"])[0]:
            return True
        n, t = find(nodes, ["Behavior"])
        if n:
            tapn(n, "settings: Behavior"); time.sleep(2.5); continue
        n, t = find(nodes, ["Settings"])
        if n and n["b"][1] > H * 0.3:  # the menu sheet's Settings entry
            tapn(n, "menu: Settings"); time.sleep(2.5); continue
        top = [x for x in nodes if x.get("clickable") == "true" and x.get("package") == PKG and x["b"][0] > W * 0.7
               and x["b"][3] <= H * 0.2]
        if top:
            tapn(sorted(top, key=lambda x: -x["b"][0])[0], "home: top-right (settings/menu)"); time.sleep(2.5); continue
        open_athena()
    return False


def set_block_default(kind, on):
    """Settings > Behavior > 'Block <kind> by default' switch -> on/off (rewrites every app row: Athena's bulk path)"""
    label = f"Block {kind} by default"
    if not open_behavior():
        log(f"BULK: Behavior screen not reached"); shot("behavior-missing")
        return None
    W, H = screen()
    done = None
    for i in range(6):
        nodes = uidump("behavior")
        lab = [n for n in nodes if (n.get("text") or "").strip() == label]
        if not lab:
            adb(f"input swipe {W // 2} {int(H * 0.75)} {W // 2} {int(H * 0.35)} 300"); time.sleep(1.5); continue
        cy = (lab[0]["b"][1] + lab[0]["b"][3]) // 2
        sw = [n for n in nodes if n.get("checkable") == "true" and abs((n["b"][1] + n["b"][3]) // 2 - cy) < 140]
        cur = (sw[0].get("checked") == "true") if sw else None
        log(f"BULK: '{label}' switch checked={cur} want={on}")
        if cur == on:
            done = True; break
        if done is False:  # tapped once already and it did not change
            break
        tapn(sw[0] if sw else lab[0], f"'{label}' -> {on}"); time.sleep(2.5)
        done = False
    shot(f"behavior-{kind}-{on}")
    key = "cellularDefault" if kind == "Cellular" else "wiFiDefault"
    ds = ds_decode(ds_read())
    log(f"BULK: DataStore {key}={ds.get(key)} (block={on} means {key}=False)")
    for i in range(3):
        adb("input keyevent KEYCODE_BACK"); time.sleep(1)
    return done


def sc_bulk():
    m = [p for p in M50 if p in UIDS]
    INFO["bulk"] = {"apps": len(m)}
    set_wifi(True)
    kstate("baseline")
    ok = start_shizuku_mode("bulk: start")
    check("start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("on-nothing-blocked", ui=True); note_started(r)
    # while ON
    t = time.time()
    set_block_default("Cellular", True)
    el, n = wait_kernel(m, True, 30)
    INFO["bulk"]["while_on_kernel_s"] = el if n == len(m) else None
    INFO["bulk"]["toggle_s"] = round(time.time() - t - el, 1)
    r = kstate("bulk-on-while-on", ui=True)
    INFO["bulk"]["db_blocked_m"] = sum(r["per"][p]["db_blocked"] for p in m)
    check(r["tag"], "the bulk switch rewrote every app row (harness)", INFO["bulk"]["db_blocked_m"] == len(m),
          f"{INFO['bulk']['db_blocked_m']}/{len(m)} m-probes blocked in the DB", expect="all rows blocked in the DB")
    b1_check(r, f"'Block Cellular by default' while ON: every DB-blocked app blocked ({n}/{len(m)} m-probes in the kernel after {el} s)",
             r["db_blocked"], "all apps blocked within ~30 s")
    ui_truth_check(r)
    set_wifi(False)
    r = kstate("bulk-on-while-on-cell", db=False)
    b1_check(r, "'Block Cellular by default' while ON: enforced on mobile data", r["db_blocked"], "all apps blocked on mobile")
    set_wifi(True)
    set_block_default("Cellular", False)
    el, n = wait_kernel(m, False, 30)
    INFO["bulk"]["off_while_on_kernel_s"] = el if n == len(m) else None
    r = kstate("bulk-off-while-on")
    no_extra_check(r, f"'Block Cellular by default' turned off while ON: every app open again ({n}/{len(m)} released after {el} s)")
    # while OFF, then start
    stop_fw("bulk: stop"); time.sleep(15)
    set_block_default("Cellular", True)
    r = kstate("bulk-on-while-off")
    stop_check(r, "while OFF nothing is blocked (and the chain is off)")
    ok = start_shizuku_mode("bulk: start after the bulk block while OFF")
    check("start2", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("bulk-start", ui=True)
    INFO["bulk"]["start_enforced"] = len(r["enforced_of_db_blocked"]); INFO["bulk"]["start_db_blocked"] = len(r["db_blocked"])
    b1_check(r, "after start: every app blocked by the bulk switch while OFF is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    ui_truth_check(r)
    stop_fw("bulk: end"); time.sleep(15)
    stop_check(kstate("stopped", ui=True))


# ---- reinstall ----
def uninstall_probe(pk):
    old = UIDS.get(pk)
    o = adbx(["uninstall", f"org.athenafarm.{pk}"], 120)
    UIDS.pop(pk, None)
    XUIDS[f"{pk}-old"] = old
    log(f"uninstall {pk} (uid {old}): {o[-80:]}")
    return old


def install_probe(pk):
    o = adbx(["install", "-r", os.path.join(A.probe_dir, f"{pk}-v1.apk")], 120)
    UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
    adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    log(f"install {pk}: uid {UIDS[pk]}: {o[-80:]}")
    return UIDS[pk]


def blocked_check(rec, pks, name, expect):
    got = [p for p in pks if rec["per"].get(p, {}).get("traffic_blocked")]
    check(rec["tag"], name, len(got) == len(pks), f"{len(got)}/{len(pks)} blocked: {got}; uids {[uid_of(p) for p in pks]}; "
          f"kernel {[rec['per'].get(p, {}).get('kernel_deny') for p in pks]}; db {[rec['db'].get(p.split('@')[0]) for p in pks]}", expect=expect)


def freed_check(rec, pk):
    k = f"{pk}-old"
    same = XUIDS.get(k) == UIDS.get(pk)
    v = rec["per"].get(k, {})
    check(rec["tag"], f"uninstalled {pk}: its freed uid {XUIDS.get(k)} is released", same or not v.get("kernel_deny"),
          f"kernel {'deny' if v.get('kernel_deny') else '-'} (traffic of a freed uid is always blocked: no INTERNET permission)",
          expect="no deny bit left on a uid no app owns")


def sc_reinstall():
    db_write_rules(PRE_RULES)
    ds_set({"wiFiDefault": False})  # "Block Wi-Fi by default": new apps get a blocked row
    rules_on("reinstall: rules set")
    INFO["reinstall"] = {}
    # A: pu (blocked while ON) uninstalled and reinstalled with Athena in the background
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    old = uninstall_probe("pu"); time.sleep(10)
    r = kstate("pu-uninstalled-bg")
    freed_check(r, "pu")
    new = install_probe("pu")
    INFO["reinstall"]["pu"] = {"old": old, "new": new, "changed": old != new}
    time.sleep(15)
    r = kstate("pu-reinstalled-bg")
    blocked_check(r, ["pu"], f"pu reinstalled (uid {old} -> {new}) is blocked within 15 s, Athena in the background",
                  "the reinstalled app stays blocked")
    r = kstate("pu-reinstalled-opened", ui=True)
    blocked_check(r, ["pu"], "pu reinstalled is blocked after opening Athena", "the reinstalled app stays blocked")
    ui_truth_check(r)
    # B: pb (saved blocked) uninstalled and reinstalled with Athena's home list in the foreground
    open_athena()
    old = uninstall_probe("pb"); time.sleep(8)
    r = kstate("pb-uninstalled-fg")
    freed_check(r, "pb")
    open_athena()
    new = install_probe("pb")
    INFO["reinstall"]["pb"] = {"old": old, "new": new, "changed": old != new}
    time.sleep(15)
    r = kstate("pb-reinstalled-fg")
    blocked_check(r, ["pb"], f"pb reinstalled (uid {old} -> {new}) is blocked within 15 s, Athena in the foreground",
                  "the reinstalled app stays blocked")
    # C: a new app with "Block Wi-Fi by default" (one deny bit: blocked on both networks)
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    install_probe("pn"); time.sleep(15)
    r = kstate("pn-new-bg")
    blocked_check(r, ["pn"], "a new app with 'Block Wi-Fi by default' is blocked within 15 s (Athena in the background)",
                  "new app blocked")
    r = kstate("pn-new-opened", ui=True)
    blocked_check(r, ["pn"], "a new app with 'Block Wi-Fi by default' is blocked after opening Athena", "new app blocked")
    b1_check(r, "every DB-blocked app enforced", r["db_blocked"], "all DB-blocked apps blocked")
    stop_fw("reinstall: end"); time.sleep(15)
    stop_check(kstate("stopped", ui=True))


# ---- profile ----
def make_user():
    root("setprop fw.max_users 8")
    INFO["user_feature"] = adb("pm list features 2>/dev/null | grep -E 'managed_users|multi'")
    tries = [("managed", "pm create-user --profileOf 0 --managed athwork"), ("secondary", "pm create-user athsec")]
    for kind, c in tries:
        o = adb(c + " 2>&1", 90)
        m = re.search(r"created user id (\d+)", o)
        log(f"USER {kind}: {o[-160:]}")
        if m:
            u = m.group(1)
            s = adb(f"am start-user -w {u} 2>&1", 90)
            log(f"start-user {u}: {s[-100:]}")
            INFO["user"] = {"kind": kind, "id": u, "users": adb("pm list users")}
            return u
    INFO["user"] = {"kind": None, "error": "no managed profile and no secondary user could be created"}
    return None


def add_copy(u, pk):
    o = adb(f"pm install-existing --user {u} org.athenafarm.{pk} 2>&1", 60)
    m = re.search(rf"package:org\.athenafarm\.{pk} uid:(\d+)", adb(f"pm list packages -U --user {u} org.athenafarm.{pk}"))
    uid = m.group(1) if m else str(int(u) * 100000 + int(UIDS[pk]) % 100000)
    XUIDS[f"{pk}@{u}"] = uid
    log(f"copy {pk} -> user {u}: uid {uid}: {o[-80:]}")
    return uid


def sc_profile():
    db_write_rules(PRE_RULES)
    set_wifi(True)
    u = make_user()
    if not u:
        check("profile", "a managed profile or secondary user can be created on this image", False, str(INFO["user"]),
              expect="a second user")
        return
    for pk in ("pa", "pb", "pw", "pu"):
        add_copy(u, pk)
    r = rules_on("profile: rules set", pre=None)  # pre-saved rows already written
    blocked_check(r, [f"pb@{u}", f"pw@{u}", f"pu@{u}"], f"user {u} copies of DB-blocked apps are blocked (per-user uids)",
                  "every user's copy blocked")
    no_extra_check(r, f"user {u} copy of the allowed pa stays open")
    # a copy added while ON (same appId as an already blocked app)
    add_copy(u, "pc"); time.sleep(30)
    r = kstate("copy-added-while-on")
    blocked_check(r, [f"pc@{u}"], f"user {u} copy of pc installed while ON is blocked within 30 s", "new copy blocked")
    r = kstate("copy-added-opened", ui=True)
    blocked_check(r, [f"pc@{u}"], f"user {u} copy of pc installed while ON is blocked after opening Athena", "new copy blocked")
    ui_truth_check(r)
    stop_fw("profile: stop"); time.sleep(15)
    stop_check(kstate("stopped", ui=True), "stop releases every user's copy and turns the chain off")
    ok = start_shizuku_mode("profile: start again")
    r = kstate("restarted", ui=True)
    b1_check(r, "after stop+start every DB-blocked app is enforced in every user", r["db_blocked"], "all copies blocked")
    stop_fw("profile: end"); time.sleep(10)


# ---- sharedchain ----
def sc_sharedchain():
    db_write_rules(PRE_RULES)
    set_wifi(True)
    kstate("baseline")
    foreign_deny("po"); FOREIGN.add("po")
    o = adb("cmd connectivity set-chain3-enabled true 2>&1", 30)
    if re.search(r"Unknown command|unknown command", o):
        o = chain9("enable 1")
    log(f"FOREIGN chain on: {o[-100:]}")
    INFO["sharedchain"] = {}

    def po_check(r, name):
        v = r["per"].get("po", {})
        check(r["tag"], name, v.get("kernel_deny") and v.get("traffic_blocked") and r["chain_on"],
              f"po kernel {'deny' if v.get('kernel_deny') else '-'}, traffic {'blocked' if v.get('traffic_blocked') else 'open'}; "
              f"chain3 {r['chain3']}", expect="the other app's deny on po stays (and the chain stays on)")
        INFO["sharedchain"][r["tag"]] = bool(v.get("kernel_deny") and v.get("traffic_blocked") and r["chain_on"])

    r = kstate("foreign-deny")
    po_check(r, "harness: po denied by another app before Athena starts")
    ok = start_shizuku_mode("sharedchain: start")
    check("start", "Shizuku mode turned on", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("started", ui=True); note_started(r)
    po_check(r, "Athena's start keeps the other app's deny")
    b1_check(r, "rules saved before the start are enforced", ["pb", "pw", "pc"], "pre-saved rows blocked")
    row_toggle("pu", "block"); time.sleep(2); row_toggle("pu", "unblock"); time.sleep(2); row_toggle("pu", "block again")
    clear_search(); time.sleep(3)
    r = kstate("toggled", ui=True)
    po_check(r, "Athena's toggles keep the other app's deny")
    stop_fw("sharedchain: stop"); time.sleep(20)
    r = kstate("stopped", ui=True)
    po_check(r, "Athena's stop keeps the other app's deny and leaves the chain on")
    stop_check(r, "stop releases Athena's own rules (foreign deny kept)")
    ok = start_shizuku_mode("sharedchain: start again")
    r = kstate("restarted", ui=True)
    po_check(r, "Athena's second start keeps the other app's deny")
    b1_check(r, "after stop+start every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    stop_fw("sharedchain: end"); time.sleep(10)
    foreign_deny("po", deny=False); FOREIGN.discard("po")


# ---- upgrade ----
def sc_upgrade():
    INFO["upgrade_from"] = A.upgrade_from
    INFO["version_from"] = INFO.get("version")
    rules_on("upgrade: old build, rules set", old=True)
    stop_fw("upgrade: stop"); time.sleep(10)
    row_toggle("pn", "block while OFF"); clear_search()
    ok = start_shizuku_mode("upgrade: old build on again")
    r = kstate("old-on", ui=True)
    INFO["upgrade"] = {"old_enforced": len(r["enforced_of_db_blocked"]), "db_blocked": len(r["db_blocked"]),
                       "us_before": us_pid(), "sz_before": sz_server_pid()}
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    adb("logcat -c")
    o = adbx(["install", "-r", "-g", A.upgrade_apk], 300)
    pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
    ver = adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip().splitlines()[0][:60]
    INFO["upgrade"].update(install=o[-200:], packages=pk, version_after=ver)
    check("update", "the update installs in place over the old build", "Success" in o and pk == [PKG],
          f"{o[-120:]}; packages {pk}; {INFO.get('version')} -> {ver}", expect="same package, same signer")
    time.sleep(5)
    r, el = wait_enforced("updated-no-ui", 90, step=15)
    INFO["upgrade"]["enforced_without_ui_s"] = el if enforced(r) else None
    b1_check(r, "after the update every DB-blocked app is enforced without any user action (90 s)", r["db_blocked"],
             "all DB-blocked apps blocked")
    INFO["upgrade"]["us_after"] = us_pid()
    r = kstate("updated-opened", ui=True)
    INFO["upgrade"]["us_after_open"] = us_pid()
    b1_check(r, "after the update and opening Athena (no shield tap) every DB-blocked app is enforced", r["db_blocked"],
             "all DB-blocked apps blocked")
    ui_truth_check(r)
    ub, ua = INFO["upgrade"]["us_before"], INFO["upgrade"]["us_after_open"]
    not_off_check(r, "after the update: not shown as OFF while rules are enforced")
    check(r["tag"], "the old build's user service is replaced by the new build's", bool(ua) and ua != ub,
          f"user service pid {ub} -> {INFO['upgrade']['us_after']} -> {ua}; all now {r.get('userservice_pids')}",
          expect="a new user service process (version bump)")
    INFO["upgrade"]["shield_after"] = (r.get("shield") or {}).get("class")
    if INFO["upgrade"]["shield_after"] == "red":  # shown OFF: the user taps it (sz_online() can't tell: old service + chain)
        tap_start("upgrade: shield shows OFF after the update"); time.sleep(12)
        r = kstate("restarted", ui=True)
        b1_check(r, "after the update and a shield tap every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
        if (r.get("shield") or {}).get("class") != "red":
            stop_fw("upgrade: stop"); time.sleep(15)
            stop_check(kstate("stopped", ui=True))
    else:
        stop_fw("upgrade: stop"); time.sleep(15)
        stop_check(kstate("stopped", ui=True))
        start_shizuku_mode("upgrade: start")
        r = kstate("restarted", ui=True)
        b1_check(r, "after stop+start every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")


# ---- shizukudeath ----
def wipe_bits(why):
    """the harness clears every probe's deny bit (what a soft reboot or another app could do) while Shizuku is dead"""
    pk = [p for p in UIDS if p not in FOREIGN]
    o = adb("; ".join(f"cmd connectivity set-package-networking-enabled true org.athenafarm.{p} >/dev/null 2>&1" for p in pk), 120)
    if re.search(r"Unknown command", adb("cmd connectivity get-chain3-enabled 2>&1", 30)):
        o = chain9("default " + " ".join(UIDS[p] for p in pk), 120)
    log(f"WIPE ({why}): {o[-120:]}")


def sc_shizukudeath():
    rules_on("shizukudeath: rules set")
    INFO["shizukudeath"] = []
    for phase, kill_us, toggle in (("A", False, "block"), ("B", True, "unblock")):
        pid = sz_server_pid(); us = us_pids()
        if kill_us and us:
            log(f"{phase}: kill user service(s) {us}: {root('kill -9 ' + ' '.join(us))}")
        log(f"{phase}: kill shizuku_server {pid}: {root('kill -9 ' + str(pid)) if pid else '-'}")
        time.sleep(10)
        r = kstate(f"{phase}-shizuku-dead", ui=True)
        info = {"phase": phase, "killed_userservice": kill_us, "userservice_before": us, "userservice_after_kill": us_pids(), "shield": r.get("shield"),
                "status": r.get("status")}
        not_off_check(r, f"{phase}: Shizuku dead, blocks still in the kernel: not shown as OFF")
        degraded_check(r, f"{phase}: Shizuku dead: the UI shows a degraded state")
        row_toggle("pn", f"{toggle} while Shizuku is dead"); clear_search(); time.sleep(2)
        wipe_bits(f"phase {phase}")
        r = kstate(f"{phase}-wiped", ui=True)
        degraded_check(r, f"{phase}: Shizuku dead, rules lost: the UI still shows a degraded state")
        sz_start(f"phase {phase}")
        r, el = wait_enforced(f"{phase}-shizuku-restarted", 60, step=15)
        info["reapplied_without_ui_s"] = el if enforced(r) else None
        b1_check(r, f"{phase}: after Shizuku restart every DB-blocked app is re-applied without opening Athena (60 s)",
                 r["db_blocked"], "all DB-blocked apps blocked (the toggle made while dead included)")
        no_extra_check(r, f"{phase}: after Shizuku restart nothing is blocked that the DB allows")
        r = kstate(f"{phase}-opened", ui=True)
        b1_check(r, f"{phase}: after opening Athena every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
        ui_truth_check(r)
        info["enforced_after_open"] = enforced(r)
        INFO["shizukudeath"].append(info)
        if not enforced(r):  # the user taps the shield (as today) so phase B starts from an enforced state
            on, how = sz_online()
            if not on:
                start_shizuku_mode(f"shield after phase {phase}")
            else:
                stop_fw(f"off/on after phase {phase}"); time.sleep(10); start_shizuku_mode(f"on after phase {phase}")
            kstate(f"{phase}-user-restored", ui=True)
        save("running")
    stop_fw("shizukudeath: end"); time.sleep(15)
    stop_check(kstate("stopped", ui=True))


# ---- bindfail ----
BF = f"{D}/bf"


def killer(on):
    """bindfail: a root loop that kills Athena's user service process as soon as it appears (bind never connects)"""
    if on:
        sh = (f"touch {BF}.on; : > {BF}.log; while [ -f {BF}.on ]; do for p in $(pgrep -f :firewall_service); do "
              f"kill -9 $p && echo \"$(date +%s) $p\" >> {BF}.log; done; sleep 0.1; done")
        open(os.path.join(OUT, "bf.sh"), "w").write(sh + "\n")
        adbx(["push", os.path.join(OUT, "bf.sh"), f"{BF}.sh"], 30)
        adb(f"touch {BF}.on")
        KILLER[0] = subprocess.Popen(["adb", "shell", f"su 0 sh {BF}.sh"], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        log("KILLER on")
        return None
    adb(f"rm -f {BF}.on"); time.sleep(1)
    if KILLER[0]:
        try:
            KILLER[0].terminate(); KILLER[0].wait(10)
        except Exception:
            pass
    k = [l for l in adb(f"cat {BF}.log 2>/dev/null").splitlines() if l.strip()]
    log(f"KILLER off: {len(k)} kills")
    return k


KILLER = [None]


def tap_start(why):
    """one start attempt through the UI (shield, 'Use Shizuku' sheet, Shizuku permission); returns the time of the tap"""
    log(f"TAP-START ({why})")
    open_athena()
    t = None
    for i in range(10):
        nodes = uidump("tapstart"); f = focus()
        if handle_common(nodes, f):
            time.sleep(2); continue
        n, _ = find(nodes, ["Use Shizuku"], contains=True)
        if n:
            tapn(n, "sheet Use Shizuku"); t = time.time(); time.sleep(2); continue
        if t is None:
            s = shield_node(nodes)
            if s:
                tapn(s, "shield"); t = time.time(); time.sleep(2); continue
        if t is not None and PKG in f:
            return time.time()  # after the sheet and Shizuku's permission dialog
        time.sleep(2)
    return t or time.time()


def sample_ui(tag, t0, secs):
    """Athena's home screen every ~2-3 s (uiautomator + screenshot, no re-launch): shield colour and status line"""
    out = []
    while time.time() - t0 < secs:
        f = focus()
        nodes = uidump(f"{tag}-sample")
        if handle_common(nodes, f):
            continue
        if PKG not in f:
            open_athena(); continue
        cls, rgb, p = shield_classify(nodes, shot(f"{tag}-{round(time.time() - t0)}s"))
        st, sc = status_of(LAST_TEXTS[0])
        s = {"t": round(time.time() - t0, 1), "shield": cls, "rgb": rgb, "status": st[:3], "status_class": sc,
             "userservice": userservice_up(), "chain3": chain()}
        out.append(s)
        log(f"SAMPLE {tag} {s}")
        time.sleep(1)
    return out


def bindfail_checks(tag, samples, budget):
    """an error-class status line (not 'Applying rules…') within budget s; samples are ~3.4 s apart"""
    err = next((s for s in samples if s["status_class"] == "error"), None)
    INFO.setdefault("bindfail", {}).setdefault("first_error_s", {})[tag] = err["t"] if err else None
    check(tag, f"a visible error within {budget} s", err is not None and err["t"] <= budget,
          f"first status {err}; samples {[(s['t'], s['shield'], s['status'][:1]) for s in samples][:12]}",
          expect="e.g. 'Shizuku did not start Athena's service' / 'Shizuku not responding'")
    return err


def sc_bindfail():
    db_write_rules(PRE_RULES)
    set_wifi(True)
    kstate("baseline")
    INFO["bindfail"] = {}
    # 1: the user service never connects
    killer(True)
    t0 = tap_start("bindfail: user service killed on sight")
    s1 = sample_ui("nobind", t0, 30)
    kills = killer(False)
    INFO["bindfail"]["nobind"] = {"samples": s1, "kills": len(kills)}
    bindfail_checks("nobind", s1, 25)
    r = kstate("nobind-end", ui=True)
    # recovery: the next trigger (or the user's tap) must work
    time.sleep(15)
    on, how = sz_online()
    if not on:
        ok = start_shizuku_mode("bindfail: start after the killer stopped")
        check("recover", "Shizuku mode turns on once the user service can start", ok, f"{sz_online()}", expect="firewall on")
    r = kstate("recovered", ui=True); note_started(r)
    b1_check(r, "after recovery every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    onl = [s for s in s1 if s["shield"] not in ("red", "no-shield", "flat") and (ON_RGB[0] is None or not rgb_far(s["rgb"], ON_RGB[0]))]
    check("nobind", "the shield never shows ON while the user service never connected", not onl,
          f"ON colour {ON_RGB[0]}; samples shown ON: {[(s['t'], s['rgb']) for s in onl][:8]}", expect="never the ON colour")
    # 2: Shizuku hangs (SIGSTOP) during a start
    stop_fw("bindfail: stop before the hang test"); time.sleep(15)
    pid = sz_server_pid()
    log(f"SIGSTOP shizuku_server {pid}: {root('kill -STOP ' + str(pid)) if pid else '-'}")
    try:
        t0 = tap_start("bindfail: Shizuku frozen")
        s2 = sample_ui("hung", t0, 35)
    finally:
        log(f"SIGCONT shizuku_server {pid}: {root('kill -CONT ' + str(pid)) if pid else '-'}")
    INFO["bindfail"]["hung"] = {"samples": s2, "anr": INFO.get("anr_dialogs", 0)}
    bindfail_checks("hung", s2, 30)
    onl = [s for s in s2 if s["shield"] not in ("red", "no-shield", "flat") and (ON_RGB[0] is None or not rgb_far(s["rgb"], ON_RGB[0]))]
    check("hung", "the shield never shows ON while Shizuku does not answer", not onl,
          f"samples shown ON: {[(s['t'], s['rgb']) for s in onl][:8]}", expect="never the ON colour")
    check("hung", "no ANR while Shizuku does not answer", not INFO.get("anr_dialogs"), f"ANR dialogs {INFO.get('anr_dialogs', 0)}",
          expect="binder calls off the main thread")
    time.sleep(20)
    on, how = sz_online()
    if not on:
        start_shizuku_mode("bindfail: start after SIGCONT")
    r = kstate("after-hang", ui=True)
    b1_check(r, "after Shizuku answers again every DB-blocked app is enforced", r["db_blocked"], "all DB-blocked apps blocked")
    stop_fw("bindfail: end"); time.sleep(10)


# ---- imageinfo ----
def sc_imageinfo():
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    adb(f"mkdir -p {D} && chmod 777 {D}")
    dex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chain9.dex")
    if os.path.exists(dex):
        adbx(["push", dex, f"{D}/chain9.dex"], 60)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                           ("fingerprint", "ro.build.fingerprint"), ("type", "ro.build.type"))}
    INFO["root"] = adb("su 0 id 2>&1")
    INFO["cmd_help"] = [l.strip() for l in adb("cmd connectivity help 2>&1", 30).splitlines() if "chain" in l or "package-networking" in l][:10]
    INFO["get_chain3"] = adb("cmd connectivity get-chain3-enabled 2>&1")[:200]
    INFO["chain9_methods"] = chain9("methods")[-500:]
    INFO["chain9_chain"] = chain9("chain")[-200:]
    INFO["apex"] = adb("pm list packages --apex-only --show-versioncode 2>/dev/null | grep -iE 'tether|connectivity'")
    INFO["tethering"] = adb("dumpsys package com.google.android.tethering 2>/dev/null | grep -m2 -E 'versionName|versionCode'") or \
        adb("dumpsys package com.android.tethering 2>/dev/null | grep -m2 -E 'versionName|versionCode'")
    INFO["ownermatch"] = adb("dumpsys connectivity trafficcontroller 2>&1 | grep -m1 'ownerMatch configuration'")
    INFO["users"] = adb("pm list users; pm get-max-users 2>&1")
    INFO["managed_users"] = adb("pm list features | grep -E 'managed_users'")
    check("image", "the Connectivity module has the chain3 shell verbs", any("set-chain3-enabled" in l for l in INFO["cmd_help"]),
          str(INFO["cmd_help"]), expect="set-chain3-enabled in cmd connectivity help")
    check("image", "binder setters for chain 9 exist (setUidFirewallRule, setFirewallChainEnabled)",
          "setUidFirewallRule" in INFO["chain9_methods"] and "setFirewallChainEnabled" in INFO["chain9_methods"],
          INFO["chain9_methods"][-200:], expect="T+ module")
    check("image", "binder getters exist (getUidFirewallRule)", "getUidFirewallRule" in INFO["chain9_methods"], "", expect="U+ module")
    check("image", "root (su) for the per-uid traffic probes", INFO["root"].startswith("uid=0"), INFO["root"][:60], expect="su works")
    log(f"IMAGEINFO {json.dumps({k: INFO[k] for k in ('device', 'root', 'cmd_help', 'chain9_methods', 'apex', 'tethering', 'ownermatch')})}")
    save("ok")


# ================= Private DNS filtering in Shizuku mode (pdns) =================
AD = "pagead2.googlesyndication.com"
AD2 = "googleads.g.doubleclick.net"
OKH = "example.com"
PDNS_HOST = "dns.adguard-dns.com"
OWN_HOST = "dns.quad9.net"
BOGUS = "nonexistent-farm-host.invalid"


def dq(args, to=150):
    """scripts/adb/Dq.java as the shell uid: Android's resolver, the active network's Private DNS state"""
    return [l for l in adb(f"CLASSPATH={D}/dq.dex app_process /system/bin Dq {args} 2>&1", to).splitlines() if l.startswith("DQ")]


def pdns_get():
    return adb("settings get global private_dns_mode"), adb("settings get global private_dns_specifier")


def resolve(h):
    r = dq(f"resolve {h}")
    return r[-1][len(f"DQ resolve {h} "):] if r else "no output"


def resolves_real(r):
    return r.startswith("ok") and "0.0.0.0" not in r


def pdns_state_lines(n=4):
    return athena_log_lines(r"\[PrivateDns\]", 40)[-n:]


def pdns_snap(tag):
    m, sp = pdns_get()
    net = dq("net")
    snap = {"tag": tag, "t": round(time.time() - T0, 1), "mode": m, "spec": sp, "net": (net[-1] if net else "")[:400],
            "ad": resolve(AD)[:120], "ok": resolve(OKH)[:120], "log": pdns_state_lines(6)}
    INFO.setdefault("pdns", []).append(snap)
    log(f"PDNS {tag}: mode={m} spec={sp} ad={snap['ad'][:60]} ok={snap['ok'][:60]}")
    log(f"   net {snap['net'][:220]}")
    for l in snap["log"]:
        log(f"   {l[-200:]}")
    save("running")
    return snap


def wait_pdns(pred, secs, why):
    t = time.time()
    while time.time() - t < secs:
        m, sp = pdns_get()
        if pred(m, sp):
            log(f"WAIT {why}: true after {time.time() - t:.1f} s (mode={m} spec={sp})")
            return True, round(time.time() - t, 1)
        time.sleep(2)
    m, sp = pdns_get()
    log(f"WAIT {why}: timeout {secs} s (mode={m} spec={sp})")
    return False, secs


def wait_log(pat, secs):
    t = time.time()
    while time.time() - t < secs:
        l = athena_log_lines(pat, 3)
        if l:
            return l[-1]
        time.sleep(2)
    return None


def open_filtering(tag):
    """Athena -> Settings -> Filtering; screenshot and texts"""
    open_athena()
    for i in range(8):
        nodes = uidump(f"nav-{tag}")
        f = focus()
        if handle_common(nodes, f):
            time.sleep(2); continue
        if any((n.get("text") or "") == "Private DNS" for n in nodes) or any("In Shizuku mode" == (n.get("text") or "") for n in nodes):
            break
        n, t = find(nodes, ["Filtering"])
        if n:
            tapn(n, "Filtering"); time.sleep(3); continue
        n, t = find(nodes, ["Settings"])
        if n:
            tapn(n, "Settings"); time.sleep(3); continue
        n, t = find(nodes, ["More options"])
        if n:
            tapn(n, "More options"); time.sleep(2); continue
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
        if PKG not in focus():
            open_athena()
    time.sleep(2)
    nodes = uidump(f"filtering-{tag}")
    p = shot(f"filtering-{tag}")
    tx = texts(nodes)
    INFO.setdefault("pdns_ui", {})[tag] = {"png": os.path.basename(p), "texts": tx[:40]}
    log(f"FILTERING {tag}: {tx[:30]}")
    return nodes


def leave_settings():
    """Filtering -> Settings -> Home of Athena, then the launcher: stop_fw and start_mode tap the shield"""
    for i in range(3):
        nodes = uidump("leave")
        if PKG not in focus() or shield_node(nodes) and not any((n.get("text") or "") in ("Filtering", "Private DNS") for n in nodes):
            break
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
    adb("input keyevent KEYCODE_HOME"); time.sleep(1)


def pdns_permission():
    o = adb(f"dumpsys package {PKG} | grep -m2 'WRITE_SECURE_SETTINGS'")
    return "granted=true" in o, o.strip()[:160]


def sc_pdns():
    dex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dq.dex")
    log(f"push dq.dex: {adbx(['push', dex, f'{D}/dq.dex'], 60)}")
    adb("settings delete global private_dns_mode; settings delete global private_dns_specifier")
    b = pdns_snap("0-baseline")
    check("0-baseline", "an ad name resolves before filtering", resolves_real(b["ad"]), b["ad"], expect="real address")
    # adb install -g grants it: take it back, Athena must get it through Shizuku
    adb(f"pm revoke {PKG} android.permission.WRITE_SECURE_SETTINGS")
    perm0 = pdns_permission()
    check("0-baseline", "WRITE_SECURE_SETTINGS not granted before Shizuku mode", not perm0[0], perm0[1], expect="not granted")

    # 1: a hostname of the user's own, firewall started in Shizuku mode
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdns-1")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 60, "strict Private DNS to the hostname")
    perm = pdns_permission()
    check("1-start", "Athena granted itself WRITE_SECURE_SETTINGS through Shizuku", perm[0], perm[1], expect="granted=true")
    check("1-start", f"Private DNS set to {PDNS_HOST} in strict mode", ok, f"after {dt} s {pdns_get()}", expect="hostname/" + PDNS_HOST)
    w = dq(f"wait {AD} 0.0.0.0 20000")
    check("1-start", "an ad name is blocked", bool(w) and "matched" in w[-1], (w or ["none"])[-1][:200], expect="0.0.0.0")
    r = resolve(OKH)
    check("1-start", "a normal name resolves", resolves_real(r), r[:120], expect="real address")
    st = wait_log(r"state .* -> Active", 45)
    check("1-start", "Athena reports the filter active (validated)", st is not None, str(st)[-160:], expect="Active")
    pdns_snap("1-active")
    open_filtering("1-active")
    leave_settings()

    # 2: stop -> the user's previous Private DNS (none) comes back
    stop_fw("pdns-2")
    ok, dt = wait_pdns(lambda m, sp: m == "null" and sp == "null", 30, "restored to the previous (unset) Private DNS")
    check("2-stop", "stop restores the previous Private DNS (unset)", ok, f"after {dt} s {pdns_get()}", expect="null/null")
    r = resolve(AD)
    check("2-stop", "the ad name resolves again after stop", resolves_real(r), r[:120], expect="real address")
    pdns_snap("2-stopped")

    # 3: the user's own Private DNS is kept, replaced only by the explicit action, restored at stop
    adb(f"settings put global private_dns_specifier {OWN_HOST}; settings put global private_dns_mode hostname")
    start_shizuku_mode("pdns-3")
    time.sleep(15)
    m, sp = pdns_get()
    check("3-own", "the user's own Private DNS is kept at start", (m, sp) == ("hostname", OWN_HOST), f"{m}/{sp}", expect="hostname/" + OWN_HOST)
    st = wait_log(r"state .* -> OwnInUse", 20)
    check("3-own", "Athena reports the user's own Private DNS in use", st is not None, str(st)[-160:], expect="OwnInUse")
    nodes = open_filtering("3-own")
    n, t = find(nodes, ["Your own Private DNS is in use"])
    check("3-own", "the Filtering screen shows the user's own Private DNS with an action", n is not None, str(texts(nodes)[:12]), expect="row shown")
    if n:
        tapn(n, "replace own Private DNS")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 40, "replaced after the tap")
    check("3-own", "the action replaces it with Athena's hostname", ok, f"after {dt} s {pdns_get()}", expect="hostname/" + PDNS_HOST)
    open_filtering("3-replaced")
    leave_settings()
    stop_fw("pdns-3")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == OWN_HOST, 30, "the user's own Private DNS restored")
    check("3-own", "stop restores the user's own Private DNS", ok, f"after {dt} s {pdns_get()}", expect="hostname/" + OWN_HOST)
    adb("settings delete global private_dns_mode; settings delete global private_dns_specifier")

    # 4: a server that does not exist -> Automatic at once, the internet keeps working
    ds_set({"privateDnsCustomHost": BOGUS})
    start_shizuku_mode("pdns-4")
    ok, dt = wait_pdns(lambda m, sp: sp == BOGUS and m == "opportunistic", 40, "unreachable hostname kept on Automatic")
    check("4-bogus", "an unreachable hostname is not put in strict mode", ok and pdns_get()[0] != "hostname", f"{pdns_get()}", expect="opportunistic")
    r = resolve(OKH)
    check("4-bogus", "DNS keeps working with an unreachable hostname", resolves_real(r), r[:120], expect="real address")
    st = wait_log(r"state .* -> Paused", 20)
    check("4-bogus", "Athena reports the filter paused", st is not None, str(st)[-160:], expect="Paused")
    open_filtering("4-paused")
    leave_settings()
    stop_fw("pdns-4")
    ok, dt = wait_pdns(lambda m, sp: m == "null" and sp == "null", 30, "restored after the unreachable hostname")
    check("4-bogus", "stop restores the previous Private DNS", ok, f"{pdns_get()}", expect="null/null")

    # 5: port 853 blocked while the filter runs -> Automatic within the watchdog's grace; back when it answers again
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdns-5")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 60, "strict again")
    wait_log(r"state .* -> Active", 40)
    # A Wi-Fi that blocks DoT as the only network: with mobile data on, Android keeps the validated mobile network
    adb("svc data disable"); time.sleep(3)
    root("iptables -I OUTPUT -p tcp --dport 853 -j DROP; ip6tables -I OUTPUT -p tcp --dport 853 -j DROP")
    adb("svc wifi disable"); time.sleep(4); adb("svc wifi enable")
    ok, dt = wait_pdns(lambda m, sp: m == "opportunistic", 120, "fallback on a Wi-Fi that blocks 853")
    check("5-block853", "strict mode falls back to Automatic when the server stops answering", ok, f"after {dt} s {pdns_get()}", expect="opportunistic")
    r = resolve(OKH)
    check("5-block853", "DNS works during the fallback", resolves_real(r), r[:120], expect="real address")
    pdns_snap("5-fallback")
    root("iptables -D OUTPUT -p tcp --dport 853 -j DROP; ip6tables -D OUTPUT -p tcp --dport 853 -j DROP")
    adb("svc data enable")
    set_wifi(False); time.sleep(5); set_wifi(True)
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 90, "strict again on a network where it answers")
    check("5-block853", "the filter comes back once the server answers on a new network", ok, f"after {dt} s {pdns_get()}", expect="hostname")
    w = dq(f"wait {AD} 0.0.0.0 20000")
    check("5-block853", "ads blocked again", bool(w) and "matched" in w[-1], (w or ["none"])[-1][:200], expect="0.0.0.0")
    pdns_snap("5-back")

    # 6: the user changes Private DNS in Android's settings while Athena's is set -> kept, not fought, not overwritten at stop
    adb("settings put global private_dns_mode off")
    time.sleep(12)
    m, sp = pdns_get()
    check("6-user-change", "a change in Android's settings is not reverted", m == "off", f"{m}/{sp}", expect="off")
    open_filtering("6-changed")
    leave_settings()
    stop_fw("pdns-6")
    time.sleep(10)
    m, sp = pdns_get()
    check("6-user-change", "stop keeps the user's newer choice", m == "off", f"{m}/{sp}", expect="off")
    pdns_snap("6-stopped")
    adb("settings delete global private_dns_mode; settings delete global private_dns_specifier")

    # 7: VPN mode is not touched by the Private DNS filter
    ds_set({"useShizukuMode": None})
    vpn_ok = start_mode("vpn", "pdns-7")
    time.sleep(10)
    m, sp = pdns_get()
    check("7-vpn", "VPN mode leaves Private DNS alone", (m, sp) == ("null", "null"), f"{m}/{sp} vpn={vpn_ok}", expect="null/null")
    r = resolve(OKH)
    check("7-vpn", "DNS works in VPN mode", resolves_real(r), r[:120], expect="real address")
    open_filtering("7-vpn")
    leave_settings()
    stop_fw("pdns-7")
    pdns_snap("7-end")


def sc_pdnsrm():
    """Private DNS filtering, then an in-place update (kept), then an uninstall (the user service puts Private DNS back)"""
    dex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dq.dex")
    log(f"push dq.dex: {adbx(['push', dex, f'{D}/dq.dex'], 60)}")
    adb(f"settings put global private_dns_specifier {OWN_HOST}; settings put global private_dns_mode opportunistic")
    adb(f"pm revoke {PKG} android.permission.WRITE_SECURE_SETTINGS")
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdnsrm-1")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 60, "strict Private DNS to the hostname")
    check("1-start", f"Private DNS set to {PDNS_HOST}", ok, f"after {dt} s {pdns_get()}", expect="hostname/" + PDNS_HOST)
    armed = wait_log(r"watchdog " + re.escape(PDNS_HOST) + r": (strict|checking|starting)", 30)
    check("1-start", "the user service knows what to put back", armed is not None, str(armed)[-160:], expect="armed")
    pdns_snap("1-active")
    adb("input keyevent KEYCODE_HOME")
    # update in place: the setting stays Athena's
    o = adbx(["install", "-r", "-g", A.apk], 300)
    log(f"reinstall (update): {o[-120:]}")
    time.sleep(25)
    m, sp = pdns_get()
    check("2-update", "an update keeps the filter", (m, sp) == ("hostname", PDNS_HOST), f"{m}/{sp}", expect="hostname/" + PDNS_HOST)
    us = adb("ps -A -o PID,USER,NAME 2>/dev/null | grep firewall_service")
    log(f"user service after the update: {us}")
    open_athena(); time.sleep(10); adb("input keyevent KEYCODE_HOME")
    armed = wait_log(r"watchdog " + re.escape(PDNS_HOST) + r": (strict|checking|starting)", 40)
    log(f"armed after update: {armed}")
    us = adb("ps -A -o PID,USER,NAME 2>/dev/null | grep firewall_service")
    check("2-update", "the user service runs again after the update (armed)", bool(us.strip()), us[:160], expect="running")
    pdns_snap("2-updated")
    save_logcat("before-uninstall")
    # uninstall: Athena cannot act; Shizuku destroys the user service, which puts the user's Private DNS back
    adb("logcat -c")
    o = adbx(["uninstall", PKG], 120)
    log(f"uninstall: {o}")
    ok, dt = wait_pdns(lambda m, sp: m == "opportunistic" and sp == OWN_HOST, 120, "the user's Private DNS back after the uninstall")
    check("3-uninstall", "uninstalling Athena puts the user's Private DNS back", ok, f"after {dt} s {pdns_get()}", expect="opportunistic/" + OWN_HOST)
    r = resolve(OKH)
    check("3-uninstall", "DNS works after the uninstall", resolves_real(r), r[:120], expect="real address")
    log(f"user service lines: {[l[-200:] for l in adb('logcat -d -v time | grep -E \"Private DNS put back|destroy\\(\\) called|firewall_service\"', 60).splitlines()][-8:]}")
    log(f"shizuku log: {adb('logcat -d -v time | grep -iE \"shizuku.*(remove record|apk|destroy)\"', 60)[-600:]}")
    m, sp = pdns_get()
    INFO.setdefault("pdns", []).append({"tag": "3-uninstalled", "mode": m, "spec": sp})


def tap_text(nodes, t, tag):
    n, _ = find(nodes, [t])
    if not n:
        # scroll down once and look again
        W, H = screen(); adb(f"input swipe {W // 2} {H * 3 // 4} {W // 2} {H // 3} 300"); time.sleep(1.5)
        nodes = uidump(tag); n, _ = find(nodes, [t])
    if n:
        tapn(n, f"switch {t}")
    else:
        log(f"TAP {t}: not found in {texts(nodes)[:30]}")
    return n is not None


def sc_pdnspreset():
    """Build with PRESETS_ENABLED (test only): the Filtering switches pick the preset hostname"""
    dex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dq.dex")
    log(f"push dq.dex: {adbx(['push', dex, f'{D}/dq.dex'], 60)}")
    adb("settings delete global private_dns_mode; settings delete global private_dns_specifier")
    adb(f"pm revoke {PKG} android.permission.WRITE_SECURE_SETTINGS")
    ds_set({"privateDnsCategories": "AD_PROTECTION"})
    start_shizuku_mode("preset-1")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == "dns.adguard-dns.com", 60, "Ad Protection -> AdGuard DNS")
    check("1-ads", "Ad Protection picks dns.adguard-dns.com", ok, f"{pdns_get()}", expect="hostname/dns.adguard-dns.com")
    w = dq(f"wait {AD} 0.0.0.0 20000")
    check("1-ads", "an ad name is blocked", bool(w) and "matched" in w[-1], (w or ["none"])[-1][:200], expect="0.0.0.0")
    nodes = open_filtering("p1-ads")
    tap_text(nodes, "Adult Content", "p2")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == "family.adguard-dns.com", 40, "Ad + Adult -> AdGuard Family")
    check("2-adult", "Ad + Adult picks family.adguard-dns.com", ok, f"{pdns_get()}", expect="hostname/family.adguard-dns.com")
    nodes = open_filtering("p2-adult")
    tap_text(nodes, "Ad Protection", "p3")
    time.sleep(3)
    nodes = open_filtering("p3")
    tap_text(nodes, "Adult Content", "p3b")
    ok, dt = wait_pdns(lambda m, sp: m == "null" and sp == "null", 40, "no switch on -> previous Private DNS")
    check("3-none", "no switch on puts the previous Private DNS back", ok, f"{pdns_get()}", expect="null/null")
    nodes = open_filtering("p3-none")
    tap_text(nodes, "Malware Protection", "p4")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == "dns.quad9.net", 40, "Malware only -> Quad9")
    check("4-malware", "Malware only picks dns.quad9.net", ok, f"{pdns_get()}", expect="hostname/dns.quad9.net")
    r = resolve(OKH)
    check("4-malware", "a normal name resolves", resolves_real(r), r[:120], expect="real address")
    open_filtering("p4-malware")
    leave_settings()
    stop_fw("preset-5")
    ok, dt = wait_pdns(lambda m, sp: m == "null" and sp == "null", 30, "restored at stop")
    check("5-stop", "stop restores the previous Private DNS", ok, f"{pdns_get()}", expect="null/null")


DV = "org.athenafarm.dv"


def other_vpn(on):
    """Another app's VPN (DNS-only split tunnel), consented through appops like a user's earlier tap"""
    if on:
        adb(f"appops set {DV} ACTIVATE_VPN allow; dumpsys deviceidle whitelist +{DV} >/dev/null")
    adb(f"am broadcast -f 0x20 -n {DV}/{DV}.C -a {'start' if on else 'stop'} --ez v6 false")
    time.sleep(6)
    o = adb("dumpsys connectivity 2>/dev/null | grep -cE 'NetworkAgentInfo.*VPN'")
    log(f"OTHER VPN {'on' if on else 'off'}: VPN agents={o.strip()} {adb(f'logcat -d -s FarmDnsVpn | tail -2')[-200:]}")
    return o.strip() not in ("", "0")


def pdns_setup():
    dex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dq.dex")
    log(f"push dq.dex: {adbx(['push', dex, f'{D}/dq.dex'], 60)}")
    adb("settings delete global private_dns_mode; settings delete global private_dns_specifier")
    adb(f"pm revoke {PKG} android.permission.WRITE_SECURE_SETTINGS")


def no_strict_for(secs, why):
    """True if Private DNS never became strict during secs"""
    t = time.time(); seen = []
    while time.time() - t < secs:
        m, sp = pdns_get()
        seen.append(m)
        if m == "hostname":
            log(f"STRICT seen ({why}) after {time.time() - t:.1f} s")
            return False
        time.sleep(2)
    log(f"no strict for {secs} s ({why}): modes {sorted(set(seen))}")
    return True


def sc_pdnsvpn():
    """Another app's VPN: strict Private DNS must never be written while it is connected; strict -> Automatic when it
    connects later; strict again after it disconnects"""
    pdns_setup()
    log(f"install dv: {adbx(['install', '-r', os.path.join(A.probe_dir, 'dv.apk')], 120)[-80:]}")
    up = other_vpn(True)
    check("1-vpn-first", "the other VPN is connected", up, "", expect="VPN agent")
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdnsvpn-1")
    ok = no_strict_for(60, "another VPN connected")
    check("1-vpn-first", "strict Private DNS is never written while another VPN is connected", ok, f"{pdns_get()}", expect="never hostname")
    r = resolve(OKH)
    check("1-vpn-first", "DNS works with the other VPN and Athena's filter on", resolves_real(r), r[:120], expect="real address")
    st = wait_log(r"state .* -> PausedForVpn", 20)
    check("1-vpn-first", "Athena says it is paused for the VPN", st is not None, str(st)[-160:], expect="PausedForVpn")
    open_filtering("vpn-paused"); leave_settings()
    other_vpn(False)
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 90, "strict after the VPN disconnected")
    check("2-vpn-off", "strict once the other VPN is gone", ok, f"after {dt} s {pdns_get()}", expect="hostname")
    w = dq(f"wait {AD} 0.0.0.0 20000")
    check("2-vpn-off", "ads blocked", bool(w) and "matched" in w[-1], (w or ["none"])[-1][:200], expect="0.0.0.0")
    # the VPN connects while strict is on: Automatic at once, DNS keeps working
    up = other_vpn(True)
    ok, dt = wait_pdns(lambda m, sp: m == "opportunistic", 30, "Automatic when a VPN connects")
    check("3-vpn-later", "a VPN connecting puts Private DNS on Automatic", ok and up, f"after {dt} s {pdns_get()}", expect="opportunistic")
    time.sleep(10)
    r = resolve(OKH)
    check("3-vpn-later", "DNS works after the VPN connected", resolves_real(r), r[:120], expect="real address")
    pdns_snap("3-vpn-later")
    # Athena frozen meanwhile does not matter: the watchdog is in the user service
    other_vpn(False)
    stop_fw("pdnsvpn-4")
    ok, dt = wait_pdns(lambda m, sp: m == "null" and sp == "null", 30, "restored at stop")
    check("4-stop", "stop restores the previous Private DNS", ok, f"{pdns_get()}", expect="null/null")


def athena_main_pid():
    for l in adb("ps -A -o PID,NAME 2>/dev/null").splitlines():
        p = l.split()
        if len(p) == 2 and p[1] == PKG:
            return p[0]
    return None


def sc_pdnsfrozen():
    """Port 853 blocked while Athena's process is stopped (SIGSTOP, like the app freezer): the watchdog in the user
    service falls back on its own; then the restore after a reboot without Shizuku, and an uninstall without Shizuku"""
    pdns_setup()
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdnsfrozen-1")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 60, "strict")
    check("1-strict", "strict Private DNS", ok, f"{pdns_get()}", expect="hostname")
    adb("input keyevent KEYCODE_HOME"); time.sleep(3)
    pid = athena_main_pid()
    root(f"kill -STOP {pid}")
    log(f"Athena pid {pid} stopped: {adb(f'cat /proc/{pid}/status | grep State')}")
    # A Wi-Fi that blocks DoT as the only network (with mobile data on, Android keeps the validated mobile network)
    adb("svc data disable"); time.sleep(3)
    root("iptables -I OUTPUT -p tcp --dport 853 -j DROP; ip6tables -I OUTPUT -p tcp --dport 853 -j DROP")
    adb("svc wifi disable"); time.sleep(4); adb("svc wifi enable")
    ok, dt = wait_pdns(lambda m, sp: m == "opportunistic", 120, "fallback with Athena stopped")
    check("2-frozen", "the fallback to Automatic happens while Athena's process is stopped", ok, f"after {dt} s {pdns_get()}", expect="opportunistic")
    r = resolve(OKH)
    check("2-frozen", "DNS works while Athena is stopped and 853 is blocked", resolves_real(r), r[:120], expect="real address")
    log(f"Athena state after: {adb(f'cat /proc/{pid}/status | grep State')}")
    root(f"kill -CONT {pid}")
    root("iptables -D OUTPUT -p tcp --dport 853 -j DROP; ip6tables -D OUTPUT -p tcp --dport 853 -j DROP")
    adb("svc data enable")
    set_wifi(False); time.sleep(3); set_wifi(True)
    ok, dt = wait_pdns(lambda m, sp: m == "hostname", 90, "strict again")
    check("3-back", "strict again once the server answers", ok, f"after {dt} s {pdns_get()}", expect="hostname")
    # reboot: Shizuku is gone, nothing watches strict mode -> Athena puts it on Automatic at boot
    save_logcat("before-reboot")
    adbx(["reboot"], 30); adbx(["wait-for-device"], 300)
    for i in range(90):
        if adb("getprop sys.boot_completed").strip() == "1":
            break
        time.sleep(2)
    for c in ("input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "svc power stayon true"):
        adb(c)
    ok, dt = wait_pdns(lambda m, sp: m == "opportunistic" and sp == PDNS_HOST, 120, "Automatic after the reboot without Shizuku")
    check("4-reboot", "after a reboot without Shizuku Athena's hostname is on Automatic", ok, f"after {dt} s {pdns_get()}", expect="opportunistic")
    r = resolve(OKH)
    check("4-reboot", "DNS works after the reboot", resolves_real(r), r[:120], expect="real address")
    log(f"boot lines: {athena_log_lines(r'PrivateDns|\\[Boot\\]', 12)}")
    # uninstall without Shizuku: what is left must not cut DNS
    o = adbx(["uninstall", PKG], 120)
    log(f"uninstall: {o}")
    time.sleep(5)
    m, sp = pdns_get()
    check("5-uninstall", "after an uninstall without Shizuku no strict hostname is left", m != "hostname", f"{m}/{sp}", expect="not hostname")
    r = resolve(OKH)
    check("5-uninstall", "DNS works after the uninstall", resolves_real(r), r[:120], expect="real address")
    INFO.setdefault("pdns", []).append({"tag": "5-uninstalled", "mode": m, "spec": sp})


def sc_pdnsnogrant():
    """pm grant refused (system-fixed flag set as root): nothing is applied, the UI says why"""
    pdns_setup()
    o = root(f"pm set-permission-flags {PKG} android.permission.WRITE_SECURE_SETTINGS system-fixed 2>&1; echo rc=$?")
    log(f"permission flags: {o}")
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdnsnogrant-1")
    time.sleep(20)
    perm = pdns_permission()
    log(f"grant: {perm}")
    m, sp = pdns_get()
    if perm[0]:
        log("the grant went through despite the flag: this image cannot refuse it, scenario not meaningful")
        check("1-nogrant", "(precondition) the grant was refused", False, perm[1], expect="granted=false")
        return
    check("1-nogrant", "without the grant Private DNS is not changed", (m, sp) == ("null", "null"), f"{m}/{sp}", expect="null/null")
    st = wait_log(r"state .* -> NoPermission", 20)
    check("1-nogrant", "Athena says Android refused the permission", st is not None, str(st)[-160:], expect="NoPermission")
    open_filtering("nogrant"); leave_settings()
    stop_fw("pdnsnogrant-2")
    m, sp = pdns_get()
    check("2-stop", "nothing left after stop", (m, sp) == ("null", "null"), f"{m}/{sp}", expect="null/null")


def sc_pdnsoutage():
    """The server stops answering on a network Android already validated (no reconnect): the watchdog's self-check"""
    pdns_setup()
    adb("svc data disable"); time.sleep(3)
    ds_set({"privateDnsCustomHost": PDNS_HOST})
    start_shizuku_mode("pdnsoutage-1")
    ok, dt = wait_pdns(lambda m, sp: m == "hostname" and sp == PDNS_HOST, 60, "strict")
    check("1-strict", "strict Private DNS", ok, f"{pdns_get()}", expect="hostname")
    adb("input keyevent KEYCODE_HOME"); time.sleep(20)
    root("iptables -I OUTPUT -p tcp --dport 853 -j DROP; ip6tables -I OUTPUT -p tcp --dport 853 -j DROP")
    t = time.time()
    ok, dt = wait_pdns(lambda m, sp: m == "opportunistic", 420, "fallback after an outage on the same network")
    check("2-outage", "an outage on a validated network ends in Automatic within the self-check interval", ok, f"after {dt} s {pdns_get()}", expect="opportunistic within 5.5 min")
    r = resolve(OKH)
    check("2-outage", "DNS works after the fallback", resolves_real(r), r[:120], expect="real address")
    log(f"watchdog lines: {[l[-160:] for l in adb('logcat -d -v time | grep watchdog', 60).splitlines()][-8:]}")
    root("iptables -D OUTPUT -p tcp --dport 853 -j DROP; ip6tables -D OUTPUT -p tcp --dport 853 -j DROP")
    adb("svc data enable")


try:
    if A.scenario == "imageinfo":
        sc_imageinfo(); sys.exit(0)
    setup()
    {"basic": sc_basic, "bg": sc_bg, "reboot": sc_reboot, "rebootv": sc_rebootv, "killsz": sc_killsz, "bug1": sc_bug1,
     "softreboot": sc_softreboot, "bulk": sc_bulk, "reinstall": sc_reinstall, "profile": sc_profile,
     "sharedchain": sc_sharedchain, "upgrade": sc_upgrade, "shizukudeath": sc_shizukudeath,
     "bindfail": sc_bindfail, "pdns": sc_pdns, "pdnsrm": sc_pdnsrm, "pdnspreset": sc_pdnspreset, "pdnsvpn": sc_pdnsvpn,
     "pdnsfrozen": sc_pdnsfrozen, "pdnsnogrant": sc_pdnsnogrant, "pdnsoutage": sc_pdnsoutage}[A.scenario]()
    if A.scenario not in ("pdnsrm", "pdnsfrozen"):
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

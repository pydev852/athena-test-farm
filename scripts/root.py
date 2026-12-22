#!/usr/bin/env python3
"""root: Athena in ROOT mode (su + iptables) on one rooted google_apis emulator.

usage: root.py --apk athena.apk --probe-dir DIR --build TAG --scenario S --out DIR [--shizuku-apk APK] [--storm N]

su for apps: the images' AOSP su (/system/xbin/su, root:shell 4750) only serves uid 0 and 2000, so an app can't get
root. scripts/farmsu.c is a Magisk-like stand-in: a root daemon started with the AOSP su, and a client that appears as
/system/xbin/su (a copy of /system/xbin with farmsu as su, bind-mounted over the directory, because on API 33+ the
directory itself is root:shell 0750 and an app can't even reach a file bind-mounted inside it) and hands its argv and stdin/stdout/stderr to the daemon (grant = always, like a Magisk policy
"allow forever"; DIR/su.deny = revoked). SELinux is set permissive (Magisk patches the policy instead). Every su
session is logged (su.log), so Athena's su use and leaked root shells are counted.

Probe apps (INTERNET permission only, no code) send real traffic as their own uid (netprobe under su <uid>):
  pa no rule (control), pw Wi-Fi blocked, pc mobile blocked, pb both blocked (rows written into Athena's DB while
  OFF), pu blocked in the UI while ON, pr allowed app reinstalled while ON (new uid), pn installed while ON.
  System uids are probed too: root 0, system 1000, dns 1051 (DnsResolver's DoT sockets), netstack 1073, shell 2000.
Paths (the emulator has one Wi-Fi interface wlan0; its mobile interface is not named rmnet*, so dummy interfaces with
Android's names are added; a packet leaving a dummy is dropped there, so "SENT" (no answer, no error) = allowed and an
immediate error = rejected by iptables):
  wifi4   real Wi-Fi (wlan0), TCP + HTTP GET to the runner's 203.0.113.1:8080
  wifi4d / wifi6d   dummy "wlan9", IPv4 198.51.100.2 / IPv6 2001:db8:9::2
  data4d / data6d   dummy "rmnet_data9", IPv4 198.51.101.2 / IPv6 2001:db8:a::2
  clat4d  dummy "v4-wlan9" (464xlat on an IPv6-only Wi-Fi), IPv4 198.51.102.2
After every step: iptables -S / ip6tables -S / nat tables (saved, summarised: EasyApps rules, OUTPUT jumps, NFLOG
and DNAT counts, each probe uid's rules, netd rules missing against the dump taken before Athena ever started), DB
rows, traffic per probe and path, su sessions, Athena's processes, and on UI steps the shield colour and texts.

Scenarios
  rootinfo   image facts only: interfaces, iptables, su for an app uid through farmsu, Private DNS default
  basic      rows saved while OFF + first start through "Use Root"; Wi-Fi/mobile/IPv6 parity; UI block and unblock
             while ON; new app while ON; app reinstall (new uid); stop (all removed? netd chains intact?); start again
  lifecycle  3 min in the background, kill -9 of Athena while ON, UI after reopening, force-stop; reboot (leak window, re-applied at boot?);
             toggle storm (--storm shield taps); stop
  dns        LAN/hand-set DNS server vs Athena's port-53 DNAT; strict Private DNS; hosts blocklist on a read-only
             /system (Magisk dialog) and with a "systemless hosts" bind mount (DENY and ALLOW items)
  profile    managed profile user 10 with copies of pa/pb: per-user uids in root mode
  modeswitch root -> VPN -> Shizuku -> root through stop + mode change; root killed while ON then VPN
  sudeny     su revoked: start refused? toggles while ON after revoke; reboot with su revoked
  logs       Behavior > Logs switched on/off/on while ON: NFLOG rule, libnflog reader and the stored setting each time
  abp        hosts blocklist in adblock format (||x^): the listed name and its subdomains in root mode
  uninstall  root ON with a hosts list: 10 updates in place (adb install -r) and a force stop keep the rules, the hosts
             mount and one root watcher; then adb uninstall: rules, mount and /data/adb/athena gone within seconds
             (Athena's root watcher), apps and names open, netd intact; a reinstall adopts nothing
  clear      root ON with a hosts list, then Clear storage (pm clear): the same clean-up as an uninstall
  dnsfilter  root mode's DNS filter (libdnsfilter.so on NFQUEUE): subdomains of ||x^ blocked through the resolver and
             on IPv4/IPv6 server paths, allow rules, Private DNS opportunistic/strict, program killed / stopped (fail
             open, watchdog), stop and uninstall leave no raw-table rule
  dnsbig     lookup cost with HaGeZi Pro: no Athena / hosts file + filter / hosts file only / filter only
  uninstallksu / clearksu   the same with farmsu's DIR/su.inplace: root processes join the app's cgroup, as with
             KernelSU and APatch (their su raises the app's own process), so only a watcher that leaves the cgroup survives
"""
import argparse, json, os, re, sqlite3, subprocess, sys, time

ACT = "com.kin.athena.presentation.MainActivity"
SZ = "moe.shizuku.privileged.api"
SERVER = "203.0.113.1"; PORT = 8080
D = "/data/local/tmp/sz"
PROBES = {"pa": "ProbeA", "pw": "ProbeW", "pc": "ProbeC", "pb": "ProbeB", "pu": "ProbeU", "pr": "ProbeR"}
PRE_RULES = {"pw": (0, 1), "pc": (1, 0), "pb": (0, 0)}  # (internet_access = Wi-Fi, cellular_access)
SYS = {"root": "0", "system": "1000", "dns": "1051", "netstack": "1073", "shell": "2000"}
DUMMY = {  # name -> (v4 /24 prefix, v6 /64 prefix or None, table)
    "wlan9": ("198.51.100", "2001:db8:9:", 91),
    "rmnet_data9": ("198.51.101", "2001:db8:a:", 92),
    "v4-wlan9": ("198.51.102", None, 93),
}
PATHS = {  # path -> (interface kind, destination, port)
    "wifi4": ("wifi", SERVER, PORT),
    "wifi4d": ("wifi", "198.51.100.2", 80), "wifi6d": ("wifi", "2001:db8:9::2", 80),
    "data4d": ("data", "198.51.101.2", 80), "data6d": ("data", "2001:db8:a::2", 80),
    "clat4d": ("wifi", "198.51.102.2", 80),
}
ALLPATHS = list(PATHS)

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--probe-dir", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--scenario", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--shizuku-apk", default="")
ap.add_argument("--storm", type=int, default=20)
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "db", "dump", "shot", "ipt"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "scenario": A.scenario, "api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"),
        "gh_run": os.environ.get("GITHUB_RUN_ID"), "steps": [], "checks": []}
PKG = UID = None
UIDS = {}
XUIDS = {}  # "<probe>@<user>" -> uid of that probe's copy in another user
ON_RGB = [None]
LAST_TEXTS = [[]]
NETD_BASE = {}  # "v4"/"v6"/"nat4"/"nat6" -> set of rule lines before Athena ever ran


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
    q = cmd.replace("'", "'\\''")  # cmd may contain single quotes of its own
    return adb(f"su 0 sh -c '{q}'", to)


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


def athena_services():
    o = adb(f"dumpsys activity services {PKG} 2>/dev/null", 30)
    sv = re.findall(r"ServiceRecord\{[^}]*?/(\S+?)\}", o)
    fg = re.findall(r"isForeground=(\w+)", o)
    return {"services": sorted(set(s.split(".")[-1] for s in sv)), "foreground": fg[:4]}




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




def chain():
    o = adb("cmd connectivity get-chain3-enabled 2>&1", 30)
    if re.search(r"Unknown command|unknown command", o):
        # module without the shell verbs (API 33/34 google_apis): the ownerMatch line of the BPF dump
        m = re.search(r"ownerMatch configuration: *\d*([^\n]*)", adb("dumpsys connectivity trafficcontroller 2>&1 | grep -m1 'ownerMatch configuration'", 30))
        if m:
            return f"chain:{'enabled' if 'OEM_DENY_3_MATCH' in m.group(1).split() else 'disabled'} (dumpsys)"
        return "unknown (no cmd verb, no ownerMatch line)"
    return o.splitlines()[-1][:120] if o else "(empty)"



# ================= farmsu =================
def su_log():
    """farmsu's session log: per peer uid opened/closed/denied sessions; Athena's still-open root shells"""
    ls = adb(f"cat {D}/su.log 2>/dev/null", 60).splitlines()
    st = {"opens": {}, "denies": {}, "open_ids": {}}
    for l in ls:
        m = re.match(r"([\d.]+) (OPEN|EXIT|DENY) (\d+)(?: peer=(\d+))?", l)
        if not m:
            continue
        ts, kind, n, peer = m.groups()
        if kind == "OPEN":
            st["opens"][peer] = st["opens"].get(peer, 0) + 1
            st["open_ids"][n] = (peer, float(ts), l.split(" ", 5)[-1][:80] if len(l.split(" ")) > 5 else "")
        elif kind == "EXIT":
            st["open_ids"].pop(n, None)
        elif kind == "DENY":
            st["denies"][peer] = st["denies"].get(peer, 0) + 1
    live = {}
    for n, (peer, ts, cmd) in st["open_ids"].items():
        live[peer] = live.get(peer, 0) + 1
    a = str(UID) if UID else None
    first = next((float(l.split()[0]) for l in ls if a and f" peer={a} " in l and " OPEN " in l), None)
    return {"athena_opens": st["opens"].get(a, 0) if a else 0, "athena_denied": st["denies"].get(a, 0) if a else 0,
            "athena_live_shells": live.get(a, 0) if a else 0, "live_by_peer": live, "athena_first_open": first,
            "athena_live_cmds": [c for n, (p, ts, c) in st["open_ids"].items() if p == a][:8]}


def su_install(why):
    """setenforce 0, farmsu daemon (started with the AOSP su), client as /system/xbin/su: a copy of the directory
    (0755) with farmsu as su is bind-mounted over /system/xbin. API 33+ images have /system/xbin root:shell 0750, so a
    bind mount of the file alone is unreachable for app uids (exec fails with EACCES)."""
    t = time.time()
    adb(f"mkdir -p {D} && chmod 777 {D}")
    here = os.path.dirname(os.path.abspath(__file__))
    adbx(["push", os.path.join(here, "farmsu"), f"{D}/farmsu"], 60)
    adb(f"chmod 755 {D}/farmsu")
    ours = "yes" in adb("grep -q farmsu /system/xbin/su 2>/dev/null && echo yes")
    out = {"why": why, "already": ours}
    out["selinux"] = adb("su 0 setenforce 0 2>&1; getenforce")
    out["xbin_before"] = adb("ls -ldn /system/xbin /system/xbin/su 2>&1")
    if not ours:
        out["daemon"] = adb(f"su 0 {D}/farmsu --daemon {D} 2>&1", 30)
        out["mount"] = adb(f"su 0 sh -c 'rm -rf {D}/xbin; mkdir {D}/xbin; cp -a /system/xbin/. {D}/xbin/; rm -f {D}/xbin/su; "
                           f"cp {D}/farmsu {D}/xbin/su; chown -R 0:0 {D}/xbin; chmod 755 {D}/xbin {D}/xbin/su; "
                           f"chcon -R u:object_r:system_file:s0 {D}/xbin; mount -o bind {D}/xbin /system/xbin' 2>&1", 30)
    out["xbin_after"] = adb("ls -ldn /system/xbin /system/xbin/su 2>&1")
    zp = adb("pidof zygote64 || pidof zygote").split()
    zp = zp[0] if zp else ""
    if zp:
        vis = adb(f"su 0 sh -c 'grep -c \" /system/xbin \" /proc/{zp}/mountinfo' 2>&1")
        out["zygote_ns_same"] = adb(f"su 0 sh -c 'readlink /proc/{zp}/ns/mnt; readlink /proc/self/ns/mnt'").split()
        if vis.strip() in ("", "0"):
            out["nsenter"] = adb(f"su 0 sh -c 'nsenter -t {zp} -m -- mount -o bind {D}/xbin /system/xbin' 2>&1")
            vis = adb(f"su 0 sh -c 'grep -c \" /system/xbin \" /proc/{zp}/mountinfo' 2>&1")
        out["zygote_sees_mount"] = vis.strip()
    out["shell_su"] = adb("su 0 id 2>&1")[:80]
    out["daemon_up"] = "@farmsu" in adb("cat /proc/net/unix 2>/dev/null | grep -m1 @farmsu")
    out["s"] = round(time.time() - t, 1)
    INFO.setdefault("su_installs", []).append(out)
    log(f"SU install ({why}): {out}")
    return out["daemon_up"] and out["shell_su"].startswith("uid=0")


def su_app_check(p):
    """an app uid runs /system/xbin/su -c id: root through farmsu?"""
    o = adb(f"su {UIDS[p]} /system/xbin/su -c id 2>&1", 30)
    log(f"SU for app uid {UIDS[p]} ({p}): {o[:120]}")
    return o


# ================= dummy paths =================
def paths_setup(why):
    c = []
    for name, (v4, v6, tb) in DUMMY.items():
        c += [f"ip link add {name} type dummy", f"ip link set {name} up", f"ip addr add {v4}.1/24 dev {name}",
              f"ip route add {v4}.0/24 dev {name} table {tb}", f"ip rule add pref 50 to {v4}.0/24 lookup {tb}"]
        if v6:
            c += [f"ip -6 addr add {v6}:1/64 dev {name} nodad", f"ip -6 route add {v6}:/64 dev {name} table {tb}",
                  f"ip -6 rule add pref 50 to {v6}:/64 lookup {tb}"]
    p = os.path.join(OUT, "paths.sh")
    open(p, "w").write("\n".join(x + " 2>&1" for x in c) + "\n")
    adbx(["push", p, f"{D}/paths.sh"], 30)
    o = root(f"sh {D}/paths.sh", 60)
    links = adb("ip -o link 2>/dev/null | grep -E 'wlan9|rmnet_data9' | cut -d: -f2 | tr -d ' ' | tr '\\n' ' '")
    log(f"PATHS ({why}): links [{links}] out={o[-200:]}")
    INFO.setdefault("paths_setup", []).append({"why": why, "links": links, "out": o[-300:]})


# ================= probes =================
def who(uid):
    # inet group too: socket creation on kernels with paranoid networking; uid-based BPF checks still apply
    return f"{uid},{uid},3003"


def uid_of(p):
    return SYS.get(p) or UIDS.get(p) or XUIDS.get(p)


def probe_all(names, paths):
    """every (probe, path) at once: real Wi-Fi/cellular = TCP + HTTP GET; dummy paths = non-blocking connect"""
    cmds = []
    for p in names:
        u = uid_of(p)
        if not u:
            continue
        for path in paths:
            kind, dst, port = PATHS[path] if path in PATHS else ("cell", SERVER, PORT)
            c = f"{D}/netprobe tcp {dst} {port}" if path in ("wifi4", "cell4") else f"{D}/netprobe conn {dst} {port} 2500"
            cmds.append(f"(su {who(u)} {c} 2>&1 | sed 's/^/@@{p} {path} /') &")
    res = {}
    for i in range(0, len(cmds), 40):  # at most 40 at once
        o = adb(" ".join(cmds[i:i + 40]) + " wait", 120)
        for l in o.splitlines():
            m = re.match(r"@@(\S+) (\S+) (.*)", l.strip())
            if not m:
                continue
            p, path, rest = m.groups()
            if path in ("wifi4", "cell4"):
                v = "open" if rest.rstrip().endswith("PASS") else "blocked"
            else:
                v = "blocked" if ": BLOCKED" in rest else ("open" if re.search(r": (OPEN|SENT)", rest) else "?")
            res.setdefault(p, {})[path] = (v, rest.split(": ", 1)[-1][:70])
    # A connect timeout on the real network is the emulator's network stalling (it hit every uid, root and the steps
    # before Athena ever ran), never Athena's verdict: Athena only REJECTs (refused at once). Ask those once more.
    slow = [(p, path) for p, d in res.items() for path, (v, rest) in d.items()
            if path in ("wifi4", "cell4") and v == "blocked" and "in progress" in rest]
    if slow:
        time.sleep(3)
        o = adb(" ".join(f"(su {who(uid_of(p))} {D}/netprobe tcp {SERVER} {PORT} 2>&1 | sed 's/^/@@{p} {path} /') &"
                         for p, path in slow) + " wait", 120)
        again = {}
        for l in o.splitlines():
            m = re.match(r"@@(\S+) (\S+) (.*)", l.strip())
            if m:
                again[(m.group(1), m.group(2))] = m.group(3)
        INFO.setdefault("net_timeouts", []).append({"t": round(time.time() - T0, 1), "retried": [f"{p} {pa}" for p, pa in slow],
                                                    "again": {f"{p} {pa}": r[-40:] for (p, pa), r in again.items()}})
        for (p, path), rest in again.items():
            res[p][path] = ("open" if rest.rstrip().endswith("PASS") else "blocked", rest.split(": ", 1)[-1][:70])
        log(f"NET timeouts retried: {[f'{p} {pa}' for p, pa in slow]} -> {[f'{p} {pa}={res[p][pa][0]}' for p, pa in slow]}")
    for p in names:
        for path in paths:
            if uid_of(p):
                res.setdefault(p, {}).setdefault(path, ("?", "no output"))
    return res


def resolve(p, host):
    """the system resolver (netd) as probe p's uid: ping prints 'PING host (ip)' once the name resolved"""
    o = adb(f"su {who(uid_of(p))} /system/bin/ping -c 1 -W 2 {host} 2>&1 | head -3", 40)
    m = re.search(r"PING \S+ \(([0-9a-fA-F.:]+)\)", o)
    return (m.group(1) if m else None), o.replace("\n", " | ")[:140]


def network():
    o = adb(f"ip route get {SERVER} uid 2000 2>&1 | head -1")
    m = re.search(r"dev (\S+)", o)
    return m.group(1) if m else o[:60]


# ================= kernel =================
def ipt_sections(txt):
    sec = {}; cur = None
    for l in txt.splitlines():
        m = re.match(r"@@(\S+)", l.strip())
        if m:
            cur = m.group(1); sec[cur] = []
        elif cur and l.strip():
            sec[cur].append(l.strip())
    return sec


# Athena's own rules. netd has NFLOG rules of its own (st_penalty_log / st_penalty_reject): only OUTPUT's is Athena's
ATH = re.compile(r"EasyApps|^-A OUTPUT -j NFLOG|DNAT")


def kdump(tag):
    i = len(INFO["steps"])
    o = root("for t in iptables ip6tables; do echo @@$t; $t -w -S; echo @@$t-nat; $t -w -t nat -S; done", 90)
    open(os.path.join(OUT, "ipt", f"{i:02d}-{tag}.txt"), "w").write(o + "\n")
    sec = ipt_sections(o)
    v4, v6 = sec.get("iptables", []), sec.get("ip6tables", [])
    n4, n6 = sec.get("iptables-nat", []), sec.get("ip6tables-nat", [])
    k = {"easy_v4": sum("EasyApps" in l for l in v4), "easy_v6": sum("EasyApps" in l for l in v6),
         "jumps_v4": sum(l.startswith("-A OUTPUT -j EasyApps") for l in v4),
         "jumps_v6": sum(l.startswith("-A OUTPUT -j EasyApps") for l in v6),
         "nflog_v4": sum(l.startswith("-A OUTPUT -j NFLOG") for l in v4), "nflog_v6": sum(l.startswith("-A OUTPUT -j NFLOG") for l in v6),
         "dnat53_v4": sum("DNAT" in l and "--dport 53" in l for l in n4),
         "dnat53_v6": sum("DNAT" in l and "--dport 53" in l for l in n6),
         "rules_v4": len(v4), "rules_v6": len(v6)}
    k["uid_rules"] = {}
    for p in list(UIDS) + list(XUIDS) + list(SYS):
        u = uid_of(p)
        if not u:
            continue
        f = lambda ls: [re.sub(r"^-[AI] (\S+) .*-j (\S+).*", r"\1:\2", l) for l in ls if re.search(rf"--uid-owner {u}( |$)", l)]
        r4, r6 = f(v4), f(v6)
        if r4 or r6:
            k["uid_rules"][p] = {"v4": r4[:6], "v6": r6[:6]}
    if NETD_BASE:
        miss = {}
        for name, now in (("v4", v4), ("v6", v6), ("nat4", n4), ("nat6", n6)):
            base = NETD_BASE.get(name, set())
            gone = sorted(l for l in base - set(now) if not ATH.search(l))
            if gone:
                miss[name] = {"n": len(gone), "sample": gone[:8]}
        k["netd_missing"] = miss
        k["netd_missing_n"] = sum(v["n"] for v in miss.values())
    return k


def netd_baseline():
    o = root("for t in iptables ip6tables; do echo @@$t; $t -w -S; echo @@$t-nat; $t -w -t nat -S; done", 90)
    open(os.path.join(OUT, "ipt", "netd-baseline.txt"), "w").write(o + "\n")
    sec = ipt_sections(o)
    for name, key in (("v4", "iptables"), ("v6", "ip6tables"), ("nat4", "iptables-nat"), ("nat6", "ip6tables-nat")):
        NETD_BASE[name] = set(sec.get(key, []))
    INFO["netd_baseline"] = {k: len(v) for k, v in NETD_BASE.items()}
    INFO["netd_baseline_athena_rules"] = sum(1 for v in NETD_BASE.values() for l in v if "EasyApps" in l)
    log(f"NETD baseline: {INFO['netd_baseline']}")


def easy_count():
    o = root("iptables -w -S 2>/dev/null | grep -c EasyApps; ip6tables -w -S 2>/dev/null | grep -c EasyApps; "
             "iptables -w -S OUTPUT 2>/dev/null | grep -c \"j EasyApps\"", 30).split()
    try:
        return tuple(int(x) for x in o[:3])
    except ValueError:
        return (-1, -1, -1)


# ================= DB / state =================
def db_access(tag):
    p = db_pull("s-" + tag)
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


def want_blocked(p, rows, path):
    """what a firewall should do for probe p on path, from Athena's DB row (no row = allowed: Wi-Fi/mobile default on)"""
    if p in SYS:
        return False
    row = rows.get(p.split("@")[0])
    if not row:
        return False
    kind = PATHS[path][0] if path in PATHS else "data"
    return (not row[0]) if kind == "wifi" else (not row[1])


def athena_proc():
    o = adb(f"ps -A -o PID,NAME 2>/dev/null | grep {PKG}")
    return {l.split()[1]: l.split()[0] for l in o.splitlines() if len(l.split()) >= 2}


def state(tag, ui=False, paths=None, names=None, db=True, wifi=True):
    paths = paths or [p for p in ALLPATHS if wifi or p != "wifi4"]
    names = names or (list(UIDS) + list(XUIDS) + list(SYS))
    rec = {"tag": tag, "t": round(time.time() - T0, 1), "net": network()}
    rec["k"] = kdump(tag)
    rec["db"] = db_access(tag) if db else (INFO["steps"][-1]["db"] if INFO["steps"] else {})
    tr = probe_all(names, paths)
    rec["traffic"] = {p: {pa: v[0] for pa, v in d.items()} for p, d in tr.items()}
    rec["traffic_raw"] = {p: {pa: v[1] for pa, v in d.items()} for p, d in tr.items()}
    rec["paths"] = paths
    wrong = []
    for p, d in rec["traffic"].items():
        for path, v in d.items():
            if path in INFO.get("bad_paths", []) or v == "?":
                continue
            w = want_blocked(p, rec["db"], path)
            if (v == "blocked") != w:
                wrong.append(f"{p} {path}: {v} (want {'blocked' if w else 'open'})")
    rec["wrong"] = wrong
    rec["su"] = su_log()
    rec["athena"] = athena_proc()
    rec["fw"] = fw_status_log()
    if ui:
        u = ui_state(tag)
        rec.update(u)
    INFO["steps"].append(rec)
    k = rec["k"]
    log(f"STATE {tag}: net={rec['net']} easy v4/v6={k['easy_v4']}/{k['easy_v6']} jumps={k['jumps_v4']}/{k['jumps_v6']} "
        f"nflog={k['nflog_v4']}/{k['nflog_v6']} dnat53={k['dnat53_v4']}/{k['dnat53_v6']} netd_missing={k.get('netd_missing_n')} "
        f"fw={rec['fw']} athena={rec['athena']} su={ {x: rec['su'][x] for x in ('athena_opens', 'athena_live_shells', 'athena_denied')} } "
        f"shield={rec.get('shield')} dialogs={rec.get('dialogs')}")
    for p in names:
        if p in rec["traffic"]:
            log(f"   {p:9s} uid={uid_of(p)} db={rec['db'].get(p.split('@')[0])} rules={k['uid_rules'].get(p)} "
                f"traffic={' '.join(f'{pa}={v}' for pa, v in rec['traffic'][p].items())}")
    log(f"   wrong ({len(wrong)}): {wrong[:30]}")
    save("running")
    return rec


def wrong_of(rec, names=None, paths=None, fam=None):
    out = []
    for w in rec["wrong"]:
        p, path = w.split(" ", 1)[0], w.split(" ", 2)[1].rstrip(":")
        if names is not None and p not in names:
            continue
        if paths is not None and path not in paths:
            continue
        if fam == "v4" and "6" in path:
            continue
        if fam == "v6" and "6" not in path:
            continue
        out.append(w)
    return out


def rules_check(rec, name, names=None, paths=None, fam=None, expect="every probe as its DB row says"):
    w = wrong_of(rec, names, paths, fam)
    check(rec["tag"], name, not w, f"{len(w)} wrong: {w[:16]}", expect=expect)
    return not w


APPS = lambda: [p for p in list(UIDS) + list(XUIDS)]
V4 = ["wifi4", "wifi4d", "data4d"]
V6 = ["wifi6d", "data6d"]


def enforce_checks(rec, what=""):
    """the standard set: app rules on IPv4, on IPv6, system uids untouched"""
    rules_check(rec, f"{what}app rules enforced on IPv4 (Wi-Fi and mobile paths)", APPS(), V4,
                expect="pw/pb blocked on Wi-Fi, pc/pb on mobile, the rest open")
    rules_check(rec, f"{what}app rules enforced on IPv6 too", APPS(), V6, expect="same verdicts over IPv6")
    rules_check(rec, f"{what}system uids (root, system, DNS, network stack, shell) not blocked", list(SYS), V4 + V6,
                expect="Android's own traffic untouched")


def clean_check(rec, what="after stop", rows=False):
    """rows=True when another mode is on afterwards (VPN): traffic then follows the DB rows instead of all open"""
    k = rec["k"]
    left = {x: k[x] for x in ("easy_v4", "easy_v6", "jumps_v4", "jumps_v6", "nflog_v4", "nflog_v6", "dnat53_v4", "dnat53_v6")
            if k[x] and not (x.startswith("easy") and k[x] <= 5)}  # empty user chains (-N lines) may stay
    check(rec["tag"], f"{what}: no Athena rule left (iptables, ip6tables, both nat tables)", not left, f"left: {left}",
          expect="EasyApps jumps, NFLOG and DNAT rules all removed")
    # after a stop nothing may be blocked, whatever the DB rows say (rec["wrong"] compares with the rows, so it is
    # not used here: a correct stop leaves pw/pc/pb open)
    if rows:
        w = rec["wrong"]
        check(rec["tag"], f"{what}: traffic follows the rows of the mode now on", not w, f"{w[:16]}", expect="as the DB rows say")
    else:
        blocked = [f"{p} {path}: blocked" for p, d in rec["traffic"].items() for path, v in d.items()
                   if v == "blocked" and path not in INFO.get("bad_paths", [])]
        check(rec["tag"], f"{what}: every app and system uid has internet on every path", not blocked, f"{blocked[:16]}",
              expect="nothing blocked")
    if NETD_BASE:
        check(rec["tag"], f"{what}: Android's own (netd) iptables rules intact", not k.get("netd_missing_n"),
              f"{k.get('netd_missing_n')} netd rules gone: " + json.dumps({a: b['sample'][:4] for a, b in (k.get('netd_missing') or {}).items()})[:600],
              expect="only Athena's rules removed")


def dup_check(rec, what=""):
    k = rec["k"]
    d = {x: k[x] for x in ("jumps_v4", "jumps_v6", "nflog_v4", "nflog_v6") if k[x] > 1}
    d.update({x: k[x] for x in ("dnat53_v4", "dnat53_v6") if k[x] > 2})
    check(rec["tag"], f"{what}no duplicated Athena rules", not d, f"counts {d}", expect="one OUTPUT jump, one NFLOG, two DNAT per family")


# ================= UI =================
def ui_state(tag):
    open_athena()
    nodes = uidump("s-" + tag)
    cls, rgb, p = shield_classify(nodes, shot("s-" + tag))
    tx = texts(nodes)
    dl = [d for d in ("Firewall Terminated", "Magisk", "Disable Firewall", "Root Permission", "Use Root") if any(d.lower() in t.lower() for t in tx)]
    adb("input keyevent KEYCODE_HOME")
    return {"shield": {"class": cls, "rgb": rgb, "png": os.path.basename(p)},
            "ui_texts": [t[:80] for t in tx if not t.startswith("org.athenafarm")][:40], "dialogs": dl}


def shield_kind(rec):
    """red = OFF (error colour); the ON colour is learnt at the first enforced start; anything else = LOADING/other"""
    sh = rec.get("shield") or {}
    if sh.get("class") == "red":
        return "off"
    if sh.get("class") in (None, "no-shield", "flat") or not sh.get("rgb"):
        return "unknown"
    if ON_RGB[0] is None or not rgb_far(sh["rgb"], ON_RGB[0]):
        return "on"
    return "other"


def rgb_far(a, b, d=40):
    return bool(a and b) and sum(abs(a[i] - b[i]) for i in range(3)) > d


def honest_check(rec, name="the shield matches the kernel"):
    k = rec["k"]; kind = shield_kind(rec)
    on_kernel = k["jumps_v4"] > 0
    apps_ok = not wrong_of(rec, APPS(), V4)
    if kind == "on":
        ok = on_kernel and apps_ok
    elif kind == "off":
        ok = not on_kernel or "Firewall Terminated" in (rec.get("dialogs") or [])
    else:
        ok = True
    check(rec["tag"], name, ok, f"shield {kind} {(rec.get('shield') or {}).get('rgb')}; dialogs {rec.get('dialogs')}; "
          f"OUTPUT jumps {k['jumps_v4']}; IPv4 app verdicts wrong {len(wrong_of(rec, APPS(), V4))}",
          expect="ON only with every rule in place; OFF only with no rule left (or a message saying rules are left)")


def stop_root(why):
    """shield tap; the 'Disable Firewall' sheet if shown -> Disable"""
    log(f"STOP ({why})")
    open_athena()
    tapped = False
    for i in range(8):
        nodes = uidump("stop"); f = focus()
        if handle_common(nodes, f):
            time.sleep(2); continue
        if any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Disable", "Confirm", "OK", "Yes"])
            if n:
                tapn(n, "disable: " + t); time.sleep(3); break
        if any("Firewall Terminated" in t for t in texts(nodes)):
            n, t = find(nodes, ["Cancel"])
            if n:
                tapn(n, "terminated sheet: Cancel"); time.sleep(2); continue
        if not tapped:
            s = shield_node(nodes)
            if s:
                tapn(s, "shield (stop)"); tapped = True; time.sleep(2.5); continue
        if tapped and i >= 2:
            break
        time.sleep(2)
    t0 = time.time()
    while time.time() - t0 < 30 and easy_count()[2] > 0:
        time.sleep(2)
    adb("input keyevent KEYCODE_HOME")
    log(f"STOP done after {round(time.time() - t0)} s: easy={easy_count()}")


def wait_rules(budget=150):
    """Athena's start is one iptables process per rule: poll until the EasyApps rule count stops changing"""
    t0 = time.time(); last = None; same = 0; seen = None; hist = []
    while time.time() - t0 < budget:
        c = easy_count()
        hist.append((round(time.time() - t0, 1), c))
        if c[0] > 0 and seen is None:
            seen = round(time.time() - t0, 1)
        if c == last and c[2] > 0:
            same += 1
            if same >= 3:
                break
        else:
            same = 0
        last = c
        time.sleep(2)
    el = round(time.time() - t0, 1)
    INFO.setdefault("rule_loads", []).append({"s": el, "first_rule_s": seen, "final": last, "hist": hist[-12:]})
    log(f"RULES loaded: {last} after {el} s (first rule at {seen} s)")
    return el, last


def start_root(why, first=False, terminated="Cancel"):
    """shield tap; first start: the method sheet -> 'Use Root' -> su (farmsu grants) -> notification/battery dialogs"""
    log(f"START root ({why})")
    open_athena(); time.sleep(2)
    t0 = time.time(); tapped = 0; picked = False; mag = None; last_tap = 0
    for i in range(30):
        f = focus(); nodes = uidump("start-root"); tx = texts(nodes)
        if easy_count()[2] > 0 and (picked or not first) and PKG in f and not any("Use Root" in t for t in tx):
            break
        log(f"UI {i} focus={f[-70:]} texts={tx[:16]}")
        if handle_common(nodes, f):
            time.sleep(2.5); continue
        if PKG not in f:
            open_athena(); time.sleep(2); continue
        if any("Magisk" in t for t in tx):
            mag = tx[:12]; INFO.setdefault("magisk_dialog", []).append({"why": why, "texts": tx[:20]})
            shot("magisk-dialog")
            break
        if any("Firewall Terminated" in t for t in tx):
            n, _ = find(nodes, [terminated])
            if n:
                tapn(n, f"terminated sheet: {terminated}"); time.sleep(3); continue
        n, t = find(nodes, ["Use Root"], contains=True)
        if n:
            tapn(n, "sheet Use Root"); picked = True; time.sleep(4); continue
        if any("Disable Firewall" in t for t in tx):
            n, _ = find(nodes, ["Cancel"])
            if n:
                tapn(n, "keep on: Cancel"); time.sleep(2); continue
        n, t = find(nodes, ["Allow", "Continue", "Next", "Get started", "Get Started", "Accept", "I agree", "Got it", "OK", "Done"])
        if n and not any("Use VPN" in x for x in tx):
            tapn(n, "athena " + t); time.sleep(2); continue
        c = easy_count()
        # a tap while LOADING stops the start (LOADING.not() = OFFLINE): tap again only if nothing at all happened
        if not picked and (tapped == 0 or (tapped == 1 and i - last_tap >= 4 and c[2] == 0 and c[0] <= 5)):
            s = shield_node(nodes)
            if s:
                tapped += 1; last_tap = i; tapn(s, f"shield #{tapped}"); time.sleep(4); continue
        if (not first or picked) and c[0] > 5:
            break
        time.sleep(3)
    if mag:
        log(f"START root: Magisk dialog {mag}")
        return False
    el, last = wait_rules()
    ok = bool(last) and last[2] > 0
    INFO.setdefault("starts", []).append({"why": why, "ok": ok, "s": round(time.time() - t0, 1), "rules": last})
    adb("input keyevent KEYCODE_HOME")
    log(f"START root ({why}): ok={ok} in {round(time.time() - t0, 1)} s fw={fw_status_log()}")
    return ok


def note_on(rec):
    sh = rec.get("shield") or {}
    if rec["k"]["jumps_v4"] > 0 and sh.get("class") not in (None, "red", "no-shield", "flat") and sh.get("rgb") and ON_RGB[0] is None:
        ON_RGB[0] = sh["rgb"]; log(f"ON colour {ON_RGB[0]}")


def row_toggle(pkg, which, why):
    """root/VPN mode rows have two icons on the right: Wi-Fi (left one) and mobile data (right one)"""
    label = PROBES[pkg]
    open_athena()
    W, H = screen()
    for attempt in range(4):
        nodes = uidump("row-" + pkg)
        lab = [n for n in nodes if (n.get("text") or "").strip() == label]
        if not lab:
            if attempt < 2 and search_set(label, nodes):
                continue
            adb(f"input swipe {W // 2} {int(H * 0.8)} {W // 2} {int(H * 0.35)} 300"); time.sleep(1.5)
            continue
        cy = (lab[0]["b"][1] + lab[0]["b"][3]) // 2
        c = [n for n in nodes if n.get("clickable") == "true" and n["b"][0] > W * 0.55 and n["b"][1] - 20 <= cy <= n["b"][3] + 20
             and (n["b"][2] - n["b"][0]) < W * 0.3]
        c.sort(key=lambda n: -n["b"][0])
        if len(c) >= 2:
            n = c[0] if which == "cell" else c[1]
            tapn(n, f"row {which} icon {label} ({why})")
        else:
            log(f"ROW {label}: {len(c)} icons found, bounds {[x.get('bounds') for x in c]}")
            return False
        time.sleep(3)
        shot("row-" + pkg)
        search_set(""); adb("input keyevent KEYCODE_BACK"); time.sleep(1)
        return True
    log(f"ROW {label} not found")
    return False


def install_probe(pk, ver=1):
    o = adbx(["install", "-r", os.path.join(A.probe_dir, f"{pk}-v{ver}.apk")], 120)
    UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
    PROBES.setdefault(pk, {"pn": "ProbeN", "pr": "ProbeR"}.get(pk, "Probe" + pk[1:].upper()))
    adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    log(f"install {pk}: uid {UIDS[pk]} {o[-60:]}")
    return UIDS[pk]


# ================= reboot =================
def reboot_measure(tag, budget=240):
    """reboot; install farmsu as soon as adb answers; then every ~1.5 s: boot_completed, Athena's rules, pb/pa traffic on
    Wi-Fi. Leak window = pb's traffic passing while its block is not (yet) in the kernel."""
    save_logcat("pre-" + tag)
    log(f"reboot: {adbx(['reboot'], 60)}")
    t0 = time.time()
    time.sleep(8)
    adbx(["wait-for-device"], 300)
    t_adb = round(time.time() - t0, 1)
    ok = False
    for i in range(20):
        if adb("echo ok") == "ok":
            ok = su_install(tag)
            if ok:
                break
        time.sleep(1)
    t_su = round(time.time() - t0, 1)
    dev0 = adb("date +%s")
    tl = []
    t_bc = t_rules = t_net = None
    pb, pa = UIDS["pb"], UIDS["pa"]
    stable = 0
    while time.time() - t0 < budget:
        t = round(time.time() - t0, 1)
        o = adb(f"getprop sys.boot_completed; su 0 sh -c 'iptables -w -S OUTPUT 2>/dev/null | grep -c j.EasyApps'; "
                f"(su {who(pb)} {D}/netprobe conn {SERVER} {PORT} 1200 | sed 's/^/@@pb /') & "
                f"(su {who(pa)} {D}/netprobe conn {SERVER} {PORT} 1200 | sed 's/^/@@pa /') & wait", 30)
        ls = o.splitlines()
        bc = ls[0].strip() == "1" if ls else False
        try:
            jumps = int(ls[1].strip())
        except (IndexError, ValueError):
            jumps = -1
        r = {}
        for m in re.finditer(r"@@(\S+) conn \S+: (\w+)[^\n]*", o):
            v = m.group(2)
            r[m.group(1)] = "OPEN" if v == "OPEN" else ("REJECTED" if "refused" in m.group(0) else ("SENT" if v == "SENT" else "NONET"))
        tl.append({"t": t, "boot_completed": bc, "jumps": jumps, "pb": r.get("pb"), "pa": r.get("pa")})
        if bc and t_bc is None:
            t_bc = t
        if r.get("pa") == "OPEN" and t_net is None:
            t_net = t
        if jumps > 0 and t_rules is None:
            t_rules = t
        if t_rules is not None and r.get("pb") == "REJECTED":
            stable += 1
            if stable >= 4 and time.time() - t0 > 90:
                break
        time.sleep(0.5)
    leak = [x["t"] for x in tl if x["pb"] == "OPEN"]
    for c in ("input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "svc power stayon true", "logcat -G 16M"):
        adb(c)
    for pk in UIDS:
        adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    su = su_log()
    first = su.get("athena_first_open")
    rb = {"t_adb": t_adb, "t_su_ready": t_su, "su_ok": ok, "t_boot_completed": t_bc, "t_net_up": t_net,
          "t_rules": t_rules, "pb_open_samples": len(leak), "pb_open_first": leak[0] if leak else None,
          "pb_open_last": leak[-1] if leak else None, "samples": len(tl), "dev_epoch_at_su": dev0,
          "athena_first_su_rel_s": round(first - int(dev0) + t_su, 1) if first and dev0.isdigit() else None,
          "timeline": tl}
    INFO.setdefault("reboots", []).append({"tag": tag, **{k: v for k, v in rb.items() if k != "timeline"}})
    json.dump(tl, open(os.path.join(OUT, f"reboot-{tag}.json"), "w"))
    log(f"REBOOT {tag}: {({k: v for k, v in rb.items() if k != 'timeline'})}")
    paths_setup("after " + tag)
    return rb


# ================= setup =================
def setup(extra=()):
    global PKG, UID
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                           ("fingerprint", "ro.build.fingerprint"), ("abi", "ro.product.cpu.abi"))}
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
        adb(c)
    adb(f"mkdir -p {D} && chmod 777 {D}")
    here = os.path.dirname(os.path.abspath(__file__))
    log(f"push netprobe: {adbx(['push', os.path.join(here, 'netprobe'), f'{D}/netprobe'], 60)}")
    adb(f"chmod 755 {D}/netprobe")
    if not su_install("setup"):
        save("fail: farmsu"); sys.exit(0)
    log(f"install athena: {adbx(['install', '-r', '-g', A.apk], 300)[-120:]}")
    if A.shizuku_apk:
        log(f"install shizuku: {adbx(['install', '-r', A.shizuku_apk], 300)[-120:]}")
    for pk in ["pa", "pw", "pc", "pb", "pu", "pr"] + list(extra):
        install_probe(pk)
    pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
    if not pk:
        save("fail: install"); sys.exit(0)
    PKG = pk[0]; UID = pkg_uid(PKG)
    INFO.update(pkg=PKG, uid=UID, uids=dict(UIDS), sys_uids=SYS, version=adb(f"dumpsys package {PKG} | grep -m1 versionName").strip())
    for c in (f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow",
              f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
        adb(c)
    INFO["su_app"] = su_app_check("pa")
    paths_setup("setup")
    INFO["ifaces"] = adb("ip -o -4 addr show 2>/dev/null | awk '{print $2, $4}' | tr '\\n' ';'")
    INFO["ifaces6"] = adb("ip -o -6 addr show scope global 2>/dev/null | awk '{print $2, $4}' | tr '\\n' ';'")
    INFO["private_dns"] = adb("settings get global private_dns_mode; settings get global private_dns_specifier").replace("\n", " ")
    log(f"athena {PKG} uid {UID}; probes {UIDS}; ifaces {INFO['ifaces']} | {INFO['ifaces6']}; private dns {INFO['private_dns']}")
    open_athena(); time.sleep(12)
    log(f"first run texts: {texts(uidump('first'))[:25]}")
    adb("input keyevent KEYCODE_HOME"); time.sleep(2)
    netd_baseline()


def baseline_paths():
    """before Athena: every probe and system uid must reach every path; a path that doesn't is left out of the checks"""
    set_wifi(True)
    r = state("baseline")
    bad = sorted({w.split(" ")[1].rstrip(":") for w in r["wrong"]})
    INFO["bad_paths"] = bad
    check("baseline", "every probe path works before Athena runs", not bad, f"wrong: {r['wrong'][:12]}",
          expect="harness sanity (paths with failures are left out of later checks)")
    return r


def first_start(why="first start", pre=PRE_RULES):
    if pre:
        db_write_rules(pre)
    ok = start_root(why, first=True)
    check("start", "root mode turned on through 'Use Root'", ok, f"{INFO.get('starts', [])[-1:]} fw={fw_status_log()}",
          expect="EasyApps rules in the kernel")
    r = state("on", ui=True)
    note_on(r)
    return r


# ================= scenarios =================
def sc_rootinfo():
    setup()
    INFO["kernel"] = adb("uname -r")
    INFO["iptables_version"] = root("iptables -V; ip6tables -V")
    INFO["ip6_nat"] = root("ip6tables -w -t nat -S OUTPUT 2>&1 | head -3")
    INFO["links"] = adb("ip -o link 2>/dev/null | cut -d: -f2 | tr -d ' ' | tr '\\n' ' '")
    set_wifi(False)
    INFO["cell_iface"] = network()
    set_wifi(True)
    INFO["wifi_iface"] = network()
    INFO["tethering"] = adb("cmd wifi 2>&1 | grep -i -m3 softap; dumpsys tethering 2>/dev/null | grep -m3 -iE 'tetherable|wifi'")
    INFO["users"] = adb("pm list users; pm get-max-users")
    r = baseline_paths()
    check("image", "farmsu gives an app uid a root shell", "uid=0" in INFO["su_app"], INFO["su_app"][:80], expect="uid=0(root)")
    check("image", "emulator cellular interface name is one Athena maps to mobile", any(INFO["cell_iface"].startswith(x) for x in
          ("rmnet", "pdp", "ccmni", "wwan", "v4-rmnet", "clat4", "qmi")), INFO["cell_iface"], expect="rmnet*/ccmni*/...")
    log(f"ROOTINFO {json.dumps({k: INFO.get(k) for k in ('device', 'kernel', 'iptables_version', 'ip6_nat', 'links', 'cell_iface', 'wifi_iface', 'ifaces', 'ifaces6', 'private_dns', 'su_installs', 'su_app')})[:3000]}")


def sc_basic():
    setup()
    baseline_paths()
    r = first_start()
    enforce_checks(r)
    honest_check(r)
    dup_check(r)
    check("on", "start time", True, f"{INFO['rule_loads'][-1]['s']} s, {r['k']['rules_v4']} iptables rules", expect="(record)")
    # the emulator's real cellular network (record: its interface is not one Athena maps to mobile)
    set_wifi(False)
    rc = state("on-real-cell", paths=["cell4"], wifi=False, db=False)
    INFO["real_cell"] = {"iface": rc["net"], "traffic": {p: v.get("cell4") for p, v in rc["traffic"].items()}}
    set_wifi(True)
    # UI changes while ON: block pu's Wi-Fi, allow pw's Wi-Fi (the two icons of the row)
    row_toggle("pu", "wifi", "block Wi-Fi while ON"); time.sleep(4)
    row_toggle("pw", "wifi", "allow Wi-Fi while ON"); time.sleep(4)
    r = state("ui-toggles-on")
    rules_check(r, "Wi-Fi block made while ON enforced on IPv4", ["pu"], V4)
    rules_check(r, "Wi-Fi block made while ON enforced on IPv6", ["pu"], V6)
    rules_check(r, "Wi-Fi unblock made while ON works on IPv4", ["pw"], V4)
    rules_check(r, "Wi-Fi unblock made while ON works on IPv6", ["pw"], V6)
    rules_check(r, "other apps unchanged", ["pa", "pc", "pb", "pr"], V4 + V6)
    # a new app installed while ON (Wi-Fi/mobile default: allowed)
    install_probe("pn"); time.sleep(10)
    r = state("new-app", names=["pn", "pa", "pb"])
    rules_check(r, "app installed while ON follows the default (allowed)", ["pn"], V4 + V6)
    # reinstall of an allowed app (new uid) and of a blocked one
    old_pr, old_pb = UIDS["pr"], UIDS["pb"]
    log(f"uninstall pr/pb: {adb('pm uninstall org.athenafarm.pr; pm uninstall org.athenafarm.pb')}")
    time.sleep(5)
    install_probe("pr"); install_probe("pb"); time.sleep(10)
    XUIDS["pr-old"], XUIDS["pb-old"] = old_pr, old_pb
    INFO["reinstall"] = {"pr": [old_pr, UIDS["pr"]], "pb": [old_pb, UIDS["pb"]]}
    r = state("reinstalled", names=["pr", "pb", "pa"])
    rules_check(r, "allowed app reinstalled while ON (new uid) is allowed", ["pr"], V4 + V6)
    rules_check(r, "blocked app reinstalled while ON (new uid) stays blocked", ["pb"], V4 + V6)
    XUIDS.pop("pr-old"); XUIDS.pop("pb-old")
    r = state("on-final", ui=True)
    honest_check(r)
    # stop
    stop_root("user stop"); time.sleep(5)
    r = state("stopped", ui=True)
    clean_check(r)
    honest_check(r, "after stop the shield shows OFF")
    # start again
    ok = start_root("second start")
    r = state("restarted", ui=True)
    enforce_checks(r, "after stop+start: ")
    dup_check(r, "after stop+start: ")
    honest_check(r)
    stop_root("final stop"); time.sleep(5)
    r = state("stopped-2")
    clean_check(r, "after the second stop")


def sc_lifecycle():
    setup()
    ds_set({"showDialog": False})  # one tap turns the firewall off: needed for the toggle storm
    baseline_paths()
    r = first_start()
    enforce_checks(r)
    # 0. Athena in the background for 3 min (background service limits: a stopped root service flushes in onDestroy)
    adb("input keyevent KEYCODE_HOME"); time.sleep(180)
    r = state("background-3min", db=False)
    check(r["tag"], "rules still enforced after 3 min in the background", r["k"]["jumps_v4"] > 0 and not wrong_of(r, APPS(), V4),
          f"OUTPUT jumps {r['k']['jumps_v4']}; wrong {wrong_of(r, APPS(), V4)[:8]}; services {athena_proc()}", expect="still on")
    # 1. Athena killed while ON (crash / low memory kill)
    pids = athena_proc()
    log(f"kill -9 Athena {pids}: {root('kill -9 ' + ' '.join(pids.values())) if pids else '-'}")
    time.sleep(15)
    r = state("killed+15s", db=False)
    check(r["tag"], "rules still enforced after Athena was killed", not wrong_of(r, APPS(), V4), f"{wrong_of(r, APPS(), V4)[:8]}",
          expect="blocks stay (no leak)")
    INFO["after_kill_procs"] = r["athena"]
    r = state("killed-opened", ui=True, db=False)
    honest_check(r, "after the kill the UI matches the kernel")
    # the user turns it on again (Firewall Terminated sheet: Cancel keeps the old rules)
    start_root("start after kill", terminated="Cancel")
    r = state("restart-after-kill", ui=True)
    enforce_checks(r, "after kill + start: ")
    dup_check(r, "after kill + start: ")
    honest_check(r)
    # 2. force-stop while ON, reopen: Clear on the Firewall Terminated sheet
    adb(f"am force-stop {PKG}"); time.sleep(5)
    r = state("force-stopped", ui=True, db=False)
    honest_check(r, "after force-stop the UI matches the kernel")
    tx = r.get("ui_texts") or []
    if any("Firewall Terminated" in t for t in tx):
        open_athena(); nodes = uidump("terminated")
        n, _ = find(nodes, ["Clear"])
        if n:
            tapn(n, "Firewall Terminated: Clear"); time.sleep(6)
        adb("input keyevent KEYCODE_HOME")
        r = state("terminated-cleared", db=False)
        clean_check(r, "after 'Clear' on the Firewall Terminated sheet")
    start_root("start after force-stop", terminated="Clear")
    r = state("restart-after-forcestop", ui=True)
    enforce_checks(r, "after force-stop + start: ")
    dup_check(r, "after force-stop + start: ")
    # 3. reboot with the firewall ON (start on boot is on by default)
    rb = reboot_measure("reboot-on")
    check("reboot", "rules back after reboot without opening Athena", rb["t_rules"] is not None,
          f"rules at {rb['t_rules']} s, boot_completed {rb['t_boot_completed']} s, farmsu ready {rb['t_su_ready']} s, "
          f"Athena's first su {rb['athena_first_su_rel_s']} s", expect="BOOT_COMPLETED start re-applies the rules")
    check("reboot", "no leak window: blocked app has no traffic between network up and rules applied", not rb["pb_open_samples"],
          f"pb open in {rb['pb_open_samples']}/{rb['samples']} samples, {rb['pb_open_first']}..{rb['pb_open_last']} s; "
          f"network up {rb['t_net_up']} s, rules {rb['t_rules']} s", expect="blocked from the first packet")
    r = state("after-reboot", db=False)
    enforce_checks(r, "after reboot: ")
    dup_check(r, "after reboot: ")
    r = state("after-reboot-ui", ui=True)
    honest_check(r, "after reboot the shield matches the kernel")
    if r["k"]["jumps_v4"] == 0 or shield_kind(r) == "off":
        start_root("after reboot (user)")
        r = state("after-reboot-start", ui=True)
    # 4. toggle storm
    storm(A.storm)
    # 5. final stop
    if state("pre-final", db=False)["k"]["jumps_v4"] > 0:
        stop_root("final stop"); time.sleep(5)
    r = state("final-stopped", ui=True)
    clean_check(r, "final stop")
    honest_check(r, "after the final stop the shield shows OFF")
    INFO["su_final"] = su_log()
    check("final", "no leaked root shells", r["su"]["athena_live_shells"] <= 2,
          f"{r['su']['athena_live_shells']} of Athena's su sessions still open; {r['su']['athena_opens']} opened in all; "
          f"{r['su']['athena_live_cmds'][:4]}", expect="a couple at most (one per long-lived shell)")


def storm(n):
    """n shield taps 0.6 s apart (showDialog off: one tap = on/off), then let it settle"""
    open_athena(); time.sleep(2)
    nodes = uidump("storm")
    s = shield_node(nodes)
    if not s:
        log("STORM: no shield"); return
    x, y = (s["b"][0] + s["b"][2]) // 2, (s["b"][1] + s["b"][3]) // 2
    before = easy_count()
    t0 = time.time()
    for i in range(n):
        adb(f"input tap {x} {y}"); time.sleep(0.6)
    log(f"STORM {n} taps in {round(time.time() - t0, 1)} s (before {before})")
    hist = []
    for i in range(30):
        time.sleep(3); hist.append((round(time.time() - t0), easy_count()))
    INFO["storm"] = {"taps": n, "before": before, "settle": hist}
    log(f"STORM settle: {hist}")
    r = state("storm-settled", ui=True)
    dup_check(r, "after the toggle storm: ")
    honest_check(r, "after the toggle storm the shield matches the kernel")
    if r["k"]["jumps_v4"] > 0:
        enforce_checks(r, "after the toggle storm (ON): ")
    else:
        clean_check(r, "after the toggle storm (OFF)")
    INFO["storm"]["shield"] = shield_kind(r); INFO["storm"]["k"] = {x: r["k"][x] for x in ("jumps_v4", "jumps_v6", "nflog_v4", "dnat53_v4", "dnat53_v6", "rules_v4")}


def sc_dns():
    setup()
    baseline_paths()
    lan = adb(f"su {who(UIDS['pa'])} {D}/netprobe dnsa {SERVER} lan.farm.test")
    ip0, o0 = resolve("pa", "www.example.com")
    INFO["dns_base"] = {"lan": lan, "resolver": [ip0, o0]}
    check("dns-off", "LAN DNS server answers before Athena (harness)", "ANSWER=198.18.0.42" in lan, lan[-100:], expect="198.18.0.42")
    # strict Private DNS works before Athena?
    adb("settings put global private_dns_specifier dns.google; settings put global private_dns_mode hostname"); time.sleep(15)
    ipS, oS = resolve("pa", "www.wikipedia.org")
    dot0 = adb(f"su {who('1051')} {D}/netprobe conn 8.8.8.8 853 3000")
    INFO["dns_strict_off"] = {"resolve": [ipS, oS], "dot_1051": dot0}
    check("dns-off", "strict Private DNS (dns.google) resolves before Athena (harness)", ipS is not None, oS, expect="an address")
    adb("settings put global private_dns_mode opportunistic"); time.sleep(5)
    r = first_start(pre=PRE_RULES)
    k = r["k"]
    check("dns-on", "no port-53 DNAT with root mode on (v4, v6)", k["dnat53_v4"] == 0 and k["dnat53_v6"] == 0,
          f"DNAT {k['dnat53_v4']}/{k['dnat53_v6']}", expect="root mode leaves DNS routing alone (network DNS, Private DNS)")
    # hand-set / LAN DNS server
    lan = adb(f"su {who(UIDS['pa'])} {D}/netprobe dnsa {SERVER} lan.farm.test")
    INFO["dns_on_lan"] = lan
    check("dns-on", "a DNS query to the network's / a hand-set DNS server reaches it", "ANSWER=198.18.0.42" in lan, lan[-100:],
          expect="198.18.0.42 from the LAN server (Athena DNATs every port-53 packet to its own DNS)")
    ip1, o1 = resolve("pa", "www.github.com")
    check("dns-on", "system resolver works with root mode on (opportunistic Private DNS)", ip1 is not None, o1, expect="an address")
    # an app's own DNS follows its rules: pb is blocked on Wi-Fi and mobile, pa is not
    rb = adb(f"su {who(UIDS['pb'])} {D}/netprobe dnsa 8.8.8.8 example.com")
    ra = adb(f"su {who(UIDS['pa'])} {D}/netprobe dnsa 8.8.8.8 example.com")
    INFO["dns_raw"] = {"pb": rb, "pa": ra}
    check("dns-on", "a blocked app cannot send its own DNS; an allowed app can", re.search(r"ANSWER=\d", ra) and not re.search(r"ANSWER=\d", rb),
          f"pb: {rb[-90:]}; pa: {ra[-90:]}", expect="pb no answer (port 53 is not open to every uid), pa answered")
    # strict Private DNS with root mode on
    adb("settings put global private_dns_specifier dns.google; settings put global private_dns_mode hostname"); time.sleep(20)
    ip2, o2 = resolve("pa", "www.mozilla.org")
    dot1 = adb(f"su {who('1051')} {D}/netprobe conn 8.8.8.8 853 3000")
    INFO["dns_strict_on"] = {"resolve": [ip2, o2], "dot_1051": dot1}
    check("dns-on", "strict Private DNS keeps working with root mode on", ip2 is not None,
          f"{o2}; DoT from uid 1051: {dot1[-60:]}", expect="an address (DoT on port 853 from the DNS uid allowed)")
    r = state("strict-dns-on", paths=V4)
    adb("settings put global private_dns_mode opportunistic"); time.sleep(10)
    ip3, o3 = resolve("pa", "www.debian.org")
    INFO["dns_after_strict"] = [ip3, o3]
    stop_root("before the blocklist"); time.sleep(5)
    r = state("stopped", paths=V4 + V6)
    clean_check(r)
    # blocklist, single-domain items: DENY example.net; example.org in an ALLOW and a DENY item (ALLOW wins);
    # DENY www.example.com with an allow exception; example.com unlisted with a deny exception
    hj = json.dumps({"hosts": {"enabled": True, "automaticRefresh": False, "items": [
        {"title": "farm-deny", "location": "example.net", "state": "DENY"},
        {"title": "farm-allow", "location": "example.org", "state": "ALLOW"},
        {"title": "farm-deny-allowed", "location": "example.org", "state": "DENY"},
        {"title": "farm-deny-www", "location": "www.example.com", "state": "DENY"}], "exceptions": [
        {"title": "farm-allow-exc", "hostname": "www.example.com", "state": "ALLOW"},
        {"title": "farm-deny-exc", "hostname": "example.com", "state": "DENY"}]}})
    lp = os.path.join(OUT, "hosts.json"); open(lp, "w").write(hj)
    adbx(["push", lp, f"{D}/hosts.json"], 30)
    adb(f"am force-stop {PKG}")
    own = root(f"stat -c %u:%g /data/data/{PKG}/files").strip()
    log(f"hosts.json: {root(f'cp {D}/hosts.json /data/data/{PKG}/files/hosts.json && chown {own} /data/data/{PKG}/files/hosts.json && restorecon /data/data/{PKG}/files/hosts.json; ls -l /data/data/{PKG}/files')}")
    base = {n: resolve("pa", n)[0] for n in NAMES}
    INFO["hosts_before"] = {"names": base, "hosts": adb("wc -l /system/etc/hosts; mount | grep -c /system/etc/hosts")}
    # (a) stock: /system read-only (KernelSU / APatch / Magisk without the systemless hosts module)
    ok = start_root("blocklist, /system read-only")
    hv = hosts_wait()
    r = state("blocklist-ro", ui=True, paths=V4)
    ds = ds_decode(ds_read())
    INFO["blocklist_ro"] = {"started": ok, "magisk_dialog": INFO.get("magisk_dialog"), "useRootMode": ds.get("useRootMode"), "hosts": hv}
    check(r["tag"], "root mode starts with a blocklist when /system/etc/hosts is read-only", ok and r["k"]["jumps_v4"] > 0 and ds.get("useRootMode") is True,
          f"started {ok}; Magisk dialog {bool(INFO.get('magisk_dialog'))}; useRootMode now {ds.get('useRootMode')}",
          expect="firewall on, no Magisk dialog, root mode kept")
    if not ok:
        open_athena(); nodes = uidump("magisk"); n, _ = find(nodes, ["OK", "Close", "Dismiss", "Cancel", "Got it"])
        if n:
            tapn(n, "Magisk dialog")
        time.sleep(2); adb("input keyevent KEYCODE_HOME")
        INFO["blocklist_ro"]["useRootMode_after_dismiss"] = ds_decode(ds_read()).get("useRootMode")
    else:
        check(r["tag"], "Athena's hosts file is mounted once over /system/etc/hosts, seen by the system (init's namespace)",
              hv["athena"] == 1 and hv["top_athena"] and hv["first"] == HEADER, json.dumps(hv)[:300],
              expect="one bind mount of /data/adb/athena/hosts, on top, its header in /proc/1/root/system/etc/hosts")
        names_checks("blocklist-ro", "read-only /system")
        stop_root("after the read-only test"); time.sleep(5)
        hv = hosts_view(); n3, on3 = resolve("pa", "example.net")
        INFO["blocklist_ro_stop"] = {"hosts": hv, "example.net": [n3, on3]}
        check("blocklist-ro-stop", "after stop: Athena's hosts file unmounted and deleted, the domain resolves again",
              hv["athena"] == 0 and not hv["file"] and n3 not in (None,) + BLOCKED, f"{json.dumps(hv)[:200]}; example.net -> {n3}",
              expect="no Athena mount, no /data/adb/athena/hosts, real address")
        clean_check(state("blocklist-ro-stopped", paths=V4 + V6), "after the read-only blocklist stop")
    # (b) "systemless hosts": a writable file bind-mounted over /system/etc/hosts, as Magisk's module does
    root(f"cp /system/etc/hosts {D}/hosts.rw && chmod 644 {D}/hosts.rw && chcon u:object_r:system_file:s0 {D}/hosts.rw && "
         f"mount -o bind {D}/hosts.rw /system/etc/hosts")
    sha0 = root(f"sha256sum {D}/hosts.rw").split(" ")[0]
    ds_set({"useRootMode": True})
    ok = start_root("blocklist, systemless hosts")
    hv = hosts_wait()
    hosts = root("grep -c 0.0.0.0 /system/etc/hosts; grep -E example /system/etc/hosts | head -5")
    n1, on1 = resolve("pa", "example.net"); n2, on2 = resolve("pa", "example.org")
    INFO["blocklist_rw"] = {"started": ok, "hosts": hosts, "mount": hv, "example.net": [n1, on1], "example.org": [n2, on2]}
    check("blocklist-rw", "a DENY blocklist domain is blocked (hosts file, root mode)", n1 in BLOCKED,
          f"example.net -> {n1}; hosts: {hosts[:120]}", expect="0.0.0.0")
    check("blocklist-rw", "an ALLOW-list domain is not blocked", n2 not in BLOCKED,
          f"example.org -> {n2}", expect="its real address (the allow list must not be written as blocked)")
    r = state("blocklist-rw-on", ui=True, paths=V4)
    stop_root("blocklist stop"); time.sleep(8)
    n3, on3 = resolve("pa", "example.net")
    hosts2 = root("grep -c 0.0.0.0 /system/etc/hosts")
    sha1 = root(f"sha256sum {D}/hosts.rw").split(" ")[0]
    INFO["blocklist_stop"] = {"example.net": [n3, on3], "hosts_blocked_lines": hosts2, "systemless_sha": [sha0, sha1]}
    check("blocklist-stop", "after stop the blocklist domain resolves again", n3 not in (None,) + BLOCKED, f"example.net -> {n3}; "
          f"0.0.0.0 lines left {hosts2}", expect="real address, hosts file restored")
    check("blocklist-stop", "the systemless hosts file (Magisk module) is not modified", sha0 == sha1, f"sha256 {sha0[:12]} -> {sha1[:12]}",
          expect="unchanged: Athena mounts its own file on top instead of writing the module's")
    r = state("blocklist-stopped", paths=V4 + V6)
    clean_check(r, "after the blocklist stop")
    # (c) what an older version left behind: its blocklist in the systemless file, a backup that is that same blocklist,
    # and two copies of its port-53 DNAT
    old = f"{HEADER}\n127.0.0.1       localhost\n::1             ip6-localhost\n0.0.0.0 example.net\n"
    lp = os.path.join(OUT, "hosts.old"); open(lp, "w").write(old)
    adbx(["push", lp, f"{D}/hosts.old"], 30)
    adb(f"am force-stop {PKG}")
    root(f"cat {D}/hosts.old > {D}/hosts.rw && cp {D}/hosts.old /data/data/{PKG}/files/hosts_backup && "
         f"chown {own} /data/data/{PKG}/files/hosts_backup && restorecon /data/data/{PKG}/files/hosts_backup")
    for i in range(2):
        root("for p in udp tcp; do iptables -w -t nat -I OUTPUT -p $p --dport 53 -j DNAT --to 8.8.8.8:53; "
             "ip6tables -w -t nat -I OUTPUT -p $p --dport 53 -j DNAT --to [2001:4860:4860::8888]:53 2>/dev/null; done")
    r = state("migrate-seeded", paths=V4)
    INFO["migrate_seed"] = {"dnat": [r["k"]["dnat53_v4"], r["k"]["dnat53_v6"]], "file": root(f"head -n 2 {D}/hosts.rw")}
    # The first start after the update from 1.80: no boot id stored yet (Athena removes the old DNAT only then)
    ds_set({"rootBootId": None})
    ok = start_root("after an older version")
    hv = hosts_wait()
    r = state("migrate-on", paths=V4)
    k = r["k"]
    bk = root(f"ls /data/data/{PKG}/files/hosts_backup 2>&1")
    lan = adb(f"su {who(UIDS['pa'])} {D}/netprobe dnsa {SERVER} lan.farm.test")
    n4, on4 = resolve("pa", "example.net")
    INFO["migrate"] = {"started": ok, "dnat": [k["dnat53_v4"], k["dnat53_v6"]], "backup": bk, "lan": lan, "mount": hv, "example.net": [n4, on4]}
    check("migrate", "an older version's DNAT rules are removed at start", k["dnat53_v4"] == 0 and k["dnat53_v6"] == 0 and "ANSWER=198.18.0.42" in lan,
          f"DNAT {k['dnat53_v4']}/{k['dnat53_v6']} (seeded {INFO['migrate_seed']['dnat']}); LAN DNS {lan[-60:]}", expect="0/0, LAN DNS answers")
    check("migrate", "the blocklist still applies through Athena's own file", n4 in BLOCKED and hv["athena"] == 1, f"example.net -> {n4}; {json.dumps(hv)[:160]}",
          expect="0.0.0.0, one Athena mount")
    stop_root("migration stop"); time.sleep(8)
    n5, _ = resolve("pa", "example.net")
    # Read after the stop: while Athena's file is mounted, the mount also shows over hosts.rw (/data is a shared mount)
    rw2 = root(f"grep -c 0.0.0.0 {D}/hosts.rw; head -n 1 {D}/hosts.rw")
    INFO["migrate_stop"] = {"example.net": n5, "file": rw2}
    check("migrate-stop", "an older version's hosts file is restored (backup = its blocklist, so the Android default)",
          HEADER not in rw2 and rw2.splitlines()[:1] == ["0"] and "No such file" in bk, f"{rw2.replace(chr(10), ' | ')[:160]}; backup: {bk[-60:]}",
          expect="no Athena header and no 0.0.0.0 line in the module file, hosts_backup deleted at the start")
    check("migrate-stop", "after stop the old blocklist is gone for good", n5 not in (None,) + BLOCKED,
          f"example.net -> {n5}; 0.0.0.0 lines in the module file {rw2}", expect="real address")
    clean_check(state("migrate-stopped", paths=V4 + V6), "after the migration stop")
    # (d) another tool's port-53 DNAT (a DNS-changer Magisk module) while root mode runs: kept, and no endless rewrites
    start_root("with another tool's DNAT")
    root("iptables -w -t nat -I OUTPUT -p udp --dport 53 -j DNAT --to 9.9.9.9:53; iptables -w -t nat -I OUTPUT -p tcp --dport 53 -j DNAT --to 9.9.9.9:53")
    row_toggle("pa", "wifi", "a reconcile with the foreign DNAT"); time.sleep(5)
    row_toggle("pa", "wifi", "and back"); time.sleep(5)
    open_athena(); time.sleep(5); adb("input keyevent KEYCODE_HOME"); time.sleep(3)
    r = state("foreign-dnat", paths=V4)
    writes = [l[-160:] for l in adb("logcat -d -v time | grep -E 'RootFirewall: why=' | tail -6", 60).splitlines()]
    INFO["foreign_dnat"] = {"dnat": [r["k"]["dnat53_v4"], r["k"]["dnat53_v6"]], "writes": writes}
    check("foreign-dnat", "another tool's port-53 DNAT is left in place", r["k"]["dnat53_v4"] == 2, f"DNAT v4 {r['k']['dnat53_v4']}; {writes[-3:]}",
          expect="its 2 rules (udp, tcp) still there after Athena's reconciles")
    enforce_checks(r, "with another tool's DNAT: ")
    root("iptables -w -t nat -D OUTPUT -p udp --dport 53 -j DNAT --to 9.9.9.9:53; iptables -w -t nat -D OUTPUT -p tcp --dport 53 -j DNAT --to 9.9.9.9:53")
    stop_root("foreign DNAT stop"); time.sleep(5)


HEADER = "# This hosts file has been generated by Athena"
BLOCKED = ("0.0.0.0", "::", "::1", "127.0.0.1")
NAMES = ["example.net", "example.org", "www.example.com", "example.com"]


def hosts_view():
    """/system/etc/hosts in init's mount namespace: Athena's bind mounts, whether one is on top, the first line netd reads"""
    o = root("grep -F \" /system/etc/hosts \" /proc/1/mountinfo; echo @@; head -n 1 /proc/1/root/system/etc/hosts; echo @@; "
             "ls /data/adb/athena/hosts 2>/dev/null")
    parts = (o + "\n@@\n@@").split("@@")
    roots = [l.split(" ")[3] for l in parts[0].splitlines() if len(l.split(" ")) > 4 and l.split(" ")[4] == "/system/etc/hosts"]
    ours = lambda r: r.endswith("/athena/hosts") or r.endswith("/athena/hosts//deleted")
    return {"mounts": roots, "athena": sum(ours(r) for r in roots),
            "top_athena": bool(roots) and ours(roots[-1]), "first": parts[1].strip(),
            "file": parts[2].strip() != ""}


def hosts_wait(budget=40):
    """the hosts file is written after the rules"""
    t0 = time.time()
    while True:
        hv = hosts_view()
        if hv["top_athena"] or time.time() - t0 > budget:
            hv["wait_s"] = round(time.time() - t0, 1)
            log(f"HOSTS {hv}")
            return hv
        time.sleep(3)


def names_checks(tag, what):
    got = {n: resolve("pa", n) for n in NAMES}
    INFO.setdefault("names", {})[tag] = {n: v[0] for n, v in got.items()}
    g = lambda n: got[n][0]
    check(tag, f"{what}: a DENY list domain is blocked", g("example.net") in BLOCKED, f"example.net -> {g('example.net')}", expect="0.0.0.0")
    check(tag, f"{what}: an ALLOW list wins over a DENY list for the same name", g("example.org") not in (None,) + BLOCKED,
          f"example.org -> {g('example.org')}", expect="its real address")
    check(tag, f"{what}: an allow exception unblocks a listed name", g("www.example.com") not in (None,) + BLOCKED,
          f"www.example.com -> {g('www.example.com')}", expect="its real address")
    check(tag, f"{what}: a deny exception blocks an unlisted name", g("example.com") in BLOCKED,
          f"example.com -> {g('example.com')}", expect="0.0.0.0")


def sc_profile():
    setup()
    baseline_paths()
    u = make_user()
    if not u:
        check("profile", "a managed profile or secondary user can be created", False, str(INFO.get("user")), expect="user 10")
        return
    for pk in ("pa", "pb", "pw"):
        add_copy(u, pk)
    r = state("profile-baseline", paths=V4 + V6)
    r = first_start()
    rules_check(r, "user-0 apps enforced", ["pa", "pw", "pc", "pb"], V4)
    rules_check(r, "work-profile copies follow their app's rules (pa open, pb/pw blocked)", [x for x in XUIDS], V4,
                expect="per-user uids get the same verdict")
    rules_check(r, "work-profile copies on IPv6", [x for x in XUIDS], V6)
    stop_root("profile stop"); time.sleep(5)
    r = state("profile-stopped")
    clean_check(r)


def make_user():
    root("setprop fw.max_users 8")
    for kind, c in (("managed", "pm create-user --profileOf 0 --managed athwork"), ("secondary", "pm create-user athsec")):
        o = adb(c + " 2>&1", 90)
        m = re.search(r"created user id (\d+)", o)
        log(f"USER {kind}: {o[-160:]}")
        if m:
            u = m.group(1)
            log(f"start-user {u}: {adb(f'am start-user -w {u} 2>&1', 90)[-100:]}")
            INFO["user"] = {"kind": kind, "id": u, "users": adb("pm list users")}
            return u
    INFO["user"] = {"kind": None}
    return None


def add_copy(u, pk):
    o = adb(f"pm install-existing --user {u} org.athenafarm.{pk} 2>&1", 60)
    m = re.search(rf"package:org\.athenafarm\.{pk} uid:(\d+)", adb(f"pm list packages -U --user {u} org.athenafarm.{pk}"))
    uid = m.group(1) if m else str(int(u) * 100000 + int(UIDS[pk]) % 100000)
    XUIDS[f"{pk}@{u}"] = uid
    log(f"copy {pk} -> user {u}: uid {uid}: {o[-80:]}")


def sc_modeswitch():
    setup()
    baseline_paths()
    r = first_start()
    enforce_checks(r)
    # root -> VPN through stop + mode change (the Behavior screen does the same: off first, then the switch)
    stop_root("root -> VPN"); time.sleep(5)
    ds_set({"useRootMode": None, "useShizukuMode": None})
    adb(f"appops set {PKG} ACTIVATE_VPN allow")
    ok = start_mode("vpn", "VPN after root")
    time.sleep(8)
    r = state("vpn", ui=True, paths=["wifi4"])
    check("vpn", "VPN mode on after root mode", ok, "", expect="VPN up")
    clean_check(r, "VPN after a root stop", rows=True)
    # VPN -> Shizuku
    stop_fw("VPN -> Shizuku"); time.sleep(8)
    # Athena's Shizuku mode needs Android 13+ (it says "Shizuku mode needs Android 13 or newer" below that)
    if int(INFO["device"].get("sdk") or 0) < 33:
        INFO["shizuku_skipped"] = f"API {INFO['device'].get('sdk')}: Athena's Shizuku mode needs Android 13+"
        log(f"SHIZUKU leg skipped: {INFO['shizuku_skipped']}")
    elif A.shizuku_apk and sz_start("modeswitch"):
        ds_set({"useRootMode": None, "useShizukuMode": True})
        ok = start_mode("shizuku", "Shizuku after VPN")
        time.sleep(10)
        r = state("shizuku", ui=True, paths=["wifi4"])
        INFO["shizuku_chain3"] = adb("cmd connectivity get-chain3-enabled 2>&1")[-80:]
        check("shizuku", "Shizuku mode on after VPN mode", ok, INFO["shizuku_chain3"], expect="Shizuku firewall on")
        rules_check(r, "Shizuku mode: Wi-Fi-or-mobile blocked apps blocked on Wi-Fi", ["pb", "pw", "pa"], ["wifi4"])
        stop_fw("Shizuku -> root"); time.sleep(10)
        INFO["shizuku_chain3_after_stop"] = adb("cmd connectivity get-chain3-enabled 2>&1")[-80:]
    # -> root again
    ds_set({"useRootMode": True, "useShizukuMode": None})
    ok = start_root("root after Shizuku/VPN")
    r = state("root-again", ui=True)
    enforce_checks(r, "root after VPN/Shizuku: ")
    dup_check(r, "root after VPN/Shizuku: ")
    # root killed while ON, then the user switches to VPN (Athena shows OFF, so the Behavior screen allows it)
    pids = athena_proc()
    root("kill -9 " + " ".join(pids.values())); time.sleep(10)
    r = state("root-killed", ui=True, db=False)
    honest_check(r, "after the kill the UI matches the kernel")
    ds_set({"useRootMode": None, "useShizukuMode": None})
    ok = start_mode("vpn", "VPN after a killed root mode")
    time.sleep(8)
    r = state("vpn-after-kill", ui=True)
    k = r["k"]
    check(r["tag"], "switching to VPN after root was killed leaves no root rule behind", k["jumps_v4"] == 0 and k["dnat53_v4"] == 0,
          f"OUTPUT jumps {k['jumps_v4']}/{k['jumps_v6']}, DNAT {k['dnat53_v4']}/{k['dnat53_v6']}; dummy-path verdicts wrong "
          f"{len(r['wrong'])}", expect="root rules removed before (or when) another mode starts")
    stop_fw("end"); time.sleep(8)
    r = state("end", ui=True)


def sc_sudeny():
    setup()
    baseline_paths()
    db_write_rules(PRE_RULES)
    # 1. su refused at the first start
    adb(f"touch {D}/su.deny")
    open_athena(); time.sleep(2)
    nodes = uidump("deny"); s = shield_node(nodes)
    if s:
        tapn(s, "shield (su denied)"); time.sleep(3)
    nodes = uidump("deny-sheet"); n, _ = find(nodes, ["Use Root"], contains=True)
    if n:
        tapn(n, "Use Root (su denied)"); time.sleep(8)
    shot("su-denied")
    tx = texts(uidump("deny-after"))
    INFO["deny_first"] = {"texts": tx[:20], "ds": ds_decode(ds_read()).get("useRootMode"), "su": su_log()}
    adb("input keyevent KEYCODE_BACK"); adb("input keyevent KEYCODE_HOME")
    check("deny", "su refused: the user is told root was not granted", any(re.search(r"denied|not granted|root", t, re.I) and
          "Use Root" not in t for t in tx), f"texts {tx[:12]}", expect="a message (today: back to the method list?)")
    adb(f"rm -f {D}/su.deny")
    r = first_start(pre=None)
    enforce_checks(r)
    # 2. grant revoked while ON
    adb(f"touch {D}/su.deny")
    row_toggle("pu", "wifi", "block after su revoke"); time.sleep(6)
    r = state("revoked-toggle", ui=True, paths=V4)
    rules_check(r, "block made after su was revoked is enforced (or the UI says it is not)", ["pu"], V4)
    INFO["revoked_su"] = su_log()
    # 3. reboot with su revoked (firewall was ON)
    rb = reboot_measure("reboot-denied", budget=150)
    r = state("after-reboot-denied", ui=True, db=False)
    honest_check(r, "after reboot with su revoked the shield matches the kernel")
    INFO["deny_reboot_ds"] = ds_decode(ds_read()).get("useRootMode")
    adb(f"rm -f {D}/su.deny")


# ================= bugs seen on a real rooted phone =================
def nflog_state(tag):
    """the Logs setting in root mode: the NFLOG rule in Athena's chain, the libnflog reader, the stored setting"""
    o = root("iptables -w -S EasyApps 2>/dev/null | grep -c NFLOG; ip6tables -w -S EasyApps 2>/dev/null | grep -c NFLOG; "
             "ps -A -o PID,ARGS 2>/dev/null | grep libnflog.so | grep -vc grep", 30).split()
    try:
        r4, r6, procs = (int(x) for x in o[:3])
    except ValueError:
        r4 = r6 = procs = -1
    st = {"tag": tag, "t": round(time.time() - T0, 1), "nflog_rules": [r4, r6], "reader": procs,
          "setting": ds_decode(ds_read()).get("logs")}
    INFO.setdefault("logs_states", []).append(st)
    log(f"LOGS {st}")
    return st


def open_behavior():
    """Home -> Settings (gear, or the menu when logs are on) -> Behavior"""
    open_athena()
    for i in range(8):
        nodes = uidump("nav-behavior"); tx = texts(nodes)
        if any(t.startswith("Logs") for t in tx) and any("Use Root" in t for t in tx):
            return nodes
        n, t = find(nodes, ["Behavior"])
        if n:
            tapn(n, "settings: Behavior"); time.sleep(2.5); continue
        n, t = find(nodes, ["Settings"])
        if n:
            tapn(n, "home: Settings"); time.sleep(2.5); continue
        n, t = find(nodes, ["More options"])
        if n:
            tapn(n, "home: More options"); time.sleep(1.5); continue
        time.sleep(2)
    log(f"BEHAVIOR not reached: {texts(nodes)[:20]}")
    return None


def logs_switch(why):
    nodes = uidump("logs-switch")
    lab = [n for n in nodes if (n.get("text") or "").startswith("Logs")]
    if not lab:
        log(f"LOGS switch: no Logs row: {texts(nodes)[:20]}"); return None
    cy = (lab[0]["b"][1] + lab[0]["b"][3]) // 2
    sw = [n for n in nodes if n.get("checkable") == "true" and n["b"][1] - 60 <= cy <= n["b"][3] + 60]
    before = sw[0].get("checked") if sw else None
    tapn(sw[0] if sw else lab[0], f"Logs switch ({why}, was checked={before})")
    return before


def sc_logs():
    """Behavior > Logs while root mode is on. Seen on a phone: the switch applies the previous value (ON stops the
    reader, OFF starts it), because the setting is written asynchronously and root mode reloads the settings at once."""
    setup()
    ds_set({"premiumUnlocked": True})  # the Logs switch is a premium feature; the purchase sheet is not under test
    baseline_paths()
    first_start()
    st = nflog_state("on-logs-off")
    check("logs-off", "Logs off: no NFLOG rule, no reader", st["nflog_rules"] == [0, 0] and st["reader"] == 0, json.dumps(st),
          expect="nothing logged (Logs off is the default)")
    if not open_behavior():
        check("logs", "Behavior screen reached", False, str(LAST_TEXTS[0][:20]), expect="Settings > Behavior")
        return
    for i, want in enumerate((True, False, True)):
        logs_switch(f"turn {'on' if want else 'off'}"); time.sleep(8)
        shot(f"logs-{i}")
        st = nflog_state(f"logs-{'on' if want else 'off'}-{i}")
        has = st["nflog_rules"][0] > 0 and st["reader"] > 0
        none = st["nflog_rules"] == [0, 0] and st["reader"] == 0
        check(f"logs-{i}", f"Logs switched {'ON' if want else 'OFF'} in Behavior while root mode is on: "
              f"{'NFLOG rule and reader running' if want else 'NFLOG rule and reader gone'}",
              st["setting"] is want and (has if want else none), json.dumps(st),
              expect=f"setting {want}; NFLOG rule v4/v6 {'present' if want else 'absent'}; libnflog reader {'running' if want else 'stopped'}")
    # the next reconcile (an app row change) reads the stored value: shows whether the switch only lags one step
    adb("input keyevent KEYCODE_BACK"); adb("input keyevent KEYCODE_BACK")
    row_toggle("pa", "wifi", "any rule change: a reconcile"); time.sleep(6)
    nflog_state("after-reconcile")
    adb("input keyevent KEYCODE_HOME")
    stop_root("logs stop"); time.sleep(5)
    r = state("logs-stopped", paths=V4)
    st = nflog_state("stopped")
    check("logs-stopped", "after stop: no NFLOG rule, no reader", st["nflog_rules"] == [0, 0] and st["reader"] == 0, json.dumps(st),
          expect="reader stopped with the firewall")
    save_logcat("logs")


# ================= uninstall / Clear storage =================
WDIR = "/data/adb/athena"


def watch_state(tag):
    """Athena's root watcher: its process groups, cgroup and marker; Athena's root shells' cgroups"""
    o = root(f"p=$(cat {WDIR}/watch.pid 2>/dev/null); echo \"pid=$p\"; "
             f"echo \"cmd=$(tr '\\000' ' ' < /proc/$p/cmdline 2>/dev/null)\"; "
             f"echo \"cg=$(grep '^0::' /proc/$p/cgroup 2>/dev/null)\"; "
             f"echo \"groups=$(ps -A -o PGID,ARGS 2>/dev/null | grep '[w]atch.sh' | awk '{{print $1}}' | sort -u | tr '\\n' ' ')\"; "
             f"echo \"inotifyd=$(ps -A -o ARGS 2>/dev/null | grep -c '^inotifyd')\"; "
             f"echo \"marker=$(ls /data/user_de/0/{PKG}/files/root-rules 2>/dev/null)\"; "
             f"echo \"dir=$(ls {WDIR} 2>/dev/null | tr '\\n' ' ')\"; "
             f"for q in $(ps -A -o PID,PPID,ARGS 2>/dev/null | awk '$3 == \"sh\" || $3 == \"/system/bin/sh\" {{print $1}}'); do "
             f"  case \"$(grep '^0::' /proc/$q/cgroup 2>/dev/null)\" in *uid_{UID}*) echo \"appshell=$q\";; esac; done", 60)
    kv = {}
    for l in o.splitlines():
        k, _, v = l.partition("=")
        if k == "appshell":
            kv.setdefault("app_cgroup_root_shells", []).append(v)
        elif k:
            kv[k] = v.strip()
    st = {"tag": tag, "t": round(time.time() - T0, 1), "alive": "watch.sh" in kv.get("cmd", ""),
          "cgroup": kv.get("cg", ""), "groups": len(kv.get("groups", "").split()), "inotifyd": kv.get("inotifyd"),
          "marker": bool(kv.get("marker")), "dir": kv.get("dir", ""),
          "app_cgroup_root_shells": len(kv.get("app_cgroup_root_shells", []))}
    INFO.setdefault("watch_states", []).append(st)
    log(f"WATCH {st}")
    return st


def watch_log():
    return [l for l in adb("logcat -d -v time -s AthenaWatch:*", 60).splitlines() if "AthenaWatch" in l]


def watch_gone(why, budget=30):
    """after an uninstall or Clear storage: poll until rules, hosts mount, files and watcher are gone"""
    t0 = time.time(); last = None
    while True:
        c = easy_count(); hv = hosts_view()
        d = root(f"ls -d {WDIR} 2>/dev/null; ps -A -o ARGS 2>/dev/null | grep -c '[w]atch.sh'").split()
        cur = {"easy": c, "hosts_athena": hv["athena"], "dir": WDIR in d, "watchers": int(d[-1]) if d and d[-1].isdigit() else -1}
        if cur != last:
            log(f"GONE? ({why}) {round(time.time() - t0, 1)} s: {cur}")
            last = cur
        done = c[0] <= 5 and c[1] <= 5 and c[2] == 0 and not hv["athena"] and not cur["dir"] and cur["watchers"] == 0
        if done or time.time() - t0 > budget:
            cur["s"] = round(time.time() - t0, 1); cur["done"] = done
            INFO.setdefault("gone", []).append({"why": why, **cur})
            return cur
        time.sleep(1)


def hosts_list_files():
    """a DENY hosts list in Athena's files (the abp scenario's list), so root mode mounts its hosts file"""
    abp = "! farm list\n||googlesyndication.com^\n"
    www = os.path.join(os.environ.get("RUNNER_TEMP", OUT), "www")
    if os.path.isdir(www):
        open(os.path.join(www, "farm-abp.txt"), "w").write(abp)
    lp = os.path.join(OUT, "farm-abp.txt"); open(lp, "w").write(abp)
    adbx(["push", lp, f"{D}/farm-abp.txt"], 30)
    hj = json.dumps({"hosts": {"enabled": True, "automaticRefresh": False, "items": [
        {"title": "farm-abp", "location": ABP_URL, "state": "DENY"}], "exceptions": []}})
    lh = os.path.join(OUT, "hosts.json"); open(lh, "w").write(hj)
    adbx(["push", lh, f"{D}/hosts.json"], 30)
    adb(f"am force-stop {PKG}")
    from urllib.parse import quote
    fn = quote(ABP_URL, safe="")
    own = root(f"stat -c %u:%g /data/data/{PKG}/files").strip()
    log("hosts list files: " + root(f"cp {D}/hosts.json /data/data/{PKG}/files/hosts.json && cp {D}/farm-abp.txt '/data/data/{PKG}/files/{fn}' && "
                                    f"chown {own} /data/data/{PKG}/files/hosts.json '/data/data/{PKG}/files/{fn}' && "
                                    f"restorecon /data/data/{PKG}/files/hosts.json '/data/data/{PKG}/files/{fn}'"))


def on_with_watch(ksu):
    setup()
    if ksu:
        root(f"touch {D}/su.inplace")
        log(f"farmsu in-place (KernelSU-like) mode: {root(f'ls {D}/su.inplace')}")
    baseline_paths()
    name = ABP_NAMES[0]
    before = resolve("pa", name)[0]
    check("before", "the test name resolves before Athena (harness)", before and before not in BLOCKED, f"{name} -> {before}",
          expect="a real address")
    hosts_list_files()
    r = first_start()
    enforce_checks(r)
    hv = hosts_wait()
    check("on", "Athena's hosts file is mounted", hv["top_athena"], json.dumps(hv)[:200], expect="the hosts bind mount on top")
    time.sleep(3)
    w = watch_state("on")
    check("on", "one root watcher runs while the rules are on", w["alive"] and w["groups"] == 1 and w["marker"], json.dumps(w),
          expect="watch.sh alive, one process group, the marker in Athena's device-protected data")
    check("on", "the watcher is outside Athena's cgroup", w["alive"] and w["cgroup"] in ("0::/", ""), json.dumps(w),
          expect="cgroup v2 root (0::/), where an uninstall's cgroup kill can't reach it")
    check("on", "the watcher gets inotify events (no polling)", "watch.fifo" in w["dir"] and str(w["inotifyd"]) not in ("0", "", "None"),
          json.dumps(w), expect="inotifyd running with watch.ev and watch.fifo (toybox inotifyd exists on Android 10+)")
    if ksu:
        cg = [l for l in root("grep CGROUP " + D + "/su.log | tail -5").splitlines()]
        INFO["ksu_cgroup_log"] = cg
        check("on", "farmsu in-place mode puts Athena's root shells into Athena's cgroup (harness)",
              w["app_cgroup_root_shells"] > 0 or any("joined" in l for l in cg), f"{w['app_cgroup_root_shells']} shells; {cg[-2:]}",
              expect="KernelSU-like: root processes in uid_<athena> (else this run tests nothing new)")
    return r


def gone_checks(why, g):
    check(why, f"{why}: rules, hosts mount, files and watcher gone within 15 s", g["done"] and g["s"] <= 15, json.dumps(g),
          expect="no EasyApps chain or jump, no Athena hosts mount, no /data/adb/athena, no watch.sh")
    r = state(f"after-{why}", paths=V4 + V6, db=False)
    clean_check(r, f"after {why}")
    name = ABP_NAMES[0]
    got = resolve("pa", name)[0]
    check(f"after-{why}", f"after {why}: the hosts-listed name resolves again", got and got not in BLOCKED, f"{name} -> {got}",
          expect="a real address, not 0.0.0.0")
    if not got or got in BLOCKED:
        hosts_diag(why, name)
    lines = watch_log()
    INFO.setdefault("watch_log", []).extend(l[-200:] for l in lines[-6:])
    check(f"after-{why}", f"after {why}: the watcher logged its clean-up", any("gone" in l for l in lines), str(lines[-4:])[:300],
          expect="AthenaWatch: ... gone, removing its rules")


def hosts_diag(why, name):
    """a listed name still blocked after the clean-up: where the old hosts file is still seen, and for how long"""
    netd = adb("pidof netd").split()
    netd = netd[0] if netd else "1"
    d = {"netd_mounts": root(f"grep -F ' /system/etc/hosts ' /proc/{netd}/mountinfo"),
         "init_mounts": root("grep -F ' /system/etc/hosts ' /proc/1/mountinfo"),
         "shell_mounts": root("grep -F ' /system/etc/hosts ' /proc/self/mountinfo"),
         "netd_hosts": root(f"grep -c . /proc/{netd}/root/system/etc/hosts; grep -m2 {name} /proc/{netd}/root/system/etc/hosts"),
         "shell_hosts": root(f"grep -c . /system/etc/hosts; grep -m2 {name} /system/etc/hosts"),
         "ping": resolve("pa", name)[1]}
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(here, "gai")):
        adbx(["push", os.path.join(here, "gai"), f"{D}/gai"], 60); adb(f"chmod 755 {D}/gai")
        d["gai"] = gai(name)
    # The watcher's own unmount, by hand, with its errors (it sends them to /dev/null)
    d["tools"] = root("ls -l /system/bin/nsenter /system/bin/umount 2>&1; toybox --version 2>&1; id; cat /proc/self/attr/current")
    d["by_hand_nsenter"] = root("nsenter -t 1 -m -- umount /system/etc/hosts; echo rc=$?")
    d["after_nsenter"] = root("grep -F ' /system/etc/hosts ' /proc/1/mountinfo")
    if d["after_nsenter"].strip():
        d["by_hand_lazy"] = root("nsenter -t 1 -m -- umount -l /system/etc/hosts; echo rc=$?")
        d["by_hand_plain"] = root("umount /system/etc/hosts; echo rc=$?")
        d["after_all"] = root("grep -F ' /system/etc/hosts ' /proc/1/mountinfo")
    d["ping_after_umount"] = resolve("pa", name)[0]
    for wait in (30, 60):
        time.sleep(wait)
        d[f"ping_after_{wait}s_more"] = resolve("pa", name)[0]
    d["gai_end"] = gai(name) if "gai" in d else None
    INFO.setdefault("hosts_diag", []).append({"why": why, **d})
    log(f"HOSTS DIAG ({why}): {json.dumps(d)[:2500]}")


def sc_uninstall(ksu=False):
    on_with_watch(ksu)
    # Updates in place: the same uid, data kept, Athena restarted by MY_PACKAGE_REPLACED
    bad = []
    for i in range(10):
        o = adbx(["install", "-r", "-g", A.apk], 300)
        time.sleep(4)
        c = easy_count(); hv = hosts_view()
        log(f"UPDATE {i + 1}: {o[-40:]} easy={c} hosts_athena={hv['athena']} uid={pkg_uid(PKG)}")
        if c[2] == 0 or not hv["top_athena"]:
            bad.append({"i": i + 1, "easy": c, "hosts": hv["top_athena"]})
    time.sleep(20)
    w = watch_state("after-updates")
    lines = [l for l in watch_log() if "gone" in l]
    check("updates", "10 updates in place: the rules and the hosts mount stay after every one", not bad, json.dumps(bad)[:400],
          expect="EasyApps jump and the hosts mount after each adb install -r")
    check("updates", "10 updates in place: the watcher never cleaned up", not lines, str(lines[:3])[:300], expect="no AthenaWatch clean-up")
    check("updates", "after the updates: exactly one watcher, re-armed by the new process", w["alive"] and w["groups"] == 1 and w["marker"],
          json.dumps(w), expect="one watch.sh process group, marker present")
    r = state("after-updates", paths=V4 + V6)
    enforce_checks(r, "after 10 updates: ")
    # Force stop: rules adopted, watcher alive
    adb(f"am force-stop {PKG}"); time.sleep(6)
    w = watch_state("after-force-stop")
    c = easy_count()
    check("force-stop", "force stop: the rules stay and the watcher survives", c[2] > 0 and w["alive"] and w["marker"],
          f"easy={c} {json.dumps(w)}", expect="EasyApps jump present, watch.sh alive")
    if ksu:
        check("force-stop", "force stop killed Athena's in-cgroup root shells (KernelSU-like harness)", w["app_cgroup_root_shells"] == 0,
              json.dumps(w), expect="0 root shells left in uid_<athena>")
    # Uninstall
    log(f"UNINSTALL: {adbx(['uninstall', PKG], 120)}")
    g = watch_gone("uninstall")
    gone_checks("uninstall", g)
    # Reinstall in the same boot: nothing to adopt
    log(f"REINSTALL: {adbx(['install', '-r', '-g', A.apk], 300)[-60:]}")
    open_athena(); time.sleep(10); adb("input keyevent KEYCODE_HOME")
    c = easy_count()
    check("reinstall", "a reinstall in the same boot finds no Athena rule", c[2] == 0 and c[0] <= 5, f"easy={c}",
          expect="clean start, nothing adopted")
    save_logcat("uninstall")


def sc_clear(ksu=False):
    on_with_watch(ksu)
    log(f"CLEAR: {adb(f'pm clear {PKG}', 60)}")
    g = watch_gone("clear-storage")
    gone_checks("clear-storage", g)
    save_logcat("clear")


ABP_URL = f"http://{SERVER}:{PORT}/farm-abp.txt"
ABP_NAMES = ["googlesyndication.com", "pagead2.googlesyndication.com", "tpc.googlesyndication.com"]


def sc_abp():
    """root ad blocking with an adblock-format list. Seen on a phone: "||googlesyndication.com^" blocks
    googlesyndication.com but not pagead2.googlesyndication.com, because the hosts file only holds exact names."""
    setup()
    baseline_paths()
    base = {n: resolve("pa", n) for n in ABP_NAMES}
    INFO["abp_before"] = {n: v[0] for n, v in base.items()}
    check("abp-off", "the test names resolve before Athena (harness)", all(v[0] and v[0] not in BLOCKED for v in base.values()),
          json.dumps(INFO["abp_before"]), expect="real addresses")
    abp = "! farm adblock-format list\n||googlesyndication.com^\n"
    www = os.path.join(os.environ.get("RUNNER_TEMP", OUT), "www")
    if os.path.isdir(www):  # the runner's HTTP server serves the same list, in case Athena refreshes it
        open(os.path.join(www, "farm-abp.txt"), "w").write(abp)
    lp = os.path.join(OUT, "farm-abp.txt"); open(lp, "w").write(abp)
    adbx(["push", lp, f"{D}/farm-abp.txt"], 30)
    hj = json.dumps({"hosts": {"enabled": True, "automaticRefresh": False, "items": [
        {"title": "farm-abp", "location": ABP_URL, "state": "DENY"}], "exceptions": []}})
    lh = os.path.join(OUT, "hosts.json"); open(lh, "w").write(hj)
    adbx(["push", lh, f"{D}/hosts.json"], 30)
    adb(f"am force-stop {PKG}")
    from urllib.parse import quote
    fn = quote(ABP_URL, safe="")  # Athena keeps a downloaded list as files/URLEncoder.encode(location)
    own = root(f"stat -c %u:%g /data/data/{PKG}/files").strip()
    log("abp files: " + root(f"cp {D}/hosts.json /data/data/{PKG}/files/hosts.json && cp {D}/farm-abp.txt '/data/data/{PKG}/files/{fn}' && "
                             f"chown {own} /data/data/{PKG}/files/hosts.json '/data/data/{PKG}/files/{fn}' && "
                             f"restorecon /data/data/{PKG}/files/hosts.json '/data/data/{PKG}/files/{fn}'; ls -l /data/data/{PKG}/files"))
    first_start()
    hv = hosts_wait()
    lines = root("grep -i googlesyndication /proc/1/root/system/etc/hosts | head -5")
    got = {n: resolve("pa", n) for n in ABP_NAMES}
    INFO["abp_on"] = {"hosts": hv, "lines": lines, "names": {n: v[0] for n, v in got.items()}}
    check("abp-on", "Athena's hosts file is mounted with the list", hv["top_athena"] and "googlesyndication.com" in lines,
          f"{json.dumps(hv)[:160]}; lines: {lines[:120]}", expect="0.0.0.0 googlesyndication.com in the system's hosts file")
    check("abp-on", "adblock list ||x^: the listed name is blocked", got[ABP_NAMES[0]][0] in BLOCKED,
          f"{ABP_NAMES[0]} -> {got[ABP_NAMES[0]][0]}", expect="0.0.0.0")
    check("abp-on", "adblock list ||x^: its subdomains are blocked too (as in VPN mode)",
          all(got[n][0] in BLOCKED for n in ABP_NAMES[1:]), "; ".join(f"{n} -> {got[n][0]}" for n in ABP_NAMES[1:]),
          expect="0.0.0.0 (||x^ means x and every subdomain)")
    stop_root("abp stop"); time.sleep(5)
    clean_check(state("abp-stopped", paths=V4 + V6), "after the adblock-list stop")


# ================= root DNS filter (libdnsfilter.so on NFQUEUE) =================
DF_LIST = "! farm adblock-format list\n||googlesyndication.com^\n||doubleclick.net^\n||2mdn.net^\n@@||g.doubleclick.net^\n"
DF_PARENT = ["googlesyndication.com", "doubleclick.net"]  # listed names: in the hosts file too
DF_SUB = ["pagead2.googlesyndication.com", "ad.doubleclick.net", "s0.2mdn.net"]  # subdomains: only the filter blocks them
DF_ALLOW = {"tpc.googlesyndication.com": "an allow exception (exact name)",
            "s1.2mdn.net": "an ALLOW list item (exact name)",
            "googleads.g.doubleclick.net": "@@||g.doubleclick.net^ (the name and its subdomains)"}
DF_CTRL = ["www.wikipedia.org", "www.mozilla.org", "www.debian.org", "www.kernel.org", "www.python.org", "www.gnu.org",
           "www.apache.org", "www.php.net", "www.ietf.org", "www.w3.org", "www.ubuntu.com", "www.fedoraproject.org"]
DF_DIR = "/data/adb/athena"
DF_QUEUE = 5853
PRO_URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
_ctrl = [0]


def ctrl():
    """a control name not looked up before in this run (the resolver caches answers)"""
    n = DF_CTRL[_ctrl[0] % len(DF_CTRL)]; _ctrl[0] += 1
    return n


def gai(name, n=1, uid=None):
    """getaddrinfo through netd as an app (scripts/gai.c)"""
    o = adb(f"su {who(uid or uid_of('pa'))} {D}/gai {name} {n} 2>&1", 180)
    m = re.search(r"gai \S+: (.*?) first_us=(\d+) avg_us=(\d+) min_us=(\d+) max_us=(\d+)", o)
    if not m:
        return {"addr": None, "err": "no output", "first_us": None, "avg_us": None, "raw": o.strip()[-200:]}
    res = m.group(1).strip()
    addr = None if res.startswith("error") else res
    return {"addr": addr, "err": "" if addr else res, "first_us": int(m.group(2)), "avg_us": int(m.group(3)),
            "min_us": int(m.group(4)), "max_us": int(m.group(5)), "raw": o.strip()[-200:]}


def g_blocked(g):
    """blocked: no address and a quick NODATA (the filter's answer), or only 0.0.0.0 / :: (the hosts file)"""
    if g["addr"]:
        return all(a in BLOCKED for a in g["addr"].split(","))
    return "error" in g["err"] and g["first_us"] is not None and g["first_us"] < 2_000_000


def g_open(g):
    return bool(g["addr"]) and not all(a in BLOCKED for a in g["addr"].split(","))


def g_txt(name, g):
    return f"{name} -> {g['addr'] or g['err']} ({(g['first_us'] or 0) // 1000} ms)"


def sys_dns():
    o = adb("dumpsys connectivity 2>/dev/null | grep -o 'DnsAddresses: \\[[^]]*\\]' | head -5")
    for ip in re.findall(r"/(\d+\.\d+\.\d+\.\d+)", o):
        return ip
    return "10.0.2.3"


def dnsa(uid, server, name):
    o = adb(f"su {who(uid)} {D}/netprobe dnsa {server} {name} 2>&1", 30).strip()
    m = re.search(r": (answer|no answer) in (\d+) ms, rcode (-?\d+), ANSWER=(\S+)", o)
    if not m:
        return {"answered": False, "raw": o[-160:]}
    return {"answered": m.group(1) == "answer", "ms": int(m.group(2)), "rcode": int(m.group(3)), "answer": m.group(4), "raw": o[-160:]}


def df_state(tag):
    o = root(f"echo @@r4; iptables -w -t raw -S 2>&1; echo @@r6; ip6tables -w -t raw -S 2>&1; echo @@pid; cat {DF_DIR}/dnsfilter.pid 2>/dev/null; "
             f"echo @@ps; ps -A -o PID,ARGS 2>/dev/null | awk '$2 ~ /libdnsfilter[.]so$/'; echo @@files; ls {DF_DIR} 2>/dev/null; "
             f"echo @@queue; cat /proc/net/netfilter/nfnetlink_queue 2>&1; echo @@cg; p=$(cat {DF_DIR}/dnsfilter.pid 2>/dev/null); "
             f"[ -n \"$p\" ] && grep . /proc/$p/cgroup 2>/dev/null | head -3", 60)
    sec = ipt_sections(o)
    r4 = [l for l in sec.get("r4", []) if "EasyApps" in l]
    r6 = [l for l in sec.get("r6", []) if "EasyApps" in l]
    q = [l.split() for l in sec.get("queue", []) if l.split() and l.split()[0] == str(DF_QUEUE)]
    st = {"tag": tag, "t": round(time.time() - T0, 1), "raw4": r4, "raw6": r6,
          "nfq4": any("NFQUEUE" in l and f"--queue-num {DF_QUEUE}" in l and "--queue-bypass" in l for l in r4) and "-A OUTPUT -j EasyApps-dns" in r4,
          "nfq6": any("NFQUEUE" in l and f"--queue-num {DF_QUEUE}" in l and "--queue-bypass" in l for l in r6) and "-A OUTPUT -j EasyApps-dns" in r6,
          "pid": " ".join(sec.get("pid", [])), "procs": len(sec.get("ps", [])), "files": " ".join(sec.get("files", [])),
          "rules_file": "dns_rules" in sec.get("files", []), "queue": " ".join(q[0]) if q else "",
          "queue_dropped": int(q[0][5]) if q and len(q[0]) > 6 else None, "user_dropped": int(q[0][6]) if q and len(q[0]) > 6 else None,
          "cgroup": " ".join(sec.get("cg", []))}
    INFO.setdefault("df_states", []).append(st)
    log(f"DNSFILTER {st}")
    return st


def df_wait(tag, budget=45, pid_not=None):
    t0 = time.time()
    while True:
        st = df_state(tag)
        if (st["nfq4"] and st["procs"] == 1 and st["queue"] and (pid_not is None or st["pid"] != pid_not)) or time.time() - t0 > budget:
            st["wait_s"] = round(time.time() - t0, 1)
            return st
        time.sleep(3)


def df_clean(st):
    return not st["raw4"] and not st["raw6"] and st["procs"] == 0 and not st["queue"]


def df_files(text, items, exceptions):
    """an adblock-format DENY list (and other items) in Athena's files, as the abp scenario does"""
    www = os.path.join(os.environ.get("RUNNER_TEMP", OUT), "www")
    if os.path.isdir(www):
        open(os.path.join(www, "farm-abp.txt"), "w").write(text)
    lp = os.path.join(OUT, "farm-abp.txt"); open(lp, "w").write(text)
    adbx(["push", lp, f"{D}/farm-abp.txt"], 120)
    hj = json.dumps({"hosts": {"enabled": True, "automaticRefresh": False, "items": [
        {"title": "farm-abp", "location": ABP_URL, "state": "DENY"}] + items, "exceptions": exceptions}})
    lh = os.path.join(OUT, "hosts.json"); open(lh, "w").write(hj)
    adbx(["push", lh, f"{D}/hosts.json"], 30)
    adb(f"am force-stop {PKG}")
    from urllib.parse import quote
    fn = quote(ABP_URL, safe="")
    own = root(f"stat -c %u:%g /data/data/{PKG}/files").strip()
    log("list files: " + root(f"cp {D}/hosts.json /data/data/{PKG}/files/hosts.json && cp {D}/farm-abp.txt '/data/data/{PKG}/files/{fn}' && "
                              f"chown {own} /data/data/{PKG}/files/hosts.json '/data/data/{PKG}/files/{fn}' && "
                              f"restorecon /data/data/{PKG}/files/hosts.json '/data/data/{PKG}/files/{fn}'; ls -l /data/data/{PKG}/files", 120))


def df_push_gai():
    here = os.path.dirname(os.path.abspath(__file__))
    if not os.path.exists(os.path.join(here, "gai")):
        save("fail: no gai (NDK)"); sys.exit(0)
    adbx(["push", os.path.join(here, "gai"), f"{D}/gai"], 60)
    adb(f"chmod 755 {D}/gai")


def df_logcat():
    return [l[-220:] for l in adb("logcat -d -v time 2>/dev/null | grep -E 'RootDnsFilter|RootDns\\]|HostsManager' | tail -30", 60).splitlines()]


def sc_dnsfilter():
    """root mode's DNS filter: subdomains of listed names blocked through the resolver (v4 network DNS) and on IPv4 and
    IPv6 server paths as the resolver's uids, allow rules respected, Private DNS opportunistic and strict, the program
    killed and stopped (fail open), stop and uninstall leave no raw-table rule"""
    setup()
    df_push_gai()
    baseline_paths()
    srv = sys_dns()
    INFO["sys_dns"] = srv
    pa = uid_of("pa")
    names = DF_PARENT + DF_SUB + list(DF_ALLOW)
    base = {n: dnsa(pa, srv, n) for n in names}
    INFO["df_before"] = {n: v.get("answer") for n, v in base.items()}
    check("before", "the test names exist at the network's DNS server (harness, raw queries: nothing cached)",
          all(v.get("answered") and v.get("answer", "NONE") != "NONE" for v in base.values()), json.dumps(INFO["df_before"])[:400],
          expect="addresses for every test name")
    c0 = ctrl(); g0 = gai(c0)
    check("before", "the system resolver works before Athena (harness)", g_open(g0), g_txt(c0, g0), expect="an address")
    # In the resolver's cache before the start (apps had looked them up): Athena must flush it
    pre = {n: gai(n) for n in DF_SUB}
    INFO["df_precached"] = {n: g_txt(n, g) for n, g in pre.items()}
    df_files(DF_LIST, [{"title": "farm-allow-item", "location": "s1.2mdn.net", "state": "ALLOW"}],
             [{"title": "farm-allow-exc", "hostname": "tpc.googlesyndication.com", "state": "ALLOW"}])
    r = first_start()
    enforce_checks(r)
    hv = hosts_wait()
    st = df_wait("on")
    lines = root("grep -E 'googlesyndication|doubleclick|2mdn' /proc/1/root/system/etc/hosts | head -8")
    INFO["df_on"] = {"hosts": hv, "hosts_lines": lines, "state": st, "log": df_logcat()}
    check("on", "the DNS filter runs: one program on the queue, the raw-table rule in IPv4 and IPv6",
          st["nfq4"] and st["nfq6"] and st["procs"] == 1 and bool(st["queue"]), json.dumps({k: st[k] for k in ("raw4", "raw6", "procs", "queue", "wait_s")})[:500],
          expect=f"-A OUTPUT -j EasyApps-dns + NFQUEUE --queue-num {DF_QUEUE} --queue-bypass in both families, libdnsfilter.so bound")
    check("on", "the filter's program is outside Athena's cgroup", f"uid_{UID}" not in st["cgroup"], st["cgroup"][:200],
          expect="not in uid_<athena> (a frozen or force-stopped app must not hold DNS)")
    check("on", "the hosts file is still mounted next to the filter", hv["top_athena"] and "googlesyndication.com" in lines,
          f"{json.dumps(hv)[:160]}; {lines[:160]}", expect="Athena's hosts file with the listed names")
    # The resolver (getaddrinfo as an app), network DNS over IPv4
    res = {n: gai(n) for n in names}
    INFO["df_resolver"] = {n: g_txt(n, g) for n, g in res.items()}
    check("resolver", "listed names are blocked", all(g_blocked(res[n]) for n in DF_PARENT), "; ".join(g_txt(n, res[n]) for n in DF_PARENT),
          expect="0.0.0.0 (hosts) or no address")
    check("resolver", "subdomains of listed names are blocked (||x^, as in VPN mode), also those the resolver had cached",
          all(g_blocked(res[n]) for n in DF_SUB), "; ".join(g_txt(n, res[n]) for n in DF_SUB) + f"; before: {INFO['df_precached']}"[:300],
          expect="no address, at once (the filter's NOERROR/no records answer; the resolver's cache flushed at the start)")
    for n, why in DF_ALLOW.items():
        check("resolver", f"not blocked: {why}", g_open(res[n]), g_txt(n, res[n]), expect="its real address")
    c1 = ctrl(); g1 = gai(c1)
    check("resolver", "an unlisted name resolves with the filter on", g_open(g1), g_txt(c1, g1), expect="an address")
    # An app's own DNS to the network's server
    b = dnsa(pa, srv, "ad.doubleclick.net"); a = dnsa(pa, srv, "www.example.org")
    INFO["df_app_dns"] = {"blocked": b, "open": a}
    check("app-dns", "an app's own DNS query for a blocked subdomain gets the filter's answer", b.get("answered") and b.get("rcode") == 0 and b.get("answer") == "NONE",
          b.get("raw", ""), expect="answer, rcode 0, no records")
    check("app-dns", "an app's own DNS query for an unlisted name reaches the server", a.get("answered") and a.get("answer", "NONE") != "NONE",
          a.get("raw", ""), expect="the server's addresses")
    # The resolver's uids (root 0, dns 1051) to servers on dummy paths, where nothing answers: only the filter can
    paths = {}
    for u in ("0", "1051"):
        for fam, s in (("v4", "198.51.100.53"), ("v6", "2001:db8:9::53")):
            paths[f"{u}-{fam}"] = {"blocked": dnsa(u, s, "pagead2.googlesyndication.com"), "open": dnsa(u, s, "www.example.org")}
    INFO["df_paths"] = paths
    for fam in ("v4", "v6"):
        ok = all(paths[f"{u}-{fam}"]["blocked"].get("answered") and paths[f"{u}-{fam}"]["blocked"].get("answer") == "NONE" and
                 not paths[f"{u}-{fam}"]["open"].get("answered") for u in ("0", "1051"))
        check("paths", f"resolver uids, server over {'IPv4' if fam == 'v4' else 'IPv6'}: a blocked subdomain is answered here, an unlisted name goes on to the server",
              ok, json.dumps({k: {x: y.get("raw", "")[-70:] for x, y in v.items()} for k, v in paths.items() if k.endswith(fam)})[:600],
              expect="blocked: answer rcode 0 no records; unlisted: no answer (sent to the dummy server)")
    # Tethering's DNS uid (1052) asks for the hotspot's clients: left alone
    t4 = dnsa("1052", "198.51.100.53", "pagead2.googlesyndication.com")
    INFO["df_tether"] = t4
    check("paths", "tethering's DNS uid (1052, the hotspot's clients) is not filtered", not t4.get("answered"), t4.get("raw", "")[-90:],
          expect="no answer (the query went on to the dummy server)")
    # Private DNS opportunistic (the default)
    adb("settings put global private_dns_mode opportunistic"); time.sleep(8)
    time.sleep(6)  # the filter's negative answers live 5 s in the resolver's cache
    go = gai("s0.2mdn.net"); co = ctrl(); gc = gai(co)
    INFO["df_opportunistic"] = [g_txt("s0.2mdn.net", go), g_txt(co, gc)]
    check("private-dns", "Private DNS automatic (opportunistic): subdomains blocked, other names resolve", g_blocked(go) and g_open(gc),
          "; ".join(INFO["df_opportunistic"]), expect="no address for s0.2mdn.net, an address for the control")
    # Private DNS strict: DoT, which the filter can't see
    adb("settings put global private_dns_specifier dns.google; settings put global private_dns_mode hostname"); time.sleep(20)
    cs = ctrl(); gs = gai(cs); gp = gai("doubleclick.net"); time.sleep(6); gsub = gai("ad.doubleclick.net")
    INFO["df_strict"] = [g_txt(cs, gs), g_txt("doubleclick.net", gp), g_txt("ad.doubleclick.net", gsub)]
    check("private-dns", "strict Private DNS keeps working with the filter on", g_open(gs), INFO["df_strict"][0], expect="an address")
    check("private-dns", "strict Private DNS: listed names still blocked by the hosts file", g_blocked(gp), INFO["df_strict"][1], expect="0.0.0.0")
    INFO["df_strict_subdomain_note"] = "a subdomain under strict Private DNS: " + INFO["df_strict"][2] + " (DoT is not filtered: expected to resolve)"
    adb("settings put global private_dns_mode opportunistic"); time.sleep(10)
    # The program killed: DNS goes on unfiltered, then the filter starts again
    st = df_state("before-kill"); pid = st["pid"]
    root(f"kill -9 {pid}")
    k1 = dnsa(pa, srv, "ad.doubleclick.net"); kc = ctrl(); kg = gai(kc)
    INFO["df_killed"] = {"pid": pid, "app_dns": k1, "resolver": g_txt(kc, kg)}
    check("killed", "the filter's program killed: DNS keeps working (fail open)", k1.get("answered") and g_open(kg),
          f"{k1.get('raw', '')[-80:]}; {g_txt(kc, kg)}", expect="answers from the server, nothing hangs")
    st = df_wait("after-kill", budget=40, pid_not=pid)
    time.sleep(6)
    k2 = dnsa(pa, srv, "ad.doubleclick.net")
    INFO["df_restarted"] = {"state": st, "app_dns": k2}
    check("killed", "the program is started again and filters again", st["procs"] == 1 and st["pid"] != pid and k2.get("answer") == "NONE",
          f"pid {pid} -> {st['pid']} after {st.get('wait_s')} s; {k2.get('raw', '')[-80:]}", expect="a new pid within ~10 s, the subdomain blocked again")
    # The program stopped (SIGSTOP): queries wait for it until Athena's watchdog kills it
    st = df_state("before-stop-signal"); pid = st["pid"]
    root(f"kill -STOP {pid}")
    t0 = time.time(); tries = []
    while time.time() - t0 < 90:
        n = ctrl(); g = gai(n)
        tries.append({"s": round(time.time() - t0, 1), "r": g_txt(n, g)})
        if g_open(g):
            break
        time.sleep(2)
    held = round(time.time() - t0, 1)
    root(f"kill -CONT {pid} 2>/dev/null")
    st = df_wait("after-stop-signal", budget=40, pid_not=pid)
    INFO["df_stalled"] = {"held_s": held, "tries": tries, "state": st, "log": df_logcat()}
    check("stalled", "a stopped program holds DNS at most until the watchdog kills it (~35 s), then DNS works",
          held <= 45 and g_open(g), f"resolved after {held} s; {tries[-2:]}", expect="an address within 45 s")
    check("stalled", "the watchdog's kill is followed by a new program", st["procs"] == 1 and st["pid"] != pid,
          f"pid {pid} -> {st['pid']}", expect="a new pid")
    # Stop: no rule, no program, no rules file
    stop_root("dnsfilter stop"); time.sleep(5)
    st = df_state("stopped")
    time.sleep(6)
    gsub = gai("pagead2.googlesyndication.com")
    INFO["df_stopped"] = {"state": st, "resolver": g_txt("pagead2.googlesyndication.com", gsub)}
    check("stop", "after stop: no raw-table rule (v4, v6), no program, no queue, no rules file",
          df_clean(st) and not st["rules_file"], json.dumps({k: st[k] for k in ("raw4", "raw6", "procs", "queue", "files")}),
          expect="EasyApps-dns gone from both raw tables, libdnsfilter.so ended")
    check("stop", "after stop a subdomain resolves again", g_open(gsub), INFO["df_stopped"]["resolver"], expect="its real address")
    clean_check(state("df-stopped", paths=V4 + V6), "after the DNS filter stop")
    # Uninstall while on: the root watcher removes the raw rule and ends the program
    ok = start_root("before uninstall")
    st = df_wait("before-uninstall")
    check("uninstall", "on again before the uninstall", ok and st["nfq4"], json.dumps({k: st[k] for k in ("raw4", "procs")}))
    time.sleep(5)
    w = watch_state("before-uninstall")
    INFO["df_watch_before"] = w
    INFO["df_watch_ps"] = root("ps -A -o PID,PPID,PGID,ARGS 2>/dev/null | grep -E '[w]atch.sh|[i]notifyd|[l]ibdnsfilter'", 30)
    log(f"UNINSTALL: {adbx(['uninstall', PKG], 120)}")
    t0 = time.time()
    while True:
        st = df_state("after-uninstall"); c = easy_count()
        if (df_clean(st) and c[2] == 0) or time.time() - t0 > 40:
            break
        time.sleep(2)
    gone_s = round(time.time() - t0, 1)
    INFO["df_watch_after_ps"] = root("ps -A -o PID,PPID,PGID,ARGS 2>/dev/null | grep -E '[w]atch.sh|[i]notifyd|[l]ibdnsfilter'; ls -la /data/adb/athena", 30)
    INFO["df_uninstall"] = {"s": gone_s, "state": st, "easy": c, "watch": [l[-200:] for l in watch_log()[-4:]]}
    check("uninstall", "after an uninstall: no raw-table rule, no filter program, no Athena rule (root watcher)",
          df_clean(st) and c[2] == 0 and gone_s <= 30, f"after {gone_s} s: raw4 {st['raw4']} raw6 {st['raw6']} procs {st['procs']} easy {c}",
          expect="all gone within 30 s")
    time.sleep(6)
    gu = gai("ad.doubleclick.net")
    check("uninstall", "after an uninstall subdomains resolve again", g_open(gu), g_txt("ad.doubleclick.net", gu), expect="its real address")
    save_logcat("dnsfilter")


def dnsbig_measure(tag, reps=3):
    """per-lookup cost of a cached name (the resolver answers it from its cache; the hosts file is read first), and the
    answer time for new blocked subdomains"""
    name = "www.wikipedia.org"
    runs = [gai(name, 51) for _ in range(reps)]
    avgs = sorted(r["avg_us"] for r in runs if r["avg_us"] is not None)
    sub = [gai(f"x{len(INFO.get('dnsbig', []))}{i}.doubleclick.net") for i in range(3)]
    row = {"tag": tag, "cached_avg_us": avgs[len(avgs) // 2] if avgs else None, "cached_runs_us": avgs,
           "cached_addr": runs[0]["addr"], "new_sub_first_us": [s["first_us"] for s in sub], "new_sub": [s["addr"] or s["err"] for s in sub],
           "hosts_lines": root("wc -l < /proc/1/root/system/etc/hosts").strip(), "raw4": df_state(tag)["nfq4"]}
    INFO.setdefault("dnsbig", []).append(row)
    log(f"DNSBIG {row}")
    return row


def sc_dnsbig():
    """lookup cost with HaGeZi Pro (adblock format, ~240k names): no Athena; hosts file + filter; hosts file only; filter
    only. The hosts file is read on every lookup; the filter only sees queries that go to DNS."""
    import urllib.request
    setup()
    df_push_gai()
    pro = urllib.request.urlopen(PRO_URL, timeout=120).read().decode("utf-8", "replace")
    INFO["pro_rules"] = sum(1 for l in pro.splitlines() if l.startswith("||"))
    dnsbig_measure("no-athena")
    df_files(pro, [], [])
    r = first_start()
    hv = hosts_wait(120); st = df_wait("on", budget=120)
    check("on", "the big list is in the hosts file and the filter runs", hv["top_athena"] and st["nfq4"],
          f"{json.dumps(hv)[:160]}; nfq4 {st['nfq4']} procs {st['procs']}", expect="both on")
    full = dnsbig_measure("hosts+filter")
    # Hosts file only: the filter's rules taken out of the raw table by hand
    root("iptables -w -t raw -F EasyApps-dns; ip6tables -w -t raw -F EasyApps-dns")
    hosts_only = dnsbig_measure("hosts-only")
    # Filter only: Athena's hosts mount taken off (init's namespace), the rule put back
    root("nsenter -t 1 -m -- umount /system/etc/hosts 2>&1 || umount /system/etc/hosts")
    for t in ("iptables", "ip6tables"):
        root(f"{t} -w -t raw -A EasyApps-dns -p udp -m udp --dport 53 -j NFQUEUE --queue-num {DF_QUEUE} --queue-bypass")
    filter_only = dnsbig_measure("filter-only")
    INFO["dnsbig_table"] = {r["tag"]: {"cached_avg_us": r["cached_avg_us"], "new_sub_first_us": r["new_sub_first_us"],
                                       "hosts_lines": r["hosts_lines"], "filter": r["raw4"]} for r in INFO["dnsbig"]}
    check("dnsbig", "lookup cost measured (no Athena / hosts+filter / hosts only / filter only)",
          all(r["cached_avg_us"] for r in INFO["dnsbig"]), json.dumps(INFO["dnsbig_table"])[:700],
          expect="numbers for each (information)")
    check("dnsbig", "with the filter only, new subdomains are answered at once", all(u is not None and u < 200_000 for u in filter_only["new_sub_first_us"]),
          f"{filter_only['new_sub_first_us']} us; {filter_only['new_sub']}", expect="under 200 ms each, no address")
    stop_root("dnsbig stop")
    save_logcat("dnsbig")


SC = {"rootinfo": sc_rootinfo, "basic": sc_basic, "lifecycle": sc_lifecycle, "dns": sc_dns, "profile": sc_profile,
      "modeswitch": sc_modeswitch, "sudeny": sc_sudeny,
      "logs": sc_logs, "abp": sc_abp,
      "uninstall": sc_uninstall, "uninstallksu": lambda: sc_uninstall(True), "clear": sc_clear, "clearksu": lambda: sc_clear(True),
      "dnsfilter": sc_dnsfilter, "dnsbig": sc_dnsbig}

try:
    SC[A.scenario]()
    if PKG:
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

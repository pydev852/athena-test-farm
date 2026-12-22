#!/usr/bin/env python3
"""deadcode: the dead-code cleanup of Athena (Kin69/Athena local branch dead-code) against its base hosts-multiname
c1af948, on one rooted google_apis emulator. Each job installs --old-apk, then updates to --new-apk (the control job
updates the base to itself), so the two jobs differ only in the build that runs after the update.

usage: deadcode.py --old-apk A --new-apk B --build LABEL --out DIR

Steps
  seed    --old-apk installed and opened once; settings.preferences_pb written as root with a non-default value for every
          setting of the base, including the five removed ones (malwareProtection, adBlocker, trackerProtection,
          dontShowHelp, ipv6); custom block domains tiktok.com and example.org written into the Room database; the
          old build opened again and stopped; the settings file pulled (before.json)
  update  adb install -r of --new-apk, opened and stopped; the settings file pulled again (after.json); custom domains
          compared
  dns     VPN on through the UI; raw DNS queries for the blocked names (A, AAAA with EDNS DO, HTTPS with a cookie and CD,
          EDNS version 1, two OPT records, TXT with ECS, TCP) to 198.18.0.1: the answer bytes are recorded, and a name
          that is not blocked must resolve
  flap    Wi-Fi off 5 s and on again, then the same queries; logcat checked for SecurityException and crashes
Everything goes to --out: result.json, timeline.txt, before.json/after.json, logcat, ui dumps.
"""
import argparse, json, os, re, sqlite3, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
D = "/data/local/tmp/dc"
REMOVED = ["malwareProtection", "adBlocker", "trackerProtection", "dontShowHelp", "ipv6"]
BLOCK_DOMAINS = ["tiktok.com", "example.org"]

ap = argparse.ArgumentParser()
ap.add_argument("--old-apk", required=True)
ap.add_argument("--new-apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
A = ap.parse_args()
OUT = os.path.abspath(A.out)
for d in ("ui", "files"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "checks": [],
        "answers": {}}
PKG = UID = None


def log(msg):
    l = f"{time.time() - T0:8.1f} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1, default=str)


def check(name, ok, detail="", info=False):
    INFO["checks"].append({"name": name, "ok": bool(ok), "detail": detail, "info": info})
    log(f"CHECK {'OK ' if ok else 'BUG'} {name}{' (info)' if info else ''}: {str(detail)[:400]}")
    save("running")


def root(cmd, to=60):
    return adb(f"su 0 sh -c '{cmd}'", to)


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


# ---------------- VPN state and start (focus-gated taps, as in tunfault.py) ----------------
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
            elif i and re.search(r"type: VPN", l):  # API 24-25 format
                nets[i.group(1)] = ""
    return nets


def vpn_up():
    v = vpns()
    if any(o == UID for o in v.values()):
        return True
    svc = "ServiceRecord" in adb(f"dumpsys activity services {PKG} | grep -m1 ServiceRecord")
    if v and svc:
        return True
    return svc and "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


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
    open(os.path.join(OUT, "ui", f"ui-{i:02d}.xml"), "w").write(x + "\n")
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


def start_vpn(pkg):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pkg}/{ACT}", 60)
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
        elif pkg in f and any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            n, t = find(nodes, ["Cancel"])
            if n: tap(pkg, n, "keep firewall on: Cancel", fg)
        elif pkg in f and not up and shield_taps >= 2 and relaunches < 3:
            relaunches += 1; shield_taps = 0
            log(f"shield taps had no effect: relaunch #{relaunches}")
            adb(f"am force-stop {pkg}"); time.sleep(1); adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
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
                    if fg != pkg and relaunches < 3:
                        relaunches += 1; shield_taps = 0
                        adb(f"am force-stop {pkg}"); time.sleep(1); adb(f"am start -W -n {pkg}/{ACT}", 60); time.sleep(5)
        else:
            log(f"unexpected focus {f}; relaunching")
            adb(f"am start -W -n {pkg}/{ACT}", 60)
        time.sleep(2.5)
    return vpn_up()



# ---------------- DataStore preferences (settings.preferences_pb) ----------------
def varint(n):
    n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return bytes(out)


def ld(field, data):
    return varint(field << 3 | 2) + varint(len(data)) + data


def enc_value(t, v):
    if t == "b": return varint(1 << 3) + varint(1 if v else 0)
    if t == "f": return varint(2 << 3 | 5) + struct.pack("<f", v)
    if t == "i": return varint(3 << 3) + varint(v)
    if t == "l": return varint(4 << 3) + varint(v)
    if t == "s": return ld(5, v.encode())
    raise ValueError(t)


def encode(prefs):
    return b"".join(ld(1, ld(1, k.encode()) + ld(2, enc_value(t, v))) for k, (t, v) in prefs.items())


def rd_varint(b, i):
    n = s = 0
    while True:
        x = b[i]; i += 1; n |= (x & 0x7F) << s; s += 7
        if not x & 0x80: return n, i


def fields(b):
    i = 0
    while i < len(b):
        tag, i = rd_varint(b, i); f, w = tag >> 3, tag & 7
        if w == 0: v, i = rd_varint(b, i)
        elif w == 2: l, i = rd_varint(b, i); v = b[i:i + l]; i += l
        elif w == 5: v = b[i:i + 4]; i += 4
        elif w == 1: v = b[i:i + 8]; i += 8
        else: raise ValueError(w)
        yield f, w, v


def decode(b):
    res = {}
    for f, w, entry in fields(b):
        k = val = None
        for ef, ew, ev in fields(entry):
            if ef == 1: k = ev.decode()
            elif ef == 2:
                for vf, vw, vv in fields(ev):
                    if vf == 1: val = ["b", bool(vv)]
                    elif vf == 2: val = ["f", round(struct.unpack("<f", vv)[0], 4)]
                    elif vf == 3: val = ["i", vv - (1 << 64) if vv >= 1 << 63 else vv]
                    elif vf == 4: val = ["l", vv - (1 << 64) if vv >= 1 << 63 else vv]
                    elif vf == 5: val = ["s", vv.decode()]
        res[k] = val
    return res


# A value other than the default for every setting of the base (domain/model/Settings.kt at c1af948) that a short run
# without a lock, root or Shizuku can keep; the five removed ones are set too
SEED = {
    "isFirstTimeRunning": ("b", False), "defaultAdListsOffered": ("b", True), "firewallRunning": ("b", False),
    "vpnRestartTimes": ("s", ""), "ipv6Starts": ("s", ""), "ipv6LeakBuild": ("s", "farm/leak/build"),
    "rootRulesInstalled": ("b", False), "rootBootId": ("s", "7"), "screenProtection": ("b", True),
    "blockPort80": ("b", True), "defaultRoute": ("s", "home"), "fingerprint": ("b", False), "lockImmediately": ("b", False),
    "notificationButtonsWhenLocked": ("b", True), "logs": ("b", True), "showSystemPackages": ("b", True),
    "showOfflinePackages": ("b", True), "wiFiDefault": ("b", True), "cellularDefault": ("b", False),
    "startOnBoot": ("b", False), "ipv4": ("s", "10.0.10.1"), "ipv6": ("s", "fd00:0:0:10::77"), "allowIpv6": ("b", False),
    "allowLocal": ("b", False), "blockWifiWhenScreenOff": ("b", False), "blockCellularWhenScreenOff": ("b", True),
    "permanentNotification": ("b", True), "useNetworkDns": ("b", False), "dnsServer1": ("s", "8.8.8.8"),
    "dnsServer2": ("s", "8.8.4.4"), "dnsServer1v6": ("s", "2001:4860:4860::8888"),
    "dnsServer2v6": ("s", "2001:4860:4860::8844"), "useNetworkDnsOnCaptivePortal": ("b", False),
    "networkSpeedMonitor": ("b", False), "useRootMode": ("b", False), "useShizukuMode": ("b", False),
    "shizukuOwnedAppIds": ("s", "10123"), "shizukuChainFoundOff": ("b", True), "shizukuMeteredAppIds": ("s", "10124"),
    "shizukuWifiAppIds": ("s", "10125"), "automaticTheme": ("b", False), "darkTheme": ("b", True),
    "useDynamicIcons": ("b", True), "dynamicTheme": ("b", True), "amoledTheme": ("b", True), "customColor": ("i", -16744320),
    "showDialog": ("b", False), "sendNotificationOnInstall": ("b", True), "PID": ("i", 0),
    "malwareProtection": ("b", True), "adBlocker": ("b", True), "trackerProtection": ("b", True),
    "autoUpdateEnabled": ("b", False), "autoUpdateInterval": ("l", 43200000), "premiumUnlocked": ("b", True),
    "dontShowHelp": ("b", True),
}
DS = None  # the app's settings file


def pull_settings(tag):
    root(f"cp {DS} {D}/s.pb 2>/dev/null; chmod 666 {D}/s.pb")
    p = os.path.join(OUT, "files", f"settings-{tag}.preferences_pb")
    adbx(["pull", f"{D}/s.pb", p], 60)
    root(f"rm -f {D}/s.pb")
    try:
        d = decode(open(p, "rb").read())
    except Exception as e:
        log(f"settings {tag}: {e}"); d = {}
    json.dump(d, open(os.path.join(OUT, f"{tag}.json"), "w"), indent=1, sort_keys=True)
    log(f"settings {tag}: {len(d)} keys")
    return d


def db_domains(tag):
    dd = f"/data/data/{PKG}/databases"
    root(f"rm -rf {D}/db; mkdir -p {D}/db; for f in packages packages-wal packages-shm; do "
         f"[ -f {dd}/$f ] && cp {dd}/$f {D}/db/; done; chmod 777 {D}/db; chmod 666 {D}/db/*")
    local = os.path.join(OUT, "files", f"db-{tag}")
    os.makedirs(local, exist_ok=True)
    for f in ("packages", "packages-wal", "packages-shm"):
        adbx(["pull", f"{D}/db/{f}", os.path.join(local, f)], 60)
    p = os.path.join(local, "packages")
    try:
        c = sqlite3.connect(p)
        doms = sorted(c.execute("SELECT domain, is_allowlist, is_regex, is_enabled FROM custom_domains").fetchall())
        apps = c.execute("SELECT COUNT(*) FROM applications").fetchone()[0]
        c.close()
        return p, doms, apps
    except sqlite3.Error as e:
        log(f"db {tag}: {e}"); return p, None, None


def db_seed():
    adb(f"am force-stop {PKG}"); time.sleep(2)
    p, doms, apps = db_domains("seed")
    c = sqlite3.connect(p)
    now = int(time.time() * 1000)
    for dom in BLOCK_DOMAINS:
        c.execute("INSERT INTO custom_domains (domain, description, is_regex, is_allowlist, created_at, is_enabled) "
                  "VALUES (?, 'farm', 0, 0, ?, 1)", (dom, now))
    c.commit(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
    for f in ("-wal", "-shm"):
        if os.path.exists(p + f): os.remove(p + f)
    adbx(["push", p, f"{D}/db/packages.new"], 60)
    dd = f"/data/data/{PKG}/databases"
    own = root(f"stat -c %u:%g {dd}").strip()
    o = root(f"am force-stop {PKG}; cp {D}/db/packages.new {dd}/packages && rm -f {dd}/packages-wal {dd}/packages-shm && "
             f"chown {own} {dd}/packages && chmod 660 {dd}/packages && restorecon {dd}/packages; am force-stop {PKG}")
    log(f"db seed: {o}")


def seed_settings():
    adb(f"am force-stop {PKG}"); time.sleep(2)
    local = os.path.join(OUT, "files", "seed.preferences_pb")
    open(local, "wb").write(encode(SEED))
    adbx(["push", local, f"{D}/seed.pb"], 60)
    files = f"/data/data/{PKG}/files"
    own = root(f"stat -c %u:%g {files}").strip()
    o = root(f"am force-stop {PKG}; mkdir -p {files}/datastore && cp {D}/seed.pb {DS} && chown -R {own} {files}/datastore && "
             f"chmod 700 {files}/datastore && chmod 600 {DS} && restorecon -R {files}/datastore; am force-stop {PKG}; ls -lZ {files}/datastore")
    log(f"settings seed ({len(SEED)} keys, owner {own}): {o}")


def open_app(tag, wait=10):
    adb("logcat -c")
    o = adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(wait)
    f = focus()
    alive = bool(adb(f"pidof {PKG}"))
    log(f"open {tag}: alive={alive} focus={f} {o[-120:]}")
    adb("input keyevent KEYCODE_HOME"); time.sleep(1)
    lc = os.path.join(OUT, f"logcat-{tag}.txt")
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, lc)
    crash = [l.rstrip() for l in open(lc, errors="replace") if re.search(r"FATAL EXCEPTION|Fatal signal|AndroidRuntime: Process: com.kin", l)]
    check(f"{tag}: no crash on start", not crash and alive, crash[:5] or f)
    return lc


# ---------------- DNS queries ----------------
def qname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def opt(version=0, do=False, options=b"", xrcode=0, size=1232):
    return b"\0" + struct.pack(">HHBBHH", 41, size, xrcode, version, 0x8000 if do else 0, len(options)) + options


def msg(name, qtype, flags=0x0100, additional=()):
    return struct.pack(">HHHHHH", 0xBEEF, flags, 1, 0, 0, len(additional)) + qname(name) + struct.pack(">HH", qtype, 1) + b"".join(additional)


QUERIES = {
    "a-plain": ("udp", msg("tiktok.com", 1)),
    "aaaa-do": ("udp", msg("www.tiktok.com", 28, flags=0x0120, additional=[opt(do=True)])),
    "https-cookie-cd": ("udp", msg("example.org", 65, flags=0x0110, additional=[opt(options=struct.pack(">HH", 10, 8) + b"\x01\x02\x03\x04\x05\x06\x07\x08")])),
    "a-badvers": ("udp", msg("ExAmPlE.oRg", 1, additional=[opt(version=1, do=True)])),
    "a-two-opt": ("udp", msg("tiktok.com", 1, additional=[opt(), opt(do=True)])),
    "txt-ecs": ("udp", msg("tiktok.com", 16, additional=[opt(options=struct.pack(">HHHBB", 8, 7, 1, 24, 0) + b"\xc6\x33\x64")])),
    "a-tcp-do": ("tcp", msg("www.example.org", 1, additional=[opt(do=True)])),
}


def ask(proto, q):
    return adb(f"{D}/dnsraw {proto} 198.18.0.1 {q.hex()}", 30).strip()


def dns_round(tag):
    res = {}
    for k, (proto, q) in QUERIES.items():
        res[k] = ask(proto, q)
        log(f"DNS {tag} {k}: {res[k]}")
    INFO["answers"][tag] = res
    for k, v in res.items():
        check(f"{tag}: blocked name {k} answered", v.startswith("ANSWER "), v[:120])
    a = ask("udp", msg("example.com", 1))
    m = re.match(r"ANSWER ([0-9a-f]+)", a)
    ok = bool(m) and len(m.group(1)) > 24 and int(m.group(1)[6:8], 16) & 0xF == 0 and int(m.group(1)[12:16], 16) > 0
    check(f"{tag}: example.com resolves through the VPN", ok, a[:120])
    save("running")


# ---------------- main ----------------
log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"))}
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "input keyevent 82", "logcat -G 16M"):
    adb(c)
if not adb("su 0 id").startswith("uid=0"):
    save("fail: no su"); sys.exit(0)
adb(f"mkdir -p {D} && chmod 777 {D}")
log(f"push dnsraw: {adbx(['push', os.path.join(HERE, 'dnsraw'), f'{D}/dnsraw'], 60)}")
adb(f"chmod 755 {D}/dnsraw")

# seed
log(f"install old: {adbx(['install', '-r', '-g', A.old_apk], 300)[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
if not pk:
    save("fail: install"); sys.exit(0)
PKG = pk[0]; UID = pkg_uid(PKG)
DS = f"/data/data/{PKG}/files/datastore/settings.preferences_pb"
INFO.update(pkg=PKG, uid=UID)
for c in (f"appops set {PKG} ACTIVATE_VPN allow", f"dumpsys deviceidle whitelist +{PKG}",
          f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow", f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
    adb(c)
open_app("old-first")
seed_settings()
db_seed()
open_app("old-seeded")
adb(f"am force-stop {PKG}"); time.sleep(2)
before = pull_settings("before")
_, doms0, apps0 = db_domains("before")
check("seed read by the old build (every seeded key still there)", all(before.get(k) == list(v) for k, v in SEED.items()),
      {k: (before.get(k), list(v)) for k, v in SEED.items() if before.get(k) != list(v)})

# update
log(f"install -r new: {adbx(['install', '-r', '-g', A.new_apk], 300)[-200:]}")
INFO["version_after"] = adb(f"dumpsys package {PKG} | grep -m2 -E 'versionName|lastUpdateTime'")
open_app("new-first", wait=15)
adb(f"am force-stop {PKG}"); time.sleep(2)
after = pull_settings("after")
_, doms1, apps1 = db_domains("after")
changed = {k: (before.get(k), after.get(k)) for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)}
INFO["settings_changed_by_update"] = changed
log(f"settings changed by the update: {changed}")
check("custom domains kept across the update", doms0 == doms1 and doms0, f"{doms0} -> {doms1}")
check("app rows kept across the update", apps0 == apps1 and apps0, f"{apps0} -> {apps1}")
open_app("new-second", wait=8)
adb(f"am force-stop {PKG}"); time.sleep(2)
again = pull_settings("again")
INFO["settings_changed_by_second_start"] = {k: (after.get(k), again.get(k)) for k in sorted(set(after) | set(again)) if after.get(k) != again.get(k)}

# dns
adb("logcat -c")
if not start_vpn(PKG):
    save("fail: vpn not started"); sys.exit(0)
time.sleep(8)
dns_round("vpn")

# flap
for c in ("svc wifi disable", "sleep 5", "svc wifi enable"):
    adb(c, 30)
time.sleep(20)
dns_round("after-flap")
lc = os.path.join(OUT, "logcat-vpn.txt")
adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, lc)
bad = [l.rstrip()[:300] for l in open(lc, errors="replace")
       if re.search(r"FATAL EXCEPTION|Fatal signal|SecurityException.*(com\.kin\.athena|CHANGE_NETWORK_STATE)|CHANGE_NETWORK_STATE", l)]
check("no crash or SecurityException with the VPN and a Wi-Fi flap", not bad, bad[:8])
save("done")

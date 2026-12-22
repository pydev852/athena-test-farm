#!/usr/bin/env python3
"""Backup import fix test on a rooted google_apis emulator (adb root).

usage: backuprestore.py --scenario S --apk-dir DIR [--exports DIR] --out DIR

APKs in --apk-dir: old180.apk (1.80 GitHub release), main.apk (main ec81167 release), new.apk (fixed build, release),
newdebug.apk (fixed build, debug), probe apps pa pw pc pb pn (INTERNET only, no code).

Scenarios
  exports    1.80 and main each: fresh install, first start, a used install seeded as files (settings, app rules of
             the probe apps, custom domains incl. an invalid name and a catastrophic regex, lists incl. the old
             built-in small.oisd.nl and a list with a bad scheme), then Settings > Privacy > Export Backup through the
             UI and DocumentsUI. Writes export-old180.json and export-main.json.
  vpn-180 / vpn-main / root-180 / root-main / vpn-main-debug
             the fixed build on a used install: PIN lock, premium, fixed DNS servers, auto-update off, lock on resume
             off, the probe apps all allowed, example.com in the blocklist but disabled, HaGeZi Pro already in the
             lists; the firewall running in VPN mode, or in root mode through farmsu. Then the export is imported
             through the UI, and:
               - mode, lock, premium, first-run flags, DNS servers, auto-update and the firewall's own state kept;
               - the backed-up preferences restored;
               - app rules reach the running firewall at once (real traffic from the probe apps' uids; iptables in
                 root mode); example.com blocked by DNS at once (enabled by the import);
               - lists merged by URL, no duplicates, missing lists downloaded; custom domains not duplicated; the
                 invalid entries skipped;
             a second import of the same file changes nothing and downloads nothing; a 30 MB junk file, malformed JSON
             and a JSON array are refused and change nothing; the lock screen still shows after a restart.
  compat     the fixed build's export (with settings, DNS servers, settingsIncluded) imported into main through its UI.
Everything goes to --out: result.json (checks), timeline.txt, ui dumps, screenshots, logcat, pulled files.
"""
import argparse, html, json, os, re, sqlite3, struct, subprocess, sys, time

ACT = "com.kin.athena.presentation.MainActivity"
PIN = "135790"
LOCK_ROUTE = "subSettings/lock/null"
D = "/data/local/tmp/br"
SERVER, PORT = "203.0.113.1", 8080
HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
ADAWAY = "https://adaway.org/hosts.txt"
OISD = "https://small.oisd.nl"
BLOCKED_IPS = {"0.0.0.0", "::", "127.0.0.1", "::1"}

ap = argparse.ArgumentParser()
ap.add_argument("--scenario", required=True)
ap.add_argument("--apk-dir", required=True)
ap.add_argument("--exports", default="")
ap.add_argument("--out", required=True)
A = ap.parse_args()
OUT = os.path.abspath(A.out)
for d in ("ui", "shot", "files"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"scenario": A.scenario, "gh_run": os.environ.get("GITHUB_RUN_ID"), "checks": [], "steps": []}
PKG = "com.kin.athena"
UIDS = {}


def log(msg):
    l = f"{time.time() - T0:8.1f} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1, default=str)


def check(name, ok, detail=""):
    INFO["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
    log(f"CHECK {'OK ' if ok else 'BUG'} {name}: {str(detail)[:400]}")
    save("running")
    return ok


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


# ---------------- UI ----------------
UIN = [0]


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def screen():
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    return (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)


def uidump(tag=""):
    i = UIN[0]; UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    open(os.path.join(OUT, "ui", f"ui-{i:03d}{('-' + tag) if tag else ''}.xml"), "w").write(x + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = {k: html.unescape(v) for k, v in re.findall(r'([\w-]+)="([^"]*)"', m.group(1))}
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
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2}")


def shot(tag):
    p = os.path.join(OUT, "shot", f"{UIN[0]:03d}-{tag}.png")
    with open(p, "wb") as f:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, timeout=30)


def swipe_up():
    W, H = screen()
    adb(f"input swipe {W // 2} {int(H * 0.75)} {W // 2} {int(H * 0.3)} 300")
    time.sleep(1.2)


def handle_common(nodes, f):
    """System dialogs on the way: runtime permissions, battery, VPN consent, ANR"""
    anr, _ = find(nodes, ["Wait"])
    if anr and any("isn't responding" in (n.get("text") or "") for n in nodes):
        tapn(anr, "ANR Wait"); INFO["anr"] = INFO.get("anr", 0) + 1; return True
    if "GrantPermissions" in f or "permissioncontroller" in f or "packageinstaller" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "While using the app"])
        if n:
            tapn(n, "permission " + t); return True
    if "RequestIgnoreBatteryOptimizations" in f or "com.android.settings" in f:
        n, t = find(nodes, ["Allow", "ALLOW", "OK", "Yes"])
        if n:
            tapn(n, "battery " + t); return True
    if "com.android.vpndialogs" in f:
        n, t = find(nodes, ["OK", "Allow"])
        if n:
            tapn(n, "vpn consent " + t); return True
    return False


def is_lock(nodes):
    return all(find(nodes, [d])[0] for d in "0123456789")


def unlock(nodes):
    for d in PIN:
        n, _ = find(nodes, [d])
        if n:
            tapn(n, f"PIN {d}")
        time.sleep(0.5)
    time.sleep(3)


def open_app(wait=4):
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(wait)


def stop_app():
    adb(f"am force-stop {PKG}")
    time.sleep(2)


def shield_node(nodes):
    W, H = screen()
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def settings_button(nodes):
    n, _ = find(nodes, ["Settings"])
    if n and n.get("package") == PKG and n["b"][3] < screen()[1] * 0.2:
        return n, "settings"
    n, _ = find(nodes, ["More options"])
    if n:
        return n, "menu"
    # 1.80: no content description; the top bar's rightmost button
    W, H = screen()
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][0] >= W * 0.65
         and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: -n["b"][0])
    return (c[0], "geometric") if c else (None, None)


def home(tag="home"):
    """Athena in front on its home screen (unlocked, dialogs closed). Returns the nodes."""
    open_app()
    for i in range(14):
        f = focus(); nodes = uidump(f"{tag}-{i}")
        if handle_common(nodes, f):
            time.sleep(2); continue
        if PKG not in f:
            open_app(); continue
        if is_lock(nodes):
            log("lock screen: entering the PIN"); unlock(nodes); continue
        btn, how = settings_button(nodes)
        if btn and shield_node(nodes):
            return nodes
        n, t = find(nodes, ["Cancel", "Close", "Got it", "OK", "Skip", "Not now", "Later"])
        if n:
            tapn(n, f"dialog {t}"); time.sleep(1.5); continue
        log(f"home? texts={texts(nodes)[:20]}")
        adb("input keyevent KEYCODE_BACK"); time.sleep(1.5)
        if PKG not in focus():
            open_app()
    shot(f"{tag}-not-home")
    return uidump(f"{tag}-last")


def scroll_tap(labels, why, swipes=8, contains=False):
    for i in range(swipes):
        nodes = uidump(why)
        n, t = find(nodes, labels, contains)
        if n:
            tapn(n, why); time.sleep(2); return True
        swipe_up()
    log(f"not found: {labels}")
    shot("notfound-" + why)
    return False


def open_privacy():
    nodes = home()
    btn, how = settings_button(nodes)
    if not btn:
        log(f"no settings button: {texts(nodes)[:20]}"); return False
    tapn(btn, f"settings button ({how})"); time.sleep(2)
    if how == "menu":
        if not scroll_tap(["Settings"], "menu-settings", swipes=1):
            return False
    return scroll_tap(["Privacy & Security", "Privacy"], "privacy")


def confirm_dialog():
    for i in range(4):
        nodes = uidump("backup-dialog")
        n, t = find(nodes, ["Confirm"])
        if n:
            log(f"backup dialog: {texts(nodes)[:14]}")
            tapn(n, "dialog Confirm"); time.sleep(3); return True
        time.sleep(1)
    return False


def docsui(f, nodes):
    return "documentsui" in f or any("documentsui" in (n.get("package") or "") for n in nodes)


def roots_drawer(nodes):
    n, _ = find(nodes, ["Show roots"])
    if n:
        tapn(n, "picker: show roots"); time.sleep(2); return True
    return False


def ls_downloads():
    return set(x for x in adb("ls /sdcard/Download").splitlines() if x.strip() and "No such" not in x)


def ui_export(tag):
    """Settings > Privacy > Export Backup > Confirm > DocumentsUI Save. Returns the local copy of the new file."""
    before = ls_downloads()
    if not open_privacy() or not scroll_tap(["Export Backup"], "export") or not confirm_dialog():
        check(f"{tag}: export dialog reached", False, ""); return None
    saved = False
    for i in range(14):
        f = focus(); nodes = uidump(f"export-picker-{i}")
        if not docsui(f, nodes):
            if saved:
                break
            time.sleep(2); continue
        log(f"picker texts={texts(nodes)[:24]}")
        n, t = find(nodes, ["SAVE", "Save"])
        if n and n.get("enabled", "true") == "true":
            tapn(n, "picker " + t); saved = True; time.sleep(3); continue
        if roots_drawer(nodes):
            nodes = uidump("export-roots")
            n, t = find(nodes, ["Downloads"])
            if n:
                tapn(n, "picker root Downloads"); time.sleep(2)
            continue
        time.sleep(2)
    new = []
    for i in range(15):
        new = sorted(ls_downloads() - before)
        if new:
            break
        time.sleep(1)
    if not new:
        check(f"{tag}: export wrote a file to Download", False, f"saved={saved}"); shot("export-none"); return None
    time.sleep(2)
    local = os.path.join(OUT, f"export-{tag}.json")
    adbx(["pull", f"/sdcard/Download/{new[-1]}", local])
    check(f"{tag}: export wrote a file to Download", os.path.exists(local), f"{new[-1]} {os.path.getsize(local) if os.path.exists(local) else 0} bytes")
    return local


def ui_import(name, tag):
    """Settings > Privacy > Import Backup > Confirm > DocumentsUI: Downloads > name. True when the file was picked."""
    adb("logcat -c")
    if not open_privacy() or not scroll_tap(["Import Backup"], "import") or not confirm_dialog():
        check(f"{tag}: import dialog reached", False, ""); return False
    picked = False; drawer = 0; storage = False
    for i in range(16):
        f = focus(); nodes = uidump(f"import-picker-{i}")
        if not docsui(f, nodes):
            if picked:
                break
            time.sleep(2); continue
        log(f"picker texts={texts(nodes)[:24]}")
        n, t = find(nodes, [name])
        if n:
            tapn(n, f"picker file {name}"); picked = True; time.sleep(3); continue
        if drawer < 3 and roots_drawer(nodes):
            drawer += 1
            nodes = uidump("import-roots")
            if drawer == 1:
                n, t = find(nodes, ["Downloads"])
            else:
                # the device's storage root, then its Download folder
                W, H = screen()
                n = next((x for x in nodes if re.search(r"sdk_gphone|Internal storage|Pixel|GB free", x.get("text", "") or "")), None)
                storage = n is not None
            if n:
                tapn(n, "picker root"); time.sleep(2)
            continue
        if storage:
            n, t = find(nodes, ["Download"])
            if n:
                tapn(n, "picker folder Download"); storage = False; time.sleep(2); continue
        time.sleep(2)
    check(f"{tag}: file {name} picked in DocumentsUI", picked, f"focus={focus()[-80:]}")
    time.sleep(6)
    return picked


# ---------------- device files ----------------
def dpath(rel):
    return f"/data/data/{PKG}/{rel}"


def pull_app_file(rel, local):
    adb(f"rm -f {D}/pull.tmp; cp {dpath(rel)} {D}/pull.tmp 2>/dev/null && chmod 666 {D}/pull.tmp")
    if os.path.exists(local):
        os.remove(local)
    adbx(["pull", f"{D}/pull.tmp", local])
    return os.path.exists(local)


def app_uid():
    return adb(f"stat -c %u /data/data/{PKG}").strip()


def push_app_file(local, rel):
    adbx(["push", local, f"{D}/push.tmp"])
    uid = app_uid(); p = dpath(rel)
    o = adb(f"mkdir -p $(dirname {p}) && if [ -f {p} ]; then cat {D}/push.tmp > {p}; else cp {D}/push.tmp {p}; fi && "
            f"chown {uid}:{uid} {p} $(dirname {p}) && chmod 600 {p} && restorecon -R $(dirname {p}) && rm {D}/push.tmp && echo done")
    if "done" not in o:
        log(f"push {rel}: {o}")


# DataStore Preferences protobuf (PreferenceMap { map<string, Value> preferences = 1 })
def varint(n):
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b); return bytes(out)


def field(num, wire, payload):
    key = varint((num << 3) | wire)
    if wire == 0:
        return key + varint(payload)
    if wire == 2:
        return key + varint(len(payload)) + payload
    return key + payload


def encode_prefs(prefs):
    out = b""
    for k, (typ, v) in prefs.items():
        if typ == "bool":
            val = field(1, 0, 1 if v else 0)
        elif typ == "int":
            val = field(3, 0, v)
        elif typ == "long":
            val = field(4, 0, v)
        elif typ == "float":
            val = field(2, 5, struct.pack("<f", v))
        elif typ == "string":
            val = field(5, 2, v.encode())
        else:
            continue
        out += field(1, 2, field(1, 2, k.encode()) + field(2, 2, val))
    return out


def read_varint(b, i):
    shift = n = 0
    while True:
        c = b[i]; i += 1
        n |= (c & 0x7F) << shift; shift += 7
        if not c & 0x80:
            return n, i


def parse_msg(b):
    i = 0; fields = []
    while i < len(b):
        key, i = read_varint(b, i)
        num, wire = key >> 3, key & 7
        if wire == 0:
            v, i = read_varint(b, i)
        elif wire == 2:
            ln, i = read_varint(b, i); v = b[i:i + ln]; i += ln
        elif wire == 5:
            v = b[i:i + 4]; i += 4
        elif wire == 1:
            v = b[i:i + 8]; i += 8
        else:
            raise ValueError(f"wire {wire}")
        fields.append((num, wire, v))
    return fields


def decode_prefs(b):
    prefs = {}
    for num, wire, entry in parse_msg(b):
        if num != 1:
            continue
        key = val = None
        for n2, w2, v2 in parse_msg(entry):
            if n2 == 1:
                key = v2.decode()
            elif n2 == 2:
                for n3, w3, v3 in parse_msg(v2):
                    if n3 == 1:
                        val = ("bool", bool(v3))
                    elif n3 == 2:
                        val = ("float", struct.unpack("<f", v3)[0])
                    elif n3 in (3, 4):
                        n = v3 - (1 << 64) if v3 >= 1 << 63 else v3
                        if n3 == 3 and n >= 1 << 31:
                            n -= 1 << 32
                        val = ("int" if n3 == 3 else "long", n)
                    elif n3 == 5:
                        val = ("string", v3.decode(errors="replace"))
        prefs[key] = val
    return prefs


def prefs_read(tag="prefs"):
    local = os.path.join(OUT, "files", f"{tag}.preferences_pb")
    if not pull_app_file("files/datastore/settings.preferences_pb", local):
        return {}
    return decode_prefs(open(local, "rb").read())


def prefs_set(changes):
    stop_app()
    p = prefs_read("before-set")
    p.update(changes)
    local = os.path.join(OUT, "files", "set.preferences_pb")
    open(local, "wb").write(encode_prefs(p))
    push_app_file(local, "files/datastore/settings.preferences_pb")
    got = prefs_read("after-set")
    log(f"prefs set: {({k: got.get(k) for k in changes})}")


def pv(prefs, key):
    v = prefs.get(key)
    return v[1] if v else None


def db_pull(tag):
    local = os.path.join(OUT, "files", f"db-{tag}")
    os.makedirs(local, exist_ok=True)
    for f in ("packages", "packages-wal", "packages-shm"):
        pull_app_file(f"databases/{f}", os.path.join(local, f))
    return os.path.join(local, "packages")


def db_write(tag, sql_fn):
    stop_app()
    p = db_pull(tag)
    c = sqlite3.connect(p)
    sql_fn(c)
    c.commit(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
    for s in ("-wal", "-shm"):
        if os.path.exists(p + s):
            os.remove(p + s)
    adb(f"rm -f {dpath('databases/packages-wal')} {dpath('databases/packages-shm')}")
    push_app_file(p, "databases/packages")


def db_state(tag):
    p = db_pull(tag)
    c = sqlite3.connect(p)
    out = {
        "apps": {r[0]: list(r[1:]) for r in c.execute(
            "SELECT package_id, internet_access, cellular_access, bypass_vpn, is_pinned FROM applications WHERE package_id LIKE 'org.athenafarm.%'")},
        "domains": [list(r) for r in c.execute("SELECT domain, is_regex, is_allowlist, is_enabled FROM custom_domains ORDER BY domain, is_allowlist")],
        "app_rows": c.execute("SELECT COUNT(*) FROM applications").fetchone()[0],
    }
    c.close()
    return out


def hosts_read(tag):
    local = os.path.join(OUT, "files", f"hosts-{tag}.json")
    if not pull_app_file("files/hosts.json", local):
        return None
    try:
        return json.load(open(local))
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def list_files():
    """downloaded list files in filesDir: name -> (size, mtime)"""
    o = adb(f"ls -l --time-style=+%s {dpath('files')} 2>/dev/null || ls -l {dpath('files')}")
    files = {}
    for l in o.splitlines():
        parts = l.split()
        if len(parts) >= 7 and "http" in parts[-1]:
            files[parts[-1]] = (parts[4], parts[5])
    return files


# ---------------- install / probes ----------------
def install(apk):
    o = adbx(["install", "-r", "-g", apk], 300)
    pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
    log(f"install {os.path.basename(apk)}: {o[-80:]} -> {pk}")
    return pk


def install_app(name):
    global PKG
    for p in re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena")):
        log(f"uninstall {p}: {adbx(['uninstall', p], 120)}")
    pk = install(os.path.join(A.apk_dir, f"{name}.apk"))
    PKG = pk[0]
    for c in (f"pm grant {PKG} android.permission.POST_NOTIFICATIONS", f"appops set {PKG} ACTIVATE_VPN allow",
              f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow"):
        adb(c)
    INFO.setdefault("installs", []).append({"apk": name, "pkg": PKG, "version": adb(f"dumpsys package {PKG} | grep -m1 versionName").strip()})
    return PKG


def install_probes(names):
    for p in names:
        adbx(["install", "-r", os.path.join(A.apk_dir, f"{p}.apk")], 120)
        m = re.search(rf"package:org\.athenafarm\.{p} uid:(\d+)", adb(f"pm list packages -U org.athenafarm.{p}"))
        UIDS[p] = m.group(1) if m else None
        # never started: without this, standby keeps the app off the network (as root.py does)
        adb(f"dumpsys deviceidle whitelist +org.athenafarm.{p}")
        adb(f"cmd appops set org.athenafarm.{p} RUN_ANY_IN_BACKGROUND allow")
    log(f"probes {UIDS}")


def first_start():
    """first start (scan of the apps into Room), past its onboarding as far as it goes by itself"""
    open_app(20)
    log(f"first start texts: {texts(uidump('first'))[:20]}")
    stop_app()


def probe(p):
    o = adb(f"su {UIDS[p]},{UIDS[p]},3003 {D}/netprobe tcp {SERVER} {PORT} 2>&1", 30)
    return "open" if o.rstrip().endswith("PASS") else "blocked", o.replace("\n", " | ")[-90:]


def resolve(p, host):
    o = adb(f"su {UIDS[p]},{UIDS[p]},3003 /system/bin/ping -c 1 -W 2 {host} 2>&1 | head -2", 40)
    m = re.search(r"PING \S+ \(([0-9a-fA-F.:]+)\)", o)
    return (m.group(1) if m else None), o.replace("\n", " | ")[:120]


def logcat_save(tag):
    p = os.path.join(OUT, f"logcat-{tag}.txt")
    with open(p, "w") as f:
        subprocess.run(["adb", "logcat", "-d", "-v", "time", "-b", "main,system,crash"], stdout=f, stderr=subprocess.DEVNULL, timeout=120)
    text = open(p, errors="replace").read()
    fatal = [l for l in text.splitlines() if re.search(r"FATAL EXCEPTION|Process: com\.kin\.athena|Fatal signal", l)]
    INFO.setdefault("fatal", []).extend(fatal[:6])
    return text


def athena_lines(text, pat):
    return [l[-260:] for l in text.splitlines() if re.search(pat, l) and ("Athena" in l or "athena" in l)]


def vpn_up():
    o = adb("dumpsys connectivity 2>/dev/null | grep -E 'NetworkAgentInfo.*VPN' | head -3", 30)
    return bool(o.strip()) or "tun" in adb("ip -o -4 addr show 2>/dev/null | grep tun")


def easy_count():
    o = adb("iptables -w -S 2>/dev/null | grep -c EasyApps; iptables -w -S OUTPUT 2>/dev/null | grep -c 'j EasyApps'", 30).split()
    try:
        return int(o[0]), int(o[1])
    except (ValueError, IndexError):
        return -1, -1


def uid_rules(p):
    return [l for l in adb("iptables -w -S 2>/dev/null", 30).splitlines() if re.search(rf"--uid-owner {UIDS[p]}( |$)", l)]


# ---------------- farmsu (root mode) ----------------
def su_install():
    here = os.path.dirname(os.path.abspath(__file__))
    adbx(["push", os.path.join(here, "farmsu"), f"{D}/farmsu"], 60)
    adb(f"chmod 755 {D}/farmsu")
    out = {"selinux": adb("setenforce 0 2>&1; getenforce")}
    out["daemon"] = adb(f"{D}/farmsu --daemon {D} 2>&1", 30)
    out["mount"] = adb(f"rm -rf {D}/xbin; mkdir {D}/xbin; cp -a /system/xbin/. {D}/xbin/; rm -f {D}/xbin/su; "
                       f"cp {D}/farmsu {D}/xbin/su; chown -R 0:0 {D}/xbin; chmod 755 {D}/xbin {D}/xbin/su; "
                       f"chcon -R u:object_r:system_file:s0 {D}/xbin; mount -o bind {D}/xbin /system/xbin 2>&1", 30)
    zp = (adb("pidof zygote64 || pidof zygote").split() or [""])[0]
    if zp and adb(f"grep -c ' /system/xbin ' /proc/{zp}/mountinfo").strip() in ("", "0"):
        out["nsenter"] = adb(f"nsenter -t {zp} -m -- mount -o bind {D}/xbin /system/xbin 2>&1")
    out["daemon_up"] = "@farmsu" in adb("cat /proc/net/unix 2>/dev/null | grep -m1 @farmsu")
    log(f"farmsu: {out}")
    INFO["farmsu"] = out
    return out["daemon_up"]


# ---------------- firewall start ----------------
def start_firewall(mode):
    """VPN: shield, 'Use VPN' if the sheet asks, consent. Root: shield, 'Use Root' if the sheet asks."""
    home("start")
    for i in range(30):
        on = vpn_up() if mode == "vpn" else easy_count()[1] > 0
        f = focus(); nodes = uidump(f"start-{i}")
        if on and PKG in f and not any("Use " in t for t in texts(nodes)):
            log(f"firewall {mode} on after {i} rounds"); return True
        if handle_common(nodes, f):
            time.sleep(2); continue
        if PKG not in f:
            open_app(); continue
        if is_lock(nodes):
            unlock(nodes); continue
        n, t = find(nodes, ["Use VPN" if mode == "vpn" else "Use Root"], contains=True)
        if n:
            tapn(n, "sheet " + t); time.sleep(4); continue
        n, t = find(nodes, ["Allow", "Continue", "Next", "Get started", "Accept", "Got it", "OK", "Done"])
        if n and not any("Use " in x for x in texts(nodes)):
            tapn(n, "athena " + t); time.sleep(2); continue
        if not on and i in (0, 6, 14):
            s = shield_node(nodes)
            if s:
                tapn(s, "shield"); time.sleep(5); continue
        time.sleep(3)
    return vpn_up() if mode == "vpn" else easy_count()[1] > 0


# ---------------- seeds ----------------
EXPORT_PREFS = {
    "isFirstTimeRunning": ("bool", False), "defaultAdListsOffered": ("bool", True), "dontShowHelp": ("bool", True),
    "automaticTheme": ("bool", False), "darkTheme": ("bool", True), "amoledTheme": ("bool", True),
    "customColor": ("int", -16776961), "blockPort80": ("bool", True), "showSystemPackages": ("bool", True),
    "wiFiDefault": ("bool", False), "cellularDefault": ("bool", True), "allowLocal": ("bool", False),
    "blockCellularWhenScreenOff": ("bool", True), "startOnBoot": ("bool", False), "autoUpdateInterval": ("long", 43200000),
    "useNetworkDns": ("bool", False), "dnsServer1": ("string", "9.9.9.9"), "dnsServer2": ("string", "149.112.112.112"),
    "showDialog": ("bool", False),
}
EXPORT_RULES = {"pa": (1, 1, 0, 1), "pw": (0, 1, 0, 0), "pc": (1, 0, 0, 0), "pb": (0, 0, 0, 1), "pn": (0, 0, 0, 0)}
EXPORT_DOMAINS = [("example.com", "blocked", 0, 0, 1), (r"^track[0-9]+\.example\.net$", "regex", 1, 0, 1),
                  ("allowed.example.org", "allowed", 0, 1, 1), ("off.example.com", "disabled", 0, 0, 0),
                  ("^(a+)+$", "catastrophic", 1, 0, 1), ("nodot", "invalid", 0, 0, 1)]
EXPORT_HOSTS = {"hosts": {"enabled": True, "automaticRefresh": False, "items": [
    {"title": "Ad Protection", "location": OISD, "state": "DENY"},
    {"title": "AdAway", "location": ADAWAY, "state": "DENY"},
    {"title": "Off list", "location": "https://example.org/off-list.txt", "state": "IGNORE"},
    {"title": "Bad scheme", "location": "ftp://bad.example/list.txt", "state": "DENY"},
], "exceptions": []}}

TARGET_PREFS = {
    "isFirstTimeRunning": ("bool", False), "defaultAdListsOffered": ("bool", True), "dontShowHelp": ("bool", True),
    "passcode": ("string", PIN), "defaultRoute": ("string", LOCK_ROUTE), "lockImmediately": ("bool", False),
    "notificationButtonsWhenLocked": ("bool", True), "premiumUnlocked": ("bool", True),
    "useNetworkDns": ("bool", False), "dnsServer1": ("string", "1.1.1.1"), "dnsServer2": ("string", "1.0.0.1"),
    "dnsServer1v6": ("string", "2606:4700:4700::1111"), "dnsServer2v6": ("string", ""),
    "autoUpdateEnabled": ("bool", False), "showDialog": ("bool", False),
}
TARGET_HOSTS = {"hosts": {"enabled": True, "automaticRefresh": False, "items": [
    {"title": "HaGeZi Pro", "location": HAGEZI, "state": "DENY"},
], "exceptions": []}}


def seed_rules(rules):
    def fn(c):
        now = int(time.time() * 1000)
        for p, (inet, cell, byp, pin) in rules.items():
            pkg = f"org.athenafarm.{p}"
            n = c.execute("UPDATE applications SET internet_access=?, cellular_access=?, bypass_vpn=?, is_pinned=? WHERE package_id=?",
                          (inet, cell, byp, pin, pkg)).rowcount
            if n == 0 and UIDS.get(p):
                c.execute("INSERT INTO applications (package_id, uid, system_app, internet_access, cellular_access, bypass_vpn, "
                          "uses_google_play_services, display_name, last_updated, requires_network, is_pinned) "
                          "VALUES (?, ?, 0, ?, ?, ?, 0, ?, ?, 1, ?)", (pkg, int(UIDS[p]), inet, cell, byp, "Probe" + p, now, pin))
    return fn


def seed_domains(domains):
    def fn(c):
        now = int(time.time() * 1000)
        for dom, desc, rx, allow, en in domains:
            c.execute("INSERT INTO custom_domains(domain, description, is_regex, is_allowlist, created_at, is_enabled) VALUES (?,?,?,?,?,?)",
                      (dom, desc, rx, allow, now, en))
    return fn


def seed_hosts(h, tag):
    local = os.path.join(OUT, "files", f"seed-hosts-{tag}.json")
    json.dump(h, open(local, "w"))
    push_app_file(local, "files/hosts.json")


def base_setup():
    adbx(["root"]); time.sleep(3); adbx(["wait-for-device"])
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"))}
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M", f"mkdir -p {D}", f"chmod 777 {D}"):
        adb(c)
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(here, "netprobe")):
        adbx(["push", os.path.join(here, "netprobe"), f"{D}/netprobe"]); adb(f"chmod 755 {D}/netprobe")


# ---------------- scenarios ----------------
def sc_exports():
    base_setup()
    install_probes(["pa", "pw", "pc", "pb", "pn"])
    for name in ("old180", "main"):
        install_app(name)
        first_start()
        prefs_set(EXPORT_PREFS)
        db_write(f"seed-{name}", lambda c: (seed_rules(EXPORT_RULES)(c), seed_domains(EXPORT_DOMAINS)(c)))
        seed_hosts(EXPORT_HOSTS, name)
        INFO[f"seeded_{name}"] = {"db": db_state(f"seeded-{name}"), "prefs": {k: pv(prefs_read(f'seeded-{name}'), k) for k in EXPORT_PREFS}}
        adb("logcat -c")
        f = ui_export(name)
        logcat_save(f"export-{name}")
        if f:
            try:
                data = json.load(open(f))
                INFO[f"export_{name}"] = {"keys": sorted(data), "settings_keys": sorted(data.get("settings", {})),
                                          "domains": len(data.get("customDomains", [])), "lists": [x["url"] for x in data.get("customBlocklists", [])],
                                          "apps": len(data.get("applications", []))}
                check(f"{name}: export has the seeded domains, lists and probe rules",
                      len(data.get("customDomains", [])) == len(EXPORT_DOMAINS) and
                      any(x["url"] == ADAWAY for x in data.get("customBlocklists", [])) and
                      sum(1 for a in data.get("applications", []) if a["packageID"].startswith("org.athenafarm.")) == 5,
                      json.dumps(INFO[f"export_{name}"])[:400])
            except Exception as e:  # noqa: BLE001
                check(f"{name}: export is JSON", False, str(e))
        stop_app()


def snapshot(tag):
    s = {"prefs": prefs_read(tag), "db": db_state(tag), "hosts": hosts_read(tag), "files": list_files()}
    s["hosts_urls"] = [i.get("location") for i in (s["hosts"] or {}).get("hosts", {}).get("items", [])] if isinstance(s["hosts"], dict) else []
    return s


def traffic(tag, names=("example.com", "example.net")):
    r = {p: probe(p) for p in ("pa", "pw", "pc", "pb")}
    # example.com is not asked before the import: the system resolver would cache its real address
    d = {h: resolve("pa", h) for h in names}
    log(f"TRAFFIC {tag}: " + " ".join(f"{p}={v[0]}" for p, v in r.items()) + " | dns " + " ".join(f"{h}={v[0]}" for h, v in d.items()))
    INFO["steps"].append({"tag": tag, "traffic": r, "dns": d, "easy": easy_count(), "vpn": vpn_up()})
    return r, d


def wait_applied(mode, budget=40):
    """poll until pw and pb are blocked and example.com no longer resolves to a real address"""
    t0 = time.time(); r = d = None
    while time.time() - t0 < budget:
        r, d = traffic(f"after-import-{round(time.time() - t0)}s")
        if r["pw"][0] == "blocked" and r["pb"][0] == "blocked" and (d["example.com"][0] in BLOCKED_IPS or d["example.com"][0] is None):
            break
        time.sleep(4)
    return round(time.time() - t0, 1), r, d


def sc_restore(mode, src, apk="new"):
    base_setup()
    exp = os.path.join(A.exports, f"export-{src}.json")
    if not os.path.exists(exp):
        check("export file from the exports job", False, exp); return
    backup = json.load(open(exp))
    INFO["backup_settings"] = backup.get("settings")
    install_probes(["pa", "pw", "pc", "pb"])
    r, d = traffic("baseline, no Athena", names=("example.net",))
    check("harness: every probe app reaches the server and resolves names before Athena is installed",
          all(v[0] == "open" for v in r.values()) and d["example.net"][0] not in BLOCKED_IPS | {None}, f"{r} {d}")
    if mode == "root" and not su_install():
        check("farmsu", False, ""); return
    install_app(apk)
    first_start()
    prefs_set(dict(TARGET_PREFS, **({"useRootMode": ("bool", True)} if mode == "root" else {})))
    db_write("target", lambda c: (seed_rules({p: (1, 1, 0, 0) for p in ("pa", "pw", "pc", "pb")})(c),
                                  seed_domains([("example.com", "mine, off", 0, 0, 0)])(c)))
    seed_hosts(TARGET_HOSTS, "target")
    for name in ("b.json",):
        adbx(["push", exp, f"/sdcard/Download/{name}"])
    on = start_firewall(mode)
    check(f"{mode} firewall running before the import", on, f"vpn={vpn_up()} easy={easy_count()}")
    time.sleep(5)
    r0, d0 = traffic("before-import", names=("example.net",))
    check("before: every probe app open (all allowed)", all(v[0] == "open" for v in r0.values()), str(r0))
    before = snapshot("before")
    INFO["before"] = {"prefs": before["prefs"], "db": before["db"], "hosts_urls": before["hosts_urls"]}

    # ---- import 1
    ok = ui_import("b.json", "import 1")
    t_applied, r1, d1 = wait_applied(mode)
    text = logcat_save("import1")
    after = snapshot("after1")
    p, b = after["prefs"], backup["settings"]
    INFO["after1"] = {"prefs": p, "db": after["db"], "hosts_urls": after["hosts_urls"], "files": after["files"]}
    INFO["import1_log"] = athena_lines(text, r"Backup|Blocklist\]|\[Fw\] updateFirewallRules|updateDomains|Failed")[-40:]
    check("import 1: no error logged", not athena_lines(text, r"Failed to import backup|Backup not imported"), INFO["import1_log"][-5:])
    check("import 1: Athena did not crash", not INFO.get("fatal"), INFO.get("fatal", [])[:2])
    # kept
    keep = {"passcode": PIN, "defaultRoute": LOCK_ROUTE, "premiumUnlocked": True, "isFirstTimeRunning": False,
            "lockImmediately": False, "notificationButtonsWhenLocked": True, "dnsServer1": "1.1.1.1", "dnsServer2": "1.0.0.1",
            "dnsServer1v6": "2606:4700:4700::1111", "autoUpdateEnabled": False, "firewallRunning": True,
            "useRootMode": True if mode == "root" else None, "useShizukuMode": None, "defaultAdListsOffered": True}
    bad = {k: (v, pv(p, k)) for k, v in keep.items() if pv(p, k) != v}
    check("kept: app lock, premium, first-run flags, mode, firewall state, DNS servers, auto-update off", not bad, json.dumps(bad))
    if mode == "root":
        check("root firewall still on after the import (rules in the kernel)", easy_count()[1] > 0, str(easy_count()))
    else:
        check("VPN still running after the import", vpn_up(), adb("ip -o -4 addr show | grep tun"))
    # restored
    want = {k: b[k] for k in ("automaticTheme", "darkTheme", "amoledTheme", "customColor", "blockPort80", "showSystemPackages",
                              "wiFiDefault", "cellularDefault", "allowLocal", "blockCellularWhenScreenOff", "startOnBoot",
                              "autoUpdateInterval") if k in b}
    bad = {k: (v, pv(p, k)) for k, v in want.items() if pv(p, k) != v}
    check("restored: the backed-up preferences", not bad and want, json.dumps(bad) if bad else f"{len(want)} keys")
    # applied at once
    check("app rules reach the running firewall at once: pw (Wi-Fi blocked) and pb (both) blocked, pa and pc open",
          r1["pw"][0] == "blocked" and r1["pb"][0] == "blocked" and r1["pa"][0] == "open" and r1["pc"][0] == "open",
          f"after {t_applied}s: {r1}")
    check("custom domain example.com (enabled by the import) blocked at once, example.net not",
          (d1["example.com"][0] in BLOCKED_IPS or d1["example.com"][0] is None) and d1["example.net"][0] not in BLOCKED_IPS | {None},
          f"after {t_applied}s: {d1}")
    if mode == "root":
        check("root: iptables rules for pw and pb", bool(uid_rules("pw")) and bool(uid_rules("pb")),
              f"pw={uid_rules('pw')[:3]} pb={uid_rules('pb')[:3]}")
    apps = after["db"]["apps"]
    want_apps = {f"org.athenafarm.{x['packageID'].split('.')[-1]}": [int(x["internetAccess"]), int(x["cellularAccess"]), int(x.get("bypassVpn", False)), int(x.get("isPinned", False))]
                 for x in backup["applications"] if x["packageID"] in {f"org.athenafarm.{q}" for q in ("pa", "pw", "pc", "pb")}}
    check("DB: the probe apps' rows as in the backup (bypass and pin too)", all(apps.get(k) == v for k, v in want_apps.items()),
          f"want {want_apps} got {apps}")
    doms = after["db"]["domains"]
    dup = [d for d in doms if doms.count(d) > 1 or sum(1 for e in doms if e[0] == d[0] and e[2] == d[2]) > 1]
    check("custom domains: no duplicates, example.com enabled, the backed-up valid ones added",
          not dup and ["example.com", 0, 0, 1] in doms and any(d[0] == r"^track[0-9]+\.example\.net$" for d in doms) and
          ["allowed.example.org", 0, 1, 1] in doms and ["off.example.com", 0, 0, 0] in doms, json.dumps(doms))
    check("custom domains: the catastrophic regex ^(a+)+$ and the invalid name skipped",
          not any(d[0] in ("^(a+)+$", "nodot") for d in doms), json.dumps(doms))
    urls = after["hosts_urls"]
    check("lists: no duplicate URL, HaGeZi kept once, AdAway and the off list added, small.oisd.nl moved, ftp skipped",
          len(urls) == len(set(urls)) and urls.count(HAGEZI) == 1 and ADAWAY in urls and "https://example.org/off-list.txt" in urls
          and OISD not in urls and not any(u.startswith("ftp") for u in urls), json.dumps(urls))
    t0 = time.time(); files = {}
    while time.time() - t0 < 120:
        files = list_files()
        if any("adaway" in f for f in files):
            break
        time.sleep(5)
    check("lists: the added list was downloaded (AdAway file in filesDir)", any("adaway" in f for f in files),
          f"after {round(time.time() - t0)}s: {files}")
    time.sleep(10)
    mid = snapshot("after1b")

    # ---- import 2: nothing changes, nothing downloaded again
    ok2 = ui_import("b.json", "import 2")
    time.sleep(20)
    text2 = logcat_save("import2")
    after2 = snapshot("after2")
    INFO["import2_log"] = athena_lines(text2, r"Backup|Blocklist\]|\[Fw\] updateFirewallRules|updateDomains|Failed")[-30:]
    check("import 2: hosts.json unchanged (no duplicate list)", after2["hosts"] == mid["hosts"], json.dumps(after2["hosts_urls"]))
    check("import 2: custom domains and app rules unchanged", after2["db"] == mid["db"], "")
    check("import 2: no list downloaded again (files and mtimes unchanged)", after2["files"] == mid["files"],
          json.dumps({"before": mid["files"], "after": after2["files"]})[:400])
    pp = {k: v for k, v in after2["prefs"].items() if k not in ("vpnRestartTimes", "ipv6Starts", "ipv6LeakBuild", "rootBootId", "PID")}
    pm = {k: v for k, v in mid["prefs"].items() if k not in ("vpnRestartTimes", "ipv6Starts", "ipv6LeakBuild", "rootBootId", "PID")}
    check("import 2: settings unchanged", pp == pm, json.dumps({k: (pm.get(k), pp.get(k)) for k in set(pm) | set(pp) if pm.get(k) != pp.get(k)}))

    # ---- refused files
    junk = os.path.join(OUT, "files", "junk.json")
    with open(junk, "wb") as f:
        f.write(os.urandom(30 * 1024 * 1024))
    open(os.path.join(OUT, "files", "bad.json"), "w").write('{"version": 1, "settings": {"automaticTheme": tru')
    open(os.path.join(OUT, "files", "array.json"), "w").write("[1, 2, 3]")
    for name, reason in (("junk.json", "TOO_LARGE"), ("bad.json", "NOT_A_BACKUP"), ("array.json", "NOT_A_BACKUP")):
        adbx(["push", os.path.join(OUT, "files", name), f"/sdcard/Download/{name}"], 120)
        ui_import(name, f"refused {name}")
        time.sleep(4)
        t = logcat_save(f"refused-{name}")
        lines = athena_lines(t, r"Backup not imported|Failed to import backup|FATAL")
        s = snapshot(f"refused-{name}")
        check(f"{name}: refused as {reason}, Athena alive", any(f"Backup not imported: {reason}" in l for l in lines)
              and bool(adb(f"pidof {PKG}").strip()), json.dumps(lines[-3:]))
        check(f"{name}: nothing changed", s["db"] == after2["db"] and s["hosts"] == after2["hosts"] and
              {k: v for k, v in s["prefs"].items() if k in keep} == {k: v for k, v in after2["prefs"].items() if k in keep}, "")
    if mode == "root":
        check("root firewall still on at the end", easy_count()[1] > 0, str(easy_count()))
    else:
        check("VPN still running at the end", vpn_up(), "")

    # ---- the lock is still there
    stop_app()
    open_app(6)
    nodes = uidump("lock-after")
    check("the app lock still shows after a restart", is_lock(nodes), str(texts(nodes)[:16]))
    shot("lock-after")


def sc_compat():
    """the fixed build's export imports into main"""
    base_setup()
    install_probes(["pa", "pw", "pc", "pb", "pn"])
    install_app("new")
    first_start()
    prefs_set(EXPORT_PREFS)
    db_write("seed-new", lambda c: (seed_rules(EXPORT_RULES)(c), seed_domains(EXPORT_DOMAINS[:4])(c)))
    seed_hosts(EXPORT_HOSTS, "new")
    f = ui_export("new")
    logcat_save("export-new")
    if not f:
        return
    data = json.load(open(f))
    s = data.get("settings", {})
    INFO["export_new"] = {"keys": sorted(data), "settings": s}
    check("new export: settingsIncluded, the DNS servers and auto-update written", data.get("settingsIncluded") is True and
          s.get("dnsServer1") == "9.9.9.9" and s.get("autoUpdateEnabled") is True and "useNetworkDns" in s and "allowIpv6" in s,
          json.dumps({k: s.get(k) for k in ("dnsServer1", "dnsServer2", "autoUpdateEnabled", "useNetworkDns", "allowIpv6")}))
    adbx(["push", f, "/sdcard/Download/n.json"])
    install_app("main")
    first_start()
    prefs_set({"isFirstTimeRunning": ("bool", False), "defaultAdListsOffered": ("bool", True), "dontShowHelp": ("bool", True)})
    ui_import("n.json", "main imports the new export")
    time.sleep(8)
    text = logcat_save("main-import")
    p = prefs_read("main-after")
    db = db_state("main-after")
    h = hosts_read("main-after")
    errs = athena_lines(text, r"Failed to import backup|Backup not imported|FATAL")
    check("main: no import error logged", not errs, errs[:3])
    check("main: the settings of the new export restored", pv(p, "darkTheme") is True and pv(p, "customColor") == -16776961 and
          pv(p, "wiFiDefault") is False and pv(p, "autoUpdateInterval") == 43200000,
          json.dumps({k: pv(p, k) for k in ("darkTheme", "customColor", "wiFiDefault", "autoUpdateInterval")}))
    check("main: the custom domains and probe rules restored", any(d[0] == "example.com" for d in db["domains"]) and
          db["apps"].get("org.athenafarm.pw", [None])[0] == 0, json.dumps(db)[:300])
    check("main: the lists restored", ADAWAY in json.dumps(h), "")


SC = {"exports": sc_exports, "compat": sc_compat,
      "vpn-180": lambda: sc_restore("vpn", "old180"), "vpn-main": lambda: sc_restore("vpn", "main"),
      "root-180": lambda: sc_restore("root", "old180"), "root-main": lambda: sc_restore("root", "main"),
      "vpn-main-debug": lambda: sc_restore("vpn", "main", apk="newdebug"),
      "vpn-180-debug": lambda: sc_restore("vpn", "old180", apk="newdebug")}

try:
    SC[A.scenario]()
    INFO["pkg"] = PKG
    save("ok")
except Exception:
    import traceback
    log("EXCEPTION " + traceback.format_exc())
    INFO["exception"] = traceback.format_exc()[-2000:]
    save("exception")
    try:
        logcat_save("exception")
    except Exception:  # noqa: BLE001
        pass

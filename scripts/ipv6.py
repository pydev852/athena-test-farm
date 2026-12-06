#!/usr/bin/env python3
"""ipv6: Athena's VPN on Wi-Fi networks with every mix of IPv4 and IPv6, on one rooted emulator (ipv6.yml).

The emulator's Wi-Fi is a TAP of the runner (scripts/v6net.sh), the runner is the whole internet (scripts/v6srv.py).
Every probe connects to a port of its own (20000-29999), and tcpdump on the runner lists every packet to those ports:
a single packet to a port that only a blocked app used is a leak, whatever the app itself saw.

usage: ipv6.py --apk app.apk --build TAG --probes DIR --out DIR --scenarios NET_dual,DNS,... --v6 refuse|forward
  --v6 refuse   this build keeps apps off IPv6 (main, or the new build with the IPv6 switch off)
  --v6 forward  this build filters and forwards IPv6
  --settings    Athena's settings, e.g. useIpv6=1 (DataStore booleans, written before the start)
  --sabotage    unblock: the "blocked" app is not really blocked, so every leak check has to fail

Probe apps (no code; V6Cli runs under their uid): pa allowed, pb blocked, pv bypasses the VPN, pu toggled in the UI.

Scenarios
  NET_<mode>  mode dual, v4, v6 (IPv6-only with NAT64), dead (IPv6 goes nowhere), mtu (1280): control without the VPN,
              allowed, blocked, bypassed, blocked and unblocked in the UI while connections are being made
  START STOP-and-start, KILL kill -9, UPDATE adb install -r: how long a blocked app leaks, IPv6 no longer than IPv4
  LOCK        Always-on with "Block connections without VPN": kill, update and reboot, not one packet
  REBOOT      start on boot: blocked again over both
  SWITCH      Wi-Fi <-> mobile data and between the Wi-Fi modes: no leak, allowed app back within 10 s
  TOGGLE      blocking in the app list works after a start in the app, kill -9, an update, Always-on and start on boot
  HELD        a blocked app's connections that are older than the VPN, or opened in the moment it starts
  REEST       the IPv6 switch tapped while the VPN runs (HELD_lock, REEST_lock: with "Block connections without VPN")
  DISC        SSDP, mDNS and broadcast answers from a LAN host      STORM  600 connects to a dead host beside normal traffic
  FIRE        a blocked app that sends and closes the socket at once
  TAPS        quick taps on the shield        REVOKE  another VPN app takes over
  PORTALSET   "Use network DNS on captive portals" changed while the VPN runs
  DNS         a blocked name and an allowed one, to IPv4 and IPv6 DNS servers
  UDP         QUIC-like traffic and datagram sizes      BIG   1 GB download      MTU   1280 byte link
  LAN         local addresses of both families          UNISOC  Android's IPv6 refusal removed, as Unisoc's netd does
  SPEED       --apk2 against --apk, in turns: speed and CPU time per MB
"""
import argparse, json, os, re, sqlite3, subprocess, sys, threading, time, urllib.parse, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--apk2", default="")
ap.add_argument("--build", required=True)
ap.add_argument("--probes", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--scenarios", required=True)
ap.add_argument("--v6", choices=("refuse", "forward"), default="refuse")
ap.add_argument("--v62", choices=("refuse", "forward"), default="refuse", help="SPEED: what --apk2 does with IPv6")
ap.add_argument("--settings", default="")
ap.add_argument("--sabotage", default="")
ap.add_argument("--wire", required=True, help="tcpdump's text output")
ap.add_argument("--dnslog", required=True)
ap.add_argument("--reps", type=int, default=3)
A = ap.parse_args()

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(A.out)
for d in ("ui", "db", "logs"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
D = "/data/local/tmp/v6"
ACT = "com.kin.athena.presentation.MainActivity"
CLIENT = "com.kin.athena.service.vpn.service.VpnConnectionClient"
PROBES = {k: f"org.athenafarm.{k}" for k in ("pa", "pb", "pv", "pu")}
CAPS = {"v6dns": (1, 1), "dual": (1, 1), "v4": (1, 0), "v6": (1, 1), "dead": (1, 0), "mtu": (1, 1)}  # what works without Athena
T0 = time.time()
TL = open(os.path.join(OUT, "timeline.txt"), "a")
INFO = {"build": A.build, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "v6": A.v6,
        "settings": A.settings, "sabotage": A.sabotage, "scenarios": A.scenarios, "checks": [], "data": {}}
UIDS, PKG, UID = {}, None, None
FORWARD = A.v6 == "forward"


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0)
    c = [x["result"] for x in INFO["checks"]]
    INFO["counts"] = {k: c.count(k) for k in ("PASS", "FAIL", "SETUP", "INFO")}
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)


def check(step, name, ok, detail="", kind=None):
    """PASS or FAIL; SETUP = the test could not be made; INFO = for the reader"""
    r = kind or ("PASS" if ok else "FAIL")
    INFO["checks"].append({"step": step, "name": name, "result": r, "detail": str(detail)[:2500], "t": round(time.time() - T0)})
    log(f"{r} {step} | {name} | {str(detail)[:400]}")
    save("running")
    return ok


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL, errors="replace")
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbx(args, to=120):
    try:
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL, errors="replace")
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def q(s):
    return "'" + s.replace("'", "'\\''") + "'"


def root(cmd, to=60):
    return adb(f"su 0 sh -c {q(cmd)}", to)


def host(cmd, to=60):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
    return (r.stdout + r.stderr).strip()


# ---------------- networks ----------------
def agents():
    return [l for l in adb("dumpsys connectivity 2>/dev/null | grep '^  NetworkAgentInfo'", 30).splitlines()]


def vpn_up():
    for l in agents():
        m = re.search(r"(?:OwnerUid|EstablishingAppUid): (\d+)", l)
        if re.search(r"Transports: [A-Z|]*VPN", l) and (not m or m.group(1) == UID):
            return True
    return False


def wifi_validated():
    return any(re.search(r"Transports: WIFI ", l) and "VALIDATED" in l for l in agents())


def addrs(dev):
    o = adb(f"ip -o addr show {dev} 2>/dev/null")
    return re.findall(r"inet6? ([0-9a-f:.]+)/", o)


def tun():
    """the VPN's addresses"""
    o = adb("ip -o addr show 2>/dev/null | grep ' tun'")
    return [x for x in re.findall(r"inet6? ([0-9a-f:.]+)/", o) if not x.startswith("fe80")]


def net(mode, why=""):
    """the Wi-Fi in this mode, connected. True once the phone has the addresses it should and Android checked it"""
    host(f"sudo bash {HERE}/v6net.sh mode {mode}")
    adb("svc wifi disable"); time.sleep(3); adb("svc wifi enable")
    want4, want6 = mode not in ("v6", "v6dns"), mode != "v4"
    t = time.time()
    while time.time() - t < 90:
        a = addrs("wlan0")
        if any(x.startswith("192.168.77.") for x in a) == want4 and any(x.startswith("2001:db8:77:") for x in a) == want6 \
                and (time.time() - t > 45 or wifi_validated()):
            time.sleep(3)
            INFO["data"].setdefault("net", []).append({"mode": mode, "s": round(time.time() - t), "validated": wifi_validated()})
            log(f"NET {mode} ({why}): {addrs('wlan0')} validated={wifi_validated()} after {time.time() - t:.0f} s")
            return True
        time.sleep(2)
    log(f"NET {mode} not reached: {addrs('wlan0')} {[l[:300] for l in agents()]}")
    return False


# ---------------- Athena ----------------
def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


UIN = [0]


def uidump():
    UIN[0] += 1
    adb("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", 30)
    x = adb("cat /sdcard/ui.xml", 30)
    if UIN[0] < 200:
        open(os.path.join(OUT, "ui", f"ui-{UIN[0]:03d}.xml"), "w").write(x + "\n")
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
            if t.lower() in (n.get("text", "").strip().lower(), n.get("content-desc", "").strip().lower()):
                return n
    return None


def tap(n, why):
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why}")


def start_vpn_ui():
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(4)
    taps = 0
    for i in range(50):
        f = focus()
        if vpn_up() and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            adb("input keyevent KEYCODE_HOME")
            return True
        nodes = uidump()
        pk = [n.get("package", "") for n in nodes]
        fg = max(set(pk), key=pk.count) if pk else ""
        log(f"UI {i} {f[-70:]} fg={fg} {[n.get('text') or n.get('content-desc') for n in nodes if n.get('text') or n.get('content-desc')][:12]}")
        wait = find(nodes, ["Wait"])
        if wait and any("isn't responding" in n.get("text", "") for n in nodes):
            tap(wait, "ANR Wait")
        elif fg != PKG:
            n = find(nodes, ["OK", "Allow", "While using the app"])
            if n and re.search(r"vpndialogs|permission|packageinstaller|settings", fg):
                tap(n, f"{fg}")
            else:
                adb(f"am start -W -n {PKG}/{ACT}", 60)
        elif any("Disable Firewall" in (n.get("text") or "") for n in nodes):
            tap(find(nodes, ["Cancel"]), "keep it on")
        else:
            n = find(nodes, ["Use VPN", "Allow", "Continue", "Next", "Get started", "Accept", "I agree", "Agree", "Got it", "OK", "Done", "Skip"])
            c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
                 and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
            if n:
                tap(n, "athena " + (n.get("text") or n.get("content-desc")))
            elif taps >= 2:
                taps = 0
                adb(f"am force-stop {PKG}"); time.sleep(1); adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(4)
            elif c:
                c.sort(key=lambda n: (n["b"][1], n["b"][0]))
                taps += 1; tap(c[0], "shield"); time.sleep(3)
        time.sleep(2.5)
    return vpn_up()


def wait_vpn(up=True, secs=30):
    t = time.time()
    while time.time() - t < secs:
        if vpn_up() == up:
            return True
        time.sleep(0.7)
    return False


def start_vpn(settle=6, ui=False):
    """started by Athena's service, or as a user does"""
    if not vpn_up() and ui:
        start_vpn_ui()
    if not vpn_up():
        root(f"am startservice -n {PKG}/{CLIENT} -a com.kin.athena.START_VPN", 30)
        if not wait_vpn(True, 20):
            start_vpn_ui()
    ok = wait_vpn(True, 5)
    time.sleep(settle)
    log(f"VPN on={ok} tun={tun()}")
    return ok


def stop_vpn():
    """as the user stops it: a force-stop would be a death to Athena, and two with IPv6 on in 5 minutes turn IPv6 off"""
    if vpn_up():
        root(f"am startservice -n {PKG}/{CLIENT} -a com.kin.athena.vpn.controller.ACTION_STOP_VPN", 30)
        if wait_vpn(False, 15):
            time.sleep(2)
    adb(f"am force-stop {PKG}")
    down = wait_vpn(False, 20)
    if FORWARD and RULES[0]:
        # These stops are the harness's: IPv6 on again, and no deaths counted
        settings({"allowIpv6": True}, drop=("ipv6Starts",))
    return down


RULES = [False]  # the rules and settings are written


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


def db_edit(sqls):
    """SQL statements in Athena's database, with Athena stopped"""
    if vpn_up():
        stop_vpn()
    adb(f"am force-stop {PKG}"); time.sleep(2)
    dd = f"/data/data/{PKG}/databases"
    root(f"mkdir -p {D}/db; for f in packages packages-wal packages-shm; do [ -f {dd}/$f ] && cp {dd}/$f {D}/db/ || : > {D}/db/$f; done; chmod 777 {D}/db; chmod 666 {D}/db/*")
    p = os.path.join(OUT, "db", "packages")
    for f in ("", "-wal", "-shm"):
        adbx(["pull", f"{D}/db/packages{f}", p + f], 60)
        if f and os.path.exists(p + f) and os.path.getsize(p + f) == 0:
            os.remove(p + f)
    c = sqlite3.connect(p)
    n = [c.execute(*s).rowcount for s in sqls]
    c.commit()
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    rows = c.execute("SELECT package_id, uid, internet_access, cellular_access, bypass_vpn FROM applications WHERE package_id LIKE 'org.athenafarm%'").fetchall()
    c.close()
    adbx(["push", p, f"{D}/db/new"], 60)
    own = root(f"stat -c %u:%g {dd}")
    o = root(f"am force-stop {PKG}; cp {D}/db/new {dd}/packages && rm -f {dd}/packages-wal {dd}/packages-shm && chown {own} {dd}/packages && chmod 660 {dd}/packages && restorecon {dd}/packages; am force-stop {PKG}")
    log(f"DB {n} rows={rows} {o}")
    return rows


def db_row(label):
    """what Athena saved for an app (internet_access = Wi-Fi), read while it runs"""
    p = os.path.join(OUT, "db", "live")
    for f in ("", "-wal", "-shm"):
        with open(p + f, "wb") as o:
            subprocess.run(["adb", "exec-out", f"su 0 cat /data/data/{PKG}/databases/packages{f}"], stdout=o, timeout=30)
    try:
        c = sqlite3.connect(p)
        return c.execute("SELECT package_id, uid, internet_access, cellular_access FROM applications WHERE display_name=?", (label,)).fetchall()
    except sqlite3.Error as e:
        return repr(e)


def varint(b, i):
    n = s = 0
    while True:
        n |= (b[i] & 127) << s; s += 7; i += 1
        if not b[i - 1] & 128:
            return n, i


def enc(n):
    o = b""
    while n > 127:
        o += bytes([n & 127 | 128]); n >>= 7
    return o + bytes([n])


def settings(values, drop=()):
    """DataStore booleans; Athena stopped"""
    f = f"/data/data/{PKG}/files/datastore/settings.preferences_pb"
    b = subprocess.run(["adb", "exec-out", f"su 0 cat {f}"], capture_output=True, timeout=30).stdout
    out, i = b"", 0
    try:
        while i < len(b):
            n, j = varint(b, i + 1)
            e = b[j:j + n]
            k, kj = varint(e, 1)
            if e[kj:kj + k].decode() not in values and e[kj:kj + k].decode() not in drop:
                out += b[i:j + n]
            i = j + n
    except Exception:  # no file yet: "cat: ... No such file"
        out = b""
    for k, v in values.items():
        val = b"\x08" + (b"\x01" if v else b"\x00")
        e = b"\x0a" + enc(len(k)) + k.encode() + b"\x12" + enc(len(val)) + val
        out += b"\x0a" + enc(len(e)) + e
    p = os.path.join(OUT, "settings.pb")
    open(p, "wb").write(out)
    adbx(["push", p, f"{D}/sp.pb"], 30)
    own = adb(f"su 0 stat -c %u:%g /data/data/{PKG}")
    log("SETTINGS " + str(values) + " " + root(f"mkdir -p {os.path.dirname(f)} && cp {D}/sp.pb {f} && chown -R {own} /data/data/{PKG}/files && chmod 600 {f} && restorecon -R /data/data/{PKG}/files; ls -l {f}"))


# ---------------- probes ----------------
class Port:
    n = 20000


PORTS = {}  # port -> who used it, for what


def port(step, app, what):
    Port.n += 1
    PORTS[Port.n] = f"{step} {app} {what}"
    return Port.n


V4T, V6T = "203.0.113.17", "2001:db8:100::11"  # the same test server by literal; names give d17's
STD = ("tcp4", "tcp6", "udp4", "udp6", "host")


def op(kind, p):
    ad = V6T if kind.endswith("6") else V4T
    if kind.startswith("tcp"):
        return f"tcp,{ad},{p}"
    if kind.startswith("udp"):
        return f"udp,{ad},{p},300"
    if kind == "host":
        return f"host,d17.v6t.test,{p}"
    raise ValueError(kind)


def cli(uid, ops, to=60):
    """runs V6Cli as that uid; a dict per op"""
    o = adb(f"su {uid} sh -c {q(f'CLASSPATH={D}/v6cli.dex exec app_process /system/bin V6Cli ' + ' '.join(ops))}", to)
    res = {}
    for l in o.splitlines():
        m = re.match(r"V6 (\d+) (ok|fail) (\d+) (\S+) (\S+) ?(.*)", l)
        if m:
            res[int(m.group(1))] = {"ok": m.group(2) == "ok", "ms": int(m.group(3)), "local": m.group(4).split("%")[0], "remote": m.group(5), "detail": m.group(6)}
    if len(res) < len(ops):
        log(f"CLI uid {uid} {len(res)}/{len(ops)} answers: {o[-300:]}")
    return [res.get(i) or {"ok": None, "ms": 0, "local": "-", "remote": "-", "detail": "no output"} for i in range(len(ops))]


def probe(step, app, kinds=STD):
    """{kind: result with the wire port}"""
    ps = [port(step, app, k) for k in kinds]
    rs = cli(UIDS[app], [op(k, p) for k, p in zip(kinds, ps)])
    out = {}
    for k, p, r in zip(kinds, ps, rs):
        out[k] = dict(r, port=p)
        log(f"PROBE {step} {app} {k} :{p} {'ok' if r['ok'] else 'fail'} {r['ms']} ms {r['local']} -> {r['remote']} {r['detail'][:160]}")
    return out


WIRE_POS = [0]
WIRE = {}  # port -> list of (time, line)


def wire(ports, t0=0):
    """packets the runner saw to these ports since t0"""
    time.sleep(1.5)
    with open(A.wire, errors="replace") as f:
        f.seek(WIRE_POS[0])
        while True:
            l = f.readline()
            if not l.endswith("\n"):
                break
            WIRE_POS[0] = f.tell()
            m = re.match(r"(\d+\.\d+) .*? > \S+?\.(2\d{4}): ", l)
            # Out: the runner's own packets to the phone, whose ephemeral port may look like one of ours
            if m and " Out " not in l:
                WIRE.setdefault(int(m.group(2)), []).append((float(m.group(1)), l.strip()))
    return [x for p in ports for x in WIRE.get(p, []) if x[0] >= t0]


def no_leak(step, name, ports, t0=0):
    hits = wire(ports, t0)
    return check(step, f"no packet of {name} on the wire", not hits, f"{len(hits)} packets, first {hits[0][1] if hits else '-'}; ports {min(ports)}-{max(ports)}")


class Loops:
    """V6Cli loops of an app in the background: a try every 250 ms per kind"""

    def __init__(self, step, app, secs, kinds=("tcp4", "tcp6", "udp4", "udp6")):
        self.kinds, self.app, self.step = kinds, app, step
        self.ports = {k: port(step, app, "loop " + k) for k in kinds}
        ops = [f"loop,{V6T if k[3] == '6' else V4T},{p},{secs},{k[:3]}" for k, p in self.ports.items()]
        self.path = os.path.join(OUT, "logs", f"loop-{step}-{app}-{int(time.time())}.txt")
        cmd = f"su {UIDS[app]} sh -c {q(f'CLASSPATH={D}/v6cli.dex exec app_process /system/bin V6Cli ' + ' '.join(ops))}"
        self.p = subprocess.Popen(["adb", "shell", cmd], stdout=open(self.path, "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.skew = clock_skew()
        time.sleep(3)

    def stop(self):
        root(f"pkill -u {UIDS[self.app]} app_process; pkill -f -u {UIDS[self.app]} V6Cli", 20)
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()

    def events(self, kind):
        """[(host time, ok, local)]"""
        out = []
        for l in open(self.path, errors="replace"):
            m = re.match(r"L (\d+) (ok|fail) (\S+) (\S+) (\d+)", l)
            if m and int(m.group(5)) == self.ports[kind]:
                out.append((int(m.group(1)) / 1000 - self.skew, m.group(2) == "ok", m.group(3)))
        return out


def clock_skew():
    """phone's clock minus the runner's"""
    t0 = time.time()
    try:
        d = int(adb("date +%s%N")) / 1e9
    except ValueError:
        return 0.0
    return d - (t0 + time.time()) / 2


# ---------------- checks used by several scenarios ----------------
def check_control(step, mode):
    """the network itself without Athena: what can't work there must not count against Athena"""
    c4, c6 = CAPS[mode]
    r = probe(step, "pa")
    ok = r["tcp4"]["ok"] == bool(c4) and bool(r["tcp6"]["ok"]) == bool(c6) and r["udp4"]["ok"] == bool(c4) and bool(r["udp6"]["ok"]) == bool(c6) and r["host"]["ok"]
    check(step, "the network works as it should without Athena", ok, {k: (v["ok"], v["local"], v["detail"][:60]) for k, v in r.items()}, None if ok else "SETUP")
    if c6 and ok:
        # The wire check must see what is there, or it would pass anything
        check(step, "tcpdump sees unblocked packets", all(wire([v["port"]]) for v in r.values()), "", None)
    return ok


def check_allowed(step, mode):
    c4, c6 = CAPS[mode]
    t = tun()
    r = probe(step, "pa")
    for k in ("tcp4", "udp4"):
        check(step, f"allowed app: {k} works through the VPN", r[k]["ok"] and r[k]["local"] in t, r[k])
    for k in ("tcp6", "udp6"):
        x = r[k]
        if FORWARD and c6:
            check(step, f"allowed app: {k} works through the VPN", x["ok"] and x["local"] in t, x)
        else:
            check(step, f"allowed app: {k} does not work" + (" around the VPN" if c6 else ""), x["ok"] is False and (x["local"] == "-" or x["local"] in t), x)
            if not FORWARD:
                no_leak(step, f"allowed app's {k} (IPv6 is refused)", [x["port"]])
            if not FORWARD or mode == "v4":
                check(step, f"allowed app: {k} is refused at once", x["ms"] < 1500, f"{x['ms']} ms", None if k == "tcp6" else "INFO")
    check(step, "allowed app: a name that has both addresses", r["host"]["ok"] and r["host"]["local"] in t, r["host"])
    check(step, "allowed app: that name opens within 2 s", r["host"]["ok"] and r["host"]["ms"] < 2000, f"{r['host']['ms']} ms")
    return r


def check_blocked(step, rounds=2, app="pb"):
    ports = []
    for n in range(rounds):
        r = probe(step, app)
        ports += [x["port"] for x in r.values()]
        bad = {k: x for k, x in r.items() if x["ok"] is not False}
        check(step, f"blocked app: nothing opens (round {n + 1})", not bad, bad or {k: f"{x['ms']} ms" for k, x in r.items()})
    no_leak(step, "the blocked app", ports)


def check_bypass(step, mode):
    c4, c6 = CAPS[mode]
    w = addrs("wlan0") + addrs("v4-wlan0")
    r = probe(step, "pv")
    ok = r["tcp4"]["ok"] and r["tcp4"]["local"] in w and (not c6 or r["tcp6"]["ok"] and r["tcp6"]["local"] in w and r["udp6"]["ok"])
    check(step, "app that bypasses the VPN uses the Wi-Fi directly", ok, {k: (v["ok"], v["local"]) for k, v in r.items()})


def ui_toggle(label, quick=False):
    """taps the Wi-Fi icon of that app in Athena's list; the time of the tap"""
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(3)
    for i in range(6):
        nodes = uidump()
        field = [n for n in nodes if n.get("class", "").endswith("EditText")]
        rows = [n for n in nodes if n.get("text") == label and not n.get("class", "").endswith("EditText")]
        if field and field[0].get("text") != label:
            tap(field[0], "search"); time.sleep(1)
            adb("input keyevent KEYCODE_MOVE_END " + "KEYCODE_DEL " * 30)
            adb(f"input text {label}"); time.sleep(2)
            continue
        icons = [n for n in nodes if rows and n.get("content-desc") == "WiFi" and abs((n["b"][1] + n["b"][3]) - (rows[0]["b"][1] + rows[0]["b"][3])) < 200]
        if icons:
            t = time.time()
            tap(icons[0], f"Wi-Fi icon of {label}")
            time.sleep(0 if quick else 3)
            with open(os.path.join(OUT, "ui", f"toggle-{int(t)}.png"), "wb") as f:
                subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, timeout=30)
            adb("input keyevent KEYCODE_HOME")
            log(f"saved for {label}: {db_row(label)}")
            return t
        time.sleep(2)
    log(f"no icon for {label}: {[n.get('text') or n.get('content-desc') for n in nodes][:20]}")
    return None


def check_ui(step, mode):
    c6 = CAPS[mode][1] and FORWARD
    kinds = ("tcp4", "udp4") + (("tcp6", "udp6") if c6 else ())
    L = Loops(step, "pu", 150, ("tcp4", "tcp6", "udp4", "udp6"))
    time.sleep(4)
    t1 = ui_toggle("FarmU")
    time.sleep(14)
    t2 = ui_toggle("FarmU") if t1 else None
    time.sleep(16)
    L.stop()
    if not t2:
        check(step, "block and unblock in the app list", False, "the icon was not found", "SETUP")
        return
    for k in kinds:
        ev = L.events(k)
        before = [e for e in ev if e[0] < t1]
        check(step, f"{k} works before it is blocked", any(e[1] for e in before), f"{len(before)} tries")
        last = max([e[0] for e in ev if t1 <= e[0] < t2 and e[1]], default=t1)
        check(step, f"{k} blocked within 5 s of the tap", last - t1 <= 5, f"last success {last - t1:.1f} s after it")
        first = min([e[0] for e in ev if e[0] >= t2 and e[1]], default=None)
        check(step, f"{k} back within 10 s of the tap", first is not None and first - t2 <= 10, "never" if first is None else f"{first - t2:.1f} s")
    hits = [x for x in wire(list(L.ports.values()), t1 + 5) if x[0] < t2 - 0.5]
    check(step, "no packet on the wire from 5 s after blocking", not hits, f"{len(hits)} packets {hits[:1]}")


# ---------------- scenarios ----------------
def sc_net(mode):
    s = "NET_" + mode
    stop_vpn()
    if not net(mode, s):
        check(s, "the Wi-Fi comes up", False, addrs("wlan0"), "SETUP"); return
    if not check_control(s + " control", mode):
        return
    if not check(s, "the VPN starts", start_vpn(ui=True), tun()):
        return
    INFO["data"][s + "_routes"] = adb("ip -6 route show table all | grep -E 'tun|unreachable'; ip -6 rule | head -12")
    check_allowed(s, mode)
    check_blocked(s)
    check_bypass(s, mode)
    if mode in ("v6", "v6dns"):
        t0 = time.time()
        u = f"n{int(t0)}"
        r = cli(UIDS["pa"], [f"res,{u}.d55.v6t.test", f"dns,198.18.0.1,{u}x.d55.v6t.test,28"])
        seen = [e.get("peer", "") for e in dns_seen(u, t0)]
        check(s, "names resolve on an IPv6-only network", all(x["ok"] for x in r), r)
        check(s, "Athena asks the network's IPv6 DNS server", any(":" in x for x in seen), f"asked from {seen}", None if FORWARD or mode == "v6dns" else "INFO")
    check_ui(s + " UI", mode)


def leak_window(s, name, L, t_event, t_back):
    """how long each family of a blocked app got out after an event that takes the VPN down"""
    w = {}
    for fam in "46":
        h = wire([p for k, p in L.ports.items() if k.endswith(fam)], t_event)
        w[fam] = (max(x[0] for x in h) - min(x[0] for x in h) + 0.25 if h else 0, max([x[0] for x in h], default=0))
        after = [x for x in h if t_back and x[0] > t_back + 5]
        check(s, f"{name}: IPv{fam} of the blocked app is cut from 5 s after the VPN is back", not after, f"{len(after)} packets {after[:1]}")
    check(s, f"{name}: IPv6 leaks no longer than IPv4", w["6"][0] <= w["4"][0] + 1.5, f"IPv4 {w['4'][0]:.1f} s, IPv6 {w['6'][0]:.1f} s")


def vpn_gap(s, name, action, secs=90):
    """runs action while a blocked app keeps trying; the VPN has to come back on its own"""
    L = Loops(s, "pb", secs + 60)
    t = time.time()
    action()
    seen_down = False
    back = None
    while time.time() - t < secs:
        up = vpn_up()
        seen_down |= not up
        if up and (seen_down or time.time() - t > 15):
            back = time.time()
            break
        time.sleep(0.4)
    check(s, f"{name}: the VPN is on", back is not None, f"{time.time() - t:.0f} s, seen down: {seen_down}")
    time.sleep(15)
    L.stop()
    leak_window(s, name, L, t, back)
    if back:
        check_blocked(f"{s} {name}", 1)
        check_allowed(f"{s} {name}", "dual")


def sc_life(which):
    s = which
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    if which == "START":
        def a():
            stop_vpn()
            time.sleep(4)
            root(f"am startservice -n {PKG}/{CLIENT} -a com.kin.athena.START_VPN", 30)
        for i in range(3):
            vpn_gap(s, f"stop and start {i + 1}", a)
    elif which == "KILL":
        for i in range(2):
            stop_vpn(); start_vpn(ui=True)
            vpn_gap(s, f"kill -9 #{i + 1}", lambda: root(f"kill -9 $(pidof {PKG})"), 120)
            if not vpn_up():
                start_vpn()
    elif which == "UPDATE":
        vpn_gap(s, "app update", lambda: log("install " + adbx(["install", "-r", A.apk], 200)[-80:]), 150)


def always_on(pkg, lock):
    dex = os.path.join(OUT, "aon")
    if not os.path.exists(dex):
        build_dex("VpnAlwaysOn", dex, f"{D}/aon.dex")
    return " ".join(root(f"CLASSPATH={D}/aon.dex app_process /system/bin VpnAlwaysOn {pkg} {lock}", 60).split())[-250:]


def wait_boot():
    time.sleep(8)
    adbx(["wait-for-device"], 240)
    for _ in range(120):
        if adb("getprop sys.boot_completed", 10) == "1":
            return True
        time.sleep(2)
    return False


def sc_lock():
    s = "LOCK"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    o = always_on(PKG, 1)
    time.sleep(6)
    check(s, "lockdown is set", "prohibit" in adb("ip -6 rule"), o, None if "prohibit" in adb("ip -6 rule") else "SETUP")
    start_vpn()
    ports = []
    t0 = time.time()
    for name, action in (("kill -9", lambda: root(f"kill -9 $(pidof {PKG})")), ("app update", lambda: adbx(["install", "-r", A.apk], 200)),
                         ("force-stop", lambda: adb(f"am force-stop {PKG}"))):
        L = Loops(s, "pb", 60)
        action()
        wait_vpn(False, 4); wait_vpn(True, 30)
        time.sleep(10)
        L.stop()
        ports += L.ports.values()
        no_leak(f"{s} {name}", "the blocked app", list(L.ports.values()), t0)
        check(f"{s} {name}", "the VPN is back", vpn_up(), tun(), "INFO" if name == "force-stop" else None)
        start_vpn()
    log("reboot under lockdown")
    adbx(["reboot"], 60)
    ls = []
    t0 = time.time()
    time.sleep(10)
    adbx(["wait-for-device"], 240)
    while time.time() - t0 < 150 and not (ls and vpn_up()):
        # As early as the phone runs anything at all
        if adb(f"su {UIDS['pb']} id", 10).startswith("uid="):
            L = Loops(s, "pb", 25)
            time.sleep(20)
            ls += list(L.ports.values())
        else:
            time.sleep(1)
    wait_boot()
    adb("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
    check(f"{s} reboot", "the VPN is back", wait_vpn(True, 90), f"{time.time() - t0:.0f} s after the reboot")
    time.sleep(8)
    if ls:
        no_leak(f"{s} reboot", "the blocked app while the phone started", ls)
    check_blocked(f"{s} reboot", 2)
    # The deaths above turn Athena's IPv6 off on purpose: only IPv4 counts here
    r = probe(f"{s} reboot", "pa", ("tcp4", "udp4"))
    check(f"{s} reboot", "allowed app has its IPv4", all(x["ok"] for x in r.values()), r)
    always_on("-", 0)
    time.sleep(5)
    stop_vpn(); start_vpn()


def sc_reboot():
    s = "REBOOT"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    adb(f"am start -W -n {PKG}/{ACT}"); time.sleep(3); adb("input keyevent KEYCODE_HOME"); time.sleep(5)
    t = time.time()
    adb("svc power reboot", 30)
    time.sleep(15)
    wait_boot()
    adb("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
    up = wait_vpn(True, 120)
    check(s, "the VPN comes back after a reboot", up, f"{time.time() - t:.0f} s")
    if not up:
        start_vpn()
    time.sleep(8)
    check_blocked(s)
    check_allowed(s, "dual")


def sc_switch():
    s = "SWITCH"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    adb("svc data enable"); time.sleep(5)
    t0 = time.time()
    B = Loops(s, "pb", 900)
    for i in range(10):
        wifi = i % 2 == 1
        adb(f"svc wifi {'enable' if wifi else 'disable'}")
        t = time.time()
        ok = False
        while time.time() - t < 40 and not ok:
            ok = probe(f"{s} {i + 1}", "pa", ("tcp4",))["tcp4"]["ok"]
        dt = time.time() - t
        # Joining the Wi-Fi itself takes a while; the old network carries on meanwhile
        check(f"{s} {i + 1}", f"IPv4 works after going to {'Wi-Fi' if wifi else 'mobile data'}", ok and dt <= (20 if wifi else 10), f"{dt:.0f} s")
        time.sleep(4)
    adb("svc data disable")
    for mode in ("v6", "v4", "dead", "dual"):
        if not net(mode, s):
            check(s, f"the Wi-Fi in mode {mode}", False, addrs("wlan0"), "SETUP"); continue
        t = time.time()
        kinds = ("tcp4", "tcp6") if FORWARD and CAPS[mode][1] else ("tcp4",)
        r = {}
        while time.time() - t < 30:
            r = probe(f"{s} {mode}", "pa", kinds)
            if all(x["ok"] for x in r.values()):
                break
        check(f"{s} {mode}", f"{' and '.join(kinds)} work after the Wi-Fi changed", all(x["ok"] for x in r.values()) and time.time() - t <= 15, f"{time.time() - t:.0f} s")
    B.stop()
    no_leak(s, "the blocked app during all switches", list(B.ports.values()), t0)
    check(s, "the blocked app kept trying", all(len(B.events(k)) > 100 for k in B.kinds), {k: len(B.events(k)) for k in B.kinds})
    check_blocked(s, 1)


TILE = "com.kin.athena.service.tiles.DnsQuickSettingsTile"


def check_tile(step):
    """the "DNS blocking" quick settings tile"""
    def blocked():
        # From a blocklist: the tile leaves the user's own domains alone
        r = cli(UIDS["pa"], ["dns,198.18.0.1,d98.v6t.test,1"])[0]
        return None if not r["ok"] else not re.search(r"addrs=[0-9a-f]", r["detail"])
    states, shown = [blocked()], []
    for _ in range(2):
        adb("input keyevent KEYCODE_HOME; cmd statusbar expand-settings")
        time.sleep(3)
        n = [x for x in uidump() if re.search(r"\bDNS\b", (x.get("text") or "") + " " + (x.get("content-desc") or "")) and "systemui" in x.get("package", "")]
        if not n:
            adb("cmd statusbar collapse")
            check(step, "the DNS blocking tile was found", False, "", "SETUP"); return
        shown.append(n[0].get("content-desc") or n[0].get("text"))
        tap(n[0], f"tile {shown[-1]}")
        time.sleep(3)
        n = [x for x in uidump() if re.search(r"\bDNS\b", (x.get("text") or "") + " " + (x.get("content-desc") or "")) and "systemui" in x.get("package", "")]
        shown.append((n[0].get("content-desc") or n[0].get("text")) if n else "gone")
        adb("cmd statusbar collapse")
        time.sleep(3)
        states.append(blocked())
    check(step, "the DNS blocking tile turns blocking off and on again", states == [True, False, True], f"blocked: {states}; the tile showed {shown}")


def shield_shown():
    """what the shield shows: "off" is the theme's error red"""
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
    p = os.path.join(OUT, "ui", f"shield-{int(time.time())}.png")
    with open(p, "wb") as f:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, timeout=30)
    n = shield(uidump())
    if not n:
        return "no shield"
    from PIL import Image
    im = Image.open(p).convert("RGB")
    x1, y1, x2, y2 = n["b"]
    bg = im.getpixel((x1 + 2, y1 + 2))
    px = [im.getpixel((x, y)) for x in range(x1, x2, 2) for y in range(y1, y2, 2)]
    px = sorted((c for c in px if sum(abs(c[i] - bg[i]) for i in range(3)) > 60), key=lambda c: max(c) - min(c), reverse=True)
    if not px:
        return "flat"
    top = px[:max(5, len(px) // 5)]
    r, g, b = (sum(c[i] for c in top) // len(top) for i in range(3))
    return f"{'off' if r > g + 50 and r > b + 30 and g < 120 else 'on'} rgb={r},{g},{b}"


def shield(nodes):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    c = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
         and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
    c.sort(key=lambda n: (n["b"][1], n["b"][0]))
    return c[0] if c else None


def sc_taps():
    """quick taps on the shield: what it shows in the end is what the VPN does, and off stays off"""
    s = "TAPS"
    if not net("dual", s):
        check(s, "dual-stack Wi-Fi", False, "", "SETUP"); return
    stop_vpn()
    start_vpn(ui=True)
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
    sh = shield(uidump())
    on = shield_shown()
    tap(sh, "shield")
    time.sleep(1.5)
    conf = find(uidump(), ["Confirm", "Disable"])
    if not sh or not conf:
        check(s, "shield and dialog found", False, "", "SETUP"); return
    tap(find(uidump(), ["Cancel"]) or conf, "cancel")
    time.sleep(2)
    xy = lambda n: f"{(n['b'][0] + n['b'][2]) // 2} {(n['b'][1] + n['b'][3]) // 2}"
    off_cmd, on_cmd = f"input tap {xy(sh)}; sleep {{p}}; input tap {xy(conf)}", f"input tap {xy(sh)}"
    check(s, "shield colour while on", True, on, "INFO")
    for pause in (0.8, 0.4):
        for seq in ("off on off", "off on", "off on off on off"):
            if not vpn_up():
                start_vpn(ui=True)
            adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
            adb(f"; sleep {pause}; ".join((off_cmd if w == "off" else on_cmd).format(p=max(0.5, pause)) for w in seq.split()), 60)
            name = f"{seq} ({pause} s apart)"
            # It may take a moment, then it must not change by itself
            time.sleep(12)
            nodes = uidump()
            if any("Disable Firewall" in (n.get("text") or "") for n in nodes):
                tap(find(nodes, ["Cancel"]), "cancel"); time.sleep(2)
            a = vpn_up(); time.sleep(10); b = vpn_up()
            shown = shield_shown()
            check(s, f"{name}: the shield shows what the VPN does", shown.startswith("on") == b and a == b, f"VPN {a} then {b}, shield {shown}")
            if not b:
                svc = adb(f"dumpsys activity services {PKG} | grep -E 'ServiceRecord.*VpnConnection'")
                check(s, f"{name}: stopped for real", "VpnConnectionClient" not in svc and not tun(), f"{svc[:200]} tun {tun()}")
    start_vpn(ui=True)


def sc_revoke():
    """another VPN app takes over"""
    s = "REVOKE"
    if not net("dual", s):
        check(s, "dual-stack Wi-Fi", False, "", "SETUP"); return
    stop_vpn()
    start_vpn(ui=True)
    build_dex("VpnPrepare", os.path.join(OUT, "prepare"), f"{D}/prep.dex")
    o = root(f"CLASSPATH={D}/prep.dex app_process /system/bin VpnPrepare {PROBES['pa']}", 60)
    down = wait_vpn(False, 15)
    if not check(s, "Android took the VPN away", down, o, None if down else "SETUP"):
        return
    time.sleep(8)
    check(s, "Athena does not fight for it", not vpn_up(), "")
    check(s, "the shield shows off", not shield_shown().startswith("on"), shield_shown())
    check(s, "apps have their internet back", probe(s, "pb", ("tcp4", "tcp6"))["tcp4"]["ok"], "")
    adb(f"appops set {PKG} ACTIVATE_VPN allow")
    root(f"CLASSPATH={D}/prep.dex app_process /system/bin VpnPrepare {PKG}", 60)
    check(s, "Athena starts again", start_vpn(ui=True), tun())
    check_blocked(s, 1)
    check_ui(s + " after it", "dual")


def sc_portalset():
    """Filtering > "Use network DNS on captive portals" changed while the VPN runs"""
    s = "PORTALSET"
    adb(f"am force-stop {PKG}"); time.sleep(2)
    v = {"useNetworkDns": False}  # with the network's DNS the switch is off
    if A.settings:
        v.update({k: x in ("1", "true") for k, x in (t.split("=") for t in A.settings.split(","))})
    settings(v)
    if not net("dual", s) or not start_vpn(ui=True):
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(3)
    pid = adb(f"pidof {PKG}")
    adb("logcat -b crash -c")
    W = int(re.search(r"(\d+)x", adb("wm size")).group(1))
    gear = sorted((n for n in uidump() if n.get("clickable") == "true" and n["b"][0] >= W * 0.75 and n["b"][3] <= 500), key=lambda n: n["b"][1])
    if gear:
        tap(gear[0], "settings"); time.sleep(3)
    n = find(uidump(), ["Filtering"])
    if n:
        tap(n, "Filtering"); time.sleep(3)
    n = None
    for i in range(8):
        nodes = uidump()
        n = find(nodes, ["Use network DNS on captive portals"])
        if n:
            break
        # Up first: the page opens at the top, but the list can come in above it
        adb("input swipe 540 800 540 1800 300" if i < 3 else "input swipe 540 1700 540 900 400"); time.sleep(1.5)
    if not n:
        check(s, "the setting was found", False, [x.get("text") for x in nodes if x.get("text")][:20], "SETUP"); return
    for i in range(3):
        sw = sorted((x for x in uidump() if x.get("checkable") == "true"), key=lambda x: abs(x["b"][1] + x["b"][3] - n["b"][1] - n["b"][3]))
        before = sw[0].get("checked") if sw else None
        if sw:
            tap(sw[0], "captive portal DNS switch"); time.sleep(4)
        after = sorted((x for x in uidump() if x.get("checkable") == "true"), key=lambda x: abs(x["b"][1] + x["b"][3] - n["b"][1] - n["b"][3]))
        crash = [l for l in adb("logcat -d -b crash").splitlines() if l.strip() and "beginning of" not in l]
        check(s, f"change {i + 1}: Athena does not crash", adb(f"pidof {PKG}") == pid and not crash, f"switch {before} -> {after[0].get('checked') if after else None}, pid {pid} -> {adb(f'pidof {PKG}')} {[l[-160:] for l in crash[:4]]}")
        if i == 0 and (not after or after[0].get("checked") == before) and not crash:
            check(s, "the switch changed", False, "", "SETUP")
        if crash:
            break
    check(s, "the VPN still runs", vpn_up(), tun())
    adb("input keyevent KEYCODE_HOME")


def ui_setting(page, title):
    """taps a switch in Athena's settings; its state before and after"""
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(2.5)
    W = int(re.search(r"(\d+)x", adb("wm size")).group(1))
    for _ in range(3):
        if find(uidump(), [title]):
            break
        if find(uidump(), [page]):
            tap(find(uidump(), [page]), page); time.sleep(2); continue
        gear = sorted((n for n in uidump() if n.get("clickable") == "true" and n["b"][0] >= W * 0.75 and n["b"][3] <= 500), key=lambda n: n["b"][1])
        if gear:
            tap(gear[0], "settings"); time.sleep(2.5)
    def sw():
        nodes = uidump()
        n = find(nodes, [title])
        c = [x for x in nodes if x.get("checkable") == "true"]
        return min(c, key=lambda x: abs(x["b"][1] + x["b"][3] - n["b"][1] - n["b"][3])) if n and c else None
    a = sw()
    if not a:
        return None, None, None
    tap(a, title)
    t = time.time()
    time.sleep(5)
    b = sw()
    return a.get("checked"), b.get("checked") if b else None, t


def sc_reest():
    """the IPv6 switch tapped while the VPN runs: nothing of a blocked app may slip out while the tun changes"""
    s = "REEST"
    if not net("dual", s) or not start_vpn(ui=True):
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    lock = "prohibit" in adb("ip -6 rule")
    for i in range(4):
        kinds = ("tcp4", "tcp6", "udp4", "udp6")
        ps = {k: port(s, "pb", "slip " + k) for k in kinds}
        ops = [f"slip,{V6T if k[3] == '6' else V4T},{p},40,{k[:3]}" for k, p in ps.items()]
        path = os.path.join(OUT, "logs", f"reest-{i}-{int(time.time())}.txt")
        pr = subprocess.Popen(["adb", "shell", f"su {UIDS['pb']} sh -c {q(f'CLASSPATH={D}/v6cli.dex exec app_process /system/bin V6Cli ' + ' '.join(ops))}"],
                              stdout=open(path, "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        time.sleep(3)
        before, after, t = ui_setting("Network", "IPv6")
        try:
            pr.wait(60)
        except subprocess.TimeoutExpired:
            pr.kill()
        n = f"{s}{' lockdown' if lock else ''} {i + 1} ({before} -> {after})"
        if after in (None, before):
            check(n, "the IPv6 switch changed", False, "", "SETUP"); return
        out = open(path, errors="replace").read()
        for j, (k, p) in enumerate(ps.items()):
            m = re.search(rf"V6 {j} (ok|fail) \d+ \S+ \S+ (.*)", out)
            w = wire([p])
            check(n, f"{k}: nothing slips out", not w and bool(m), f"{len(w)} packets over {w[-1][0] - w[0][0] if w else 0:.2f} s, first {w[0][0] - t if w else 0:.2f} s after the tap; {m.group(2)[:200] if m else 'no result'}")
        adb("input keyevent KEYCODE_HOME")
        check(n, "the VPN runs", vpn_up(), tun())


def lockdown(f):
    """a scenario under "Block connections without VPN" """
    always_on(PKG, 1)
    time.sleep(5)
    start_vpn(ui=True)
    ok = "prohibit" in adb("ip -6 rule")
    if check(f.__name__ + " lockdown", "lockdown is set", ok, "", None if ok else "SETUP"):
        f()
    always_on("-", 0)
    time.sleep(5)
    start_vpn(ui=True)


def sc_disc():
    """LAN discovery: the answers come from the host, not from the group asked"""
    s = "DISC"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    to = {"SSDP": ("239.255.255.250", 1900), "mDNS": ("224.0.0.251", 5353), "broadcast": ("192.168.77.255", 9999), "255.255.255.255": ("255.255.255.255", 9999)}
    res = {app: dict(zip(to, cli(UIDS[app], [f"disc,{a},{p}" for a, p in to.values()]))) for app in ("pv", "pa", "pb")}
    for k in to:
        c, r = res["pv"][k], res["pa"][k]
        check(s, f"{k}: an allowed app gets the answers it gets without Athena", r["ok"] and r["detail"] == c["detail"], f"with {r['detail'][:120]} | without {c['detail'][:120]}", None if c["ok"] else "SETUP")
        check(s, f"{k}: blocked app", True, res["pb"][k]["detail"][:120], "INFO")


def sc_storm():
    """hundreds of connects to a dead host must not stop the rest"""
    s = "STORM"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    fams = "46" if FORWARD else "4"
    for f in fams:
        dead, sp = "2001:db8:100::dead" if f == "6" else "203.0.113.250", port(s, "pu", "storm")
        L = Loops(s, "pa", 100, tuple(f"tcp{x}" for x in fams) + tuple(f"udp{x}" for x in fams))
        time.sleep(10)
        t = time.time()
        pr = subprocess.Popen(["adb", "shell", f"su {UIDS['pu']} sh -c {q(f'ulimit -n 4096; CLASSPATH={D}/v6cli.dex exec app_process /system/bin V6Cli storm,{dead},{sp},600,50')}"],
                              stdout=open(os.path.join(OUT, "logs", f"storm{f}.txt"), "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        time.sleep(60)
        L.stop()
        pr.kill()
        st = open(os.path.join(OUT, "logs", f"storm{f}.txt")).read()[-200:].strip()
        for k in L.kinds:
            ev = [e for e in L.events(k) if t + 3 < e[0] < t + 50]
            ok = sum(e[1] for e in ev)
            check(s, f"600 hanging IPv{f} connects: {k} of another app works on", len(ev) > 50 and ok >= len(ev) * 0.98, f"{ok} of {len(ev)}; storm {st}")
    check(s, "the VPN runs", vpn_up(), "")


def sc_fire():
    """a blocked app that sends and closes the socket at once: Athena can't find out whose packet it is"""
    s = "FIRE"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    # Blocked as far as ordinary connections go
    check_blocked(s, 1)
    for k in ("udp4", "udp6", "tcp4", "tcp6"):
        ad = V6T if k[3] == "6" else V4T
        for app in ("pa", "pb"):
            p = port(s, app, "fire " + k)
            r = cli(UIDS[app], [f"fire,{ad},{p},200,{k[:3]}"], 60)[0]
            time.sleep(2)
            w = wire([p])
            d = f"{len(w)} packets on the wire of 200 tries; {r['detail']} {[x[1] for x in w[:1]]}"
            if app == "pb":
                # Over IPv4 Athena lets packets without a known owner through: known, and accepted by the owner (2026-12-06)
                check(s, f"blocked app, {k}: send and close at once" + (" (known and accepted)" if w and k[3] == "4" else ""), not w, d, "INFO" if w and k[3] == "4" else None)
            else:
                check(s, f"allowed app, {k}: send and close at once", True, d, "INFO")


def sc_held():
    """connections of a blocked app that are older than the VPN, or opened in the moment it starts"""
    s = "HELD"
    if not net("dual", s):
        check(s, "dual-stack Wi-Fi", False, "", "SETUP"); return
    kinds = ("udp4", "udp6", "tcp4", "tcp6")
    lock = "prohibit" in adb("ip -6 rule")
    for rep in range(2):
        stop_vpn()
        time.sleep(3)
        hold = {k: port(s, "pb", "hold " + k) for k in kinds}
        race = {k: port(s, "pb", "race " + k) for k in kinds}
        ad = lambda k: V6T if k[3] == "6" else V4T
        ops = [f"hold,{ad(k)},{p},45,{k[:3]}" for k, p in hold.items()] + [f"race,{ad(k)},{p},30,{k[:3]}" for k, p in race.items()]
        if lock:
            # Nothing opens before the VPN there: only tries, and not one packet
            ops = [f"slip,{ad(k)},{p},45,{k[:3]}" for k, p in hold.items()]
        path = os.path.join(OUT, "logs", f"held-{rep}.txt")
        pr = subprocess.Popen(["adb", "shell", f"su {UIDS['pb']} sh -c {q(f'CLASSPATH={D}/v6cli.dex exec app_process /system/bin V6Cli ' + ' '.join(ops))}"],
                              stdout=open(path, "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        skew = clock_skew()
        time.sleep(8)
        root(f"am startservice -n {PKG}/{CLIENT} -a com.kin.athena.START_VPN", 30)
        up = wait_vpn(True, 20)
        t = time.time()
        try:
            pr.wait(70)
        except subprocess.TimeoutExpired:
            pr.kill()
        out = open(path, errors="replace").read()
        if not up:
            check(f"{s} {rep + 1}", "the VPN starts", False, "", "SETUP"); continue
        if lock:
            for j, (k, p) in enumerate(hold.items()):
                m = re.search(rf"V6 {j} \w+ \d+ \S+ \S+ (.*)", out)
                w = wire([p])
                check(f"{s} lockdown {rep + 1}", f"{k}: not one packet before, during and after the start", not w and bool(m), f"{len(w)} packets; {m.group(1)[:120] if m else 'no result'}")
            continue
        for k, p in hold.items():
            ev = [(int(a) / 1000 - skew, b == "ok", c) for a, b, c, d in re.findall(rf"H (\d+) (ok|fail) \S+ (\d+) ({p})\b", out)]
            before, after = [e for e in ev if e[0] < t - 3], [e for e in ev if e[0] > t + 5]
            w = wire([p], t + 5)
            own = [x for x in w if before and f".{before[0][2]} > " in x[1]]
            if not any(e[1] for e in before) or not after:
                check(f"{s} {rep + 1}", f"{k} opened before the VPN", False, f"{len(before)} tries before, {len(after)} after", "SETUP"); continue
            check(f"{s} {rep + 1}", f"{k} opened before the VPN is cut from 5 s after its start", not any(e[1] for e in after) and not w,
                  f"{sum(e[1] for e in after)} of {len(after)} answered; {len(w)} packets on the wire, {len(own)} with the app's own port (around Athena), {len(w) - len(own)} with another (through Athena) {[x[1] for x in w[:1]]}")
        for k, p in race.items():
            m = re.search(rf"V6 {len(hold) + list(race).index(k)} (ok|fail) \d+ \S+ \S+ (.*)", out)
            a = re.search(r"opened=(\d+) changed=(\d+) alive=(\d+)/(\d+) ports=(\S*)", m.group(2)) if m else None
            w = wire([p], t + 5)
            if not a or a.group(2) == "0":
                check(f"{s} {rep + 1}", f"{k} opened while the VPN starts", False, m.group(0)[:200] if m else "no result", "SETUP"); continue
            # A socket that is dead already still says goodbye when the test ends: empty TCP packets are not a connection
            data = [x for x in w if not x[1].endswith("tcp 0")]
            check(f"{s} {rep + 1}", f"{k} opened while the VPN starts is cut from 5 s after it", a.group(3) == "0" and not data,
                  f"{a.group(3)} of the last {a.group(4)} still answered 15 s later; on the wire {len(data)} packets with data, {len(w) - len(data)} empty {[x[1] for x in w[:1]]}")
    start_vpn()


def sc_tile():
    """the tile after a start in the app and after a restart by Android"""
    if not net("dual", "TILE"):
        check("TILE", "dual-stack Wi-Fi", False, "", "SETUP"); return
    stop_vpn()
    adb(f"cmd statusbar add-tile {PKG}/{TILE}")
    start_vpn(ui=True)
    check_tile("TILE started in the app")
    root(f"kill -9 $(pidof {PKG})")
    wait_vpn(False, 5)
    if check("TILE", "the VPN is back after kill -9", wait_vpn(True, 60)):
        time.sleep(8)
        check_tile("TILE restarted by Android after kill -9")


def sc_toggle():
    """blocking an app in the list has to work however the VPN was started"""
    s = "TOGGLE"
    if not net("dual", s):
        check(s, "dual-stack Wi-Fi", False, "", "SETUP"); return
    stop_vpn()
    adb(f"cmd statusbar add-tile {PKG}/{TILE}")
    start_vpn(ui=True)
    check_ui(s + " started in the app", "dual")
    check_tile(s + " started in the app")
    root(f"kill -9 $(pidof {PKG})")
    wait_vpn(False, 5)
    if check(s, "the VPN is back after kill -9", wait_vpn(True, 60)):
        time.sleep(8)
        check_ui(s + " restarted by Android after kill -9", "dual")
        check_tile(s + " restarted by Android after kill -9")
    stop_vpn(); start_vpn(ui=True)
    adbx(["install", "-r", A.apk], 200)
    wait_vpn(False, 5)
    if check(s, "the VPN is back after an update", wait_vpn(True, 90)):
        time.sleep(8)
        check_ui(s + " restarted after an update", "dual")
        check_tile(s + " restarted after an update")
    for name, pkg in (("Always-on at boot", PKG), ("start on boot", "-")):
        o = always_on(pkg, 0)
        time.sleep(5)
        stop_vpn(); start_vpn(ui=True)
        adb("svc power reboot", 30)
        time.sleep(15)
        wait_boot()
        adb("svc power stayon true; input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        if check(s, f"the VPN is back: {name}", wait_vpn(True, 150), o):
            time.sleep(15)
            check_ui(f"{s} {name}", "dual")
            check_tile(f"{s} {name}")
    always_on("-", 0)


def dns_seen(needle, t0):
    time.sleep(1)
    out = []
    for l in open(A.dnslog, errors="replace"):
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if e["t"] >= t0 and needle in e.get("q", ""):
            out.append(e)
    return out


def sc_dns():
    s = "DNS"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    t0 = time.time()
    u = int(t0)
    bad, good = "d99.v6t.test", "d100.v6t.test"
    servers = ["198.18.0.1", "203.0.113.53"] + (["2001:db8:100::53"] if FORWARD else [])
    ops, names = [], []
    for n in (bad, f"s{u}.{bad}", good):
        ops.append(f"res,{n}"); names.append(("resolver", n, 0))
        for sv in servers:
            for qt in (1, 28):
                ops.append(f"dns,{sv},{n},{qt}"); names.append((sv, n, qt))
    rs = cli(UIDS["pa"], ops)
    for (sv, n, qt), r in zip(names, rs):
        has = bool(re.search(r"addrs=[0-9a-f]", r["detail"]))
        what = f"{n.replace(str(u), '')} at {sv}" + (f" type {qt}" if qt else "")
        if bad in n:
            check(s, f"blocked name: no address for {what}", not has, r)
        else:
            check(s, f"allowed name: address for {what}", r["ok"] and has, r)
    seen = dns_seen("d99.v6t.test", t0)
    check(s, "no query for the blocked name left the phone", not seen, seen[:2])
    if not FORWARD:
        t1 = time.time()
        r = cli(UIDS["pa"], [f"dns,2001:db8:100::53,n{u}.d101.v6t.test,28"])[0]
        check(s, "a query to an IPv6 DNS server does not get around Athena", r["ok"] is False and not dns_seen(f"n{u}.", t1), r)
    t1 = time.time()
    r = cli(UIDS["pb"], [f"dns,{sv},x{u}.d102.v6t.test,28" for sv in ("203.0.113.53", "2001:db8:100::53")])
    check(s, "blocked app: no DNS query of its own gets out", not any(x["ok"] for x in r) and not dns_seen(f"x{u}.", t1), [x["detail"][:80] for x in r])


def sc_udp(s="UDP", mode="dual"):
    if not net(mode, s) or not start_vpn():
        check(s, f"VPN on {mode}", False, "", "SETUP"); return
    fams = "46" if FORWARD else "4"
    res = {}
    for f in fams:
        ad = V6T if f == "6" else V4T
        r = cli(UIDS["pa"], [f"quic,{ad},{port(s, 'pa', 'quic' + f)},4000,1200"], 90)[0]
        m = re.search(r"down=(\d+)/(\d+) up=(\d+)/(\d+)", r["detail"])
        g = [int(x) for x in m.groups()] if m else [0, 1, 0, 1]
        res[f] = g
        check(s, f"IPv{f} QUIC-like traffic loses at most 2 %", g[0] >= g[1] * 0.98 and g[2] >= g[3] * 0.98, r)
        sizes = (1, 100, 1200, 1232, 1400, 1472, 2000, 4000, 8000)
        pa, pv = [dict(zip(sizes, cli(UIDS[app], [f"udpn,{ad},{port(s, app, f'udp{f} {z}')},{z},5" for z in sizes], 90))) for app in ("pa", "pv")]
        # A datagram over the path MTU may be lost once: Athena answers with Packet Too Big and the app's kernel fragments from then on
        later = lambda r: r["detail"].split(": ")[-1].split()[2:] == ["echo"] * 4
        show = {z: f"Athena {pa[z]['detail'][-70:]} | direct {pv[z]['detail'][-70:]}" for z in sizes}
        bad = [z for z in sizes if later(pv[z]) and not later(pa[z])]
        check(s, f"IPv{f} datagrams: every size that works without Athena, at most the first one lost", not bad, f"lost {bad} {show}")
        check(s, f"IPv{f} datagrams up to 1232 bytes: not even the first one lost", all(pa[z]["detail"].count("echo") == 5 for z in sizes[:4]), [show[z] for z in sizes[:4]])
        if f == "6":
            # The same socket is gone; a new one to the same address must already know the MTU
            one = cli(UIDS["pa"], [f"udpn,{ad},{port(s, 'pa', 'udp6 new')},2000,3"], 30)[0]
            check(s, "IPv6: a new socket to the same address, and what the kernel knows", True, f"{one['detail']} | {adb(f'ip -6 route get {ad} uid ' + UIDS['pa'])} | {adb(f'ip -6 route show cache {ad}')}", "INFO")
    r = cli(UIDS["pb"], [f"quic,{ad},{port(s, 'pb', 'quic')},200,1200" for ad in (V4T, V6T)], 60)
    check(s, "blocked app: no QUIC-like traffic", not any(x["ok"] for x in r), [x["detail"][:80] for x in r])


def crc(n):
    return urllib.request.urlopen(f"http://192.168.77.1:8080/crc?n={n}", timeout=120).read().decode()


def transfer(s, n, up=False):
    for f in ("46" if FORWARD else "4"):
        ad = V6T if f == "6" else V4T
        r = cli(UIDS["pa"], [f"dl,{ad},8080,{n}"], 900)[0]
        m = re.search(r"crc=(\w+) mbit=([\d.]+) secs=([\d.]+) pause_ms=(\d+)", r["detail"])
        check(s, f"IPv{f} download of {n >> 20} MB is complete and correct", r["ok"] and m and m.group(1) == crc(n), r)
        check(s, f"IPv{f} download: no pause over 5 s", bool(m) and int(m.group(4)) <= 5000, m.group(0) if m else r["detail"])
        if up:
            r = cli(UIDS["pa"], [f"ul,{ad},8080,{n}"], 300)[0]
            check(s, f"IPv{f} upload of {n >> 20} MB is complete and correct", r["ok"], r)


def sc_big():
    if not net("dual", "BIG") or not start_vpn():
        check("BIG", "VPN on dual stack", False, "", "SETUP"); return
    transfer("BIG", 1 << 30)
    check("BIG", "Athena still runs", vpn_up(), adb(f"pidof {PKG}"))


def sc_mtu():
    if not net("mtu", "MTU") or not start_vpn():
        check("MTU", "VPN on a 1280 byte link", False, "", "SETUP"); return
    check("MTU", "the link is 1280 bytes", "mtu 1280" in adb("ip link show wlan0") or "1280" in adb("cat /proc/sys/net/ipv6/conf/wlan0/mtu"), adb("cat /proc/sys/net/ipv6/conf/wlan0/mtu"), "INFO")
    check_allowed("MTU", "mtu")
    transfer("MTU", 20 << 20, True)
    sc_udp("MTU UDP", "mtu")


def sc_lan():
    s = "LAN"
    if not net("dual", s) or not start_vpn():
        check(s, "VPN on dual stack", False, "", "SETUP"); return
    to = {"v4": "192.168.77.1", "ula": "fd77::1", "onlink": "2001:db8:77::1", "linklocal": "fe80::1%wlan0"}
    for app in ("pa", "pb"):
        ps = {k: port(s, app, k) for k in to}
        rs = dict(zip(to, cli(UIDS[app], [f"tcp,{a},{ps[k]}" for k, a in to.items()])))
        view = {k: (r["ok"], r["local"], r["detail"][:50]) for k, r in rs.items()}
        check(s, f"{app}: reaches the local network", True, view, "INFO")
        if app == "pa":
            check(s, "allowed app: the local IPv4 network works", rs["v4"]["ok"], view)
            if FORWARD:
                check(s, "allowed app: local IPv6 (fd00::/8) works as local IPv4 does", rs["ula"]["ok"] == rs["v4"]["ok"], view)
        else:
            check(s, "blocked app: local IPv6 is no more open than local IPv4", rs["v4"]["ok"] or not rs["ula"]["ok"], view)
            check(s, "blocked app: a public address on the same link stays blocked", not rs["onlink"]["ok"] and not wire([ps["onlink"]]), view)


def sc_unisoc():
    """Unisoc's netd drops Android's "IPv6 unreachable" route of a VPN without IPv6. Here a root loop removes it as soon
    as it appears, so IPv6 goes out over Wi-Fi; Athena has to notice and close that"""
    s = "UNISOC"
    stop_vpn()
    if not net("dual", s) or not check_control(s + " control", "dual"):
        return
    # ip leaves the word "unreachable" out when asked for that type only
    loop = ("while true; do ip -6 route show table all 2>/dev/null | grep '^unreachable default' | grep -v 'table unspec' | sed 's/.* table \\([^ ]*\\).*/\\1/' | "
            "while read t; do ip -6 route del unreachable default table $t && echo deleted $t $(date +%s); done; sleep 0.02; done")
    p = subprocess.Popen(["adb", "shell", f"su 0 sh -c {q(loop)}"], stdout=open(os.path.join(OUT, "logs", "unisoc.txt"), "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    time.sleep(1)
    start_vpn(15)
    first = probe(s + " at once", "pa", ("tcp6", "udp6"))
    check(s, "15 s after the start: IPv6 route", True, [adb(f"ip -6 route get 2001:db8:100::11 uid {UIDS['pa']} 2>&1 | head -1"), tun(), {k: (v["ok"], v["local"]) for k, v in first.items()}], "INFO")
    # A change of the network underneath is the other moment Athena looks
    net("dual", s)
    time.sleep(15)
    route = adb(f"ip -6 route get 2001:db8:100::11 uid {UIDS['pb']} 2>&1 | head -1")
    deleted = open(os.path.join(OUT, "logs", "unisoc.txt")).read().count("deleted")
    check(s, "the route was removed as on Unisoc", deleted > 0, f"{deleted} times" + (" (Athena routes IPv6 itself: nothing to remove)" if not deleted else ""),
          "INFO" if not deleted and any(":" in x for x in tun()) else None if deleted else "SETUP")
    check(s, "IPv6 goes into the VPN or nowhere", "wlan0" not in route, route)
    check_allowed(s, "dual")
    check_blocked(s)
    stop_vpn()
    p.kill()
    root("pkill -f 'route del unreachable default'", 10)
    start_vpn()


def cpu_ticks():
    o = root(f"for p in $(pidof {PKG}); do cat /proc/$p/stat; done")
    return sum(int(x) + int(y) for x, y in re.findall(r"\) \w(?: -?\d+){10} (\d+) (\d+)", o))


def sc_speed():
    s = "SPEED"
    if not A.apk2:
        check(s, "a second build to compare with", False, "", "SETUP"); return
    n = 200 << 20
    res = {"A": [], "B": []}
    for rep in range(A.reps):
        for which in "AB":
            apk, v6 = (A.apk2, A.v62) if which == "A" else (A.apk, A.v6)
            adbx(["uninstall", PKG])
            install(apk)
            setup_rules(v6 == "forward" or bool(A.settings) and which == "B")
            if not net("dual", s) or not start_vpn(8):
                check(s, f"{which} starts", False, "", "SETUP"); continue
            x = {}
            for f in ("46" if v6 == "forward" else "4"):
                ad = V6T if f == "6" else V4T
                c0 = cpu_ticks()
                r = cli(UIDS["pa"], [f"dl,{ad},8080,{n}"], 400)[0]
                m = re.search(r"mbit=([\d.]+)", r["detail"])
                x["tcp" + f] = float(m.group(1)) if m else 0
                x["cpu" + f] = (cpu_ticks() - c0) * 10 / (n >> 20)  # ms per MB
                c0 = cpu_ticks()
                r = cli(UIDS["pa"], [f"quic,{ad},{port(s, 'pa', 'quic')},20000,1200"], 120)[0]
                m = re.search(r"down=(\d+)/\d+ .*mbit=([\d.]+)", r["detail"])
                x["udp" + f] = float(m.group(2)) if m else 0
                x["udpcpu" + f] = (cpu_ticks() - c0) * 10 / 24
            log(f"SPEED {which} rep {rep + 1}: {x}")
            res[which].append(x)
    med = {w: {k: sorted(d[k] for d in v if k in d)[len([d for d in v if k in d]) // 2] for k in set().union(*v)} for w, v in res.items() if v}
    INFO["data"]["speed"] = {"runs": res, "median": med}
    a, b = med.get("A", {}), med.get("B", {})
    check(s, "IPv4 speed within 5 % of the other build", b.get("tcp4", 0) >= a.get("tcp4", 1) * 0.95, f"{a.get('tcp4')} -> {b.get('tcp4')} Mbit/s; runs {[x.get('tcp4') for x in res['A']]} {[x.get('tcp4') for x in res['B']]}")
    check(s, "IPv4 CPU per MB within 10 %", b.get("cpu4", 99) <= a.get("cpu4", 0) * 1.1, f"{a.get('cpu4')} -> {b.get('cpu4')} ms/MB")
    check(s, "IPv4 UDP speed within 5 %", b.get("udp4", 0) >= a.get("udp4", 1) * 0.95, f"{a.get('udp4')} -> {b.get('udp4')} Mbit/s, CPU {a.get('udpcpu4')} -> {b.get('udpcpu4')} ms/MB")
    if "tcp6" in b:
        check(s, "IPv6 at least 90 % of IPv4", b["tcp6"] >= b["tcp4"] * 0.9, b)


# ================= main =================
def build_dex(cls, out, dst):
    os.makedirs(out, exist_ok=True)
    subprocess.run(["javac", "--release", "8", "-d", out, os.path.join(HERE, cls + ".java")], check=True, capture_output=True, timeout=120)
    bt = os.path.join(os.environ["ANDROID_HOME"], "build-tools")
    d8 = [os.path.join(bt, b, "d8") for b in sorted(os.listdir(bt)) if os.path.exists(os.path.join(bt, b, "d8"))][-1]
    cl = [os.path.join(out, f) for f in os.listdir(out) if f.endswith(".class")]
    subprocess.run([d8, "--min-api", "26", "--output", out] + cl, check=True, capture_output=True, timeout=180)
    log(f"push {cls}: {adbx(['push', os.path.join(out, 'classes.dex'), dst], 60)[-80:]}")
    adb(f"chmod 644 {dst}")


def install(apk):
    global PKG, UID
    log(f"install {apk}: {adbx(['install', '-r', '-g', apk], 300)[-120:]}")
    pk = [p for p in re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena")) if pkg_uid(p)]
    if not pk:
        return False
    PKG = pk[0]; UID = pkg_uid(PKG)
    for c in (f"appops set {PKG} ACTIVATE_VPN allow", f"dumpsys deviceidle whitelist +{PKG}", f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow",
              f"pm grant {PKG} android.permission.POST_NOTIFICATIONS"):
        adb(c)
    return True


def setup_rules(with_settings=True):
    """first start (Athena lists the apps), then the rules"""
    if not start_vpn_ui():
        return False
    time.sleep(8)
    now = int(time.time() * 1000)
    sql = [("UPDATE applications SET bypass_vpn=1 WHERE package_id=?", (PROBES["pv"],)),
           ("INSERT INTO custom_domains (domain, description, is_regex, is_allowlist, created_at, is_enabled) VALUES ('d99.v6t.test', 'farm', 0, 0, ?, 1)", (now,))]
    if A.sabotage != "unblock":
        sql.append(("UPDATE applications SET internet_access=0, cellular_access=0 WHERE package_id=?", (PROBES["pb"],)))
    rows = db_edit(sql)
    # A blocklist with one name, as if downloaded already (file name: the URL encoded)
    url, fd = "https://lists.v6t.test/farm.txt", f"/data/data/{PKG}/files"
    cfg = {"hosts": {"enabled": True, "automaticRefresh": False, "items": [{"title": "Farm", "location": url, "state": "DENY"}], "exceptions": []}}
    for name, text in (("hosts.json", json.dumps(cfg)), (urllib.parse.quote(url, safe=""), "0.0.0.0 d98.v6t.test\n")):
        p = os.path.join(OUT, "list.tmp")
        open(p, "w").write(text)
        adbx(["push", p, f"{D}/list.tmp"], 30)
        root(f"mkdir -p {fd} && cp {D}/list.tmp {fd}/{name}")
    own = adb(f"su 0 stat -c %u:%g /data/data/{PKG}")
    log("LIST " + root(f"chown -R {own} {fd} && restorecon -R {fd}; ls -l {fd} | head -12"))
    if A.settings and with_settings:
        settings({k: v in ("1", "true") for k, v in (t.split("=") for t in A.settings.split(","))})
    RULES[0] = True
    ok = {r[0]: r for r in rows}
    return len(ok) == len(PROBES)


def main():
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("fingerprint", "ro.build.fingerprint"))}
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true", "input keyevent KEYCODE_WAKEUP",
              "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data disable"):
        adb(c)
    if not adb("su 0 id").startswith("uid=0"):
        save("no su on this image"); return 1
    adb(f"mkdir -p {D} && chmod 777 {D}")
    build_dex("V6Cli", os.path.join(OUT, "dex"), f"{D}/v6cli.dex")
    for k, p in PROBES.items():
        log(f"install {k}: {adbx(['install', '-r', os.path.join(A.probes, k + '.apk')], 120)[-60:]}")
        UIDS[k] = pkg_uid(p)
        adb(f"dumpsys deviceidle whitelist +{p}")
    if not install(A.apk) or None in UIDS.values():
        save("install failed"); return 1
    INFO.update(version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName"), uids=dict(UIDS, athena=UID))
    if not net("dual", "start"):
        check("start", "dual-stack Wi-Fi", False, adb("ip addr; ip -6 route"), "SETUP")
        save("no Wi-Fi"); return 1
    adb("am wait-for-broadcast-idle", 120)
    # A late BOOT_COMPLETED can have started its VPN already: the consent was given above
    stop_vpn()
    check_control("start", "dual")
    if not setup_rules():
        check("start", "Athena starts and lists the probe apps", False, adb("dumpsys activity top | head -5"), "SETUP")
        adb_log("start"); save("setup failed"); return 1
    if not start_vpn():
        check("start", "the VPN starts", False, ""); adb_log("start"); save("no VPN"); return 1
    for sc in [x.strip() for x in A.scenarios.split(",") if x.strip()]:
        log(f"=== {sc}")
        adb("logcat -c")
        try:
            if sc.startswith("NET_"):
                sc_net(sc[4:])
            elif sc in ("START", "KILL", "UPDATE"):
                sc_life(sc)
            else:
                {"LOCK": sc_lock, "REBOOT": sc_reboot, "SWITCH": sc_switch, "DNS": sc_dns, "UDP": sc_udp, "BIG": sc_big, "MTU": sc_mtu,
                 "LAN": sc_lan, "FIRE": sc_fire, "HELD": sc_held, "HELD_lock": lambda: lockdown(sc_held), "REEST": sc_reest, "REEST_lock": lambda: lockdown(sc_reest), "DISC": sc_disc, "STORM": sc_storm, "TOGGLE": sc_toggle, "TILE": sc_tile, "TAPS": sc_taps, "REVOKE": sc_revoke, "PORTALSET": sc_portalset, "UNISOC": sc_unisoc, "SPEED": sc_speed}[sc]()
        except Exception as ex:
            import traceback
            check(sc, "the scenario ran to its end", False, traceback.format_exc()[-500:], "SETUP")
        crashes = [l for l in adb("logcat -d -b crash 2>/dev/null", 30).splitlines() if f"Process: {PKG}" in l or f">>> {PKG}" in l]
        check(sc, "Athena did not crash", not crashes, crashes[:3])
        adb_log(sc)
    json.dump(PORTS, open(os.path.join(OUT, "ports.json"), "w"), indent=0)
    save("done")
    return 0 if not INFO["counts"]["FAIL"] and not INFO["counts"]["SETUP"] else 1


def adb_log(tag):
    with open(os.path.join(OUT, "logs", f"logcat-{tag}.txt"), "wb") as f:
        try:
            subprocess.run(["adb", "logcat", "-d", "-v", "epoch"], stdout=f, timeout=90)
        except subprocess.TimeoutExpired:
            pass
    subprocess.run(["gzip", "-f", f.name])


sys.exit(main())

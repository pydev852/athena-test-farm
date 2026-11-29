#!/usr/bin/env python3
"""tunfault: TCP loss and slow-reader tests on the app<->tun segment, plus quick UDP/DNS/ICMP checks, on one rooted
google_apis emulator, first without a VPN (Athena installed, not running), then through Athena's VPN.

usage: tunfault.py --apk app.apk --build TAG --out DIR --server 203.0.113.1 --http-port 8080 --udp-port 9001
                   --blob /blob.bin --blob-size N --blob-sha SHA

Tests per mode, all as the shell uid (2000) so the traffic goes through the VPN when it runs:
  dl     slowread fast, the whole blob: sha256 and throughput (2 runs)
  drop1  iptables drops exactly one data packet to the reader (the 501st >= 1000 B from the HTTP port) then the reader
         reads fast. novpn: on the emulator's uplink (the server's kernel retransmits). athena: on tun0 INPUT, i.e. a
         packet Athena wrote to the tun, which only Athena (or the kernel behind its NAT) can retransmit. (3 runs)
  pause  slowread pause 10 MB / 20 s x 2 (2 runs) and 5 MB / 15 s x 3 (1 run): the app's window closes
  rate   slowread at 750 KB/s for 15 MB
  probe  netprobe udp sizes, dns, dnstcp, ping2 (two ICMP ids), ping6x2
A test passes when the reader got the whole blob with the right sha256 and no gap of STALL_S seconds while reading.
"""
import argparse, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ACT = "com.kin.athena.presentation.MainActivity"
D = "/data/local/tmp/tf"

ap = argparse.ArgumentParser()
ap.add_argument("--apk", required=True)
ap.add_argument("--build", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--server", default="203.0.113.1")
ap.add_argument("--http-port", type=int, default=8080)
ap.add_argument("--udp-port", type=int, default=9001)
ap.add_argument("--blob", default="/blob.bin")
ap.add_argument("--blob-size", type=int, required=True)
ap.add_argument("--blob-sha", required=True)
ap.add_argument("--modes", default="novpn,athena")
ap.add_argument("--stall-s", type=int, default=20)
ap.add_argument("--drop", default="once", help="once = the rule is deleted after its first match (dropwatch.sh); nth = left in place")
ap.add_argument("--reps", type=int, default=1, help="extra multiplier for the drop1 runs")
A = ap.parse_args()

OUT = os.path.abspath(A.out)
for d in ("ui", "tests"):
    os.makedirs(os.path.join(OUT, d), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"drop": A.drop, "build": A.build, "api": os.environ.get("FARM_API"), "gh_run": os.environ.get("GITHUB_RUN_ID"), "tests": [], "modes": {}}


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


def root(cmd, to=60):
    return adb(f"su 0 sh -c '{cmd}'", to)


def save(status):
    INFO["status"] = status
    INFO["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1)
    log(f"SAVE {status}")


# ---------------- network state and the VPN start (focus-gated taps, as in run.py / athena-test job.py) ----------------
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


def vpn_owned_by(uid):
    v = vpns()
    return [k for k, o in v.items() if o == uid or (o == "" and "ServiceRecord" in adb(f"dumpsys activity services {PKG} | grep -m1 ServiceRecord"))]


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


def start_vpn(pkg, uid):
    W, H = 1080, 2400
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    if m:
        W, H = int(m.group(1)), int(m.group(2))
    adb(f"am start -W -n {pkg}/{ACT}", 60)
    time.sleep(3)
    shield_taps = 0; relaunches = 0
    for i in range(60):
        f = focus()
        up = vpn_owned_by(uid)
        if up and not re.search(r"vpndialogs|GrantPermissions|permissioncontroller|RequestIgnoreBattery", f):
            log(f"VPN up net={up} focus={f}")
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
        elif "GrantPermissions" in f or "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "ALLOW", "While using the app", "Allow all the time"])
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
    return bool(vpn_owned_by(uid))


# ---------------- tests ----------------
def netstat():
    l = adb("cat /proc/net/netstat", 20).split("\n"); r = {}
    for i in range(0, len(l) - 1, 2):
        k = l[i].split(); v = l[i + 1].split()
        if k and v and k[0] == v[0]:
            for a, b in zip(k[1:], v[1:]):
                try: r[k[0] + a] = int(b)
                except ValueError: pass
    return r


KEYS = ("TcpExt:RcvPruned", "TcpExt:TCPRcvQDrop", "TcpExt:TCPZeroWindowDrop", "TcpExt:TCPOFOQueue", "TcpExt:PruneCalled",
        "TcpExt:TCPFastRetrans", "TcpExt:TCPSlowStartRetrans", "TcpExt:TCPLostRetransmit", "TcpExt:TCPTimeouts",
        "TcpExt:TCPRetransFail", "TcpExt:TCPSpuriousRTOs", "TcpExt:TCPDSACKRecv")

RULE = "-p tcp --sport {port} -m length --length 1000:65535 -m statistic --mode nth --every 1000000 --packet 500 -j DROP"


def slowread(mode, name, rep, args, total=None, drop_if=None):
    """one slowread run as uid 2000; drop_if: None = no drop rule, "" = any interface, "tun0" = on tun0"""
    label = f"{mode}-{name}{rep}"
    total = total or A.blob_size
    rule = None
    if drop_if is not None:
        rule = (f"-i {drop_if} " if drop_if else "") + RULE.format(port=A.http_port)
        if A.drop == "once":
            # the watcher deletes the rule after its first match: exactly one packet is dropped
            dw = subprocess.Popen(["adb", "shell", f"su 0 sh {D}/dropwatch.sh {rule}"], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True)
            first = dw.stdout.readline().strip()
            if first != "inserted":
                log(f"{label}: dropwatch said: {first}")
        else:
            o = root(f"iptables -w -I INPUT 1 {rule}")
            if o:
                log(f"{label}: iptables insert said: {o}")
    ns0 = netstat()
    sp = subprocess.Popen(["adb", "shell", f"while :; do echo \"=== $(date +%T)\"; ss -tni '( sport = :{A.http_port} or dport = :{A.http_port} )'; sleep 2; done"],
                          stdout=open(os.path.join(OUT, "tests", label + "-ss.txt"), "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    t = time.time()
    cmd = (f"cd {D} && rm -f body.bin && TOTAL={total + 4096} STALL_S={A.stall_s} OUT={D}/body.bin ./slowread {A.server} {A.http_port} "
           f"{A.server} {A.blob} {args}")
    o = adb(cmd, 600)
    wall = round(time.time() - t, 1)
    sp.kill()
    dropped = None
    if rule and A.drop == "once":
        try:
            rest = dw.communicate(timeout=30)[0]
        except subprocess.TimeoutExpired:
            dw.kill(); rest = dw.communicate()[0] + " (watcher killed)"
            root(f"iptables -w -D INPUT {rule}")
        m = re.search(r"removed (?:at timeout )?after (\d+)", rest)
        dropped = int(m.group(1)) if m else None
        log(f"{label}: dropwatch {rest.strip()}")
    elif rule:
        c = root("iptables -w -L INPUT 1 -v -n -x")
        m = re.search(r"^\s*(\d+)\s+(\d+)\s+DROP", c, re.M)
        dropped = int(m.group(1)) if m else None
        root(f"iptables -w -D INPUT {rule}")
    ns1 = netstat()
    open(os.path.join(OUT, "tests", label + ".txt"), "w").write(o + "\n")
    size = adb(f"stat -c %s {D}/body.bin")
    sha = adb(f"tail -c {A.blob_size} {D}/body.bin | sha256sum").split()[0] if size.isdigit() else ""
    m = re.search(r"RESULT total=(\d+) secs=([\d.]+) stall=(\d+)", o)
    got = int(m.group(1)) if m else 0
    secs = float(m.group(2)) if m else None
    stall = bool(re.search(r"STALL no data", o))
    eof = bool(re.search(r"EOF at", o))
    sha_ok = sha == A.blob_sha
    hdr = int(size) - A.blob_size if size.isdigit() else None
    if total < A.blob_size:  # partial read (rate test): no stall and the requested bytes arrived
        ok = not stall and got >= total
    else:
        ok = sha_ok and eof and not stall and hdr is not None and 0 < hdr < 1024
    stall_at = re.search(r"STALL no data for \d+ s at (\d+) bytes", o)
    r = {"mode": mode, "test": name, "rep": rep, "args": args, "pass": ok, "sha_ok": sha_ok, "eof": eof, "stall": stall,
         "stall_at": int(stall_at.group(1)) if stall_at else None, "got": got, "secs": secs, "wall_s": wall,
         "mbps": round(got / 1e6 / secs, 1) if secs else None, "dropped": dropped,
         "netstat": {k.split(":")[1]: ns1.get(k, 0) - ns0.get(k, 0) for k in KEYS if ns1.get(k, 0) - ns0.get(k, 0)}}
    last = [l for l in o.splitlines() if re.search(r"STALL|END|connect|error", l)][-3:]
    log(f"TEST {label} {'PASS' if ok else 'FAIL'} got={got} secs={secs} sha_ok={sha_ok} stall={stall} dropped={dropped} "
        f"netstat={r['netstat']} | {' / '.join(last)}")
    INFO["tests"].append(r)
    save("running")
    return r


def probes(mode):
    sizes = "64 512 1400 1472 1473 4000 8164 8192 16000 30000"
    lines = []
    cmds = [f"udp {A.server} {A.udp_port} {sizes}", "dns 8.8.8.8 example.com", "dnstcp 8.8.8.8 example.com",
            f"ping2 {A.server}", "ping2 8.8.8.8", "ping6x2 2001:4860:4860::8888"]
    if mode == "athena":
        cmds[1:1] = ["dns 198.18.0.1 example.com", "dnstcp 198.18.0.1 example.com"]
    for c in cmds:
        o = adb(f"cd {D} && ./netprobe {c}", 120)
        log(f"PROBE {mode} {c}: {o}")
        lines += [l for l in o.splitlines() if l.strip()]
    # where the probe traffic went: the shell uid's route to each target
    routes = {t: adb(f"ip route get {t} uid 2000 2>&1 | head -1") for t in (A.server, "8.8.8.8")}
    routes["v6"] = adb("ip -6 route get 2001:4860:4860::8888 uid 2000 2>&1 | head -1")
    res = []
    for l in lines:
        m = re.match(r"^(\S+) (.*?) : (PASS|FAIL)$", l)
        if m:
            res.append({"probe": m.group(1), "line": l, "pass": m.group(3) == "PASS"})
    INFO["modes"].setdefault(mode, {})["probes"] = res
    INFO["modes"][mode]["routes"] = routes
    log(f"ROUTES {mode} {routes}")
    save("running")


# ================= main =================
log(f"START {sys.argv}")
adbx(["wait-for-device"], 120)
INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                       ("fingerprint", "ro.build.fingerprint"), ("kernel", "ro.kernel.version"))}
INFO["device"]["uname"] = adb("uname -r")
for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
          "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "logcat -G 16M"):
    adb(c)
INFO["root"] = adb("su 0 id").startswith("uid=0")
if not INFO["root"]:
    save("fail: no su on this image"); sys.exit(0)
INFO["kconfig"] = root("zcat /proc/config.gz 2>/dev/null | grep -E \"XT_MATCH_STATISTIC|XT_MATCH_LENGTH|NET_SCH_NETEM|CONFIG_IFB\"")
adb(f"mkdir -p {D} && chmod 777 {D}")
for b in ("slowread", "netprobe", "dropwatch.sh"):
    log(f"push {b}: {adbx(['push', os.path.join(HERE, b), f'{D}/{b}'], 60)}")
    adb(f"chmod 755 {D}/{b}")
o = adbx(["install", "-r", "-g", A.apk], 300)
log(f"install: {o[-200:]}")
pk = re.findall(r"package:(\S+)", adb("pm list packages com.kin.athena"))
mm = [(p, pkg_uid(p)) for p in pk if pkg_uid(p)]
if not mm:
    save("fail: install"); sys.exit(0)
PKG, UID = mm[0]
INFO.update(pkg=PKG, uid=UID, version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName").strip())
adb(f"appops set {PKG} ACTIVATE_VPN allow")
adb(f"dumpsys deviceidle whitelist +{PKG}")
adb(f"cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow")
adb(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
log(f"broadcast idle: {adb('am wait-for-broadcast-idle', 120)[-120:]}")
time.sleep(5)

for mode in A.modes.split(","):
    if mode == "athena":
        ok = start_vpn(PKG, UID)
        INFO["modes"].setdefault(mode, {})["vpn_up"] = ok
        if not ok:
            adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, "logcat-athena-start.txt"))
            save("fail: vpn not started"); sys.exit(0)
        time.sleep(5)
        INFO["modes"][mode]["pid0"] = adb(f"pidof {PKG}")
        INFO["modes"][mode]["tun"] = adb("ip -o -4 addr show | grep tun")
    else:
        adb(f"am force-stop {PKG}")
        if vpns():
            log(f"a VPN is up in novpn mode: {vpns()}")
    adb("logcat -c")
    route = adb(f"ip route get {A.server} uid 2000 2>&1 | head -1")
    INFO["modes"].setdefault(mode, {})["route"] = route
    log(f"MODE {mode} route {route}")
    if mode == "athena" and "tun" not in route:
        log("the shell uid's route does not use the tun: Athena would not be tested")
    dm = re.search(r" dev (\S+)", route)
    drop_if = (dm.group(1) if dm and "tun" in dm.group(1) else "tun0") if mode == "athena" else ""
    INFO["modes"][mode]["drop_if"] = drop_if
    for rep in (1, 2):
        slowread(mode, "dl", rep, "fast")
    for rep in range(1, 3 * A.reps + 1):
        slowread(mode, "drop1", rep, "fast", drop_if=drop_if)
    for rep in (1, 2):
        slowread(mode, "pause10x20s", rep, "pause 10000000 20 2")
    slowread(mode, "pause5x15s", 1, "pause 5000000 15 3")
    slowread(mode, "rate750k", 1, "rate 768000", total=15000000)
    probes(mode)
    if mode == "athena":
        INFO["modes"][mode]["vpn_still_up"] = bool(vpn_owned_by(UID))
        INFO["modes"][mode]["pid1"] = adb(f"pidof {PKG}")
    adbx(["logcat", "-d", "-v", "epoch", "-b", "all"], 180, os.path.join(OUT, f"logcat-{mode}.txt"))
    lp = os.path.join(OUT, f"logcat-{mode}.txt")
    crash = 0
    with open(lp, errors="replace") as fi:
        for l in fi:
            if re.search(r"FATAL EXCEPTION|Fatal signal|ANR in ", l) and (PKG in l or "Fatal signal" in l):
                crash += 1
    INFO["modes"][mode]["crash_lines"] = crash

save("ok")

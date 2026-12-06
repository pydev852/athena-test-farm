#!/usr/bin/env python3
"""situations: Athena's VPN in everyday situations, on one rooted emulator (situations.yml). The network, the probe apps and
the judge (tcpdump on the runner) are ipv6.py's, whose functions are used here; see there for the arguments.

Scenarios
  DOZE BATSAVER  deep Doze, battery saver       RESTRICTED  Athena's battery use "Restricted", screen off for 4 minutes
  DATASAVER      mobile data: Data Saver, then Athena's background data off
  OTHERVPN       another VPN app takes over and leaves
  PROFILE        a blocked app's copy in a work profile, a switch to another user and back
  STORAGE        no free space left             PDNS        Private DNS with a provider's name
  SCREEN         "Block WiFi When Screen Off", also after a restart or an update with the screen off
  AIR            airplane mode on and off       APPS        apps installed while "block new apps" is on
  SETTINGS       switches changed while the VPN runs        TILE   what the quick settings tile shows
  CAST           searches, broadcasts and incoming connections on the Wi-Fi
  AUTOUPDATE     the blocklists' automatic update, turned off
  LNP            Android 17: Athena without the local network permission
  GAMES          one UDP socket to many servers
  LOADKILL       the process dies on a busy phone           MEM    the phone runs out of memory
  CONFIG         clock, time zone, dark theme, font size, display size while the VPN runs
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
_src = open(os.path.join(HERE, "ipv6.py")).read()
assert _src.rstrip().endswith("sys.exit(main())")
exec(compile(_src.rstrip()[:-len("sys.exit(main())")], os.path.join(HERE, "ipv6.py"), "exec"))

K4 = ("tcp4", "udp4")
KILL = lambda: root(f"kill -9 $(pidof {PKG})")


def works(step, name="allowed app works through the VPN", kinds=K4, secs=20, through=True):
    """the allowed app, within secs"""
    t, r = time.time(), {}
    while True:
        r = probe(step, "pa", kinds)
        tn = tun()
        if all(x["ok"] and (not through or x["local"] in tn) for x in r.values()):
            return check(step, name, True, f"{time.time() - t:.0f} s")
        if time.time() - t > secs:
            return check(step, name, False, {k: (x["ok"], x["local"], x["detail"][:80]) for k, x in r.items()})
        time.sleep(2)


def stopped(step, app="pb", name="blocked app: nothing opens", kinds=K4, uid=None):
    """that app gets nothing out: neither an answer nor a packet on the wire"""
    ps = [port(step, app, k) for k in kinds]
    rs = cli(uid or UIDS[app], [op(k, p) for k, p in zip(kinds, ps)])
    hits = wire(ps)
    if any(x["ok"] is None for x in rs):
        return check(step, name, False, rs, "SETUP")
    return check(step, name, not any(x["ok"] for x in rs) and not hits, f"{[(k, x['ok'], x['ms'], x['detail'][:60]) for k, x in zip(kinds, rs)]}; {len(hits)} packets on the wire")


def both(step, kinds=K4, secs=20):
    up = check(step, "the VPN is on", vpn_up(), tun())
    a = works(step, kinds=kinds, secs=secs)
    b = stopped(step, kinds=kinds)
    return up and a and b


def control(step, kinds=K4):
    """is it Athena? The same without it"""
    stop_vpn()
    r = probe(step + " control", "pa", kinds)
    check(step, "control: the same app without Athena", True, {k: (x["ok"], x["detail"][:60]) for k, x in r.items()}, "INFO")
    start_vpn()


def wake():
    adb("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; svc power stayon true")
    time.sleep(2)


def sleep_screen():
    adb("svc power stayon false; input keyevent KEYCODE_HOME; input keyevent KEYCODE_SLEEP")
    time.sleep(5)
    return adb("dumpsys power | grep -m1 mWakefulness=")


def pid():
    return adb(f"pidof {PKG}")


def need(step, mode="dual"):
    wake()
    if "192.168.77" not in " ".join(addrs("wlan0")) and not net(mode, step):
        return check(step, "Wi-Fi", False, "", "SETUP") or False
    if not start_vpn():
        return check(step, "the VPN starts", False, "", "SETUP") or False
    if not works(step + " before"):
        return False
    return stopped(step + " before")


def shield():
    m = re.search(r"(\d+)x(\d+)", adb("wm size"))
    W, H = (int(x) for x in m.groups())
    adb(f"am start -W -n {PKG}/{ACT}", 60)
    time.sleep(4)
    for _ in range(5):
        c = [n for n in uidump() if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][2] <= W * 0.35
             and n["b"][1] >= H * 0.02 and n["b"][3] <= H * 0.2 and (n["b"][2] - n["b"][0]) < W * 0.3]
        if c:
            return sorted(c, key=lambda n: (n["b"][1], n["b"][0]))[0]
        time.sleep(2)
    return None


def shot(name):
    with open(os.path.join(OUT, "ui", f"{name}.png"), "wb") as f:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, timeout=30)


def shown_on(name):
    """does the app itself say it is on? (a tap on the shield then asks to disable it; when off, it starts)"""
    n = shield()
    if not n:
        return None
    shot("shield-" + name)
    tap(n, "shield")
    time.sleep(3)
    nodes = uidump()
    on = any("Disable Firewall" in (x.get("text") or "") for x in nodes)
    if on:
        tap(find(nodes, ["Cancel"]), "cancel")
        time.sleep(1)
    adb("input keyevent KEYCODE_HOME")
    return on


def services():
    return adb(f"dumpsys activity services {PKG} | grep -E 'ServiceRecord|isForeground|startRequested' | head -20")


# ---------------- power ----------------
def sc_doze():
    s = "DOZE"
    for exempt in (True, False):
        if not need(s):
            return
        n = f"{s} {'battery unrestricted' if exempt else 'battery optimized'}"
        adb(f"dumpsys deviceidle whitelist {'+' if exempt else '-'}{PKG}")
        adb("dumpsys battery unplug")
        w = sleep_screen()
        o = adb("dumpsys deviceidle force-idle")
        time.sleep(10)
        check(n, "the phone is in deep Doze", adb("dumpsys deviceidle get deep") == "IDLE", f"{o} {w}", None if adb("dumpsys deviceidle get deep") == "IDLE" else "SETUP")
        if not both(n):
            control(n)
        time.sleep(120)
        both(n + " after 2 min")
        adb("dumpsys deviceidle unforce; dumpsys battery reset")
        wake()
        both(n + " and back", secs=10)
    adb(f"dumpsys deviceidle whitelist +{PKG}")


def sc_batsaver():
    s = "BATSAVER"
    if not need(s):
        return
    adb(f"dumpsys deviceidle whitelist -{PKG}; dumpsys battery unplug; cmd power set-mode 1")
    w = sleep_screen()
    time.sleep(20)
    check(s, "battery saver is on", "1" in adb("settings get global low_power"), w, "INFO")
    if not both(s):
        control(s)
    adb("cmd power set-mode 0; dumpsys battery reset")
    wake()
    both(s + " off again")
    adb(f"dumpsys deviceidle whitelist +{PKG}")


def sc_restricted():
    s = "RESTRICTED"
    if not need(s):
        return
    adb(f"dumpsys deviceidle whitelist -{PKG}; cmd appops set {PKG} RUN_ANY_IN_BACKGROUND ignore; am set-standby-bucket {PKG} restricted; dumpsys battery unplug")
    check(s, "restricted", True, adb(f"cmd appops get {PKG} RUN_ANY_IN_BACKGROUND; am get-standby-bucket {PKG}"), "INFO")
    p = pid()
    sleep_screen()
    for m in (1, 4):
        time.sleep(60 if m == 1 else 180)
        both(f"{s} {m} min")
        check(f"{s} {m} min", "services", True, services(), "INFO")
    check(s, "the process was not killed", pid() == p, f"{p} -> {pid()}", "INFO")
    # Out of memory, as on any phone
    KILL()
    wait_vpn(False, 5)
    back = wait_vpn(True, 60)
    check(s, "the VPN comes back after the process died", back, "battery use restricted")
    if back:
        time.sleep(8); both(s + " after a kill")
    adb("dumpsys battery reset")
    wake()
    if not back:
        check(s, "the app itself says it is off", shown_on("restricted") is False, "")
    adb(f"dumpsys deviceidle whitelist +{PKG}; cmd appops set {PKG} RUN_ANY_IN_BACKGROUND allow; am set-standby-bucket {PKG} active")
    start_vpn()


def mobile(step):
    adb("svc data enable; svc wifi disable")
    t = time.time()
    while time.time() - t < 40:
        l = [x for x in agents() if re.search(r"Transports: CELLULAR ", x) and "VALIDATED" in x]
        if l:
            time.sleep(5)
            check(step, "mobile data", True, "metered" if "NOT_METERED" not in l[0] else "NOT metered: " + l[0][:300], "INFO")
            return True
        time.sleep(2)
    return check(step, "mobile data", False, [x[:200] for x in agents()], "SETUP") or False


def sc_datasaver():
    s = "DATASAVER"
    if not need(s) or not mobile(s):
        adb("svc wifi enable; svc data disable"); return
    if both(s + " before, on mobile data"):
        adb(f"cmd netpolicy set restrict-background true; cmd netpolicy add restrict-background-whitelist {UIDS['pa']}; input keyevent KEYCODE_HOME")
        time.sleep(8)
        check(s, "Data Saver is on", True, adb("cmd netpolicy get restrict-background"), "INFO")
        if not both(s + " on"):
            control(s + " on")
        sleep_screen(); time.sleep(60)
        both(s + " on, screen off")
        wake()
        adb("cmd netpolicy set restrict-background false")
        adb(f"cmd netpolicy add restrict-background-blacklist {UID}; input keyevent KEYCODE_HOME")
        time.sleep(8)
        n = s + " Athena's background data off"
        both(n)
        sleep_screen(); time.sleep(60)
        both(n + ", screen off")
        wake()
    adb(f"cmd netpolicy remove restrict-background-blacklist {UID}; cmd netpolicy remove restrict-background-whitelist {UIDS['pa']}; cmd netpolicy set restrict-background false")
    adb("svc wifi enable; svc data disable")
    time.sleep(15)


# ---------------- other apps and users ----------------
OV = "org.athenafarm.ov"


def sc_othervpn():
    s = "OTHERVPN"
    if not need(s):
        return
    log(adbx(["install", "-r", os.path.join(A.probes, "ov.apk")], 120)[-80:])
    # The allowlist: shell may start its service
    adb(f"appops set {OV} ACTIVATE_VPN allow; dumpsys deviceidle whitelist +{OV}")
    before = adb(f"dumpsys notification --noredact | grep -c 'pkg={PKG} '")
    root(f"am startservice -n {OV}/.V")
    time.sleep(8)
    up = "FarmOther" in adb("dumpsys connectivity | grep -i -m3 FarmOther; dumpsys vpn_management 2>/dev/null | grep -m2 ov; ip addr | grep 10.99") or "10.99.0.2" in adb("ip addr")
    if not check(s, "the other VPN is on", up, adb("logcat -d -s FarmOther | tail -3"), None if up else "SETUP"):
        return
    check(s, "Athena's VPN is off", not vpn_up(), agents()[-1][:200] if agents() else "")
    note = adb(f"dumpsys notification --noredact | grep -A25 'pkg={PKG} ' | grep -E 'pkg=|android.title|android.text' | head -8")
    check(s, "Athena's 'firewall is running' notification is gone", "running" not in note.lower(), note or "none")
    check(s, "a notification tells that the firewall is off", bool(note) and "running" not in note.lower(), f"before: {before} notifications; now: {note or 'none'}")
    r = probe(s, "pb", K4)
    check(s, "the blocked app now has internet", True, {k: x["ok"] for k, x in r.items()}, "INFO")
    root(f"am startservice -n {OV}/.V -a stop")
    time.sleep(30)
    check(s, "Athena comes back by itself after the other VPN left", vpn_up(), "", "INFO")
    if not vpn_up():
        check(s, "the app itself says it is off", shown_on("othervpn") is False, "")
        if not wait_vpn(True, 10):
            start_vpn_ui()
    time.sleep(8)
    both(s + " Athena on again")


def user_id(cmd):
    o = adb(cmd, 60)
    m = re.search(r"id (\d+)", o)
    log(f"{cmd}: {o}")
    return m.group(1) if m else None


def sc_profile():
    s = "PROFILE"
    if not need(s):
        return
    for kind, cmd in (("work profile", "pm create-user --profileOf 0 --managed work"), ("app clone", "pm create-user --profileOf 0 --user-type android.os.usertype.profile.CLONE clone")):
        u = user_id(cmd)
        if not u:
            check(s, kind, True, "this image has none", "INFO"); continue
        adb(f"am start-user -w {u}", 90)
        o = adb(f"pm install-existing --user {u} {PROBES['pb']}")
        time.sleep(10)
        both(f"{s} with a {kind}")
        stopped(f"{s} {kind}", name=f"the blocked app's copy in the {kind} is blocked too", uid=str(int(u) * 100000 + int(UIDS["pb"])))
        adb(f"pm remove-user {u}", 60); time.sleep(3)
    u = user_id("pm create-user second")
    if not u:
        return
    adb(f"am switch-user {u}", 60)
    time.sleep(30)
    check(s, "switched", adb("am get-current-user") == u, adb("am get-current-user"), "INFO")
    both(f"{s} while another user uses the phone")
    adb("am switch-user 0", 60)
    time.sleep(20)
    wake()
    adb(f"pm remove-user {u}", 60)
    both(f"{s} back")


def sc_apps():
    s = "APPS"
    if not need(s):
        return
    apk, pn = os.path.join(A.probes, "pn.apk"), "org.athenafarm.pn"
    stop_vpn()
    settings({"wiFiDefault": False, "cellularDefault": False})
    start_vpn(ui=True)

    def fresh(step, name):
        UIDS["pn"] = pkg_uid(pn)
        # Or Android itself keeps an app that is not open off the network
        adb(f"dumpsys deviceidle whitelist +{pn}"); time.sleep(1)
        log(f"pn uid {UIDS['pn']} row {db_row('FarmN')}")
        return stopped(step, "pn", name)

    adbx(["install", "-r", apk], 120)
    time.sleep(5)
    fresh(s, "new apps blocked: an app installed while the VPN is on")
    adbx(["uninstall", pn], 60)
    time.sleep(3)
    stop_vpn()
    adbx(["install", "-r", apk], 120)
    time.sleep(3)
    # As Android does after a reboot
    log(root(f"am broadcast -a android.intent.action.BOOT_COMPLETED -f 0x20 -n {PKG}/com.kin.athena.data.service.BootReceiver"))
    if check(s, "Athena starts as after a reboot", wait_vpn(True, 40), "", None if vpn_up() else "SETUP"):
        time.sleep(10)
        fresh(s, "new apps blocked: an app installed while Athena was off, then Athena started at boot")
        adb(f"am start -W -n {PKG}/{ACT}"); time.sleep(12); shot("apps-list"); adb("input keyevent KEYCODE_HOME")
        fresh(s, "new apps blocked: the same after Athena was opened (its list shows the app as blocked)")
    stop_vpn()
    start_vpn(ui=True)
    fresh(s, "new apps blocked: the same after Athena was turned off and on")
    adbx(["uninstall", pn], 60)
    stop_vpn()
    settings({"wiFiDefault": True, "cellularDefault": True})
    start_vpn()
    # A blocked app removed and installed again
    adbx(["uninstall", PROBES["pb"]], 60); time.sleep(5)
    adbx(["install", "-r", os.path.join(A.probes, "pb.apk")], 120); time.sleep(6)
    UIDS["pb"] = pkg_uid(PROBES["pb"])
    adb(f"dumpsys deviceidle whitelist +{PROBES['pb']}")
    r = probe(s, "pb", K4)
    check(s, "a blocked app uninstalled and installed again", True, f"{ {k: x['ok'] for k, x in r.items()} } row {db_row('FarmB')}", "INFO")
    db_edit([("UPDATE applications SET internet_access=0, cellular_access=0 WHERE package_id=?", (PROBES["pb"],))])
    start_vpn()
    both(s + " end")


# ---------------- phone state ----------------
FULL = [False]
_uidump = uidump


def uidump():
    if not FULL[0]:
        return _uidump()
    # /sdcard is on the full disk
    x = subprocess.run(["adb", "exec-out", "uiautomator dump /dev/tty"], capture_output=True, text=True, errors="replace", timeout=40).stdout
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups()); nodes.append(a)
    return nodes


def fill():
    n = len(re.findall("x", adb("ls /data/local/tmp/fill* 2>/dev/null | sed 's/.*/x/'")))
    adb(f"dd if=/dev/zero of=/data/local/tmp/fill{n} bs=1M 2>/dev/null; dd if=/dev/zero of=/data/local/tmp/fill{n}b bs=4k 2>/dev/null; sync", 400)
    return adb("df -k /data | tail -1")


def sc_storage():
    s = "STORAGE"
    if not need(s):
        return
    stop_vpn()
    start_vpn(ui=True)
    adb("logcat -b crash -c")
    d = fill(); time.sleep(5); d = fill()
    FULL[0] = True
    try:
        o = adb("touch /data/local/tmp/t && dd if=/dev/zero of=/data/local/tmp/t bs=64k count=4 2>&1 | tail -1")
        check(s, "the storage is full", True, f"{d} | {o}", "INFO")
        both(s)
        t = ui_toggle("FarmU")
        time.sleep(4)
        row = db_row("FarmU")
        shot("storage-toggle")
        if t is None:
            check(s, "FarmU's switch found", False, "", "SETUP")
        else:
            check(s, "a block set in the list is saved", bool(row) and isinstance(row, list) and row[0][2] == 0, row)
            stopped(s, "pu", "an app just blocked in the list is blocked")
        fill()
        for i in range(2):
            KILL()
            wait_vpn(False, 5)
            back = wait_vpn(True, 60)
            check(s, f"the VPN comes back after the process died #{i + 1}", back, d)
            time.sleep(8)
            if back:
                both(f"{s} after a kill #{i + 1}")
            else:
                stopped(f"{s} after a kill #{i + 1}", name="blocked app stays blocked")
                start_vpn_ui()
        check(s, "what Athena logged", True, adb("logcat -d -s Athena:W AndroidRuntime:E | grep -iE 'full|failed|FATAL|Exception' | tail -6"), "INFO")
    finally:
        FULL[0] = False
        adb("rm -f /data/local/tmp/fill* /data/local/tmp/t")
    time.sleep(5)
    start_vpn()
    both(s + " free again")
    row = db_row("FarmU")
    if isinstance(row, list) and row and row[0][2] == 0:
        ui_toggle("FarmU")


def sc_screen():
    s = "SCREEN"
    if not need(s):
        return
    stop_vpn()
    settings({"blockWifiWhenScreenOff": True, "blockCellularWhenScreenOff": True})
    start_vpn()
    try:
        if not works(s + " on"):
            return
        w = sleep_screen()
        if not stopped(s + " off", "pa", "screen off: no app gets out"):
            return
        KILL()
        wait_vpn(False, 5)
        if check(s, "the VPN is back after the process died, screen off", wait_vpn(True, 60), w):
            time.sleep(10)
            stopped(s + " restarted while off", "pa", "screen off, Athena's process restarted: no app gets out")
        wake()
        works(s + " on again")
        sleep_screen()
        stopped(s + " off again", "pa", "screen off: no app gets out")
        adbx(["install", "-r", A.apk], 200)
        wait_vpn(False, 5)
        if check(s, "the VPN is back after an update, screen off", wait_vpn(True, 90)):
            time.sleep(10)
            stopped(s + " updated while off", "pa", "screen off, Athena updated (as Google Play does at night): no app gets out")
        wake()
        works(s + " on at the end")
    finally:
        wake()
        stop_vpn()
        settings({"blockWifiWhenScreenOff": False, "blockCellularWhenScreenOff": False})
        start_vpn()


def sc_air():
    s = "AIR"
    if not need(s):
        return
    adb("svc data enable")
    L = Loops(s, "pb", 400, K4)
    t0 = time.time()
    for i, gap in enumerate((8, 2, 2, 8, 30)):
        adb("cmd connectivity airplane-mode enable"); time.sleep(gap)
        if i == 0:
            check(s, "airplane mode works", not any("Transports: WIFI" in x or "Transports: CELLULAR" in x for x in agents()), "", "INFO")
        adb("cmd connectivity airplane-mode disable"); time.sleep(3 if gap == 2 else 6)
        if gap > 2:
            works(f"{s} {i + 1}", f"allowed app works again after {gap} s of airplane mode", secs=45)
    check(s, "the VPN is on", vpn_up(), tun())
    stop_vpn_at = time.time()
    adb(f"am force-stop {PKG}"); time.sleep(2)
    L.stop()
    hits = [x for x in wire(list(L.ports.values()), t0) if x[0] < stop_vpn_at - 0.5]
    check(s, "no packet of the blocked app during all this", not hits, f"{len(hits)} {hits[:1]}")
    adb("cmd connectivity airplane-mode enable"); time.sleep(6)
    check(s, "the VPN starts in airplane mode", start_vpn(), tun())
    adb("cmd connectivity airplane-mode disable")
    works(s + " started offline", "allowed app works once there is a network", secs=45)
    stopped(s + " started offline")
    adb("svc data disable")


def sc_config():
    s = "CONFIG"
    if not need(s):
        return
    p = pid()
    for name, on, off in (("dark theme", "cmd uimode night yes", "cmd uimode night no"), ("font size", "settings put system font_scale 1.5", "settings put system font_scale 1.0"),
                          ("display size", "wm density 560", "wm density reset"), ("time zone", "service call alarm 3 s16 Pacific/Auckland", "service call alarm 3 s16 GMT")):
        adb(f"am start -W -n {PKG}/{ACT}"); time.sleep(2)
        adb(on); time.sleep(4)
        both(f"{s} {name}")
        adb(off); time.sleep(2)
    adb("settings put global auto_time 0")
    for d in (400, -800, 400):
        root(f"date @$(( $(date +%s) + {d * 86400} ))"); time.sleep(6)
        both(f"{s} clock {d:+d} days")
    check(s, "the process lives", pid() == p, f"{p} {pid()}", "INFO")


def sc_mem():
    s = "MEM"
    if not need(s):
        return
    p = pid()
    for i in range(2):
        root("timeout 40 sh -c 'tail /dev/zero & tail /dev/zero & wait'", 80)
        time.sleep(5)
    check(s, "memory ran out", True, f"Athena {p} -> {pid()}; killed: {adb('logcat -d -s lowmemorykiller:* lmkd:* | grep -ic kill')}", "INFO")
    wait_vpn(True, 60)
    time.sleep(5)
    both(s)


def sc_loadkill():
    s = "LOADKILL"
    if not need(s):
        return
    load = subprocess.Popen(["adb", "shell", f"su 0 sh -c {q('for i in 1 2 3 4 5 6 7 8 9 10 11 12; do (while :; do :; done) & done; sleep 900; kill 0')}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    back, n = [], 10
    try:
        for i in range(n):
            # A new start, so the limit of 3 restarts in 5 minutes is fresh
            stop_vpn()
            start_vpn(12)
            adb("input keyevent KEYCODE_HOME")
            KILL()
            wait_vpn(False, 10)
            t = time.time()
            ok = wait_vpn(True, 75)
            back.append(round(time.time() - t) if ok else None)
            log(f"kill {i + 1}: back {back[-1]} s")
    finally:
        load.kill()
        root("pkill -f 'while :; do :; done'", 20)
    check(s, "the VPN comes back after each kill on a busy phone", None not in back, f"seconds {back}")
    check(s, "why not", True, adb("logcat -d -s Athena:W | grep -E 'not started|start failed|too often' | tail -6"), "INFO")
    time.sleep(10)
    start_vpn()
    both(s + " after")


# ---------------- features ----------------
def set_row(bad, good):
    now = int(time.time() * 1000)
    db_edit([("DELETE FROM custom_domains WHERE domain=?", (bad,)),
             ("INSERT INTO custom_domains (domain, description, is_regex, is_allowlist, created_at, is_enabled) VALUES (?, 'farm', 0, 0, ?, 1)", (bad, now))])


def sc_pdns():
    s = "PDNS"
    bad, good = "example.org", "example.com"
    if not need(s):
        return
    set_row(bad, good)
    start_vpn(10)

    def names(step, want_block=True):
        # A name of its own each time: nothing comes from a cache
        a, b = cli(UIDS["pa"], [f"res,{bad}", f"res,{good}"], 60)
        has = lambda r: bool(r["ok"]) and bool(re.search(r"addrs=(?!0\.0\.0\.0|::,|,|$)[0-9a-f]", r["detail"]))
        check(step, "an allowed name opens", has(b), b)
        check(step, "a blocked name stays blocked", not has(a), a)

    try:
        for mode, host_ in (("off", None), ("opportunistic", None), ("hostname", "dns.google")):
            if host_:
                adb(f"settings put global private_dns_specifier {host_}")
            adb(f"settings put global private_dns_mode {mode}")
            time.sleep(25)
            names(f"{s} {mode}")
            stopped(f"{s} {mode}")
            INFO["data"][f"pdns_{mode}"] = adb("dumpsys connectivity | grep -iE 'PrivateDns|UsePrivate' | head -8")
        stop_vpn(); time.sleep(3)
        a, b = cli(UIDS["pa"], [f"res,{bad}", f"res,{good}"], 60)
        check(s, "control: both names without Athena, Private DNS dns.google", True, (a, b), "INFO")
        start_vpn(15)
        names(f"{s} hostname, VPN started with it on")
        check(s, "Athena's screen says that Private DNS gets around it", True, [n.get("text") for n in (shield() and uidump()) or [] if "DNS" in n.get("text", "")], "INFO")
    finally:
        adb("settings put global private_dns_mode off; input keyevent KEYCODE_HOME")
        time.sleep(5)


def open_settings(page, row):
    adb(f"am start -W -n {PKG}/{ACT}", 60); time.sleep(4)
    W = int(re.search(r"(\d+)x", adb("wm size")).group(1))
    nodes = uidump()
    top = [n for n in nodes if n.get("clickable") == "true" and n.get("package") == PKG and n["b"][0] > W * 0.7 and n["b"][3] < 420]
    if not top:
        return None
    tap(top[0], "settings"); time.sleep(2.5)
    for what in (page, row):
        for _ in range(5):
            n = find(uidump(), [what])
            if n:
                break
            adb("input swipe 540 1800 540 900 300"); time.sleep(1.5)
        if not n:
            log(f"no {what}: {[x.get('text') for x in uidump()]}")
            return None
        if what == row:
            shot("settings-" + row.replace(" ", "-"))
        tap(n, what); time.sleep(2.5)
    return True


def lan_probe(app):
    p = port("SETTINGS", app, "LAN")
    return cli(UIDS[app], [f"tcp,192.168.77.1,{p}"])[0]


def sc_settings():
    s = "SETTINGS"
    if not need(s):
        return
    stop_vpn()
    settings({"useNetworkDns": False})
    start_vpn()
    # 1 the local network
    r = lan_probe("pb")
    check(s, "blocked app reaches the local network while 'Allow Local IPs' is on", True, r, "INFO")
    if open_settings("Network", "Allow Local IPs"):
        adb("input keyevent KEYCODE_HOME"); time.sleep(3)
        r2 = lan_probe("pb")
        check(s, "'Allow Local IPs' off: a blocked app does not reach the local network", r2["ok"] is False, r2)
        KILL(); wait_vpn(False, 5); wait_vpn(True, 60); time.sleep(8)
        r3 = lan_probe("pb")
        check(s, "'Allow Local IPs' off and Athena restarted", r3["ok"] is False, r3)
    else:
        check(s, "'Allow Local IPs' found", False, "", "SETUP")
    # 2 the captive portal switch
    adb(f"am force-stop {PKG}"); time.sleep(2)
    start_vpn(ui=True)
    for i in range(2):
        adb("logcat -b crash -c")
        p = pid()
        if not open_settings("Filtering", "Use network DNS on captive portals"):
            check(s, "'Use network DNS on captive portals' found", False, "", "SETUP"); break
        time.sleep(5)
        c = adb("logcat -d -b crash | grep -E 'Process:|Exception|at com.kin' | head -6")
        check(s, f"'Use network DNS on captive portals' tapped #{i + 1}: Athena does not crash", pid() == p and PKG not in c, f"pid {p} -> {pid()}; {c}")
        shot(f"captive-switch-{i + 1}")
        adb("input keyevent KEYCODE_HOME")
        time.sleep(15)
        if not vpn_up():
            start_vpn(ui=True)
    both(s + " after")


def sc_tile():
    s = "TILE"
    if not need(s):
        return
    cmp = f"{PKG}/com.kin.athena.service.tiles.DnsQuickSettingsTile"

    def tile(name):
        adb("cmd statusbar expand-settings"); time.sleep(6)
        nodes = uidump()
        shot("tile-" + name)
        adb("cmd statusbar collapse"); time.sleep(1)
        return [(n.get("text"), n.get("content-desc"), n.get("checked")) for n in nodes
                if re.search(r"DNS|VPN required|Tap to enable", (n.get("text") or "") + (n.get("content-desc") or ""))]

    old = adb("settings get secure sysui_qs_tiles")
    adb(f"settings put secure sysui_qs_tiles 'custom({cmp}),wifi'"); time.sleep(6)
    tile("first")
    v = tile("on")
    if not check(s, "the tile is there", bool(v), v, None if v else "SETUP"):
        adb(f"settings put secure sysui_qs_tiles '{old}'")
        return
    check(s, "tile while the firewall is on", True, v, "INFO")
    for name in ("force-stopped", "off"):
        adb(f"am force-stop {PKG}"); time.sleep(4)
        if name == "off":
            adb(f"am start -W -n {PKG}/{ACT}"); time.sleep(6); adb("input keyevent KEYCODE_HOME"); time.sleep(2)
        tile(name + "-first"); time.sleep(3)
        v = tile(name)
        check(s, f"firewall {name}: the tile does not say it blocks", not vpn_up() and "Active" not in str(v), v)
    adb(f"settings put secure sysui_qs_tiles '{old}'")
    start_vpn()


def sit(app, ops, to=60):
    o = adb(f"su {UIDS[app]} sh -c {q(f'CLASSPATH={D}/sitcli.dex exec app_process /system/bin SitCli ' + ' '.join(ops))}", to)
    r = {int(m.group(1)): (m.group(2) == "ok", m.group(3)) for m in re.finditer(r"^S (\d+) (ok|fail) (.*)$", o, re.M)}
    if len(r) < len(ops):
        log(f"SIT {o[-300:]}")
    return [r.get(i, (None, "no output")) for i in range(len(ops))]


def sc_cast():
    s = "CAST"
    import socket
    if not need(s):
        return
    build_dex("SitCli", os.path.join(OUT, "sitdex"), f"{D}/sitcli.dex")
    what = {"SSDP search": "mc,239.255.255.250,1900,-", "SSDP search on Wi-Fi's interface": "mc,239.255.255.250,1900,wlan0", "mDNS-like search": "mc,224.0.0.251,5354,-",
            "mDNS-like search on Wi-Fi's interface": "mc,224.0.0.251,5354,wlan0", "broadcast 255.255.255.255": "mc,255.255.255.255,6666,-", "broadcast 192.168.77.255": "mc,192.168.77.255,6666,-"}

    def inbound(app):
        ip = [x for x in addrs("wlan0") if x.startswith("192.168.77.")][0]
        res = {}
        out = []
        th = threading.Thread(target=lambda: out.extend(sit(app, ["ans,28080,14", "uans,28081,14"], 60)))
        th.start()
        time.sleep(5)
        try:
            c = socket.create_connection((ip, 28080), 5)
            res["TCP into an app on the phone"] = (c.recv(50) == b"hello\n", "")
            c.close()
        except OSError as ex:
            res["TCP into an app on the phone"] = (False, repr(ex))
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(1.5)
        ok = False
        for _ in range(3):
            u.sendto(b"ping", (ip, 28081))
            try:
                ok = u.recvfrom(100)[0] == b"ping"
                break
            except OSError:
                pass
        th.join()
        res["UDP into an app on the phone and its answer"] = (ok, out[1:])
        return res

    stop_vpn()
    ctl = dict(zip(what, sit("pa", list(what.values()))))
    ctl.update(inbound("pa"))
    start_vpn()
    vpn = dict(zip(what, sit("pa", list(what.values()))))
    vpn.update(inbound("pa"))
    for k in vpn:
        if not ctl[k][0]:
            check(s, f"{k}: does not work without Athena either", True, ctl[k], "INFO")
        else:
            check(s, f"{k} works with the VPN on", vpn[k][0], vpn[k])
    b = dict(zip(what, sit("pb", list(what.values()))))
    b.update(inbound("pb"))
    check(s, "blocked app on the local network", True, {k: v[0] for k, v in b.items()}, "INFO")


def work():
    """Athena's planned work: (state, interval in minutes)"""
    p = os.path.join(OUT, "db", "work")
    for f in ("", "-wal", "-shm"):
        with open(p + f, "wb") as o:
            subprocess.run(["adb", "exec-out", f"su 0 cat /data/data/{PKG}/no_backup/androidx.work.workdb{f}"], stdout=o, timeout=30)
    c = sqlite3.connect(p)
    return c.execute("SELECT state, interval_duration/60000, (SELECT group_concat(name) FROM WorkName n WHERE n.work_spec_id=w.id) FROM WorkSpec w WHERE state IN (0,1)").fetchall()


def sc_autoupdate():
    s = "AUTOUPDATE"
    if not need(s):
        return
    check(s, "planned before Filtering was ever opened (the setting says every 1440 min)", all(x[1] in (0, 1440) for x in work()), work())
    stop_vpn()
    settings({"autoUpdateEnabled": False})
    start_vpn()
    if not open_settings("Filtering", "Set your own DNS server") and "Filtering" not in str([n.get("text") for n in uidump()]):
        check(s, "Filtering opened", False, "", "SETUP"); return
    time.sleep(4)
    shot("filtering")
    w = work()
    if not check(s, "automatic update off: nothing planned", not w, w, None if not w else "SETUP"):
        return
    adb("input keyevent KEYCODE_HOME")
    KILL(); wait_vpn(False, 5); wait_vpn(True, 60); time.sleep(12)
    w = work()
    check(s, "automatic update off and Athena's process restarted: still nothing planned", not w, w)


def sc_lnp():
    s = "LNP"
    if not need(s):
        return
    perm = "android.permission.ACCESS_LOCAL_NETWORK"
    for what in ("grant", "revoke"):
        stop_vpn()
        o = adb(f"pm {what} {PKG} {perm}")
        start_vpn()
        g = adb(f"dumpsys package {PKG} | grep -m2 'ACCESS_LOCAL_NETWORK: granted'")
        works(f"{s} {what}")
        r = lan_probe("pa")
        check(f"{s} {what}", "allowed app reaches the local network", r["ok"], f"{r} | {g} {o}")
    shield(); time.sleep(2)
    check(s, "what Athena asks when it is opened", True, [n.get("text") for n in uidump() if n.get("text")][:12], "INFO")
    shot("lnp")
    adb("input keyevent KEYCODE_HOME")
    stop_vpn()
    adb(f"pm grant {PKG} {perm}")
    start_vpn()


def sc_games():
    s = "GAMES"
    if not need(s):
        return
    build_dex("SitCli", os.path.join(OUT, "sitdex"), f"{D}/sitcli.dex")

    def fan(n):
        base = Port.n + 1
        Port.n += n
        return sit("pa", [f"fan,{V4T},{base},{n}"])[0]

    stop_vpn()
    ctl = {n: fan(n) for n in (8, 16, 24, 48)}
    start_vpn()
    for n in ctl:
        r = [fan(n) for _ in range(3)]
        check(s, f"{n} servers asked at once from one socket: all answer", all(x[0] for x in r), f"{r}; without Athena {ctl[n]}", None if ctl[n][0] else "SETUP")


def main():
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("fingerprint", "ro.build.fingerprint"))}
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true", "input keyevent KEYCODE_WAKEUP",
              "wm dismiss-keyguard", "logcat -G 16M", "svc wifi enable", "svc data disable"):
        adb(c)
    adb(f"mkdir -p {D} && chmod 777 {D}")
    build_dex("V6Cli", os.path.join(OUT, "dex"), f"{D}/v6cli.dex")
    for k, p in PROBES.items():
        log(f"install {k}: {adbx(['install', '-r', os.path.join(A.probes, k + '.apk')], 120)[-60:]}")
        UIDS[k] = pkg_uid(p)
        adb(f"dumpsys deviceidle whitelist +{p}")
    if not install(A.apk) or None in UIDS.values():
        save("install failed"); return 1
    INFO.update(version=adb(f"dumpsys package {PKG} 2>/dev/null | grep -m1 versionName"), uids=dict(UIDS, athena=UID),
                gearhead=adb("pm path com.google.android.projection.gearhead"))
    if not net("dual", "start"):
        check("start", "Wi-Fi", False, adb("ip addr"), "SETUP"); save("no Wi-Fi"); return 1
    adb("am wait-for-broadcast-idle", 120)
    check_control("start", "dual")
    if not setup_rules() or not start_vpn():
        check("start", "Athena starts and lists the probe apps", False, "", "SETUP"); adb_log("start"); save("setup failed"); return 1
    for sc in [x.strip() for x in A.scenarios.split(",") if x.strip()]:
        log(f"=== {sc}")
        adb("logcat -c; logcat -b crash -c")
        try:
            globals()["sc_" + sc.lower()]()
        except Exception:
            import traceback
            check(sc, "the scenario ran to its end", False, traceback.format_exc()[-500:], "SETUP")
        c = [l for l in adb("logcat -d -b crash 2>/dev/null", 30).splitlines() if f"Process: {PKG}" in l or f">>> {PKG}" in l]
        check(sc, "Athena did not crash", not c, c[:3] and adb("logcat -d -b crash | grep -vE '^-' | head -12"))
        adb_log(sc)
    json.dump(PORTS, open(os.path.join(OUT, "ports.json"), "w"), indent=0)
    save("done")
    return 0


sys.exit(main())

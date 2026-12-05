#!/usr/bin/env python3
"""netexp: per-network app blocking with shell-uid (Shizuku-level) mechanisms, measured on one google_apis emulator.

usage: netexp.py --probe-dir DIR --exps base,metered,cut,switch,bind,other --out DIR
       netexp.py --merge DIR   (markdown summary of every result.json under DIR)

No Athena. Every rule is set as the adb shell uid (2000): `cmd ...` verbs and binder calls through scripts/NetExp.java
on app_process (what a Shizuku user service can do). Root is used only to *observe*: traffic is sent from each probe
app's uid with `su <uid>,<uid>,3003 nxprobe ...`, iptables is read, and the soft reboot is triggered with setprop.
The emulator has Wi-Fi (wlan0, virtual) and cellular (eth0) up at the same time (mobile_data_always_on=1); a probe can
use the default network ("def") or bind to one network ("wifi"/"cell", netd fwmarkd SELECT_NETWORK = Network.bindSocket).
Probe apps (INTERNET only, no code): pa control, pw/pc/pb rule targets, pf has a launcher activity (android.app.Activity)
so it can be brought to the foreground. Target: 203.0.113.1:8081 on the runner (TCP echo server).

Experiments
  base     image facts (cmd verbs, binder methods, networks, addresses), sanity: every probe open on def/wifi/cell and
           with Wi-Fi off, bind via fwmarkd vs SO_MARK
  metered  metered deny (chain 12 METERED_DENY_ADMIN on 15+, updateMeteredNetworkDenyList on 13/14, NMS on 11/12) on
           pf: Wi-Fi vs cellular, Wi-Fi marked metered, foreground/background, Data Saver on/off, airplane, mobile data
           toggle, soft reboot, reboot. References in every step: pb on chain 9 (OEM_DENY_3), pw with
           restrict-background-blacklist (POLICY_REJECT_METERED_BACKGROUND), pc with updateMeteredNetworkDenyList (15+)
  cut      an open TCP connection (echo every 20 ms) when chain 9 / the metered deny changes: cut, stall, how fast
  switch   Wi-Fi off/on with cellular up: default-network change seen by a shell NetworkCallback, by dumpsys, and an
           Athena-style watcher (NetExp watch) that moves pw (Wi-Fi-blocked) / pc (mobile-blocked) on chain 9;
           pw/pc send a connect every 100 ms: leaks on the wrong network and over-blocking are counted
  bind     both networks up: what an app that binds to cellular (or Wi-Fi) gets under chain 9 / metered rules
  persist  mobile_data_preferred_uids, setRequireVpnForUids, metered deny, chain 9 across soft reboot and reboot
  split    Athena's NetworkSplit (Wi-Fi-only watcher) from an Athena APK, run by scripts/SplitRun.java as shell/root:
           Wi-Fi off/on leaks and over-blocking, open connection cut, flapping hold-down, update, airplane, stop(),
           a killed copy's leftovers, chain 8 taken by someone else (chain 9 fallback), root mode
  other    mobile_data_preferred_uids (secure), setRequireVpnForUids, setOemNetworkPreference, setUidPolicy with LineageOS REJECT_WIFI/CELLULAR bits,
           metered chains via setFirewallChainEnabled
Everything is reset at the end of each experiment and of the job.
"""
import argparse, glob, json, os, re, subprocess, sys, threading, time

SERVER = "203.0.113.1"; PORT = 8081
D = "/data/local/tmp/nx"
CM = ("connectivity", "android.net.IConnectivityManager$Stub")
NP = ("netpolicy", "android.net.INetworkPolicyManager$Stub")
NMS = ("network_management", "android.os.INetworkManagementService$Stub")
PROBES = ["pa", "pw", "pc", "pb", "pf"]

ap = argparse.ArgumentParser()
ap.add_argument("--probe-dir")
ap.add_argument("--exps", default="base,metered,cut,switch,bind,other")
ap.add_argument("--out")
ap.add_argument("--merge")
A = ap.parse_args()


# ---------------------------------------------------------------- merge
def merge(d):
    rows = []
    for f in sorted(glob.glob(os.path.join(d, "**", "result.json"), recursive=True)):
        try:
            rows.append(json.load(open(f)))
        except Exception as e:
            print(f"- {f}: {e}")
    print("# netexp\n")
    for r in rows:
        print(f"## API {r.get('api')} ({r.get('device', {}).get('release')}) status {r.get('status')} run {r.get('gh_run')}\n")
        for k, v in r.get("summary", {}).items():
            print(f"- **{k}**: {v}")
        print()


if A.merge:
    merge(A.merge); sys.exit(0)

OUT = os.path.abspath(A.out)
os.makedirs(os.path.join(OUT, "raw"), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
T0 = time.time()
INFO = {"api": os.environ.get("FARM_API"), "cfg": os.environ.get("FARM_CFG"), "gh_run": os.environ.get("GITHUB_RUN_ID"),
        "exps": A.exps, "snaps": [], "summary": {}, "x": {}}
UIDS = {}
SDK = [0]


def log(msg):
    l = f"{time.time() - T0:8.1f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def save(status):
    INFO["status"] = status
    json.dump(INFO, open(os.path.join(OUT, "result.json"), "w"), indent=1, default=str)


def raw(name, text):
    open(os.path.join(OUT, "raw", name), "w").write(text + "\n")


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
    return adb(f"su 0 sh -c '{cmd}'", to)


def helper(args, to=60):
    return adb(f"CLASSPATH={D}/netexp.dex app_process /system/bin NetExp {args} 2>&1", to)


def call(svc, method, *args, to=60):
    """one binder call as the shell uid; returns (ok, text)"""
    o = helper(f"call {svc[0]} '{svc[1]}' {method} " + " ".join(str(a) for a in args), to)
    line = next((l for l in o.splitlines() if l.startswith("CALL")), o[-300:])
    ok = "-> EXC" not in line and "NOMETHOD" not in line and "NOSERVICE" not in line and line.startswith("CALL")
    log(f"  call {svc[0]}.{method}({', '.join(map(str, args))}): {line[-220:]}")
    return ok, line


def call_t(line):
    m = re.search(r"t0=(\d+) t1=(\d+)", line)
    return (int(m.group(1)), int(m.group(2))) if m else (None, None)


def now_dev():
    o = adb(f"{D}/nxprobe now", 10)
    return int(o) if o.isdigit() else None


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    if m:
        return m.group(1)
    m = re.search(r"userId=(\d+)", adb(f"dumpsys package {pkg} 2>/dev/null | grep -m1 userId="))
    return m.group(1) if m else None


def cmdv(c):
    """shell verb, with 'unknown' detection"""
    o = adb(c + " 2>&1", 30)
    log(f"  $ {c}: {o[-200:]}")
    return o


def unknown(o):
    return bool(re.search(r"[Uu]nknown command|Unknown option|not found|Exception|Error", o))


# ---------------------------------------------------------------- networks
def nets():
    o = helper("nets", 30)
    r = {"raw": o, "list": []}
    for l in o.splitlines():
        m = re.match(r"NET id=(\d+) tr=(\S+) iface=(\S+) valid=(\d) notmetered=(\d) default=(\d)", l)
        if m:
            n = {"id": m.group(1), "tr": m.group(2), "iface": m.group(3), "valid": m.group(4) == "1",
                 "notmetered": m.group(5) == "1", "default": m.group(6) == "1"}
            r["list"].append(n)
            r.setdefault(n["tr"], n)
            if n["default"]:
                r["def"] = n["tr"]
    r.setdefault("def", "none")
    return r


def addrs():
    m = {}
    for l in adb("ip -4 -o addr show 2>/dev/null").splitlines():
        x = re.search(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)", l)
        if x:
            m[x.group(2)] = x.group(1)
    return m


def netsum(n):
    return " ".join(f"{x['tr']}:{x['id']}/{x['iface']}{'*' if x['default'] else ''}{'' if x['valid'] else '(nv)'}"
                    f"{'' if x['notmetered'] else '(metered)'}" for x in n["list"])


def wait_nets(wifi=True, cell=True, budget=90, want_def=None):
    want_def = want_def or ("wifi" if wifi else "cell")
    t0 = time.time(); n = {}
    while time.time() - t0 < budget:
        n = nets()
        okw = ("wifi" in n) if wifi else "wifi" not in n
        okc = ("cell" in n) if cell else "cell" not in n
        if okw and okc and n["def"] == want_def:
            log(f"  nets ok after {time.time() - t0:.0f} s: {netsum(n)}")
            return n
        time.sleep(2)
    log(f"  nets NOT settled after {budget} s (wifi={wifi} cell={cell} def={want_def}): {netsum(n) if n else '?'}")
    return n


def set_wifi(on, budget=90):
    o = adb(f"{D}/nxprobe now; svc wifi {'enable' if on else 'disable'}; {D}/nxprobe now")
    return wait_nets(wifi=on, cell=True, budget=budget), o


# ---------------------------------------------------------------- probes
def su_of(pk):
    u = UIDS[pk]
    return f"su {u},{u},3003"


def probes(spec, n=None, ms=1500):
    """spec: [(pk, via)], via def|wifi|cell. All in parallel. -> {"pk:via": "OPEN@wlan0" | "BLOCKED(...)" | ...}"""
    n = n or nets()
    am = addrs()
    parts = []
    res = {}
    for pk, via in spec:
        key = f"{pk}:{via}"
        if via == "def":
            net = ""
        elif via in n:
            net = n[via]["id"]
        else:
            res[key] = "NONET"; continue
        if net:  # bound: the app uid's own socket marked for that network (mconn; fwmarkd says EACCES on background cellular)
            parts.append(f"(su 0 {D}/nxprobe mconn {UIDS[pk]} {net} {SERVER} {PORT} {ms} 2>&1 | sed 's/^/{key} /') &")
        else:
            parts.append(f"({su_of(pk)} {D}/nxprobe conn {SERVER} {PORT} {ms} 2>&1 | sed 's/^/{key} /') &")
    o = adb(" ".join(parts) + " wait", 60) if parts else ""
    for l in o.splitlines():
        key, _, rest = l.strip().partition(" ")
        m = re.search(r"(?:sel|mark)=(-?\d+): (\w+) in \d+ ms laddr=(\S+) err=(.*) uid=(\d+)", rest)
        if not m:
            res.setdefault(key, "ERR " + rest[:80]); continue
        sel, r, la, err, uid = m.groups()
        s = r + ("@" + am.get(la, la) if r == "OPEN" else "")
        if r != "OPEN" and err != "-":
            s += f"({err[:22]})"
        if sel != "0":
            s += f" sel={sel}"
        res[key] = s
    for pk, via in spec:
        res.setdefault(f"{pk}:{via}", "NO OUTPUT")
    return res


def uidlines(tc, uid):
    m = [x for x in re.findall(rf"^\s*{uid}\b[^\n]*", tc, re.M) if "MATCH" in x]
    return " | ".join(x.strip()[:120] for x in m) or "-"


def readback(tag):
    tc = adb("dumpsys connectivity trafficcontroller 2>&1", 60)
    raw(f"tc-{len(INFO['snaps']):02d}-{tag}.txt", tc)
    om = re.search(r"ownerMatch configuration:[^\n]*", tc)
    rb = {"ownerMatch": om.group(0)[22:].strip() if om else "-"}
    for pk in PROBES:
        rb[pk] = uidlines(tc, UIDS[pk])
    np = adb("dumpsys netpolicy 2>&1", 60)
    raw(f"np-{len(INFO['snaps']):02d}-{tag}.txt", np)
    m = re.search(r"Restrict background: (\w+)", np)
    rb["datasaver"] = m.group(1) if m else "?"
    for pk in PROBES:
        pol = re.search(rf"UID={UIDS[pk]}\s+policy=([^\n]+)", np)
        rb[pk + "_policy"] = pol.group(1).strip()[:60] if pol else "-"
    if SDK[0] >= 34:  # getUidFirewallRule exists from the 14 module: chains 9, 11 (METERED_DENY_USER), 12 (METERED_DENY_ADMIN)
        g = helper("getrules 9,11,12 " + " ".join(UIDS[p] for p in PROBES), 30)
        rv = {(m.group(1), m.group(2)): m.group(3) for m in re.finditer(r"^R (\d+) (\d+) (\S+)", g, re.M)}
        for pk in PROBES:
            rb[pk + "_get"] = "/".join(f"{c}:{rv.get((c, UIDS[pk]), '?')[:12]}" for c in ("9", "11", "12"))
    if SDK[0] < 35:
        ipt = root("iptables -S 2>/dev/null | grep -E \"^-A (bw_penalty_box|bw_happy_box|bw_costly_[a-z0-9_]+) \"")
        raw(f"ipt-{len(INFO['snaps']):02d}-{tag}.txt", ipt)
        rb["costly"] = sorted(set(re.findall(r"^-A bw_costly_(\w+) ", ipt, re.M)) - {"shared"})
        rb["penalty"] = [l[:120] for l in ipt.splitlines() if l.startswith("-A bw_penalty_box")][:6]
    else:
        ipt = root("iptables -S 2>/dev/null | grep -E \"^-A bw_costly_[a-z0-9_]+ \"")
        rb["costly"] = sorted(set(re.findall(r"^-A bw_costly_(\w+) ", ipt, re.M)) - {"shared"})
    return rb


def snap(tag, spec=None, note=""):
    n = nets()
    spec = spec or [(p, v) for p in PROBES for v in ("def", "wifi", "cell")]
    pr = probes(spec, n)
    rb = readback(tag)
    s = {"tag": tag, "t": round(time.time() - T0, 1), "nets": netsum(n), "def": n["def"], "probes": pr, "rb": rb, "note": note}
    INFO["snaps"].append(s)
    log(f"SNAP {tag}: def={n['def']} nets[{s['nets']}]")
    for pk in PROBES:
        ks = [k for k in pr if k.startswith(pk + ":")]
        if ks:
            log(f"   {pk}({UIDS[pk]}): " + "  ".join(f"{k.split(':')[1]}={pr[k]}" for k in ks) + f"   rb: {rb.get(pk)} pol={rb.get(pk + '_policy')}"
                  + (f" get={rb[pk + '_get']}" if pk + "_get" in rb else ""))
    log(f"   ownerMatch={rb['ownerMatch']} datasaver={rb['datasaver']} costly={rb.get('costly')}")
    save("running")
    return s


# ---------------------------------------------------------------- rule helpers
def chain9_enable(on):
    return call(CM, "setFirewallChainEnabled", "i:9", f"z:{'true' if on else 'false'}")


def chain9_rule(pk, r):
    return call(CM, "setUidFirewallRule", "i:9", f"i:{UIDS[pk]}", f"i:{r}")


def metered_methods():
    """(label, set(pk, on)) candidates in preference order for this release"""
    ms = []
    if SDK[0] >= 35:
        ms.append(("chain12 setUidFirewallRule(METERED_DENY_ADMIN)",
                   lambda pk, on: call(CM, "setUidFirewallRule", "i:12", f"i:{UIDS[pk]}", f"i:{2 if on else 0}")))
    if SDK[0] >= 33:
        ms.append(("updateMeteredNetworkDenyList",
                   lambda pk, on: call(CM, "updateMeteredNetworkDenyList", f"i:{UIDS[pk]}", f"z:{'true' if on else 'false'}")))
    ms.append(("NMS setUidOnMeteredNetworkDenylist",
               lambda pk, on: call(NMS, "setUidOnMeteredNetworkDenylist", f"i:{UIDS[pk]}", f"z:{'true' if on else 'false'}")))
    ms.append(("NMS setUidMeteredNetworkBlacklist",
               lambda pk, on: call(NMS, "setUidMeteredNetworkBlacklist", f"i:{UIDS[pk]}", f"z:{'true' if on else 'false'}")))
    return ms


METERED = [None]  # (label, fn) that worked


def metered_set(pk, on):
    if METERED[0]:
        return METERED[0][1](pk, on)
    tried = []
    for label, fn in metered_methods():
        ok, line = fn(pk, on)
        tried.append(f"{label}: {line[-140:]}")
        if ok:
            METERED[0] = (label, fn)
            INFO["x"]["metered_method"] = label
            INFO["x"].setdefault("metered_tries", []).extend(tried)
            return True, line
    INFO["x"].setdefault("metered_tries", []).extend(tried)
    return False, tried


def wifi_ssid():
    o = adb("cmd netpolicy list wifi-networks 2>&1", 20)
    m = re.search(r"^\"?([^;\"\n]+)\"?;", o, re.M)
    return (m.group(1) if m else "AndroidWifi"), o


def boot_wait(budget=240):
    t0 = time.time()
    adbx(["wait-for-device"], budget)
    while time.time() - t0 < budget:
        if adb("getprop sys.boot_completed", 10) == "1" and "package:" in adb("pm path android 2>/dev/null", 20):
            break
        time.sleep(3)
    time.sleep(10)
    for c in ("input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", "svc power stayon true"):
        adb(c)
    return round(time.time() - t0)


# ---------------------------------------------------------------- experiments
def setup():
    log(f"START {sys.argv}")
    adbx(["wait-for-device"], 120)
    INFO["device"] = {k: adb(f"getprop {p}") for k, p in (("release", "ro.build.version.release"), ("sdk", "ro.build.version.sdk"),
                                                           ("fingerprint", "ro.build.fingerprint"), ("type", "ro.build.type"))}
    SDK[0] = int(INFO["device"]["sdk"] or 0)
    for c in ("settings put system screen_off_timeout 2147483647", "svc power stayon true", "locksettings set-disabled true",
              "input keyevent KEYCODE_WAKEUP", "wm dismiss-keyguard", f"mkdir -p {D} && chmod 777 {D}"):
        adb(c)
    here = os.path.dirname(os.path.abspath(__file__))
    for f, mode in (("nxprobe", "755"), ("netexp.dex", "644")):
        log(f"push {f}: {adbx(['push', os.path.join(here, f), f'{D}/{f}'], 60)[-80:]}")
        adb(f"chmod {mode} {D}/{f}")
    for src, f in ((os.path.join(here, "split.dex"), "split.dex"), (os.path.join(A.probe_dir, "athena.apk"), "athena.apk")):
        if os.path.exists(src):  # split experiment: Athena's NetworkSplit driven by scripts/SplitRun.java
            log(f"push {f}: {adbx(['push', src, f'{D}/{f}'], 120)[-80:]}")
            adb(f"chmod 644 {D}/{f}")
    for pk in PROBES:
        log(f"install {pk}: {adbx(['install', '-r', os.path.join(A.probe_dir, f'{pk}.apk')], 120)[-60:]}")
        UIDS[pk] = pkg_uid(f"org.athenafarm.{pk}")
        adb(f"dumpsys deviceidle whitelist +org.athenafarm.{pk}")
    INFO["uids"] = dict(UIDS)
    INFO["mobile_data_always_on_before"] = adb("settings get global mobile_data_always_on")
    adb("settings put global mobile_data_always_on 1")
    adb("svc data enable; svc wifi enable")
    log(f"device {INFO['device']} uids {UIDS}")


def x_base():
    X = INFO["x"].setdefault("base", {})
    X["cmd_connectivity"] = [l.strip() for l in adb("cmd connectivity help 2>&1", 30).splitlines() if l.strip()][:80]
    X["cmd_netpolicy"] = [l.strip() for l in adb("cmd netpolicy help 2>&1", 30).splitlines() if l.strip()][:60]
    X["cmd_wifi_metered"] = [l.strip() for l in adb("cmd wifi help 2>&1", 30).splitlines() if re.search("meter", l, re.I)][:10]
    for name, svc, rx in (("cm", CM, "(?i).*(firewall|metered|oem|prefer|uid|restrict|block|chain).*"),
                          ("np", NP, "(?i).*(uid|metered|restrict|policy).*"),
                          ("nms", NMS, "(?i).*(uid|firewall|metered|blacklist|denylist|allowlist|whitelist).*")):
        X["methods_" + name] = helper(f"methods {svc[0]} '{svc[1]}' '{rx}'", 30)[-3000:]
    X["su_groups"] = adb(f"{su_of('pa')} id")
    X["addrs"] = addrs()
    X["always_on"] = adb("settings get global mobile_data_always_on")
    n = wait_nets(True, True, 120)
    X["nets"] = n.get("raw", "")[-1500:]
    X["ssid"] = wifi_ssid()
    tc = adb("dumpsys connectivity trafficcontroller 2>&1", 60)
    raw("base-trafficcontroller.txt", tc)
    om = re.search(r"ownerMatch configuration:[^\n]*", tc)
    X["oem_chains"] = {"ownerMatch": om.group(0) if om else "-",
                       **{c: len(re.findall(rf"^\s*\d+ [^\n]*{c}_MATCH", tc, re.M)) for c in ("OEM_DENY_1", "OEM_DENY_2", "OEM_DENY_3")}}
    log(f"BASE OEM chains in use (uids per chain): {X['oem_chains']}")
    log(f"BASE verbs: {[l for l in X['cmd_connectivity'] if re.search('chain|networking|airplane|oem|prefer', l)]}")
    log(f"BASE methods cm: {X['methods_cm'][:600]}")
    log(f"BASE su: {X['su_groups']} addrs {X['addrs']} ssid {X['ssid'][0]}")
    s = snap("base-both-up")
    X["fwmarkd"] = {via: adb(f"{su_of('pa')} {D}/nxprobe conn {SERVER} {PORT} 1500 {n[via]['id']}") for via in ("wifi", "cell") if via in n}
    X["fwmarkd_ok"] = all("sel=0:" in v for v in X["fwmarkd"].values())
    log(f"BASE fwmarkd SELECT_NETWORK as pa: {X['fwmarkd']}")
    if "cell" in n and "wifi" in n:
        mc = {}
        for via in ("wifi", "cell"):
            mc[via] = adb(f"su 0 {D}/nxprobe mconn {UIDS['pa']} {n[via]['id']} {SERVER} {PORT} 1500")
        X["mconn"] = mc
        log(f"BASE mconn (SO_MARK as pa): {mc}")
    set_wifi(False)
    snap("base-wifi-off", [(p, "def") for p in PROBES] + [("pa", "cell"), ("pa", "wifi")])
    set_wifi(True)
    snap("base-wifi-back", [(p, "def") for p in PROBES])
    ok = all(v.startswith("OPEN") for k, v in s["probes"].items())
    INFO["summary"]["oem_chains"] = str(X["oem_chains"])
    INFO["summary"]["base"] = (f"sanity {'OK' if ok else 'NOT OK'}: all probes open on def/wifi/cell with no rules; "
                               f"nets {s['nets']}; fwmarkd bind {'ok' if X['fwmarkd_ok'] else 'FAILED'}")


def foreground(on):
    if on:
        o = adb("am start -W -n org.athenafarm.pf/android.app.Activity 2>&1", 30)
        time.sleep(3)
    else:
        o = adb("input keyevent KEYCODE_HOME"); time.sleep(5)
    st = adb(f"cmd activity get-uid-state {UIDS['pf']} 2>&1 || am get-uid-state {UIDS['pf']} 2>&1", 20)
    log(f"  pf foreground={on}: {o[-120:]} | uid state: {st[-80:]}")
    return st


def mstate(s, via):
    return s["probes"].get(f"pf:{via}", "?")


def x_metered():
    X = INFO["x"].setdefault("metered", {"steps": []})
    wait_nets(True, True)
    # references: pb on chain 9, pw restrict-background-blacklist, pc updateMeteredNetworkDenyList (15+)
    chain9_rule("pb", 2); chain9_enable(True)
    X["rbb"] = cmdv(f"cmd netpolicy add restrict-background-blacklist {UIDS['pw']}")
    ok, tried = metered_set("pf", True)
    X["method"] = METERED[0][0] if METERED[0] else None
    X["tries"] = tried
    if SDK[0] >= 35:
        X["pc_updmdl"] = call(CM, "updateMeteredNetworkDenyList", f"i:{UIDS['pc']}", "z:true")[1]
    if not METERED[0]:
        INFO["summary"]["metered"] = f"no metered deny method works as shell: {tried}"
        snap("m-nomethod")
    steps = X["steps"]

    def step(tag, note=""):
        s = snap("m-" + tag, note=note)
        steps.append({"tag": tag, "def": s["def"], **{k: v for k, v in s["probes"].items()}, "rb_pf": s["rb"]["pf"],
                      "rb_pc": s["rb"]["pc"], "rb_pb": s["rb"]["pb"], "get_pf": s["rb"].get("pf_get"), "get_pw": s["rb"].get("pw_get"), "pw_policy": s["rb"]["pw_policy"],
                      "ownerMatch": s["rb"]["ownerMatch"], "costly": s["rb"].get("costly"), "datasaver": s["rb"]["datasaver"]})
        return s

    step("set", "both up, Wi-Fi default")
    set_wifi(False); step("wifi-off", "cellular default"); set_wifi(True)
    ssid, lst = wifi_ssid()
    X["wifi_networks_before"] = lst
    o = cmdv(f"cmd netpolicy set metered-network {ssid} true")
    time.sleep(5)
    n = nets()
    if "wifi" in n and n["wifi"]["notmetered"]:
        o2 = cmdv(f"cmd netpolicy set metered-network '\"{ssid}\"' true"); time.sleep(5); o += " || " + o2
    X["wifi_metered_cmd"] = o
    X["wifi_networks_metered"] = adb("cmd netpolicy list wifi-networks 2>&1")
    wait_nets(True, True, 60)
    step("wifi-metered", "Wi-Fi marked metered (cmd netpolicy set metered-network)")
    cmdv(f"cmd netpolicy set metered-network {ssid} undefined")
    cmdv(f"cmd netpolicy set metered-network '\"{ssid}\"' undefined")
    time.sleep(5); wait_nets(True, True, 60)
    step("wifi-unmetered", "metered override removed")
    X["fg_state"] = foreground(True)
    step("pf-foreground", "pf activity on top")
    X["bg_state"] = foreground(False)
    step("pf-background", "HOME, 5 s")
    cmdv("cmd netpolicy set restrict-background true"); time.sleep(3)
    step("datasaver-on")
    foreground(True); step("datasaver-on-pf-fg"); foreground(False)
    cmdv("cmd netpolicy set restrict-background false"); time.sleep(3)
    step("datasaver-off")
    o = cmdv("cmd connectivity airplane-mode enable")
    time.sleep(6)
    X["airplane_nets"] = netsum(nets())
    cmdv("cmd connectivity airplane-mode disable")
    adb("svc wifi enable"); wait_nets(True, True, 120)
    step("after-airplane", f"airplane on 6 s then off ({o[-60:]})")
    adb("svc data disable"); time.sleep(6); X["dataoff_nets"] = netsum(nets())
    adb("svc data enable"); wait_nets(True, True, 120)
    step("after-data-toggle", "svc data disable 6 s, enable")
    adb("svc wifi disable"); time.sleep(4); adb("svc wifi enable"); wait_nets(True, True, 120)
    step("after-wifi-toggle")
    # soft reboot (system_server restart)
    ss0 = adb("pidof system_server")
    log(f"SOFTREBOOT: {root('setprop ctl.restart zygote')}")
    time.sleep(5)
    X["softreboot_s"] = boot_wait()
    X["softreboot_ss"] = [ss0, adb("pidof system_server")]
    wait_nets(True, True, 120)
    s = step("after-softreboot")
    if "OPEN" in mstate(s, "cell") or s["rb"]["pf"] == "-":
        log("  metered rule lost at soft reboot: re-applied for the reboot step")
        metered_set("pf", True); chain9_rule("pb", 2); chain9_enable(True)
        if SDK[0] >= 35:
            call(CM, "updateMeteredNetworkDenyList", f"i:{UIDS['pc']}", "z:true")
        step("reapplied")
    log(f"REBOOT: {adbx(['reboot'], 60)}")
    time.sleep(10)
    X["reboot_s"] = boot_wait(300)
    adb(f"mkdir -p {D}")
    wait_nets(True, True, 150)
    step("after-reboot")
    # cleanup
    metered_set("pf", False)
    if SDK[0] >= 35:
        call(CM, "updateMeteredNetworkDenyList", f"i:{UIDS['pc']}", "z:false")
    chain9_rule("pb", 0); chain9_enable(False)
    cmdv(f"cmd netpolicy remove restrict-background-blacklist {UIDS['pw']}")
    step("cleanup")
    keys = ["pf:wifi", "pf:cell", "pf:def", "pb:def", "pb:cell", "pw:cell", "pc:cell", "pa:cell"]
    tbl = []
    for st in steps:
        tbl.append(f"{st['tag']}[def={st['def']}] " + " ".join(f"{k}={st.get(k, '?').split('(')[0].split(' ')[0]}" for k in keys))
    INFO["summary"]["metered"] = f"method {X['method']}; " + " ;; ".join(tbl)


def parse_hold(o, after=0):
    """events of nxprobe hold; stall/resume/err/eof only from `after` (the rule call) on"""
    ev = {"lines": o.splitlines()[-12:]}
    for l in o.splitlines():
        m = re.match(r"H (\d+) (\w+)(.*)", l.strip())
        if not m:
            continue
        t, e, rest = int(m.group(1)), m.group(2), m.group(3)
        if e in ("stall", "resume", "err", "eof") and t < after:
            ev["pre_call_" + e] = ev.get("pre_call_" + e, 0) + 1
            continue
        if e == "connected":
            ev["connected"] = t; ev["laddr"] = rest.strip()
        elif e in ("stall", "err", "eof", "noconnect") and e not in ev:
            ev[e] = t
            lo = re.search(r"last_ok=(\d+)", rest)
            if lo:
                ev[e + "_last_ok"] = int(lo.group(1))
            ev[e + "_why"] = rest.strip()[:60]
        elif e == "resume":
            ev.setdefault("resume", t)
        elif e == "end":
            lo = re.search(r"last_ok=(\d+) sent=(\d+) recv=(\d+)", rest)
            if lo:
                ev["end_last_ok"], ev["sent"], ev["recv"] = int(lo.group(1)), int(lo.group(2)), int(lo.group(3))
            ev["end"] = t
    return ev


def hold_case(name, pk, before, action, after, net="", dur=9000, lead=3.0):
    """before(); hold a connection from pk; at +lead s action() -> CALL line (t0/t1); after()"""
    before()
    out = {}

    def run():
        out["o"] = adb(f"{su_of(pk)} {D}/nxprobe hold {SERVER} {PORT} {dur} {net} 2>&1", dur / 1000 + 30)
    th = threading.Thread(target=run); th.start()
    time.sleep(lead)
    line = action()
    th.join()
    after()
    t0, t1 = call_t(line or "")
    ev = parse_hold(out.get("o", ""), (t0 or 0) - 30)
    r = {"case": name, "action": (line or "")[-160:], "t0": t0, "t1": t1, **{k: v for k, v in ev.items() if k != "lines"}}
    if t1 and ev.get("connected"):
        lo = ev.get("stall_last_ok") or ev.get("err_last_ok") or ev.get("eof_last_ok")
        if "err" in ev:
            r["verdict"] = f"CUT ({ev['err_why']}) {ev['err'] - t1} ms after the call returned"
        elif "eof" in ev:
            r["verdict"] = f"EOF {ev['eof'] - t1} ms after the call"
        elif "stall" in ev and not ev.get("resume"):
            r["verdict"] = f"STALL (no error, hangs): last echo {lo - t1:+d} ms vs call return"
        elif "stall" in ev:
            r["verdict"] = f"STALL then resume at {ev['resume'] - t1:+d} ms"
        else:
            r["verdict"] = "NOT AFFECTED (echo kept flowing)"
        r["call_ms"] = t1 - t0
    else:
        r["verdict"] = f"no measurement: {ev.get('lines')}"
    log(f"CUT {name}: {r['verdict']} | {ev.get('lines')[-3:]}")
    INFO["x"].setdefault("cut", []).append(r)
    save("running")
    return r


def x_cut():
    wait_nets(True, True)
    nop = lambda: None
    res = []
    if SDK[0] >= 33:
        for rep in (1, 2):
            res.append(hold_case(f"c9-deny-on-enabled-chain#{rep}", "pb", lambda: chain9_enable(True),
                                 lambda: chain9_rule("pb", 2)[1], lambda: (chain9_rule("pb", 0), chain9_enable(False))))
            res.append(hold_case(f"c9-enable-chain-with-deny#{rep}", "pb", lambda: chain9_rule("pb", 2),
                                 lambda: chain9_enable(True)[1], lambda: (chain9_rule("pb", 0), chain9_enable(False))))
        # chain on + deny already applied while the connection is stalled: does a chain off/on (re-enable) cut it?
        def reenable():
            chain9_enable(True); time.sleep(0.2); chain9_rule("pb", 2); time.sleep(1.5)
            chain9_enable(False)
            return chain9_enable(True)[1]
        res.append(hold_case("c9-deny-then-reenable-chain", "pb", nop, reenable,
                             lambda: (chain9_rule("pb", 0), chain9_enable(False)), lead=2.0, dur=10000))
        if "set-package-networking-enabled" in adb("cmd connectivity help 2>&1", 30):
            def cmd_deny():
                o = adb(f"{D}/nxprobe now; cmd connectivity set-package-networking-enabled false org.athenafarm.pb 2>&1; {D}/nxprobe now")
                ts = re.findall(r"^\d{13}$", o, re.M)
                return f"CALL cmd t0={ts[0]} t1={ts[-1]} -> {o[-80:]}" if len(ts) >= 2 else o
            res.append(hold_case("c9-cmd-set-package-networking-enabled-false", "pb",
                                 lambda: adb("cmd connectivity set-chain3-enabled true"), cmd_deny,
                                 lambda: adb("cmd connectivity set-package-networking-enabled true org.athenafarm.pb; "
                                             "cmd connectivity set-chain3-enabled false")))
    # metered deny on a connection over cellular
    set_wifi(False)
    for rep in (1, 2):
        def act():
            ok, line = metered_set("pf", True)
            return line if isinstance(line, str) else str(line)
        res.append(hold_case(f"metered-deny-on-cellular#{rep}", "pf", nop, act, lambda: metered_set("pf", False)))
    set_wifi(True)
    INFO["summary"]["cut"] = " ;; ".join(f"{r['case']}: {r['verdict']}" for r in res)


def parse_loop(o):
    out = []
    for l in o.splitlines():
        m = re.match(r"L (\d+) (OPEN|BLOCKED|SENT) (\S+) (.*)", l.strip())
        if m:
            out.append((int(m.group(1)), m.group(2), m.group(3), m.group(4)))
    return out


def x_switch():
    X = INFO["x"].setdefault("switch", {})
    wait_nets(True, True)
    am = addrs()
    X["addrs"] = am
    X["fwmarkd_cell_later"] = adb(f"{su_of('pa')} {D}/nxprobe conn {SERVER} {PORT} 1500 {nets().get('cell', {}).get('id', 0)}")
    log(f"SWITCH fwmarkd select of cellular as pa now: {X['fwmarkd_cell_later']}")
    # can the shell register a NetworkCallback?
    t = helper("watch cb 4 w=- c=- norule", 30)
    X["cb_test"] = t[-600:]
    cb_ok = "REGISTERED cb" in t and "CAPS" in t
    mode = "cb" if cb_ok else "poll"
    X["shell_networkcallback"] = cb_ok
    log(f"SWITCH shell NetworkCallback works: {cb_ok} ({t[-200:]})")
    rules = SDK[0] >= 33
    runs = []
    for m in (["cb", "early", "poll"] if mode == "cb" else ["poll"]):
        dur = 115
        out = {}
        args = f"watch {m} {dur} w={UIDS['pw']} c={UIDS['pc']}" + ("" if rules else " norule")

        def wrun():
            out["w"] = helper(args, dur + 40)

        def lrun(pk):
            out[pk] = adb(f"{su_of(pk)} {D}/nxprobe loop {SERVER} {PORT} 25 {(dur - 3) * 1000} 2>&1", dur + 40)

        polls = []
        stop = [False]

        def drun():
            while not stop[0]:
                o = adb(f"{D}/nxprobe now; dumpsys connectivity 2>/dev/null | grep -m1 'Active default network'", 20)
                ts = re.findall(r"^\d{13}$", o, re.M)
                d = re.search(r"Active default network: *(\S+)", o)
                if ts:
                    polls.append((int(ts[0]), d.group(1) if d else "?"))
                time.sleep(0.25)
        ths = [threading.Thread(target=wrun), threading.Thread(target=lrun, args=("pw",)),
               threading.Thread(target=lrun, args=("pc",)), threading.Thread(target=drun)]
        for th in ths:
            th.start()
        time.sleep(10)
        trans = []
        for k in range(2):
            o = adb(f"{D}/nxprobe now; svc wifi disable; {D}/nxprobe now")
            ts = [int(x) for x in re.findall(r"^\d{13}$", o, re.M)]
            trans.append(("wifi-off", ts[0] if ts else None))
            time.sleep(18)
            o = adb(f"{D}/nxprobe now; svc wifi enable; {D}/nxprobe now")
            ts = [int(x) for x in re.findall(r"^\d{13}$", o, re.M)]
            trans.append(("wifi-on", ts[0] if ts else None))
            time.sleep(32)
        for th in ths[:3]:
            th.join()
        stop[0] = True; ths[3].join()
        raw(f"switch-{m}-watch.txt", out.get("w", ""))
        raw(f"switch-{m}-pw.txt", out.get("pw", ""))
        raw(f"switch-{m}-pc.txt", out.get("pc", ""))
        raw(f"switch-{m}-dumpsys.txt", "\n".join(f"{a} {b}" for a, b in polls))
        am = {**am, **addrs()}
        wifi_ips = {ip for ip, i in am.items() if i.startswith("wlan")}
        cell_ips = {ip for ip, i in am.items() if not i.startswith("wlan") and i != "lo"}
        W = [(int(x.group(1)), x.group(2)) for x in re.finditer(r"^W (\d+) (.*)$", out.get("w", ""), re.M)]
        L = {pk: parse_loop(out.get(pk, "")) for pk in ("pw", "pc")}
        res = []
        for i, (kind, tc) in enumerate(trans):
            if not tc:
                continue
            tn = trans[i + 1][1] if i + 1 < len(trans) and trans[i + 1][1] else tc + 60000
            want = "cell" if kind == "wifi-off" else "wifi"
            ev = [(t, e) for t, e in W if tc <= t < tn]
            first = lambda pred: next((t for t, e in ev if pred(e)), None)
            tcb = first(lambda e: (e.startswith("CAPS") or e.startswith("POLLCHG")) and f"tr={want}" in e)
            tap = first(lambda e: e.startswith("APPLY") and (" w=1" in e if kind == "wifi-on" else " c=1" in e))
            tw_av = first(lambda e: e.startswith("WIFIAVAIL")); tw_va = first(lambda e: e.startswith("WIFIVALID"))
            tw_lo = first(lambda e: e.startswith("WIFILOST"))
            before = [b for a, b in polls if a < tc][-1:] or ["?"]
            tds = next((a for a, b in polls if a >= tc and b != before[0]), None)
            d = lambda t: t - tc if t else None
            r = {"kind": kind, "cmd": tc, "wifi_avail_ms": d(tw_av), "wifi_valid_ms": d(tw_va), "wifi_lost_ms": d(tw_lo),
                 "callback_ms": d(tcb), "applied_ms": d(tap), "dumpsys_ms": d(tds)}
            # leaks: pw open over Wi-Fi, pc open over cellular, from the switch until the next one
            for pk, bad_ips in (("pw", wifi_ips), ("pc", cell_ips)):
                xs = [x for x in L[pk] if tc <= x[0] < tn]
                leak = [x for x in xs if x[1] == "OPEN" and x[2] in bad_ips]
                ok = [x for x in xs if x[1] == "OPEN" and x[2] not in bad_ips]
                blk = [x for x in xs if x[1] != "OPEN"]
                r[pk] = {"attempts": len(xs), "leak_n": len(leak), "leak_first_ms": leak[0][0] - tc if leak else None,
                         "leak_last_ms": leak[-1][0] - tc if leak else None, "open_ok_n": len(ok), "blocked_n": len(blk),
                         "first_ok_ms": ok[0][0] - tc if ok else None,
                         "leak_before_default_cb_n": len([x for x in leak if tcb and x[0] < tcb]),
                         "blocked_span_ms": (blk[0][0] - tc, blk[-1][0] - tc) if blk else None}
            res.append(r)
            log(f"SWITCH {m} {kind}: wifi avail {r['wifi_avail_ms']} valid {r['wifi_valid_ms']} lost {r['wifi_lost_ms']}; cb {r['callback_ms']} ms, applied {r['applied_ms']} ms, dumpsys {r['dumpsys_ms']} ms; "
                f"pw {r['pw']}; pc {r['pc']}")
        runs.append({"mode": m, "rules": rules, "transitions": res, "watch_tail": out.get("w", "")[-1200:]})
        X["runs"] = runs
        save("running")
        wait_nets(True, True)
    s = []
    for rn in runs:
        for r in rn["transitions"]:
            s.append(f"{rn['mode']} {r['kind']}: wifi avail/valid/lost {r['wifi_avail_ms']}/{r['wifi_valid_ms']}/{r['wifi_lost_ms']}, "
                     f"default cb {r['callback_ms']} / rule {r['applied_ms']} / dumpsys {r['dumpsys_ms']} ms, "
                     f"leak pw(Wi-Fi) {r['pw']['leak_n']} [{r['pw']['leak_first_ms']}..{r['pw']['leak_last_ms']}] "
                     f"pc(cell) {r['pc']['leak_n']} [{r['pc']['leak_first_ms']}..{r['pc']['leak_last_ms']}]")
    INFO["summary"]["switch"] = f"shell NetworkCallback {'works' if cb_ok else 'FAILS'}; rules {'chain 9' if rules else 'none (pre-13)'}; " + " ;; ".join(s)


def x_bind():
    wait_nets(True, True)
    sp = [(p, v) for p in ("pa", "pw", "pc") for v in ("def", "wifi", "cell")]
    out = []
    if SDK[0] >= 33:
        chain9_enable(True); chain9_rule("pw", 2)
        s = snap("bind-c9-wifiblocked-state", sp, "Wi-Fi default; pw on chain 9 (dynamic 'block Wi-Fi' state), pc not denied ('block mobile' while on Wi-Fi)")
        out.append(f"chain9 pw denied: pw def={s['probes']['pw:def']} wifi={s['probes']['pw:wifi']} cell={s['probes']['pw:cell']}; "
                   f"pc (mobile-blocked app, not on chain while Wi-Fi) cell={s['probes']['pc:cell']}")
        chain9_rule("pw", 0); chain9_enable(False)
    ok, _ = metered_set("pc", True)
    if ok:
        s = snap("bind-metered-pc", sp, "pc metered deny")
        out.append(f"metered pc: def={s['probes']['pc:def']} wifi={s['probes']['pc:wifi']} cell={s['probes']['pc:cell']}")
        metered_set("pc", False)
    s = snap("bind-cleanup", sp)
    INFO["summary"]["bind"] = " ;; ".join(out) + f" ;; cleanup all open: {all(v.startswith('OPEN') for v in s['probes'].values())}"


def x_other():
    X = INFO["x"].setdefault("other", {})
    wait_nets(True, True)
    sm = []
    # mobile_data_preferred_uids (S+, SECURE namespace, ";"-separated uids; a malformed value can crash system_server,
    # so only a single well-formed uid is written and the key is always deleted afterwards)
    MDPU = "settings put --user 0 secure mobile_data_preferred_uids"
    X["mdpu_before"] = adb("settings get --user 0 secure mobile_data_preferred_uids")
    pwu = str(int(UIDS["pw"]))
    try:
        adb(f"{MDPU} {pwu}")
        time.sleep(4)
        X["mdpu_dumpsys"] = adb("dumpsys connectivity 2>/dev/null | grep -i -A3 -E 'preferred|MobileDataPreferredUids' | head -20")
        X["mdpu_route"] = adb(f"ip route get 1.1.1.1 uid {pwu}; ip route get 1.1.1.1 uid {UIDS['pa']}")
        s = snap("other-mdpu", [("pw", "def"), ("pa", "def"), ("pw", "wifi"), ("pw", "cell")], "mobile_data_preferred_uids=pw")
        sm.append(f"mobile_data_preferred_uids=pw, both up: pw def={s['probes']['pw:def']} (pa def={s['probes']['pa:def']}); "
                  f"route {X['mdpu_route'][:160]}")
        adb("svc data disable"); time.sleep(8)
        X["mdpu_route_dataoff"] = adb(f"ip route get 1.1.1.1 uid {pwu}")
        s = snap("other-mdpu-dataoff", [("pw", "def"), ("pa", "def")], "cellular off")
        sm.append(f"cellular off: pw def={s['probes']['pw:def']} route {X['mdpu_route_dataoff'][:100]}")
        adb("svc data enable"); wait_nets(True, True)
        X["mdpu_route_databack"] = adb(f"ip route get 1.1.1.1 uid {pwu}")
        s = snap("other-mdpu-databack", [("pw", "def")], "cellular back")
        sm.append(f"cellular back: pw def={s['probes']['pw:def']}")
    finally:
        adb("settings delete --user 0 secure mobile_data_preferred_uids")
        adb("svc data enable")
    X["mdpu_after"] = adb("settings get --user 0 secure mobile_data_preferred_uids")
    wait_nets(True, True)
    time.sleep(3)
    # setRequireVpnForUids (NETWORK_SETTINGS): with no VPN, the uid should lose every network
    o = helper(f"requirevpn true {UIDS['pw']}", 30)
    X["requirevpn"] = o[-200:]
    log(f"  requirevpn true pw: {o[-160:]}")
    X["requirevpn_iprule"] = adb(f"ip rule 2>/dev/null | grep -E 'uidrange {UIDS['pw']}|prohibit|unreachable' | head -8")
    s = snap("other-requirevpn", [("pw", "def"), ("pw", "wifi"), ("pw", "cell"), ("pa", "def")], "setRequireVpnForUids(true, pw)")
    sm.append(f"setRequireVpnForUids(pw): {o[-50:]} -> def={s['probes']['pw:def']} wifi={s['probes']['pw:wifi']} "
              f"cell={s['probes']['pw:cell']} pa={s['probes']['pa:def']}; ip rule: {X['requirevpn_iprule'][:200]}")
    o2 = helper(f"requirevpn false {UIDS['pw']}", 30)
    s = snap("other-requirevpn-off", [("pw", "def"), ("pw", "cell")], "undone")
    sm.append(f"undo: {o2[-30:]} -> def={s['probes']['pw:def']} cell={s['probes']['pw:cell']}")
    # setOemNetworkPreference: permission?
    X["oem_pref"] = call(CM, "setOemNetworkPreference", "o:oemprefs", "n")[1]
    sm.append(f"setOemNetworkPreference(empty prefs): {X['oem_pref'][-120:]}")
    # LineageOS-style uid policy bits on AOSP
    for bit, label in ((0x8000, "REJECT_WIFI(lineage)"), (0x10000, "REJECT_CELLULAR(lineage)")):
        ok, line = call(NP, "setUidPolicy", f"i:{UIDS['pw']}", f"i:{bit}")
        g = call(NP, "getUidPolicy", f"i:{UIDS['pw']}")[1]
        s = snap(f"other-uidpolicy-{bit:x}", [("pw", "def"), ("pw", "wifi"), ("pw", "cell")], label)
        sm.append(f"setUidPolicy(pw,{label}): {line[-60:]} get={g[-20:]} -> def={s['probes']['pw:def']} cell={s['probes']['pw:cell']}")
        call(NP, "setUidPolicy", f"i:{UIDS['pw']}", "i:0")
    # metered chains / data saver chain toggles
    for ch in (10, 11, 12):
        X[f"enable_chain{ch}"] = call(CM, "setFirewallChainEnabled", f"i:{ch}", "z:true")[1]
    sm.append("setFirewallChainEnabled(10/11/12): " + "; ".join(X[f"enable_chain{c}"][-70:] for c in (10, 11, 12)))
    for ch in (10, 11, 12):
        call(CM, "setFirewallChainEnabled", f"i:{ch}", "z:false")
    # restrict-background-blacklist on foreground pf
    cmdv(f"cmd netpolicy add restrict-background-blacklist {UIDS['pf']}")
    s1 = snap("other-rbb-bg", [("pf", "def"), ("pf", "cell")])
    foreground(True)
    s2 = snap("other-rbb-fg", [("pf", "def"), ("pf", "cell")])
    foreground(False)
    cmdv(f"cmd netpolicy remove restrict-background-blacklist {UIDS['pf']}")
    sm.append(f"restrict-background-blacklist pf: background cell={s1['probes']['pf:cell']} rb={s1['rb']['pf']} get={s1['rb'].get('pf_get')}, "
              f"foreground cell={s2['probes']['pf:cell']} rb={s2['rb']['pf']} get={s2['rb'].get('pf_get')}")
    INFO["summary"]["other"] = " ;; ".join(sm)


def x_persist():
    """mobile_data_preferred_uids (pw), setRequireVpnForUids (pc), chain 12 / metered (pf), chain 9 (pb): soft reboot, reboot"""
    X = INFO["x"].setdefault("persist", {"steps": []})
    wait_nets(True, True)
    sp = [("pw", "def"), ("pc", "def"), ("pc", "cell"), ("pf", "cell"), ("pb", "def"), ("pa", "def")]

    def apply_all():
        adb(f"settings put --user 0 secure mobile_data_preferred_uids {int(UIDS['pw'])}")
        X["requirevpn"] = helper(f"requirevpn true {UIDS['pc']}", 30)[-120:]
        if SDK[0] >= 33:
            metered_set("pf", True); chain9_rule("pb", 2); chain9_enable(True)
        time.sleep(4)

    def step(tag):
        s = snap("p-" + tag, sp)
        ipr = adb(f"ip rule 2>/dev/null | grep -c 'uidrange {UIDS['pc']}-{UIDS['pc']} prohibit'")
        mdpu = adb("settings get --user 0 secure mobile_data_preferred_uids")
        X["steps"].append({"tag": tag, **s["probes"], "pc_prohibit_rules": ipr, "mdpu": mdpu, "rb_pc": s["rb"]["pc"], "rb_pf": s["rb"]["pf"],
                           "rb_pb": s["rb"]["pb"]})
        log(f"  persist {tag}: mdpu={mdpu} pc prohibit rules={ipr}")
    try:
        apply_all(); step("set")
        log(f"SOFTREBOOT: {root('setprop ctl.restart zygote')}"); time.sleep(5); boot_wait(); wait_nets(True, True, 120)
        step("after-softreboot")
        apply_all(); step("reapplied")
        log(f"REBOOT: {adbx(['reboot'], 60)}"); time.sleep(10); boot_wait(300); adb(f"mkdir -p {D}"); wait_nets(True, True, 150)
        step("after-reboot")
    finally:
        adb("settings delete --user 0 secure mobile_data_preferred_uids")
        helper(f"requirevpn false {UIDS['pc']}", 30)
        if SDK[0] >= 33:
            metered_set("pf", False); chain9_rule("pb", 0); chain9_enable(False)
    step("cleanup")
    INFO["summary"]["persist"] = " ;; ".join(
        f"{st['tag']}: mdpu={st['mdpu']} pw:def={st['pw:def']} | requireVpn rules={st['pc_prohibit_rules']} pc:def={st['pc:def']} | "
        f"pf:cell={st['pf:cell']} | pb:def={st['pb:def']}" for st in X["steps"])


def reset():
    log("RESET")
    helper(f"requirevpn false {UIDS['pw']}", 30)
    for c in ("settings delete --user 0 secure mobile_data_preferred_uids", "cmd netpolicy set restrict-background false",
              "cmd connectivity airplane-mode disable", "svc data enable", "svc wifi enable"):
        adb(c + " 2>&1")
    ssid, _ = wifi_ssid()
    adb(f"cmd netpolicy set metered-network {ssid} undefined 2>&1")
    for pk in PROBES:
        adb(f"cmd netpolicy remove restrict-background-blacklist {UIDS[pk]} 2>&1")
        if SDK[0] >= 33:
            call(CM, "setUidFirewallRule", "i:9", f"i:{UIDS[pk]}", "i:0")
            call(CM, "updateMeteredNetworkDenyList", f"i:{UIDS[pk]}", "z:false")
        if SDK[0] >= 35:
            call(CM, "setUidFirewallRule", "i:12", f"i:{UIDS[pk]}", "i:0")
        call(NP, "setUidPolicy", f"i:{UIDS[pk]}", "i:0")
    if SDK[0] >= 33:
        chain9_enable(False)
    if INFO.get("mobile_data_always_on_before") not in (None, "null", "1"):
        adb(f"settings put global mobile_data_always_on {INFO['mobile_data_always_on_before']}")
    wait_nets(True, True, 60)
    INFO["final"] = snap("final", [(p, v) for p in PROBES for v in ("def", "cell")])["probes"]


# ---------------------------------------------------------------- split (Athena's NetworkSplit, Wi-Fi-only watcher)
SPLIT_PROP = "debug.athena.split_chain"


class Split:
    """one SplitRun process (scripts/SplitRun.java): Athena's NetworkSplit on app_process as shell (or root)"""
    n = 0

    def __init__(self, as_root=False):
        Split.n += 1
        self.name = f"split{Split.n}{'-root' if as_root else ''}"
        adb(f"rm -f {D}/split.ctl {D}/split.pid; touch {D}/split.ctl; chmod 666 {D}/split.ctl")
        c = f"CLASSPATH={D}/athena.apk:{D}/split.dex app_process /system/bin SplitRun {D}/split.ctl {D}/split.pid 2>&1"
        if as_root:
            c = f"su 0 sh -c '{c}'"
        self.p = subprocess.Popen(["adb", "shell", c], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                  stdin=subprocess.DEVNULL)
        self.lines = []
        threading.Thread(target=self._read, daemon=True).start()
        self.wait(lambda: any(" STARTED " in l or "UNCAUGHT" in l for l in self.lines), 30)
        log(f"SPLIT {self.name} started: {[l for l in self.lines if 'STARTED' in l or 'UNCAUGHT' in l][:1]}")

    def _read(self):
        for l in self.p.stdout:
            self.lines.append(l.rstrip())

    def cmd(self, s):
        adb(f"echo '{s}' >> {D}/split.ctl")
        log(f"SPLIT {self.name} <- {s}")

    def ev(self):
        out = []
        for l in list(self.lines):
            m = re.match(r"S (\d+) (\w+) ?(.*)", l)
            if m:
                out.append((int(m.group(1)), m.group(2), m.group(3)))
        return out

    def state(self):
        st = [r for t, e, r in self.ev() if e == "STATE"]
        return st[-1] if st else "?"

    def wait(self, pred, budget):
        t0 = time.time()
        while time.time() - t0 < budget:
            if pred():
                return round(time.time() - t0, 2)
            time.sleep(0.1)
        return None

    def wait_state(self, want, budget=20):
        w = self.wait(lambda: self.state() == want, budget)
        log(f"SPLIT {self.name} state {want}: {'after %s s' % w if w is not None else 'NOT reached, is ' + self.state()}")
        return w

    def rules(self, since=0):
        """[(ms, chain, uid, deny, ok)]"""
        r = []
        for t, e, rest in self.ev():
            m = re.match(r"chain=(\d+) uid=(\d+) deny=(\d) ok=(\d)", rest) if e == "RULE" else None
            if m and t >= since:
                r.append((t, int(m.group(1)), int(m.group(2)), m.group(3) == "1", m.group(4) == "1"))
        return r

    def kill(self):
        o = root(f"kill -9 $(cat {D}/split.pid)")
        time.sleep(1)
        log(f"SPLIT {self.name} killed: {o}")

    def close(self):
        if self.p.poll() is None:
            self.cmd("exit")
            try:
                self.p.wait(20)
            except subprocess.TimeoutExpired:
                self.kill()
        raw(f"{self.name}.txt", "\n".join(self.lines))


def chains(tag):
    tc = adb("dumpsys connectivity trafficcontroller 2>&1", 60)
    raw(f"split-tc-{tag}.txt", tc)
    om = re.search(r"ownerMatch configuration:[^\n]*", tc)
    om = om.group(0) if om else ""
    r = {"c8_on": "OEM_DENY_2_MATCH" in om, "c9_on": "OEM_DENY_3_MATCH" in om,
         "c8_uids": sorted(set(re.findall(r"^\s*(\d+)\s[^\n]*\bOEM_DENY_2_MATCH", tc, re.M))),
         "c9_uids": sorted(set(re.findall(r"^\s*(\d+)\s[^\n]*\bOEM_DENY_3_MATCH", tc, re.M))),
         "prop": adb(f"getprop {SPLIT_PROP}")}
    log(f"SPLIT chains {tag}: {r}")
    return r


def dev_ts(o):
    ts = [int(x) for x in re.findall(r"^\d{13}$", o, re.M)]
    return ts[0] if ts else None


def wifi_cmd(on):
    return dev_ts(adb(f"{D}/nxprobe now; svc wifi {'enable' if on else 'disable'}; {D}/nxprobe now"))


def x_split():
    X = INFO["x"].setdefault("split", {})
    if "athena.apk" not in adb(f"ls {D}"):
        INFO["summary"]["split"] = "no athena.apk"
        return
    pw, pb = int(UIDS["pw"]), int(UIDS["pb"])
    adb(f"setprop {SPLIT_PROP} 0")
    wait_nets(True, True)
    am = addrs()
    S = []
    try:
        # 1. basic: Wi-Fi and cellular up, pw blocked on Wi-Fi only
        X["before"] = chains("before")
        h = Split()
        h.cmd(f"update {pw}")
        X["basic_blocking_s"] = h.wait_state("blocking")
        X["basic_chains"] = chains("basic")
        X["basic_probes"] = probes([("pw", "def"), ("pw", "wifi"), ("pw", "cell"), ("pa", "def"), ("pa", "cell")])
        log(f"SPLIT basic probes {X['basic_probes']}")
        S.append(f"basic: state={h.state()} chain8 uids={X['basic_chains']['c8_uids']} on={X['basic_chains']['c8_on']} "
                 f"prop={X['basic_chains']['prop']} probes={X['basic_probes']}")

        # 2. Wi-Fi off/on x3 with pw and pa connecting every 25 ms
        dur = 160
        out, polls, stop = {}, [], [False]

        def lrun(pk):
            out[pk] = adb(f"{su_of(pk)} {D}/nxprobe loop {SERVER} {PORT} 25 {dur * 1000} 2>&1", dur + 40)

        def drun():
            while not stop[0]:
                o = adb(f"{D}/nxprobe now; dumpsys connectivity 2>/dev/null | grep -m1 'Active default network'", 20)
                d = re.search(r"Active default network: *(\S+)", o)
                if dev_ts(o):
                    polls.append((dev_ts(o), d.group(1) if d else "?"))
                time.sleep(0.2)
        ths = [threading.Thread(target=lrun, args=("pw",)), threading.Thread(target=lrun, args=("pa",)), threading.Thread(target=drun)]
        for th in ths:
            th.start()
        time.sleep(8)
        trans = []
        for k in range(3):
            trans.append(("wifi-off", wifi_cmd(False)))
            time.sleep(22)
            trans.append(("wifi-on", wifi_cmd(True)))
            time.sleep(25)
        for th in ths[:2]:
            th.join()
        stop[0] = True
        ths[2].join()
        raw("split-switch-pw.txt", out.get("pw", ""))
        raw("split-switch-pa.txt", out.get("pa", ""))
        raw("split-switch-default.txt", "\n".join(f"{a} {b}" for a, b in polls))
        am = {**am, **addrs()}
        wifi_ips = {ip for ip, i in am.items() if i.startswith("wlan")}
        Lw = parse_loop(out.get("pw", ""))
        rl = h.rules()
        res = []
        for i, (kind, tc) in enumerate(trans):
            if not tc:
                continue
            tn = trans[i + 1][1] if i + 1 < len(trans) and trans[i + 1][1] else tc + 60000
            xs = [x for x in Lw if tc <= x[0] < tn]
            leak = [x for x in xs if x[1] == "OPEN" and x[2] in wifi_ips]
            cell_ok = [x for x in xs if x[1] == "OPEN" and x[2] not in wifi_ips]
            denies = [t for t, c, u, d, ok in rl if tc <= t < tn and d and u == pw]
            allows = [t for t, c, u, d, ok in rl if tc <= t < tn and not d and u == pw]
            before = [b for a, b in polls if a < tc][-1:] or ["?"]
            tds = next((a for a, b in polls if a >= tc and b != before[0]), None)
            r = {"kind": kind, "leak_n": len(leak), "attempts": len(xs), "deny_ms": denies[0] - tc if denies else None,
                 "allow_ms": allows[0] - tc if allows else None, "default_switch_ms~": tds - tc if tds else None,
                 "first_cell_ok_ms": cell_ok[0][0] - tc if cell_ok else None,
                 "last_cell_ok_ms": cell_ok[-1][0] - tc if cell_ok else None, "cell_ok_n": len(cell_ok)}
            if kind == "wifi-on" and denies and tds:
                r["blocked_on_cell_before_wifi_default_ms~"] = tds - denies[0]
            res.append(r)
            log(f"SPLIT switch {r}")
        X["switch"] = res
        S.append("switch: " + " ;; ".join(
            f"{r['kind']} leak={r['leak_n']}/{r['attempts']} deny={r['deny_ms']} allow={r['allow_ms']} default~{r['default_switch_ms~']} "
            f"cell_ok first/last={r['first_cell_ok_ms']}/{r['last_cell_ok_ms']}" for r in res))
        save("running")

        # 3. open connection on cellular when Wi-Fi arrives (pw allowed on cellular, then denied)
        wait_nets(True, True)
        wifi_cmd(False)
        wait_nets(False, True)
        h.wait_state("allowing", 30)
        ho = {}

        def hrun():
            ho["o"] = adb(f"{su_of('pw')} {D}/nxprobe hold {SERVER} {PORT} 15000 2>&1", 60)
        th = threading.Thread(target=hrun)
        th.start()
        time.sleep(3)
        ton = wifi_cmd(True)
        th.join()
        deny = next((t for t, c, u, d, ok in h.rules(ton or 0) if d and u == pw), None)
        ev = parse_hold(ho.get("o", ""), ton or 0)
        cut = {"deny_after_wifi_cmd_ms": deny - ton if deny and ton else None, **{k: v for k, v in ev.items() if k != "lines"},
               "tail": ev.get("lines", [])[-4:]}
        if deny:
            for k in ("err", "stall", "eof"):
                if k in ev:
                    cut[k + "_after_deny_ms"] = ev[k] - deny
        X["cut"] = cut
        log(f"SPLIT cut {cut}")
        S.append(f"cut: deny {cut.get('deny_after_wifi_cmd_ms')} ms after svc; err={cut.get('err_why')} "
                 f"{cut.get('err_after_deny_ms')} ms after deny; stall={cut.get('stall_after_deny_ms')}")
        wait_nets(True, True)
        h.wait_state("blocking", 10)

        # 4. flapping: Wi-Fi on 6 s / off 4 s x10, then off: hold-down grows, no leaks
        out2 = {}
        fl_dur = 10 * 10 + 70

        def frun():
            out2["pw"] = adb(f"{su_of('pw')} {D}/nxprobe loop {SERVER} {PORT} 25 {fl_dur * 1000} 2>&1", fl_dur + 40)
        th = threading.Thread(target=frun)
        th.start()
        time.sleep(2)
        t_start = now_dev() or 0
        fl = []
        for k in range(10):
            fl.append(("wifi-off", wifi_cmd(False)))
            time.sleep(4)
            fl.append(("wifi-on", wifi_cmd(True)))
            time.sleep(6)
        t_off = wifi_cmd(False)
        w = h.wait_state("allowing", 75)
        th.join()
        raw("split-flap-pw.txt", out2.get("pw", ""))
        am = {**am, **addrs()}
        wifi_ips = {ip for ip, i in am.items() if i.startswith("wlan")}
        Lf = [x for x in parse_loop(out2.get("pw", "")) if x[0] >= t_start]
        rl = h.rules(t_start)
        allows = [t for t, c, u, d, ok in rl if not d and u == pw]
        denies = [t for t, c, u, d, ok in rl if d and u == pw]
        offs = [tc for k, tc in fl if k == "wifi-off" and tc]
        allow_delay = []
        for tc in offs:
            a = next((t for t in allows if tc <= t < tc + 4000), None)
            allow_delay.append(a - tc if a else None)
        final_allow = next((t - t_off for t in allows if t_off and t >= t_off), None)
        flap = {"cycles": 10, "leak_n": len([x for x in Lf if x[1] == "OPEN" and x[2] in wifi_ips]), "attempts": len(Lf),
                "denies": len(denies), "allows": len(allows), "allow_ms_per_off": allow_delay,
                "final_off_allow_ms": final_allow, "final_allowing_s": w}
        X["flap"] = flap
        log(f"SPLIT flap {flap}")
        S.append(f"flap: leak={flap['leak_n']}/{flap['attempts']} denies={flap['denies']} allows={flap['allows']} "
                 f"allow_ms_per_off={allow_delay} final_off_allow_ms={final_allow}")
        wifi_cmd(True)
        wait_nets(True, True)
        h.wait_state("blocking", 15)
        save("running")

        # 5. update: unblock pw (released at once), block again
        t = now_dev() or 0
        h.cmd("update -")
        h.wait_state("idle", 10)
        rel = next((x - t for x, c, u, d, ok in h.rules(t) if not d and u == pw), None)
        pr = probes([("pw", "def")])
        h.cmd(f"update {pw}")
        h.wait_state("blocking", 10)
        X["update"] = {"release_ms": rel, "pw_after_unblock": pr}
        S.append(f"update: unblock released after {rel} ms, pw:def={pr}")

        # 6. airplane: no network -> blocking; cellular only -> allowing
        wifi_cmd(False)
        wait_nets(False, True)
        a1 = h.wait_state("allowing", 30)
        adb("cmd connectivity airplane-mode enable 2>&1")
        a2 = h.wait_state("blocking", 20)
        adb("cmd connectivity airplane-mode disable 2>&1")
        a3 = h.wait_state("allowing", 90)
        wifi_cmd(True)
        a4 = h.wait_state("blocking", 30)
        X["airplane"] = [a1, a2, a3, a4]
        S.append(f"airplane: allowing {a1}s, airplane->blocking {a2}s, off->allowing {a3}s, wifi->blocking {a4}s")
        wait_nets(True, True)

        # 7. stop(): nothing left behind
        h.cmd("stop")
        h.wait(lambda: any(e == "STOPPED" for t, e, r in h.ev()), 20)
        X["stop_chains"] = c = chains("after-stop")
        X["stop_probe"] = pr = probes([("pw", "def"), ("pw", "cell")])
        stopped = [r for t, e, r in h.ev() if e == "STOPPED"]
        h.close()
        S.append(f"stop: {stopped} chain8 uids={c['c8_uids']} on={c['c8_on']} chain9 uids={c['c9_uids']} prop={c['prop']} pw={pr}")
        save("running")

        # 8. a copy killed without stop(): the next one takes chain 8 back and releases the leftovers
        h = Split()
        h.cmd(f"update {pw}")
        h.wait_state("blocking", 15)
        h.kill()
        h.close()
        c1 = chains("killed")
        h = Split()
        time.sleep(3)
        c2 = chains("restarted")
        h.cmd("update -")
        time.sleep(2)
        c3 = chains("restarted-unblocked")
        h.cmd("stop")
        h.wait(lambda: any(e == "STOPPED" for t, e, r in h.ev()), 20)
        c4 = chains("restarted-stopped")
        h.close()
        X["leftover"] = [c1, c2, c3, c4]
        S.append(f"leftover: killed c8={c1['c8_uids']}/{c1['c8_on']} prop={c1['prop']}; restarted c8={c2['c8_uids']}; "
                 f"unblocked c8={c3['c8_uids']}; stopped c8={c4['c8_uids']}/{c4['c8_on']} prop={c4['prop']}")

        # 9. chain 8 taken by someone else: per-uid writes on chain 9, the foreign uid untouched
        if SDK[0] >= 33:
            call(CM, "setFirewallChainEnabled", "i:8", "z:true")
            call(CM, "setUidFirewallRule", "i:8", f"i:{pb}", "i:2")
            h = Split()
            h.cmd(f"update {pw}")
            b1 = h.wait_state("blocking", 15)
            c1 = chains("taken")
            wifi_cmd(False)
            wait_nets(False, True)
            b2 = h.wait_state("allowing", 30)
            c2 = chains("taken-cell")
            p2 = probes([("pw", "def"), ("pb", "def")])
            wifi_cmd(True)
            b3 = h.wait_state("blocking", 30)
            h.cmd("stop")
            h.wait(lambda: any(e == "STOPPED" for t, e, r in h.ev()), 20)
            c3 = chains("taken-stopped")
            used = sorted({c for t, c, u, d, ok in h.rules()})
            h.close()
            call(CM, "setUidFirewallRule", "i:8", f"i:{pb}", "i:0")
            call(CM, "setFirewallChainEnabled", "i:8", "z:false")
            X["taken"] = {"chains_used": used, "c": [c1, c2, c3], "probes_cell": p2, "states": [b1, b2, b3]}
            S.append(f"chain8 taken: rules on chains {used}; blocking c9={c1['c9_uids']} c8={c1['c8_uids']}; "
                     f"cell c9={c2['c9_uids']} probes={p2}; stopped c9={c3['c9_uids']} c8={c3['c8_uids']}/{c3['c8_on']}")
            wait_nets(True, True)

        # 10. Shizuku as root (uid 0): package "root" for ConnectivityService
        h = Split(as_root=True)
        h.cmd(f"update {pw}")
        r1 = h.wait_state("blocking", 15)
        wifi_cmd(False)
        wait_nets(False, True)
        r2 = h.wait_state("allowing", 30)
        wifi_cmd(True)
        r3 = h.wait_state("blocking", 30)
        h.cmd("stop")
        h.wait(lambda: any(e == "STOPPED" for t, e, r in h.ev()), 20)
        c = chains("root-stopped")
        h.close()
        X["root"] = [r1, r2, r3]
        S.append(f"root: blocking {r1}s, cell->allowing {r2}s, wifi->blocking {r3}s; stopped c8={c['c8_uids']}/{c['c8_on']} prop={c['prop']}")
        wait_nets(True, True)

        # 11. the shell app (uid 2000, like the user service) frozen: Android 16 holds back callbacks of a frozen uid
        if SDK[0] >= 34:
            if not adb("pidof com.android.shell"):
                adb("am broadcast -n com.android.shell/.HeapDumpReceiver 2>&1")
                time.sleep(3)
            spid = adb("pidof com.android.shell")
            root("am unfreeze --sticky com.android.shell 2>&1")
            time.sleep(1)
            h = Split()
            h.cmd(f"update {pw}")
            g0 = h.wait_state("blocking", 15)
            fo = root("am freeze --sticky com.android.shell 2>&1")
            time.sleep(3)
            fr = {}
            fz_dur = 95

            def zrun():
                fr["pw"] = adb(f"{su_of('pw')} {D}/nxprobe loop {SERVER} {PORT} 25 {fz_dur * 1000} 2>&1", fz_dur + 40)
            th = threading.Thread(target=zrun)
            th.start()
            time.sleep(1)
            z = []
            for k in range(2):
                wifi_cmd(False)
                wait_nets(False, True, 40)
                z.append(h.wait_state("allowing", 30))
                ton = wifi_cmd(True)
                z.append(h.wait_state("blocking", 30))
                time.sleep(6)
            th.join()
            am = {**am, **addrs()}
            wifi_ips = {ip for ip, i in am.items() if i.startswith("wlan")}
            Lz = parse_loop(fr.get("pw", ""))
            zleak = len([x for x in Lz if x[1] == "OPEN" and x[2] in wifi_ips])
            root("am unfreeze --sticky com.android.shell 2>&1")
            h.cmd("stop")
            h.wait(lambda: any(e == "STOPPED" for t, e, r in h.ev()), 20)
            h.close()
            zlog = [l[19:] for l in adb("logcat -d -s Athena 2>&1", 30).splitlines() if "frozen" in l][-6:]
            X["frozen"] = {"shell_pid": spid, "freeze": fo, "states": [g0] + z, "leak_n": zleak, "attempts": len(Lz), "log": zlog}
            log(f"SPLIT frozen {X['frozen']}")
            S.append(f"frozen shell (pid {spid}, freeze: {fo[-60:]}): states {z} (allowing/blocking s), leak={zleak}/{len(Lz)}, log={zlog[-2:]}")
            wait_nets(True, True)
    finally:
        INFO["summary"]["split"] = " ;; ".join(S)
        save("running")
        root("pkill -9 -f SplitRun")
        for u in (pw, pb):
            call(CM, "setUidFirewallRule", "i:8", f"i:{u}", "i:0")
        call(CM, "setFirewallChainEnabled", "i:8", "z:false")
        adb(f"setprop {SPLIT_PROP} 0")


EXPS = {"split": x_split, "persist": x_persist, "base": x_base, "metered": x_metered, "cut": x_cut, "switch": x_switch, "bind": x_bind, "other": x_other}
try:
    setup()
    for e in A.exps.split(","):
        e = e.strip()
        if e not in EXPS:
            continue
        log(f"===== {e}")
        try:
            EXPS[e]()
        except Exception:
            import traceback
            log(f"EXCEPTION in {e}: {traceback.format_exc()}")
            INFO["summary"][e] = "EXCEPTION " + traceback.format_exc()[-400:]
            INFO.setdefault("exceptions", {})[e] = traceback.format_exc()[-2000:]
        save("running")
    try:
        reset()
    except Exception:
        import traceback
        log("EXCEPTION in reset " + traceback.format_exc())
    adb("logcat -d -b all > /data/local/tmp/nx/logcat.txt 2>/dev/null")
    adbx(["pull", f"{D}/logcat.txt", os.path.join(OUT, "raw", "logcat.txt")], 120)
    save("ok")
except Exception:
    import traceback
    log("EXCEPTION " + traceback.format_exc())
    INFO["exception"] = traceback.format_exc()[-1500:]
    save("exception")

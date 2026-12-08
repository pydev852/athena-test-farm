#!/usr/bin/env python3
"""ui-smooth: start-up time and frame timing of Athena's UI (release builds), for Kin69/Athena's ui-smooth work.

usage (emulator job):  uismooth.py --dev adb --apk A.apk --variant NAME --lists DIR --dummies DIR --out DIR
usage (Galaxy S9):     uismooth.py --dev s9 --variant NAME --out DIR [--skip-cold] [--only list,details,...]
       merge:          uismooth.py --merge DIR

Every tap, swipe and key press runs inside one device-side shell call that first checks that the focused window is
Athena's MainActivity (Home also allows the launcher); otherwise nothing is sent and the call reports REFUSE.

Per run:
  cold  x N  am start -S -W (process killed, so the VPN is off): TotalTime/WaitTime, and "Fully drawn" (the measurement
             build calls reportFullyDrawn() when the app list has been drawn)
  VPN on (shield button), then
  warm  x N  Home, 25 s (mem-gpu closes the hidden UI after 20 s while the VPN runs; older builds keep it), am start -W
  hot   x N  Home, 3 s, am start -W
  jank       dumpsys gfxinfo reset + summary + framestats per scenario: list flings, list flings right after a return,
             details open/close, Settings open/close, Settings sub-screens, search typing, Logs (emulator: premium + logs
             set in DataStore, 20k rows put in the logs table)
  traces     perfetto (emulator) / atrace (S9) + simpleperf for: cold start, first scroll after a return, Logs screen
"""
import argparse, base64, glob, hashlib, json, os, random, re, shlex, statistics, subprocess, sys, threading, time

PKG = "com.kin.athena"
ACT = "com.kin.athena.presentation.MainActivity"
COMP = f"{PKG}/{ACT}"
S9 = "2a63500008057ece"
UA = "athena-test-farm (CI for github.com/Kin69/Athena)"
PRO_ABP = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
D = "/data/local/tmp/uis"

PRELUDE = r'''
A=com.kin.athena/com.kin.athena.presentation.MainActivity
fa(){ f=$(dumpsys window | grep -m1 mCurrentFocus); case "$f" in *" com.kin.athena/"*|*" com.kin.athena}"*) return 0;; esac; echo "REFUSE focus: $f"; return 1; }
fh(){ f=$(dumpsys window | grep -m1 mCurrentFocus); case "$f" in *" com.kin.athena/"*|*" com.kin.athena}"*|*auncher*) return 0;; esac; echo "REFUSE focus: $f"; return 1; }
tap(){ fa && input tap $1 $2; }
swp(){ fa && input swipe $1 $2 $3 $4 $5; }
key(){ fa && input keyevent $1; }
txt(){ fa && input text "$1"; }
home(){ fh && input keyevent KEYCODE_HOME; }
ts(){ date +'%m-%d %H:%M:%S.000'; }
'''


def jenc(s):
    o = []
    for b in s.encode():
        c = chr(b)
        if c.isascii() and (c.isalnum() or c in ".-*_"):
            o.append(c)
        elif c == " ":
            o.append("+")
        else:
            o.append("%%%02X" % b)
    return "".join(o)


def fetch(d):
    import urllib.request
    os.makedirs(d, exist_ok=True)
    f = os.path.join(d, jenc(PRO_ABP))
    for i in range(4):
        try:
            req = urllib.request.Request(PRO_ABP, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r, open(f + ".part", "wb") as o:
                o.write(r.read())
            os.rename(f + ".part", f)
            break
        except Exception as e:
            print(f"fetch try {i}: {e!r}", flush=True)
            time.sleep(10)
    b = open(f, "rb").read()
    json.dump({"url": PRO_ABP, "file": os.path.basename(f), "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()},
              open(os.path.join(d, "meta.json"), "w"), indent=1)


# ---------------------------------------------------------------- device transport
class Dev:
    def __init__(self, kind):
        self.kind = kind

    def _run(self, cmd, to):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
            return (r.stdout + r.stderr).replace("\r", "")
        except subprocess.TimeoutExpired:
            return "TIMEOUT"

    def sh(self, script, to=180):
        b = base64.b64encode((PRELUDE + script).encode()).decode()
        if self.kind == "adb":
            return self._run(["adb", "shell", f"echo {b} | base64 -d | sh"], to)
        inner = f"docker compose exec -T adb adb -s {S9} shell \"echo {b} | base64 -d | sh\""
        out = self._run(["ssh", "athena-farm", f"cd ~/stf && sg docker -c '{inner}'"], to)
        return "\n".join(l for l in out.splitlines() if "Broken pipe" not in l)

    def raw(self, args, to=300):
        """adb <args> (host side of the transport)"""
        if self.kind == "adb":
            return self._run(["adb"] + args, to)
        inner = f"docker compose exec -T adb adb -s {S9} " + " ".join(shlex.quote(a) for a in args)
        return self._run(["ssh", "athena-farm", f"cd ~/stf && sg docker -c {shlex.quote(inner)}"], to)

    def pull(self, remote, local, to=300):
        if self.kind == "adb":
            return self._run(["adb", "pull", remote, local], to)
        tmp = "/tmp/uis-pull.bin"
        cmd = (f"cd ~/stf && sg docker -c 'docker compose exec -T adb adb -s {S9} pull {remote} {tmp}' >/dev/null && "
               f"C=$(sg docker -c 'docker compose ps -q adb') && sg docker -c \"docker cp $C:{tmp} {tmp}\" && "
               f"sg docker -c 'docker compose exec -T adb rm -f {tmp}'")
        o = self._run(["ssh", "athena-farm", cmd], to)
        return o + self._run(["scp", "-q", f"athena-farm:{tmp}", local], to)

    def push(self, local, remote, to=300):
        if self.kind == "adb":
            return self._run(["adb", "push", local, remote], to)
        tmp = "/tmp/uis-push.bin"
        o = self._run(["scp", "-q", local, f"athena-farm:{tmp}"], to)
        cmd = (f"cd ~/stf && C=$(sg docker -c 'docker compose ps -q adb') && sg docker -c \"docker cp {tmp} $C:{tmp}\" && "
               f"sg docker -c 'docker compose exec -T adb adb -s {S9} push {tmp} {remote}'; "
               f"sg docker -c 'docker compose exec -T adb rm -f {tmp}'; rm -f {tmp}")
        return o + self._run(["ssh", "athena-farm", cmd], to)

    def install(self, apk, to=600):
        if self.kind == "adb":
            return self._run(["adb", "install", "-r", "-g", apk], to)
        tmp = "/tmp/uis-install.apk"
        o = self._run(["scp", "-q", apk, f"athena-farm:{tmp}"], to)
        cmd = (f"cd ~/stf && C=$(sg docker -c 'docker compose ps -q adb') && sg docker -c \"docker cp {tmp} $C:{tmp}\" && "
               f"sg docker -c 'docker compose exec -T adb adb -s {S9} install -r {tmp}'; "
               f"sg docker -c 'docker compose exec -T adb rm -f {tmp}'; rm -f {tmp}")
        return o + self._run(["ssh", "athena-farm", cmd], to)


# ---------------------------------------------------------------- parsing
def num(rx, s, f=float):
    m = re.search(rx, s, re.M)
    return f(m.group(1)) if m else None


def parse_start(o):
    r = {"state": (re.search(r"LaunchState: (\w+)", o) or [None, None])[1], "total": num(r"TotalTime: (\d+)", o, int),
         "wait": num(r"WaitTime: (\d+)", o, int)}
    m = re.search(r"Fully drawn [^:]+: \+(?:(\d+)s)?(\d+)ms", o)
    if m:
        r["fully"] = int(m.group(1) or 0) * 1000 + int(m.group(2))
    m = re.search(r"Displayed [^:]+: \+(?:(\d+)s)?(\d+)ms", o)
    if m:
        r["displayed"] = int(m.group(1) or 0) * 1000 + int(m.group(2))
    r["acts_before"] = num(r"acts=(\d+)", o, int)
    if "REFUSE" in o:
        r["refused"] = True
    return r


def parse_gfx(o):
    g = {}
    for k, rx in (("frames", r"Total frames rendered: (\d+)"), ("janky", r"^Janky frames: (\d+)"),
                  ("janky_pct", r"^Janky frames: \d+ \(([\d.]+)%\)"), ("janky_legacy_pct", r"Janky frames \(legacy\): \d+ \(([\d.]+)%\)"),
                  ("p50", r"^50th percentile: (\d+)ms"), ("p90", r"^90th percentile: (\d+)ms"),
                  ("p95", r"^95th percentile: (\d+)ms"), ("p99", r"^99th percentile: (\d+)ms"),
                  ("missed_vsync", r"Number Missed Vsync: (\d+)"), ("high_input", r"Number High input latency: (\d+)"),
                  ("slow_ui", r"Number Slow UI thread: (\d+)"), ("slow_bitmap", r"Number Slow bitmap uploads: (\d+)"),
                  ("slow_draw", r"Number Slow issue draw commands: (\d+)"), ("deadline_missed", r"Number Frame deadline missed: (\d+)"),
                  ("gpu_p50", r"^50th gpu percentile: (\d+)ms"), ("gpu_p90", r"^90th gpu percentile: (\d+)ms"),
                  ("gpu_p99", r"^99th gpu percentile: (\d+)ms")):
        m = re.search(rx, o, re.M)
        if m:
            g[k] = float(m.group(1))
    # framestats rows (last 120 frames per window): total = FrameCompleted - IntendedVsync, flags == 0 only
    durs = []
    for sect in re.findall(r"---PROFILEDATA---\n(.*?)---PROFILEDATA---", o, re.S):
        lines = sect.strip().splitlines()
        if not lines:
            continue
        hdr = lines[0].rstrip(",").split(",")
        try:
            iv, fc, fl = hdr.index("IntendedVsync"), hdr.index("FrameCompleted"), hdr.index("Flags")
        except ValueError:
            continue
        for l in lines[1:]:
            c = l.rstrip(",").split(",")
            if len(c) > max(iv, fc, fl) and c[fl] == "0" and int(c[fc]) > int(c[iv]) > 0:
                durs.append((int(c[fc]) - int(c[iv])) / 1e6)
    if durs:
        durs.sort()
        q = lambda p: round(durs[min(len(durs) - 1, int(p * len(durs)))], 2)
        g["fs_n"], g["fs_p50"], g["fs_p90"], g["fs_p99"], g["fs_max"] = len(durs), q(.5), q(.9), q(.99), round(durs[-1], 2)
    if "REFUSE" in o:
        g["refused"] = True
    return g


def nodes_of(x):
    out = []
    for m in re.finditer(r"<node ([^>]*?)/?>", x):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups())
            out.append(a)
    return out


def label(n):
    return (n.get("text") or n.get("content-desc") or "").replace("&amp;", "&")


def ctr(n):
    x1, y1, x2, y2 = n["b"]
    return (x1 + x2) // 2, (y1 + y2) // 2


# ---------------------------------------------------------------- run
class Run:
    def __init__(self, a):
        self.a = a
        self.dev = Dev(a.dev)
        self.out = os.path.abspath(a.out)
        for s in ("", "raw", "ui", "traces"):
            os.makedirs(os.path.join(self.out, s), exist_ok=True)
        self.tl = open(os.path.join(self.out, "timeline.txt"), "a")
        self.res = {"variant": a.variant, "dev": a.dev, "api": os.environ.get("FARM_API"), "rep": os.environ.get("FARM_REP"),
                    "gh_run": os.environ.get("GITHUB_RUN_ID"), "starts": {}, "jank": {}, "traces": {}, "checks": {}}
        self.W, self.H = 1080, 2400
        self.ui_i = 0
        self.sh(f"mkdir -p {D}")

    def log(self, msg):
        l = f"{time.strftime('%H:%M:%S')} {msg}"
        print(l, flush=True)
        self.tl.write(l + "\n"); self.tl.flush()

    def save(self, status=None):
        if status:
            self.res["status"] = status
        json.dump(self.res, open(os.path.join(self.out, "summary.json"), "w"), indent=1)

    def raw(self, name, text):
        open(os.path.join(self.out, "raw", name), "a").write(text + "\n")

    def sh(self, s, to=180):
        return self.dev.sh(s, to)

    def focus(self):
        return self.sh("dumpsys window | grep -m1 mCurrentFocus").strip()

    def dump(self, tag="ui"):
        self.ui_i += 1
        x = self.sh(f"uiautomator dump {D}/ui.xml >/dev/null 2>&1; cat {D}/ui.xml", 60)
        open(os.path.join(self.out, "ui", f"{self.ui_i:03d}-{tag}.xml"), "w").write(x)
        return nodes_of(x)

    def screen(self):
        o = self.sh("wm size")
        m = re.search(r"Override size: (\d+)x(\d+)", o) or re.search(r"Physical size: (\d+)x(\d+)", o)
        if m:
            self.W, self.H = int(m.group(1)), int(m.group(2))

    # ---- UI landmarks (from a uiautomator dump of the app list)
    def home_landmarks(self, nodes):
        mine = [n for n in nodes if n.get("package") == PKG]
        lists = [n for n in mine if n.get("scrollable") == "true"]
        search = next((n for n in mine if label(n) == "Search" and n.get("class", "").endswith("TextView")), None) or \
            next((n for n in mine if label(n) == "Search"), None)
        top = [n for n in mine if n.get("clickable") == "true" and n["b"][3] <= self.H * 0.15 and (n["b"][2] - n["b"][0]) < self.W * 0.3]
        top.sort(key=lambda n: n["b"][0])
        lm = {"list": lists[0]["b"] if lists else None, "search": ctr(search) if search else None,
              "shield": ctr(top[0]) if top else None, "menu": ctr(top[-1]) if len(top) >= 2 else None}
        # titles of rows fully on screen (not the Wi-Fi / mobile buttons): the text nodes left of the buttons
        if lists:
            lx1, ly1, lx2, ly2 = lists[0]["b"]
            rows = [n for n in mine if n.get("text") and n["b"][1] > ly1 + 40 and n["b"][3] < ly2 - 40 and n["b"][2] < self.W * 0.7
                    and "." not in n.get("text") and n["b"][0] > self.W * 0.15]
            lm["rows"] = [ctr(n) for n in rows]
        return lm

    def at_home(self, nodes):
        return any(n.get("package") == PKG and n.get("scrollable") == "true" for n in nodes) and \
            any(n.get("package") == PKG and label(n) == "Search" for n in nodes)

    def ensure_home(self, tries=4):
        for i in range(tries):
            f = self.focus()
            if PKG + "/" not in f:
                self.sh(f"am start -W -n {COMP} >/dev/null 2>&1; sleep 3")
            nodes = self.dump("home")
            if self.at_home(nodes):
                return nodes
            self.log(f"not at home ({i}): {[label(n) for n in nodes if label(n)][:12]}")
            self.sh("key KEYCODE_BACK; sleep 1.5")
        return None

    # ---- set-up (emulator: as root)
    def root(self, cmd, to=120):
        return self.sh(f"su 0 sh -c {shlex.quote(cmd)}", to)

    def ds_set(self, changes):
        """Athena's settings DataStore with [changes] (Booleans), Athena stopped; emulator only"""
        p = f"/data/data/{PKG}/files/datastore/settings.preferences_pb"
        self.sh(f"am force-stop {PKG}; sleep 1")
        self.root(f"cp {p} {D}/sp.cur 2>/dev/null; chmod 666 {D}/sp.cur")
        lp = os.path.join(self.out, "sp.cur")
        if os.path.exists(lp):
            os.remove(lp)
        self.dev.pull(f"{D}/sp.cur", lp)
        b = open(lp, "rb").read() if os.path.exists(lp) else b""
        ent = [(k, v) for k, v in pb_entries(b) if k not in changes] + [(k, b"\x08" + (b"\x01" if v else b"\x00")) for k, v in changes.items()]
        np_ = os.path.join(self.out, "sp.new"); open(np_, "wb").write(pb_build(ent))
        self.dev.push(np_, f"{D}/sp.new")
        dd = f"/data/data/{PKG}"
        o = self.root(f"am force-stop {PKG}; own=$(stat -c %u:%g {dd}); mkdir -p {dd}/files/datastore; cat {D}/sp.new > {p} && "
                      f"chown $own {dd}/files {dd}/files/datastore {p} && chmod 660 {p} && restorecon -R {dd}/files; ls -lnZ {p}")
        self.log(f"DATASTORE {changes}: {o.strip()[-140:]}")

    def put_logs(self, n_rows):
        """[n_rows] packet log rows for the listed apps' uids, Athena stopped; emulator only"""
        import sqlite3
        dd = f"/data/data/{PKG}/databases"
        self.sh(f"am force-stop {PKG}; sleep 1")
        self.root(f"rm -f {D}/db.*; cp {dd}/packages {D}/db.main; [ -f {dd}/packages-wal ] && cp {dd}/packages-wal {D}/db.main-wal; chmod 666 {D}/db.*")
        lp = os.path.join(self.out, "db-logs")
        for s in ("", "-wal", "-shm"):
            if os.path.exists(lp + s):
                os.remove(lp + s)
        self.dev.pull(f"{D}/db.main", lp)
        if "No such file" not in self.sh(f"ls {D}/db.main-wal"):
            self.dev.pull(f"{D}/db.main-wal", lp + "-wal")
        c = sqlite3.connect(lp)
        uids = [r[0] for r in c.execute("SELECT DISTINCT uid FROM applications WHERE uid > 10000 LIMIT 60")]
        cols = [r[1] for r in c.execute("PRAGMA table_info(logs)")]
        self.log(f"logs columns {cols}; uids {len(uids)}")
        rnd = random.Random(7)
        hosts = [f"{w}.{d}" for w in ("api", "cdn", "ads", "img", "t", "www", "m", "static") for d in
                 ("example.com", "doubleclick.net", "googleapis.com", "facebook.com", "akamaihd.net", "cloudfront.net", "adjust.com")]
        now = int(time.time() * 1000)
        rows = []
        # bursts: an app sends 1-12 packets in a row to a few destinations of its own, then another app
        per_app = {u: [rnd.choice(hosts) for _ in range(6)] for u in uids} if uids else {10100: hosts[:6]}
        apps = list(per_app)
        i = 0
        while len(rows) < n_rows:
            uid = rnd.choice(apps)
            for _ in range(rnd.randint(1, 12)):
                if len(rows) >= n_rows:
                    break
                proto = rnd.choice(["TCP", "TCP", "UDP", "DNS"])
                st = rnd.choice(["ACCEPT", "ACCEPT", "ACCEPT", "DROP"])
                h = rnd.choice(per_app[uid])
                rows.append((now - (n_rows - len(rows)) * 150, proto, uid, "10.1.10.1", h, str(rnd.randint(30000, 60000)),
                             f"142.250.{sum(h.encode()) % 256}.{rnd.randint(1, 4)}", rnd.choice(["443", "443", "80", "53"]), st))
        c.executemany("INSERT INTO logs (packet_time, protocol, uid, source_ip, source_address, source_port, destination_ip, "
                      "destination_port, packet_status) VALUES (?,?,?,?,?,?,?,?,?)", rows)
        c.commit(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
        self.dev.push(lp, f"{D}/db.new")
        o = self.root(f"am force-stop {PKG}; own=$(stat -c %u:%g {dd}/packages); cat {D}/db.new > {dd}/packages && rm -f {dd}/packages-wal {dd}/packages-shm "
                      f"&& chown $own {dd}/packages && restorecon -R {dd}; ls -ln {dd}")
        self.log(f"put {n_rows} log rows: {o.strip()[-160:]}")
        self.res["checks"]["log_rows_put"] = n_rows

    def setup_emulator(self):
        a = self.a
        self.raw("boot.txt", self.sh("for c in 'settings put system screen_off_timeout 2147483647' 'svc power stayon true' "
                                    "'locksettings set-disabled true' 'input keyevent KEYCODE_WAKEUP' 'wm dismiss-keyguard'; do $c; done; "
                                    "settings put global window_animation_scale 1; settings put global transition_animation_scale 1; "
                                    "settings put global animator_duration_scale 1; logcat -G 16M", 60))
        if not self.sh("su 0 id").startswith("uid=0"):
            self.save("fail: no su"); sys.exit(0)
        t0 = time.time()
        while self.sh("getprop sys.boot_completed").strip() != "1" and time.time() - t0 < 300:
            time.sleep(3)
        self.sh("am wait-for-broadcast-idle", 300)
        time.sleep(15)
        self.sh(f"mkdir -p {D} && chmod 777 {D}")
        fs = sorted(f for f in os.listdir(a.dummies) if f.endswith(".apk"))[:a.dummy_n] if a.dummies and os.path.isdir(a.dummies) else []
        if fs:
            self.sh("rm -rf /data/local/tmp/dum && mkdir -p /data/local/tmp/dum")
            for f in fs:
                self.dev.push(os.path.join(a.dummies, f), "/data/local/tmp/dum/")
            o = self.sh("n=0; f=0; for x in /data/local/tmp/dum/*.apk; do if pm install -r -t \"$x\" >/dev/null 2>&1; then n=$((n+1)); "
                        "else f=$((f+1)); fi; done; echo ok=$n fail=$f; rm -rf /data/local/tmp/dum", 1800)
            self.res["dummies"] = o.strip()[-40:]
            self.log(f"dummies {o.strip()[-40:]}")
            self.sh("am wait-for-broadcast-idle", 300)
        self.res["device"] = {k: self.sh(f"getprop {p}").strip() for k, p in (("release", "ro.build.version.release"),
                              ("sdk", "ro.build.version.sdk"), ("fingerprint", "ro.build.fingerprint"), ("cpus", "ro.kernel.qemu"))}
        self.res["device"]["nproc"] = self.sh("nproc").strip()
        o = self.dev.install(a.apk)
        self.log(f"install: {o.strip()[-120:]}")
        m = re.search(rf"package:{re.escape(PKG)} uid:(\d+)", self.sh(f"pm list packages -U {PKG}"))
        if not m:
            self.save("fail: install"); sys.exit(0)
        self.res["apk_sha256"] = hashlib.sha256(open(a.apk, "rb").read()).hexdigest()
        self.sh(f"appops set {PKG} ACTIVATE_VPN allow; pm grant {PKG} android.permission.POST_NOTIFICATIONS; dumpsys deviceidle whitelist +{PKG}")
        # "Ad protection": HaGeZi Pro, the file its switch downloads and its entry in files/hosts.json
        meta = json.load(open(os.path.join(a.lists, "meta.json")))
        cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                         "items": [{"title": PRO_ABP, "location": PRO_ABP, "state": "DENY"}], "exceptions": []}}
        hj = os.path.join(self.out, "hosts.json"); json.dump(cfg, open(hj, "w"))
        dd = f"/data/data/{PKG}"
        own = self.root(f"stat -c %u:%g {dd}").strip()
        ctx = self.root(f"stat -c %C {dd}").strip()
        for rel, local in (("files/hosts.json", hj), ("files/" + jenc(PRO_ABP), os.path.join(a.lists, meta["file"]))):
            self.dev.push(local, f"{D}/put")
            self.log(f"put {rel}: " + self.root(f"mkdir -p {dd}/files && cp {D}/put {dd}/{rel} && chown {own} {dd}/files {dd}/{rel} && "
                                               f"chmod 660 {dd}/{rel} && chcon -R {ctx} {dd}/files && rm {D}/put && ls -lnZ {dd}/{rel}").strip()[-120:])
        # first start: Athena creates its DB and fills the list; then no first-start help
        self.sh(f"am start -W -n {COMP}; sleep 12; am force-stop {PKG}", 60)
        self.ds_set({"isFirstTimeRunning": False, "dontShowHelp": True})
        self.sh(f"am start -W -n {COMP}; sleep 8", 60)
        self.compile()

    def compile(self):
        """the state of an installed app after Android's background dexopt: the APK's baseline profile, speed-profile"""
        o = self.sh(f"cmd package compile --reset {PKG}; am start -W -n {COMP} >/dev/null; sleep 10; "
                    f"am broadcast -a androidx.profileinstaller.action.INSTALL_PROFILE {PKG}/androidx.profileinstaller.ProfileInstallReceiver; "
                    f"sleep 3; am force-stop {PKG}; cmd package compile -m {self.a.compile} -f {PKG}; "
                    f"dumpsys package dexopt | grep -A2 '\\[{PKG}\\]'", 600)
        self.log(f"compile: {o.strip()[-300:]}")
        self.res["checks"]["dexopt"] = re.findall(r"status=([\w-]+)\] \[reason=([\w-]+)", o)

    def vpn_up(self):
        o = self.sh("dumpsys connectivity | grep -E '^ *NetworkAgentInfo\\{' | grep -v NOT_VPN | grep -c VPN")
        return (num(r"(\d+)", o, int) or 0) > 0

    def start_vpn(self):
        for i in range(12):
            if self.vpn_up():
                self.log("VPN up")
                return True
            f = self.focus()
            nodes = self.dump("vpn")
            if "vpndialogs" in f:
                n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None)
                if n and self.a.dev == "adb":
                    self.sh(f"input tap {ctr(n)[0]} {ctr(n)[1]}")
            elif ("RequestIgnoreBattery" in f or "com.android.settings" in f) and self.a.dev == "adb":
                n = next((n for n in nodes if n.get("resource-id") == "android:id/button1"), None) or \
                    next((n for n in nodes if label(n) in ("Allow", "ALLOW", "OK")), None)
                if n:
                    self.sh(f"input tap {ctr(n)[0]} {ctr(n)[1]}")
                else:
                    self.sh("input keyevent KEYCODE_BACK")
            elif PKG + "/" in f:
                use = next((n for n in nodes if n.get("package") == PKG and label(n) in ("Use VPN", "Continue", "Allow")), None)
                if use:
                    self.sh(f"tap {ctr(use)[0]} {ctr(use)[1]}")
                elif self.at_home(nodes):
                    lm = self.home_landmarks(nodes)
                    o = self.sh(f"tap {lm['shield'][0]} {lm['shield'][1]} && echo SHIELD")
                    self.log(f"shield: {o.strip()}")
                    time.sleep(3)
                else:
                    self.sh("key KEYCODE_BACK")
            else:
                self.log(f"start_vpn: focus {f}")
                if self.a.dev == "adb":
                    self.sh(f"am start -W -n {COMP} >/dev/null")
            time.sleep(2.5)
        return self.vpn_up()

    # ---- start-up
    def starts(self, kind, n):
        out = []
        for i in range(n):
            if kind == "cold":
                s = (f"t=$(ts); am start -S -W -n {COMP} 2>&1; sleep 8; "
                     f"logcat -d -t \"$t\" -s ActivityTaskManager:I ActivityManager:I | grep -E 'Displayed|Fully drawn' | grep {PKG}/")
            elif kind == "warm":
                s = (f"home || exit; sleep 25; echo acts=$(dumpsys activity activities | grep -c 'ActivityRecord.*{PKG}/.presentation.MainActivity'); "
                     f"t=$(ts); am start -W -n {COMP} 2>&1; sleep 7; "
                     f"logcat -d -t \"$t\" -s ActivityTaskManager:I ActivityManager:I | grep -E 'Displayed|Fully drawn' | grep {PKG}/")
            elif kind == "back":
                # Back on the list: Android 11 and older finish the activity, so the next start is a new opening
                s = (f"key KEYCODE_BACK || exit; sleep 4; echo acts=$(dumpsys activity activities | grep -c 'ActivityRecord.*{PKG}/.presentation.MainActivity'); "
                     f"t=$(ts); am start -W -n {COMP} 2>&1; sleep 9; "
                     f"logcat -d -t \"$t\" -s ActivityTaskManager:I ActivityManager:I | grep -E 'Displayed|Fully drawn' | grep {PKG}/")
            else:
                s = f"home || exit; sleep 3; am start -W -n {COMP} 2>&1; sleep 4"
            o = self.sh(s, 120)
            self.raw(f"start-{kind}.txt", f"### {kind} {i} {time.strftime('%T')}\n{o}")
            r = parse_start(o)
            r["t"] = time.strftime("%T")
            out.append(r)
            self.log(f"{kind} {i}: {r}")
            if r.get("refused") or r.get("total") is None:
                self.ensure_home()
        self.res["starts"][kind] = out
        self.save()

    # ---- frame timing
    def gfx(self, name, body, prep="", to=240):
        o = self.sh(f"{prep}\nfa || exit; dumpsys gfxinfo {PKG} reset >/dev/null\n{body}\nsleep 1.5\ndumpsys gfxinfo {PKG} framestats", to)
        self.raw(f"gfx-{name}.txt", f"### {name} {time.strftime('%T')}\n{o}")
        g = parse_gfx(o)
        self.res["jank"].setdefault(name, []).append(g)
        self.log(f"gfx {name}: {json.dumps({k: g.get(k) for k in ('frames', 'janky_pct', 'p50', 'p90', 'p99', 'fs_n', 'fs_p90', 'refused')})}")
        self.save()
        return g

    def fling_body(self, lm, n=6, ms=80, gap=1.4):
        x1, y1, x2, y2 = lm["list"]
        x = (x1 + x2) // 2
        a, b = y1 + (y2 - y1) * 4 // 5, y1 + (y2 - y1) // 5
        down = "\n".join(f"swp {x} {a} {x} {b} {ms}; sleep {gap}" for _ in range(n))
        up = "\n".join(f"swp {x} {b} {x} {a} {ms}; sleep {gap}" for _ in range(n))
        return down + "\n" + up

    def jank_all(self, reps):
        nodes = self.ensure_home()
        if not nodes:
            self.log("jank: no home"); return
        lm = self.home_landmarks(nodes)
        self.res["landmarks"] = {k: v for k, v in lm.items() if k != "rows"}
        self.log(f"landmarks {lm}")
        only = set(self.a.only.split(",")) if self.a.only else None
        want = lambda k: only is None or k in only
        for r in range(reps):
            if want("list"):
                self.gfx("list", self.fling_body(lm))
            if want("return"):
                # the first scroll after a return: mem-gpu closed the UI (icons dropped with its ViewModel)
                self.gfx("return", "sleep 1.2\n" + self.fling_body(lm, n=4),
                         prep=f"home || exit; sleep 25; am start -W -n {COMP} >/dev/null 2>&1")
            if want("after_back"):
                # the first scroll after Back and a new opening (which refreshes the blocklists)
                self.gfx("after_back", "sleep 1.2\n" + self.fling_body(lm, n=4),
                         prep=f"key KEYCODE_BACK || exit; sleep 3; am start -W -n {COMP} >/dev/null 2>&1")
                self.ensure_home()
            if want("details") and lm.get("rows"):
                rows = lm["rows"][1:4] or lm["rows"]
                body = "\n".join(f"tap {x} {y}; sleep 1.6; key KEYCODE_BACK; sleep 1.6" for x, y in (rows * 3)[:5])
                self.gfx("details", body)
            if want("settings") and lm.get("menu"):
                mx, my = lm["menu"]
                body = "\n".join(f"tap {mx} {my}; sleep 1.6; key KEYCODE_BACK; sleep 1.6" for _ in range(5))
                self.gfx("settings", body)
            if want("subscreens") and lm.get("menu"):
                self.subscreens(lm)
            if want("search") and lm.get("search"):
                sx, sy = lm["search"]
                body = (f"tap {sx} {sy}; sleep 1.5\n" + "\n".join(f"txt {c}; sleep 0.35" for c in "amber") + "\nsleep 1.2\n" +
                        "\n".join("key KEYCODE_DEL; sleep 0.35" for _ in range(5)) + "\nsleep 1.2\nkey KEYCODE_BACK; sleep 1")
                self.gfx("search", body)
                self.ensure_home()

    def subscreens(self, lm):
        mx, my = lm["menu"]
        o = self.sh(f"tap {mx} {my}; sleep 2")
        nodes = self.dump("settings")
        mine = [n for n in nodes if n.get("package") == PKG]
        want = ["Colors & Styles", "Behavior", "Network", "Filtering", "Privacy & Security", "Notifications"]
        found = []
        for w in want:
            n = next((n for n in mine if label(n) == w), None)
            if n:
                found.append((w, ctr(n)))
        self.res["checks"]["subscreens"] = [w for w, _ in found]
        if not found:
            self.log(f"subscreens: none found {[label(n) for n in mine if label(n)][:15]}")
            self.sh("key KEYCODE_BACK; sleep 1"); return
        body = "\n".join(f"tap {x} {y}; sleep 1.8; key KEYCODE_BACK; sleep 1.6" for _, (x, y) in found)
        self.gfx("subscreens", body)
        self.sh("key KEYCODE_BACK; sleep 1.2")
        self.ensure_home()

    # ---- traces
    def perfetto_cfg(self, ms):
        return f'''buffers {{ size_kb: 98304 fill_policy: RING_BUFFER }}
buffers {{ size_kb: 4096 fill_policy: RING_BUFFER }}
data_sources {{ config {{ name: "linux.ftrace" target_buffer: 0 ftrace_config {{
  ftrace_events: "sched/sched_switch" ftrace_events: "sched/sched_wakeup" ftrace_events: "sched/sched_waking"
  ftrace_events: "sched/sched_blocked_reason" ftrace_events: "power/cpu_frequency" ftrace_events: "task/task_newtask"
  ftrace_events: "task/task_rename" ftrace_events: "block/block_rq_issue" ftrace_events: "block/block_rq_complete"
  atrace_categories: "am" atrace_categories: "wm" atrace_categories: "gfx" atrace_categories: "view" atrace_categories: "dalvik"
  atrace_categories: "binder_driver" atrace_categories: "input" atrace_categories: "res" atrace_categories: "ss"
  atrace_categories: "aidl" atrace_categories: "database" atrace_categories: "pm" atrace_categories: "bionic"
  atrace_apps: "{PKG}" buffer_size_kb: 16384 drain_period_ms: 250 }} }} }}
data_sources {{ config {{ name: "linux.process_stats" target_buffer: 1 process_stats_config {{ scan_all_processes_on_start: true }} }} }}
data_sources {{ config {{ name: "android.surfaceflinger.frametimeline" }} }}
duration_ms: {ms}
'''

    def trace(self, name, body, prep="", ms=12000, perf=True):
        """a system trace (perfetto; atrace on the S9) and a simpleperf profile of Athena while [body] runs"""
        dev_s9 = self.a.dev == "s9"
        sec = ms // 1000
        pf = f"{D}/perf-{name}.data"
        sp = (f"simpleperf record --app {PKG} -e cpu-clock -f 1000 -g --duration {sec} -o {pf} >{D}/sp-{name}.log 2>&1 &\nsleep 1.5\n"
              if perf else "")
        if dev_s9:
            tr = f"{D}/atrace-{name}.txt"
            start = (f"atrace --async_start -c -b 24576 -a {PKG} sched freq idle am wm gfx view dalvik binder_driver input res ss "
                     f"aidl database pm disk >/dev/null 2>&1\n")
            stop = f"atrace --async_stop -z -o {tr} >/dev/null 2>&1\n"
        else:
            tr = f"/data/misc/perfetto-traces/uis-{name}.pftrace"
            cfgp = "/data/misc/perfetto-configs/uis.pbtxt"
            start = (f"cat > {cfgp} <<'EOF'\n{self.perfetto_cfg(ms + 3000)}EOF\n"
                     f"rm -f {tr}; perfetto --txt -c {cfgp} -o {tr} --background > {D}/pf.pid 2>{D}/pf.err\nsleep 2\n")
            stop = f"while kill -0 $(cat {D}/pf.pid) 2>/dev/null; do sleep 0.5; done\n"
        s = (f"mkdir -p {D}; {prep}\n{start}{sp}{body}\nsleep 1\n"
             f"while pidof simpleperf >/dev/null; do sleep 0.5; done\n{stop}"
             f"ls -l {tr} {pf} 2>&1; cat {D}/sp-{name}.log 2>/dev/null | tail -3; cat {D}/pf.err 2>/dev/null | tail -3")
        o = self.sh(s, sec + 120)
        self.raw(f"trace-{name}.txt", o)
        self.log(f"trace {name}: {o.strip()[-300:]}")
        loc = os.path.join(self.out, "traces", os.path.basename(tr))
        self.dev.pull(tr, loc)
        rec = {"trace": os.path.basename(tr) if os.path.exists(loc) else None}
        if perf:
            pl = os.path.join(self.out, "traces", f"perf-{name}.data")
            self.dev.pull(pf, pl)
            rep = self.sh(f"simpleperf report -i {pf} --comms {PKG} --sort symbol --children --percent-limit 0.3 2>&1 | head -400; "
                          f"echo ===ALL; simpleperf report -i {pf} --sort comm --percent-limit 0.5 2>&1 | head -60; "
                          f"echo ===SELF; simpleperf report -i {pf} --comms {PKG} --sort dso,symbol --percent-limit 0.3 2>&1 | head -200", 300)
            open(os.path.join(self.out, "traces", f"perf-{name}-report.txt"), "w").write(rep)
            rec["perf"] = os.path.exists(pl)
        self.res["traces"][name] = rec
        self.save()

    def traces(self):
        nodes = self.ensure_home()
        lm = self.home_landmarks(nodes) if nodes else None
        names = self.a.trace_only.split(",") if self.a.trace_only else ["cold", "return", "nav", "warm"]
        if True:
            if "nav" in names and lm:
                # screen changes: app details and Settings opened and closed, then a Settings sub-screen
                rows = lm.get("rows", [])[1:3] or lm.get("rows", [])
                body = "\n".join(f"tap {x} {y}; sleep 1.6; key KEYCODE_BACK; sleep 1.6" for x, y in rows[:2])
                body += f"\ntap {lm['menu'][0]} {lm['menu'][1]}; sleep 1.6; key KEYCODE_BACK; sleep 1.6"
                body += f"\ntap {lm['search'][0]} {lm['search'][1]}; sleep 1.2\n" + "\n".join(f"txt {c}; sleep 0.35" for c in "amb") + \
                    "\nsleep 1\n" + "\n".join("key KEYCODE_DEL; sleep 0.35" for _ in range(3)) + "\nsleep 0.8\nkey KEYCODE_BACK; sleep 1"
                self.trace("nav", body, ms=16000)
                self.ensure_home()
            if "warm" in names and lm:
                self.sh("home; sleep 25")
                self.trace("warm", f"am start -W -n {COMP} 2>&1; sleep 4", ms=8000)
                self.ensure_home()
        if "cold" not in names:
            return
        # cold start: the process is killed first, the profiler waits for the new one
        self.trace("cold", f"am start -W -n {COMP} 2>&1; sleep 6", prep=f"am force-stop {PKG}; sleep 1", ms=10000)
        if not self.vpn_up():
            self.start_vpn()
        if lm and "return" in names:
            self.ensure_home()
            # a return after mem-gpu closed the hidden UI, and the first scroll
            self.sh("home; sleep 25")
            self.trace("return", f"am start -W -n {COMP} 2>&1; sleep 1.2\n" + self.fling_body(lm, n=3, gap=1.2), ms=14000)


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


# ---------------------------------------------------------------- logs screen (emulator)
def logs_phase(R):
    R.ds_set({"premiumUnlocked": True, "logs": True, "isFirstTimeRunning": False, "dontShowHelp": True})
    R.put_logs(R.a.log_rows)
    R.sh(f"am start -W -n {COMP} >/dev/null; sleep 6")
    if not R.start_vpn():
        R.log("logs: VPN not up")
    nodes = R.ensure_home()
    if not nodes:
        return
    lm = R.home_landmarks(nodes)
    R.res["logs_menu"] = True

    def open_logs():
        for i in range(3):
            o = R.sh(f"tap {lm['menu'][0]} {lm['menu'][1]}; sleep 1.5")
            ns = R.dump("menu")
            n = next((n for n in ns if n.get("package") == PKG and label(n) == "Logs"), None)
            if n:
                R.sh(f"tap {ctr(n)[0]} {ctr(n)[1]}; sleep 3")
                ns = R.dump("logs")
                if any(label(x) == "Packets" for x in ns):
                    return ns
            R.sh("key KEYCODE_BACK; sleep 1")
            R.ensure_home()
        return None

    # live traffic, so the list gets new rows while it is shown: a DNS name every 0.3 s from the shell uid
    traffic = (f"(i=0; while [ $i -lt 400 ]; do ping -c1 -W1 n$i.uismooth-probe.example.com >/dev/null 2>&1; i=$((i+1)); "
               f"sleep 0.3; done) >/dev/null 2>&1 &")
    for r in range(R.a.reps):
        t0 = time.time()
        R.sh(f"home; sleep 2; am start -W -n {COMP} >/dev/null; sleep 2")
        ns = R.ensure_home() and open_logs()
        R.res["checks"].setdefault("logs_open_s", []).append(round(time.time() - t0, 1))
        if not ns:
            R.log("Logs screen not reached"); continue
        lst = next((n for n in ns if n.get("package") == PKG and n.get("scrollable") == "true"), None)
        if not lst:
            continue
        llm = {"list": lst["b"]}
        tabs = [(label(n), ctr(n)) for n in ns if n.get("package") == PKG and label(n) in ("DNS", "Packets", "Stats") and n["b"][3] < R.H * 0.35]
        R.gfx("logs", traffic + "\nsleep 1\n" + R.fling_body(llm, n=5))
        if len(tabs) >= 2:
            body = "\n".join(f"tap {x} {y}; sleep 1.5" for _, (x, y) in (tabs[::-1] + tabs) * 2)
            R.gfx("logs_tabs", body)
        if r == 0 and R.a.traces:
            R.trace("logs", traffic + "\nsleep 0.5\n" + R.fling_body(llm, n=3, gap=1.2), ms=12000)
        R.sh("key KEYCODE_BACK; sleep 1.5")


# ---------------------------------------------------------------- merge
def stats(vals):
    vals = [v for v in vals if isinstance(v, (int, float))]
    if not vals:
        return None
    vals.sort()
    q = lambda p: vals[min(len(vals) - 1, int(round(p * (len(vals) - 1))))]
    return {"n": len(vals), "median": statistics.median(vals), "p10": q(.1), "p90": q(.9), "min": vals[0], "max": vals[-1],
            "mean": round(statistics.mean(vals), 1), "sd": round(statistics.pstdev(vals), 1)}


def merge(d):
    groups = {}
    for s in sorted(glob.glob(os.path.join(d, "**", "summary.json"), recursive=True)):
        j = json.load(open(s))
        key = (j.get("variant"), j.get("dev"), j.get("api") or j.get("device", {}).get("sdk"))
        g = groups.setdefault(key, {"starts": {}, "jank": {}, "files": []})
        g["files"].append(s)
        for k, rs in j.get("starts", {}).items():
            g["starts"].setdefault(k, []).extend(rs)
        for k, rs in j.get("jank", {}).items():
            g["jank"].setdefault(k, []).extend(rs)
    lines = ["## start-up (ms; median [p10-p90] min-max, n)", "",
             "| variant | dev/api | kind | TotalTime | WaitTime | Fully drawn | launch states |", "|---|---|---|---|---|---|---|"]
    out = {}
    fmt = lambda s: "-" if not s else f"{s['median']:g} [{s['p10']:g}-{s['p90']:g}] {s['min']:g}-{s['max']:g}, n={s['n']}"
    for key in sorted(groups, key=lambda k: (str(k[2]), str(k[1]), str(k[0]))):
        g = groups[key]
        for kind in ("cold", "warm", "hot", "back"):
            rs = [r for r in g["starts"].get(kind, []) if not r.get("refused")]
            if not rs:
                continue
            st = {m: stats([r.get(m) for r in rs]) for m in ("total", "wait", "fully")}
            states = {}
            for r in rs:
                states[r.get("state")] = states.get(r.get("state"), 0) + 1
            out.setdefault(str(key), {})[kind] = st
            lines.append(f"| {key[0]} | {key[1]}/{key[2]} | {kind} | {fmt(st['total'])} | {fmt(st['wait'])} | {fmt(st['fully'])} | {states} |")
    lines += ["", "## frames (per scenario: median over repetitions; janky % and percentiles from gfxinfo, fs_* from framestats)", "",
              "| variant | dev/api | scenario | reps | frames | janky % | p50 | p90 | p95 | p99 | fs_p90 | fs_max | slow UI | deadline missed |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for key in sorted(groups, key=lambda k: (str(k[2]), str(k[1]), str(k[0]))):
        g = groups[key]
        for sc, rs in sorted(g["jank"].items()):
            rs = [r for r in rs if not r.get("refused") and r.get("frames")]
            if not rs:
                continue
            md = lambda k: (lambda s: "-" if not s else (f"{s['median']:g}" + (f" ({s['min']:g}-{s['max']:g})" if s['n'] > 1 else "")))(stats([r.get(k) for r in rs]))
            out.setdefault(str(key), {})[f"jank_{sc}"] = {k: stats([r.get(k) for r in rs]) for k in
                                                       ("frames", "janky_pct", "p50", "p90", "p95", "p99", "fs_p90", "fs_max")}
            lines.append(f"| {key[0]} | {key[1]}/{key[2]} | {sc} | {len(rs)} | {md('frames')} | {md('janky_pct')} | {md('p50')} | {md('p90')} | "
                         f"{md('p95')} | {md('p99')} | {md('fs_p90')} | {md('fs_max')} | {md('slow_ui')} | {md('deadline_missed')} |")
    txt = "\n".join(lines) + "\n"
    print(txt)
    open(os.path.join(d, "merged.md"), "w").write(txt)
    json.dump(out, open(os.path.join(d, "merged.json"), "w"), indent=1)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fetch")
    ap.add_argument("--merge")
    ap.add_argument("--dev", default="adb", choices=["adb", "s9"])
    ap.add_argument("--apk")
    ap.add_argument("--variant")
    ap.add_argument("--lists")
    ap.add_argument("--dummies", default="")
    ap.add_argument("--dummy-n", type=int, default=150)
    ap.add_argument("--out")
    ap.add_argument("--n", type=int, default=10, help="starts of each kind")
    ap.add_argument("--reps", type=int, default=3, help="repetitions of each frame scenario")
    ap.add_argument("--log-rows", type=int, default=20000)
    ap.add_argument("--only", default="", help="frame scenarios to run (comma list)")
    ap.add_argument("--skip", default="", help="phases to skip: cold,warm,hot,jank,traces,logs")
    ap.add_argument("--traces", type=int, default=1)
    ap.add_argument("--compile", default="speed-profile", help="ART compiler filter after the profile is installed")
    ap.add_argument("--trace-only", default="", help="only these traces: nav,warm")
    a = ap.parse_args()
    if a.fetch:
        fetch(a.fetch); return
    if a.merge:
        merge(a.merge); return
    R = Run(a)
    skip = set(a.skip.split(","))
    R.log(f"START {json.dumps({k: v for k, v in vars(a).items()})}")
    R.screen()
    if a.dev == "adb":
        R.setup_emulator()
    else:
        R.sh(f"mkdir -p {D}")
        R.res["device"] = {"model": R.sh("getprop ro.product.model").strip(), "sdk": R.sh("getprop ro.build.version.sdk").strip()}
        R.res["checks"]["dexopt"] = re.findall(r"status=([\w-]+)\] \[reason=([\w-]+)",
                                               R.sh(f"dumpsys package dexopt | grep -A2 '\\[{PKG}\\]'"))
    R.res["version"] = R.sh(f"dumpsys package {PKG} | grep -m2 -E 'versionName|lastUpdateTime'").strip()
    R.save("running")
    if "cold" not in skip:
        R.starts("cold", a.n)
    if not R.vpn_up():
        R.ensure_home()
        R.res["checks"]["vpn_started"] = R.start_vpn()
    if not R.vpn_up():
        R.save("fail: vpn"); return
    R.ensure_home()
    if "warm" not in skip:
        R.starts("warm", a.n)
    if "hot" not in skip:
        R.starts("hot", a.n)
    if "back" not in skip:
        R.starts("back", a.n)
        R.ensure_home()
    if "jank" not in skip:
        R.jank_all(a.reps)
    if "traces" not in skip and a.traces:
        R.traces()
    if "logs" not in skip and a.dev == "adb":
        logs_phase(R)
    R.res["checks"]["vpn_up_end"] = R.vpn_up()
    R.res["crash"] = R.sh("logcat -b crash -d | tail -40")
    R.save("ok")
    R.log("FINISH")


if __name__ == "__main__":
    main()

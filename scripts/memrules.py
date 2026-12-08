#!/usr/bin/env python3
"""Athena's blocklist rules in memory and the blocklist auto-update schedule, before and after branch mem-rules.

--fetch DIR      downloads HaGeZi Pro and Pro++ (adblock format) once per run, so every job loads the same files.
--mode mem       per emulator, for "pro" (Pro) and then "proplus" (Pro + Pro++): the lists and files/hosts.json pushed
                 as root -> VPN started without the UI (the process starts with it) -> dumpsys meminfo every 0.5 s while
                 it starts -> steady state with the VPN on (also after a GC forced by SIGUSR1) -> two reloads of changed
                 list files while the VPN runs (the list files changed on disk, downloads refused by an iptables rule for
                 Athena's uid, the auto-update's job run with `cmd jobscheduler run -f`), sampled every 0.5 s by
                 dumpsys meminfo and every 0.1 s by /proc/<pid>/smaps_rollup -> VPN off, 30 s, and after a forced GC.
--mode sched     WorkManager's database and `dumpsys jobscheduler` after: a fresh install and the first start, a restart,
                 the interval set to 6 h, auto-update off, and a fresh install with auto-update off before its first start
                 (as the switch leaves it: off, nothing queued); then whether opening the app downloads an unchanged list
                 again (list file time and ETag record across two openings).
"""
import argparse, json, os, re, shlex, sqlite3, statistics, subprocess, sys, threading, time, urllib.parse, urllib.request

PKG = "com.kin.athena"
D = "/data/local/tmp/mr"
UA = "athena-test-farm (CI for github.com/Kin69/Athena)"
PRO = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
PROPLUS = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"
CONFS = {"pro": [PRO], "proplus": [PRO, PROPLUS]}
CLIENT = f"{PKG}/com.kin.athena.service.vpn.service.VpnConnectionClient"
ACTIVITY = f"{PKG}/com.kin.athena.presentation.MainActivity"
BLOCKED = ["pagead2.googlesyndication.com", "googleads.g.doubleclick.net", "securepubads.g.doubleclick.net"]
CONTROL = ["www.google.com", "github.com"]


def jenc(u):
    return urllib.parse.quote_plus(u)


def fetch(d):
    os.makedirs(d, exist_ok=True)
    meta = {}
    for u in (PRO, PROPLUS):
        for i in range(4):
            try:
                req = urllib.request.Request(u, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=120) as r:
                    b = r.read()
                    meta[u] = {"etag": r.headers.get("ETag"), "bytes": len(b), "lines": b.count(b"\n")}
                open(os.path.join(d, jenc(u)), "wb").write(b)
                break
            except Exception as e:
                print(f"fetch {u} try {i}: {e!r}", flush=True)
                time.sleep(10)
    json.dump(meta, open(os.path.join(d, "meta.json"), "w"), indent=1)
    print(meta)


ap = argparse.ArgumentParser()
ap.add_argument("--fetch")
ap.add_argument("--mode", choices=["mem", "sched"])
ap.add_argument("--apk")
ap.add_argument("--build")
ap.add_argument("--lists")
ap.add_argument("--out")
A = ap.parse_args()
if A.fetch:
    fetch(A.fetch)
    sys.exit(0)

OUT = os.path.abspath(A.out)
for sub in ("", "meminfo", "raw"):
    os.makedirs(os.path.join(OUT, sub), exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
RES = {"build": A.build, "mode": A.mode, "api": os.environ.get("FARM_API"), "rep": os.environ.get("FARM_REP"),
       "gh_run": os.environ.get("GITHUB_RUN_ID")}


def log(msg):
    line = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    TL.write(line + "\n")
    TL.flush()


def adb(cmd, to=60):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb(f"su 0 sh -c {shlex.quote(cmd)}", to)


def adbx(args, to=300):
    try:
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def save():
    json.dump(RES, open(os.path.join(OUT, "summary.json"), "w"), indent=1)


def finish(status):
    RES["status"] = status
    save()
    log(f"FINISH {status}")
    sys.exit(0)


def pid():
    m = re.findall(r"\d+", root(f"pidof {PKG}", 20))
    return m[0] if m else None


def uid():
    m = re.search(rf"package:{re.escape(PKG)} uid:(\d+)", adb(f"pm list packages -U {PKG}"))
    return m.group(1) if m else None


DD = f"/data/data/{PKG}"


def fix_owner():
    # The app's owner and its full SELinux context (with its MLS categories) on everything put there as root
    root(f"for d in files files/datastore; do [ -d {DD}/$d ] && chown -R $(stat -c %u:%g {DD}) {DD}/$d && "
         f"chcon -R $(stat -c %C {DD}) {DD}/$d; done")


def put_file(rel, local):
    tmp = f"{D}/put"
    adbx(["push", local, tmp])
    r = root(f"mkdir -p $(dirname {DD}/{rel}) && cp {tmp} {DD}/{rel} && rm {tmp} && ls -ln {DD}/{rel}")
    log(f"put {rel}: {r[-160:]}")


def kill():
    # Not in front first: Android restarts a killed process whose activity is on top (seen on API 36), and that one
    # would hold the settings and write them back over the file edited here
    adb("input keyevent KEYCODE_HOME")
    time.sleep(1)
    first = p = pid()
    for _ in range(10):
        if not p:
            break
        root(f"kill -9 {p}")
        time.sleep(2)
        p = pid()
    log(f"killed pid={first}, now {p}")


# ---------------- DataStore (Preferences protobuf: entries appended to the file win) ----------------
def varint(v):
    v &= (1 << 64) - 1
    b = b""
    while True:
        c = v & 0x7F
        v >>= 7
        if v:
            b += bytes([c | 0x80])
        else:
            return b + bytes([c])


def pref_entry(key, value):
    if isinstance(value, bool):
        val = b"\x08" + varint(int(value))
    elif isinstance(value, int):
        val = b"\x20" + varint(value)
    else:
        raise ValueError(value)
    k = key.encode()
    entry = b"\x0a" + varint(len(k)) + k + b"\x12" + varint(len(val)) + val
    return b"\x0a" + varint(len(entry)) + entry


def set_prefs(**kv):
    kill()
    f = os.path.join(OUT, "raw", "prefs-add.bin")
    open(f, "wb").write(b"".join(pref_entry(k, v) for k, v in kv.items()))
    adbx(["push", f, f"{D}/prefs-add.bin"])
    r = root(f"mkdir -p {DD}/files/datastore && cat {D}/prefs-add.bin >> {DD}/files/datastore/settings.preferences_pb && "
             f"ls -ln {DD}/files/datastore")
    fix_owner()
    log(f"settings {kv}: {r[-200:]}")


# ---------------- WorkManager / JobScheduler ----------------
STATES = {0: "ENQUEUED", 1: "RUNNING", 2: "SUCCEEDED", 3: "FAILED", 4: "BLOCKED", 5: "CANCELLED"}


def workdb(tag):
    d = os.path.join(OUT, "raw", f"workdb-{tag}")
    os.makedirs(d, exist_ok=True)
    root(f"rm -rf {D}/wdb && mkdir -p {D}/wdb && cp {DD}/no_backup/androidx.work.workdb* {D}/wdb/ && chmod 644 {D}/wdb/*")
    for f in adb(f"ls {D}/wdb").split():
        adbx(["pull", f"{D}/wdb/{f}", os.path.join(d, f)])
    rows = []
    try:
        con = sqlite3.connect(os.path.join(d, "androidx.work.workdb"))
        q = ("SELECT w.id, w.worker_class_name, w.state, w.interval_duration, w.run_attempt_count, w.last_enqueue_time, "
             "(SELECT group_concat(name) FROM WorkName n WHERE n.work_spec_id = w.id), "
             "(SELECT group_concat(tag) FROM WorkTag t WHERE t.work_spec_id = w.id), "
             "(SELECT system_id FROM SystemIdInfo s WHERE s.work_spec_id = w.id), hex(w.input) FROM WorkSpec w")
        for r in con.execute(q):
            inp = bytes.fromhex(r[9] or "")
            rows.append({"id": r[0][:8], "worker": r[1].split(".")[-1], "state": STATES.get(r[2], r[2]),
                         "interval_min": r[3] // 60000, "attempts": r[4], "enqueued": r[5], "names": r[6], "tags": r[7],
                         "job_id": r[8], "auto_update": b"auto_update" in inp, "queued": b"queued" in inp,
                         "target_lists": b"target_lists" in inp})
        con.close()
    except Exception as e:
        rows.append({"error": repr(e)})
    return rows


def jobs():
    o = adb("dumpsys jobscheduler", 120)
    lines = o.splitlines()
    out = []
    for i, l in enumerate(lines):
        if PKG in l and (re.match(r"\s*JOB (#|\S+:)", l) or "SystemJobService" in l):
            out.append("\n".join(lines[i:i + 6]))
    return out


def sched_snapshot(tag):
    w = workdb(tag)
    j = jobs()
    open(os.path.join(OUT, "raw", f"jobscheduler-{tag}.txt"), "w").write("\n\n".join(j) + "\n")
    live = [r for r in w if r.get("state") in ("ENQUEUED", "RUNNING", "BLOCKED")]
    periodic = [r for r in live if r.get("interval_min")]
    s = {"work": w, "live": len(live), "periodic": [{"interval_min": r["interval_min"], "names": r["names"]} for r in periodic],
         "jobscheduler_jobs": len([x for x in j if re.match(r"\s*JOB (#|\S+:)", x)])}
    RES.setdefault("sched", {})[tag] = s
    log(f"SCHED {tag}: periodic={s['periodic']} live={len(live)} jobs={s['jobscheduler_jobs']} "
        f"work={[(r.get('worker'), r.get('state'), r.get('interval_min'), r.get('names')) for r in w]}")
    save()
    return w


def auto_update_job_id():
    for r in workdb("job-id"):
        if r.get("interval_min") and r.get("state") == "ENQUEUED" and r.get("job_id") is not None:
            return r["job_id"]
    return None


# ---------------- memory ----------------
def meminfo(tag):
    mi = adb(f"dumpsys meminfo {PKG}", 60)
    t = round(time.time(), 2)
    g = lambda rx: (lambda m: int(m.group(1)) if m else None)(re.search(rx, mi))
    dal = re.search(r"^\s*Dalvik Heap\s+([\d\s]+)$", mi, re.M)
    cols = [int(x) for x in dal.group(1).split()] if dal else []
    r = {"t": t, "tag": tag, "pss": g(r"TOTAL PSS:\s+(\d+)") or g(r"^\s*TOTAL\s+(\d+)"), "rss": g(r"TOTAL RSS:\s+(\d+)"),
         "java": g(r"Java Heap:\s+(\d+)"), "native": g(r"Native Heap:\s+(\d+)"), "code": g(r"Code:\s+(\d+)"),
         "heap_size": cols[-3] if len(cols) >= 3 else None, "heap_alloc": cols[-2] if len(cols) >= 3 else None}
    return r, mi


def mem(tag, n=3, gap=5):
    out = []
    for i in range(n):
        r, mi = meminfo(tag)
        open(os.path.join(OUT, "meminfo", f"{tag}-{i}.txt"), "w").write(mi + "\n")
        out.append(r)
        if i < n - 1:
            time.sleep(gap)
    med = {k: statistics.median([o[k] for o in out if o.get(k) is not None]) if any(o.get(k) is not None for o in out) else None
           for k in ("pss", "rss", "java", "native", "heap_size", "heap_alloc")}
    RES.setdefault("mem", {})[tag] = {"median": med, "samples": out}
    log(f"MEM {tag}: {med}")
    save()
    return med


def gc():
    p = pid()
    if p:
        root(f"kill -USR1 {p}")  # ART's signal catcher runs a GC
        time.sleep(6)


class Sampler:
    """dumpsys meminfo as fast as it answers (target 0.5 s) and /proc/<pid>/smaps_rollup every 0.1 s on the device"""

    def __init__(self, tag):
        self.tag, self.rows, self.stop = tag, [], threading.Event()
        self.p = pid()
        root(f"rm -f {D}/roll.txt; (while [ ! -f {D}/roll.stop ]; do echo T $(date +%s.%N); "
             f"grep -E '^(Rss|Pss|Pss_Anon|Anonymous):' /proc/{self.p}/smaps_rollup; sleep 0.1; done > {D}/roll.txt 2>&1 &)", 20)
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop.is_set():
            t0 = time.time()
            try:
                self.rows.append(meminfo(self.tag)[0])
            except Exception as e:
                log(f"sample failed {e!r}")
            self.stop.wait(max(0.0, 0.5 - (time.time() - t0)))

    def end(self):
        self.stop.set()
        self.th.join(90)
        root(f"touch {D}/roll.stop; sleep 0.5; rm -f {D}/roll.stop")
        roll = adb(f"cat {D}/roll.txt", 60)
        open(os.path.join(OUT, "raw", f"roll-{self.tag}.txt"), "w").write(roll + "\n")
        pss = [int(x) for x in re.findall(r"^Pss:\s+(\d+)", roll, re.M)]
        anon = [int(x) for x in re.findall(r"^Pss_Anon:\s+(\d+)", roll, re.M)]
        json.dump(self.rows, open(os.path.join(OUT, "raw", f"samples-{self.tag}.json"), "w"))
        peak = {k: max([r[k] for r in self.rows if r.get(k) is not None], default=None)
                for k in ("pss", "java", "native", "heap_size", "heap_alloc")}
        peak.update({"rollup_pss": max(pss, default=None), "rollup_pss_anon": max(anon, default=None),
                     "rollup_n": len(pss), "meminfo_n": len(self.rows)})
        return peak


def start_vpn():
    r = root(f"am start-foreground-service -n {CLIENT} -a {PKG}.START_VPN --ez {PKG}.vpn.controller.EXTRA_START_FOREGROUND true", 30)
    log(f"start vpn: {r[-200:]}")


def stop_vpn():
    r = root(f"am startservice -n {CLIENT} -a {PKG}.vpn.controller.ACTION_STOP_VPN", 30)
    log(f"stop vpn: {r[-200:]}")


def vpn_up(u):
    o = adb("dumpsys connectivity", 60)
    return any("VPN" in l and re.search(rf"(OwnerUid|EstablishingAppUid): {u}\b", l) for l in o.splitlines() if "NetworkAgentInfo{" in l)


def resolves(name):
    o = adb(f"ping -c 1 -W 3 {name}", 15)
    m = re.search(r"PING \S+ \(([\d.]+)\)", o)
    return m.group(1) if m else None


def dns_check(tag):
    res = {n: resolves(n) for n in BLOCKED + CONTROL}
    blocked = all(res[n] in (None, "0.0.0.0", "127.0.0.1") for n in BLOCKED)
    ok = all(res[n] not in (None, "0.0.0.0") for n in CONTROL)
    RES.setdefault("dns", {})[tag] = {"answers": res, "blocked": blocked, "control_ok": ok}
    log(f"DNS {tag}: blocked={blocked} control_ok={ok} {res}")
    save()
    return blocked and ok


def list_state(urls):
    s = {}
    for u in urls:
        f = f"{DD}/files/{jenc(u)}"
        s[u.rsplit("/", 1)[-1]] = {"mtime": root(f"stat -c %Y {f} 2>/dev/null"), "size": root(f"stat -c %s {f} 2>/dev/null"),
                                   "record": root(f"cat {f}.sha256 2>/dev/null")}
    return s


def configure(conf):
    urls = CONFS[conf]
    kill()
    cfg = {"hosts": {"enabled": True, "automaticRefresh": False,
                     "items": [{"title": u, "location": u, "state": "DENY"} for u in urls], "exceptions": []}}
    p = os.path.join(OUT, "raw", f"hosts-{conf}.json")
    json.dump(cfg, open(p, "w"))
    root(f"rm -f {DD}/files/https*")
    put_file("files/hosts.json", p)
    for u in urls:
        put_file(f"files/{jenc(u)}", os.path.join(A.lists, jenc(u)))
    fix_owner()
    log(f"configured {conf}: {root(f'ls -lnZ {DD}/files')[-600:]}")


def wait_downloaded(urls, limit=240):
    t0 = time.time()
    while time.time() - t0 < limit:
        st = list_state(urls)
        if all(v["record"] for v in st.values()):
            log(f"lists downloaded after {time.time() - t0:.0f} s: {st}")
            return True
        time.sleep(5)
    log(f"lists not downloaded in {limit} s: {list_state(urls)}")
    return False


def jump_time(hours):
    """WorkManager skips a forced run of periodic work that is not due yet, so the clock goes forward past its period"""
    now = int(re.findall(r"\d+", root("date +%s"))[0])
    t = now + hours * 3600
    root(f"settings put global auto_time 0; date @{t} >/dev/null 2>&1 || date $(date -d @{t} +%m%d%H%M%Y.%S)")
    log(f"clock {now} -> {root('date +%s')} (wanted {t})")


def block_downloads(u, on):
    op = "-I" if on else "-D"
    r = root(f"iptables {op} OUTPUT -m owner --uid-owner {u} -p tcp --dport 443 -j REJECT; "
             f"ip6tables {op} OUTPUT -m owner --uid-owner {u} -p tcp --dport 443 -j REJECT; echo done")
    log(f"downloads {'blocked' if on else 'allowed'} for uid {u}: {r[-120:]}")


def reload(conf, k, u):
    urls = CONFS[conf]
    job = auto_update_job_id()
    base = mem(f"pre-reload-{conf}-{k}", n=3, gap=2)
    block_downloads(u, True)
    for url in urls:
        f = f"{DD}/files/{jenc(url)}"
        root(f"echo '! reload {k}' >> {f}")
    fix_owner()
    jump_time(25)
    s = Sampler(f"reload-{conf}-{k}")
    time.sleep(1.5)
    # WorkManager puts its jobs in a JobScheduler namespace on Android 14 and later
    ns = "-n androidx.work.systemjobscheduler " if int(RES["api"] or 0) >= 34 else ""
    r = root(f"cmd jobscheduler run -f {ns}{PKG} {job}", 30) if job is not None else "no job"
    log(f"reload {conf} #{k}: auto-update job {job}: {r[-160:]}")
    time.sleep(40)
    peak = s.end()
    block_downloads(u, False)
    RES.setdefault("reload", {})[f"{conf}-{k}"] = {"job": job, "before": base, "peak": peak,
                                                   "delta": {x: (peak.get(x) - base[x]) if peak.get(x) is not None and base.get(x) is not None else None
                                                             for x in ("pss", "java", "heap_alloc", "heap_size")}}
    log(f"RELOAD {conf} #{k}: before={base} peak={peak}")
    save()


def run_mem():
    u = uid()
    for conf in ("pro", "proplus"):
        configure(conf)
        start_vpn()
        t0 = time.time()
        while time.time() - t0 < 20 and not pid():
            time.sleep(0.2)
        s = Sampler(f"start-{conf}")
        while time.time() - t0 < 60 and not vpn_up(u):
            time.sleep(2)
        RES.setdefault("vpn_up", {})[conf] = vpn_up(u)
        # The first start schedules the auto-update, whose first run downloads the lists at once
        if conf == "pro":
            wait_downloaded(CONFS[conf])
        time.sleep(45)
        RES.setdefault("start_peak", {})[conf] = s.end()
        log(f"START {conf}: {RES['start_peak'][conf]}")
        dns_check(f"on-{conf}")
        mem(f"on-{conf}")
        gc()
        mem(f"on-gc-{conf}")
        for k in (1, 2):
            reload(conf, k, u)
        time.sleep(20)
        mem(f"after-reload-{conf}")
        gc()
        mem(f"after-reload-gc-{conf}")
        dns_check(f"after-reload-{conf}")
        RES.setdefault("lists", {})[conf] = list_state(CONFS[conf])
        stop_vpn()
        time.sleep(30)
        RES.setdefault("vpn_after_stop", {})[conf] = vpn_up(u)
        mem(f"off-{conf}")
        gc()
        mem(f"off-gc-{conf}")
        RES.setdefault("workdb", {})[conf] = workdb(f"end-{conf}")
    finish("ok")


def launch():
    r = adb(f"am start -W -n {ACTIVITY}", 60)
    log(f"launch: {r[-200:]}")


def run_sched():
    launch()
    time.sleep(25)
    sched_snapshot("1-fresh-install")
    kill()
    launch()
    time.sleep(20)
    sched_snapshot("2-restart")
    set_prefs(autoUpdateInterval=6 * 60 * 60 * 1000)
    launch()
    time.sleep(20)
    sched_snapshot("3-interval-6h")
    set_prefs(autoUpdateEnabled=False)
    launch()
    time.sleep(20)
    sched_snapshot("4-auto-update-off")
    kill()
    launch()
    time.sleep(20)
    sched_snapshot("5-auto-update-off-restart")
    # As the switch leaves it: off and nothing queued, as on a fresh install whose settings say off
    adb(f"pm clear {PKG}")
    adb(f"appops set {PKG} ACTIVATE_VPN allow")
    set_prefs(autoUpdateEnabled=False)
    launch()
    time.sleep(20)
    sched_snapshot("6-off-nothing-queued")
    # Opening the app twice with an unchanged list: is it downloaded again?
    set_prefs(autoUpdateEnabled=True)
    configure("pro")
    launch()
    wait_downloaded([PRO], 180)
    time.sleep(15)
    first = list_state([PRO])
    kill()
    time.sleep(3)
    launch()
    time.sleep(40)
    second = list_state([PRO])
    kill()
    launch()
    time.sleep(40)
    third = list_state([PRO])
    RES["redownload"] = {"after_first_open": first, "after_second_open": second, "after_third_open": third,
                         "rewritten_on_second_open": first != second, "rewritten_on_third_open": second != third}
    log(f"REDOWNLOAD {RES['redownload']}")
    sched_snapshot("7-end")
    finish("ok")


log(f"install: {adbx(['install', '-r', '-g', A.apk], 300)[-200:]}")
adb(f"mkdir -p {D}")
root(f"mkdir -p {D} && chmod 777 {D}")
adb(f"appops set {PKG} ACTIVATE_VPN allow")
RES["uid"] = uid()
RES["version"] = re.findall(r"versionName=\S+|versionCode=\d+", adb(f"dumpsys package {PKG}"))[:2]
threading.Thread(target=lambda: subprocess.run(f"adb logcat -v threadtime > {shlex.quote(os.path.join(OUT, 'raw', 'logcat.txt'))} 2>&1",
                                               shell=True), daemon=True).start()
try:
    run_mem() if A.mode == "mem" else run_sched()
except SystemExit:
    raise
except Exception as e:
    import traceback
    log("ERROR " + traceback.format_exc())
    finish(f"error: {e!r}")

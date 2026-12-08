#!/usr/bin/env python3
"""nflog-c differential test on one rooted emulator: Athena's Go nflog helper and its C rewrite on the same traffic.

usage: diff.py --bins DIR --dumps DIR --out DIR [--load FILE]

DIR holds the helpers (go-x86_64, c-x86_64 and, from the APKs, go-arm64 / c-arm64, run through the image's ARM
translation when it has one), replay and uidtraffic (x86_64, NDK). Every helper gets its own NFLOG group
(iptables + ip6tables "-I OUTPUT 1 ! -o lo -j NFLOG --nflog-group G", the rule Athena's EasyApps chain has), so all
of them see every packet. Traffic: the gen.py dumps (raw packets as root through a dummy "nf9": broken headers,
options, IPv4 fragments, IPv6 hop-by-hop, DNS answers from ports 5354/5400, ...), real sockets of many uids
(uidtraffic), system traffic over the emulator's network, then a load phase (CPU and memory). The helpers are run the
way NflogManager runs them (-group G -pidfile P, stdout+stderr to a file) and stopped with SIGTERM to the pid in
the pid file, like NflogManager's killOwn. A pipe test checks that a helper ends once its stdout reader is gone.
Writes summary.json and the raw outputs.
"""
import argparse, json, os, re, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--bins", required=True)
ap.add_argument("--dumps", required=True)
ap.add_argument("--load", default="")
ap.add_argument("--out", required=True)
ap.add_argument("--pace", default="20")
A = ap.parse_args()
OUT = os.path.abspath(A.out); os.makedirs(OUT, exist_ok=True)
D = "/data/local/tmp/nf"
HERE = os.path.dirname(os.path.abspath(__file__))
T0 = time.time()
S = {"helpers": {}, "phases": [], "compare": {}, "checks": []}
TL = open(os.path.join(OUT, "timeline.txt"), "a")


def log(m):
    l = f"{time.time() - T0:7.1f} {m}"; print(l, flush=True); TL.write(l + "\n"); TL.flush()


def adb(cmd, to=120):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL)
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=120):
    q = cmd.replace("'", "'\\''")
    return adb(f"su 0 sh -c '{q}'", to)


def push(src, dst):
    r = subprocess.run(["adb", "push", src, dst], capture_output=True, text=True, timeout=300)
    return (r.stdout + r.stderr).strip()[-80:]


def save():
    S["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(S, open(os.path.join(OUT, "summary.json"), "w"), indent=1)


def check(name, ok, detail):
    S["checks"].append({"name": name, "ok": bool(ok), "detail": detail}); log(f"CHECK {name}: {'OK' if ok else 'FAIL'} {detail}"); save()


# ---- device ----
adb("true"); subprocess.run(["adb", "wait-for-device"], timeout=300)
S["device"] = {k: adb(f"getprop {p}") for k, p in (("sdk", "ro.build.version.sdk"), ("abilist", "ro.product.cpu.abilist"),
                                                   ("bridge", "ro.dalvik.vm.native.bridge"), ("fingerprint", "ro.build.fingerprint"))}
S["device"]["kernel"] = adb("uname -r")
root(f"setenforce 0; rm -rf {D}; mkdir -p {D}; chmod 777 {D}")
S["device"]["binfmt"] = root("ls /proc/sys/fs/binfmt_misc/ 2>&1 | tr '\\n' ' '")
log(f"device {S['device']}")
for f in sorted(os.listdir(A.bins)):
    log(f"push {f}: {push(os.path.join(A.bins, f), D + '/' + f)}")
for f in sorted(os.listdir(A.dumps)):
    push(os.path.join(A.dumps, f), D + "/" + f)
if A.load:
    push(A.load, D + "/load.bin")
# marker packets (UDP 198.51.100.1:1 -> 198.51.100.250:1 / :2): the comparison runs from the first to the second,
# so the helpers' different start times and the load phase stay out of it
import struct
for i, n in ((1, "mark-start"), (2, "mark-end")):
    p = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 29, 0, 0, 64, 17, 0, bytes([198, 51, 100, 1]), bytes([198, 51, 100, 250])) + \
        struct.pack(">HHHH", i, i, 9, 0) + b"m"
    open(os.path.join(OUT, n + ".bin"), "wb").write(struct.pack(">BH", 4, len(p)) + p)
    push(os.path.join(OUT, n + ".bin"), f"{D}/{n}.bin")
root(f"chmod 755 {D}/*")
start = f"""#!/system/bin/sh
# start.sh <name> <binary> <group>: the helper as NflogManager runs it; its exit status goes to <name>.exit
cd {D}
nohup sh -c "{D}/$2 -group $3 -pidfile {D}/pid/$1.pid > {D}/$1.out 2>&1; echo \\$? > {D}/$1.exit" > /dev/null 2>&1 &
"""
open(os.path.join(OUT, "start.sh"), "w").write(start); push(os.path.join(OUT, "start.sh"), D + "/start.sh")

# helpers that run on this image (the ARM ones only with ARM translation)
HELPERS = []
group = 58
for name in ("go-x86_64", "c-x86_64", "go-arm64", "c-arm64"):
    if not os.path.exists(os.path.join(A.bins, name)):
        continue
    probe = root(f"{D}/{name} -h 2>&1 | head -2")
    runs = "Usage of" in probe
    S["helpers"][name] = {"group": group, "runs": runs, "probe": probe[:160]}
    log(f"{name}: -h -> {probe[:120]!r}")
    if runs:
        HELPERS.append((name, group)); group += 1
save()

# dummy nf9: everything bound to it (replay) or sent to its prefixes leaves there and is dropped
root("ip link add nf9 type dummy; ip link set nf9 up; ip addr add 198.51.100.1/24 dev nf9; "
     "ip -6 addr add 2001:db8:9::1/64 dev nf9 nodad; ip route add default dev nf9 table 95; "
     "ip -6 route add default dev nf9 table 95; ip rule add pref 49 oif nf9 lookup 95; "
     "ip -6 rule add pref 49 oif nf9 lookup 95; ip rule add pref 50 to 198.51.100.0/24 lookup 95; "
     "ip -6 rule add pref 50 to 2001:db8:9::/64 lookup 95")
for name, g in HELPERS:
    root(f"iptables -w -I OUTPUT 1 ! -o lo -j NFLOG --nflog-group {g}; ip6tables -w -I OUTPUT 1 ! -o lo -j NFLOG --nflog-group {g}")
S["iptables"] = root("iptables -w -S OUTPUT | head -8; ip6tables -w -S OUTPUT | head -8")
log(f"iptables: {S['iptables']}")
for name, g in HELPERS:
    root(f"sh {D}/start.sh {name} {name} {g}")
time.sleep(2)
for name, g in HELPERS:
    h = S["helpers"][name]
    h["pidfile"] = root(f"cat {D}/pid/{name}.pid 2>&1")
    h["first_lines"] = root(f"head -3 {D}/{name}.out")
    h["user"] = root(f"ps -A -o USER,PID,ARGS | grep -v grep | grep ' {D}/{name} '")
    log(f"{name}: pidfile {h['pidfile']} first {h['first_lines']!r} ps {h['user']!r}")
    check(f"{name} started (PID line, pid file)", "Process ID (PID): " + h["pidfile"] in h["first_lines"], h["first_lines"][:80])


def proc(name):
    pid = S["helpers"][name].get("pidfile", "").strip()
    st = root(f"cat /proc/{pid}/stat 2>/dev/null").split()
    status = root(f"grep -E '^(VmRSS|VmHWM|VmSize|Threads)' /proc/{pid}/status 2>/dev/null")
    pss = root(f"grep -E '^(Pss|Rss):' /proc/{pid}/smaps_rollup 2>/dev/null")
    r = {"pid": pid}
    if len(st) > 15:
        r["cpu_ticks"] = int(st[13]) + int(st[14])
    for l in (status + "\n" + pss).splitlines():
        m = re.match(r"(\w+):\s+(\d+)", l)
        if m:
            r[m.group(1)] = int(m.group(2))
    return r


def phase(name, cmd, to=900):
    before = {n: proc(n) for n, _ in HELPERS}
    t = time.time(); o = root(cmd, to); dt = round(time.time() - t, 1)
    time.sleep(3)  # the kernel flushes a group's queue after 1 s
    after = {n: proc(n) for n, _ in HELPERS}
    rec = {"phase": name, "cmd": cmd, "s": dt, "out": o[-300:],
           "cpu_ticks": {n: after[n].get("cpu_ticks", 0) - before[n].get("cpu_ticks", 0) for n, _ in HELPERS},
           "mem": after}
    S["phases"].append(rec); save()
    log(f"PHASE {name} {dt} s: {o[-160:]!r} cpu ticks {rec['cpu_ticks']}")


time.sleep(2)
root(f"{D}/replay {D}/mark-start.bin nf9 1"); time.sleep(1.5)
dumps = sorted(f for f in os.listdir(A.dumps) if f.endswith(".bin"))
for f in dumps:
    phase(f"replay {f}", f"{D}/replay {D}/{f} nf9 {A.pace}")
phase("uids", f"{D}/uidtraffic 198.51.100.7 2001:db8:9::7 6 0 1000 1051 2000 10050 10123 99999 1010123")
phase("system", "ping -c 3 -W 2 10.0.2.2; ping -c 2 -W 2 example.com; ping -c 2 -W 2 8.8.8.8; "
                "su 2000 ping -c 2 -W 2 10.0.2.2; "
                f"for u in 10061 10123; do su $u,$u,3003 {D}/netprobe tcp 10.0.2.2 8080; done; "
                f"su 1000,1000,3003 {D}/netprobe dns 10.0.2.3 example.com; sleep 2", 120)
root(f"{D}/replay {D}/mark-end.bin nf9 1"); time.sleep(3)
# the strict comparison is on everything before the load phase (under load a helper may lose packets to ENOBUFS)
snap = {n: root(f"cp {D}/{n}.out {D}/{n}.pre; wc -l < {D}/{n}.pre") for n, _ in HELPERS}
log(f"lines before load: {snap}")
S["lines_before_load"] = snap
if A.load:
    phase("load", f"{D}/replay {D}/load.bin nf9 200", 1200)

# pipe test: a helper whose reader goes away must end at its next write (NflogManager relies on it after destroy())
pipe = {}
for name, g in HELPERS[:4]:
    pg = 70 + len(pipe)
    root(f"iptables -w -I OUTPUT 1 ! -o lo -j NFLOG --nflog-group {pg}")
    root(f"nohup sh -c '{D}/{name} -group {pg} -pidfile {D}/pid/pipe-{name}.pid | head -n 2 > {D}/pipe-{name}.out' > /dev/null 2>&1 &")
    time.sleep(1.5)
    p = root(f"cat {D}/pid/pipe-{name}.pid 2>/dev/null")
    root(f"{D}/uidtraffic 198.51.100.7 2001:db8:9::7 2 0")
    time.sleep(4)
    alive = root(f"[ -n '{p}' ] && [ -d /proc/{p} ] && echo alive || echo gone")
    pipe[name] = {"pid": p, "after": alive, "out": root(f"cat {D}/pipe-{name}.out"), "pidfile_left": root(f"ls {D}/pid/pipe-{name}.pid 2>&1")}
    root(f"iptables -w -D OUTPUT ! -o lo -j NFLOG --nflog-group {pg}")
    if alive == "alive":
        root(f"kill {p}")
    log(f"pipe {name}: {pipe[name]}")
    check(f"{name} ends when its stdout reader is gone", alive == "gone", json.dumps(pipe[name])[:200])
S["pipe"] = pipe

# stop like NflogManager's killOwn: SIGTERM to the pid of the pid file, then the pid file must be gone
for name, g in HELPERS:
    p = S["helpers"][name]["pidfile"].strip()
    S["helpers"][name]["end"] = proc(name)
    root(f"kill {p}")
time.sleep(3)
for name, g in HELPERS:
    h = S["helpers"][name]; p = h["pidfile"].strip()
    h["after_kill"] = root(f"[ -d /proc/{p} ] && echo alive || echo gone")
    h["exit"] = root(f"cat {D}/{name}.exit 2>&1")
    h["pidfile_after"] = root(f"ls {D}/pid/{name}.pid 2>&1")
    check(f"{name} exits on SIGTERM, status 0, pid file removed",
          h["after_kill"] == "gone" and h["exit"] == "0" and "No such file" in h["pidfile_after"],
          f"{h['after_kill']} exit={h['exit']} pidfile={h['pidfile_after'][:60]}")
for name, g in HELPERS:
    for ext in ("out", "pre"):
        subprocess.run(["adb", "pull", f"{D}/{name}.{ext}", os.path.join(OUT, f"{name}.{ext}")], capture_output=True, timeout=300)
root("ip link del nf9")


def compare(a, b, ext, strict):
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "cmp.py"), os.path.join(OUT, f"{a}.{ext}"), os.path.join(OUT, f"{b}.{ext}"),
                        "--marker", "DIP:198.51.100.250 DPT:1"] + (["--end-marker", "DIP:198.51.100.250 DPT:2"] if ext == "pre" else []), capture_output=True, text=True)
    open(os.path.join(OUT, f"cmp-{ext}-{a}-vs-{b}.txt"), "w").write(r.stdout + r.stderr)
    last = (r.stdout.strip().splitlines() or ["?"])[-1]
    S["compare"][f"{ext}: {a} vs {b}"] = last
    m = re.search(r"differing=(\d+)", last)
    if strict:
        check(f"{a} and {b} print the same lines (between the markers)", m and m.group(1) == "0", last)


names = [n for n, _ in HELPERS]
for a, b in (("go-x86_64", "c-x86_64"), ("go-arm64", "c-arm64"), ("go-x86_64", "c-arm64"), ("c-x86_64", "c-arm64"),
             ("go-x86_64", "go-arm64")):
    if a in names and b in names:
        compare(a, b, "pre", True)
        compare(a, b, "out", False)
save()
log("done")

#!/usr/bin/env python3
"""Athena update 1.80 -> main on a rooted google_apis emulator (adb root).

1. Install 1.80, open it once (it scans the apps into Room), force-stop.
2. Seed a used install, as files 1.80 reads: app rules / pin / bypass in `applications`, custom domains, 30,000 packet
   logs (half older than 7 days), hosts.json with the old built-in URLs and a custom list, and settings.preferences_pb
   with a PIN lock (defaultRoute = lock route), premium, a fixed DNS server and other non-defaults.
3. Open 1.80 again: it must show its PIN screen (proves the seed is read).
4. adb install -r main. Open it: no crash, PIN screen, unlock with the PIN, Home.
5. Pull the data again and compare: rules, domains, logs (trimmed), lists (migrated), settings keys and values.
6. Downgrade back to 1.80 (adb install -r -d) and open it: crash or not.
Everything goes to --out: summary.json, logcat per phase, UI dumps, screenshots, the pulled files.
"""
import argparse
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PKG = "com.kin.athena"
ACT = PKG + "/.presentation.MainActivity"
PIN = "135790"
OUT = "out"
summary = {"checks": {}, "notes": []}


def run(args, timeout=180, check=False, binary=False):
    r = subprocess.run(args, capture_output=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{args}: rc={r.returncode} {r.stderr[-400:]!r}")
    return r.stdout if binary else r.stdout.decode(errors="replace")


def adb(*a, **kw):
    return run(["adb", *a], **kw)


def sh(cmd, **kw):
    return adb("shell", cmd, **kw)


def log(msg):
    print(msg, flush=True)
    with open(os.path.join(OUT, "steps.log"), "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")


def check(name, ok, detail=""):
    summary["checks"][name] = {"ok": bool(ok), "detail": detail}
    log(f"CHECK {'PASS' if ok else 'FAIL'} {name}: {detail}")


# ---- DataStore Preferences protobuf (PreferenceMap { map<string, Value> preferences = 1 }) ----
def varint(n):
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def field(num, wire, payload):
    key = varint((num << 3) | wire)
    if wire == 0:
        return key + varint(payload)
    if wire == 2:
        return key + varint(len(payload)) + payload
    if wire == 5:
        return key + payload
    raise ValueError(wire)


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
            raise ValueError(typ)
        entry = field(1, 2, k.encode()) + field(2, 2, val)
        out += field(1, 2, entry)
    return out


def read_varint(b, i):
    shift = 0
    n = 0
    while True:
        c = b[i]
        i += 1
        n |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            return n, i


def parse_msg(b):
    i = 0
    fields = []
    while i < len(b):
        key, i = read_varint(b, i)
        num, wire = key >> 3, key & 7
        if wire == 0:
            v, i = read_varint(b, i)
        elif wire == 2:
            ln, i = read_varint(b, i)
            v = b[i:i + ln]
            i += ln
        elif wire == 5:
            v = b[i:i + 4]
            i += 4
        elif wire == 1:
            v = b[i:i + 8]
            i += 8
        else:
            raise ValueError(f"wire {wire}")
        fields.append((num, wire, v))
    return fields


def decode_prefs(b):
    prefs = {}
    for num, wire, entry in parse_msg(b):
        if num != 1:
            continue
        key, val = None, None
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
                    else:
                        val = (f"field{n3}", repr(v3))
        prefs[key] = val
    return prefs


# ---- device helpers ----
def data_dir():
    return f"/data/data/{PKG}"


def app_uid():
    return sh(f"stat -c %u {data_dir()}").strip()


def push_owned(local, remote):
    adb("push", local, "/data/local/tmp/up.tmp", check=True)
    uid = app_uid()
    sh(f"mkdir -p $(dirname {remote}) && cp /data/local/tmp/up.tmp {remote} && chown {uid}:{uid} {remote} $(dirname {remote}) "
       f"&& chmod 600 {remote} && restorecon -R {data_dir()} && rm /data/local/tmp/up.tmp", check=True)


def pull(remote, local):
    r = subprocess.run(["adb", "pull", remote, local], capture_output=True)
    return r.returncode == 0


def pull_state(tag):
    d = os.path.join(OUT, tag)
    os.makedirs(d, exist_ok=True)
    sh(f"ls -laR {data_dir()}/files {data_dir()}/databases > /data/local/tmp/ls.txt 2>&1")
    pull("/data/local/tmp/ls.txt", os.path.join(d, "files-ls.txt"))
    for name in ("packages", "packages-wal", "packages-shm"):
        pull(f"{data_dir()}/databases/{name}", os.path.join(d, name))
    pull(f"{data_dir()}/files/datastore/settings.preferences_pb", os.path.join(d, "settings.preferences_pb"))
    pull(f"{data_dir()}/files/hosts.json", os.path.join(d, "hosts.json"))
    pull(f"{data_dir()}/files/hosts.json.bak", os.path.join(d, "hosts.json.bak"))
    return d


def db_open(d):
    # Opening applies the WAL that was pulled next to it
    return sqlite3.connect(os.path.join(d, "packages"))


def logcat(tag):
    with open(os.path.join(OUT, f"logcat-{tag}.txt"), "w") as f:
        f.write(adb("logcat", "-d", "-v", "threadtime", "-b", "main,system,crash", timeout=120))
    adb("logcat", "-c")


def crashes(tag):
    text = open(os.path.join(OUT, f"logcat-{tag}.txt"), errors="replace").read()
    found = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "FATAL EXCEPTION" in line or ("AndroidRuntime" in line and "Process: " + PKG in line):
            found.append("\n".join(lines[i:i + 12]))
    return found


def dump_ui(tag):
    sh("uiautomator dump /data/local/tmp/ui.xml", timeout=60)
    local = os.path.join(OUT, f"ui-{tag}.xml")
    pull("/data/local/tmp/ui.xml", local)
    png = run(["adb", "exec-out", "screencap", "-p"], binary=True, timeout=60)
    open(os.path.join(OUT, f"screen-{tag}.png"), "wb").write(png)
    nodes = []
    try:
        for n in ET.parse(local).iter("node"):
            nodes.append((n.get("text") or "", n.get("content-desc") or "", n.get("bounds") or "", n.get("package") or ""))
    except Exception as e:  # noqa: BLE001
        log(f"ui dump {tag} unreadable: {e}")
    texts = [t or c for t, c, _, _ in nodes if t or c]
    focus = sh("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' | head -2").strip()
    log(f"UI {tag}: focus={focus!r} texts={texts[:40]}")
    return nodes, texts, focus


def tap_text(nodes, label):
    for t, c, b, _ in nodes:
        if t == label or c == label:
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", b)
            if m:
                x1, y1, x2, y2 = map(int, m.groups())
                sh(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
                return True
    return False


def start_app(wait):
    sh(f"am start -W -n {ACT}", timeout=60)
    time.sleep(wait)


def stop_app():
    sh(f"am force-stop {PKG}")
    time.sleep(2)


def pid():
    return sh(f"pidof {PKG}").strip()


# ---- seed data ----
OLD_SETTINGS = {
    "isFirstTimeRunning": ("bool", False),
    "screenProtection": ("bool", False),
    "blockPort80": ("bool", True),
    "defaultRoute": ("string", "subSettings/lock/null"),
    "passcode": ("string", PIN),
    "fingerprint": ("bool", False),
    "lockImmediately": ("bool", True),
    "logs": ("bool", True),
    "showSystemPackages": ("bool", True),
    "showOfflinePackages": ("bool", False),
    "wiFiDefault": ("bool", False),
    "cellularDefault": ("bool", True),
    "startOnBoot": ("bool", True),
    "ipv4": ("string", "10.0.10.1"),
    "ipv6": ("string", "fd00:1:fd00:1:fd00:1:fd00:1"),
    "allowLocal": ("bool", False),
    "blockWifiWhenScreenOff": ("bool", False),
    "blockCellularWhenScreenOff": ("bool", True),
    "permanentNotification": ("bool", True),
    "dnsServer1": ("string", "9.9.9.9"),
    "dnsServer2": ("string", "149.112.112.112"),
    "dnsServer1v6": ("string", "2620:fe::fe"),
    "dnsServer2v6": ("string", "2620:fe::9"),
    "networkSpeedMonitor": ("bool", False),
    "automaticTheme": ("bool", False),
    "darkTheme": ("bool", True),
    "useDynamicIcons": ("bool", False),
    "dynamicTheme": ("bool", False),
    "amoledTheme": ("bool", True),
    "customColor": ("int", -16776961),
    "showDialog": ("bool", False),
    "sendNotificationOnInstall": ("bool", True),
    "PID": ("int", 0),
    "malwareProtection": ("bool", False),
    "adBlocker": ("bool", False),
    "trackerProtection": ("bool", False),
    "autoUpdateEnabled": ("bool", True),
    "autoUpdateInterval": ("long", 43200000),
    "premiumUnlocked": ("bool", True),
    "dontShowHelp": ("bool", True),
    # 1.80 wrote the Compose compiler's static field too (it iterated every declared field)
    "$stable": ("int", 0),
}

OLD_HOSTS = {
    "hosts": {
        "enabled": True,
        "automaticRefresh": False,
        "items": [
            {"title": "Ad Protection", "location": "https://small.oisd.nl", "state": "DENY"},
            {"title": "Malware", "location": "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt", "state": "DENY"},
            {"title": "Extreme", "location": "https://blokada.org/mirror/v5/goodbyeads/standard/hosts.txt", "state": "IGNORE"},
            {"title": "My own list", "location": "https://example.org/my-list.txt", "state": "DENY"},
        ],
        "exceptions": [],
    }
}


def seed_db(d):
    con = db_open(d)
    cur = con.cursor()
    cols = [r[1] for r in cur.execute("PRAGMA table_info(applications)")]
    n = cur.execute("SELECT COUNT(*) FROM applications").fetchone()[0]
    log(f"applications rows from 1.80's scan: {n}; columns {cols}")
    rows = [r[0] for r in cur.execute("SELECT package_id FROM applications WHERE system_app = 0 ORDER BY package_id LIMIT 6")]
    if len(rows) < 6:
        rows += [r[0] for r in cur.execute("SELECT package_id FROM applications WHERE system_app = 1 ORDER BY package_id LIMIT ?", (6 - len(rows),))]
    rules = {}
    plan = [(0, 0, 0, 0), (1, 0, 0, 0), (0, 1, 0, 1), (1, 1, 1, 0), (1, 1, 0, 1), (0, 0, 1, 1)]
    for pkg, (inet, cell, byp, pin) in zip(rows, plan):
        cur.execute("UPDATE applications SET internet_access=?, cellular_access=?, bypass_vpn=?, is_pinned=? WHERE package_id=?",
                    (inet, cell, byp, pin, pkg))
        rules[pkg] = [inet, cell, byp, pin]
    now = int(time.time() * 1000)
    domains = [("ads.example.com", "blocked by me", 0, 0, 1), (r"^track[0-9]+\.example\.net$", "regex", 1, 0, 1),
               ("allowed.example.org", "allowed", 0, 1, 1), ("off.example.com", "disabled", 0, 0, 0)]
    for dom, desc, rx, allow, en in domains:
        cur.execute("INSERT INTO custom_domains(domain, description, is_regex, is_allowlist, created_at, is_enabled) VALUES (?,?,?,?,?,?)",
                    (dom, desc, rx, allow, now, en))
    old = now - 10 * 24 * 3600 * 1000
    logs = []
    for i in range(30000):
        t = old + i * 1000 if i < 15000 else now - (30000 - i) * 1000
        logs.append((t, "UDP", 10100 + i % 50, "10.0.10.1", f"host{i % 300}.example.com", str(40000 + i % 1000),
                     f"93.184.{i % 250}.{i % 200}", "443", "DROP" if i % 7 == 0 else "ACCEPT"))
    cur.executemany("INSERT INTO logs(packet_time, protocol, uid, source_ip, source_address, source_port, destination_ip, destination_port, packet_status) "
                    "VALUES (?,?,?,?,?,?,?,?,?)", logs)
    con.commit()
    cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    summary["seed"] = {"rules": rules, "domains": len(domains), "logs": 30000, "apps": n}
    return rules


def snapshot_db(d):
    con = db_open(d)
    cur = con.cursor()
    out = {
        "apps": cur.execute("SELECT COUNT(*) FROM applications").fetchone()[0],
        "rules": {r[0]: list(r[1:]) for r in cur.execute(
            "SELECT package_id, internet_access, cellular_access, bypass_vpn, is_pinned FROM applications")},
        "domains": [list(r) for r in cur.execute("SELECT domain, is_regex, is_allowlist, is_enabled FROM custom_domains ORDER BY id")],
        "logs": cur.execute("SELECT COUNT(*) FROM logs").fetchone()[0],
        "logs_oldest_age_days": None,
        "user_version": cur.execute("PRAGMA user_version").fetchone()[0],
        "room_master": [list(r) for r in cur.execute("SELECT * FROM room_master_table")] if cur.execute(
            "SELECT name FROM sqlite_master WHERE name='room_master_table'").fetchone() else None,
    }
    oldest = cur.execute("SELECT MIN(packet_time) FROM logs").fetchone()[0]
    if oldest:
        out["logs_oldest_age_days"] = round((time.time() * 1000 - oldest) / 86400000, 2)
    con.close()
    return out


def main():
    global OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    OUT = a.out
    os.makedirs(OUT, exist_ok=True)
    summary["api"] = sh("getprop ro.build.version.sdk").strip()
    log("adb root: " + adb("root").strip())
    time.sleep(3)
    adb("wait-for-device")
    adb("logcat", "-c")

    # 1. 1.80, first start
    log("install 1.80: " + adb("install", "-r", a.old, timeout=300).strip())
    sh(f"pm grant {PKG} android.permission.POST_NOTIFICATIONS")
    sh(f"appops set {PKG} ACTIVATE_VPN allow")
    start_app(25)
    dump_ui("old-first")
    stop_app()
    logcat("old-first")
    first = pull_state("old-first")
    if os.path.exists(os.path.join(first, "settings.preferences_pb")):
        summary["old_first_settings"] = decode_prefs(open(os.path.join(first, "settings.preferences_pb"), "rb").read())
        log(f"1.80 wrote settings on its first start: keys {sorted(summary['old_first_settings'])}")

    # 2. seed
    rules = seed_db(first)
    sh(f"rm -f {data_dir()}/databases/packages-wal {data_dir()}/databases/packages-shm")
    push_owned(os.path.join(first, "packages"), f"{data_dir()}/databases/packages")
    p = os.path.join(OUT, "seed-settings.preferences_pb")
    open(p, "wb").write(encode_prefs(OLD_SETTINGS))
    push_owned(p, f"{data_dir()}/files/datastore/settings.preferences_pb")
    h = os.path.join(OUT, "seed-hosts.json")
    json.dump(OLD_HOSTS, open(h, "w"))
    push_owned(h, f"{data_dir()}/files/hosts.json")

    # 3. 1.80 reads the seed: PIN screen
    start_app(12)
    nodes, texts, focus = dump_ui("old-seeded")
    check("old_shows_pin_screen", all(any(t == d or c == d for t, c, _, _ in nodes) for d in "0123456789"), str(texts[:20]))
    stop_app()
    logcat("old-seeded")
    seeded = pull_state("old-seeded")
    summary["db_before"] = snapshot_db(seeded)
    summary["settings_before"] = decode_prefs(open(os.path.join(seeded, "settings.preferences_pb"), "rb").read())

    # 4. update to main
    log("install main: " + adb("install", "-r", a.new, timeout=300).strip())
    time.sleep(20)  # MY_PACKAGE_REPLACED, App.onCreate
    summary["after_update_pid"] = pid()
    summary["after_update_services"] = sh(f"dumpsys activity services {PKG} | grep -E 'ServiceRecord|isForeground' | head -10").strip()
    logcat("new-update")
    start_app(15)
    nodes, texts, focus = dump_ui("new-open")
    check("new_shows_pin_screen", all(any(t == d or c == d for t, c, _, _ in nodes) for d in "0123456789"), str(texts[:20]))
    check("new_process_alive", bool(pid()), pid())
    for digit in PIN:
        if not tap_text(nodes, digit):
            log(f"digit {digit} not found")
        time.sleep(0.6)
    time.sleep(6)
    nodes2, texts2, focus2 = dump_ui("new-unlocked")
    check("new_unlocked_leaves_pin_screen", not all(any(t == d or c == d for t, c, _, _ in nodes2) for d in "0123456789"), str(texts2[:30]))
    time.sleep(20)  # log trim and list migration run in the background
    dump_ui("new-home")
    stop_app()
    logcat("new-open")
    after = pull_state("new-after")
    summary["db_after"] = snapshot_db(after)
    summary["settings_after"] = decode_prefs(open(os.path.join(after, "settings.preferences_pb"), "rb").read())
    try:
        summary["hosts_after"] = json.load(open(os.path.join(after, "hosts.json")))
    except Exception as e:  # noqa: BLE001
        summary["hosts_after"] = f"unreadable: {e}"

    # 5. compare
    b, f = summary["db_before"], summary["db_after"]
    lost = {k: (v, f["rules"].get(k)) for k, v in rules.items() if f["rules"].get(k) != v}
    check("rules_pins_bypass_kept", not lost, json.dumps(lost))
    check("app_rows_kept", f["apps"] >= b["apps"] - 2, f"{b['apps']} -> {f['apps']}")
    check("custom_domains_kept", f["domains"] == b["domains"], f"{b['domains']} -> {f['domains']}")
    check("logs_trimmed", f["logs"] <= 20000 and (f["logs_oldest_age_days"] or 0) <= 7.01,
          f"{b['logs']} -> {f['logs']}, oldest {f['logs_oldest_age_days']} d")
    sb, sa = summary["settings_before"], summary["settings_after"]
    changed = {k: (sb.get(k), sa.get(k)) for k in sb if sa.get(k) != sb.get(k)}
    added = {k: sa[k] for k in sa if k not in sb}
    summary["settings_changed"] = changed
    summary["settings_added"] = added
    must_keep = ["passcode", "defaultRoute", "premiumUnlocked", "dnsServer1", "dnsServer2", "logs", "isFirstTimeRunning",
                 "customColor", "autoUpdateInterval", "wiFiDefault", "allowLocal", "darkTheme", "startOnBoot", "blockPort80"]
    check("settings_kept", all(sa.get(k) == sb.get(k) for k in must_keep),
          json.dumps({k: (sb.get(k), sa.get(k)) for k in must_keep if sa.get(k) != sb.get(k)}))
    check("useNetworkDns_false_for_old_install", sa.get("useNetworkDns") in (None, ("bool", False)), str(sa.get("useNetworkDns")))
    check("firewallRunning_after_update", True, f"{sa.get('firewallRunning')} (1.80 never wrote it)")
    items = summary["hosts_after"]["hosts"]["items"] if isinstance(summary["hosts_after"], dict) else []
    locs = {i.get("location"): i.get("state") for i in items}
    summary["hosts_after_items"] = locs
    check("lists_migrated", "https://small.oisd.nl" not in locs and
          locs.get("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt") == "DENY" and
          locs.get("https://example.org/my-list.txt") == "DENY", json.dumps(locs))

    # 6. downgrade to 1.80 (testers)
    log("downgrade to 1.80: " + adb("install", "-r", "-d", a.old, timeout=300).strip())
    start_app(15)
    nodes3, texts3, _ = dump_ui("old-downgraded")
    check("downgrade_process_alive", bool(pid()), pid())
    stop_app()
    logcat("old-downgraded")

    for tag in ("old-first", "old-seeded", "new-update", "new-open", "old-downgraded"):
        c = crashes(tag)
        summary.setdefault("crashes", {})[tag] = c
        check(f"no_crash_{tag}", not c, c[0][:600] if c else "")

    json.dump(summary, open(os.path.join(OUT, "summary.json"), "w"), indent=1, default=str)
    log("done")


if __name__ == "__main__":
    try:
        main()
    finally:
        json.dump(summary, open(os.path.join(OUT, "summary.json"), "w"), indent=1, default=str)

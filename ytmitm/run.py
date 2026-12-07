#!/usr/bin/env python3
"""One ytmitm job on a booted emulator: can a MITM CA installed the way a user / ADB (Shizuku) / a device policy app could
make the official YouTube app accept an intercepted TLS connection to youtubei.googleapis.com?

The host runs mitmdump (ytlog.py) as an explicit proxy on 10.0.2.2:8080; the device's global HTTP proxy points there and
UDP 443 is rejected so QUIC cannot bypass it. For each scenario the job installs the mitmproxy CA, checks with a control
app that trusts user CAs (MitmProbe) that interception works, then opens a video in YouTube and records which TLS
handshakes the app accepted or rejected (mitm.jsonl), screenshots, UI text and logcat.

Scenarios (run in the given order on one emulator):
  base  no CA installed
  user  CA copied into /data/misc/user/0/cacerts-added (exactly what Settings > Install certificate writes; done with su)
  do    MitmProbe made device owner with `dpm set-device-owner` (shell uid = what Shizuku has), installCaCert in user 0
  wp    managed (work) profile created with `pm create-user --managed` from shell, MitmProbe profile owner there,
        installCaCert in the profile, YouTube enabled and started in the profile
  sys   research only (root): CA added to the system store (tmpfs over /system/etc/security/cacerts and bind-mounted over
        /apex/com.android.conscrypt/cacerts in zygote and app mount namespaces)
"""
import argparse
import base64
import json
import os
import re
import subprocess
import time

PROBE = "org.athenafarm.mitm"
YT = "com.google.android.youtube"
VIDEO = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"


def run(cmd, timeout=120):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def sh(c, timeout=120):
    return run(["adb", "shell", c], timeout)


def su(c, timeout=120):
    return run(["adb", "shell", "su 0 sh -c " + json.dumps(c)], timeout)


def bc(op, user=0, **extra):
    a = ["adb", "shell", "am", "broadcast", "--user", str(user), "-n", f"{PROBE}/.Cmd", "--es", "op", op]
    for k, v in extra.items():
        a += ["--es", k, v]
    out = run(a, 90)
    m = re.search(r'data="(.*)"', out, re.S)
    return m.group(1) if m else out


class Job:
    def __init__(self, a):
        self.a = a
        self.out = a.out
        self.log = open(os.path.join(self.out, "steps.txt"), "a")
        self.res = {"api": a.api, "scenarios": {}}
        self.ca_pem = open(a.ca).read()
        der = subprocess.run(["openssl", "x509", "-in", a.ca, "-outform", "DER"], capture_output=True).stdout
        self.ca_der = base64.b64encode(der).decode()
        self.ca_hash = run(["openssl", "x509", "-in", a.ca, "-noout", "-subject_hash_old"]).strip()

    def note(self, k, v):
        line = f"== {k}\n{v}\n"
        print(line, flush=True)
        self.log.write(line)
        self.log.flush()

    def hide_preinstalled_youtube(self):
        """google_apis images ship YouTube in /product/app/YouTube signed with another key, so the official Play APK
        cannot replace it. Hide that APK with a tmpfs (init mount namespace) and restart the framework so the package
        manager drops the system package; then the official APK installs as a normal app."""
        p = sh(f"pm path {YT}")
        self.note("preinstalled youtube", p + "\n" + sh(f"dumpsys package {YT} | grep -E 'versionName|codePath' | head -3"))
        d = re.search(r"package:(/\S+)/[^/]+\.apk", p)
        if not d:
            return
        self.note("hide", su(f"mount -t tmpfs tmpfs {d.group(1)}; ls -la {d.group(1)}; stop; sleep 2; start"))
        t0 = time.time()
        time.sleep(20)
        while time.time() - t0 < 300:
            if "package:" in sh("pm path android", 20) and sh("getprop sys.boot_completed", 10).strip() == "1":
                break
            time.sleep(5)
        time.sleep(20)
        self.note("after restart", sh(f"pm path {YT}; pm list packages | grep -c ."))

    def setup(self):
        r = run(["adb", "install", "-r", "-g", self.a.yt], 600)
        if "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in r:
            self.note("install youtube (first try)", r)
            self.hide_preinstalled_youtube()
            r = run(["adb", "install", "-r", "-g", self.a.yt], 600)
        self.note("install youtube", r)
        if "Success" not in r:
            raise SystemExit("official YouTube APK not installed")
        self.note("install probe", run(["adb", "install", "-r", "-t", "-g", self.a.probe], 120))
        self.note("yt version", sh(f"dumpsys package {YT} | grep -E 'versionName|targetSdk|flags=' | head -5"))
        self.shell_checks()
        self.note("proxy", sh("settings put global http_proxy 10.0.2.2:8080; settings get global http_proxy"))
        # Only the proxy path is open: no QUIC, and no direct TCP 80/443 for clients that fall back to DIRECT after a
        # proxy TLS failure (OkHttp/Chromium both do), so every web connection is seen by mitmdump.
        self.note("block direct web", su("for t in iptables ip6tables; do $t -I OUTPUT -p udp --dport 443 -j REJECT; "
                                         "$t -I OUTPUT -p tcp --dport 443 -j REJECT; $t -I OUTPUT -p tcp --dport 80 -j REJECT; done; iptables -S OUTPUT | head"))

    def shell_checks(self):
        """What the shell uid (= Shizuku/ADB) can and cannot do about CA trust."""
        cmds = [
            "id", "getenforce",
            "ls -ldZ /data/misc/user/0 /data/misc/user/0/cacerts-added /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>&1",
            "ls /apex/com.android.conscrypt/cacerts 2>&1 | wc -l; ls /system/etc/security/cacerts | wc -l",
            "mkdir -p /data/misc/user/0/cacerts-added 2>&1; touch /data/misc/user/0/cacerts-added/x.0 2>&1",
            "touch /system/etc/security/cacerts/x.0 2>&1; mount -o remount,rw /system 2>&1",
            "touch /apex/com.android.conscrypt/cacerts/x.0 2>&1",
            "settings list global | grep -iE 'cert|proxy|ssl|tls|trust' ; settings list secure | grep -iE 'cert|ssl|tls|trust'",
            "setprop persist.sys.system_certs_enabled true 2>&1; setprop system.certs.enabled true 2>&1; getprop | grep -i cert",
            "cmd -l | tr '\\n' ' '",
            "dpm 2>&1 | grep -E '^ *(set|remove|mark)' ",
            "pm list users",
        ]
        for c in cmds:
            self.note("shell$ " + c, sh(c))
        self.note("root: keychain/ct state", su("ls -laR /data/misc/keychain 2>&1 | head -40; getprop | grep -iE 'conscrypt|ct\\.|transparen'"))

    def ca_user_file(self):
        f = f"/data/misc/user/0/cacerts-added/{self.ca_hash}.0"
        run(["adb", "push", self.a.ca, "/data/local/tmp/ca.pem"])
        return su(f"mkdir -p /data/misc/user/0/cacerts-added; cp /data/local/tmp/ca.pem {f}; chown system:system /data/misc/user/0/cacerts-added {f}; "
                  f"chmod 644 {f}; restorecon -R /data/misc/user/0; ls -lZ /data/misc/user/0/cacerts-added")

    def ca_system(self):
        run(["adb", "push", self.a.ca, f"/data/local/tmp/{self.ca_hash}.0"])
        script = f"""
set -x
mkdir -p -m 700 /data/local/tmp/cacopy
if [ -d /apex/com.android.conscrypt/cacerts ]; then cp /apex/com.android.conscrypt/cacerts/* /data/local/tmp/cacopy/; else cp /system/etc/security/cacerts/* /data/local/tmp/cacopy/; fi
mount -t tmpfs tmpfs /system/etc/security/cacerts
mv /data/local/tmp/cacopy/* /system/etc/security/cacerts/
cp /data/local/tmp/{self.ca_hash}.0 /system/etc/security/cacerts/
chown root:root /system/etc/security/cacerts/*
chmod 644 /system/etc/security/cacerts/*
chcon u:object_r:system_file:s0 /system/etc/security/cacerts/*
if [ -d /apex/com.android.conscrypt/cacerts ]; then
  mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts
  for Z in $(pidof zygote) $(pidof zygote64); do
    nsenter --mount=/proc/$Z/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts
    for P in $(ps -o PID= -P $Z); do nsenter --mount=/proc/$P/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts; done
  done
fi
ls /system/etc/security/cacerts | wc -l; ls -l /system/etc/security/cacerts/{self.ca_hash}.0
"""
        lp = os.path.join(self.out, "sysca.sh")
        with open(lp, "w") as f:
            f.write(script)
        run(["adb", "push", lp, "/data/local/tmp/sysca.sh"])
        return su("sh /data/local/tmp/sysca.sh 2>&1 | tail -15")

    def youtube(self, scen, user):
        run(["adb", "logcat", "-c"])
        sh(f"am force-stop --user {user} {YT}")
        time.sleep(2)
        self.note(f"{scen} start yt", sh(f"am start --user {user} -a android.intent.action.VIEW -d '{VIDEO}' {YT}"))
        shots = []
        for i, wait in enumerate((25, 30, 30)):
            time.sleep(wait)
            p = os.path.join(self.out, f"{scen}-{i}.png")
            with open(p, "wb") as f:
                f.write(subprocess.run(["adb", "exec-out", "screencap", "-p"], capture_output=True).stdout)
            shots.append(p)
            if i == 0:
                # dismiss first-run dialogs if any by pressing back once? keep it passive: only record UI text
                pass
        sh("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1")
        ui = sh("cat /sdcard/ui.xml")
        texts = sorted(set(t for t in re.findall(r'text="([^"]+)"', ui) if t.strip()))[:80]
        lc = run(["adb", "logcat", "-d", "-v", "time", "-b", "main,system,crash"], 60)
        with open(os.path.join(self.out, f"{scen}-logcat.txt"), "w") as f:
            f.write(lc)
        cert_lines = [l for l in lc.splitlines() if re.search(
            r"CertPathValidator|Trust anchor|ERR_CERT|ERR_SSL|SSLHandshake|transparency|net::ERR|cronet.*(cert|ssl)|X509Util", l, re.I)][:40]
        return {"ui_text": texts, "cert_log": cert_lines, "shots": [os.path.basename(s) for s in shots]}

    def mitm_stats(self, scen):
        st = {"tls_ok": {}, "tls_fail": {}, "http": {}, "player": 0, "flow_error": 0, "fail_err": {}}
        p = os.path.join(self.out, "mitm.jsonl")
        if not os.path.exists(p):
            return st
        for line in open(p):
            d = json.loads(line)
            if d.get("scen") != scen:
                continue
            ev = d["ev"]
            if ev in ("tls_ok", "tls_fail"):
                st[ev][d["sni"]] = st[ev].get(d["sni"], 0) + 1
                if ev == "tls_fail":
                    e = (d.get("err") or "")[:140]
                    st["fail_err"][e] = st["fail_err"].get(e, 0) + 1
            elif ev == "http":
                k = d["host"]
                st["http"][k] = st["http"].get(k, 0) + 1
                if "/youtubei/v1/player" in d["path"]:
                    st["player"] += 1
            elif ev == "flow_error":
                st["flow_error"] += 1
        return st

    def scenario(self, scen):
        with open(self.a.scen_file, "w") as f:
            f.write(scen)
        r = {}
        user = 0
        if scen == "user":
            r["ca"] = self.ca_user_file()
        elif scen == "do":
            r["set_do"] = sh(f"dpm set-device-owner --user 0 {PROBE}/.Admin 2>&1")
            r["ca"] = bc("ca", 0, der=self.ca_der)
            r["list"] = bc("list", 0)
            r["store"] = su("ls -lZ /data/misc/user/0/cacerts-added 2>&1")
        elif scen == "wp":
            out = sh("pm create-user --profileOf 0 --managed Work 2>&1")
            r["create"] = out
            m = re.search(r"id (\d+)", out)
            user = int(m.group(1)) if m else -1
            r["start"] = sh(f"am start-user -w {user} 2>&1")
            r["install_probe"] = sh(f"pm install-existing --user {user} {PROBE} 2>&1")
            r["set_po"] = sh(f"dpm set-profile-owner --user {user} {PROBE}/.Admin 2>&1")
            r["enable"] = bc("enable", user)
            r["install_yt"] = sh(f"pm install-existing --user {user} {YT} 2>&1")
            r["ca"] = bc("ca", user, der=self.ca_der)
            r["list"] = bc("list", user)
            r["store"] = su(f"ls -lZ /data/misc/user/{user}/cacerts-added 2>&1; pm list users")
            time.sleep(5)
        elif scen == "sys":
            r["ca"] = self.ca_system()
            # app processes started before the bind mount keep the old store
            sh(f"am force-stop {YT}; am force-stop {PROBE}")
        self.note(f"{scen} setup", json.dumps(r, indent=1))
        r["probe_youtubei"] = bc("probe", user if user >= 0 else 0, url="https://youtubei.googleapis.com/generate_204")
        r["probe_youtube"] = bc("probe", user if user >= 0 else 0, url="https://www.youtube.com/generate_204")
        self.note(f"{scen} control probe", r["probe_youtubei"] + "\n" + r["probe_youtube"])
        r.update(self.youtube(scen, user if user >= 0 else 0))
        time.sleep(3)
        r["mitm"] = self.mitm_stats(scen)
        self.note(f"{scen} result", json.dumps(r, indent=1))
        self.res["scenarios"][scen] = r
        with open(os.path.join(self.out, "summary.json"), "w") as f:
            json.dump(self.res, f, indent=1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", required=True)
    ap.add_argument("--scenarios", required=True)
    ap.add_argument("--yt", required=True)
    ap.add_argument("--probe", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--scen-file", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    j = Job(a)
    j.setup()
    for s in a.scenarios.split(","):
        try:
            j.scenario(s)
        except Exception as e:  # keep going with the next scenario
            j.note(f"{s} exception", repr(e))


if __name__ == "__main__":
    main()

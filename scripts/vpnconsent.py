#!/usr/bin/env python3
"""VPN consent test of an Athena debug APK on one emulator (vpnconsent.yml).

Scenarios, in this order on one device:
  A  fresh install, shield, Use VPN, CANCEL in Android's VPN dialog: the sheet must say the permission was not granted,
     nothing else may be asked or turned on, and Home must show the line
  B  another VPN app (org.athenatest.ov, "Test VPN") is Always-on without lockdown: the sheet must name it
  B2 the "Open VPN settings" button opens Android's VPN settings
  C  the same with lockdown ("Block connections without VPN")
  U  a second VPN app with consent: the owner is not known on 12+, the message must say "Another app"
  D  Always-on off: shield, Use VPN / Try again, OK, the rest of the setup: Athena's VPN must run
  E  an existing user with consent: off and on from the shield starts at once, no sheet
Always-on is set with `settings put secure` and a reboot (Android reads it at boot).
Writes <out>/result.json, screenshots <out>/*.png, ui dumps and logcat.
"""
import argparse
import json
import os
import re
import subprocess
import time

PKG = "com.kin.athena.debug"
ACT = PKG + "/com.kin.athena.presentation.MainActivity"
OV = "org.athenatest.ov"


def sh(*args, timeout=60, check=False):
    r = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"adb {args}: {r.stderr.strip()}")
    return r.stdout


def shell(cmd, timeout=60):
    return sh("shell", cmd, timeout=timeout)


class T:
    def __init__(self, out, api):
        self.out = out
        self.api = api
        self.res = {"api": api, "steps": [], "ok": True}

    def log(self, name, ok, info=""):
        print(f"[{'OK' if ok else 'FAIL'}] {name} {info}", flush=True)
        self.res["steps"].append({"name": name, "ok": bool(ok), "info": info})
        if not ok:
            self.res["ok"] = False

    def dump(self):
        for _ in range(3):
            shell("uiautomator dump /sdcard/ui.xml >/dev/null 2>&1", timeout=30)
            x = shell("cat /sdcard/ui.xml", timeout=30)
            if "<hierarchy" in x:
                return x
            time.sleep(1)
        return ""

    def nodes(self):
        out = []
        for m in re.finditer(r"<node [^>]*>", self.dump()):
            n = m.group(0)
            t = re.search(r' text="([^"]*)"', n)
            d = re.search(r'content-desc="([^"]*)"', n)
            b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', n)
            if b:
                b = list(map(int, b.groups()))
                out.append(((t.group(1) if t else ""), (d.group(1) if d else ""), ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)))
        return out

    def texts(self):
        return [t or d for t, d, _ in self.nodes() if t or d]

    def find(self, pred):
        for t, d, c in self.nodes():
            if pred(t) or pred(d):
                return t or d, c
        return None

    def wait(self, pred, secs=20):
        end = time.time() + secs
        while time.time() < end:
            f = self.find(pred)
            if f:
                return f
            time.sleep(1)
        return None

    def tap(self, pred, secs=20, name=""):
        f = self.wait(pred, secs)
        if not f:
            print(f"  not found: {name}; screen: {self.texts()[:12]}", flush=True)
            return None
        shell(f"input tap {f[1][0]} {f[1][1]}")
        print(f"  tapped {f[0]!r}", flush=True)
        return f[0]

    def shot(self, name):
        with open(os.path.join(self.out, name + ".png"), "wb") as fh:
            fh.write(subprocess.run(["adb", "exec-out", "screencap", "-p"], capture_output=True, timeout=30).stdout)
        with open(os.path.join(self.out, name + ".xml"), "w") as fh:
            fh.write(self.dump())

    def top(self):
        o = shell("dumpsys activity activities")
        m = re.search(r"topResumedActivity=\S+ \S+ (\S+)", o) or re.search(r"mResumedActivity: \S+ \S+ (\S+)", o)
        return m.group(1) if m else "?"


def eq(s):
    return lambda x: x == s


def has(s):
    return lambda x: s.lower() in x.lower()


def unlock():
    shell("input keyevent KEYCODE_WAKEUP")
    shell("wm dismiss-keyguard")
    shell("input keyevent 82")
    time.sleep(2)


def reboot(t):
    sh("reboot", timeout=60)
    time.sleep(15)
    sh("wait-for-device", timeout=600)
    end = time.time() + 600
    while time.time() < end:
        if shell("getprop sys.boot_completed").strip() == "1":
            break
        time.sleep(5)
    time.sleep(20)
    for k in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        shell(f"settings put global {k} 0")
    unlock()
    print("  rebooted", flush=True)


def launch(t):
    shell(f"am start -n {ACT}")
    time.sleep(6)


def athena_log():
    return [l for l in sh("logcat", "-d", "-s", "Athena", timeout=60).splitlines()]


def vpn_owner():
    m = re.search(r"VPN CONNECTED extra: VPN:([\w.]+)", shell("dumpsys connectivity", timeout=60))
    return m.group(1) if m else None


def back_to_home(t):
    # The sheet can need a second Back after another activity answered (Compose)
    for _ in range(3):
        if not t.find(eq("Choose Method")):
            return
        shell("input keyevent 4")
        time.sleep(2)


def finish_setup(t):
    """After OK in the VPN dialog: allow the next system dialogs until Athena is on top again."""
    for _ in range(6):
        time.sleep(3)
        if PKG in t.top() and not t.find(eq("Choose Method")):
            return
        if PKG in t.top():
            continue
        t.tap(lambda x: x.lower() in ("allow", "while using the app"), secs=5, name="allow")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True)
    ap.add_argument("--ov", required=True)
    ap.add_argument("--ov2", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--api", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    t = T(a.out, a.api)
    api = int(a.api.split(".")[0])
    try:
        run(t, a, api)
    except Exception as e:
        t.log("exception", False, repr(e))
    finally:
        with open(os.path.join(a.out, "logcat.txt"), "w") as fh:
            fh.write(sh("logcat", "-d", timeout=120))
        with open(os.path.join(a.out, "result.json"), "w") as fh:
            json.dump(t.res, fh, indent=1)
        print(json.dumps(t.res, indent=1))


def run(t, a, api):
    unlock()
    print(sh("install", "-r", a.ov, timeout=120))
    print(sh("install", "-r", a.apk, timeout=300))
    shell(f"appops set {OV} ACTIVATE_VPN allow")
    sh("logcat", "-c")

    # A: Cancel
    launch(t)
    t.shot("A0-start")
    t.tap(eq("Firewall"), name="shield")
    t.tap(eq("Use VPN"), name="Use VPN")
    dlg = t.wait(lambda x: x.upper() == "CANCEL", 15)
    t.log("A dialog shown", dlg is not None, t.top())
    t.tap(lambda x: x.upper() == "CANCEL", name="CANCEL")
    time.sleep(3)
    msg = t.wait(has("permission was not granted"), 10)
    t.log("A sheet message", msg is not None and t.find(eq("Try again")) is not None, str(msg))
    t.shot("A1-sheet-refused")
    log = athena_log()
    t.log("A nothing else asked", PKG in t.top() and not any("Setup turned on the ad lists" in l for l in log)
          and not any("result=started" in l for l in log), t.top())
    back_to_home(t)
    line = t.wait(has("Tap to try again"), 10)
    t.log("A Home line", line is not None, str(line))
    t.shot("A2-home-refused")
    # Try again from the line: the dialog comes back
    t.tap(has("Tap to try again"), name="line")
    t.tap(eq("Try again"), name="Try again")
    dlg = t.wait(lambda x: x.upper() == "CANCEL", 15)
    t.log("A try again shows the dialog", dlg is not None, t.top())
    t.tap(lambda x: x.upper() == "CANCEL", name="CANCEL")
    time.sleep(2)
    back_to_home(t)

    # B: Always-on without lockdown
    shell(f"settings put secure always_on_vpn_app {OV}")
    shell("settings put secure always_on_vpn_lockdown 0")
    time.sleep(10)
    reboot(t)
    t.log("B other VPN runs", vpn_owner() == OV, str(vpn_owner()))
    sh("logcat", "-c")
    launch(t)
    t.tap(eq("Firewall"), name="shield")
    time.sleep(2)
    if not t.find(has("Always-on VPN")):
        t.tap(lambda x: x in ("Use VPN", "Try again"), name="Use VPN")
        time.sleep(3)
    msg = t.wait(has("Test VPN is set as Always-on VPN"), 10)
    t.log("B named Always-on message", msg is not None, str(msg) + " | " + " / ".join(l.split("Athena  : ")[-1] for l in athena_log() if "VPN dialog" in l or "Before VPN" in l)[-600:])
    t.shot("B1-sheet-always-on")
    t.tap(eq("Open VPN settings"), name="Open VPN settings")
    time.sleep(3)
    top = t.top()
    t.log("B2 VPN settings open", "settings" in top.lower() and "vpn" in top.lower(), top)
    t.shot("B2-vpn-settings")
    shell("input keyevent 4")
    time.sleep(2)
    back_to_home(t)
    t.shot("B3-home-always-on")
    t.log("B Home line", t.find(has("Test VPN is set as Always-on VPN")) is not None, "")

    # C: with lockdown
    shell("settings put secure always_on_vpn_lockdown 1")
    time.sleep(10)
    reboot(t)
    sh("logcat", "-c")
    launch(t)
    t.tap(eq("Firewall"), name="shield")
    time.sleep(2)
    direct = t.find(has("Always-on VPN")) is not None
    t.log("C message on the shield tap (no dialog)", direct, "lockdown " + " / ".join(l.split("Athena  : ")[-1] for l in athena_log() if "Before VPN" in l)[-300:])
    if not direct:
        t.tap(lambda x: x in ("Use VPN", "Try again"), name="Use VPN")
        time.sleep(3)
    msg = t.wait(has("Test VPN is set as Always-on VPN"), 10)
    t.log("C named Always-on message", msg is not None, str(msg))
    t.shot("C1-sheet-lockdown")

    # U: a second VPN app with consent
    print(sh("install", "-r", a.ov2, timeout=120))
    shell("appops set org.athenatest.ov2 ACTIVATE_VPN allow")
    t.tap(eq("Try again"), name="Try again")
    time.sleep(3)
    want = "Test VPN is set" if api <= 30 else "Another app is set as Always-on VPN"
    msg = t.wait(has(want), 10)
    t.log("U message with two VPN apps", msg is not None, f"want {want!r} got {[x for x in t.texts() if 'Always-on' in x]}")
    t.shot("U1-sheet-two-vpn-apps")
    back_to_home(t)

    # D: Always-on off, consent given
    shell("settings delete secure always_on_vpn_app")
    shell("settings delete secure always_on_vpn_lockdown")
    time.sleep(10)
    reboot(t)
    sh("logcat", "-c")
    launch(t)
    t.tap(eq("Firewall"), name="shield")
    t.tap(lambda x: x in ("Use VPN", "Try again"), name="Use VPN")
    t.tap(lambda x: x.upper() == "OK", 15, name="OK")
    finish_setup(t)
    time.sleep(6)
    t.log("D Athena's VPN runs", vpn_owner() == PKG, str(vpn_owner()))
    t.log("D no line", t.find(has("Always-on VPN")) is None and t.find(has("not granted")) is None, "")
    t.shot("D1-home-on")

    # E: existing user: off, on again from the shield without the sheet
    t.tap(eq("Firewall"), name="shield off")
    t.tap(eq("Disable"), 8, name="Disable")
    time.sleep(4)
    off = vpn_owner()
    t.tap(eq("Firewall"), name="shield on")
    time.sleep(6)
    t.log("E restart without the sheet", off is None and vpn_owner() == PKG and not t.find(eq("Choose Method")), f"off={off} on={vpn_owner()}")
    t.shot("E1-home-restarted")


if __name__ == "__main__":
    main()

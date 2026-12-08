#!/usr/bin/env python3
"""dummyapks: build N small installable APKs (no code) for a phone-like app count, with the SDK's aapt2/zipalign/apksigner.

usage: dummyapks.py --out DIR [--n 300] [--nolabel-pct 10]

Each app has INTERNET, a launcher-size PNG icon, a label from a string resource (so getApplicationLabel loads the APK's
resources, as for real apps) and ~200 filler strings in 8 locales (a resources.arsc of real-app size). --nolabel-pct of the
apps have no label at all: their label is the package name, which Athena's PackageLoader.updateEmptyDisplayNames()
re-resolves on every launch (as for the few unlabeled apps on real phones). Package names org.splfarm.d<NNN>.
"""
import argparse, concurrent.futures as cf, os, shutil, struct, subprocess, sys, zlib

ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--n", type=int, default=300)
ap.add_argument("--nolabel-pct", type=int, default=10)
ap.add_argument("--jobs", type=int, default=4)
A = ap.parse_args()

SDK = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or "/usr/local/lib/android/sdk"


def newest(d, pred):
    c = [x for x in os.listdir(d) if pred(os.path.join(d, x))]
    c.sort(key=lambda s: [int(p) if p.isdigit() else 0 for p in s.replace("android-", "").replace("-", ".").split(".")])
    return os.path.join(d, c[-1])


BT = newest(os.path.join(SDK, "build-tools"), lambda p: os.path.exists(os.path.join(p, "aapt2")))
JAR = os.path.join(newest(os.path.join(SDK, "platforms"), lambda p: os.path.exists(os.path.join(p, "android.jar"))), "android.jar")
OUT = os.path.abspath(A.out)
W = OUT + ".work"
shutil.rmtree(W, ignore_errors=True)
os.makedirs(os.path.join(W, "res", "mipmap-xxhdpi"))
os.makedirs(os.path.join(W, "flat"))
os.makedirs(OUT, exist_ok=True)
print(f"build-tools {BT}, {JAR}", flush=True)


def run(args):
    r = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.returncode:
        raise RuntimeError(f"{' '.join(args)}: {r.stdout}{r.stderr}")


def png(path, w, h, rgb):
    raw = b"".join(b"\x00" + bytes(rgb) * w for _ in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                           + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


# shared resources: icon + filler strings in 8 locales
png(os.path.join(W, "res", "mipmap-xxhdpi", "ic.png"), 144, 144, (40, 120, 200))
run([f"{BT}/aapt2", "compile", "-o", os.path.join(W, "flat"), os.path.join(W, "res", "mipmap-xxhdpi", "ic.png")])
for loc in ("", "-de", "-fr", "-es", "-sk", "-pl", "-ru", "-ja"):
    d = os.path.join(W, "res", "values" + loc)
    os.makedirs(d, exist_ok=True)
    s = "".join(f'<string name="filler_{i}">Filler text {i}{loc} for a phone-sized resource table, item number {i}</string>' for i in range(200))
    open(os.path.join(d, "filler.xml"), "w").write(f'<?xml version="1.0" encoding="utf-8"?><resources>{s}</resources>')
    run([f"{BT}/aapt2", "compile", "-o", os.path.join(W, "flat"), os.path.join(d, "filler.xml")])
FLATS = sorted(os.path.join(W, "flat", f) for f in os.listdir(os.path.join(W, "flat")))
KS = os.path.join(W, "d.jks")
run(["keytool", "-genkeypair", "-keystore", KS, "-storepass", "android", "-keypass", "android", "-alias", "d", "-keyalg", "RSA",
     "-keysize", "2048", "-dname", "CN=splfarm", "-validity", "3650"])

nolabel_every = int(100 / A.nolabel_pct) if A.nolabel_pct > 0 else 0


def one(i):
    pkg = f"org.splfarm.d{i:03d}"
    d = os.path.join(W, f"a{i:03d}")
    os.makedirs(os.path.join(d, "res", "values"))
    labeled = not (nolabel_every and i % nolabel_every == 0)
    flats = list(FLATS)
    if labeled:
        sp = os.path.join(d, "res", "values", "strings.xml")
        open(sp, "w").write(f'<?xml version="1.0" encoding="utf-8"?><resources><string name="app_name">Budget App {i:03d}</string></resources>')
        run([f"{BT}/aapt2", "compile", "-o", d, sp])
        flats.append(os.path.join(d, "values_strings.arsc.flat"))
    lab = ' android:label="@string/app_name"' if labeled else ""
    open(os.path.join(d, "m.xml"), "w").write(
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}" android:versionCode="1" android:versionName="1.0">'
        f'<uses-permission android:name="android.permission.INTERNET"/>'
        f'<application{lab} android:icon="@mipmap/ic" android:hasCode="false"/></manifest>')
    u, a = os.path.join(d, "u.apk"), os.path.join(d, "a.apk")
    run([f"{BT}/aapt2", "link", "-o", u, "--manifest", os.path.join(d, "m.xml"), "-I", JAR, "--min-sdk-version", "24",
         "--target-sdk-version", "33"] + flats)
    run([f"{BT}/zipalign", "-f", "4", u, a])
    run([f"{BT}/apksigner", "sign", "--ks", KS, "--ks-pass", "pass:android", "--v4-signing-enabled", "false", "--out", os.path.join(OUT, f"{pkg}.apk"), a])
    shutil.rmtree(d)
    return labeled


with cf.ThreadPoolExecutor(A.jobs) as ex:
    res = list(ex.map(one, range(1, A.n + 1)))
shutil.rmtree(W, ignore_errors=True)
sz = sum(os.path.getsize(os.path.join(OUT, f)) for f in os.listdir(OUT))
print(f"{len(res)} APKs in {OUT} ({sum(res)} labeled, {len(res) - sum(res)} without a label), {sz // 1024} KiB", flush=True)

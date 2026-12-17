#!/usr/bin/env python3
"""Build code-free test apps whose launcher icon is huge: bigicon_make.py OUTDIR BUILD_TOOLS ANDROID_JAR KEYSTORE.
nodpi5400: 5400 px PNG (117 MB as ARGB, over the 100 MB draw limit of older Android, under 150 MB of newer)
nodpi7000: 7000 px PNG (196 MB, over every limit)
vec2500:   vector icon of 2500 x 2500 dp (about 6560 px at 420 dpi)"""
import os, subprocess, sys, zlib, struct

out, bt, jar, ks = sys.argv[1:5]
os.makedirs(out, exist_ok=True)

def png(path, n):
    # Blue square with a yellow disc, written row by row
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    c = zlib.compressobj(6)
    data = []
    r2 = (n / 3) ** 2
    blue, yellow = bytes((30, 120, 200)), bytes((250, 200, 40))
    for y in range(n):
        dy = (y - n / 2) ** 2
        if dy >= r2:
            row = blue * n
        else:
            half = int((r2 - dy) ** 0.5)
            a, b = n // 2 - half, n // 2 + half
            row = blue * a + yellow * (b - a) + blue * (n - b)
        data.append(c.compress(b"\0" + row))
    data.append(c.flush())
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", b"".join(data)) + chunk(b"IEND", b""))

def build(name, kind, size):
    d = os.path.join(out, "src-" + name)
    res = os.path.join(d, "res")
    if kind == "nodpi":
        os.makedirs(res + "/drawable-nodpi", exist_ok=True)
        png(res + "/drawable-nodpi/ic.png", size)
    else:
        os.makedirs(res + "/drawable", exist_ok=True)
        open(res + "/drawable/ic.xml", "w").write(
            f'<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="{size}dp" '
            f'android:height="{size}dp" android:viewportWidth="24" android:viewportHeight="24">'
            '<path android:fillColor="#1E78C8" android:pathData="M0,0h24v24h-24z"/>'
            '<path android:fillColor="#FAC828" android:pathData="M12,4a8,8 0 1,0 0.01,0z"/></vector>')
    open(d + "/AndroidManifest.xml", "w").write(
        '<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="test.athena.icon.{name}" android:versionCode="1" android:versionName="1">'
        '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />'
        '<uses-permission android:name="android.permission.INTERNET" />'
        f'<application android:label="AAA icon {name}" android:icon="@drawable/ic" android:hasCode="false" /></manifest>')
    run = lambda *a: subprocess.run(a, check=True)
    run(f"{bt}/aapt2", "compile", "--dir", res, "-o", d + "/res.zip")
    run(f"{bt}/aapt2", "link", "-o", d + "/u.apk", "-I", jar, "--manifest", d + "/AndroidManifest.xml", d + "/res.zip")
    run(f"{bt}/zipalign", "-f", "4", d + "/u.apk", d + "/a.apk")
    run(f"{bt}/apksigner", "sign", "--ks", ks, "--ks-pass", "pass:android", "--out", f"{out}/{name}.apk", d + "/a.apk")
    print(name, os.path.getsize(f"{out}/{name}.apk"), "bytes")

build("nodpi5400", "nodpi", 5400)
build("nodpi7000", "nodpi", 7000)
build("vec2500", "vector", 2500)

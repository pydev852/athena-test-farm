#!/usr/bin/env bash
# APKs for backuprestore.py: 1.80 (old-180), main ec81167 (main-ec81167-rel), the fixed build (tags in
# data/backuprestore/run.json), probe apps without code (INTERNET only), farmsu (bionic, NDK) and netprobe.
set -eu
mkdir -p apk
NEW=$(python3 -c 'import json; print(json.load(open("data/backuprestore/run.json"))["new_tag"])')
NEWD=$(python3 -c 'import json; print(json.load(open("data/backuprestore/run.json")).get("new_debug_tag", ""))')
dl() {  # dl <tag> <name>
	rm -rf "apk/tmp" && mkdir -p apk/tmp
	gh release download "$1" -R "$GITHUB_REPOSITORY" -p '*.apk' -D apk/tmp
	mv apk/tmp/*.apk "apk/$2.apk"
}
dl old-180 old180
dl main-ec81167-rel main
dl "$NEW" new
[ -n "$NEWD" ] && dl "$NEWD" newdebug
rm -rf apk/tmp
sha256sum apk/*.apk
gcc -O2 -static -o scripts/netprobe scripts/netprobe.c
NDK="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-${ANDROID_NDK:-}}}"
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android30-clang"
if [ -x "$CC" ]; then "$CC" -O2 -o scripts/farmsu scripts/farmsu.c; else gcc -O2 -static -o scripts/farmsu scripts/farmsu.c; fi
BT=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
JAR=$(ls -d "$ANDROID_HOME"/platforms/android-* | sort -V | tail -1)/android.jar
keytool -genkeypair -keystore p.jks -storepass android -keypass android -alias p -keyalg RSA -dname CN=probe -validity 3650 >/dev/null
mk() {  # mk <suffix> <label>
	printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.athenafarm.%s" android:versionCode="1" android:versionName="1"><uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/><uses-permission android:name="android.permission.INTERNET"/><application android:label="%s" android:hasCode="false"/></manifest>' "$1" "$2" > m.xml
	"$BT/aapt2" link -o u.apk --manifest m.xml -I "$JAR"
	"$BT/zipalign" -f 4 u.apk a.apk
	"$BT/apksigner" sign --ks p.jks --ks-pass pass:android --out "apk/$1.apk" a.apk
}
mk pa ProbeA; mk pw ProbeW; mk pc ProbeC; mk pb ProbeB; mk pn ProbeN
ls -la apk scripts/netprobe scripts/farmsu

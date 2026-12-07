#!/usr/bin/env bash
# build-app.sh <build-tools dir> <android.jar> <out.apk>: builds ytmitm/app (no Gradle) and signs it with a throwaway key.
set -euo pipefail
BT=$1 JAR=$2 OUT=$3
D=$(cd "$(dirname "$0")/app" && pwd)
W=$(mktemp -d)
"$BT/aapt2" compile --dir "$D/res" -o "$W/res.zip"
mkdir -p "$W/gen" "$W/cls"
"$BT/aapt2" link -o "$W/u.apk" --manifest "$D/AndroidManifest.xml" -I "$JAR" "$W/res.zip" --java "$W/gen"
javac -source 11 -target 11 -nowarn -classpath "$JAR" -d "$W/cls" $(find "$D/src" "$W/gen" -name '*.java') 2>&1 | grep -v "^warning\|^Note\|^1 warning" || true
"$BT/d8" --min-api 24 --lib "$JAR" --output "$W" $(find "$W/cls" -name '*.class')
(cd "$W" && zip -q u.apk classes.dex)
"$BT/zipalign" -f 4 "$W/u.apk" "$W/a.apk"
keytool -genkeypair -keystore "$W/k.jks" -storepass android -keypass android -alias k -keyalg RSA -dname CN=mitmprobe -validity 3650 >/dev/null 2>&1
"$BT/apksigner" sign --ks "$W/k.jks" --ks-pass pass:android --out "$OUT" "$W/a.apk"
rm -rf "$W"
ls -l "$OUT"

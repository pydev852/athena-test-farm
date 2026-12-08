#!/usr/bin/env bash
# getyt.sh <apkmirror variant page path> <dir>: fetches the official YouTube APK from APKMirror onto this runner only
# (it is never uploaded or re-hosted: <dir> is outside the artifact folder) and keeps it only if apksigner shows
# YouTube's Google signing certificate. Prints the signer and the package/version for the log.
set -u
PAGE=$1 DIR=$2
YTCERT=3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a
mkdir -p "$DIR"
UA="Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
H=https://www.apkmirror.com
J=$(mktemp -d)
get() { curl -fsSL --retry 3 --compressed -A "$UA" -b "$J/c" -c "$J/c" "$@"; }
get "$H$PAGE" -o "$J/1.html" || { echo "page fetch failed"; exit 2; }
K=$(grep -oE 'href="[^"]*/download/\?key=[^"]*"' "$J/1.html" | head -1 | cut -d'"' -f2 | sed 's/&amp;/\&/g')
[ -n "$K" ] || { echo "no download link"; exit 2; }
get -e "$H$PAGE" "$H$K" -o "$J/2.html" || { echo "download page failed"; exit 2; }
F=$(grep -oE 'href="[^"]*download\.php\?id=[^"]*"' "$J/2.html" | head -1 | cut -d'"' -f2 | sed 's/&amp;/\&/g')
[ -n "$F" ] || { echo "no file link"; exit 2; }
get -e "$H$K" "$H$F" -o "$DIR/yt.apk" || { echo "apk download failed"; exit 2; }
rm -rf "$J"
BT=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
"$BT/apksigner" verify --verbose --print-certs "$DIR/yt.apk" 2>/dev/null | grep -E "Verified|Signer|certificate SHA-256|Number of signers" > "$DIR/signer.txt"
cat "$DIR/signer.txt"
"$BT/aapt2" dump badging "$DIR/yt.apk" 2>/dev/null | head -1
grep -q "Verified using v.* scheme.*: true" "$DIR/signer.txt" && grep -q "certificate SHA-256 digest: $YTCERT" "$DIR/signer.txt" || {
	echo "signature check FAILED: not YouTube's certificate, deleting"; rm -f "$DIR/yt.apk"; exit 3; }
"$BT/aapt2" dump badging "$DIR/yt.apk" 2>/dev/null | head -1 | grep -q "name='com.google.android.youtube'" || {
	echo "not com.google.android.youtube, deleting"; rm -f "$DIR/yt.apk"; exit 3; }
sha256sum "$DIR/yt.apk"
echo "official YouTube APK OK"

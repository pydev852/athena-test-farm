#!/usr/bin/env bash
# ytapk.sh <apkmirror variant page path> <outdir>: downloads the official YouTube APK from APKMirror on the runner
# (nothing is re-hosted) and keeps it only if it is signed by YouTube's certificate.
set -u
PAGE=$1 OUT=$2
mkdir -p "$OUT"; cd "$OUT" || exit 1
UA="Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
B=https://www.apkmirror.com
c() { curl -fsSL --compressed -A "$UA" -b cj -c cj "$@"; }
c "$B$PAGE" -o v.html || { echo "variant page failed"; exit 2; }
D=$(grep -oE 'href="[^"]*/download/\?key=[^"]*"' v.html | head -1 | sed 's/^href="//; s/"$//; s/&amp;/\&/g')
echo "download page: $D"
c -e "$B$PAGE" "$B$D" -o d.html || { echo "download page failed"; exit 2; }
F=$(grep -oE 'href="[^"]*download\.php\?id=[^"]*"' d.html | head -1 | sed 's/^href="//; s/"$//; s/&amp;/\&/g')
echo "file: $F"
c -e "$B$D" "$B$F" -o youtube.apk || { echo "apk download failed"; exit 2; }
rm -f v.html d.html cj
AS=$(ls -d "$ANDROID_HOME"/build-tools/*/apksigner | tail -1)
"$AS" verify --print-certs youtube.apk 2>/dev/null | grep -v WARNING | tee signer.txt
if ! grep -q "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a" signer.txt; then
	echo "NOT YouTube's signer: removing"; rm -f youtube.apk; exit 3
fi
sha256sum youtube.apk

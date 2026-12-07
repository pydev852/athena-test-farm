#!/bin/bash
# fetch the official YouTube APK (APKMirror, universal nodpi variant) and check the file hash and Google's signing certificate
set -euo pipefail
OUTF=$1; PAGE=$2; WANT_SHA=$3
UA='Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0'
B=https://www.apkmirror.com
T=$(mktemp -d)
for i in 1 2 3; do
  curl -sfL -A "$UA" -c "$T/cj" -b "$T/cj" -o "$T/v.html" "$B$PAGE" || true
  K=$(grep -o 'href="[^"]*/download/?key=[^"]*"' "$T/v.html" | head -1 | sed 's/^href="//;s/"$//;s/&amp;/\&/g' || true)
  [ -n "$K" ] || { echo "no key link (try $i)"; sleep 10; continue; }
  curl -sfL -A "$UA" -c "$T/cj" -b "$T/cj" -e "$B$PAGE" -o "$T/d.html" "$B$K" || true
  L=$(grep -o 'href="/wp-content/themes/APKMirror/download.php?[^"]*"' "$T/d.html" | head -1 | sed 's/^href="//;s/"$//;s/&amp;/\&/g' || true)
  [ -n "$L" ] || { echo "no download link (try $i)"; sleep 10; continue; }
  curl -sfL -A "$UA" -c "$T/cj" -b "$T/cj" -e "$B/" -o "$OUTF" "$B$L" && break
done
echo "$WANT_SHA  $OUTF" | sha256sum -c -
AS=$(ls -d "$ANDROID_HOME"/build-tools/*/ | sort -V | tail -1)apksigner
"$AS" verify --print-certs "$OUTF" 2>/dev/null | grep -E 'certificate (DN|SHA-1)' | tee "$T/certs"
grep -q 'certificate SHA-1 digest: 24bb24c05e47e0aefa68a58a766179d9b613a600' "$T/certs"
echo "YouTube APK verified"

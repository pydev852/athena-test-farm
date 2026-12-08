#!/usr/bin/env bash
# sdk.sh <api> <outdir>: installs the google_apis x86_64 image and the emulator, creates AVD "skm" (pixel_6, 3 cores,
# 4 GB). The trials boot it themselves (skmrun.py), one cold boot with -wipe-data per trial.
set -u
API=$1 OUT=$2
mkdir -p "$OUT"
SDK=${ANDROID_HOME:-/usr/local/lib/android/sdk}
SM=$SDK/cmdline-tools/latest/bin/sdkmanager
AVDM=$SDK/cmdline-tools/latest/bin/avdmanager
IMG="system-images;android-$API;google_apis;x86_64"
yes | "$SM" --licenses >/dev/null 2>&1
"$SM" --install platform-tools emulator "$IMG" > "$OUT/sdkmanager.log" 2>&1 || tail -5 "$OUT/sdkmanager.log"
export ANDROID_AVD_HOME=$HOME/.android/avd
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$AVDM" create avd -f -n skm -k "$IMG" --abi google_apis/x86_64 -d pixel_6 -p "$HOME/.android/avd/skm.avd" > "$OUT/avdmanager.log" 2>&1
CFG=$HOME/.android/avd/skm.avd/config.ini
sed -i -E '/^(hw.ramSize|hw.cpu.ncore|disk.dataPartition.size|hw.keyboard)=/d' "$CFG"
printf 'hw.ramSize=4096\nhw.cpu.ncore=3\ndisk.dataPartition.size=6G\nhw.keyboard=yes\n' >> "$CFG"
cp "$CFG" "$OUT/avd-config.ini"
[ -f "$ANDROID_AVD_HOME/skm.ini" ] || printf 'avd.ini.encoding=UTF-8\npath=%s\ntarget=android-%s\n' "$ANDROID_AVD_HOME/skm.avd" "$API" > "$ANDROID_AVD_HOME/skm.ini"
cat "$ANDROID_AVD_HOME/skm.ini"; find "$HOME" -maxdepth 4 -name 'skm.ini' 2>/dev/null
"$SDK/emulator/emulator" -list-avds
grep -m1 Pkg.Revision "$SDK/emulator/source.properties"
ls "$SDK/system-images/android-$API/google_apis/x86_64/" | head

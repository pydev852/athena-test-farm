#!/usr/bin/env bash
# cpemu.sh <api> <boot-timeout-s> <outdir> [extra emulator options...]
# Like emu.sh (google_apis x86_64, pixel_6, swiftshader, latest emulator) for the captive portal farm (captive.yml), with
# extra emulator options (e.g. -feature -WiFiPacketStream -wifi-tap tapcp: netsim Wi-Fi ignores -wifi-tap). Exit 0 = booted, 3 = no boot (emulator.log has the reason).
set -u
API=$1 BT=$2 OUT=$3; shift 3
mkdir -p "$OUT"
SDK=${ANDROID_HOME:-/usr/local/lib/android/sdk}
SM=$SDK/cmdline-tools/latest/bin/sdkmanager
AVDM=$SDK/cmdline-tools/latest/bin/avdmanager
IMG="system-images;android-$API;google_apis;x86_64"
export PATH=$SDK/platform-tools:$PATH
if [ ! -f "$HOME/.android/avd/t.avd/config.ini" ]; then
	yes | "$SM" --licenses >/dev/null 2>&1
	"$SM" --install platform-tools emulator "$IMG" > "$OUT/sdkmanager.log" 2>&1 || { echo "sdkmanager failed"; tail -5 "$OUT/sdkmanager.log"; }
	export ANDROID_AVD_HOME=$HOME/.android/avd
	mkdir -p "$ANDROID_AVD_HOME"
	echo no | "$AVDM" create avd -f -n t -k "$IMG" --abi "google_apis/x86_64" -d pixel_6 -p "$ANDROID_AVD_HOME/t.avd" > "$OUT/avdmanager.log" 2>&1
	CFG=$ANDROID_AVD_HOME/t.avd/config.ini
	sed -i -E '/^(hw.ramSize|hw.cpu.ncore|disk.dataPartition.size|hw.keyboard)=/d' "$CFG"
	printf 'hw.ramSize=4096\nhw.cpu.ncore=3\ndisk.dataPartition.size=6G\nhw.keyboard=yes\n' >> "$CFG"
fi
export ANDROID_AVD_HOME=$HOME/.android/avd
EV=$(grep -m1 Pkg.Revision "$SDK/emulator/source.properties" 2>/dev/null | cut -d= -f2)
echo "emulator $EV, extra options: $*"
adb start-server >/dev/null 2>&1
nohup "$SDK/emulator/emulator" -avd t -no-window -gpu swiftshader_indirect -no-snapshot -noaudio -no-boot-anim -accel on "$@" \
	> "$OUT/emulator.log" 2>&1 &
EPID=$!
echo $EPID > "$OUT/emulator.pid"
t1=$(date +%s); booted=0
while [ $(( $(date +%s) - t1 )) -lt "$BT" ]; do
	if ! kill -0 $EPID 2>/dev/null; then echo "emulator exited"; tail -20 "$OUT/emulator.log"; break; fi
	if [ "$(timeout 10 adb get-state 2>/dev/null)" = device ]; then
		[ "$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { booted=1; break; }
	fi
	sleep 5
done
printf '{"api":"%s","emulator":"%s","extra":"%s","booted":%s,"boot_s":%s}\n' "$API" "$EV" "$*" "$booted" $(( $(date +%s) - t1 )) | tee "$OUT/boot.json"
if [ $booted = 1 ]; then
	for k in window_animation_scale transition_animation_scale animator_duration_scale; do adb shell settings put global $k 0; done
	sleep 10
	exit 0
fi
exit 3

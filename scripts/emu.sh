#!/usr/bin/env bash
# emu.sh <api> <arch> <target> <gpu> <emulator-build|latest> <boot-timeout-s> <outdir>
# Installs the system image (and optionally an older emulator build), creates an AVD and boots it headless. Writes
# <outdir>/boot.json, and on a boot timeout also the device's logcat, getprop and dmesg (adb works before boot
# completes), so images that never finish booting can be diagnosed. Exit 0 = booted, 3 = no boot.
# FARM_EMU_CORES / FARM_EMU_RAM (MB) override the AVD's 3 cores / 4096 MB; FARM_EMU_ARGS adds emulator options.
set -u
API=$1 ARCH=$2 TGT=$3 GPU=$4 EB=$5 BT=$6 OUT=$7
mkdir -p "$OUT"
SDK=${ANDROID_HOME:-/usr/local/lib/android/sdk}
SM=$SDK/cmdline-tools/latest/bin/sdkmanager
AVDM=$SDK/cmdline-tools/latest/bin/avdmanager
IMG="system-images;android-$API;$TGT;$ARCH"
export PATH=$SDK/platform-tools:$PATH
t0=$(date +%s)
yes | "$SM" --licenses >/dev/null 2>&1
# a download can end early ("Premature EOF") with sdkmanager still exiting 0: retry until the image's system.img exists
for i in 1 2 3; do
	"$SM" --install platform-tools "$IMG" >> "$OUT/sdkmanager.log" 2>&1 || echo "system image $IMG: install rc $? (try $i)"
	[ -f "$SDK/system-images/android-$API/$TGT/$ARCH/system.img" ] && break
	echo "system image $IMG: no system.img after try $i"; tail -c 300 "$OUT/sdkmanager.log"; echo; sleep 15
done
if [ "$EB" != latest ] && [ -n "$EB" ]; then
	rm -f /tmp/emu.zip
	for n in "emulator-linux_x64-$EB.zip" "emulator-linux-$EB.zip"; do
		curl -fsSL -o /tmp/emu.zip "https://dl.google.com/android/repository/$n" && break
	done
	rm -rf "$SDK/emulator" && unzip -q /tmp/emu.zip -d "$SDK"
else
	"$SM" --install emulator >> "$OUT/sdkmanager.log" 2>&1
fi
EV=$(grep -m1 Pkg.Revision "$SDK/emulator/source.properties" 2>/dev/null | cut -d= -f2)
echo "emulator: $EV"
export ANDROID_AVD_HOME=$HOME/.android/avd
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$AVDM" create avd -f -n t -k "$IMG" --abi "$TGT/$ARCH" -d pixel_6 -p "$ANDROID_AVD_HOME/t.avd" > "$OUT/avdmanager.log" 2>&1
echo "avdmanager rc=$?"; tr "\r" "\n" < "$OUT/avdmanager.log" | grep -v "%" | tail -5
"$AVDM" list avd 2>&1 | tail -8
ls -la "$ANDROID_AVD_HOME"
CFG=$ANDROID_AVD_HOME/t.avd/config.ini
sed -i -E '/^(hw.ramSize|hw.cpu.ncore|disk.dataPartition.size|hw.keyboard)=/d' "$CFG"
printf 'hw.ramSize=%s\nhw.cpu.ncore=%s\ndisk.dataPartition.size=6G\nhw.keyboard=yes\n' "${FARM_EMU_RAM:-4096}" "${FARM_EMU_CORES:-3}" >> "$CFG"
cp "$CFG" "$OUT/avd-config.ini"
adb start-server >/dev/null 2>&1
# shellcheck disable=SC2086 # FARM_EMU_ARGS: extra emulator options, word-split on purpose (e.g. "-dns-server 203.0.113.1")
nohup "$SDK/emulator/emulator" -avd t -no-window -gpu "$GPU" -no-snapshot -noaudio -no-boot-anim -accel on ${FARM_EMU_ARGS:-} \
	> "$OUT/emulator.log" 2>&1 &
EPID=$!
t1=$(date +%s); booted=0; online=-1; last=""
while [ $(( $(date +%s) - t1 )) -lt "$BT" ]; do
	if ! kill -0 $EPID 2>/dev/null; then echo "emulator exited"; break; fi
	st=$(timeout 10 adb get-state 2>/dev/null)
	if [ "$st" = device ]; then
		[ $online -lt 0 ] && online=$(( $(date +%s) - t1 ))
		b=$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
		s=$(timeout 10 adb shell getprop init.svc.bootanim 2>/dev/null | tr -d '\r')
		[ "$s" != "$last" ] && { echo "$(( $(date +%s) - t1 )) s: boot_completed=$b bootanim=$s"; last=$s; }
		[ "$b" = 1 ] && { booted=1; break; }
	fi
	sleep 5
done
bs=$(( $(date +%s) - t1 ))
printf '{"api":"%s","arch":"%s","target":"%s","gpu":"%s","emulator_build":"%s","emulator":"%s","booted":%s,"online_s":%s,"boot_s":%s,"setup_s":%s}\n' \
	"$API" "$ARCH" "$TGT" "$GPU" "$EB" "$EV" "$booted" "$online" "$bs" $(( t1 - t0 )) | tee "$OUT/boot.json"
if [ $booted = 1 ]; then
	for k in window_animation_scale transition_animation_scale animator_duration_scale; do adb shell settings put global $k 0; done
	sleep 10
	exit 0
fi
timeout 60 adb logcat -d -v epoch -b all > "$OUT/noboot-logcat.txt" 2>&1
timeout 30 adb shell getprop > "$OUT/noboot-getprop.txt" 2>&1
timeout 30 adb shell 'su 0 dmesg 2>/dev/null || dmesg' > "$OUT/noboot-dmesg.txt" 2>&1
timeout 30 adb shell ps -A > "$OUT/noboot-ps.txt" 2>&1 || timeout 30 adb shell ps > "$OUT/noboot-ps.txt" 2>&1
tail -40 "$OUT/emulator.log"
grep -E "FATAL|died|crash|Fatal|E SurfaceFlinger|E zygote|E init" "$OUT/noboot-logcat.txt" | tail -40
exit 3

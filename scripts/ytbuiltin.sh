#!/usr/bin/env bash
# ytbuiltin.sh <apk> <outdir>: Athena's built-in YouTube player (fdroid flavor). Opens YouTube links through the
# player's intent filters (VIEW, SEND, app-link user selection, PiP) and records logcat tag AthenaYT + screenshots.
set -u
APK=$1 OUT=$2
PKG=com.kin.athena
ACT=$PKG/.youtube.YouTubePlayerActivity
mkdir -p "$OUT"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$OUT/steps.txt"; }
shot() { adb exec-out screencap -p > "$OUT/$1.png" 2>/dev/null; }
egress() { curl -s --max-time 10 https://ipinfo.io/json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("org"), d.get("country"))' 2>/dev/null; }
log "runner egress: $(egress)"
adb shell getprop ro.build.version.sdk | tee "$OUT/sdk.txt"
adb install -r -g "$APK" > "$OUT/install.txt" 2>&1; log "install: $(tail -1 "$OUT/install.txt")"
adb shell dumpsys package $PKG | grep -E "versionName|youtube" | head -20 > "$OUT/package.txt"

run_case() { # name wait_s am-args...
	local name=$1 wait=$2; shift 2
	adb shell am force-stop $PKG; adb logcat -c
	log "case $name: am start $*"
	adb shell am start -W "$@" > "$OUT/$name-am.txt" 2>&1
	local t=0
	for s in 8 15 30 $wait; do
		[ "$s" -le "$t" ] && continue
		sleep $((s - t)); t=$s; shot "$name-${s}s"
	done
	adb shell dumpsys activity activities | grep -E "mResumedActivity|topResumedActivity" | head -3 > "$OUT/$name-resumed.txt"
	adb logcat -d -v time -s AthenaYT:V AndroidRuntime:E ExoPlayerImplInternal:E > "$OUT/$name-log.txt"
	log "  resumed: $(head -1 "$OUT/$name-resumed.txt")"
	grep -E "extracted|first frame|state READY|failed|error|progress" "$OUT/$name-log.txt" | tail -6 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
}

V1="https://www.youtube.com/watch?v=dQw4w9WgXcQ"
V2="https://youtu.be/jNQXAC9IVRw?si=abcdef"
V3="https://www.youtube.com/shorts/tPEE9ZwTmy0"
V4="https://m.youtube.com/watch?v=kJQP7kiw5Fk&t=30"

run_case A-view 45 -a android.intent.action.VIEW -d "$V1" -n $ACT
run_case B-share 30 -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "Watch this $V2" -n $ACT
run_case C-shorts 30 -a android.intent.action.VIEW -d "$V3" -n $ACT

log "share targets for text/plain:"
adb shell cmd package query-activities --brief -a android.intent.action.SEND -t text/plain 2>/dev/null | grep -i -B1 -A1 athena | tee -a "$OUT/steps.txt"
log "link resolution before user selection:"
adb shell cmd package resolve-activity --brief -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "$V1" 2>&1 | tail -2 | tee -a "$OUT/steps.txt"
adb shell pm get-app-links $PKG > "$OUT/applinks-before.txt" 2>&1
adb shell pm set-app-links-user-selection --user 0 --package $PKG true www.youtube.com youtube.com m.youtube.com youtu.be >> "$OUT/steps.txt" 2>&1
adb shell pm get-app-links --user 0 $PKG > "$OUT/applinks-after.txt" 2>&1
log "link resolution after user selection (Settings > Athena > Open by default > Add links):"
adb shell cmd package resolve-activity --brief -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "$V1" 2>&1 | tail -2 | tee -a "$OUT/steps.txt"
run_case D-link 30 -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "$V4"

# PiP: start playback, press Home, check the pinned task and that playback goes on
adb shell am force-stop $PKG; adb logcat -c
log "case E-pip"
adb shell am start -W -a android.intent.action.VIEW -d "$V1" -n $ACT > "$OUT/E-pip-am.txt" 2>&1
sleep 25; shot E-pip-before
adb shell input keyevent KEYCODE_HOME; sleep 12; shot E-pip-after
adb shell dumpsys activity activities | grep -iE "pinned|windowingMode=2|mode=pinned" | head -5 > "$OUT/E-pip-dumpsys.txt"
adb logcat -d -v time -s AthenaYT:V > "$OUT/E-pip-log.txt"
log "  pinned lines: $(wc -l < "$OUT/E-pip-dumpsys.txt")"; grep -E "pip=|progress" "$OUT/E-pip-log.txt" | tail -4 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
adb logcat -d -v time -b crash > "$OUT/crash.txt" 2>&1
adb shell am force-stop $PKG
exit 0

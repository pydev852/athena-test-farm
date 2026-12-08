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
	# am start -W can wait forever on old Android when the activity finishes at once (case K)
	timeout 40 adb shell am start -W "$@" > "$OUT/$name-am.txt" 2>&1
	local t=0
	for s in 8 15 30 $wait; do
		[ "$s" -le "$t" ] && continue
		sleep $((s - t)); t=$s; shot "$name-${s}s"
	done
	adb shell dumpsys activity activities | grep -E "mResumedActivity|topResumedActivity" | head -3 > "$OUT/$name-resumed.txt"
	adb logcat -d -v time -s AthenaYT:V AndroidRuntime:E ExoPlayerImplInternal:E > "$OUT/$name-log.txt"
	log "  resumed: $(head -1 "$OUT/$name-resumed.txt")"
	grep -E "extracted|first frame|state READY|failed|not a bot|error|progress|sponsorblock|pip=|audio:|load " "$OUT/$name-log.txt" | grep -v "^\s*at " | cut -c1-220 | tail -8 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
}

V1="https://www.youtube.com/watch?v=dQw4w9WgXcQ"
V2="https://youtu.be/jNQXAC9IVRw?si=abcdef"
V3="https://www.youtube.com/shorts/tPEE9ZwTmy0"
V4="https://m.youtube.com/watch?v=kJQP7kiw5Fk&t=30"

run_case A-view 45 -a android.intent.action.VIEW -d "'$V1&t=60'" -n $ACT
log "  first progress after t=60: $(grep -m1 -o 'progress pos=[0-9]*' "$OUT/A-view-log.txt")"
run_case B-share 30 -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "'Watch this $V2'" -n $ACT
run_case C-shorts 30 -a android.intent.action.VIEW -d "'$V3'" -n $ACT

log "share targets for text/plain:"
adb shell cmd package query-activities --brief -a android.intent.action.SEND -t text/plain 2>/dev/null | grep -i -B1 -A1 athena | tee -a "$OUT/steps.txt"
log "link resolution before user selection:"
adb shell cmd package resolve-activity --brief -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "'$V1'" 2>&1 | tail -2 | tee -a "$OUT/steps.txt"
adb shell pm get-app-links $PKG > "$OUT/applinks-before.txt" 2>&1
adb shell pm set-app-links-user-selection --user 0 --package $PKG true www.youtube.com youtube.com m.youtube.com youtu.be >> "$OUT/steps.txt" 2>&1
adb shell pm get-app-links --user 0 $PKG > "$OUT/applinks-after.txt" 2>&1
log "link resolution after user selection (Settings > Athena > Open by default > Add links):"
adb shell cmd package resolve-activity --brief -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "'$V1'" 2>&1 | tail -2 | tee -a "$OUT/steps.txt"
run_case D-link 30 -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "'$V4'"
YT=com.google.android.youtube
adb shell pm get-app-links $YT > "$OUT/applinks-youtube.txt" 2>&1
log "YouTube app: $(adb shell pm path $YT 2>/dev/null | head -1)  $(adb shell dumpsys package $YT | grep -m1 versionName)"
if [ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" -ge 31 ]; then
	adb shell pm set-app-links-allowed --user 0 --package $YT false >> "$OUT/steps.txt" 2>&1
else
	adb shell pm set-app-link --user 0 $YT never >> "$OUT/steps.txt" 2>&1
	adb shell pm set-app-link --user 0 $PKG always >> "$OUT/steps.txt" 2>&1
fi
log "link resolution after YouTube app > Open by default > Open supported links = off:"
adb shell cmd package resolve-activity --brief -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "'$V1'" 2>&1 | tail -2 | tee -a "$OUT/steps.txt"
run_case D2-link 30 -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "'$V4'"
adb shell pm set-app-links-allowed --user 0 --package $YT true 2>/dev/null || adb shell pm set-app-link --user 0 $YT undefined

# PiP: start playback, press Home, check the pinned task and that playback goes on
adb shell am force-stop $PKG; adb logcat -c
log "case E-pip"
adb shell am start -W -a android.intent.action.VIEW -d "'$V1'" -n $ACT > "$OUT/E-pip-am.txt" 2>&1
sleep 25; shot E-pip-before
adb shell input keyevent KEYCODE_HOME; sleep 12; shot E-pip-after
adb shell dumpsys activity activities | grep -iE "pinned|windowingMode=2|mode=pinned" | head -5 > "$OUT/E-pip-dumpsys.txt"
adb logcat -d -v time -s AthenaYT:V > "$OUT/E-pip-log.txt"
log "  pinned lines: $(wc -l < "$OUT/E-pip-dumpsys.txt")"; grep -E "pip=|progress" "$OUT/E-pip-log.txt" | tail -4 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
# Background: another app comes to the front (no PiP, as no user-leave hint); playback should go on with a media notification
adb shell am force-stop $PKG; adb logcat -c
log "case F-background"
adb shell am start -W -a android.intent.action.VIEW -d "'$V1'" -n $ACT > "$OUT/F-bg-am.txt" 2>&1
sleep 25
adb shell am start -W -a android.settings.SETTINGS > /dev/null 2>&1; sleep 25; shot F-bg-settings
adb shell dumpsys media_session > "$OUT/F-bg-media_session.txt" 2>&1
adb shell dumpsys notification --noredact > "$OUT/F-bg-notification.txt" 2>&1
adb shell dumpsys activity services $PKG > "$OUT/F-bg-services.txt" 2>&1
adb logcat -d -v time -s AthenaYT:V MediaSessionService:V > "$OUT/F-bg-log.txt"
log "  session: $(grep -A12 "$PKG" "$OUT/F-bg-media_session.txt" | grep -m1 -o 'state=[A-Za-z(0-9)]*')  fgs: $(grep -c 'isForeground=true' "$OUT/F-bg-services.txt")  notif: $(grep -c "pkg=$PKG" "$OUT/F-bg-notification.txt")"
grep -E "stop:|progress" "$OUT/F-bg-log.txt" | tail -3 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
adb shell cmd statusbar expand-notifications; sleep 3; shot F-bg-shade; adb shell cmd statusbar collapse

# Notification tap (session activity: action SHOW, no link) while playing in the background: no error over the video
adb logcat -c
log "case I-show (notification tap)"
adb shell am start -W -a com.kin.athena.youtube.SHOW -n $ACT > "$OUT/I-show-am.txt" 2>&1
sleep 6; shot I-show
adb logcat -d -v time -s AthenaYT:V > "$OUT/I-show-log.txt"
log "  'No YouTube link' lines: $(grep -c 'no YouTube link' "$OUT/I-show-log.txt")  $(grep -o 'progress pos=[0-9]* .*playing=[a-z]*' "$OUT/I-show-log.txt" | tail -1)"
# Media keys go through the system (a trusted controller) and must still work; controllers seen so far:
adb shell input keyevent KEYCODE_MEDIA_PAUSE; sleep 6
adb shell dumpsys media_session | grep -A12 "$PKG" | grep -m1 -o 'state=[A-Za-z(0-9)]*' > "$OUT/J-paused.txt"
adb shell input keyevent KEYCODE_MEDIA_PLAY; sleep 6
adb shell dumpsys media_session | grep -A12 "$PKG" | grep -m1 -o 'state=[A-Za-z(0-9)]*' > "$OUT/J-played.txt"
adb logcat -d -v time -s AthenaYT:V > "$OUT/J-keys-log.txt"
log "case J-media-keys: after PAUSE $(cat "$OUT/J-paused.txt"), after PLAY $(cat "$OUT/J-played.txt")"
grep -h "controller " "$OUT"/*-log.txt | sed 's/.*controller /controller /' | sort | uniq -c | sed 's/^/    /' | tee -a "$OUT/steps.txt"

# Share without a YouTube link: Athena should leave at once
run_case K-share-nolink 8 -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "'just some text'" -n $ACT
# Upper-case link
run_case L-share-upper 30 -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "'look HTTPS://YOUTU.BE/dQw4w9WgXcQ'" -n $ACT

# A third-party app (org.farm.ctltest, Media3 MediaController) tries to connect to the playback session: must be rejected
CTL=$(ls "$(dirname "$APK")"/ctl/*.apk 2>/dev/null | head -1)
if [ -n "$CTL" ] && [ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" -ge 28 ]; then
	adb install -r "$CTL" > "$OUT/ctl-install.txt" 2>&1
	adb shell am force-stop $PKG; adb logcat -c
	log "case M-foreign-controller"
	adb shell am start -W -a android.intent.action.VIEW -d "'$V1'" -n $ACT > /dev/null 2>&1
	sleep 20
	adb shell am start -W -n org.farm.ctltest/.Main > /dev/null 2>&1
	sleep 10; shot M-after
	adb logcat -d -v time -s AthenaYT:V CTLTEST:V > "$OUT/M-log.txt"
	grep -E "controller |CTLTEST" "$OUT/M-log.txt" | sed 's/^/    /' | cut -c1-200 | tee -a "$OUT/steps.txt"
	log "  Athena still playing: $(grep -o 'progress pos=[0-9]* .*playing=[a-z]*' "$OUT/M-log.txt" | tail -1)"
fi

# SponsorBlock: a video with a community sponsor segment at 14-21 s
run_case G-sponsor 40 -a android.intent.action.VIEW -d "'https://www.youtube.com/watch?v=_ttEO6gzXC8'" -n $ACT
grep -E "sponsorblock" "$OUT/G-sponsor-log.txt" | sed 's/^/    /' | tee -a "$OUT/steps.txt"

adb logcat -d -v time -b crash > "$OUT/crash.txt" 2>&1
adb shell am force-stop $PKG
exit 0

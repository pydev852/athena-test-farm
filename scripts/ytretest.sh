#!/usr/bin/env bash
# ytretest.sh <apk> <outdir>: independent re-test of Athena's built-in YouTube player (fdroid flavor).
# Cases: play, seek (media keys + time bar tap), PiP, background alone (PiP denied by app op) for 60 s with screen on and
# 60 s with screen off, Home while still loading, relaunch without a link (notification tap), SponsorBlock probe.
set -u
APK=$1 OUT=$2
PKG=com.kin.athena
ACT=$PKG/.youtube.YouTubePlayerActivity
RICK="https://www.youtube.com/watch?v=dQw4w9WgXcQ"
mkdir -p "$OUT"
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$OUT/steps.txt"; }
shot() { adb exec-out screencap -p > "$OUT/$1.png" 2>/dev/null; }
focus() { adb shell dumpsys window 2>/dev/null | grep -m1 -E "mCurrentFocus" | tr -d '\r' | sed 's/^ *//'; }
ytlog() { adb logcat -d -v time -s AthenaYT:V AndroidRuntime:E | sed -n "/load .*${CUR:-http}/,\$p"; }
mark() { echo "$(date +%s) $1" >> "$OUT/marks.txt"; }
lastpos() { ytlog | grep -E "progress pos=" | tail -1 | grep -oE "pos=[0-9]+" | cut -d= -f2; }
session() { adb shell dumpsys media_session 2>/dev/null | grep -A25 "package=$PKG" | grep -m1 -oE "state=PlaybackState \{state=[A-Z]*\(?[0-9]+\)?, position=[0-9]+" ; }
audio() { adb shell dumpsys audio 2>/dev/null | grep -E "u/pid:$AUID/" | grep -oE "state:[a-z]+" | sort | uniq -c | tr '\n' ' '; }
fgs() { adb shell dumpsys activity services $PKG 2>/dev/null | grep -c "isForeground=true"; }
pinned() { adb shell dumpsys activity activities 2>/dev/null | grep -ciE "mode=pinned|windowingMode=2"; }
notif() { adb shell dumpsys notification --noredact 2>/dev/null | grep -c "pkg=$PKG"; }
procstate() { adb shell dumpsys activity processes $PKG 2>/dev/null | grep -m1 -oE "procState=[0-9]+|curProcState=[0-9]+"; }
snap() { log "  [$1] pos_log=$(lastpos) session=$(session) audio=[$(audio)] fgs=$(fgs) notif=$(notif) pinned=$(pinned) $(procstate) focus=$(focus)"; }
wait_ready() { # up to $1 s for READY or a failure
	local i=0
	while [ $i -lt "$1" ]; do
		ytlog | grep -qE "state READY|extraction failed|Playback error|playback error" && break
		sleep 2; i=$((i + 2))
	done
	ytlog | grep -E "extracted|state READY|first frame|extraction failed|not a bot|playback error|Exception:" | grep -v "^\s*at " | head -6 | cut -c1-240 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
}
start() { CUR=${1##*[=/]}; mark "start $CUR"; adb shell am force-stop $PKG; adb logcat -c; sleep 1; adb shell am start -W -a android.intent.action.VIEW -d "'$1'" -n $ACT > /dev/null 2>&1; }

log "runner egress: $(curl -s --max-time 10 https://ipinfo.io/json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("org"), d.get("country"))' 2>/dev/null)"
SDK=$(adb shell getprop ro.build.version.sdk | tr -d '\r'); log "sdk $SDK"
adb install -r -g "$APK" > "$OUT/install.txt" 2>&1; log "install: $(tail -1 "$OUT/install.txt")"
AUID=$(adb shell dumpsys package $PKG | grep -m1 -oE "(userId|appId)=[0-9]+" | cut -d= -f2); log "uid $AUID"
# Wi-Fi off: the emulator's -tcpdump only sees the cellular link. The image's YouTube app off, so it adds no YouTube traffic
adb shell svc wifi disable; sleep 5; adb shell pm disable-user --user 0 com.google.android.youtube > /dev/null 2>&1
log "network: $(adb shell dumpsys connectivity 2>/dev/null | grep -m1 -oE 'Active default network: [0-9]+') $(adb shell ping -c1 -W5 8.8.8.8 2>&1 | grep -m1 -oE '[0-9]+ received')"
adb shell svc power stayon true; adb shell input keyevent KEYCODE_WAKEUP; adb shell wm dismiss-keyguard 2>/dev/null
date +%s > "$OUT/t0.txt"

# A: play
start "$RICK"; log "case A-play"; wait_ready 60
sleep 20; snap A-20s; shot A-play
# Seek 1: 8 x fast-forward media key (ExoPlayer default +15 s each = +120 s), then 3 x rewind (-5 s each)
log "case S-seek media keys (focus: $(focus))"
p0=$(lastpos)
for i in 1 2 3 4 5 6 7 8; do adb shell input keyevent KEYCODE_MEDIA_FAST_FORWARD; sleep 0.3; done
sleep 12; p1=$(lastpos); snap S-after-ff
for i in 1 2 3; do adb shell input keyevent KEYCODE_MEDIA_REWIND; sleep 0.3; done
sleep 12; p2=$(lastpos); snap S-after-rw
log "  seek media keys: before=${p0}ms after 8xFF=${p1}ms after 3xRW=${p2}ms"
ytlog | grep -E "state (BUFFERING|READY)" | tail -6 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
# Seek 2: pause, tap the time bar at 25 %, play
adb shell input keyevent KEYCODE_MEDIA_PAUSE; sleep 2
bar() { timeout 30 adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; adb shell cat /sdcard/ui.xml > "$OUT/S-ui.xml" 2>/dev/null; }
bar
for try in 1 2 3; do grep -q "id/exo_progress" "$OUT/S-ui.xml" && break; case "$(focus)" in *YouTubePlayerActivity*) adb shell input tap 540 1200; sleep 1; bar ;; esac; done
B=$(grep -oE 'resource-id="'$PKG':id/exo_progress"[^>]*bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' "$OUT/S-ui.xml" | grep -oE '\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]' | sed 's/\]\[/ /; s/[][]//g; s/,/ /g')
if [ -n "$B" ]; then
	set -- $B; X=$(( $1 + ($3 - $1) / 4 )); Y=$(( ($2 + $4) / 2 ))
	f=$(focus); log "case S-seek time bar: bounds=$B tap $X,$Y (focus: $f)"
	case "$f" in *YouTubePlayerActivity*) adb shell input tap $X $Y ;; *) log "  focus is not the player, no tap" ;; esac
else
	log "case S-seek time bar: exo_progress not found in UI dump"
fi
adb shell input keyevent KEYCODE_MEDIA_PLAY; sleep 12; p3=$(lastpos); snap S-after-bar; shot S-after-bar
log "  seek time bar (expect about 53 s of 213 s): pos=${p3}ms"

# E: PiP on Home
mark pip; log "case E-pip"; adb shell input keyevent KEYCODE_HOME; sleep 3; e0=$(lastpos); sleep 20; snap E-pip-20s; shot E-pip
ytlog | grep -E "pip=" | tail -2 | sed 's/^/    /' | tee -a "$OUT/steps.txt"

# F: background alone. PiP denied with the app op (Settings > Apps > Athena > Picture-in-picture off), then Home
adb shell appops set $PKG PICTURE_IN_PICTURE ignore; log "app op PiP: $(adb shell appops get $PKG PICTURE_IN_PICTURE | tr -d '\r')"
start "$RICK"; mark bg; log "case F-bg (PiP off)"; wait_ready 60; sleep 8
adb shell input keyevent KEYCODE_HOME; sleep 2; f0=$(lastpos); snap F-0s
for t in 20 40 60; do sleep 20; snap F-${t}s; done; shot F-home
f1=$(lastpos); log "  background alone: pos ${f0} -> ${f1} ms over 60 s"
ytlog | grep -E "pip=|stop:" | tail -3 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
adb shell cmd statusbar expand-notifications; sleep 3; shot F-shade; adb shell cmd statusbar collapse
# F2: screen off for 60 s while in the background
adb shell svc power stayon false; adb shell input keyevent KEYCODE_SLEEP; sleep 2; g0=$(lastpos)
for t in 30 60; do sleep 30; snap F2-screenoff-${t}s; done; g1=$(lastpos)
log "  screen off: pos ${g0} -> ${g1} ms over 60 s"
adb shell input keyevent KEYCODE_WAKEUP; adb shell wm dismiss-keyguard 2>/dev/null; adb shell svc power stayon true; sleep 2
# I: notification tap while playing in the background (session activity, no link)
adb shell am start -W -n $ACT -f 0x20000000 > /dev/null 2>&1; sleep 4; shot I-relaunch
log "case I-relaunch without link: $(ytlog | grep -E 'no YouTube link' | tail -1 | cut -c1-160)"; snap I
adb shell uiautomator dump /sdcard/ui2.xml > /dev/null 2>&1; adb shell cat /sdcard/ui2.xml > "$OUT/I-ui.xml" 2>/dev/null
log "  texts on screen: $(grep -oE 'text="[^"]+"' "$OUT/I-ui.xml" | head -5 | tr '\n' ' ')"
# Back finishes the screen: playback should stop and the service go away
adb shell input keyevent KEYCODE_BACK; sleep 5; snap I-after-back

# H: Home while still loading (playback starts with the player screen already in the background), PiP still denied
adb shell am force-stop $PKG; adb logcat -c; CUR=http; mark "start H"
log "case H-home-while-loading"
adb shell am start -a android.intent.action.VIEW -d "'$RICK'" -n $ACT > /dev/null 2>&1; sleep 1; adb shell input keyevent KEYCODE_HOME
sleep 30; snap H-30s; sleep 30; snap H-60s; sleep 30; snap H-90s
ytlog | grep -E "extracted|state READY|stop:|pip=" | head -5 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
adb logcat -d -v time | grep -iE "ForegroundServiceStartNotAllowed|MediaSessionService|startForeground|BackgroundServiceStart|FGS" | grep -iE "athena|media3|not allowed" | head -8 | cut -c1-240 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
adb shell appops set $PKG PICTURE_IN_PICTURE allow

# G: SponsorBlock probe on videos with known segments (most fail the datacenter-IP bot check)
for v in "_ttEO6gzXC8|0" "JGwWNGJdvx8|16" "BxV14h0kFs0|40" "HeQX2HjkcNo|130" "aircAruvnKk|0"; do
	id=${v%%|*} ff=${v##*|}
	start "https://www.youtube.com/watch?v=$id"; log "case G-sponsor $id"; wait_ready 30
	if ytlog | grep -q "state READY"; then
		sleep 3
		for i in $(seq 1 $ff); do adb shell input keyevent KEYCODE_MEDIA_FAST_FORWARD; sleep 0.2; done
		sleep 30
		ytlog | grep -E "sponsorblock|progress" | tail -6 | cut -c1-240 | sed 's/^/    /' | tee -a "$OUT/steps.txt"
		shot G-$id
	fi
done

mark end; adb logcat -d -v time -b crash > "$OUT/crash.txt" 2>&1
log "crash buffer lines: $(grep -c . "$OUT/crash.txt")"
date +%s > "$OUT/t1.txt"
adb shell am force-stop $PKG
exit 0

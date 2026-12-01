#!/system/bin/sh
# spl.sh <target athena|settings> <mode keys|waitw|gated> <offsets "1 3 5"> <gate-timeout-s> <snap 0|1> <pkg> <activity>
# One attempt of crashrepro SPL, run in one adb shell so the times are device time (they line up with logcat -v epoch).
# keys:  launcher-style start, then KEYCODE_BACK at each offset (s) after `am start` returned, ungated (a user's BACK)
# waitw: `am start -W` (returns after the windows are drawn), then BACK at each offset (negative control)
# gated: start, then one BACK once `dumpsys input` FocusedWindows shows the activity (negative control)
TG=$1 MODE=$2 OFFS=$3 GT=$4 SNAP=$5 PKG=$6 ACT=$7
now() { date +%s.%N | cut -c1-14; }
if [ "$TG" = settings ]; then C=com.android.settings/.Settings; PAT="com.android.settings"; else C=$PKG/$ACT; PAT="$PKG/.*MainActivity"; fi
W=""; [ "$MODE" = waitw ] && W="-W"
echo "T $(now) launch"
am start $W -n $C -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10200000 > /dev/null 2>&1
echo "T $(now) launched"
if [ "$SNAP" = 1 ]; then
	( sleep 2; echo "SNAP $(now)"; dumpsys window 2>/dev/null | grep -E "mCurrentFocus|mFocusedApp" | sed 's/^/SNAP /'
	  dumpsys input 2>/dev/null | grep -E -A2 "FocusedApplications|FocusedWindows|FocusRequest" | sed 's/^/SNAP /' ) &
fi
if [ "$MODE" = gated ]; then
	end=$(( $(date +%s) + GT )); n=0
	while [ "$(date +%s)" -lt "$end" ]; do
		n=$((n + 1))
		if dumpsys input 2>/dev/null | grep -A3 FocusedWindows | grep -q "$PAT"; then
			echo "T $(now) gate-open polls=$n"
			echo "T $(now) key1 send"; input keyevent KEYCODE_BACK; echo "T $(now) key1 done"
			break
		fi
		sleep 0.2
	done
	[ "$(date +%s)" -ge "$end" ] && echo "T $(now) gate-timeout polls=$n"
else
	k=0
	for o in $OFFS; do
		k=$((k + 1))
		( sleep "$o"; echo "T $(now) key$k send"; input keyevent KEYCODE_BACK; echo "T $(now) key$k done" ) &
	done
fi
wait
echo "T $(now) end"

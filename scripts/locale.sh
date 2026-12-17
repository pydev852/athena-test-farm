#!/bin/bash
# locale.sh OUT : choose German in Athena (Settings > Colors & Styles > Language), restart the app, and check that it is
# still German. Android 7-12 have no per-app language setting, so only the app can keep it.
O=$1; mkdir -p $O; P=com.kin.athena.debug
a() { adb shell "$@" </dev/null; }
dump() { a uiautomator dump /sdcard/u.xml >/dev/null 2>&1; adb exec-out cat /sdcard/u.xml </dev/null > $O/cur.xml; }
node() { grep -o "\(text\|content-desc\)=\"$1\"[^>]*bounds=\"[^\"]*\"" $O/cur.xml | grep -o '\[[0-9,]*\]\[[0-9,]*\]' | head -1 | sed -E 's/\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]/\1 \2 \3 \4/' | awk '{print int(($1+$3)/2), int(($2+$4)/2)}'; }
tapn() { dump; local c; c=$(node "$1"); [ -z "$c" ] && { echo "no \"$1\"" | tee -a $O/summary.txt; return 1; }; a input tap $c; }
start() { a am start -W -n $P/com.kin.athena.presentation.MainActivity >/dev/null; sleep 6; }
python3 - > $O/prefs.pb <<'P'
import sys
def v(n):
    o=b""
    while True:
        b=n&0x7F; n>>=7
        if n: o+=bytes([b|0x80])
        else: return o+bytes([b])
f=lambda t,p: bytes([t])+v(len(p))+p
k=b"isFirstTimeRunning"; sys.stdout.buffer.write(f(0x0A, f(0x0A,k)+f(0x12,bytes([0x08,0]))))
P
echo "API $(a getprop ro.build.version.sdk), system locale $(a getprop persist.sys.locale)$(a getprop ro.product.locale)" | tee $O/summary.txt
a pm clear $P >/dev/null; a run-as $P mkdir -p files/datastore
adb push $O/prefs.pb /data/local/tmp/p.pb >/dev/null; a "run-as $P sh -c 'cat /data/local/tmp/p.pb > files/datastore/settings.preferences_pb'"
start; tapn "Settings" && sleep 3; tapn "Colors &amp; Styles" && sleep 3
for i in 1 2 3; do dump; [ -n "$(node Language)" ] && break; a input swipe 500 1600 500 600 300; sleep 1; done
tapn "Language" && sleep 3; tapn "Deutsch"; sleep 5; dump
echo "after choosing: $(grep -o 'text="Farben &amp; Stile"\|text="Sprache"\|text="Colors &amp; Styles"\|text="Language"' $O/cur.xml | sort -u | tr '\n' ' ')" | tee -a $O/summary.txt
adb exec-out screencap -p > $O/1-chosen.png
a am force-stop $P; sleep 2; start; tapn "Einstellungen" || tapn "Settings"; sleep 3; dump
adb exec-out screencap -p > $O/2-restarted.png
G=$(grep -c 'text="Farben &amp; Stile"' $O/cur.xml); E=$(grep -c 'text="Colors &amp; Styles"' $O/cur.xml)
echo "after restart: german=$G english=$E" | tee -a $O/summary.txt
[ "$G" -ge 1 ] && echo "RESULT: kept German" | tee -a $O/summary.txt || echo "RESULT: lost, back to English" | tee -a $O/summary.txt
a logcat -b crash -d > $O/crash.txt

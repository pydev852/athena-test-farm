#!/bin/bash
# bigicon.sh PKG OUT : for each huge-icon test app, open Athena's Home, the app's Details and Logs, and record crashes
P=$1; O=$2; mkdir -p $O
a() { adb shell "$@" </dev/null; }
dump() { a uiautomator dump /sdcard/u.xml >/dev/null 2>&1; adb exec-out cat /sdcard/u.xml </dev/null > $O/cur.xml; }
node() { grep -o "\(text\|content-desc\)=\"$1\"[^>]*bounds=\"[^\"]*\"" $O/cur.xml | grep -o '\[[0-9,]*\]\[[0-9,]*\]' | head -1 | sed -E 's/\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]/\1 \2 \3 \4/' | awk '{print int(($1+$3)/2), int(($2+$4)/2)}'; }
ontop() { a "dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity' | head -1" | grep -q "$P/"; }
crashes() { a logcat -b crash -d | grep -c "FATAL EXCEPTION"; }
too_large() { a logcat -b crash -d | grep -m1 -o "too large([0-9]*bytes) bitmap" ; }
prefs() { # DataStore file: isFirstTimeRunning=false, logs=true (hides the first-start overlay, shows the Logs menu)
  python3 - > $O/prefs.pb <<'P'
import sys
def v(n):
    o=b""
    while True:
        b=n&0x7F; n>>=7
        if n: o+=bytes([b|0x80])
        else: return o+bytes([b])
f=lambda t,p: bytes([t])+v(len(p))+p
out=b""
for k,val in (("isFirstTimeRunning",0),("logs",1)):
    out+=f(0x0A, f(0x0A,k.encode())+f(0x12,bytes([0x08,val])))
sys.stdout.buffer.write(out)
P
  a run-as $P mkdir -p files/datastore; adb exec-in run-as $P sh -c "cat > files/datastore/settings.preferences_pb" < $O/prefs.pb 2>/dev/null ||
    { adb push $O/prefs.pb /data/local/tmp/p.pb >/dev/null; a "run-as $P sh -c 'cat /data/local/tmp/p.pb > files/datastore/settings.preferences_pb'"; }
}
start() { a am start -W -n $P/com.kin.athena.presentation.MainActivity >/dev/null; }
echo "device: API $(a getprop ro.build.version.sdk), $(a wm size | tail -1), $(a wm density | tail -1)" | tee $O/summary.txt
for V in nodpi5400 nodpi7000 vec2500; do
  for p in $(a pm list packages test.athena.icon | sed 's/package://'); do a pm uninstall $p >/dev/null; done
  adb install -r apps/$V.apk </dev/null >/dev/null
  U=$(a dumpsys package test.athena.icon.$V | grep -m1 -o 'appId=[0-9]*' | cut -d= -f2)
  a am force-stop $P; a pm clear $P >/dev/null; a appops set $P ACTIVATE_VPN allow; prefs
  a logcat -b all -c; a input keyevent KEYCODE_WAKEUP; a wm dismiss-keyguard
  # Home
  start; sleep 15; home=$(crashes); home_big=$(too_large); dump; home_row=$(grep -c "AAA icon $V" $O/cur.xml)
  adb exec-out screencap -p </dev/null > $O/$V-home.png
  # Second start: does it crash again (crash loop)?
  again=-; if [ "$home" != 0 ]; then a logcat -b crash -c; start; sleep 10; again=$(crashes); fi
  # Details
  det=-; if [ "$home" = 0 ]; then c=$(node "AAA icon $V"); if [ -n "$c" ] && ontop; then a logcat -b crash -c; a input tap $c; sleep 5; det=$(crashes); [ "$det" != 0 ] && det="$det $(too_large)"; adb exec-out screencap -p </dev/null > $O/$V-details.png; fi; fi
  # Logs: a log row for the test app, opened straight from the menu
  a am force-stop $P; now=$(date +%s000); a logcat -b crash -c
  for st in DROP BLOCKED; do a "run-as $P sqlite3 databases/packages \"insert into logs(packet_time,protocol,uid,source_ip,source_address,source_port,destination_ip,destination_port,packet_status) values($now,'TCP',$U,'10.0.0.2','example.com','40000','93.184.216.34','443','$st')\"" 2>/dev/null && break; done
  start; sleep 8; logs=-; logs_row=-
  if [ "$(crashes)" = 0 ]; then dump; c=$(node "More options"); if [ -n "$c" ] && ontop; then a input tap $c; sleep 2; dump; c=$(node "Logs"); [ -n "$c" ] && { a input tap $c; sleep 6; logs=$(crashes); [ "$logs" != 0 ] && logs="$logs $(too_large)"; dump; logs_row=$(grep -c "AAA icon $V\|test.athena.icon.$V" $O/cur.xml); adb exec-out screencap -p </dev/null > $O/$V-logs.png; }; fi
  else logs="crashed before Logs (Home)"; fi
  a logcat -b all -d > $O/$V-logcat.txt
  echo "$V: Home crashes=$home ${home_big:+[$home_big]} row=$home_row | restart crashes=$again | Details=$det | Logs=$logs row=$logs_row" | tee -a $O/summary.txt
done

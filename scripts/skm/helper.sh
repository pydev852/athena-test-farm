#!/system/bin/sh
# skipmute helper: what a Shizuku user service (shell uid, no root) would run. Once a second:
#  - focus check (dumpsys window displays); YouTube not focused -> no dump; if we muted YouTube, unmute (user left)
#  - YouTube focused -> dumpsys activity top | adparse.awk -> ad on screen?
#  - ad -> appops PLAY_AUDIO ignore (+ marker file); no ad -> PLAY_AUDIO allow if we muted it
#  - skip_ad_button visible+enabled and the topmost clickable view under its centre is the button -> re-check focus,
#    then input tap (at most one tap per 1.5 s, 6 per ad)
#  - start: if the marker exists (a previous helper died while muted) -> unmute first
#  - SIGTERM/SIGINT/SIGHUP -> unmute if muted, exit
# usage: helper.sh <mode full|mute|watch> <log> [period_cs=100]
YT=com.google.android.youtube
D=/data/local/tmp/skm
MODE=${1:-full}
LOG=${2:-$D/helper.log}
PER=${3:-100}
MK=$D/muted.marker
muted=0; taps=0; lasttap=0; npoll=0
now() { read u _ < /proc/uptime; NOW=${u%.*}${u#*.}; }   # NOW = centiseconds since boot (no fork)
log() { now; echo "$NOW $*" >> "$LOG"; }
unmute() { appops set $YT PLAY_AUDIO allow; muted=0; rm -f $MK; log UNMUTE "$1"; }
mute() { appops set $YT PLAY_AUDIO ignore; muted=1; echo 1 > $MK; log MUTE "$1"; }
focus() { dumpsys window displays | grep -m1 mCurrentFocus; }
trap 'log SIG; [ $muted = 1 ] && unmute signal; log EXIT polls=$npoll; exit 0' TERM INT HUP
now; log START mode=$MODE pid=$$ per=$PER epoch=$(date +%s.%N) up=$NOW
if [ -f $MK ]; then
	log RESTORE "marker found: $(appops get $YT PLAY_AUDIO)"
	unmute restore-on-start
fi
while :; do
	now; t0=$NOW; npoll=$((npoll + 1))
	f=$(focus)
	case "$f" in
	*" $YT/"*)
		set -- $(dumpsys activity top | awk -f $D/adparse.awk)
		yt=$1 prog=$2 skip=$3 en=$4 cx=$5 cy=$6 his=${11} hit=${12}
		now; t1=$NOW
		ad=0; [ "$prog" = 1 -o "$skip" = 1 ] && ad=1
		log P fg=1 ad=$ad prog=$prog skip=$skip en=$en c=$cx,$cy r=$7,$8,$9,${10} hit=$hit his=$his dt=$((t1 - t0))
		if [ $ad = 1 ]; then
			[ $muted = 0 -a $MODE != watch ] && mute ad
			if [ "$skip" = 1 -a "$en" = 1 -a $MODE = full ]; then
				if [ "$his" != 1 ]; then
					log REFUSE hit=$hit
				elif [ $taps -lt 6 -a $((t1 - lasttap)) -ge 150 ]; then
					f2=$(focus)
					case "$f2" in
					*" $YT/"*) input tap $cx $cy; now; lasttap=$NOW; taps=$((taps + 1)); log TAP $cx $cy n=$taps lat=$((lasttap - t0)) ;;
					*) log REFUSE focus="$f2" ;;
					esac
				fi
			fi
		else
			taps=0
			[ $muted = 1 ] && unmute ad-gone
		fi
		;;
	*)
		now; t1=$NOW
		log P fg=0 dt=$((t1 - t0)) f=${f##* }
		taps=0
		[ $muted = 1 ] && unmute not-focused
		;;
	esac
	now; el=$((NOW - t0))
	if [ $el -lt $PER ]; then s=$((PER - el)); ss=$((s % 100)); [ $ss -lt 10 ] && ss=0$ss; sleep $((s / 100)).$ss; fi
done

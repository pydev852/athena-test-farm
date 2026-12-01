#!/system/bin/sh
# usage: cl7.sh <label> <seconds> <usleep_between_clears> <nconn> <chunk> <gap_us>
# Tight direct ACTION_CLEAR_SESSIONS with queued uploads through tun0. Restarts the VPN after each crash and keeps a crash histogram.
LB=$1; T=${2:-600}; G=${3:-30000}; NC=${4:-40}; CH=${5:-32}; GAP=${6:-1000}
PKG=com.kin.athena; cd /data/local/tmp; O=r7-$LB.txt; rm -f $O l7-$LB.txt cl7.stop cl7.done; mkdir -p t7-$LB
S=$PKG/com.kin.athena.service.vpn.service.VpnConnectionServer; A=com.kin.athena.vpn.controller.ACTION_CLEAR_SESSIONS
CL=$PKG/com.kin.athena.service.vpn.service.VpnConnectionClient
logcat -c; logcat -c -b crash
logcat -v threadtime -f /data/local/tmp/l7-$LB.txt DEBUG:* libc:* AndroidRuntime:* lowmemorykiller:* *:S & LP=$!
pkill tcpload; sleep 1
sh route.sh >/dev/null 2>&1
setsid nohup ./tcpload sink 0.0.0.0 8080 512 5 > sink.log 2>&1 </dev/null &
setsid nohup su 2000 /data/local/tmp/tcpload upl 198.51.100.1 8080 $NC $CH $GAP > upl.log 2>&1 </dev/null &
sleep 4; ls /data/tombstones > ts.before
P=$(pidof $PKG); echo "start pid=$P mode=clear gap=$G nconn=$NC chunk=$CH app_sockets=$(awk 'NR>1&&$8==10122' /proc/net/tcp | wc -l) $(date +%T)" > $O
E=$(( $(date +%s)+T )); i=0; c=0
while [ $(date +%s) -lt $E ] && [ ! -f cl7.stop ]; do i=$((i+1))
  cmd activity startservice -n $S -a $A >/dev/null 2>&1
  [ "$G" != 0 ] && usleep $G
  if [ $((i%50)) = 0 ] || [ -z "$(pidof $PKG)" ]; then
    Q=$(pidof $PKG)
    if [ "$Q" != "$P" ]; then c=$((c+1)); echo "CRASH#$c round=$i pid $P -> ${Q:-none} $(date +%T)" >> $O
      sleep 2; for f in $(ls /data/tombstones | grep -v pb); do grep -q "^$f\$" ts.before || { cp /data/tombstones/$f t7-$LB/; echo $f >> ts.before; grep -m1 -E 'signal ' /data/tombstones/$f >> $O; grep -m1 -E 'Abort message' /data/tombstones/$f >> $O; awk '/^backtrace:/{f=1;next} /^(---|$)/{if(f)exit} f' /data/tombstones/$f | head -7 | sed -E 's/ +\(BuildId.*//; s/ +#([0-9]+) pc ([0-9a-f]+) +.*\/([^\/ ]+) /  #\1 \2 \3 /' >> $O; }; done
      n=0; ok=0; while [ $ok -lt 3 ] && [ $n -lt 40 ]; do n=$((n+1)); if ip link show tun0 >/dev/null 2>&1; then ok=$((ok+1)); else ok=0; if [ $((n%8)) = 1 ]; then am force-stop $PKG; sleep 1; am start -n $PKG/.presentation.MainActivity >/dev/null 2>&1; sleep 2; am startservice -n $CL -a com.kin.athena.START_VPN >/dev/null 2>&1; fi; fi; sleep 1; done
      am start -n $PKG/.presentation.MainActivity >/dev/null 2>&1
      sh route.sh >/dev/null 2>&1; P=$(pidof $PKG); echo "restarted pid=$P tun=$(ip link show tun0 2>/dev/null | grep -c tun0) rules=$(ip rule | grep -c 198.51.100.1) $(date +%T)" >> $O
    fi
  fi
  [ $((i%1000)) = 0 ] && echo "round $i pid=$P app_sockets=$(awk 'NR>1&&$8==10122' /proc/net/tcp | wc -l) $(tail -1 upl.log | cut -c1-40) nh=$(grep -E 'VmRSS' /proc/$P/status | tr -s ' \t' ' ') $(date +%T)" >> $O
done
echo "finished rounds=$i crashes=$c pid=$(pidof $PKG) $(date +%T)" >> $O
pkill tcpload; sleep 1; sh unroute.sh >/dev/null 2>&1; kill $LP 2>/dev/null; logcat -d -b crash > c7-$LB.txt 2>/dev/null; touch cl7.done

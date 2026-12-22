#!/usr/bin/env bash
# adbvpn.sh <outdir> <dq.dex> <dv.apk>
# Focused follow-up to adbprobe.sh: the DNS-only VPN (org.athenafarm.dv) together with Private DNS, with resolver logs
# kept per step (logcat is never cleared; each step saves the lines since its start). Only shell actions.
set -u
O=$1 DQX=$2 DV=$3
mkdir -p "$O"; L=$O/vpn.txt; : > "$L"
A() { timeout 90 adb shell "$*" </dev/null 2>&1 | tr -d '\r'; }
log() { echo "$*" | tee -a "$L"; }
res() { log "RES $1 $(echo "$2" | tr '\n' ' ' | cut -c1-600)"; }
DQ="CLASSPATH=/data/local/tmp/ab/dq.dex app_process /system/bin Dq"
dq() { A "$DQ $*" | grep '^DQ'; }
PKG=org.athenafarm.dv
VS="am broadcast -f 0x20 -n $PKG/org.athenafarm.dv.C"
A mkdir -p /data/local/tmp/ab; adb push "$DQX" /data/local/tmp/ab/dq.dex >/dev/null
adb install -r "$DV" 2>&1 | tail -1
A cmd deviceidle whitelist +$PKG >/dev/null
A appops set $PKG ACTIVATE_VPN allow
SDK=$(A getprop ro.build.version.sdk); res sdk "$SDK"
N=0
step() {  # step <name>: save resolver/VPN logs since the previous step
  N=$((N + 1)); now=$(A date +%s.%N | cut -c1-14)
  timeout 60 adb logcat -d -v epoch -T "${T0:-0}" </dev/null 2>/dev/null | grep -E ' (resolv|netd|DnsManager|NetworkMonitor[^:]*|FarmDnsVpn|ConnectivityService|Vpn|VpnManagerService)\s*:' \
    | grep -v -E 'v6 packet|GetAddrInfoHandler|ResNSendHandler|res_nmkquery|send_dg|cache_add|ALREADY IN' > "$O/step$N-$1.log"
  T0=$now
}
T0=$(A date +%s.%N | cut -c1-14)
vstart() { A "$VS -a start --ez v6 $1" >/dev/null; sleep 5; }

res netd.vendor.call1 "$(A service call android.system.net.netd.INetd/default 1)"
res netd.vendor.avc "$(A 'logcat -d -b all' | grep 'avc:' | grep 'u:r:shell' | grep -i netd | tail -2 | sed -E 's/.*avc:/avc:/')"

# A. Opportunistic (default), DNS-only VPN with allowFamily(AF_INET6)
A settings put global private_dns_mode opportunistic
vstart true; step a-start
res a.net "$(dq net)"
res a.resolve1 "$(dq resolve example.org resolve www.wikipedia.org resolve example.com)"
sleep 20
res a.resolve2 "$(dq resolve www.kernel.org resolve pagead2.googlesyndication.com)"
step a-resolve

# B. Switch to strict (AdGuard) while the VPN runs
A settings put global private_dns_specifier dns.adguard-dns.com; A settings put global private_dns_mode hostname
sleep 15
res b.net "$(dq net)"
res b.resolve "$(dq resolve example.org resolve www.mozilla.org resolve pagead2.googlesyndication.com)"
sleep 30
res b.resolve2 "$(dq resolve www.debian.org)"
res b.dumpsys "$(A dumpsys connectivity | grep -E 'VPN CONNECTED' | grep -o -E 'PrivateDnsServerName: [^ ]*|UsePrivateDns: [^ ]*|ValidatedPrivateDnsAddresses: \[[^]]*\]' | head -3)"
step b-strict

# C. Back to opportunistic
A settings put global private_dns_mode opportunistic
sleep 15
res c.resolve "$(dq resolve www.python.org resolve example.org)"
sleep 30
res c.resolve2 "$(dq resolve www.rust-lang.org)"
res c.net "$(dq net)"
step c-opportunistic

# D. Strict set first, then the VPN starts (a user who already uses Private DNS turns on the DNS-only VPN)
A "$VS -a stop" >/dev/null; sleep 3
A settings put global private_dns_mode hostname; sleep 10
res d.novpn.resolve "$(dq resolve pagead2.googlesyndication.com resolve example.org)"
vstart true; step d-start
sleep 10
res d.net "$(dq net)"
res d.resolve "$(dq resolve www.github.com resolve example.org resolve pagead2.googlesyndication.com)"
sleep 30
res d.resolve2 "$(dq resolve www.gnu.org)"
step d-strict-vpn

# E. Private DNS off, VPN on
A settings put global private_dns_mode off; sleep 10
res e.resolve "$(dq resolve www.apache.org resolve example.org)"
step e-off

# F. IPv4-only VPN (no allowFamily): IPv6 reachability for apps (the unreachable ::/0)
vstart false; sleep 3
res f.net "$(dq net)"
res f.v6route "$(A ip -6 route get 2001:4860:4860::8888 2>&1 | head -2)"
step f-v4only

A "$VS -a stop" >/dev/null
A settings delete global private_dns_mode; A settings delete global private_dns_specifier
echo done

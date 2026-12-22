#!/usr/bin/env bash
# adbprobe.sh <outdir> <dq.dex> <dv.apk> <ov2.apk> <vpnaon.dex>
# What `adb shell` (the shell uid, = a Shizuku server started over ADB) can do for DNS / domain ad blocking, on one
# booted emulator. Plain text log in <outdir>/probe.txt; one "RES <key> <value>" line per measured fact.
# Root (su 0) is used ONLY to build test conditions (block TCP 853 on the device, set an Always-on VPN as a user would,
# read dumpsys dnsresolver); every measured action runs as shell.
set -u
O=$1 DQX=$2 DV=$3 OV2=$4 AONX=$5
mkdir -p "$O"; L=$O/probe.txt; : > "$L"
A() { timeout 90 adb shell "$*" </dev/null 2>&1 | tr -d '\r'; }
R() { timeout 90 adb shell "su 0 sh -c '$*'" </dev/null 2>&1 | tr -d '\r'; }
log() { echo "$*" | tee -a "$L"; }
sec() { log ""; log "### $*"; }
run() { log "\$ $*"; A "$@" | head -${HEAD:-40} | tee -a "$L"; }
res() { log "RES $1 $(echo "$2" | tr '\n' ' ' | cut -c1-400)"; }
DQ="CLASSPATH=/data/local/tmp/ab/dq.dex app_process /system/bin Dq"
dq() { A "$DQ $*" | grep '^DQ' | tee -a "$L"; }
SDK=$(A getprop ro.build.version.sdk)
PKG=org.athenafarm.dv
VS="am startservice -n $PKG/org.athenafarm.dv.D"

adb push "$DQX" /data/local/tmp/ab/dq.dex >/dev/null 2>&1 || { A mkdir -p /data/local/tmp/ab; adb push "$DQX" /data/local/tmp/ab/dq.dex >/dev/null; }
adb push "$AONX" /data/local/tmp/ab/aon.dex >/dev/null

sec "0. Image"
res id "$(A id)"
res build "$(A getprop ro.build.version.release) sdk=$SDK type=$(A getprop ro.build.type) $(A getprop ro.build.fingerprint)"
res selinux "$(A getenforce)"
res apex "$(A 'pm list packages --apex-only --show-versioncode 2>/dev/null' | grep -i -E 'resolv|tethering|networkstack|connectivity' | tr '\n' ' ')"
res caps "$(A 'grep -E "^Cap(Eff|Prm|Bnd)" /proc/self/status' | tr '\n' ' ')"
P=$(A dumpsys package com.android.shell)
for p in NETWORK_SETTINGS NETWORK_STACK MAINLINE_NETWORK_STACK CONNECTIVITY_INTERNAL WRITE_SECURE_SETTINGS WRITE_DEVICE_CONFIG \
         WRITE_ALLOWLISTED_DEVICE_CONFIG MANAGE_APP_OPS_MODES CONTROL_VPN CONTROL_ALWAYS_ON_VPN MANAGE_NETWORK_POLICY DUMP \
         MANAGE_TEST_NETWORKS NETWORK_FACTORY; do
  g=$(echo "$P" | grep -m1 -E "android.permission.$p: granted=true" >/dev/null && echo granted || echo no)
  res "perm.$p" "$g"
done

sec "1. Binder services shell can reach (netd / DnsResolver / NetworkStack)"
run "service list | grep -E '(dnsresolver|netd|network_stack|connectivity_native|vpn_management|netpolicy)'"
for s in dnsresolver netd android.system.net.netd.INetd/default network_stack connectivity_native vpn_management netpolicy; do
  res "svccheck.$s" "$(A service check $s)"
  res "svcget.$s" "$(dq svc $s | tail -1)"
done
res call.dnsresolver.1 "$(A service call dnsresolver 1)"
res call.netd.1 "$(A service call netd 1)"
res dumpsys.dnsresolver "$(A dumpsys dnsresolver | head -3)"
res dumpsys.netd "$(A dumpsys netd | head -3)"
res ndc.which "$(A 'command -v ndc; ls -l /system/bin/ndc')"
res ndc.resolver "$(A ndc resolver setnetdns 100 x 1.1.1.1 | head -3)"
res ndc.network "$(A ndc network list | head -3)"
HEAD=60 run cmd connectivity help
HEAD=40 run cmd network_stack help
HEAD=30 run cmd netpolicy help
res avc "$(A 'logcat -d -b all 2>/dev/null' | grep 'avc:' | grep 'u:r:shell' | grep -E 'dnsresolver|netd|bpf|network_stack' | tail -6 | sed -E 's/.*avc:/avc:/')"

sec "2. hosts file, ports, iptables, routes, bpf maps"
res hosts.ls "$(A ls -lZ /system/etc/hosts)"
res hosts.content "$(A cat /system/etc/hosts)"
res hosts.write "$(A 'echo 0.0.0.0 example.org >> /system/etc/hosts; echo rc=$?')"
res hosts.bind "$(A 'echo x > /data/local/tmp/ab/h; mount -o bind /data/local/tmp/ab/h /system/etc/hosts; echo rc=$?')"
res port.unpriv_start "$(A cat /proc/sys/net/ipv4/ip_unprivileged_port_start)"
res bind.udp53 "$(A 'timeout 2 toybox nc -u -l -p 53 2>&1; echo rc=$?')"
res bind.tcp853 "$(A 'timeout 2 toybox nc -l -p 853 2>&1; echo rc=$?')"
res bind.tcp5353 "$(A 'timeout 2 toybox nc -l -p 5853 2>&1; echo rc=$?')"
res iptables "$(A iptables -S OUTPUT | head -3)"
res ip6tables "$(A ip6tables -S OUTPUT | head -3)"
res iprule.show "$(A ip rule show | head -4)"
res iprule.add "$(A 'ip rule add from all to 203.0.113.9 unreachable pref 100; echo rc=$?')"
res iproute.add "$(A 'ip route add unreachable 203.0.113.9/32 table main; echo rc=$?')"
res bpf.ls "$(A 'ls /sys/fs/bpf/ 2>&1 | head -5; ls /sys/fs/bpf/netd_shared 2>&1 | head -3')"
res tc "$(A tc qdisc show 2>&1 | head -2)"
res trafficcontroller "$(A dumpsys connectivity trafficcontroller | grep -i -E 'local_net|LocalNet|ownerMatch|data saver|DataSaver' | head -6)"

sec "3. Private DNS through Settings.Global (shell)"
M0=$(A settings get global private_dns_mode); S0=$(A settings get global private_dns_specifier)
res pdns.initial "mode=$M0 spec=$S0 default=$(A settings get global private_dns_default_mode)"
dq net
dq resolve pagead2.googlesyndication.com resolve example.com
T0=$(date +%s%N)
A settings put global private_dns_specifier dns.adguard-dns.com
A settings put global private_dns_mode hostname
res pdns.put "mode=$(A settings get global private_dns_mode) spec=$(A settings get global private_dns_specifier)"
W1=$(dq wait googleads.g.doubleclick.net 0.0.0.0 30000)
W2=$(dq wait pagead2.googlesyndication.com 0.0.0.0 360000)
res pdns.adguard.fresh "$W1"
res pdns.adguard.cachedbefore "$W2"
res pdns.adguard.example "$(dq resolve example.com)"
res pdns.adguard.net "$(dq net)"
res pdns.adguard.dumpsys "$(A dumpsys connectivity | grep -i -E 'PrivateDns|private dns' | head -6)"

# A strict hostname that does not exist: what apps get
A settings put global private_dns_specifier nonexistent-farm-host.invalid
A settings put global private_dns_mode hostname
sleep 15
res pdns.bogus.resolve "$(dq resolve www.wikipedia.org)"
res pdns.bogus.net "$(dq net)"
res pdns.bogus.notif "$(A dumpsys notification --noredact | grep -i -E 'private dns|PRIVATE_DNS|android.title=.*(DNS|internet)' | head -4)"

# A network that blocks TCP 853 (test condition set as root)
R "iptables -I OUTPUT -p tcp --dport 853 -j REJECT --reject-with tcp-reset; ip6tables -I OUTPUT -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
A settings put global private_dns_specifier dns.adguard-dns.com
A settings put global private_dns_mode hostname
sleep 20
res pdns.block853.strict "$(dq resolve www.github.com)"
res pdns.block853.strict.net "$(dq net)"
A settings put global private_dns_mode opportunistic
sleep 5
res pdns.block853.opportunistic "$(dq resolve www.mozilla.org)"
res pdns.block853.opportunistic.net "$(dq net)"
if [ "$SDK" -ge 35 ]; then
  # DDR: Private DNS through the provider's _dns SVCB record, DoH on 443 (Quad9 publishes one)
  A settings put global private_dns_specifier dns.quad9.net
  A settings put global private_dns_mode hostname
  sleep 20
  res ddr.off.quad9 "$(dq resolve www.kernel.org)"
  res ddr.flagwrite "$(A device_config put connectivity dns_ddr_version 1; A device_config put connectivity networkmonitor_async_privdns_resolution 1; echo get=$(A device_config get connectivity dns_ddr_version),$(A device_config get connectivity networkmonitor_async_privdns_resolution))"
  A cmd connectivity airplane-mode enable; sleep 5; A cmd connectivity airplane-mode disable; sleep 30
  res ddr.on.quad9 "$(dq resolve www.debian.org)"
  res ddr.on.net "$(dq net)"
  res ddr.on.dnsresolver "$(R dumpsys dnsresolver | grep -i -E 'doh|https|dot' | head -8)"
  A device_config delete connectivity dns_ddr_version; A device_config delete connectivity networkmonitor_async_privdns_resolution
fi
R "iptables -D OUTPUT -p tcp --dport 853 -j REJECT --reject-with tcp-reset; ip6tables -D OUTPUT -p tcp --dport 853 -j REJECT --reject-with tcp-reset"

sec "4. DNS-only VPN (VPN-lite) next to the Shizuku firewall"
A settings put global private_dns_mode opportunistic
adb install -r "$DV" 2>&1 | tail -1 | tee -a "$L"
adb install -r "$OV2" 2>&1 | tail -1 | tee -a "$L"
A cmd deviceidle whitelist +$PKG >/dev/null; A cmd deviceidle whitelist +org.athenafarm.ov2 >/dev/null
st() { A logcat -c; A "$VS $*" | tail -1; sleep 4; A logcat -d -s FarmDnsVpn | grep -v beginning | tail -3; }
res vpn.appops.before "$(A appops get $PKG ACTIVATE_VPN)"
res vpn.start.noconsent "$(st --ez v6 false)"
res vpn.appops.set "$(A "appops set $PKG ACTIVATE_VPN allow; echo rc=\$?") $(A appops get $PKG ACTIVATE_VPN)"
res vpn.start.consent.v4only "$(st --ez v6 false)"
res vpn.v4only.net "$(dq net)"
res vpn.v4only.vpnroutes "$(A dumpsys connectivity | grep -E 'VPN CONNECTED|InterfaceName: tun' | grep -o -E 'Routes: \[[^]]*\]' | head -2)"
A logcat -c
res vpn.v4only.resolve "$(dq resolve example.org resolve pagead2.googlesyndication.com resolve example.com)"
RX0=$(A cat /sys/class/net/tun0/statistics/rx_bytes); TX0=$(A cat /sys/class/net/tun0/statistics/tx_bytes)
res vpn.v4only.http "$(A "printf 'HEAD /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n' | timeout 5 toybox nc -w 5 connectivitycheck.gstatic.com 80 | head -1; echo; printf 'HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n' | timeout 5 toybox nc -w 5 example.com 80 | head -1")"
res vpn.v4only.tunbytes "rx $RX0->$(A cat /sys/class/net/tun0/statistics/rx_bytes) tx $TX0->$(A cat /sys/class/net/tun0/statistics/tx_bytes)"
res vpn.v4only.log "$(A logcat -d -s FarmDnsVpn | grep -v beginning | tail -8)"
res vpn.v6.addr "$(A ip -6 addr show scope global | grep inet6 | head -3)"
res vpn.start.v6allowed "$(st --ez v6 true)"
res vpn.v6allowed.vpnroutes "$(A dumpsys connectivity | grep -E 'VPN CONNECTED|InterfaceName: tun' | grep -o -E 'Routes: \[[^]]*\]' | head -2)"
# Strict Private DNS while the DNS-only VPN runs: who answers?
A logcat -c
A settings put global private_dns_specifier dns.adguard-dns.com; A settings put global private_dns_mode hostname; sleep 12
res vpn.strict.resolve "$(dq resolve example.org resolve pagead2.googlesyndication.com resolve www.wikipedia.org)"
res vpn.strict.net "$(dq net)"
res vpn.strict.log "$(A logcat -d -s FarmDnsVpn | grep -v beginning | tail -6)"
A logcat -c
A settings put global private_dns_mode opportunistic; sleep 8
res vpn.opportunistic.resolve "$(dq resolve example.org resolve www.python.org)"
res vpn.opportunistic.log "$(A logcat -d -s FarmDnsVpn | grep -v beginning | grep -E 'tcp|q ' | tail -6)"
# Always-on VPN as shell, then another VPN app (pre-consented) takes the slot
res vpn.aon.shell "$(A CLASSPATH=/data/local/tmp/ab/aon.dex app_process /system/bin VpnAlwaysOn $PKG 0 | tail -2)"
A appops set org.athenafarm.ov2 ACTIVATE_VPN allow
A logcat -c
A "am startservice -n org.athenafarm.ov2/org.athenafarm.dv.D --ez v6 true" >/dev/null; sleep 5
res vpn.other.takes "$(A logcat -d -s FarmDnsVpn | grep -v beginning | tail -4)"
# The other app as Always-on (set as root, like the user would in Settings), then this app tries again
R "CLASSPATH=/data/local/tmp/ab/aon.dex app_process /system/bin VpnAlwaysOn org.athenafarm.ov2 0" >/dev/null
sleep 3
res vpn.aon.other "$(A settings get secure always_on_vpn_app)"
res vpn.start.vs.alwayson "$(st --ez v6 true)"
R "CLASSPATH=/data/local/tmp/ab/aon.dex app_process /system/bin VpnAlwaysOn - 0" >/dev/null
A "am startservice -n org.athenafarm.ov2/org.athenafarm.dv.D -a stop" >/dev/null
A "$VS -a stop" >/dev/null

sec "5. The app writes Private DNS itself after a one-time shell grant"
res grant.before "$(A logcat -c; A "$VS -a pdns --es mode opportunistic" >/dev/null; sleep 2; A logcat -d -s FarmDnsVpn | grep pdns | tail -1)"
res grant "$(A "pm grant $PKG android.permission.WRITE_SECURE_SETTINGS; echo rc=\$?")"
res grant.after "$(A logcat -c; A "$VS -a pdns --es mode hostname --es host dns.adguard-dns.com" >/dev/null; sleep 2; A logcat -d -s FarmDnsVpn | grep pdns | tail -1) setting=$(A settings get global private_dns_mode)/$(A settings get global private_dns_specifier)"

sec "6. Other shell levers"
res proxy.put "$(A settings put global http_proxy 127.0.0.1:3128; A settings get global http_proxy)"
res proxy.dumpsys "$(A dumpsys connectivity | grep -i -E 'global proxy|HttpProxy' | head -3)"
A settings delete global http_proxy >/dev/null; A settings put global http_proxy :0 >/dev/null
res netpolicy.restrictbg "$(A cmd netpolicy get restrict-background)"
res appops.vpn.ops "$(A appops get $PKG | grep -i vpn)"

sec "restore"
if [ "$M0" = null ]; then A settings delete global private_dns_mode; else A settings put global private_dns_mode "$M0"; fi
if [ "$S0" = null ]; then A settings delete global private_dns_specifier; else A settings put global private_dns_specifier "$S0"; fi
res pdns.restored "$(A settings get global private_dns_mode)/$(A settings get global private_dns_specifier)"
timeout 60 adb logcat -d -v epoch -b all > "$O/logcat.txt" 2>&1
echo done

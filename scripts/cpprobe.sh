#!/usr/bin/env bash
# Every device-side wait is bounded by timeout(1); the workflow step has timeout-minutes too.
# cpprobe.sh <api> <outdir>: how the emulator's Wi-Fi reaches the runner (which host process owns its sockets, whether a
# TAP backend for Wi-Fi exists). Diagnostic only.
set -u
API=$1 OUT=$2; mkdir -p "$OUT"
SDK=${ANDROID_HOME:-/usr/local/lib/android/sdk}
export PATH=$SDK/platform-tools:$PATH
bash scripts/cpemu.sh "$API" 900 "$OUT/a" || exit 0
E=$SDK/emulator/emulator
{ echo "### help-all (net/wifi/tap/dns)"; $E -help-all 2>&1 | grep -iE -A2 'tap|wifi|netsim|dns|user-mode|net-|slirp|packet' | head -150
  echo "### processes"; ps -eo pid,user,args | grep -iE 'netsim|qemu|emulator' | grep -v grep | cut -c1-300
  echo "### guest"; adb shell ip addr; adb shell ip route; adb shell 'dumpsys connectivity networks 2>/dev/null | grep NetworkAgentInfo | cut -c1-700'
} > "$OUT/probe-a.txt" 2>&1
sudo ip addr add 203.0.113.1/32 dev lo
nohup python3 -m http.server 8080 --bind 203.0.113.1 > /dev/null 2>&1 &
sleep 1
for net in wifi cell; do
	if [ $net = cell ]; then adb shell svc wifi disable; sleep 8; else adb shell svc data disable; sleep 8; fi
	adb shell 'ip route get 203.0.113.1' >> "$OUT/probe-a.txt"
	timeout 40 adb shell 'su 0 sh -c "(echo GET / HTTP/1.0; sleep 20) | timeout 30 toybox nc 203.0.113.1 8080 > /dev/null"' &
	sleep 5
	{ echo "### $net: host sockets to 203.0.113.1"; sudo ss -tnp dst 203.0.113.1; sudo ss -tunp | grep -vE '127.0.0.1:5037|:22 ' | head -40; } >> "$OUT/probe-a.txt" 2>&1
	wait; sleep 1
	adb shell svc wifi enable; adb shell svc data enable; sleep 8
done
cat "$OUT/probe-a.txt"
# Second boot: Wi-Fi on a TAP with dnsmasq DHCP on the runner
if $E -help-all 2>&1 | grep -q -- '-wifi-tap'; then
	adb emu kill; sleep 10; pkill -f qemu-system; sleep 2
	sudo apt-get install -y -qq dnsmasq-base > /dev/null 2>&1; which dnsmasq
	sudo ip tuntap add dev tapcp mode tap user "$(id -un)"
	sudo ip addr add 192.168.77.1/24 dev tapcp; sudo ip link set tapcp up
	sudo dnsmasq --interface=tapcp --bind-interfaces --dhcp-range=192.168.77.50,192.168.77.99,12h --dhcp-option=3,192.168.77.1 \
		--dhcp-option=6,192.168.77.1 --log-dhcp --log-queries --log-facility="$OUT/dnsmasq.log" --server=8.8.8.8 --no-resolv --pid-file="$OUT/dnsmasq.pid"
	sudo sysctl -qw net.ipv4.ip_forward=1
	DEV=$(ip route show default | awk '{print $5; exit}')
	sudo iptables -t nat -A POSTROUTING -s 192.168.77.0/24 -o "$DEV" -j MASQUERADE
	sudo iptables -I FORWARD -i tapcp -j ACCEPT; sudo iptables -I FORWARD -o tapcp -j ACCEPT
	bash scripts/cpemu.sh "$API" 900 "$OUT/b" -wifi-tap tapcp
	sleep 30
	{ echo "### tap boot"; adb shell ip addr; adb shell ip route
	  adb shell 'dumpsys connectivity networks 2>/dev/null | grep NetworkAgentInfo | cut -c1-900'
	  adb shell 'dumpsys wifi | grep -iE "mWifiInfo|SSID" | head -5'
	  ip -s link show tapcp; sudo cat "$OUT/dnsmasq.log" | tail -40
	  adb shell svc data disable; sleep 15
	  adb shell 'dumpsys connectivity networks 2>/dev/null | grep NetworkAgentInfo | cut -c1-900'
	  adb shell 'ping -c 3 8.8.8.8; ping -c 2 192.168.77.1'
	  sudo tail -30 "$OUT/dnsmasq.log"
	  adb shell 'dumpsys connectivity 2>/dev/null | grep -iE "NetworkMonitor|captive|probe" | head -40'
	} > "$OUT/probe-b.txt" 2>&1
	cat "$OUT/probe-b.txt"
	sudo chmod a+r "$OUT"/*.log
fi

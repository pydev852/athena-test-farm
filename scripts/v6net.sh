#!/usr/bin/env bash
# v6net.sh up <outdir>  |  v6net.sh mode dual|v4|v6|dead|mtu   (run as root)
# The emulator's Wi-Fi as a TAP of the runner (tapcp), with any mix of IP versions. The runner is the router, the DNS
# server and the whole "internet" (scripts/v6srv.py): 203.0.113.0/24 and 2001:db8:100::/64 are its own addresses.
#   dual  DHCPv4 + router advertisements          v4    DHCPv4 only
#   v6    router advertisements only, with DNS64 and NAT64 (tayga, 2001:db8:64:64::/96)
#   dead  like dual, but every IPv6 packet from the phone except neighbour discovery is dropped without an answer
#   mtu   like dual, with a 1280 byte link        v6dns like v6, but DNS through NAT64 gets no answer
# TCP and UDP ports 20000-29999 of any address reach v6srv's echo servers, so every probe can have a port of its own.
set -u
R=/run/v6net; mkdir -p $R
T=tapcp
WAN=$(ip route show default | awk '{print $5; exit}')

nat() { # nat <iptables> <chain> <match> <v4/v6 address>
	$1 -w -t nat -A $2 $3 -p tcp --dport 20000:29999 -j DNAT --to-destination "$4:8080"
	$1 -w -t nat -A $2 $3 -p udp --dport 20000:29999 -j DNAT --to-destination "$4:9090"
	for p in tcp udp; do $1 -w -t nat -A $2 $3 -p $p --dport 53 -j DNAT --to-destination "$4:5300"; done
}

case $1 in
up)
	P="dnsmasq-base radvd tayga tcpdump conntrack"
	apt-get install -y -qq $P > /dev/null 2>&1 || { apt-get update -qq; apt-get install -y -qq $P; }
	systemctl stop radvd tayga 2>/dev/null
	modprobe ip6table_nat 2>/dev/null; modprobe ip6table_raw 2>/dev/null
	sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0
	ip tuntap add dev $T mode tap user "${SUDO_USER:-runner}"
	sysctl -qw net.ipv6.conf.$T.accept_ra=0 net.ipv4.conf.$T.rp_filter=0
	ip addr add 192.168.77.1/24 dev $T
	ip -6 addr add 2001:db8:77::1/64 dev $T nodad
	ip -6 addr add fd77::1/64 dev $T nodad
	ip link set $T up
	ip -6 addr add fe80::1/64 dev $T nodad
	ip route add local 203.0.113.0/24 dev lo
	ip -6 route add local 2001:db8:100::/64 dev lo
	# NAT64
	mkdir -p /var/lib/tayga
	printf 'tun-device nat64\nipv4-addr 192.168.255.1\nprefix 2001:db8:64:64::/96\ndynamic-pool 192.168.255.0/24\ndata-dir /var/lib/tayga\n' > $R/tayga.conf
	tayga --config $R/tayga.conf --mktun
	sysctl -qw net.ipv4.conf.nat64.rp_filter=0
	ip link set nat64 up
	ip addr add 192.168.254.1/32 dev nat64
	ip route add 192.168.255.0/24 dev nat64
	ip -6 route add 2001:db8:64:64::/96 dev nat64
	tayga --config $R/tayga.conf --pidfile $R/tayga.pid
	# Emulator ports, DNS and the way to the real internet
	nat iptables PREROUTING "-i $T" 192.168.77.1
	nat iptables PREROUTING "-i nat64" 192.168.77.1
	nat ip6tables PREROUTING "-i $T ! -d 2001:db8:64:64::/96" "[2001:db8:77::1]"
	# Mobile data is the emulator's own user-mode network: its connections come from the runner itself
	for p in tcp udp; do iptables -w -t raw -A OUTPUT -d 203.0.113.0/24 -p $p --dport 20000:29999 -j NFLOG --nflog-group 5; done
	for p in tcp:8080 udp:9090; do iptables -w -t nat -A OUTPUT -d 203.0.113.0/24 -p ${p%:*} --dport 20000:29999 -j DNAT --to-destination 192.168.77.1:${p#*:}; done
	iptables -w -t nat -A POSTROUTING -s 192.168.77.0/24 -o "$WAN" -j MASQUERADE
	iptables -w -t nat -A POSTROUTING -s 192.168.255.0/24 -o "$WAN" -j MASQUERADE
	for t in iptables ip6tables; do for i in $T nat64; do $t -w -I FORWARD -i $i -j ACCEPT; $t -w -I FORWARD -o $i -j ACCEPT; $t -w -I INPUT -i $i -j ACCEPT; done; done
	# A dead host: 203.0.113.250 and 2001:db8:100::dead never answer
	iptables -w -t raw -A PREROUTING -d 203.0.113.250 -j DROP
	ip6tables -w -t raw -N V6GONE
	ip6tables -w -t raw -A V6GONE -d 2001:db8:100::dead -j DROP
	ip6tables -w -t raw -N V6DEAD
	for t in 133 135 136; do ip6tables -w -t raw -A V6DEAD -p icmpv6 --icmpv6-type $t -j RETURN; done
	ip6tables -w -t raw -A V6DEAD -j DROP
	ip addr; ip -6 route; iptables -t nat -S; ip6tables -t nat -S
	;;
mode)
	pkill -x dnsmasq; pkill -x radvd
	sleep 1
	ip6tables -w -t raw -F PREROUTING
	ip6tables -w -t raw -A PREROUTING -i $T -j V6GONE
	# v6dns: as v6, but only the network's own IPv6 DNS server answers
	iptables -w -D INPUT -i nat64 -p udp --dport 5300 -j DROP 2>/dev/null
	want=$2; [ "$2" = v6dns ] && { iptables -w -I INPUT -i nat64 -p udp --dport 5300 -j DROP; set -- mode v6; }
	echo "$2" > $R/mode
	mtu=1500; [ "$2" = mtu ] && mtu=1280
	ip link set $T mtu $mtu
	if [ "$2" != v6 ]; then
		dnsmasq --interface=$T --bind-interfaces --port=0 --dhcp-range=192.168.77.50,192.168.77.99,1h --dhcp-option=3,192.168.77.1 \
			--dhcp-option=6,192.168.77.1 $([ $mtu = 1280 ] && echo --dhcp-option=26,1280) --log-dhcp --log-facility=$R/dnsmasq.log --dhcp-leasefile=$R/leases --pid-file=$R/dnsmasq.pid
	fi
	if [ "$2" != v4 ]; then
		{
			echo "interface $T { AdvSendAdvert on; MinRtrAdvInterval 5; MaxRtrAdvInterval 15; AdvDefaultLifetime 1800;"
			[ $mtu = 1280 ] && echo "AdvLinkMTU 1280;"
			echo "prefix 2001:db8:77::/64 { AdvValidLifetime 7200; AdvPreferredLifetime 3600; };"
			echo "prefix fd77::/64 { AdvValidLifetime 7200; AdvPreferredLifetime 3600; };"
			# No IPv6 DNS server in dead mode: DNS must not depend on what does not work
			[ "$2" != dead ] && echo "RDNSS 2001:db8:77::1 { AdvRDNSSLifetime 1800; };"
			echo "};"
		} > $R/radvd.conf
		radvd -C $R/radvd.conf -p $R/radvd.pid -m logfile -l $R/radvd.log
	fi
	[ "$2" = dead ] && ip6tables -w -t raw -A PREROUTING -i $T -j V6DEAD
	conntrack -F 2>/dev/null
	true
	;;
esac

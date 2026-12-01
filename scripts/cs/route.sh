#!/system/bin/sh
# Routes uid 2000 traffic to a guest-local sink through tun0 (otherwise the kernel's local table short-circuits it and
# Athena never sees it). The emulator kernel may lack dummy0: create it.
ip link show dummy0 >/dev/null 2>&1 || { ip link add dummy0 type dummy 2>/dev/null; ip link set dummy0 up 2>/dev/null; }
ip addr add 198.51.100.1/24 dev dummy0 2>/dev/null
ip rule add pref 1 lookup local 2>/dev/null; ip rule del pref 0 lookup local 2>/dev/null
while ip rule del pref 0 2>/dev/null; do :; done
ip rule add pref 0 to 198.51.100.1/32 uidrange 2000-2000 lookup tun0
for f in all tun0; do echo 1 > /proc/sys/net/ipv4/conf/$f/accept_local; echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; done
ip rule | head -3

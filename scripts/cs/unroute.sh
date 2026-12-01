#!/system/bin/sh
# Undo route.sh. netd refuses to start if the local rule is not at pref 0, so never leave it moved.
ip rule add pref 0 lookup local 2>/dev/null
while ip rule del pref 0 to 198.51.100.1/32 uidrange 2000-2000 2>/dev/null; do :; done
ip rule del pref 1 lookup local 2>/dev/null
ip rule | head -2

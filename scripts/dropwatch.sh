#!/system/bin/sh
# dropwatch.sh <iptables match and target...>: insert the rule at INPUT 1 and delete it as soon as it has matched
# a packet, so an nth rule drops exactly one (the nth counter of these kernels matches again within a few seconds).
iptables -w -I INPUT 1 "$@" || { echo "insert failed"; exit 1; }
echo inserted
i=0
while [ $i -lt 20000 ]; do
	n=$(iptables -w -L INPUT 1 -v -n -x | awk '{print $1; exit}')
	if [ "${n:-0}" -ge 1 ]; then
		iptables -w -D INPUT "$@"
		echo "removed after $n"
		exit 0
	fi
	i=$((i + 1))
done
iptables -w -D INPUT "$@"
echo "removed at timeout after ${n:-0}"

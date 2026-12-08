#!/bin/bash
# per condition: packet capture -> handshake/DNS/reset table and flow summary (tshark)
for c in "$1"/*/cap.pcap; do
  d=$(dirname "$c")
  sudo tshark -r "$c" -n -T fields -E separator=/t -E occurrence=f \
    -Y 'tcp.flags.syn==1 || tcp.flags.reset==1 || tls.handshake.type==1 || udp.port==53 || tcp.port==53 || quic.long.packet_type==0 || icmp || icmpv6.type<128' \
    -e frame.time_epoch -e sll.ifindex -e sll.pkttype -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e tcp.srcport -e tcp.dstport \
    -e udp.srcport -e udp.dstport -e tcp.flags -e tls.handshake.extensions_server_name -e dns.qry.name -e dns.qry.type \
    -e dns.flags.rcode -e dns.a -e icmp.type -e icmp.code -e frame.len > "$d/events.tsv" 2>"$d/tshark.err" || true
  sudo tshark -r "$c" -n -q -z conv,tcp -z conv,udp > "$d/conv.txt" 2>>"$d/tshark.err" || true
  gzip -f "$c"
  echo "$d: $(wc -l < "$d/events.tsv") events"
done

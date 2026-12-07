// ytcap: tiny packet capture for the emulator (root), all interfaces except lo, pcap with LINUX_SLL2 (ifindex kept).
// Outgoing packets and DNS answers are kept whole (TLS/QUIC ClientHello, DNS); other incoming packets are cut to 160 bytes
// so hours of video stay small. usage: ytcap <out.pcap> [max_mb]; stops on SIGINT/SIGTERM.
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static volatile int stop;
static void onsig(int s) { (void)s; stop = 1; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: ytcap out.pcap [max_mb]\n"); return 2; }
    long maxb = (argc > 2 ? atol(argv[2]) : 600) * 1024L * 1024L;
    int s = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    if (s < 0) { perror("socket"); return 1; }
    int lo = if_nametoindex("lo");
    FILE *f = fopen(argv[1], "wb");
    if (!f) { perror("fopen"); return 1; }
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = onsig;
    sigaction(SIGINT, &sa, 0); sigaction(SIGTERM, &sa, 0);
    uint32_t gh[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 65535, 276};
    fwrite(gh, 4, 6, f);
    long tot = 24; unsigned char buf[65536]; int n = 0;
    struct timeval tv = {1, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (!stop && tot < maxb) {
        struct sockaddr_ll a; socklen_t al = sizeof a;
        ssize_t r = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&a, &al);
        if (r < 0) { if (stop) break; fflush(f); continue; }
        if (a.sll_ifindex == lo) continue;
        size_t keep = r;
        if (a.sll_pkttype != PACKET_OUTGOING && r > 160) {
            int dns = 0;
            unsigned short proto = ntohs(a.sll_protocol);
            if (proto == ETH_P_IP && r > 28 && buf[9] == 17) { int ihl = (buf[0] & 15) * 4; if (r > ihl + 4 && ((buf[ihl] << 8) | buf[ihl + 1]) == 53) dns = 1; }
            if (proto == ETH_P_IPV6 && r > 48 && buf[6] == 17) { if (((buf[40] << 8) | buf[41]) == 53) dns = 1; }
            if (!dns) keep = 160;
        }
        struct timeval now; gettimeofday(&now, 0);
        unsigned char h[20]; memset(h, 0, sizeof h);
        memcpy(h, &a.sll_protocol, 2);                       // protocol, network order
        uint32_t ifi = htonl(a.sll_ifindex); memcpy(h + 4, &ifi, 4);
        uint16_t hat = htons(a.sll_hatype); memcpy(h + 8, &hat, 2);
        h[10] = a.sll_pkttype; h[11] = a.sll_halen > 8 ? 8 : a.sll_halen; memcpy(h + 12, a.sll_addr, h[11]);
        uint32_t rh[4] = {(uint32_t)now.tv_sec, (uint32_t)now.tv_usec, (uint32_t)(keep + 20), (uint32_t)(r + 20)};
        fwrite(rh, 4, 4, f); fwrite(h, 1, 20, f); fwrite(buf, 1, keep, f);
        tot += 16 + 20 + keep;
        if (++n % 200 == 0) fflush(f);
    }
    fclose(f);
    fprintf(stderr, "ytcap: %d packets, %ld bytes\n", n, tot);
    return 0;
}

// pktinj: writes crafted IP packets into a tun device (AF_PACKET, root), so the VPN app reads them as if an app had
// sent them. Cases follow the malformed-packet findings of the RFC audit (BUGS-RFC.md, area 1 and 4).
//   pktinj <ifname> <src4> <dst4> <dport> <case> [count] [seed]
// cases:
//   optzero   IPv4 SYN whose options are MSS then kind 5 with length 0 (R1: endless option loop in the old engine)
//   doff4     IPv4 SYN with Data Offset 0..4 (R2; the old Kotlin filter drops these)
//   doff6     IPv6 SYN with Data Offset 0..4 (R2 over IPv6: 65 KB memcpy past the 10000-byte buffer in the old engine)
//   v6ext     IPv6 Hop-by-Hop chain with length 255 headers up to the end of an 8000-byte packet (R3 over-read)
//   frag      IPv4 UDP and TCP fragments: first fragments with MF, later fragments at many offsets (R8)
//   ihl       IPv4 IHL 0..4 and 15 with a short total length, total length mismatches
//   ws        IPv4 SYN with window scale 15, 40 and 255 (R11)
//   flags     IPv4 TCP SYN+RST, SYN+FIN, URG, all flags, bare ACK/RST to unknown tuples (R10)
//   udplen    IPv4/IPv6 UDP with length 0, 7, 9 and 65535; UDP to port 53 with a truncated DNS header
//   icmp      ICMP echo of 4 bytes, ICMP errors, ICMPv6 echo
//   fuzz      random mutations of the templates above and random bytes with version 4 or 6
// Prints: PKTINJ case=<case> sent=<n> errors=<n> [first error]
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int S, IFI, SENT, ERRS;
static char ERR1[128];
static uint32_t SRC, DST;
static int DPORT;
static uint8_t SRC6[16], DST6[16];

static void tx(const uint8_t *p, size_t n) {
    struct sockaddr_ll a = {0};
    a.sll_family = AF_PACKET; a.sll_ifindex = IFI;
    a.sll_protocol = htons((p[0] >> 4) == 6 ? ETH_P_IPV6 : ETH_P_IP);
    if (sendto(S, p, n, 0, (struct sockaddr *) &a, sizeof(a)) < 0) {
        if (!ERRS++) snprintf(ERR1, sizeof(ERR1), "len %zu: %s", n, strerror(errno));
    } else SENT++;
    usleep(1000);
}

static uint16_t csum(const void *d, size_t n, uint32_t s) {
    const uint8_t *b = d;
    for (size_t i = 0; i + 1 < n; i += 2) s += (b[i] << 8) | b[i + 1];
    if (n & 1) s += b[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return htons((uint16_t) ~s);
}
static uint32_t sum16(const void *d, size_t n) {
    const uint8_t *b = d; uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += (b[i] << 8) | b[i + 1];
    if (n & 1) s += b[n - 1] << 8;
    return s;
}

// IPv4 header at p, total length n, protocol pr; fills the checksum
static void ip4(uint8_t *p, size_t n, int pr, uint16_t frag) {
    memset(p, 0, 20);
    p[0] = 0x45; p[2] = n >> 8; p[3] = n & 0xff; p[4] = rand() & 0xff; p[5] = rand() & 0xff;
    p[6] = frag >> 8; p[7] = frag & 0xff; p[8] = 64; p[9] = pr;
    memcpy(p + 12, &SRC, 4); memcpy(p + 16, &DST, 4);
    uint16_t c = csum(p, 20, 0); memcpy(p + 10, &c, 2);
}
static void ip6(uint8_t *p, size_t plen, int nxt) {
    memset(p, 0, 40);
    p[0] = 0x60; p[4] = plen >> 8; p[5] = plen & 0xff; p[6] = nxt; p[7] = 64;
    memcpy(p + 8, SRC6, 16); memcpy(p + 24, DST6, 16);
}
// transport checksum over the pseudo header (v4 or v6); t = transport header, n = transport length, off = csum offset
static void l4sum(uint8_t *pkt, uint8_t *t, size_t n, int pr, int off) {
    t[off] = t[off + 1] = 0;
    uint32_t s = 0;
    if ((pkt[0] >> 4) == 4) { s += sum16(pkt + 12, 8); }
    else { s += sum16(pkt + 8, 32); }
    s += pr; s += (uint32_t) n;
    uint16_t c = csum(t, n, s); memcpy(t + off, &c, 2);
}
// TCP header at t: flags, data offset (32-bit words), options copied after the 20 bytes
static void tcp(uint8_t *t, int flags, int doff, const uint8_t *opt, int optn) {
    memset(t, 0, 20);
    uint16_t sp = 20000 + rand() % 40000; t[0] = sp >> 8; t[1] = sp & 0xff; t[2] = DPORT >> 8; t[3] = DPORT & 0xff;
    uint32_t seq = rand(); memcpy(t + 4, &seq, 4);
    t[12] = (doff & 0xf) << 4; t[13] = flags; t[14] = 0xff; t[15] = 0xff;
    if (opt && optn) memcpy(t + 20, opt, optn);
}

enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32 };

static void syn4(const uint8_t *opt, int optn, int doff, int flags, size_t extra) {
    uint8_t p[2048] = {0}; size_t tl = 20 + optn + extra; size_t n = 20 + tl;
    tcp(p + 20, flags, doff, opt, optn);
    for (size_t i = 0; i < extra; i++) p[40 + optn + i] = (uint8_t) rand();
    ip4(p, n, 6, 0x4000); l4sum(p, p + 20, tl, 6, 16); tx(p, n);
}
static void syn6(const uint8_t *opt, int optn, int doff, int flags, size_t extra) {
    uint8_t p[2048] = {0}; size_t tl = 20 + optn + extra; size_t n = 40 + tl;
    tcp(p + 40, flags, doff, opt, optn);
    for (size_t i = 0; i < extra; i++) p[60 + optn + i] = (uint8_t) rand();
    ip6(p, tl, 6); l4sum(p, p + 40, tl, 6, 16); tx(p, n);
}
static void udp4(size_t dlen, int ulen, int dport, uint16_t frag) {
    uint8_t p[9000] = {0}; size_t n = 28 + dlen;
    uint16_t sp = 20000 + rand() % 40000; p[20] = sp >> 8; p[21] = sp & 0xff; p[22] = dport >> 8; p[23] = dport & 0xff;
    int ul = ulen >= 0 ? ulen : (int) (8 + dlen); p[24] = ul >> 8; p[25] = ul & 0xff;
    for (size_t i = 0; i < dlen; i++) p[28 + i] = (uint8_t) rand();
    ip4(p, n, 17, frag); l4sum(p, p + 20, 8 + dlen, 17, 6); tx(p, n);
}
static void udp6(size_t dlen, int ulen, int dport) {
    uint8_t p[9000] = {0}; size_t n = 48 + dlen;
    uint16_t sp = 20000 + rand() % 40000; p[40] = sp >> 8; p[41] = sp & 0xff; p[42] = dport >> 8; p[43] = dport & 0xff;
    int ul = ulen >= 0 ? ulen : (int) (8 + dlen); p[44] = ul >> 8; p[45] = ul & 0xff;
    for (size_t i = 0; i < dlen; i++) p[48 + i] = (uint8_t) rand();
    ip6(p, 8 + dlen, 17); l4sum(p, p + 40, 8 + dlen, 17, 6); tx(p, n);
}

static void c_optzero(int count) {
    for (int i = 0; i < count; i++) {
        uint8_t o1[8] = {2, 4, 0x05, 0xb4, 5, 0, 0, 0};      // MSS, then SACK kind with length 0
        uint8_t o2[4] = {8, 0, 0, 0};                          // timestamp kind with length 0 first
        uint8_t o3[12] = {1, 1, 3, 3, 7, 2, 4, 0x05, 0xb4, 30, 0, 1}; // NOPs, WS, MSS, kind 30 length 0
        if (i % 3 == 0) syn4(o1, 8, 7, SYN, 0);
        else if (i % 3 == 1) syn4(o2, 4, 6, SYN, 0);
        else syn4(o3, 12, 8, SYN, 0);
    }
}
static void c_doff(int count, int v6) {
    for (int i = 0; i < count; i++) {
        int d = i % 5; size_t extra = (i * 37) % 200 + 20;
        if (v6) syn6(NULL, 0, d, SYN, extra); else syn4(NULL, 0, d, SYN, extra);
    }
}
static void c_v6ext(int count) {
    for (int i = 0; i < count; i++) {
        size_t n = 8000 - (i % 4) * 263;
        uint8_t *p = calloc(1, n);
        ip6(p, n - 40, 0);                                    // first header: Hop-by-Hop
        for (size_t off = 40; off + 1 < n; off += 263) { p[off] = 0; p[off + 1] = 255; }
        if (i & 1) for (size_t off = 40 + 263 * 30; off < n; off++) p[off] = 0; // zero tail: 8-byte steps (len 0)
        tx(p, n); free(p);
    }
}
static void c_frag(int count) {
    for (int i = 0; i < count; i++) {
        int k = i % 6;
        if (k == 0) udp4(1400, -1, 9001, 0x2000);             // first fragment (MF, offset 0)
        else if (k == 1) udp4(1400, 3000, 9001, 0x2000);      // first fragment claiming a 3000-byte datagram
        else if (k == 2) udp4(600, -1, 9001, (uint16_t) (1 + i % 64));        // later fragment, offsets 1..64
        else if (k == 3) udp4(600, -1, 9001, (uint16_t) (0x2000 | (32 + i % 32)));
        else {                                                // TCP fragments: SYN header inside a later fragment
            uint8_t p[200] = {0}; tcp(p + 20, SYN, 5, NULL, 0);
            ip4(p, 60, 6, (uint16_t) (k == 4 ? (i % 128) : (0x2000 | (i % 128))));
            tx(p, 60);
        }
    }
}
static void c_ihl(int count) {
    for (int i = 0; i < count; i++) {
        uint8_t p[200] = {0}; tcp(p + 20, SYN, 5, NULL, 0);
        ip4(p, 40, 6, 0);
        int k = i % 8;
        if (k < 5) p[0] = 0x40 | k;                           // IHL 0..4
        else if (k == 5) p[0] = 0x4f;                         // IHL 15 in a 40-byte datagram
        else if (k == 6) { p[2] = 0; p[3] = 20; }             // total length 20 (no transport header)
        else { p[2] = 0xff; p[3] = 0xff; }                    // total length 65535
        p[10] = p[11] = 0; uint16_t c = csum(p, 20, 0); memcpy(p + 10, &c, 2);
        tx(p, 40);
    }
}
static void c_ws(int count) {
    int sh[3] = {15, 40, 255};
    for (int i = 0; i < count; i++) { uint8_t o[4] = {3, 3, (uint8_t) sh[i % 3], 0}; syn4(o, 4, 6, SYN, 0); }
}
static void c_flags(int count) {
    int f[7] = {SYN | RST, SYN | FIN, SYN | URG, 0x3f, ACK, RST, FIN | ACK | PSH};
    for (int i = 0; i < count; i++) syn4(NULL, 0, 5, f[i % 7], (i % 7 == 6) ? 100 : 0);
}
static void c_udplen(int count) {
    int ul[4] = {0, 7, 9, 65535};
    for (int i = 0; i < count; i++) {
        int k = i % 6;
        if (k < 4) udp4(100, ul[k], 9001, 0);
        else if (k == 4) udp4(5, -1, 53, 0);                 // DNS with a 5-byte header
        else udp6(100, ul[i % 4], 9001);
    }
}
static void c_icmp(int count) {
    for (int i = 0; i < count; i++) {
        uint8_t p[200] = {0}; int k = i % 4;
        if (k == 0) { ip4(p, 24, 1, 0); p[20] = 8; tx(p, 24); }                 // echo of 4 bytes
        else if (k == 1) { ip4(p, 56, 1, 0); p[20] = 3; p[21] = 3; memcpy(p + 28, p, 28); tx(p, 56); } // port unreachable
        else if (k == 2) { ip4(p, 28, 1, 0); p[20] = 8; p[24] = 0x12; p[26] = 0; p[27] = 1; l4sum(p, p + 20, 8, 0, 2); tx(p, 28); }
        else { ip6(p, 8, 58); p[40] = 128; p[44] = 0x12; p[47] = 1; l4sum(p, p + 40, 8, 58, 2); tx(p, 48); }
    }
}
static void c_fuzz(int count) {
    for (int i = 0; i < count; i++) {
        uint8_t p[2000] = {0}; size_t n;
        int k = rand() % 5;
        if (k == 0) { uint8_t o[8] = {2, 4, 5, 180, 1, 3, 3, 7}; tcp(p + 20, SYN, 7, o, 8); ip4(p, 48, 6, 0x4000); l4sum(p, p + 20, 28, 6, 16); n = 48; }
        else if (k == 1) { tcp(p + 40, SYN, 5, NULL, 0); ip6(p, 20, 6); n = 60; }
        else if (k == 2) { n = 28 + rand() % 200; p[22] = DPORT >> 8; p[23] = DPORT & 0xff; p[24] = (n - 20) >> 8; p[25] = (n - 20) & 0xff; ip4(p, n, 17, 0); }
        else if (k == 3) { ip4(p, 36, 1, 0); p[20] = 8; n = 36; }
        else { n = 20 + rand() % 1400; for (size_t j = 0; j < n; j++) p[j] = (uint8_t) rand(); p[0] = (rand() & 1) ? 0x45 : 0x60; }
        int flips = 1 + rand() % 6;
        for (int f = 0; f < flips; f++) p[rand() % (n < 64 ? n : 64)] ^= (uint8_t) (1 << (rand() % 8));
        if (rand() % 4 == 0) n = 1 + rand() % n;              // truncation
        tx(p, n);
    }
}

int main(int argc, char **argv) {
    if (argc < 6) { fprintf(stderr, "usage: pktinj <if> <src4> <dst4> <dport> <case> [count] [seed]\n"); return 2; }
    IFI = if_nametoindex(argv[1]);
    if (!IFI) { printf("PKTINJ case=%s sent=0 errors=1 no interface %s\n", argv[5], argv[1]); return 1; }
    inet_pton(AF_INET, argv[2], &SRC); inet_pton(AF_INET, argv[3], &DST); DPORT = atoi(argv[4]);
    inet_pton(AF_INET6, "fd00:a7e::1", SRC6); inet_pton(AF_INET6, "2001:db8::1", DST6);
    const char *c = argv[5]; int count = argc > 6 ? atoi(argv[6]) : 30;
    srand(argc > 7 ? (unsigned) atoi(argv[7]) : (unsigned) (getpid() ^ time(NULL)));
    S = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    if (S < 0) { printf("PKTINJ case=%s sent=0 errors=1 socket: %s\n", c, strerror(errno)); return 1; }
    if (!strcmp(c, "optzero")) c_optzero(count);
    else if (!strcmp(c, "doff4")) c_doff(count, 0);
    else if (!strcmp(c, "doff6")) c_doff(count, 1);
    else if (!strcmp(c, "v6ext")) c_v6ext(count);
    else if (!strcmp(c, "frag")) c_frag(count);
    else if (!strcmp(c, "ihl")) c_ihl(count);
    else if (!strcmp(c, "ws")) c_ws(count);
    else if (!strcmp(c, "flags")) c_flags(count);
    else if (!strcmp(c, "udplen")) c_udplen(count);
    else if (!strcmp(c, "icmp")) c_icmp(count);
    else if (!strcmp(c, "fuzz")) c_fuzz(count);
    else { printf("PKTINJ case=%s unknown\n", c); return 2; }
    printf("PKTINJ case=%s sent=%d errors=%d %s\n", c, SENT, ERRS, ERR1);
    return 0;
}

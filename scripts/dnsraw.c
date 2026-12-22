// dnsraw: sends one DNS message (given as hex) to <server>:53 over UDP or TCP and prints the answer as hex.
//   dnsraw udp <server> <hex>     prints "ANSWER <hex>" or "TIMEOUT" / "ERROR <why>"
//   dnsraw tcp <server> <hex>     the same over TCP (2-byte length prefix, RFC 1035 4.2.2)
// Run as the shell uid on the emulator, so the query goes through Athena's VPN.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int unhex(const char *s, unsigned char *out, int cap) {
    int n = 0;
    for (; s[0] && s[1] && n < cap; s += 2) {
        unsigned int b;
        if (sscanf(s, "%2x", &b) != 1) return -1;
        out[n++] = (unsigned char) b;
    }
    return n;
}

static void put(const unsigned char *b, int n) {
    printf("ANSWER ");
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static int readn(int fd, unsigned char *b, int n) {
    int got = 0;
    while (got < n) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 4000) <= 0) return -1;
        int r = (int) recv(fd, b + got, n - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return got;
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: dnsraw udp|tcp <server> <hex>\n"); return 2; }
    unsigned char q[4096], a[65536];
    int qn = unhex(argv[3], q, sizeof(q));
    if (qn <= 0) { printf("ERROR bad hex\n"); return 1; }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    inet_pton(AF_INET, argv[2], &sa.sin_addr);
    int tcp = strcmp(argv[1], "tcp") == 0;
    int fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0) { printf("ERROR connect %s\n", strerror(errno)); return 1; }
    if (tcp) {
        unsigned char m[4098];
        m[0] = (unsigned char) (qn >> 8); m[1] = (unsigned char) qn;
        memcpy(m + 2, q, qn);
        if (send(fd, m, qn + 2, 0) != qn + 2) { printf("ERROR send %s\n", strerror(errno)); return 1; }
        unsigned char l[2];
        if (readn(fd, l, 2) != 2) { printf("TIMEOUT\n"); return 0; }
        int n = (l[0] << 8) | l[1];
        if (readn(fd, a, n) != n) { printf("TIMEOUT\n"); return 0; }
        put(a, n);
    } else {
        if (send(fd, q, qn, 0) != qn) { printf("ERROR send %s\n", strerror(errno)); return 1; }
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 4000) <= 0) { printf("TIMEOUT\n"); return 0; }
        int n = (int) recv(fd, a, sizeof(a), 0);
        if (n <= 0) { printf("ERROR recv %s\n", strerror(errno)); return 1; }
        put(a, n);
    }
    return 0;
}

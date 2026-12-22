// netprobe: quick UDP/DNS/ICMP checks run on the emulator as the shell uid (through Athena's VPN when it runs).
// Each check prints one line ending in PASS or FAIL.
//   netprobe udp <ip> <port> <size>...   one datagram per size to a UDP echo server: the echo must be identical
//   netprobe dns <server> <name>         UDP query to <server>:53 on a connected socket: an answer with our id
//   netprobe dnstcp <server> <name>      the same query over TCP
//   netprobe tcp <ip> <port>             TCP connect (5 s), HTTP GET, first reply bytes
//   netprobe ping2 <ip>                  two ICMP ping sockets (two echo identifiers) at once, 3 rounds: all replies
//   netprobe ping6x2 <ip6>               the same with two ICMPv6 ping sockets
//   netprobe conn <ip|ip6> <port> <ms>   non-blocking TCP connect, IPv4 or IPv6: OPEN (connected), SENT (no answer in
//                                        <ms>: the SYN left), BLOCKED (refused/unreachable/not permitted at once)
//   netprobe dnsa <server> <name>        UDP A query to <server>:53 (IPv4 or IPv6) on a connected socket: prints the
//                                        answer addresses (ANSWER=a,b or NONE)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static struct sockaddr_in sa(const char *ip, int port) { struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr); return a; }
static int rdwait(int fd, int ms) { struct pollfd p = {fd, POLLIN, 0}; return poll(&p, 1, ms); }

static void ping_pair(int family, const char *ip) {
    int s[2], ok[2] = {0, 0};
    for (int i = 0; i < 2; i++) s[i] = socket(family, SOCK_DGRAM, family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6);
    if (s[0] < 0 || s[1] < 0) { printf("ping%s %s: socket: %s : FAIL\n", family == AF_INET ? "2" : "6x2", ip, strerror(errno)); return; }
    struct sockaddr_storage a = {0}; socklen_t al;
    if (family == AF_INET) { *(struct sockaddr_in *) &a = sa(ip, 0); al = sizeof(struct sockaddr_in); }
    else { struct sockaddr_in6 *b = (struct sockaddr_in6 *) &a; b->sin6_family = AF_INET6; inet_pton(AF_INET6, ip, &b->sin6_addr); al = sizeof(*b); }
    const char *err = "";
    double t0 = now();
    for (int round = 0; round < 3; round++)
        for (int i = 0; i < 2; i++) {
            unsigned char pk[64] = {0};
            pk[0] = family == AF_INET ? ICMP_ECHO : ICMP6_ECHO_REQUEST;
            pk[6] = 0; pk[7] = (unsigned char) round;
            memset(pk + 8, 'a' + i, 56);
            if (sendto(s[i], pk, 64, 0, (struct sockaddr *) &a, al) < 0) { err = strerror(errno); continue; }
            double end = now() + 1.5;
            while (now() < end) {
                if (rdwait(s[i], (int) ((end - now()) * 1000) + 1) <= 0) break;
                unsigned char b[256]; int n = recv(s[i], b, sizeof(b), 0);
                if (n >= 64 && b[8] == 'a' + i && b[7] == round) { ok[i]++; break; }
            }
        }
    printf("ping%s %s: id A %d/3, id B %d/3 in %.0f ms%s%s : %s\n", family == AF_INET ? "2" : "6x2", ip, ok[0], ok[1],
           (now() - t0) * 1000, *err ? ", send: " : "", err, ok[0] == 3 && ok[1] == 3 ? "PASS" : "FAIL");
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "see source\n"); return 2; }
    const char *cmd = argv[1]; srand(getpid() ^ (unsigned) time(NULL));
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(cmd, "udp")) {
        int port = atoi(argv[3]);
        for (int k = 4; k < argc; k++) {
            int size = atoi(argv[k]);
            int fd = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = sa(argv[2], port);
            int big = 1 << 20; setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
            connect(fd, (void *) &a, sizeof(a));
            static unsigned char p[70000], b[70000];
            for (int i = 0; i < size; i++) p[i] = (unsigned char) (rand() & 0xff);
            int got = -1, same = 0, tries = 0; double t0 = now(); const char *err = "";
            for (tries = 1; tries <= 3 && !same; tries++) {
                if (send(fd, p, size, 0) < 0) { err = strerror(errno); break; }
                double end = now() + 2;
                while (now() < end && rdwait(fd, (int) ((end - now()) * 1000) + 1) > 0) {
                    got = recv(fd, b, sizeof(b), 0);
                    if (got < 0) { err = strerror(errno); break; }
                    if (got == size && !memcmp(p, b, size)) { same = 1; break; }
                }
                if (*err) break;
            }
            printf("udp %d B to %s:%d: echo %d B, try %d, %.0f ms%s%s : %s\n", size, argv[2], port, got, tries - (same ? 1 : 0),
                   (now() - t0) * 1000, *err ? ", error " : "", err, same ? "PASS" : "FAIL");
            close(fd);
        }
    } else if (!strcmp(cmd, "dns") || !strcmp(cmd, "dnstcp")) {
        uint8_t q[512]; int n = 0; uint16_t id = rand() & 0xffff;
        q[n++] = id >> 8; q[n++] = id; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 1; memset(q + n, 0, 6); n += 6;
        char name[256]; strncpy(name, argv[3], 255); name[255] = 0;
        for (char *t = strtok(name, "."); t; t = strtok(NULL, ".")) { q[n++] = strlen(t); memcpy(q + n, t, strlen(t)); n += strlen(t); }
        q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
        struct sockaddr_in a = sa(argv[2], 53); uint8_t r[4096]; int rn = -1; double t0 = now(); const char *err = "";
        if (!strcmp(cmd, "dns")) {
            int fd = socket(AF_INET, SOCK_DGRAM, 0); connect(fd, (void *) &a, sizeof(a));
            for (int t = 0; t < 2 && rn < 0; t++) { send(fd, q, n, 0); if (rdwait(fd, 3000) > 0) { rn = recv(fd, r, sizeof(r), 0); if (rn < 0) err = strerror(errno); } }
        } else {
            int fd = socket(AF_INET, SOCK_STREAM, 0); struct timeval tv = {6, 0};
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)); setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            if (!connect(fd, (void *) &a, sizeof(a))) {
                uint8_t m[514]; m[0] = n >> 8; m[1] = n; memcpy(m + 2, q, n); send(fd, m, n + 2, 0);
                int got = 0, want = -1;
                while (want < 0 || got < want + 2) { int k = recv(fd, r + got, sizeof(r) - got, 0); if (k <= 0) break; got += k; if (got >= 2) want = r[0] << 8 | r[1]; }
                if (want >= 0 && got >= want + 2) { memmove(r, r + 2, want); rn = want; }
            } else err = strerror(errno);
        }
        int ok = rn >= 12 && (r[0] << 8 | r[1]) == id && (r[2] & 0x80) && (r[3] & 15) == 0;
        printf("%s %s @%s: %s in %.0f ms, rcode %d, answers %d%s%s : %s\n", cmd, argv[3], argv[2], rn < 0 ? "no answer" : "answer",
               (now() - t0) * 1000, rn >= 4 ? r[3] & 15 : -1, rn >= 8 ? r[6] << 8 | r[7] : -1, *err ? ", error " : "", err, ok ? "PASS" : "FAIL");
    } else if (!strcmp(cmd, "tcp")) {
        struct sockaddr_in a = sa(argv[2], atoi(argv[3])); double t0 = now(); const char *err = ""; int got = 0;
        int fd = socket(AF_INET, SOCK_STREAM, 0); struct timeval tv = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)); setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (!connect(fd, (void *) &a, sizeof(a))) {
            const char *rq = "GET / HTTP/1.0\r\n\r\n"; send(fd, rq, strlen(rq), 0);
            char b[64]; got = recv(fd, b, sizeof(b), 0); if (got < 0) { err = strerror(errno); got = 0; }
        } else err = strerror(errno);
        printf("tcp %s:%s: %s, %d B in %.0f ms%s%s : %s\n", argv[2], argv[3], *err ? "no reply" : "reply", got,
               (now() - t0) * 1000, *err ? ", error " : "", err, got > 0 ? "PASS" : "FAIL");
        close(fd);
    } else if (!strcmp(cmd, "conn")) {
        struct sockaddr_storage st = {0}; socklen_t al; int fam = strchr(argv[2], ':') ? AF_INET6 : AF_INET;
        if (fam == AF_INET) { *(struct sockaddr_in *) &st = sa(argv[2], atoi(argv[3])); al = sizeof(struct sockaddr_in); }
        else { struct sockaddr_in6 *b = (struct sockaddr_in6 *) &st; b->sin6_family = AF_INET6; b->sin6_port = htons(atoi(argv[3]));
               inet_pton(AF_INET6, argv[2], &b->sin6_addr); al = sizeof(*b); }
        int ms = argc > 4 ? atoi(argv[4]) : 3000; double t0 = now(); const char *res = "SENT"; const char *err = "";
        int fd = socket(fam, SOCK_STREAM, 0);
        if (fd < 0) { res = "BLOCKED"; err = strerror(errno); }
        else {
            fcntl(fd, F_SETFL, O_NONBLOCK);
            if (!connect(fd, (struct sockaddr *) &st, al)) res = "OPEN";
            else if (errno != EINPROGRESS) { res = "BLOCKED"; err = strerror(errno); }
            else {
                struct pollfd p = {fd, POLLOUT, 0};
                if (poll(&p, 1, ms) > 0) {
                    int e = 0; socklen_t el = sizeof(e); getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el);
                    if (!e) res = "OPEN"; else { res = "BLOCKED"; err = strerror(e); }
                }
            }
            close(fd);
        }
        printf("conn %s:%s: %s in %.0f ms%s%s\n", argv[2], argv[3], res, (now() - t0) * 1000, *err ? ", error " : "", err);
    } else if (!strcmp(cmd, "dnsa")) {
        uint8_t q[512]; int n = 0; uint16_t id = rand() & 0xffff;
        q[n++] = id >> 8; q[n++] = id; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 1; memset(q + n, 0, 6); n += 6;
        char name[256]; strncpy(name, argv[3], 255); name[255] = 0;
        for (char *t = strtok(name, "."); t; t = strtok(NULL, ".")) { q[n++] = strlen(t); memcpy(q + n, t, strlen(t)); n += strlen(t); }
        q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
        struct sockaddr_storage st = {0}; socklen_t al; int fam = strchr(argv[2], ':') ? AF_INET6 : AF_INET;
        if (fam == AF_INET) { *(struct sockaddr_in *) &st = sa(argv[2], 53); al = sizeof(struct sockaddr_in); }
        else { struct sockaddr_in6 *b = (struct sockaddr_in6 *) &st; b->sin6_family = AF_INET6; b->sin6_port = htons(53);
               inet_pton(AF_INET6, argv[2], &b->sin6_addr); al = sizeof(*b); }
        uint8_t r[4096]; int rn = -1; double t0 = now();
        int fd = socket(fam, SOCK_DGRAM, 0); connect(fd, (struct sockaddr *) &st, al);
        for (int t = 0; t < 2 && rn < 0; t++) { send(fd, q, n, 0); if (rdwait(fd, 3000) > 0) rn = recv(fd, r, sizeof(r), 0); }
        char ans[256] = ""; int al2 = 0;
        if (rn >= 12 && (r[0] << 8 | r[1]) == id) {
            int an = r[6] << 8 | r[7], o = 12;
            while (o < rn && r[o]) o += r[o] + 1;
            o += 5;
            for (int k = 0; k < an && o + 12 <= rn; k++) {
                if ((r[o] & 0xc0) == 0xc0) o += 2; else { while (o < rn && r[o]) o += r[o] + 1; o++; }
                int ty = r[o] << 8 | r[o + 1], rl = r[o + 8] << 8 | r[o + 9]; o += 10;
                if (ty == 1 && rl == 4 && o + 4 <= rn && al2 < 200) al2 += snprintf(ans + al2, sizeof(ans) - al2, "%s%d.%d.%d.%d", al2 ? "," : "", r[o], r[o + 1], r[o + 2], r[o + 3]);
                o += rl;
            }
        }
        printf("dnsa %s @%s: %s in %.0f ms, rcode %d, ANSWER=%s\n", argv[3], argv[2], rn < 0 ? "no answer" : "answer", (now() - t0) * 1000,
               rn >= 4 ? r[3] & 15 : -1, *ans ? ans : "NONE");
    } else if (!strcmp(cmd, "ping2")) {
        ping_pair(AF_INET, argv[2]);
    } else if (!strcmp(cmd, "ping6x2")) {
        ping_pair(AF_INET6, argv[2]);
    }
    return 0;
}

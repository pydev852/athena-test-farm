// flowgen: odd and short-lived flows through Athena's VPN for leakhunt.py (memory/fd leak hunt), run on the emulator
// as the shell uid or an app uid. Complements loadgen.c (bulk traffic): every flow here ends in a way that an engine
// must clean up after (RST, abandon, timeout, half-open, truncated protocol data, garbage), and many of them are new
// sessions per second.
//   flowgen <secs> <dns_ip> <server_ip> [workers]
// Flow kinds (picked at random per operation, one worker process each loop):
//   rst      TCP to server:8080, a few bytes of a GET, then close with SO_LINGER 0 (RST)
//   black    non-blocking TCP connect to 192.0.2.x (TEST-NET-1, nothing answers), closed after 0.1-2 s (half-open SYN)
//   idle     TCP to server:8080, connected and left idle 2-20 s with nothing sent, then closed
//   tlspart  TCP to server:9100 with the first 5-60 bytes of a TLS ClientHello (SNI pending in the engine), then close
//   tlsfull  a complete ClientHello with a random SNI (blocked or allowed name) to server:9100, then close
//   httppart TCP to server:8080 "GET / HTTP/1.1\r\nHo" (a Host header cut in the middle), then close
//   udpnone  UDP datagrams to random ports of server and of 192.0.2.x (no answer: the session must time out)
//   dnsrand  a valid DNS query for a random name to dns_ip:53 (sometimes the socket is closed before the answer)
//   dnsjunk  1-120 random bytes to dns_ip:53 over UDP
//   dnstcp   DNS over TCP to dns_ip:53: a valid query, a length prefix only, or a huge length then close
//   quicjunk 1200-byte QUIC-like long-header datagram (random) to server:443/udp
//   burst    40 non-blocking connects to server:8080 at once, all closed after 0.5 s
// Ends with one line per kind: FLOWGEN kind=... ops=... ok=... fail=...
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { K_RST, K_BLACK, K_IDLE, K_TLSPART, K_TLSFULL, K_HTTPPART, K_UDPNONE, K_DNSRAND, K_DNSJUNK, K_DNSTCP, K_QUIC, K_BURST, K_N };
static const char *KN[K_N] = {"rst", "black", "idle", "tlspart", "tlsfull", "httppart", "udpnone", "dnsrand", "dnsjunk",
                              "dnstcp", "quicjunk", "burst"};
struct st { long ops, ok, fail; };
static struct st *ST;
static const char *DNS, *SRV;
static double T_END;

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double rnd(double a, double b) { return a + (b - a) * (rand() / (double) RAND_MAX); }
static void add(int k, int ok) {
    __sync_fetch_and_add(&ST[k].ops, 1);
    __sync_fetch_and_add(ok ? &ST[k].ok : &ST[k].fail, 1);
}
static void msleep(double ms) { if (ms > 0) usleep((useconds_t) (ms * 1000)); }

static struct sockaddr_in sa(const char *ip, int port) {
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

// connect with a timeout; returns the fd (connected) or -1
static int tcp(const char *ip, int port, int ms) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (s < 0) return -1;
    struct sockaddr_in a = sa(ip, port);
    if (connect(s, (void *) &a, sizeof a) < 0 && errno != EINPROGRESS) { close(s); return -1; }
    struct pollfd p = {s, POLLOUT, 0};
    if (poll(&p, 1, ms) != 1) { close(s); return -1; }
    int err = 0; socklen_t l = sizeof err;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l);
    if (err) { close(s); return -1; }
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) & ~O_NONBLOCK);
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return s;
}

static void rst_close(int s) { struct linger lg = {1, 0}; setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof lg); close(s); }

static const char *NAMES[] = {"pagead2.googlesyndication.com", "googleads.g.doubleclick.net", "ib.adnxs.com", "app.adjust.com",
                              "www.google.com", "www.wikipedia.org", "example.com", "cloudflare.com", "ads.pubmatic.com",
                              "graph.facebook.com", "x.ads.example.net", "tracker.example.org"};
#define NN (int) (sizeof NAMES / sizeof NAMES[0])

static void rname(char *b, int n) {
    static const char *SUF[] = {"example.com", "doubleclick.net", "invalid", "googlesyndication.com", "athena-leakhunt.test", "adnxs.com"};
    int l = 4 + rand() % 20;
    for (int i = 0; i < l; i++) b[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[rand() % 36];
    snprintf(b + l, n - l, ".%s", SUF[rand() % 6]);
}

// a DNS query in wire format; returns its length
static int dnsq(unsigned char *q, const char *name, int qtype) {
    int n = 0;
    q[n++] = rand() & 255; q[n++] = rand() & 255; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 1;
    memset(q + n, 0, 6); n += 6;
    const char *p = name;
    while (*p) {
        const char *d = strchr(p, '.'); int l = d ? (int) (d - p) : (int) strlen(p);
        q[n++] = l; memcpy(q + n, p, l); n += l; p += l; if (*p == '.') p++;
    }
    q[n++] = 0; q[n++] = 0; q[n++] = qtype; q[n++] = 0; q[n++] = 1;
    return n;
}

// a TLS 1.2-style ClientHello with an SNI; returns its length
static int hello(unsigned char *b, const char *sni) {
    int sl = strlen(sni), n = 0;
    unsigned char ext[512]; int e = 0;
    ext[e++] = 0; ext[e++] = 0;                                  // server_name
    ext[e++] = (sl + 5) >> 8; ext[e++] = (sl + 5) & 255;
    ext[e++] = (sl + 3) >> 8; ext[e++] = (sl + 3) & 255;
    ext[e++] = 0; ext[e++] = sl >> 8; ext[e++] = sl & 255;
    memcpy(ext + e, sni, sl); e += sl;
    unsigned char body[1024]; int m = 0;
    body[m++] = 3; body[m++] = 3;
    for (int i = 0; i < 32; i++) body[m++] = rand() & 255;
    body[m++] = 0;                                               // session id
    body[m++] = 0; body[m++] = 4; body[m++] = 0x13; body[m++] = 1; body[m++] = 0xc0; body[m++] = 0x2f;
    body[m++] = 1; body[m++] = 0;                                // compression
    body[m++] = e >> 8; body[m++] = e & 255; memcpy(body + m, ext, e); m += e;
    b[n++] = 0x16; b[n++] = 3; b[n++] = 1; b[n++] = (m + 4) >> 8; b[n++] = (m + 4) & 255;
    b[n++] = 1; b[n++] = 0; b[n++] = m >> 8; b[n++] = m & 255;
    memcpy(b + n, body, m); n += m;
    return n;
}

static void one(int k) {
    char nm[96]; unsigned char buf[2048]; int s, ok = 0;
    switch (k) {
    case K_RST:
        if ((s = tcp(SRV, 8080, 3000)) >= 0) { ok = send(s, "GET /sm", 7, MSG_NOSIGNAL) > 0; msleep(rnd(0, 300)); rst_close(s); }
        break;
    case K_BLACK: {
        char ip[32]; snprintf(ip, sizeof ip, "192.0.2.%d", 1 + rand() % 250);
        s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in a = sa(ip, 1 + rand() % 65000);
        if (s >= 0) { connect(s, (void *) &a, sizeof a); msleep(rnd(100, 2000)); close(s); ok = 1; }
        break;
    }
    case K_IDLE:
        if ((s = tcp(SRV, 8080, 3000)) >= 0) { ok = 1; msleep(rnd(2000, 20000)); close(s); }
        break;
    case K_TLSPART:
        if ((s = tcp(SRV, 9100, 3000)) >= 0) {
            int n = hello(buf, NAMES[rand() % NN]);
            int cut = 5 + rand() % 56; if (cut > n - 1) cut = n - 1;
            ok = send(s, buf, cut, MSG_NOSIGNAL) > 0; msleep(rnd(0, 1500));
            if (rand() & 1) rst_close(s); else close(s);
        }
        break;
    case K_TLSFULL:
        if ((s = tcp(SRV, 9100, 3000)) >= 0) {
            if (rand() & 1) rname(nm, sizeof nm); else snprintf(nm, sizeof nm, "%s", NAMES[rand() % NN]);
            int n = hello(buf, nm);
            ok = send(s, buf, n, MSG_NOSIGNAL) > 0; msleep(rnd(50, 800)); close(s);
        }
        break;
    case K_HTTPPART:
        if ((s = tcp(SRV, 8080, 3000)) >= 0) { ok = send(s, "GET / HTTP/1.1\r\nHo", 18, MSG_NOSIGNAL) > 0; msleep(rnd(0, 1500)); close(s); }
        break;
    case K_UDPNONE: {
        s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s >= 0) {
            char ip[32];
            if (rand() & 1) snprintf(ip, sizeof ip, "192.0.2.%d", 1 + rand() % 250); else snprintf(ip, sizeof ip, "%s", SRV);
            struct sockaddr_in a = sa(ip, 20000 + rand() % 40000);
            ok = sendto(s, "leakhunt", 8, 0, (void *) &a, sizeof a) > 0; close(s);
        }
        break;
    }
    case K_DNSRAND: {
        s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s >= 0) {
            static const int QT[] = {1, 28, 65, 16, 12};
            if (rand() % 3) rname(nm, sizeof nm); else snprintf(nm, sizeof nm, "%s", NAMES[rand() % NN]);
            int n = dnsq(buf, nm, QT[rand() % 5]);
            struct sockaddr_in a = sa(DNS, 53);
            ok = sendto(s, buf, n, 0, (void *) &a, sizeof a) > 0;
            if (rand() % 4) { struct pollfd p = {s, POLLIN, 0}; ok = ok && poll(&p, 1, 3000) == 1 && recv(s, buf, sizeof buf, 0) > 0; }
            close(s);
        }
        break;
    }
    case K_DNSJUNK: {
        s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s >= 0) {
            int n = 1 + rand() % 120; for (int i = 0; i < n; i++) buf[i] = rand() & 255;
            if (n > 4 && (rand() & 1)) { buf[2] = 1; buf[3] = 0; buf[4] = 0; buf[5] = 1; }  // header-like
            struct sockaddr_in a = sa(DNS, 53);
            ok = sendto(s, buf, n, 0, (void *) &a, sizeof a) > 0; msleep(rnd(0, 200)); close(s);
        }
        break;
    }
    case K_DNSTCP:
        if ((s = tcp(DNS, 53, 3000)) >= 0) {
            int r = rand() % 3;
            if (r == 0) {
                rname(nm, sizeof nm); int n = dnsq(buf + 2, nm, 1); buf[0] = n >> 8; buf[1] = n & 255;
                ok = send(s, buf, n + 2, MSG_NOSIGNAL) > 0;
                if (rand() & 1) { struct pollfd p = {s, POLLIN, 0}; ok = ok && poll(&p, 1, 3000) == 1 && recv(s, buf, sizeof buf, 0) > 0; }
            } else if (r == 1) { ok = send(s, "\x00", 1, MSG_NOSIGNAL) > 0; msleep(rnd(0, 1000)); }
            else { ok = send(s, "\xff\xff\x12\x34", 4, MSG_NOSIGNAL) > 0; msleep(rnd(0, 1000)); }
            if (rand() & 1) rst_close(s); else close(s);
        }
        break;
    case K_QUIC: {
        s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s >= 0) {
            for (int i = 0; i < 1200; i++) buf[i] = rand() & 255;
            buf[0] = 0xc3; buf[1] = 0; buf[2] = 0; buf[3] = 0; buf[4] = 1; buf[5] = 8;
            struct sockaddr_in a = sa(SRV, 443);
            ok = sendto(s, buf, 1200, 0, (void *) &a, sizeof a) > 0; close(s);
        }
        break;
    }
    case K_BURST: {
        int fds[40], c = 0;
        struct sockaddr_in a = sa(SRV, 8080);
        for (int i = 0; i < 40; i++) {
            int t = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (t < 0) continue;
            connect(t, (void *) &a, sizeof a); fds[c++] = t;
        }
        msleep(500);
        for (int i = 0; i < c; i++) { if (i & 1) rst_close(fds[i]); else close(fds[i]); }
        ok = c == 40;
        break;
    }
    }
    add(k, ok);
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: flowgen <secs> <dns_ip> <server_ip> [workers]\n"); return 2; }
    signal(SIGPIPE, SIG_IGN);
    T_END = now() + atof(argv[1]); DNS = argv[2]; SRV = argv[3];
    int w = argc > 4 ? atoi(argv[4]) : 6;
    ST = mmap(NULL, sizeof(struct st) * K_N, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < w; i++) {
        if (fork() == 0) {
            srand(getpid() ^ (unsigned) time(NULL));
            while (now() < T_END) { one(rand() % K_N); msleep(rnd(5, 120)); }
            _exit(0);
        }
    }
    while (wait(NULL) > 0) {}
    for (int k = 0; k < K_N; k++) printf("FLOWGEN kind=%s ops=%ld ok=%ld fail=%ld\n", KN[k], ST[k].ops, ST[k].ok, ST[k].fail);
    return 0;
}

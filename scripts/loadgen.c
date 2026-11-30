// loadgen: traffic stress through Athena's VPN for enginerepro.py, run on the emulator as the shell uid.
//   loadgen <secs> <host> <spec>...     spec = kind:N (N worker processes of that kind), kinds:
//     dl    GET /blob.bin from host:8080, read fast for 0.2-3 s, then end at random: close, RST (SO_LINGER 0),
//           half-close (shutdown SHUT_WR, keep reading 1 s) or abandon the socket open for 2 s
//     slow  GET /blob.bin, read 4 KB every 50 ms for 2-8 s (the server's data piles up behind the app's window)
//     up    connect host:9100 (a slow reader on the runner) and write without pause for 1-5 s, then close/RST/half-close
//           (keeps upload data queued inside the engine)
//     many  short connections as fast as possible: connect, GET /small, read to EOF, close (session churn)
//     udp   UDP datagrams of 64-1400 bytes to host:9001 (echo), a new socket every second (new sessions)
//     dns   DNS queries for random names to 198.18.0.1 and 8.8.8.8, a new socket per query
// Every worker tolerates errors (the VPN goes down and up under it) and stops after <secs>. One summary line per
// worker kind is printed at the end: LOADGEN kind=... ops=... ok=... fail=... bytes=...
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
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

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double T_END;
static const char *HOST;
struct stat_ { long ops, ok, fail, bytes; };
static struct stat_ *ST; // shared, one per kind
enum { K_DL, K_SLOW, K_UP, K_MANY, K_UDP, K_DNS, K_N };
static const char *KN[K_N] = {"dl", "slow", "up", "many", "udp", "dns"};

static double rnd(double a, double b) { return a + (b - a) * (rand() / (double) RAND_MAX); }
static void add(int k, int ok, long bytes) {
    __sync_fetch_and_add(&ST[k].ops, 1);
    __sync_fetch_and_add(ok ? &ST[k].ok : &ST[k].fail, 1);
    if (bytes) __sync_fetch_and_add(&ST[k].bytes, bytes);
}

static int tcp_connect(int port, int ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, HOST, &a.sin_addr);
    if (connect(fd, (void *) &a, sizeof(a)) < 0 && errno != EINPROGRESS) { close(fd); return -1; }
    struct pollfd p = {fd, POLLOUT, 0};
    if (poll(&p, 1, ms) <= 0) { close(fd); return -1; }
    int e = 0; socklen_t l = sizeof(e); getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l);
    if (e) { close(fd); return -1; }
    return fd;
}

static long rd(int fd, double until, int chunk, int pause_ms) {
    char b[65536]; long got = 0;
    while (now() < until && now() < T_END) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 500) <= 0) continue;
        ssize_t n = read(fd, b, chunk);
        if (n <= 0) break;
        got += n;
        if (pause_ms) usleep(pause_ms * 1000);
    }
    return got;
}

static void finish(int fd) {
    int how = rand() % 4;
    if (how == 1) { struct linger lg = {1, 0}; setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)); close(fd); }
    else if (how == 2) { shutdown(fd, SHUT_WR); rd(fd, now() + 1, 65536, 0); close(fd); }
    else if (how == 3) { usleep(2000000); close(fd); }
    else close(fd);
}

static const char *GET_BLOB = "GET /blob.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
static const char *GET_SMALL = "GET /small HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

static void w_dl(int slow) {
    while (now() < T_END) {
        int fd = tcp_connect(8080, 3000);
        if (fd < 0) { add(slow ? K_SLOW : K_DL, 0, 0); usleep(200000); continue; }
        fcntl(fd, F_SETFL, 0);
        if (write(fd, GET_BLOB, strlen(GET_BLOB)) < 0) { close(fd); add(slow ? K_SLOW : K_DL, 0, 0); continue; }
        long got = slow ? rd(fd, now() + rnd(2, 8), 4096, 50) : rd(fd, now() + rnd(0.2, 3), 65536, 0);
        add(slow ? K_SLOW : K_DL, got > 0, got);
        finish(fd);
    }
}

static void w_up(void) {
    static char buf[65536];
    memset(buf, 'u', sizeof(buf));
    while (now() < T_END) {
        int fd = tcp_connect(9100, 3000);
        if (fd < 0) { add(K_UP, 0, 0); usleep(200000); continue; }
        double until = now() + rnd(1, 5); long sent = 0;
        while (now() < until && now() < T_END) {
            struct pollfd p = {fd, POLLOUT, 0};
            if (poll(&p, 1, 300) <= 0) continue;
            ssize_t n = write(fd, buf, sizeof(buf));
            if (n < 0 && errno != EAGAIN) break;
            if (n > 0) sent += n;
        }
        add(K_UP, sent > 0, sent);
        finish(fd);
    }
}

static void w_many(void) {
    while (now() < T_END) {
        int fd = tcp_connect(8080, 2000);
        if (fd < 0) { add(K_MANY, 0, 0); usleep(50000); continue; }
        fcntl(fd, F_SETFL, 0);
        long got = 0;
        if (write(fd, GET_SMALL, strlen(GET_SMALL)) > 0) got = rd(fd, now() + 2, 65536, 0);
        add(K_MANY, got > 0, got);
        if (rand() % 5 == 0) { struct linger lg = {1, 0}; setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)); }
        close(fd);
    }
}

static void w_udp(void) {
    char b[1500];
    for (int i = 0; i < (int) sizeof(b); i++) b[i] = (char) i;
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(9001); inet_pton(AF_INET, HOST, &a.sin_addr);
    while (now() < T_END) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (fd < 0) { usleep(100000); continue; }
        double until = now() + 1; long rcv = 0;
        while (now() < until && now() < T_END) {
            int n = 64 + rand() % 1337;
            sendto(fd, b, n, 0, (void *) &a, sizeof(a));
            char r[1500]; while (recv(fd, r, sizeof(r), 0) > 0) rcv++;
            usleep(500);
        }
        add(K_UDP, rcv > 0, rcv);
        close(fd);
    }
}

static void w_dns(void) {
    const char *srv[2] = {"198.18.0.1", "8.8.8.8"};
    int i = 0;
    while (now() < T_END) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) { usleep(100000); continue; }
        struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(53); inet_pton(AF_INET, srv[i++ & 1], &a.sin_addr);
        unsigned char q[512]; int n = 0; uint16_t id = (uint16_t) rand();
        q[n++] = id >> 8; q[n++] = id & 0xff; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 1;
        memset(q + n, 0, 6); n += 6;
        char lab[16]; int ll = snprintf(lab, sizeof(lab), "r%08x", (unsigned) rand());
        q[n++] = ll; memcpy(q + n, lab, ll); n += ll;
        const char *dom[2] = {"example", "com"};
        for (int k = 0; k < 2; k++) { int l = strlen(dom[k]); q[n++] = l; memcpy(q + n, dom[k], l); n += l; }
        q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
        sendto(fd, q, n, 0, (void *) &a, sizeof(a));
        struct pollfd p = {fd, POLLIN, 0}; int ok = 0;
        if (poll(&p, 1, 1500) > 0) { unsigned char r[1500]; if (recv(fd, r, sizeof(r), 0) > 2 && r[0] == q[0] && r[1] == q[1]) ok = 1; }
        add(K_DNS, ok, 0);
        close(fd);
        usleep(20000);
    }
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: loadgen <secs> <host> kind:N...\n"); return 2; }
    signal(SIGPIPE, SIG_IGN);
    T_END = now() + atof(argv[1]); HOST = argv[2];
    ST = mmap(NULL, sizeof(struct stat_) * K_N, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memset(ST, 0, sizeof(struct stat_) * K_N);
    int used[K_N] = {0};
    for (int i = 3; i < argc; i++) {
        char kind[16]; int n = 0;
        if (sscanf(argv[i], "%15[^:]:%d", kind, &n) != 2) continue;
        int k = -1; for (int j = 0; j < K_N; j++) if (!strcmp(kind, KN[j])) k = j;
        if (k < 0) { fprintf(stderr, "unknown kind %s\n", kind); continue; }
        used[k] = 1;
        for (int w = 0; w < n; w++) {
            if (fork() == 0) {
                srand(getpid() ^ (unsigned) time(NULL));
                switch (k) {
                    case K_DL: w_dl(0); break; case K_SLOW: w_dl(1); break; case K_UP: w_up(); break;
                    case K_MANY: w_many(); break; case K_UDP: w_udp(); break; case K_DNS: w_dns(); break;
                }
                _exit(0);
            }
        }
    }
    while (wait(NULL) > 0) ;
    for (int k = 0; k < K_N; k++)
        if (used[k]) printf("LOADGEN kind=%s ops=%ld ok=%ld fail=%ld bytes=%ld\n", KN[k], ST[k].ops, ST[k].ok, ST[k].fail, ST[k].bytes);
    return 0;
}

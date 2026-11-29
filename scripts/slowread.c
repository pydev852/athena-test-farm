// slowread: HTTP/1.0 GET of a large file with a reader that pauses or reads slowly, like a media player whose
// read-ahead cache is full. Prints one line per second with bytes, rate and the socket's TCP_INFO, and reports
// a STALL when nothing arrives for STALL_S seconds while it is reading.
// usage: slowread <ip> <port> <host> <path> <mode> [args]
//   mode pause <fast_bytes> <pause_s> <cycles> : read at full speed until fast_bytes more, pause pause_s, repeat
//   mode rate <bytes_per_s>                    : read at most bytes_per_s (100 ms ticks)
//   mode fast                                  : read at full speed
// env: TOTAL (stop after this many body bytes, default 50000000), STALL_S (default 20), RCVBUF (SO_RCVBUF, 0 = auto)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <linux/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <linux/sockios.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void info(int fd, double t0, long long total, long long last, const char *what) {
    struct tcp_info ti; socklen_t l = sizeof(ti); memset(&ti, 0, sizeof(ti));
    getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &l);
    int inq = 0; ioctl(fd, SIOCINQ, &inq);
    printf("%7.1f %-6s total=%lld rate=%lldKB/s inq=%d rcv_space=%u rcv_ssthresh=%u rcv_wnd=%u rcv_mss=%u ooo=%u "
           "state=%u ca=%u rtt=%u lost=%u retrans=%u\n",
           now() - t0, what, total, (total - last) / 1024, inq, ti.tcpi_rcv_space, ti.tcpi_rcv_ssthresh,
           ti.tcpi_rcv_wnd, ti.tcpi_rcv_mss, ti.tcpi_rcv_ooopack, ti.tcpi_state, ti.tcpi_ca_state, ti.tcpi_rtt,
           ti.tcpi_lost, ti.tcpi_total_retrans);
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc < 6) { fprintf(stderr, "usage, see source\n"); return 2; }
    const char *ip = argv[1]; int port = atoi(argv[2]); const char *host = argv[3], *path = argv[4], *mode = argv[5];
    long long TOTAL = getenv("TOTAL") ? atoll(getenv("TOTAL")) : 50000000LL;
    int STALL_S = getenv("STALL_S") ? atoi(getenv("STALL_S")) : 20;
    int RCVBUF = getenv("RCVBUF") ? atoi(getenv("RCVBUF")) : 0;
    FILE *out = getenv("OUT") ? fopen(getenv("OUT"), "wb") : NULL;
    long long fast_bytes = 0; int pause_s = 0, cycles = 0; long long rate = 0;
    if (!strcmp(mode, "pause")) { fast_bytes = atoll(argv[6]); pause_s = atoi(argv[7]); cycles = atoi(argv[8]); }
    else if (!strcmp(mode, "rate")) rate = atoll(argv[6]);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (RCVBUF) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &RCVBUF, sizeof(RCVBUF));
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr);
    double t0 = now();
    if (connect(fd, (struct sockaddr *) &a, sizeof(a))) { printf("connect: %s\n", strerror(errno)); return 1; }
    struct sockaddr_in me; socklen_t ml = sizeof(me); getsockname(fd, (struct sockaddr *) &me, &ml);
    printf("connected local %s:%d in %.0f ms\n", inet_ntoa(me.sin_addr), ntohs(me.sin_port), (now() - t0) * 1000);
    char req[512]; int n = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: slowread\r\n\r\n", path, host);
    send(fd, req, n, 0);

    static char buf[65536];
    long long total = 0, last = 0, mark = 0; int cycle = 0;
    double last_data = now(), next_info = now() + 1, pause_until = 0, tick = now();
    long long tick_budget = rate / 10;
    int stalls = 0;
    while (total < TOTAL) {
        double t = now();
        if (t >= next_info) { info(fd, t0, total, last, pause_until > t ? "PAUSE" : "read"); last = total; next_info += 1; }
        if (pause_until > t) { usleep(50000); last_data = now(); continue; }
        if (fast_bytes && total - mark >= fast_bytes && cycle < cycles) {
            cycle++; mark = total; pause_until = t + pause_s;
            printf("%7.1f pause %d s after %lld bytes (cycle %d)\n", t - t0, pause_s, total, cycle); info(fd, t0, total, last, "P0");
            continue;
        }
        size_t want = getenv("CHUNK") ? (size_t) atoi(getenv("CHUNK")) : sizeof(buf);
        if (rate) {
            if (t - tick >= 0.1) { tick = t; tick_budget = rate / 10; }
            if (tick_budget <= 0) { usleep(10000); continue; }
            if ((long long) want > tick_budget) want = tick_budget;
        }
        struct pollfd p = {fd, POLLIN, 0};
        int r = poll(&p, 1, 200);
        if (r == 0) {
            if (now() - last_data > STALL_S) {
                stalls++;
                printf("%7.1f STALL no data for %d s at %lld bytes\n", now() - t0, STALL_S, total); info(fd, t0, total, last, "STALL");
                break;
            }
            continue;
        }
        ssize_t got = recv(fd, buf, want, 0);
        if (got < 0) { printf("%7.1f recv error %s at %lld\n", now() - t0, strerror(errno), total); break; }
        if (got == 0) { printf("%7.1f EOF at %lld\n", now() - t0, total); break; }
        total += got; last_data = now();
        if (out) fwrite(buf, 1, got, out);
        if (rate) tick_budget -= got;
    }
    info(fd, t0, total, last, "END");
    printf("RESULT total=%lld secs=%.1f stall=%d\n", total, now() - t0, stalls);
    if (out) fclose(out);
    close(fd);
    return 0;
}

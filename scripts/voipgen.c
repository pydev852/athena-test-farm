// voipgen: paced, call-like UDP through Athena's VPN for enginerepro.py's V_call scenario, run on the emulator as the
// shell uid against the runner's UDP echo server.
//   voipgen now                                   prints CLOCK_MONOTONIC in ms (to place the harness's switches)
//   voipgen <secs> <host> <port> <out>           runs the streams for <secs> and writes <out>:
//     stream 0, 1  "voip": 50 packets/s, 172-byte payload each (2 concurrent calls, ~G.711 20 ms frames)
//     stream 2     "quic": 300 packets/s, 1200-byte payload (a paced QUIC-like download/upload of ~2.9 Mbit/s)
// Each stream keeps ONE connected UDP socket for the whole run (as a call keeps its socket across network switches),
// packets go out on a fixed schedule (t0 + seq * period, clock_nanosleep absolute), never faster.
// Output lines:  T <stream> <t0_ms> <period_us> <payload>   once per stream
//                R <stream> <seq> <sent_ms> <recv_ms>       per echo reply (ms with 3 decimals, CLOCK_MONOTONIC)
//                E <stream> <ms> <errno>                    per failed send/recv (other than EAGAIN)
//                S <stream> <sent>                          at the end
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define NS 3
static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "now")) { printf("%.3f\n", now_ms()); return 0; }
    if (argc < 5) { fprintf(stderr, "usage: voipgen now | voipgen <secs> <host> <port> <out>\n"); return 2; }
    double secs = atof(argv[1]);
    FILE *out = fopen(argv[4], "w");
    if (!out) { perror("out"); return 1; }
    setvbuf(out, NULL, _IOFBF, 1 << 16);
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(atoi(argv[3])); inet_pton(AF_INET, argv[2], &a.sin_addr);
    int period_us[NS] = {20000, 20000, 3333};
    int size[NS] = {172, 172, 1200};
    int fd[NS]; long sent[NS] = {0}; double t0[NS], next[NS];
    double start = now_ms() + 200;
    for (int s = 0; s < NS; s++) {
        fd[s] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (fd[s] < 0 || connect(fd[s], (void *) &a, sizeof(a)) < 0) { perror("socket/connect"); return 1; }
        t0[s] = start + s * 7; next[s] = t0[s];
        fprintf(out, "T %d %.3f %d %d\n", s, t0[s], period_us[s], size[s]);
    }
    double end = start + secs * 1000;
    unsigned char buf[2048], rb[2048];
    memset(buf, 'v', sizeof(buf));
    while (1) {
        double t = now_ms();
        if (t >= end) break;
        // Send everything that is due (a late wake-up sends the missed packets at once, as a real codec would not,
        // but the schedule keeps the average rate exact)
        double wake = end;
        for (int s = 0; s < NS; s++) {
            while (next[s] <= t) {
                uint32_t seq = (uint32_t) sent[s];
                double st = now_ms();
                buf[0] = (unsigned char) s;
                memcpy(buf + 1, &seq, 4);
                memcpy(buf + 5, &st, 8);
                if (send(fd[s], buf, size[s], 0) < 0 && errno != EAGAIN)
                    fprintf(out, "E %d %.3f %d\n", s, st, errno);
                sent[s]++;
                next[s] = t0[s] + sent[s] * (period_us[s] / 1000.0);
            }
            if (next[s] < wake) wake = next[s];
        }
        int ms = (int) (wake - now_ms());
        struct pollfd p[NS];
        for (int s = 0; s < NS; s++) { p[s].fd = fd[s]; p[s].events = POLLIN; p[s].revents = 0; }
        if (poll(p, NS, ms > 0 ? ms : 0) > 0) {
            for (int s = 0; s < NS; s++) {
                if (!p[s].revents) continue;
                for (;;) {
                    ssize_t n = recv(fd[s], rb, sizeof(rb), 0);
                    if (n < 0) {
                        if (errno != EAGAIN) fprintf(out, "E %d %.3f %d\n", s, now_ms(), errno);
                        break;
                    }
                    if (n < 13 || rb[0] != s) continue;
                    uint32_t seq; double st;
                    memcpy(&seq, rb + 1, 4); memcpy(&st, rb + 5, 8);
                    fprintf(out, "R %d %u %.3f %.3f\n", s, seq, st, now_ms());
                }
            }
        }
    }
    for (int s = 0; s < NS; s++) fprintf(out, "S %d %ld\n", s, sent[s]);
    fclose(out);
    return 0;
}

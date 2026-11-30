// synflood: many TCP connection attempts (non-blocking connect, so each one is a SYN into the VPN) to public-looking
// addresses, run as the shell uid. Each socket stays open --hold ms (the kernel retransmits its SYN after 1 s and 3 s),
// at most --conc sockets at once, --total sockets in all, or until --secs seconds passed.
//   synflood <total> <conc> <hold_ms> <secs> <port>
// Prints a progress line every 2000 sockets and a final line: "DONE opened=N inprogress=N immediate_err=N(errno text)".
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char **argv) {
    long total = argc > 1 ? atol(argv[1]) : 100000;
    int conc = argc > 2 ? atoi(argv[2]) : 800;
    double hold = (argc > 3 ? atoi(argv[3]) : 3500) / 1000.0;
    double secs = argc > 4 ? atof(argv[4]) : 480;
    int port = argc > 5 ? atoi(argv[5]) : 443;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rl.rlim_cur = rl.rlim_max; setrlimit(RLIMIT_NOFILE, &rl); getrlimit(RLIMIT_NOFILE, &rl);
        if ((long) rl.rlim_cur - 32 < conc) conc = (int) rl.rlim_cur - 32;
    }
    printf("START total=%ld conc=%d hold=%.1f secs=%.0f nofile=%ld\n", total, conc, hold, secs, (long) rl.rlim_cur);
    fflush(stdout);
    int *fd = calloc(conc, sizeof(int)); double *t = calloc(conc, sizeof(double));
    for (int i = 0; i < conc; i++) fd[i] = -1;
    long opened = 0, inprog = 0, imm = 0, sockerr = 0; int last_errno = 0, last_sock_errno = 0;
    double t0 = now();
    long i = 0;
    while (opened < total && now() - t0 < secs) {
        int slot = (int) (i % conc); i++;
        if (fd[slot] >= 0) {
            double w = hold - (now() - t[slot]);
            if (w > 0) usleep((useconds_t) (w * 1e6));
            close(fd[slot]); fd[slot] = -1;
        }
        int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (s < 0) { sockerr++; last_sock_errno = errno; usleep(20000); continue; }
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET; a.sin_port = htons(port);
        unsigned n = (unsigned) opened;
        // 45.0.0.0/8 and 46.0.0.0/8: public, not local, each attempt a new destination (a new session in the VPN)
        a.sin_addr.s_addr = htonl((45u << 24) + ((n >> 16) & 0x1ff) * 65536u + ((n >> 8) & 0xff) * 256u + (n & 0xff) % 254u + 1u);
        int r = connect(s, (struct sockaddr *) &a, sizeof(a));
        opened++;
        if (r < 0 && errno == EINPROGRESS) inprog++;
        else if (r < 0) { imm++; last_errno = errno; }
        fd[slot] = s; t[slot] = now();
        if (opened % 2000 == 0) {
            printf("PROGRESS t=%.1f opened=%ld inprogress=%ld immediate_err=%ld sock_err=%ld\n", now() - t0, opened, inprog, imm, sockerr);
            fflush(stdout);
        }
    }
    for (int k = 0; k < conc; k++) if (fd[k] >= 0) close(fd[k]);
    printf("DONE t=%.1f opened=%ld inprogress=%ld immediate_err=%ld(%s) sock_err=%ld(%s)\n", now() - t0, opened, inprog, imm,
           last_errno ? strerror(last_errno) : "-", sockerr, last_sock_errno ? strerror(last_sock_errno) : "-");
    return 0;
}

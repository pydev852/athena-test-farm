// anrload: device-side helpers for scripts/anrrepro.py (static, run on the emulator).
//   anrload hold <file> <seconds>                      POSIX write lock (fcntl F_SETLK) on <file>, like Room's ProcessLock
//                                                      uses, held until the time ends or the process is killed
//   anrload udpflood <ip> <port> <nsock> <seconds> <size>   <nsock> UDP sockets send <size>-byte datagrams round-robin
//                                                      as fast as the socket allows (non-blocking, EAGAIN skipped) and
//                                                      drain the echoes; prints sent/received counts at the end
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static int hold(const char *f, int secs) {
    int fd = open(f, O_RDWR | O_CREAT, 0600);
    if (fd < 0) { printf("hold %s: open: %s\n", f, strerror(errno)); return 1; }
    struct flock fl; memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLK, &fl) != 0) { printf("hold %s: lock: %s\n", f, strerror(errno)); return 1; }
    printf("locked %s for %d s\n", f, secs); fflush(stdout);
    sleep(secs);
    return 0;
}

static int flood(const char *ip, int port, int n, int secs, int size) {
    if (n < 1) n = 1;
    if (n > 512) n = 512;
    if (size < 1 || size > 1400) size = 512;
    int *s = calloc(n, sizeof(int));
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr);
    for (int i = 0; i < n; i++) {
        s[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (s[i] < 0 || connect(s[i], (struct sockaddr *) &a, sizeof a) < 0) { printf("socket %d: %s\n", i, strerror(errno)); return 1; }
    }
    char buf[2048]; memset(buf, 'u', sizeof buf);
    long long sent = 0, recvd = 0, eagain = 0;
    double t0 = now(), last = t0;
    while (now() - t0 < secs) {
        for (int i = 0; i < n; i++) {
            if (send(s[i], buf, size, 0) == size) sent++; else eagain++;
            while (recv(s[i], buf, sizeof buf, 0) > 0) recvd++;
        }
        if (now() - last >= 10) { last = now(); printf("t=%.0f sent=%lld recv=%lld eagain=%lld\n", last - t0, sent, recvd, eagain); fflush(stdout); }
    }
    printf("done sent=%lld recv=%lld eagain=%lld secs=%d socks=%d\n", sent, recvd, eagain, secs, n);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 4 && !strcmp(argv[1], "hold")) return hold(argv[2], atoi(argv[3]));
    if (argc >= 7 && !strcmp(argv[1], "udpflood")) return flood(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6]));
    fprintf(stderr, "usage: anrload hold <file> <s> | udpflood <ip> <port> <nsock> <s> <size>\n");
    return 2;
}

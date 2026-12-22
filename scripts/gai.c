// gai: the system resolver (netd's DnsResolver, which reads /system/etc/hosts before DNS) as Java's InetAddress asks it
// (getaddrinfo, AF_UNSPEC, SOCK_STREAM). Built for bionic with the NDK: a glibc binary would read /etc/resolv.conf.
//   gai <name> [count]   prints: gai <name>: <addresses|error> first_us=<n> avg_us=<n> min_us=<n> max_us=<n> n=<count>
// The first lookup may go to DNS; the others show the per-lookup cost (the hosts file scan and the resolver's cache).
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static long long us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000LL + t.tv_nsec / 1000; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: gai <name> [count]\n"); return 2; }
    int n = argc > 2 ? atoi(argv[2]) : 1;
    if (n < 1) n = 1;
    struct addrinfo hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char out[512] = "";
    long long first = 0, sum = 0, min = -1, max = 0;
    for (int i = 0; i < n; i++) {
        struct addrinfo *res = NULL;
        long long t0 = us();
        int e = getaddrinfo(argv[1], NULL, &hints, &res);
        long long d = us() - t0;
        if (i == 0) {
            first = d;
            if (e) snprintf(out, sizeof(out), "error %d %s", e, gai_strerror(e));
            else {
                int o = 0;
                for (struct addrinfo *a = res; a && o < 400; a = a->ai_next) {
                    char ip[INET6_ADDRSTRLEN];
                    void *p = a->ai_family == AF_INET ? (void *) &((struct sockaddr_in *) a->ai_addr)->sin_addr
                                                      : (void *) &((struct sockaddr_in6 *) a->ai_addr)->sin6_addr;
                    inet_ntop(a->ai_family, p, ip, sizeof(ip));
                    o += snprintf(out + o, sizeof(out) - o, "%s%s", o ? "," : "", ip);
                }
            }
        } else {
            sum += d;
            if (min < 0 || d < min) min = d;
            if (d > max) max = d;
        }
        if (res) freeaddrinfo(res);
    }
    printf("gai %s: %s first_us=%lld avg_us=%lld min_us=%lld max_us=%lld n=%d\n", argv[1], out, first,
           n > 1 ? sum / (n - 1) : first, min < 0 ? first : min, n > 1 ? max : first, n);
    return 0;
}

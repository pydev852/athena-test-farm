// replay <file> <ifname> [pace]: sends the packets of a gen.py --dump file through raw sockets bound to <ifname>
// (IPv4 IP_HDRINCL + IP_NODEFRAG, IPv6 IPV6_HDRINCL), so they pass the OUTPUT hook as root's. Sleeps 5 ms every
// <pace> packets (default 40). Prints "replay sent=N errors=M".
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: replay <file> <ifname> [pace]\n"); return 2; }
    int pace = argc > 3 ? atoi(argv[3]) : 40, one = 1;
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 1; }
    int s4 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), s6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    if (s4 < 0 || s6 < 0) { perror("socket"); return 1; }
    setsockopt(s4, IPPROTO_IP, 22 /* IP_NODEFRAG */, &one, sizeof(one));
    setsockopt(s6, IPPROTO_IPV6, 36 /* IPV6_HDRINCL */, &one, sizeof(one));
    if (setsockopt(s4, SOL_SOCKET, SO_BINDTODEVICE, argv[2], strlen(argv[2])) < 0 ||
        setsockopt(s6, SOL_SOCKET, SO_BINDTODEVICE, argv[2], strlen(argv[2])) < 0) { perror("bind to device"); return 1; }
    unsigned char h[3], p[70000];
    long sent = 0, errs = 0, n = 0;
    while (fread(h, 1, 3, f) == 3) {
        size_t len = (size_t) h[1] << 8 | h[2];
        if (fread(p, 1, len, f) != len) break;
        int r;
        if (h[0] == 4 && len >= 20) {
            struct sockaddr_in a = {.sin_family = AF_INET};
            memcpy(&a.sin_addr, p + 16, 4);
            r = sendto(s4, p, len, 0, (struct sockaddr *) &a, sizeof(a));
        } else if (h[0] == 6 && len >= 40) {
            struct sockaddr_in6 a = {.sin6_family = AF_INET6};
            memcpy(&a.sin6_addr, p + 24, 16);
            r = sendto(s6, p, len, 0, (struct sockaddr *) &a, sizeof(a));
        } else r = -1;
        if (r < 0) errs++; else sent++;
        if (++n % pace == 0) usleep(5000);
    }
    printf("replay sent=%ld errors=%ld\n", sent, errs);
    return 0;
}

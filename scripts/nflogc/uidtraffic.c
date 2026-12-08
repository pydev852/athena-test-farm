// uidtraffic <dst4> <dst6> <rounds> <uid>...: real sockets as each uid at once (forked; groups inet 3003), so the
// packets carry those uids: per round UDP (10, 1500, 3000 bytes, the last one fragmented after OUTPUT) to dst4/dst6
// ports 9999 and 53, 8 short-lived UDP flows, a TCP SYN to dst4:80 and dst6:443, ICMP / ICMPv6 echo.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static struct sockaddr_storage addr(const char *ip, int port, socklen_t *len) {
    struct sockaddr_storage s = {0};
    if (strchr(ip, ':')) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *) &s; a->sin6_family = AF_INET6; a->sin6_port = htons(port);
        inet_pton(AF_INET6, ip, &a->sin6_addr); *len = sizeof(*a);
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *) &s; a->sin_family = AF_INET; a->sin_port = htons(port);
        inet_pton(AF_INET, ip, &a->sin_addr); *len = sizeof(*a);
    }
    return s;
}

static void udp(const char *ip, int port, size_t size) {
    socklen_t l; struct sockaddr_storage a = addr(ip, port, &l);
    int s = socket(a.ss_family, SOCK_DGRAM, 0);
    if (s < 0) return;
    static char buf[3000]; memset(buf, 'u', sizeof(buf));
    sendto(s, buf, size, 0, (struct sockaddr *) &a, l);
    close(s);
}

static void syn(const char *ip, int port) {
    socklen_t l; struct sockaddr_storage a = addr(ip, port, &l);
    int s = socket(a.ss_family, SOCK_STREAM, 0);
    if (s < 0) return;
    fcntl(s, F_SETFL, O_NONBLOCK);
    connect(s, (struct sockaddr *) &a, l);
    usleep(20000);
    close(s);
}

static void ping(const char *ip) {
    socklen_t l; struct sockaddr_storage a = addr(ip, 0, &l);
    int v6 = a.ss_family == AF_INET6;
    int s = socket(a.ss_family, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    if (s < 0) return;
    unsigned char pk[16] = {v6 ? 128 : 8, 0};
    sendto(s, pk, sizeof(pk), 0, (struct sockaddr *) &a, l);
    close(s);
}

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: uidtraffic <dst4> <dst6> <rounds> <uid>...\n"); return 2; }
    int rounds = atoi(argv[3]);
    for (int i = 4; i < argc; i++) {
        if (fork() == 0) {
            uid_t u = (uid_t) strtoul(argv[i], NULL, 10);
            gid_t g = 3003;
            if (setgroups(1, &g) || setgid(u) || setuid(u)) { perror("setuid"); _exit(1); }
            for (int r = 0; r < rounds; r++) {
                for (int k = 0; k < 2; k++) {
                    const char *ip = k ? argv[2] : argv[1];
                    udp(ip, 9999, 10); udp(ip, 9999, 1500); udp(ip, 9999, 3000); udp(ip, 53, 40);
                    for (int f = 0; f < 8; f++) udp(ip, 20000 + f, 20);
                    syn(ip, k ? 443 : 80);
                    ping(ip);
                }
                usleep(30000);
            }
            _exit(0);
        }
    }
    while (wait(NULL) > 0) {}
    printf("uidtraffic done\n");
    return 0;
}

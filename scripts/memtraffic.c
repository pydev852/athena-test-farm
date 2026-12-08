// memtraffic <dns server> <seconds> <names per second> <names file> <seed>: many short flows through the VPN.
// Every tick: one DNS query (type A, UDP, a new socket so a new flow) for a name of the file or a random subdomain of
// one; when it answers with an address, a TCP connect to it on port 443 (closed at once or after 800 ms) and on every
// third answer a UDP datagram to it on port 443. Prints counters every 60 s and at the end. Built static in the job.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static int build_query(unsigned char *q, const char *name, unsigned short id) {
    int n = 0;
    q[n++] = id >> 8; q[n++] = id & 0xff;
    q[n++] = 0x01; q[n++] = 0x00;           // RD
    q[n++] = 0; q[n++] = 1;                 // QDCOUNT
    memset(q + n, 0, 6); n += 6;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        int l = dot ? (int) (dot - p) : (int) strlen(p);
        if (l <= 0 || l > 63 || n + l + 6 > 500) return -1;
        q[n++] = (unsigned char) l;
        memcpy(q + n, p, (size_t) l); n += l;
        p += l;
        if (*p == '.') p++;
    }
    q[n++] = 0;
    q[n++] = 0; q[n++] = 1;                 // A
    q[n++] = 0; q[n++] = 1;                 // IN
    return n;
}

static int skip_name(const unsigned char *m, int len, int off) {
    while (off < len) {
        int l = m[off];
        if (l == 0) return off + 1;
        if ((l & 0xC0) == 0xC0) return off + 2;
        off += 1 + l;
    }
    return -1;
}

// first A record of the answer, 0 if none
static unsigned int first_a(const unsigned char *m, int len) {
    if (len < 12) return 0;
    int qd = (m[4] << 8) | m[5], an = (m[6] << 8) | m[7], off = 12;
    for (int i = 0; i < qd; i++) {
        off = skip_name(m, len, off);
        if (off < 0) return 0;
        off += 4;
    }
    for (int i = 0; i < an && off < len; i++) {
        off = skip_name(m, len, off);
        if (off < 0 || off + 10 > len) return 0;
        int type = (m[off] << 8) | m[off + 1], rdl = (m[off + 8] << 8) | m[off + 9];
        off += 10;
        if (type == 1 && rdl == 4 && off + 4 <= len) {
            unsigned int a;
            memcpy(&a, m + off, 4);
            return a;
        }
        off += rdl;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: memtraffic dns seconds per_second names seed\n");
        return 2;
    }
    const char *dns = argv[1];
    double seconds = atof(argv[2]), rate = atof(argv[3]);
    srand((unsigned) atoi(argv[5]));
    FILE *f = fopen(argv[4], "r");
    if (!f) { perror("names"); return 2; }
    static char names[4096][128];
    int nn = 0;
    while (nn < 4096 && fgets(names[nn], sizeof names[nn], f)) {
        names[nn][strcspn(names[nn], "\r\n")] = 0;
        if (names[nn][0]) nn++;
    }
    fclose(f);
    if (!nn) return 2;

    struct sockaddr_in ds = {0};
    ds.sin_family = AF_INET;
    ds.sin_port = htons(53);
    inet_pton(AF_INET, dns, &ds.sin_addr);

    long queries = 0, answers = 0, addrs = 0, tcp = 0, tcp_ok = 0, udp = 0, errors = 0;
    double start = now(), next_print = start + 60, tick = 1.0 / rate, next = start;
    unsigned char q[512], r[1500], junk[1200];
    memset(junk, 0, sizeof junk);
    while (now() - start < seconds) {
        double t = now();
        if (t < next) { usleep((useconds_t) ((next - t) * 1e6)); }
        next += tick;
        if (now() > next + 5) next = now();   // fell behind: do not burst

        char name[200];
        const char *base = names[rand() % nn];
        if (rand() % 2) snprintf(name, sizeof name, "%s", base);
        else snprintf(name, sizeof name, "m%x%x.%s", rand(), rand(), base);
        int ql = build_query(q, name, (unsigned short) rand());
        if (ql < 0) continue;

        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0) { errors++; continue; }
        queries++;
        unsigned int a = 0;
        if (sendto(s, q, (size_t) ql, 0, (struct sockaddr *) &ds, sizeof ds) == ql) {
            struct pollfd p = {s, POLLIN, 0};
            if (poll(&p, 1, 400) == 1) {
                ssize_t n = recv(s, r, sizeof r, 0);
                if (n > 0) { answers++; a = first_a(r, (int) n); }
            }
        } else errors++;
        close(s);
        if (!a || a == 0) continue;
        addrs++;

        struct sockaddr_in d = {0};
        d.sin_family = AF_INET;
        d.sin_port = htons(443);
        d.sin_addr.s_addr = a;
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c >= 0) {
            tcp++;
            fcntl(c, F_SETFL, O_NONBLOCK);
            if (connect(c, (struct sockaddr *) &d, sizeof d) == 0) tcp_ok++;
            else if (errno == EINPROGRESS) {
                struct pollfd p = {c, POLLOUT, 0};
                if (poll(&p, 1, 800) == 1) {
                    int e = 0; socklen_t el = sizeof e;
                    getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &el);
                    if (!e) tcp_ok++;
                }
            }
            close(c);
        }
        if (addrs % 3 == 0) {
            int u = socket(AF_INET, SOCK_DGRAM, 0);
            if (u >= 0) {
                udp++;
                sendto(u, junk, sizeof junk, 0, (struct sockaddr *) &d, sizeof d);
                close(u);
            }
        }
        if (now() >= next_print) {
            printf("t=%.0f queries=%ld answers=%ld addrs=%ld tcp=%ld tcp_ok=%ld udp=%ld errors=%ld\n", now() - start,
                   queries, answers, addrs, tcp, tcp_ok, udp, errors);
            fflush(stdout);
            next_print += 60;
        }
    }
    printf("END t=%.0f queries=%ld answers=%ld addrs=%ld tcp=%ld tcp_ok=%ld udp=%ld errors=%ld\n", now() - start, queries,
           answers, addrs, tcp, tcp_ok, udp, errors);
    return 0;
}

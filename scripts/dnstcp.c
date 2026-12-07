// dnstcp <server> <mode> <name>...: asks every name (type A) over one TCP connection to server:53 (RFC 7766), all queries
// pipelined in one write (mode "pipe") or each query a byte at a time (mode "bytes"), and prints one line per name:
// "<name> rcode=<n> an=<n> a=<first A record or ->" or "<name> no-answer". Built static in the job, like mqflap.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int skip_name(const unsigned char *m, int len, int off) {
    while (off < len) {
        int l = m[off];
        if (l == 0)
            return off + 1;
        if ((l & 0xC0) == 0xC0)
            return off + 2;
        off += 1 + l;
    }
    return -1;
}

static int recv_all(int fd, unsigned char *b, int n) {
    int got = 0;
    while (got < n) {
        ssize_t r = recv(fd, b + got, (size_t) (n - got), 0);
        if (r <= 0)
            return -1;
        got += (int) r;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: dnstcp server pipe|bytes name...\n");
        return 2;
    }
    int n = argc - 3;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    inet_pton(AF_INET, argv[1], &sa.sin_addr);
    if (connect(fd, (struct sockaddr *) &sa, sizeof(sa))) {
        perror("connect");
        return 1;
    }

    unsigned char out[65536];
    int olen = 0;
    for (int i = 0; i < n; i++) {
        unsigned char *q = out + olen + 2;
        int l = 0;
        q[l++] = 0; q[l++] = (unsigned char) (i + 1); // id
        q[l++] = 1; q[l++] = 0; // RD
        q[l++] = 0; q[l++] = 1; // one question
        memset(q + l, 0, 6); l += 6;
        for (char *p = argv[3 + i]; *p;) {
            char *dot = strchr(p, '.');
            int ll = (int) (dot ? dot - p : (long) strlen(p));
            q[l++] = (unsigned char) ll;
            memcpy(q + l, p, (size_t) ll); l += ll;
            p += ll + (dot ? 1 : 0);
        }
        q[l++] = 0;
        q[l++] = 0; q[l++] = 1; q[l++] = 0; q[l++] = 1; // A, IN
        out[olen] = (unsigned char) (l >> 8);
        out[olen + 1] = (unsigned char) l;
        olen += 2 + l;
    }
    if (!strcmp(argv[2], "bytes")) {
        for (int i = 0; i < olen; i++) {
            send(fd, out + i, 1, 0);
            usleep(2000);
        }
    } else
        send(fd, out, (size_t) olen, 0);

    char *line[256] = {0};
    for (int k = 0; k < n && k < 256; k++) {
        unsigned char h[2], m[65536];
        if (recv_all(fd, h, 2))
            break;
        int len = h[0] << 8 | h[1];
        if (recv_all(fd, m, len) || len < 12)
            break;
        int id = m[1];
        if (id < 1 || id > n)
            continue;
        int rcode = m[3] & 15, an = m[6] << 8 | m[7];
        char a[32] = "-";
        int off = skip_name(m, len, 12);
        off = off < 0 ? -1 : off + 4;
        for (int r = 0; r < an && off > 0 && off + 10 <= len; r++) {
            off = skip_name(m, len, off);
            if (off < 0 || off + 10 > len)
                break;
            int type = m[off] << 8 | m[off + 1], rdlen = m[off + 8] << 8 | m[off + 9];
            if (type == 1 && rdlen == 4 && off + 14 <= len) {
                inet_ntop(AF_INET, m + off + 10, a, sizeof(a));
                break;
            }
            off += 10 + rdlen;
        }
        char *s = malloc(512);
        snprintf(s, 512, "%s rcode=%d an=%d a=%s", argv[2 + id], rcode, an, a);
        line[id - 1] = s;
    }
    for (int i = 0; i < n; i++)
        if (line[i])
            printf("%s\n", line[i]);
        else
            printf("%s no-answer\n", argv[3 + i]);
    return 0;
}

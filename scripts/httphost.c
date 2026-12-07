// httphost <ip> <host> <path> whole|split: one plain-HTTP GET to ip:80 with "Host: <host>", as curl --resolve does, the
// request in one write (whole) or with the Host header split over two writes 300 ms apart (split). Prints one line:
// "<host> status=<code> bytes=<n>", "<host> reset bytes=<n>", "<host> eof bytes=0", "<host> timeout bytes=<n>" or
// "<host> connect-failed". Built static in the job, like dnstcp.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: httphost ip host path whole|split\n");
        return 2;
    }
    const char *host = argv[2];
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = {6, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(80);
    inet_pton(AF_INET, argv[1], &sa.sin_addr);
    if (connect(fd, (struct sockaddr *) &sa, sizeof(sa))) {
        printf("%s connect-failed %s\n", host, strerror(errno));
        return 1;
    }
    char req[1024];
    int n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nUser-Agent: athena-test-farm\r\nHost: %s\r\nConnection: close\r\n\r\n", argv[3], host);
    if (!strcmp(argv[4], "split")) {
        int cut = (int) (strstr(req, "Host: ") - req) + 8;
        send(fd, req, (size_t) cut, MSG_NOSIGNAL);
        usleep(300000);
        send(fd, req + cut, (size_t) (n - cut), MSG_NOSIGNAL);
    } else
        send(fd, req, (size_t) n, MSG_NOSIGNAL);
    char buf[65536];
    int got = 0;
    for (;;) {
        ssize_t r = recv(fd, buf + got, sizeof(buf) - 1 - (size_t) got, 0);
        if (r < 0) {
            int err = errno;
            if (got > 12 && !memcmp(buf, "HTTP/1.", 7))
                break;
            printf("%s %s bytes=%d\n", host, err == ECONNRESET ? "reset" : "timeout", got);
            return 0;
        }
        if (r == 0)
            break;
        got += (int) r;
        if (got >= (int) sizeof(buf) - 1)
            break;
    }
    buf[got] = 0;
    if (got > 12 && !memcmp(buf, "HTTP/1.", 7))
        printf("%s status=%d bytes=%d\n", host, atoi(buf + 9), got);
    else
        printf("%s eof bytes=%d\n", host, got);
    return 0;
}

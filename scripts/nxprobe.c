// nxprobe: TCP probes for scripts/netexp.py (per-network blocking experiments). Run on the emulator as an app uid with
// `su <uid>,<uid>,3003 nxprobe ...` (group inet so netd's fwmarkd accepts us). Times are CLOCK_REALTIME ms, so they can
// be compared with NetExp.java (System.currentTimeMillis) on the same device.
//   nxprobe now                                         print the time
//   nxprobe conn <ip> <port> <ms> [netId]               one non-blocking connect: OPEN / BLOCKED / SENT (no answer)
//   nxprobe loop <ip> <port> <every_ms> <dur_ms> [netId] connect attempts every <every_ms>: "L <ms> RES <laddr> <err>"
//   nxprobe hold <ip> <port> <dur_ms> [netId]           one connection to an echo server, 1 byte every 20 ms: events
//                                                       "H <ms> connected|stall|resume|err|eof|end ..."
//   nxprobe mconn <uid> <netId> <ip> <port> <ms>        (root) as <uid> with SO_MARK netId|explicit|system-permission set
//                                                       directly (fwmarkd refuses app uids on a background cellular network)
// [netId]: the socket is bound to that network through netd's fwmarkd (SELECT_NETWORK), the way
// Network.bindSocket() does it; "sel=<rc>" is fwmarkd's answer (0 = ok). laddr = the local address after connect,
// which tells the interface (wlan0 vs the cellular eth0).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static long long nowms(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return t.tv_sec * 1000LL + t.tv_nsec / 1000000; }
static struct sockaddr_in sa(const char *ip, int port) { struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr); return a; }

// netd FwmarkCommand {cmdId, netId, uid, trafficCtrlInfo}; SELECT_NETWORK = 2. Older netd: 12-byte struct.
static int fwsel(int fd, unsigned netId) {
    int rc = -9999;
    for (int len = 16; len >= 12; len -= 4) {
        int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un a = {0}; a.sun_family = AF_UNIX; strcpy(a.sun_path, "/dev/socket/fwmarkd");
        if (connect(s, (struct sockaddr *) &a, sizeof(a))) { rc = -10000 - errno; close(s); return rc; }
        unsigned c[4] = {2, netId, 0, 0};
        struct iovec iov = {c, (size_t) len};
        union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } cm; memset(&cm, 0, sizeof(cm));
        struct msghdr m = {0}; m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = cm.b; m.msg_controllen = sizeof(cm.b);
        struct cmsghdr *h = CMSG_FIRSTHDR(&m); h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &fd, sizeof(int));
        if (sendmsg(s, &m, 0) < 0) { rc = -20000 - errno; close(s); return rc; }
        int err = -30000;
        if (recv(s, &err, sizeof(err), 0) != sizeof(err)) err = -30000 - errno;
        close(s);
        rc = err;
        if (rc != -EBADMSG) break;
    }
    return rc;
}

static int mksock(unsigned netId, int *sel) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    *sel = 0;
    if (fd >= 0 && netId) *sel = fwsel(fd, netId);
    return fd;
}

static void laddr(int fd, char *out) {
    struct sockaddr_in l = {0}; socklen_t ll = sizeof(l);
    strcpy(out, "-");
    if (!getsockname(fd, (struct sockaddr *) &l, &ll)) inet_ntop(AF_INET, &l.sin_addr, out, 32);
}

// non-blocking connect with timeout: 0 OPEN, 1 BLOCKED (error), 2 SENT (no answer)
static int conn1(int fd, struct sockaddr_in *a, int ms, const char **err, char *la) {
    *err = ""; strcpy(la, "-");
    if (fd < 0) { *err = strerror(errno); return 1; }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    if (!connect(fd, (struct sockaddr *) a, sizeof(*a))) { laddr(fd, la); return 0; }
    if (errno != EINPROGRESS) { *err = strerror(errno); return 1; }
    struct pollfd p = {fd, POLLOUT, 0};
    if (poll(&p, 1, ms) > 0) {
        int e = 0; socklen_t el = sizeof(e); getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el);
        if (!e) { laddr(fd, la); return 0; }
        *err = strerror(e); return 1;
    }
    return 2;
}
static const char *RES[] = {"OPEN", "BLOCKED", "SENT"};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2) { fprintf(stderr, "see source\n"); return 2; }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "now")) { printf("%lld\n", nowms()); return 0; }
    if (!strcmp(cmd, "conn") && argc >= 5) {
        struct sockaddr_in a = sa(argv[2], atoi(argv[3])); unsigned net = argc > 5 ? strtoul(argv[5], 0, 10) : 0;
        int sel; long long t0 = nowms(); int fd = mksock(net, &sel); const char *err; char la[32];
        int r = conn1(fd, &a, atoi(argv[4]), &err, la);
        printf("conn %s:%s net=%u sel=%d: %s in %lld ms laddr=%s err=%s uid=%d\n", argv[2], argv[3], net, sel, RES[r], nowms() - t0, la,
               *err ? err : "-", getuid());
        return 0;
    }
    if (!strcmp(cmd, "loop") && argc >= 6) {
        struct sockaddr_in a = sa(argv[2], atoi(argv[3])); int every = atoi(argv[4]); long long end = nowms() + atoll(argv[5]);
        unsigned net = argc > 6 ? strtoul(argv[6], 0, 10) : 0; int to = every * 8 / 10; if (to < 50) to = 50;
        printf("L %lld start uid=%d net=%u every=%d\n", nowms(), getuid(), net, every);
        while (nowms() < end) {
            long long t = nowms(); int sel; int fd = mksock(net, &sel); const char *err; char la[32];
            int r = conn1(fd, &a, to, &err, la);
            printf("L %lld %s %s %s%s\n", t, RES[r], la, *err ? err : "-", sel ? " sel!" : "");
            if (fd >= 0) close(fd);
            long long nx = t + every - nowms(); if (nx > 0) usleep(nx * 1000);
        }
        printf("L %lld end\n", nowms());
        return 0;
    }
    if (!strcmp(cmd, "hold") && argc >= 5) {
        struct sockaddr_in a = sa(argv[2], atoi(argv[3])); long long end = nowms() + atoll(argv[4]);
        unsigned net = argc > 5 ? strtoul(argv[5], 0, 10) : 0;
        int sel; int fd = mksock(net, &sel); const char *err; char la[32];
        int r = conn1(fd, &a, 3000, &err, la);
        if (r) { printf("H %lld noconnect %s %s sel=%d\n", nowms(), RES[r], err, sel); return 0; }
        printf("H %lld connected laddr=%s sel=%d uid=%d\n", nowms(), la, sel, getuid());
        long long last_ok = nowms(), sent = 0, got = 0, nexts = nowms(); int stalled = 0;
        while (nowms() < end) {
            long long t = nowms();
            if (t >= nexts) {
                char c = 'x'; ssize_t k = send(fd, &c, 1, MSG_NOSIGNAL);
                if (k == 1) sent++;
                else if (errno != EAGAIN) { printf("H %lld err send %s last_ok=%lld\n", t, strerror(errno), last_ok); goto done; }
                nexts = t + 20;
            }
            struct pollfd p = {fd, POLLIN, 0};
            int pr = poll(&p, 1, (int) (nexts > t ? nexts - t : 1));
            t = nowms();
            if (pr > 0) {
                char b[256]; ssize_t n = recv(fd, b, sizeof(b), 0);
                if (n > 0) { got += n; last_ok = t; if (stalled) { printf("H %lld resume\n", t); stalled = 0; } }
                else if (n == 0) { printf("H %lld eof last_ok=%lld\n", t, last_ok); goto done; }
                else if (errno != EAGAIN) { printf("H %lld err recv %s last_ok=%lld\n", t, strerror(errno), last_ok); goto done; }
            }
            if (!stalled && t - last_ok > 150) { stalled = 1; printf("H %lld stall last_ok=%lld\n", t, last_ok); }
        }
    done:
        printf("H %lld end last_ok=%lld sent=%lld recv=%lld\n", nowms(), last_ok, sent, got);
        return 0;
    }
    if (!strcmp(cmd, "mconn") && argc >= 7) {
        int uid = atoi(argv[2]); unsigned net = strtoul(argv[3], 0, 10);
        gid_t g = 3003;
        if (setgroups(1, &g) || setresgid(uid, uid, uid) || prctl(PR_SET_KEEPCAPS, 1) || setresuid(uid, uid, uid)) {
            printf("mconn: drop to %d failed: %s\n", uid, strerror(errno)); return 0;
        }
        struct __user_cap_header_struct hd = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct d[2] = {{0}};
        d[0].effective = d[0].permitted = (1u << CAP_NET_ADMIN) | (1u << CAP_NET_RAW);
        int cr = syscall(SYS_capset, &hd, d);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        unsigned mark = net | 0x10000 | 0xC0000;  // explicitlySelected + PERMISSION_SYSTEM (background networks too)
        int mr = setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
        struct sockaddr_in a = sa(argv[4], atoi(argv[5])); const char *err; char la[32]; long long t0 = nowms();
        int r = conn1(fd, &a, atoi(argv[6]), &err, la);
        printf("mconn %s:%s net=%u capset=%d mark=%d: %s in %lld ms laddr=%s err=%s uid=%d\n", argv[4], argv[5], net, cr, mr, RES[r],
               nowms() - t0, la, *err ? err : "-", getuid());
        return 0;
    }
    fprintf(stderr, "bad args\n");
    return 2;
}

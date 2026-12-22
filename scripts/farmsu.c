// farmsu: a Magisk-like su for the emulator farm, so an app (Athena's root mode) can get a root shell.
// The google_apis images ship AOSP su (/system/xbin/su, root:shell 4750): only uid 0 and 2000 may run it, so an
// app's Runtime.exec("su") fails. farmsu is a client/daemon pair like Magisk's:
//   farmsu --daemon DIR   root daemon (started by the harness with the AOSP su), abstract socket @farmsu
//   su [-c CMD] [WHO [COMMAND...]]   client (bind-mounted over /system/xbin/su): sends its argv and stdin/stdout/stderr
//                         to the daemon, which runs the command as WHO (default root) and returns the exit code.
// WHO is "uid", "uid,gid[,group...]" or a name (AOSP su semantics; COMMAND is exec'd directly). -c CMD runs
// "sh -c CMD" (Magisk semantics). Requests are logged to DIR/su.log ("OPEN n peer=uid pid=... argv", "EXIT n rc").
// DIR/su.deny makes the daemon refuse every client whose uid is not 0 or 2000 (a revoked grant): it prints
// "Permission denied" and exits 1, as Magisk's client does.
// DIR/su.inplace moves each root process into its client's cgroups first, as KernelSU and APatch have it (their su
// raises the calling process itself): an uninstall or force stop of the app then kills its root processes too.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SOCK "farmsu"
static char dir[256] = "/data/local/tmp/sz";

static socklen_t addr(struct sockaddr_un *a) {
    memset(a, 0, sizeof(*a)); a->sun_family = AF_UNIX;
    memcpy(a->sun_path + 1, SOCK, strlen(SOCK));
    return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(SOCK);
}

static int xfer(int fd, void *b, size_t n, int out) {
    size_t d = 0;
    while (d < n) {
        ssize_t k = out ? write(fd, (char *) b + d, n - d) : read(fd, (char *) b + d, n - d);
        if (k <= 0) { if (k < 0 && errno == EINTR) continue; return -1; }
        d += k;
    }
    return 0;
}

static void slog(const char *fmt, ...) {
    char p[300]; snprintf(p, sizeof(p), "%s/su.log", dir);
    FILE *f = fopen(p, "a"); if (!f) return;
    struct timespec t; clock_gettime(CLOCK_REALTIME, &t);
    fprintf(f, "%ld.%03ld ", (long) t.tv_sec, t.tv_nsec / 1000000);
    va_list ap; va_start(ap, fmt); vfprintf(f, fmt, ap); va_end(ap);
    fputc('\n', f); fclose(f);
}

// ---- client ----
static int client(int argc, char **argv) {
    struct sockaddr_un a; socklen_t al = addr(&a);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0 || connect(s, (struct sockaddr *) &a, al) < 0) {
        fprintf(stderr, "su: farmsu daemon not running\n"); return 1;
    }
    // message: int argc, then argv strings each NUL-terminated, with fds 0,1,2 attached to the first byte
    char buf[65536]; size_t n = 0;
    for (int i = 0; i < argc && n < sizeof(buf) - 1; i++) {
        size_t l = strlen(argv[i]) + 1; if (n + l > sizeof(buf)) break;
        memcpy(buf + n, argv[i], l); n += l;
    }
    int hdr[2] = {argc, (int) n};
    int fds[3] = {0, 1, 2};
    char cbuf[CMSG_SPACE(sizeof(fds))]; memset(cbuf, 0, sizeof(cbuf));
    struct iovec iov = {hdr, sizeof(hdr)};
    struct msghdr m = {0}; m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = cbuf; m.msg_controllen = sizeof(cbuf);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m); c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(c), fds, sizeof(fds));
    if (sendmsg(s, &m, 0) < 0 || xfer(s, buf, n, 1) < 0) { fprintf(stderr, "su: send failed\n"); return 1; }
    int rc;
    if (xfer(s, &rc, sizeof(rc), 0) < 0) return 1;  // daemon side died
    if (rc == -1000) { fprintf(stderr, "Permission denied\n"); return 1; }
    return rc;
}

// ---- daemon: one connection ----
// KernelSU-like: join the client's cgroup v2 (and the cgroup v1 cpuacct one used before Android 10's uid/pid tree)
static void join_cgroups(pid_t peer, int seq) {
    char p[64]; snprintf(p, sizeof(p), "/proc/%d/cgroup", peer);
    FILE *f = fopen(p, "r"); if (!f) { slog("CGROUP %d no %s", seq, p); return; }
    char l[512];
    while (fgets(l, sizeof(l), f)) {
        l[strcspn(l, "\n")] = 0;
        char *a = strchr(l, ':'); if (!a) continue;
        char *b = strchr(a + 1, ':'); if (!b) continue;
        *b = 0;
        const char *ctl = a + 1, *path = b + 1;
        char cp[700];
        if (!*ctl) snprintf(cp, sizeof(cp), "/sys/fs/cgroup%s/cgroup.procs", path);
        else if (strstr(ctl, "cpuacct")) snprintf(cp, sizeof(cp), "/acct%s/cgroup.procs", path);
        else continue;
        int fd = open(cp, O_WRONLY | O_CLOEXEC);
        char s[16]; int n = snprintf(s, sizeof(s), "%d", getpid());
        int ok = fd >= 0 && write(fd, s, n) == n;
        slog("CGROUP %d %s %s", seq, cp, ok ? "joined" : strerror(errno));
        if (fd >= 0) close(fd);
    }
    fclose(f);
}

static int parse_who(const char *w, uid_t *uid, gid_t *gid, gid_t *gids, int *ng) {
    char t[256]; strncpy(t, w, 255); t[255] = 0; *ng = 0;
    char *save = NULL, *p = strtok_r(t, ",", &save); int i = 0;
    for (; p; p = strtok_r(NULL, ",", &save), i++) {
        char *e; long v = strtol(p, &e, 10);
        if (*e && !strcmp(p, "root")) { v = 0; *e = 0; }
        else if (*e && !strcmp(p, "shell")) { v = 2000; *e = 0; }
        else if (*e && !strcmp(p, "system")) { v = 1000; *e = 0; }
        if (*e) return -1;
        if (i == 0) { *uid = v; *gid = v; } else if (i == 1) *gid = v; else if (*ng < 64) gids[(*ng)++] = v;
    }
    return 0;
}

static void serve(int c, int seq) {
    struct sigaction dfl = {0}; dfl.sa_handler = SIG_DFL; sigaction(SIGCHLD, &dfl, NULL);  // the daemon auto-reaps; we wait
    struct ucred cr; socklen_t cl = sizeof(cr); getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl);
    int hdr[2]; int fds[3] = {-1, -1, -1};
    char cbuf[CMSG_SPACE(sizeof(fds))];
    struct iovec iov = {hdr, sizeof(hdr)};
    struct msghdr m = {0}; m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = cbuf; m.msg_controllen = sizeof(cbuf);
    if (recvmsg(c, &m, MSG_WAITALL) != sizeof(hdr)) _exit(1);
    for (struct cmsghdr *x = CMSG_FIRSTHDR(&m); x; x = CMSG_NXTHDR(&m, x))
        if (x->cmsg_type == SCM_RIGHTS) memcpy(fds, CMSG_DATA(x), sizeof(fds));
    int argc = hdr[0]; size_t n = hdr[1];
    if (argc < 1 || argc > 4096 || n > 65536) _exit(1);
    char *buf = malloc(n + 1); if (xfer(c, buf, n, 0) < 0) _exit(1); buf[n] = 0;
    char **av = calloc(argc + 1, sizeof(char *)); size_t o = 0;
    for (int i = 0; i < argc && o < n; i++) { av[i] = buf + o; o += strlen(buf + o) + 1; }
    char line[1024] = ""; size_t ll = 0;
    for (int i = 1; i < argc && av[i] && ll < sizeof(line) - 2; i++) ll += snprintf(line + ll, sizeof(line) - ll, "%s%s", i > 1 ? " " : "", av[i]);
    char dp[300]; snprintf(dp, sizeof(dp), "%s/su.deny", dir);
    if (cr.uid != 0 && cr.uid != 2000 && access(dp, F_OK) == 0) {
        slog("DENY %d peer=%d pid=%d %s", seq, cr.uid, cr.pid, line);
        int rc = -1000; xfer(c, &rc, sizeof(rc), 1); _exit(0);
    }
    slog("OPEN %d peer=%d pid=%d %s", seq, cr.uid, cr.pid, line);
    // options
    const char *cmd = NULL; int i = 1;
    for (; i < argc && av[i] && av[i][0] == '-'; i++) {
        if (!strcmp(av[i], "-c") || !strcmp(av[i], "--command")) { if (i + 1 < argc) cmd = av[++i]; }
        else if (!strcmp(av[i], "-v") || !strcmp(av[i], "-V") || !strcmp(av[i], "--version")) { cmd = "echo farmsu"; }
        else if (!strcmp(av[i], "-")) { }  // login shell: ignored
        // -l, -p, -m, -mm, --mount-master: ignored
    }
    uid_t uid = 0; gid_t gid = 0; gid_t gids[64]; int ng = 0;
    if (i < argc && av[i]) { if (parse_who(av[i], &uid, &gid, gids, &ng) < 0) { slog("EXIT %d bad-user", seq); int rc = 1; xfer(c, &rc, sizeof(rc), 1); _exit(0); } i++; }
    char ip[300]; snprintf(ip, sizeof(ip), "%s/su.inplace", dir);
    int inplace = cr.uid != 0 && cr.uid != 2000 && access(ip, F_OK) == 0;
    pid_t p = fork();
    if (p == 0) {
        if (inplace) join_cgroups(cr.pid, seq);
        setsid();
        for (int k = 0; k < 3; k++) if (fds[k] >= 0) dup2(fds[k], k);
        for (int k = 3; k < 1024; k++) close(k);
        signal(SIGPIPE, SIG_DFL); signal(SIGCHLD, SIG_DFL);
#ifdef FARMTEST
        ng = -1; gid = getgid(); uid = getuid();
#endif
        if ((ng >= 0 && setgroups(ng, gids)) || setgid(gid) || setuid(uid)) { fprintf(stderr, "su: setuid failed: %s\n", strerror(errno)); _exit(1); }
        setenv("PATH", "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin", 1);
        unsetenv("IFS");
        const char *nm = uid == 0 ? "root" : uid == 2000 ? "shell" : "app";
        setenv("USER", nm, 1); setenv("LOGNAME", nm, 1);
        if (cmd) { execl("/system/bin/sh", "sh", "-c", cmd, (char *) NULL); }
        else if (i < argc && av[i]) { execvp(av[i], av + i); }
        else { execl("/system/bin/sh", "sh", (char *) NULL); }
        fprintf(stderr, "su: exec failed: %s\n", strerror(errno)); _exit(127);
    }
    for (int k = 0; k < 3; k++) if (fds[k] >= 0) close(fds[k]);
    int st = 0; while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    slog("EXIT %d rc=%d", seq, rc);
    xfer(c, &rc, sizeof(rc), 1);
    _exit(0);
}

static int daemon_main(void) {
    struct sockaddr_un a; socklen_t al = addr(&a);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0 || bind(s, (struct sockaddr *) &a, al) < 0 || listen(s, 64) < 0) { perror("farmsu: bind"); return 1; }
    if (fork()) return 0;  // background; the parent returns to the harness
    setsid(); signal(SIGHUP, SIG_IGN); signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {0}; sa.sa_handler = SIG_DFL; sa.sa_flags = SA_NOCLDWAIT; sigaction(SIGCHLD, &sa, NULL);
    int nul = open("/dev/null", O_RDWR); dup2(nul, 0); dup2(nul, 1); dup2(nul, 2);
    slog("DAEMON pid=%d", getpid());
    for (int seq = 1;; seq++) {
        int c = accept(s, NULL, NULL);
        if (c < 0) { if (errno == EINTR) continue; sleep(1); continue; }
        if (fork() == 0) { close(s); serve(c, seq); }
        close(c);
    }
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--daemon")) {
        if (argc >= 3) { strncpy(dir, argv[2], sizeof(dir) - 1); }
        return daemon_main();
    }
    return client(argc, argv);
}

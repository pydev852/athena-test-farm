// Test-only: makes all of libathena.so's code cold in a running process, like memory reclaim on a busy phone, so the
// event thread faults on its next instructions and wakes slowly. This widens the races of Play crashes #4 and #5.
// Port of the backup's vm/tools/coldpage.c, which took arm64-specific offsets; this one pages out every executable
// mapping of libathena.so, so it works for any build and ABI. Needs root (process_madvise on another pid).
// usage: coldlib <pid>
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define MADV_PAGEOUT_ 21
#define SYS_pidfd_open_ 434
#define SYS_process_madvise_ 440

int main(int ac, char **av) {
    if (ac < 2) return 2;
    int pid = atoi(av[1]);
    char p[64], l[700], path[600] = {0};
    snprintf(p, sizeof p, "/proc/%d/maps", pid);
    FILE *f = fopen(p, "r");
    if (!f) return 1;
    int pfd = (int) syscall(SYS_pidfd_open_, pid, 0);
    long paged = 0, n = 0;
    while (fgets(l, sizeof l, f)) {
        unsigned long a, b, o;
        char pr[8];
        int at = 0;
        if (!strstr(l, "libathena.so")) continue;
        if (sscanf(l, "%lx-%lx %7s %lx %*s %*s %n", &a, &b, pr, &o, &at) < 4 || pr[2] != 'x') continue;
        strncpy(path, l + at, sizeof path - 1);
        path[strcspn(path, "\n")] = 0;
        struct iovec v = {(void *) a, (size_t) (b - a)};
        long r = pfd >= 0 ? syscall(SYS_process_madvise_, pfd, &v, 1, MADV_PAGEOUT_, 0) : -1;
        if (r > 0) paged += r;
        n++;
    }
    fclose(f);
    int r2 = -1;
    if (path[0]) {
        int fd = open(path, O_RDONLY);
        if (fd >= 0) { r2 = posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED); close(fd); }
    }
    printf("coldlib maps=%ld paged=%ld fadvise=%d\n", n, paged, r2);
    return n ? 0 : 1;
}

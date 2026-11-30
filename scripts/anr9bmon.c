// anr9bmon: device-side sampler for scripts/anr9b.py (static, run as root on the emulator).
//   anr9bmon <pkg> <outfile> <stopfile> <pin>
// Every 0.2 s:  "M <epoch> <pid> <syscall of the main thread>"  (main idle = epoll_pwait/epoll_wait/poll)
// Every 1 s:    "S <epoch> <pid> rss=<kB> swap=<kB> thr=<n> dd=<DefaultDispatch threads> ddbusy=<those with >=30 ms CPU in
//               the last second> ddR=<those in state R> busy=<all threads >=30 ms> gc=<HeapTaskDaemon ms> main=<main ms>"
// pin > 0: every second, every thread of the app gets the CPU affinity mask <pin> (1 = CPU0 only), so the app runs on
// fewer cores than the system (a low-end phone's app share), the input dispatcher and system_server keep all CPUs.
#define _GNU_SOURCE
#include <dirent.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAXT 4096
static int tid_[MAXT]; static long tick_[MAXT]; static int nt_;
static int ptid[MAXT]; static long ptick[MAXT]; static int pn;

static double wall(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static int findpid(const char *pkg) {
    DIR *d = opendir("/proc"); struct dirent *e; char p[300], b[256];
    if (!d) return 0;
    int r = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        snprintf(p, sizeof p, "/proc/%s/cmdline", e->d_name);
        FILE *f = fopen(p, "r"); if (!f) continue;
        size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); b[n] = 0;
        if (n && strcmp(b, pkg) == 0) { r = atoi(e->d_name); break; }
    }
    closedir(d);
    return r;
}

static int rd(const char *p, char *b, int n) {
    FILE *f = fopen(p, "r"); if (!f) return -1;
    size_t k = fread(b, 1, n - 1, f); fclose(f); b[k] = 0; return (int) k;
}

static long prev_of(int tid) { for (int i = 0; i < pn; i++) if (ptid[i] == tid) return ptick[i]; return -1; }

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: anr9bmon <pkg> <out> <stop> <pinmask>\n"); return 2; }
    const char *pkg = argv[1]; int pin = atoi(argv[4]);
    FILE *o = fopen(argv[2], "a"); if (!o) return 1;
    setvbuf(o, NULL, _IOLBF, 0);
    long hz = sysconf(_SC_CLK_TCK);
    int pid = 0, it = 0; double last = 0;
    struct stat st;
    while (stat(argv[3], &st) != 0) {
        if (it % 5 == 0 || !pid) { int np = findpid(pkg); if (np != pid) { pid = np; pn = 0; } }
        char p[128], b[4096];
        double t = wall();
        if (pid) {
            snprintf(p, sizeof p, "/proc/%d/task/%d/syscall", pid, pid);
            if (rd(p, b, sizeof b) > 0) { char *sp = strchr(b, ' '); if (sp) *sp = 0; char *nl = strchr(b, '\n'); if (nl) *nl = 0; fprintf(o, "M %.2f %d %s\n", t, pid, b); }
            else {
                snprintf(p, sizeof p, "/proc/%d", pid);
                if (stat(p, &st) == 0) fprintf(o, "M %.2f %d x\n", t, pid); else { fprintf(o, "M %.2f 0 none\n", t); pid = 0; }
            }
        } else fprintf(o, "M %.2f 0 none\n", t);
        if (pid && t - last >= 0.98) {
            double dt = last > 0 ? t - last : 1.0; last = t;
            long rss = 0, swp = 0;
            snprintf(p, sizeof p, "/proc/%d/status", pid);
            if (rd(p, b, sizeof b) > 0) {
                char *x = strstr(b, "VmRSS:"); if (x) rss = atol(x + 6);
                x = strstr(b, "VmSwap:"); if (x) swp = atol(x + 7);
            }
            snprintf(p, sizeof p, "/proc/%d/task", pid);
            DIR *d = opendir(p); struct dirent *e;
            int thr = 0, dd = 0, ddb = 0, ddr = 0, busy = 0; long gcms = 0, mainms = 0;
            nt_ = 0;
            if (d) {
                while ((e = readdir(d))) {
                    if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
                    int tid = atoi(e->d_name); thr++;
                    char sp[128], sb[1024];
                    snprintf(sp, sizeof sp, "/proc/%d/task/%d/stat", pid, tid);
                    if (rd(sp, sb, sizeof sb) <= 0) continue;
                    char *lp = strchr(sb, '('), *rp = strrchr(sb, ')'); if (!lp || !rp) continue;
                    char comm[32]; int cl = rp - lp - 1; if (cl > 31) cl = 31; memcpy(comm, lp + 1, cl); comm[cl] = 0;
                    char state = rp[2]; long ut = 0, stt = 0;
                    // fields after ')': state(3) ... utime(14) stime(15)
                    char *q = rp + 2; int fi = 3;
                    while (*q && fi < 14) { if (*q == ' ') fi++; q++; }
                    sscanf(q, "%ld %ld", &ut, &stt);
                    long tk = ut + stt, pv = prev_of(tid);
                    long dms = pv >= 0 ? (tk - pv) * 1000 / hz : 0;
                    if (nt_ < MAXT) { tid_[nt_] = tid; tick_[nt_] = tk; nt_++; }
                    int isdd = strncmp(comm, "DefaultDispatch", 15) == 0;
                    if (isdd) { dd++; if (state == 'R') ddr++; if (dms >= 30) ddb++; }
                    if (dms >= 30) busy++;
                    if (strncmp(comm, "HeapTaskDaemon", 14) == 0) gcms += dms;
                    if (tid == pid) mainms = dms;
                    if (pin > 0) { cpu_set_t cs; CPU_ZERO(&cs); for (int c = 0; c < 32; c++) if (pin & (1 << c)) CPU_SET(c, &cs); sched_setaffinity(tid, sizeof cs, &cs); }
                }
                closedir(d);
            }
            memcpy(ptid, tid_, sizeof(int) * nt_); memcpy(ptick, tick_, sizeof(long) * nt_); pn = nt_;
            fprintf(o, "S %.2f %d rss=%ld swap=%ld thr=%d dd=%d ddbusy=%d ddR=%d busy=%d gc=%ld main=%ld dt=%.2f\n", t, pid, rss, swp, thr, dd, ddb, ddr, busy, gcms, mainms, dt);
        }
        it++;
        usleep(200000);
    }
    return 0;
}

// bench: device-side load for the battery benchmark (scripts/battery.py), run as a probe app's uid under su so the
// traffic takes the path an app's traffic takes (through a VPN app, or past root-mode iptables).
//   bench tcp <ip> <port> down|up <seconds> <streams>   bulk TCP against scripts/benchsrv.py: prints BYTES= SECS=
//   bench dns <server> <port> <count> <window> <tmo_ms> [fresh]  <count> UDP A queries for unique names under
//                                                        bench.test with up to <window> in flight: prints SENT= ANSWERED=
//                                                        SECS=; "fresh": a new socket (source port) per query and closed
//                                                        after its answer, as Android's resolver does (res_send), instead
//                                                        of one socket for all
//   bench calib <ms>                                     a fixed integer loop for <ms>: prints ITERS= (runner speed)
//   bench -u <uid> <command...>                          started as root: become <uid> (groups <uid>, inet 3003) first
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <grp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static struct sockaddr_in sa(const char *ip, int port) {
	struct sockaddr_in a = {0};
	a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr);
	return a;
}

struct tcparg { const char *ip; int port; int up; double secs; long long bytes; int err; };
static int last_err;

static void *tcp_one(void *p) {
	struct tcparg *t = p;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = sa(t->ip, t->port);
	struct timeval tv = {5, 0};
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { t->err = last_err = errno; close(fd); return NULL; }
	char c = t->up ? 'U' : 'D';
	if (write(fd, &c, 1) != 1) { t->err = errno; close(fd); return NULL; }
	static char buf[1 << 16];
	double end = now() + t->secs;
	while (now() < end) {
		ssize_t n = t->up ? write(fd, buf, sizeof buf) : read(fd, buf, sizeof buf);
		if (n <= 0) { t->err = n < 0 ? errno : -1; break; }
		t->bytes += n;
	}
	close(fd);
	return NULL;
}

static int cmd_tcp(int ac, char **av) {
	if (ac < 7) return 2;
	int streams = atoi(av[6]); if (streams < 1) streams = 1; if (streams > 16) streams = 16;
	struct tcparg t[16]; pthread_t th[16];
	double t0 = now();
	for (int i = 0; i < streams; i++) {
		t[i] = (struct tcparg){av[2], atoi(av[3]), !strcmp(av[4], "up"), atof(av[5]), 0, 0};
		pthread_create(&th[i], NULL, tcp_one, &t[i]);
	}
	long long tot = 0; int errs = 0;
	for (int i = 0; i < streams; i++) { pthread_join(th[i], NULL); tot += t[i].bytes; if (t[i].err) errs++; }
	double el = now() - t0;
	printf("BYTES=%lld SECS=%.3f MBPS=%.1f STREAMS=%d ERRS=%d ERRNO=%d\n", tot, el, tot * 8 / el / 1e6, streams, errs, last_err);
	return 0;
}

static int qname(unsigned char *p, const char *name) {
	int n = 0; const char *s = name;
	while (*s) {
		const char *d = strchr(s, '.'); int l = d ? (int)(d - s) : (int)strlen(s);
		p[n++] = l; memcpy(p + n, s, l); n += l; s += l; if (*s == '.') s++;
	}
	p[n++] = 0;
	return n;
}

// one new UDP socket per query (a new source port each, closed after the answer or the timeout), as bionic's res_send
static int cmd_dns_fresh(int count, int window, int tmo, const char *ip, int port) {
	struct { int fd; uint16_t id; double t; } sl[1024];
	struct pollfd pf[1024]; int map[1024];
	for (int i = 0; i < window; i++) sl[i].fd = -1;
	struct sockaddr_in a = sa(ip, port);
	srand(getpid() ^ (unsigned)time(NULL));
	unsigned run = rand() & 0xffffff;
	int sent = 0, answered = 0, timeouts = 0, errs = 0; uint16_t nextid = rand();
	double t0 = now(); long long lat_us = 0;
	while (answered + timeouts < count) {
		for (int i = 0; i < window && sent < count; i++) {
			if (sl[i].fd >= 0) continue;
			int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			if (fd < 0) { last_err = errno; break; }
			if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { last_err = errno; errs++; timeouts++; sent++; close(fd); continue; }
			unsigned char q[300]; char name[96];
			uint16_t id = nextid++;
			snprintf(name, sizeof name, "q%d-%06x.bench.test", sent, run);
			q[0] = id >> 8; q[1] = id; q[2] = 1; q[3] = 0; q[4] = 0; q[5] = 1; memset(q + 6, 0, 6);
			int n = 12 + qname(q + 12, name);
			q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
			if (send(fd, q, n, 0) != n) {
				int e = errno; close(fd);
				if (e == EAGAIN || e == ENOBUFS) break;
				last_err = e; errs++; timeouts++; sent++; continue;
			}
			sl[i].fd = fd; sl[i].id = id; sl[i].t = now(); sent++;
		}
		int np = 0;
		for (int i = 0; i < window; i++)
			if (sl[i].fd >= 0) { pf[np].fd = sl[i].fd; pf[np].events = POLLIN; pf[np].revents = 0; map[np++] = i; }
		poll(pf, np, 20);
		double t = now();
		for (int k = 0; k < np; k++) {
			int i = map[k];
			if (pf[k].revents) {
				unsigned char r[1500];
				for (;;) {
					ssize_t n = recv(sl[i].fd, r, sizeof r, 0);
					if (n < 0) break;
					if (n >= 12 && ((r[0] << 8) | r[1]) == sl[i].id) {
						lat_us += (long long)((now() - sl[i].t) * 1e6); answered++;
						close(sl[i].fd); sl[i].fd = -1; break;
					}
				}
			}
			if (sl[i].fd >= 0 && t - sl[i].t > tmo / 1000.0) { close(sl[i].fd); sl[i].fd = -1; timeouts++; }
		}
	}
	double el = now() - t0;
	printf("SENT=%d ANSWERED=%d TIMEOUTS=%d ERRS=%d SECS=%.3f QPS=%.0f AVG_MS=%.2f ERRNO=%d FRESH=1\n", sent, answered, timeouts, errs,
	       el, answered / el, answered ? lat_us / 1000.0 / answered : 0, last_err);
	return 0;
}

static int cmd_dns(int ac, char **av) {
	if (ac < 7) return 2;
	int count = atoi(av[4]), window = atoi(av[5]), tmo = atoi(av[6]);
	if (window < 1) window = 1;
	if (window > 1024) window = 1024;
	if (ac > 7 && !strcmp(av[7], "fresh")) return cmd_dns_fresh(count, window, tmo, av[2], atoi(av[3]));
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = sa(av[2], atoi(av[3]));
	if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { printf("ERR connect %d\n", errno); return 1; }
	fcntl(fd, F_SETFL, O_NONBLOCK);
	int rcv = 1 << 20; setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
	double *sent_at = calloc(65536, sizeof(double));  // by DNS id; 0 = not outstanding
	srand(getpid() ^ (unsigned)time(NULL));
	unsigned run = rand() & 0xffffff;
	int sent = 0, answered = 0, timeouts = 0, outst = 0, errs = 0; uint16_t nextid = rand();
	double t0 = now(), lastsweep = t0; long long lat_us = 0;
	while (answered + timeouts < count) {
		while (outst < window && sent < count) {
			unsigned char q[300]; char name[96];
			uint16_t id = nextid++;
			if (sent_at[id] != 0) break;
			snprintf(name, sizeof name, "q%d-%06x.bench.test", sent, run);
			q[0] = id >> 8; q[1] = id; q[2] = 1; q[3] = 0; q[4] = 0; q[5] = 1; memset(q + 6, 0, 6);
			int n = 12 + qname(q + 12, name);
			q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
			if (send(fd, q, n, 0) != n) { if (errno == EAGAIN || errno == ENOBUFS) break; errs++; last_err = errno; timeouts++; sent++; continue; }
			sent_at[id] = now(); sent++; outst++;
		}
		struct pollfd pf = {fd, POLLIN, 0};
		poll(&pf, 1, 20);
		unsigned char r[1500];
		for (;;) {
			ssize_t n = recv(fd, r, sizeof r, 0);
			if (n < 12) break;
			uint16_t id = (r[0] << 8) | r[1];
			if (sent_at[id] != 0) { lat_us += (long long)((now() - sent_at[id]) * 1e6); sent_at[id] = 0; answered++; outst--; }
		}
		double t = now();
		if (t - lastsweep > 0.05) {
			lastsweep = t;
			for (int i = 0; i < 65536; i++)
				if (sent_at[i] != 0 && t - sent_at[i] > tmo / 1000.0) { sent_at[i] = 0; timeouts++; outst--; }
		}
	}
	double el = now() - t0;
	printf("SENT=%d ANSWERED=%d TIMEOUTS=%d ERRS=%d SECS=%.3f QPS=%.0f AVG_MS=%.2f ERRNO=%d\n", sent, answered, timeouts, errs, el,
	       answered / el, answered ? lat_us / 1000.0 / answered : 0, last_err);
	return 0;
}

static int cmd_calib(int ac, char **av) {
	double ms = ac > 2 ? atof(av[2]) : 1000;
	volatile uint64_t x = 88172645463325252ULL; long long it = 0;
	double end = now() + ms / 1000.0;
	while (now() < end) {
		for (int i = 0; i < 10000; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; }
		it++;
	}
	printf("ITERS=%lld\n", it);
	return 0;
}

int main(int ac, char **av) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (ac > 3 && !strcmp(av[1], "-u")) {
		uid_t u = atoi(av[2]); gid_t g[2] = {u, 3003};
		if (setgroups(2, g) || setresgid(u, u, u) || setresuid(u, u, u)) { printf("ERR setuid %d\n", errno); return 1; }
		av += 2; ac -= 2;
	}
	if (ac < 2) return 2;
	if (!strcmp(av[1], "tcp")) return cmd_tcp(ac, av);
	if (!strcmp(av[1], "dns")) return cmd_dns(ac, av);
	if (!strcmp(av[1], "calib")) return cmd_calib(ac, av);
	return 2;
}

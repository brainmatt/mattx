/*
 * recvflagstest.c - MattX P6 0049: the flags of recv / send / accept4 of a migrated process
 *
 * 0049 was a bug where the 4th argument (the FLAGS) of recvfrom / sendto / accept4 reached the home node as garbage
 * (r10 instead of rcx in the kprobes on the internal __sys_* functions): colibri's recv(MSG_WAITALL) failed with EINVAL.
 * "no EINVAL" is not enough, so every case here checks that the flag has its real EFFECT (peek does not consume, DONTWAIT
 * does not block, WAITALL waits for all bytes, NOSIGNAL means no SIGPIPE, SOCK_NONBLOCK of accept4 sticks, ...).
 * It is a regression test: run it before the migration (baseline), after the migration, and after the recall.
 *
 * Build:   gcc -O2 -Wall -o recvflagstest recvflagstest.c
 *
 * 1) the server (this is the process you migrate; it listens on TCP and UDP of the same port):
 *      ./recvflagstest -s [-p PORT] [-n SETS]       prints its PID, then waits for clients (SETS = 0: until SIGINT)
 * 2) the client (from any node, it drives ONE set of cases against the server):
 *      ./recvflagstest -c SERVER_HOST [-p PORT]
 *    Start with the server at home -> set 1 must pass. Migrate the PID, run the client again -> set 2, recall, set 3.
 *
 * Cases (the server judges, the client sends the data and the pacing):
 *   0 recv(MSG_WAITALL) of 8 bytes that arrive 4+4 with a gap      -> 8 bytes
 *   1 recv(0) on the same split                                    -> 1..8 bytes, not an error
 *   2 recv(MSG_PEEK), then recv(0)                                 -> the same 8 bytes twice (peek does not consume)
 *   3 recv(MSG_DONTWAIT) without data, then recv(MSG_WAITALL)      -> EAGAIN at once, then 8 bytes
 *   4 recv(MSG_PEEK|MSG_WAITALL) on a split, then recv(0)          -> the same 8 bytes twice
 *   5 send(MSG_NOSIGNAL) to a peer that went away                  -> EPIPE (or ECONNRESET), NO SIGPIPE
 *   6 accept4(SOCK_NONBLOCK|SOCK_CLOEXEC), recv without data       -> EAGAIN at once (the new fd is non-blocking)
 *   7 UDP recvfrom(DONTWAIT / PEEK / 0) with src address, sendto(MSG_NOSIGNAL) back (5th/6th argument: r8/r9)
 *   8 recvmsg(MSG_PEEK), recvmsg(0), sendmsg(MSG_NOSIGNAL)
 * Exit status 1 if a case failed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#define TOKEN "COLIEX01"
#define NCASES 9

static const char *case_name[NCASES] = {
	"recv MSG_WAITALL", "recv 0 (split)", "recv MSG_PEEK", "recv MSG_DONTWAIT", "recv PEEK|WAITALL",
	"send MSG_NOSIGNAL", "accept4 SOCK_NONBLOCK", "UDP recvfrom/sendto", "recvmsg/sendmsg",
};

static volatile sig_atomic_t stop, sigpipes, cur_case = -1;

static void on_int(int s) { (void)s; stop = 1; }
static void on_pipe(int s) { (void)s; sigpipes++; }
static void on_alarm(int s)
{
	static const char m[] = "recvflagstest: TIMEOUT, a call hangs (see the case number below)\n";
	(void)s;
	if (write(2, m, sizeof(m) - 1) < 0) { }
	_exit(2);
}

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void msleep(int ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
	nanosleep(&ts, NULL);
}

/* ---- the verdict of one server case ---- */
static int ok;
static char detail[2048];

static void expect(int cond, const char *fmt, ...)
{
	size_t n = strlen(detail);
	va_list ap;

	if (!cond)
		ok = 0;
	if (n + 8 >= sizeof(detail))
		return;
	n += snprintf(detail + n, sizeof(detail) - n, "      [%s] ", cond ? "ok " : "BAD");
	va_start(ap, fmt);
	vsnprintf(detail + n, sizeof(detail) - n, fmt, ap);
	va_end(ap);
	strncat(detail, "\n", sizeof(detail) - strlen(detail) - 1);
}

static void warn(const char *fmt, ...)
{
	size_t n = strlen(detail);
	va_list ap;

	if (n + 8 >= sizeof(detail))
		return;
	n += snprintf(detail + n, sizeof(detail) - n, "      [WARN] ");
	va_start(ap, fmt);
	vsnprintf(detail + n, sizeof(detail) - n, fmt, ap);
	va_end(ap);
	strncat(detail, "\n", sizeof(detail) - strlen(detail) - 1);
}

static int is_token(const char *b, ssize_t n) { return n >= 1 && n <= 8 && !memcmp(b, TOKEN, n); }

/* ---- server: one case ---- */
static void srv_case(int n, int ls, int us)
{
	char b1[64] = { 0 }, b2[64] = { 0 };
	ssize_t r, r2, s;
	int e, e2, c = -1;
	double t, d;

	ok = 1;
	detail[0] = 0;
	cur_case = n;
	alarm(60);

	if (n == 7) {
		struct sockaddr_in s1, s2;
		socklen_t l1 = sizeof(s1), l2 = sizeof(s2);

		memset(&s1, 0, sizeof(s1));
		memset(&s2, 0, sizeof(s2));
		r = recvfrom(us, b1, 8, MSG_DONTWAIT, NULL, NULL);
		e = errno;
		expect(r == -1 && e == EAGAIN, "recvfrom(MSG_DONTWAIT) without a datagram = %zd errno %d (%s), want -1 EAGAIN", r, e, strerror(e));
		r = recvfrom(us, b1, 8, MSG_PEEK, (struct sockaddr *)&s1, &l1);
		e = errno;
		r2 = recvfrom(us, b2, 8, 0, (struct sockaddr *)&s2, &l2);
		e2 = errno;
		expect(r == 8 && is_token(b1, r), "recvfrom(MSG_PEEK) = %zd '%.8s' (errno %d), want 8 '" TOKEN "'", r, b1, r < 0 ? e : 0);
		expect(r2 == 8 && is_token(b2, r2), "recvfrom(0) after the peek = %zd '%.8s' (errno %d), want the same 8 bytes", r2, b2, r2 < 0 ? e2 : 0);
		expect(l1 == sizeof(s1) && s1.sin_family == AF_INET && s1.sin_port != 0 && s1.sin_port == s2.sin_port,
		       "source address: len %u/%u family %d/%d port %u/%u (peek/read must agree)", l1, l2, s1.sin_family, s2.sin_family,
		       ntohs(s1.sin_port), ntohs(s2.sin_port));
		s = sendto(us, TOKEN, 8, MSG_NOSIGNAL, (struct sockaddr *)&s2, l2);
		e = errno;
		expect(s == 8, "sendto(MSG_NOSIGNAL, addr) = %zd errno %d (%s), want 8", s, s < 0 ? e : 0, s < 0 ? strerror(e) : "ok");
		return;
	}

	if (n == 6)
		c = accept4(ls, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
	else
		c = accept(ls, NULL, NULL);
	if (c < 0) {
		if (errno != EINTR)
			expect(0, "accept%s() = -1 errno %d (%s)", n == 6 ? "4" : "", errno, strerror(errno));
		else
			stop = 1;
		return;
	}

	switch (n) {
	case 0:
		r = recv(c, b1, 8, MSG_WAITALL);
		e = errno;
		expect(r == 8 && is_token(b1, r), "recv(MSG_WAITALL) = %zd '%.8s' (errno %d %s), want 8 '" TOKEN "' (the data came 4+4)", r, b1, r < 0 ? e : 0, r < 0 ? strerror(e) : "ok");
		break;
	case 1:
		r = recv(c, b1, 8, 0);
		e = errno;
		expect(r >= 1 && r <= 8 && is_token(b1, r), "recv(0) = %zd '%.*s' (errno %d %s), want 1..8 bytes of the token (4 = like bare metal)",
		       r, r > 0 ? (int)r : 0, b1, r < 0 ? e : 0, r < 0 ? strerror(e) : "ok");
		for (s = r > 0 ? r : 8; s < 8 && (r2 = recv(c, b1 + s, 8 - s, 0)) > 0; )
			s += r2;                        /* take the rest, the connection stays clean */
		break;
	case 2:
		msleep(150);
		r = recv(c, b1, 8, MSG_PEEK);
		e = errno;
		r2 = recv(c, b2, 8, 0);
		e2 = errno;
		expect(r == 8 && is_token(b1, r), "recv(MSG_PEEK) = %zd '%.8s' (errno %d), want 8 '" TOKEN "'", r, b1, r < 0 ? e : 0);
		expect(r2 == 8 && is_token(b2, r2), "recv(0) after the peek = %zd '%.8s' (errno %d), want the SAME 8 bytes (peek must not consume)", r2, b2, r2 < 0 ? e2 : 0);
		break;
	case 3:
		t = now();
		r = recv(c, b1, 8, MSG_DONTWAIT);
		e = errno;
		d = now() - t;
		expect(r == -1 && e == EAGAIN && d < 0.3, "recv(MSG_DONTWAIT) without data = %zd errno %d (%s) after %.3f s, want -1 EAGAIN at once", r, e, strerror(e), d);
		r = recv(c, b2, 8, MSG_WAITALL);
		e = errno;
		expect(r == 8 && is_token(b2, r), "recv(MSG_WAITALL) afterwards = %zd '%.8s' (errno %d), want 8 '" TOKEN "'", r, b2, r < 0 ? e : 0);
		break;
	case 4:
		r = recv(c, b1, 8, MSG_PEEK | MSG_WAITALL);
		e = errno;
		r2 = recv(c, b2, 8, 0);
		e2 = errno;
		expect(r == 8 && is_token(b1, r), "recv(MSG_PEEK|MSG_WAITALL) = %zd '%.8s' (errno %d), want 8 '" TOKEN "'", r, b1, r < 0 ? e : 0);
		expect(r2 == 8 && is_token(b2, r2), "recv(0) afterwards = %zd '%.8s' (errno %d), want the same 8 bytes", r2, b2, r2 < 0 ? e2 : 0);
		break;
	case 5:
		sigpipes = 0;
		r = recv(c, b1, 8, MSG_WAITALL);
		expect(r == 8, "recv(MSG_WAITALL) = %zd, want 8 (the client sends the token and goes away)", r);
		msleep(400);
		s = send(c, TOKEN, 8, MSG_NOSIGNAL);
		e = errno;
		msleep(300);
		r2 = send(c, TOKEN, 8, MSG_NOSIGNAL);
		e2 = errno;
		expect((r2 == -1 && (e2 == EPIPE || e2 == ECONNRESET)) || (s == -1 && (e == EPIPE || e == ECONNRESET)),
		       "send(MSG_NOSIGNAL) to the closed peer: first %zd (errno %d), second %zd (errno %d %s), want EPIPE/ECONNRESET", s, s < 0 ? e : 0, r2,
		       r2 < 0 ? e2 : 0, r2 < 0 ? strerror(e2) : "ok");
		expect(sigpipes == 0, "SIGPIPE count = %d, want 0 (MSG_NOSIGNAL)", (int)sigpipes);
		close(c);                               /* the client is gone: no verdict byte */
		return;
	case 6: {
		int fd_flags = fcntl(c, F_GETFD), fl_flags = fcntl(c, F_GETFL);
		struct pollfd p = { .fd = c, .events = POLLIN };

		if (fd_flags < 0 || !(fd_flags & FD_CLOEXEC))
			warn("F_GETFD of the accepted fd = 0x%x: SOCK_CLOEXEC is not visible (just reported, not a failure)", fd_flags);
		if (fl_flags < 0 || !(fl_flags & O_NONBLOCK))
			warn("F_GETFL of the accepted fd = 0x%x: O_NONBLOCK is not visible (the recv below decides)", fl_flags);
		t = now();
		r = recv(c, b1, 8, 0);
		e = errno;
		d = now() - t;
		expect(r == -1 && e == EAGAIN && d < 0.3, "recv() on the accept4(SOCK_NONBLOCK) fd without data = %zd errno %d (%s) after %.3f s, want -1 EAGAIN at once",
		       r, e, strerror(e), d);
		r = poll(&p, 1, 5000);
		expect(r == 1 && (p.revents & POLLIN), "poll(POLLIN) = %zd revents 0x%x, want 1 / POLLIN", r, p.revents);
		r = recv(c, b2, 8, 0);
		e = errno;
		expect(r == 8 && is_token(b2, r), "recv() after the poll = %zd '%.8s' (errno %d), want 8 '" TOKEN "'", r, b2, r < 0 ? e : 0);
		break;
	}
	case 8: {
		struct iovec i1 = { b1, 8 }, i2 = { b2, 8 }, i3 = { (void *)TOKEN, 8 };
		struct msghdr m1 = { .msg_iov = &i1, .msg_iovlen = 1 }, m2 = { .msg_iov = &i2, .msg_iovlen = 1 };
		struct msghdr m3 = { .msg_iov = &i3, .msg_iovlen = 1 };

		msleep(150);
		r = recvmsg(c, &m1, MSG_PEEK);
		e = errno;
		r2 = recvmsg(c, &m2, 0);
		e2 = errno;
		expect(r == 8 && is_token(b1, r), "recvmsg(MSG_PEEK) = %zd '%.8s' (errno %d), want 8 '" TOKEN "'", r, b1, r < 0 ? e : 0);
		expect(r2 == 8 && is_token(b2, r2), "recvmsg(0) after the peek = %zd '%.8s' (errno %d), want the same 8 bytes", r2, b2, r2 < 0 ? e2 : 0);
		s = sendmsg(c, &m3, MSG_NOSIGNAL);
		e = errno;
		expect(s == 8, "sendmsg(MSG_NOSIGNAL) = %zd errno %d (%s), want 8", s, s < 0 ? e : 0, s < 0 ? strerror(e) : "ok");
		break;
	}
	}
	if (send(c, ok ? "P" : "F", 1, MSG_NOSIGNAL) < 0) { }   /* the verdict for the client, and its sync point */
	close(c);
}

static int run_server(int port, int nsets)
{
	int one = 1, ls = socket(AF_INET, SOCK_STREAM, 0), us = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
	int failed_sets = 0;

	if (ls < 0 || us < 0) { perror("socket"); return 1; }
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(us, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(ls, (struct sockaddr *)&a, sizeof(a)) || listen(ls, 8) || bind(us, (struct sockaddr *)&a, sizeof(a))) {
		perror("bind/listen");
		return 1;
	}
	printf("recvflagstest server pid %d  port %d (tcp fd %d, udp fd %d)  -- run the client: recvflagstest -c <this host> -p %d ; migrate me between the sets\n",
	       getpid(), port, ls, us, port);
	fflush(stdout);

	for (int set = 1; !stop && (nsets == 0 || set <= nsets); set++) {
		int pass = 0, ran = 0;

		printf("set %d: waiting for a client\n", set);
		fflush(stdout);
		for (int n = 0; n < NCASES && !stop; n++) {
			srv_case(n, ls, us);
			if (stop)
				break;
			ran++;
			pass += ok;
			printf("  case %d %-22s %s\n%s", n, case_name[n], ok ? "PASS" : "FAIL", detail);
			fflush(stdout);
		}
		alarm(0);
		printf("set %d: %s (%d/%d cases)\n", set, ran == NCASES && pass == NCASES ? "PASS" : "FAIL", pass, ran);
		fflush(stdout);
		if (ran != NCASES || pass != NCASES)
			failed_sets++;
	}
	printf("recvflagstest server done: %s\n", failed_sets ? "FAILED" : "all ok");
	return failed_sets ? 1 : 0;
}

/* ---- client ---- */
static int cl_connect(const char *host, int port, int type)
{
	struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = type }, *res;
	char ps[16];
	int fd, one = 1;
	struct timeval tv = { 15, 0 };

	snprintf(ps, sizeof(ps), "%d", port);
	if (getaddrinfo(host, ps, &hints, &res)) { fprintf(stderr, "cannot resolve %s\n", host); return -1; }
	fd = socket(AF_INET, type, 0);
	if (fd < 0) { perror("socket"); freeaddrinfo(res); return -1; }
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (type == SOCK_STREAM) {
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		if (connect(fd, res->ai_addr, res->ai_addrlen)) { perror("connect"); close(fd); freeaddrinfo(res); return -1; }
	} else if (connect(fd, res->ai_addr, res->ai_addrlen)) { perror("connect(udp)"); close(fd); freeaddrinfo(res); return -1; }
	freeaddrinfo(res);
	return fd;
}

static int read_all(int fd, char *b, size_t n)
{
	size_t got = 0;

	while (got < n) {
		ssize_t r = read(fd, b + got, n - got);
		if (r <= 0)
			return -1;
		got += r;
	}
	return 0;
}

static int run_client(const char *host, int port)
{
	int failed = 0;

	for (int n = 0; n < NCASES; n++) {
		char v = '?', reply[8] = { 0 };
		int c, bad = 0;

		printf("  case %d %-22s ", n, case_name[n]);
		fflush(stdout);
		if (n == 7) {
			c = cl_connect(host, port, SOCK_DGRAM);
			if (c < 0) return 1;
			msleep(600);
			if (send(c, TOKEN, 8, 0) != 8 || read_all(c, reply, 8) || memcmp(reply, TOKEN, 8))
				bad = 1;
			close(c);
			printf("%s (the reply datagram %s; the server prints its verdict)\n", bad ? "FAIL" : "sent", bad ? "is missing or wrong" : "came back");
			failed += bad;
			msleep(200);
			continue;
		}
		c = cl_connect(host, port, SOCK_STREAM);
		if (c < 0) return 1;
		switch (n) {
		case 0: case 1: case 4:
			send(c, TOKEN, 4, 0);
			msleep(300);
			send(c, TOKEN + 4, 4, 0);
			break;
		case 2: case 8:
			send(c, TOKEN, 8, 0);
			break;
		case 3:
			msleep(500);
			send(c, TOKEN, 8, 0);
			break;
		case 5:
			send(c, TOKEN, 8, 0);
			msleep(100);
			close(c);
			msleep(1100);                    /* the server sends into the closed connection, no verdict comes back */
			printf("sent (the server prints its verdict)\n");
			continue;
		case 6:
			msleep(400);
			send(c, TOKEN, 8, 0);
			break;
		}
		if (n == 8 && (read_all(c, reply, 8) || memcmp(reply, TOKEN, 8)))
			bad = 1;
		if (read_all(c, &v, 1))
			v = '?';
		close(c);
		printf("%s%s\n", v == 'P' && !bad ? "PASS" : "FAIL", n == 8 && bad ? " (the sendmsg reply is missing or wrong)" : "");
		failed += !(v == 'P' && !bad);
		msleep(100);
	}
	printf("client: %s\n", failed ? "FAILED (details on the server side)" : "all cases sent, verdicts PASS (case 5 and 7: see the server)");
	return failed ? 1 : 0;
}

int main(int argc, char **argv)
{
	const char *host = NULL;
	int server = 0, port = 9199, nsets = 0, o;
	struct sigaction sa;

	while ((o = getopt(argc, argv, "sc:p:n:h")) != -1) {
		switch (o) {
		case 's': server = 1; break;
		case 'c': host = optarg; break;
		case 'p': port = atoi(optarg); break;
		case 'n': nsets = atoi(optarg); break;
		default:
			fprintf(stderr, "usage: %s -s [-p PORT] [-n SETS]   (server: the process to migrate)\n       %s -c HOST [-p PORT]      (client: one set of cases)\n",
				argv[0], argv[0]);
			return 1;
		}
	}
	if (server == !!host) {
		fprintf(stderr, "exactly one of -s or -c HOST is needed (-h for usage)\n");
		return 1;
	}
	memset(&sa, 0, sizeof(sa));              /* no SA_RESTART: SIGINT must interrupt accept() */
	sa.sa_handler = on_int;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sa.sa_handler = on_pipe;
	sigaction(SIGPIPE, &sa, NULL);
	sa.sa_handler = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	if (server)
		return run_server(port, nsets);
	printf("recvflagstest client -> %s:%d\n", host, port);
	return run_client(host, port);
}

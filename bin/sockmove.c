/*
 * sockmove.c - does a socketpair created on the target come home at the recall? (0090)
 *
 *     ./sockmove [countdown seconds, default 30]     migrate it at the first countdown, recall it at the second
 *
 * A stock kernel passes every step. A migrated run of 0089 loses every socketpair born away (steps 2-16).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>

#define BIG (150 * 1024)

static int fails;
static char big_out[BIG], big_in[BIG];

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", step);
    fflush(stdout);
    fails += !ok;
}

static void pair(int type, int *sv)
{
    if (socketpair(AF_UNIX, type, 0, sv))
        die("socketpair");
}

static int put(int fd, const char *s) { return send(fd, s, strlen(s), MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)strlen(s); }

/* bytes received: 0 is end of file, -1 nothing within 1 s or the fd is no good; never blocks for long */
static ssize_t get(int fd, void *buf, size_t len)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };

    if (poll(&p, 1, 1000) != 1)
        return -1;
    return recv(fd, buf, len, MSG_DONTWAIT);
}

/* exactly this text is what arrives next */
static int got(int fd, const char *s)
{
    char buf[128] = "";
    size_t len = strlen(s);

    return get(fd, buf, len) == (ssize_t)len && !memcmp(buf, s, len);
}

static int at_eof(int fd) { char c; return get(fd, &c, 1) == 0; }

static int empty(int fd)
{
    char c;

    errno = 0;                          /* a lost fd has nothing to read either: it must say EAGAIN, not EBADF */
    return recv(fd, &c, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN;
}

static int epipe(int fd)
{
    errno = 0;
    return send(fd, "x", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == -1 && errno == EPIPE;
}

static int reports(int ep, int fd)
{
    struct epoll_event ev[4];
    int n = epoll_wait(ep, ev, 4, 2000);

    return n == 1 && ev[0].data.fd == fd;
}

static void watch(int ep, int fd)
{
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };

    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0)
        die("epoll_ctl");
}

static int blocking_fd;

static void *sleeper(void *arg)
{
    static char buf[16];

    (void)arg;
    if (recv(blocking_fd, buf, sizeof(buf), 0) != 4)    /* blocked here while the recall happens */
        return NULL;
    return buf;
}

static void countdown_sleep(const char *what, int s)
{
    printf("sockmove: %s (%d s)\n", what, s);
    fflush(stdout);
    for (; s > 0; s--)
        sleep(1);
}

/* two datagrams stay two datagrams */
static int boundaries(int *sv)
{
    char buf[32];

    return put(sv[0], "one") && put(sv[0], "second") &&
           get(sv[1], buf, sizeof(buf)) == 3 && get(sv[1], buf, sizeof(buf)) == 6;
}

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    int old[2], a[2], b[2], c[2], d[2], f[2], h[2], dg[2], sq[2];
    int old_ep, ep, dupfd, val, sndbuf = 0, i, ok;
    socklen_t len = sizeof(sndbuf);
    struct timeval tv = { .tv_sec = 5 };
    pthread_t thread;
    struct timespec until;
    void *res = NULL;
    size_t n;

    signal(SIGPIPE, SIG_IGN);
    old_ep = epoll_create1(0);
    if (old_ep < 0)
        die("setup");
    pair(SOCK_STREAM, old);

    printf("sockmove: PID %d\n", getpid());
    countdown_sleep("MIGRATE ME NOW", countdown);

    /* away: everything here is born on that node */
    pair(SOCK_STREAM, a);
    pair(SOCK_STREAM, b);
    pair(SOCK_STREAM, c);
    pair(SOCK_STREAM, d);
    pair(SOCK_STREAM, f);
    pair(SOCK_STREAM, h);
    pair(SOCK_DGRAM, dg);
    pair(SOCK_SEQPACKET, sq);

    /* queued data, both directions, and one message already half read */
    if (!put(a[0], "0123456789") || !put(a[0], "hello from zero") || !put(a[1], "reply") || !got(a[1], "0123"))
        die("queue a");

    val = 200000;
    for (i = 0; i < BIG; i++)
        big_out[i] = (char)(i * 13 + i / 4096);
    if (setsockopt(b[0], SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) ||
        getsockopt(b[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, &len))
        die("SO_SNDBUF");
    for (n = 0; n < BIG; n += 15 * 1024)
        if (send(b[0], big_out + n, 15 * 1024, MSG_DONTWAIT) != 15 * 1024)
            die("queue b");

    if (!put(c[0], "last words") || close(c[0]))
        die("queue c");
    if (!put(d[0], "bye") || shutdown(d[0], SHUT_WR))
        die("queue d");

    if (fcntl(f[0], F_SETFL, O_NONBLOCK) || fcntl(f[0], F_SETFD, FD_CLOEXEC) ||
        setsockopt(f[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)))
        die("flags");
    dupfd = dup(f[1]);
    if (dupfd < 0 || dup2(f[1], 310) != 310)
        die("dup");

    ep = epoll_create1(0);
    if (ep < 0)
        die("epoll_create1");
    watch(ep, h[0]);
    watch(old_ep, f[1]);                /* an instance from before the migration */

    blocking_fd = h[1];
    if (pthread_create(&thread, NULL, sleeper, NULL))
        die("pthread_create");

    verdict("1 away: socketpairs and epoll work",
            put(h[1], "ping") && reports(ep, h[0]) && got(h[0], "ping") && put(old[0], "x") && got(old[1], "x"));

    countdown_sleep("RECALL ME NOW", countdown);

    verdict("2 the half read message goes on where it was", got(a[1], "456789"));
    verdict("3 queued data in both directions", got(a[1], "hello from zero") && got(a[0], "reply"));
    verdict("4 and the pair still talks", put(a[0], "more") && got(a[1], "more") && put(a[1], "back") && got(a[0], "back"));

    for (n = 0; n < BIG; n += (size_t)i) {
        i = (int)get(b[1], big_in + n, BIG - n);
        if (i <= 0)
            break;
    }
    val = 0;
    len = sizeof(val);
    getsockopt(b[0], SOL_SOCKET, SO_SNDBUF, &val, &len);
    verdict("5 150 KB queued arrive complete, SO_SNDBUF is kept",
            n == BIG && !memcmp(big_in, big_out, BIG) && val == sndbuf);

    verdict("6 peer closed: the data, end of file, EPIPE", got(c[1], "last words") && at_eof(c[1]) && epipe(c[1]));
    verdict("7 shutdown(SHUT_WR): data, end of file, the other way works",
            got(d[1], "bye") && at_eof(d[1]) && epipe(d[0]) && put(d[1], "still") && got(d[0], "still"));

    memset(&tv, 0, sizeof(tv));
    len = sizeof(tv);
    ok = !getsockopt(f[1], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) && tv.tv_sec == 5;
    verdict("8 O_NONBLOCK, close-on-exec, SO_RCVTIMEO",
            ok && (fcntl(f[0], F_GETFL) & O_NONBLOCK) && fcntl(f[1], F_GETFL) >= 0 && !(fcntl(f[1], F_GETFL) & O_NONBLOCK) &&
            fcntl(f[0], F_GETFD) == FD_CLOEXEC && fcntl(f[1], F_GETFD) == 0);
    verdict("9 dup and fd 310 are the same socket",
            put(f[0], "abc") && got(f[1], "a") && got(dupfd, "b") && got(310, "c"));
    verdict("10 an empty socket came back empty", empty(f[0]));
    ok = put(h[1], "pong") && reports(ep, h[0]) && got(h[0], "pong");
    verdict("11 the epoll instance born away still watches", ok);
    verdict("12 and so does the older instance", put(f[0], "z") && reports(old_ep, f[1]) && got(f[1], "z"));
    verdict("13 datagram pair keeps message boundaries", boundaries(dg));
    verdict("14 so does a seqpacket pair", boundaries(sq));
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 3;
    ok = put(h[0], "wake") && !pthread_timedjoin_np(thread, &res, &until);      /* the blocked thread reads h[1] */
    verdict("15 a thread blocked in recv() over the recall is woken", ok && res && !memcmp(res, "wake", 4));
    ok = !close(a[0]) && at_eof(a[1]);
    verdict("16 closing one end gives the other end of file", ok);
    verdict("17 the socketpair from before the migration",
            put(old[0], "old") && got(old[1], "old") && put(old[1], "new") && got(old[0], "new"));

    printf("sockmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

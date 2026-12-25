/*
 * namemove.c - do getsockname() and getpeername() of a migrated process behave like the kernel's? (0098, 0099)
 *
 *     ./namemove [countdown seconds, default 30]     start on the home node, migrate it at the first countdown, recall it
 *                                                    at the second one
 *
 * The expected answers are taken before the migration. A passed buffer is filled with a guard pattern first: not one
 * byte beyond *addrlen may change. "running: ..." without a verdict means that the call never came back.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>

#define GUARD 0xAA
#define THREADS 8

struct name { struct sockaddr_storage a; socklen_t len; };
struct sock { const char *what; int fd; struct name ref[2]; int has[2]; };    /* [0] sockname, [1] peername */

static const long nr[2] = { SYS_getsockname, SYS_getpeername };
static const char *const call_name[2] = { "getsockname", "getpeername" };
static struct sock socks[8];
static int nsocks, fails, stepno;
static int lst_fd, file_fd;
static char dir[] = "/tmp/namemove-XXXXXX";

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(int which, const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s: %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, call_name[which], step,
           !ok && detail[0] ? "  (" : "", ok ? "" : detail, !ok && detail[0] ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

static double now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* 0 or -errno; the raw system call */
static int name_call(int which, int fd, void *addr, socklen_t *len)
{
    return syscall(nr[which], fd, addr, len) ? -errno : 0;
}

/* the answer for one socket is the recorded one: 1, else 0 and why */
static int same(int which, const struct sock *s, char *why, size_t size)
{
    struct name n;
    int err;

    memset(&n.a, GUARD, sizeof(n.a));
    n.len = sizeof(n.a);
    err = name_call(which, s->fd, &n.a, &n.len);
    if (err)
        snprintf(why, size, "%s: %s", s->what, strerror(-err));
    else if (n.len != s->ref[which].len)
        snprintf(why, size, "%s: length %u, expected %u", s->what, n.len, s->ref[which].len);
    else if (memcmp(&n.a, &s->ref[which].a, n.len))
        snprintf(why, size, "%s: another address", s->what);
    else
        return 1;
    return 0;
}

static void add_sock(const char *what, int fd)
{
    struct sock *s = &socks[nsocks++];
    int w;

    s->what = what;
    s->fd = fd;
    for (w = 0; w < 2; w++) {
        memset(&s->ref[w].a, GUARD, sizeof(s->ref[w].a));
        s->ref[w].len = sizeof(s->ref[w].a);
        s->has[w] = !name_call(w, fd, &s->ref[w].a, &s->ref[w].len);
    }
}

static void setup(void)
{
    struct sockaddr_in in = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 in6 = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    socklen_t len = sizeof(in);
    int c, a, fd, c6, a6;

    if (!mkdtemp(dir))
        die("mkdtemp");

    lst_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (lst_fd < 0 || bind(lst_fd, (void *)&in, sizeof(in)) || listen(lst_fd, 4) || getsockname(lst_fd, (void *)&in, &len))
        die("TCP listener");
    c = socket(AF_INET, SOCK_STREAM, 0);
    if (c < 0 || connect(c, (void *)&in, sizeof(in)) || (a = accept(lst_fd, NULL, NULL)) < 0)
        die("TCP connect");
    add_sock("TCP client", c);
    add_sock("TCP accepted", a);

    fd = socket(AF_INET6, SOCK_STREAM, 0);
    len = sizeof(in6);
    c6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0 && c6 >= 0 && !bind(fd, (void *)&in6, sizeof(in6)) && !listen(fd, 4) &&
        !getsockname(fd, (void *)&in6, &len) && !connect(c6, (void *)&in6, sizeof(in6)) && (a6 = accept(fd, NULL, NULL)) >= 0) {
        add_sock("IPv6 client", c6);
        add_sock("IPv6 accepted", a6);
    } else {
        printf("note: no IPv6 loopback here, the IPv6 sockets are left out\n");
    }

    snprintf(un.sun_path, sizeof(un.sun_path), "%s/a-rather-long-unix-socket-name-for-the-test", dir);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    c = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || c < 0 || bind(fd, (void *)&un, sizeof(un)) || listen(fd, 4) || connect(c, (void *)&un, sizeof(un)) ||
        (a = accept(fd, NULL, NULL)) < 0)
        die("UNIX sockets");
    add_sock("UNIX client", c);
    add_sock("UNIX accepted", a);

    file_fd = open("/etc/hostname", O_RDONLY);
}

/* *addrlen smaller than the address: only that much is written, the full length is reported */
static void truncated(int which, socklen_t small, const char *step)
{
    const struct sock *s = &socks[0];
    unsigned char buf[128];
    socklen_t len = small;
    char why[96] = "";
    size_t i;
    int err;

    memset(buf, GUARD, sizeof(buf));
    err = name_call(which, s->fd, buf, &len);
    if (err)
        snprintf(why, sizeof(why), "%s", strerror(-err));
    else if (len != s->ref[which].len)
        snprintf(why, sizeof(why), "length %u, expected %u", len, s->ref[which].len);
    else if (memcmp(buf, &s->ref[which].a, small))
        snprintf(why, sizeof(why), "wrong bytes in the buffer");
    else
        for (i = small; i < sizeof(buf); i++)
            if (buf[i] != GUARD) {
                snprintf(why, sizeof(why), "byte %zu beyond the %u byte buffer was overwritten", i, small);
                break;
            }
    verdict(which, step, !why[0], why);
}

static void expect_error(int which, const char *step, int fd, void *addr, socklen_t *len, int want)
{
    int err = name_call(which, fd, addr, len);
    char why[96];

    snprintf(why, sizeof(why), "%s", err ? strerror(-err) : "it succeeded");
    verdict(which, step, err == -want, why);
}

struct worker { pthread_t t; int which, index; volatile int *stop; int rounds; long calls, bad; char why[96]; };

static void *hammer(void *arg)
{
    struct worker *w = arg;
    int i, k = w->index;

    for (i = 0; w->stop ? !*w->stop : i < w->rounds; i++) {
        /* every thread walks the sockets from another start, so neighbours ask about different ones */
        const struct sock *s = &socks[(k + i) % nsocks];
        char why[96];

        if (!s->has[w->which])
            continue;
        w->calls++;
        if (!same(w->which, s, why, sizeof(why))) {
            if (!w->bad++)
                snprintf(w->why, sizeof(w->why), "%s", why);
        }
    }
    return NULL;
}

static void run_threads(struct worker *w, int n, int which, int rounds, volatile int *stop)
{
    int i;

    for (i = 0; i < n; i++) {
        memset(&w[i], 0, sizeof(w[i]));
        w[i].which = which >= 0 ? which : i % 2;
        w[i].index = i;
        w[i].rounds = rounds;
        w[i].stop = stop;
        if (pthread_create(&w[i].t, NULL, hammer, &w[i]))
            die("thread");
    }
}

static void checks(int which)
{
    struct sockaddr_storage addr;
    struct worker w[THREADS];
    socklen_t len;
    char why[96] = "", d[128];
    int i, n, ok = 1;
    long bad = 0, calls = 0;
    double t0, ms;

    for (i = 0; i < nsocks && ok; i++)
        if (socks[i].has[which])
            ok = same(which, &socks[i], why, sizeof(why));
    verdict(which, "the addresses of TCP, IPv6 and UNIX sockets", ok, why);

    truncated(which, 4, "a 4 byte buffer");
    truncated(which, 0, "a buffer of length 0");

    len = (socklen_t)-1;
    expect_error(which, "a negative length is EINVAL", socks[0].fd, &addr, &len, EINVAL);
    len = sizeof(addr);
    expect_error(which, "a bad address pointer is EFAULT", socks[0].fd, (void *)8, &len, EFAULT);
    expect_error(which, "a bad length pointer is EFAULT", socks[0].fd, &addr, (socklen_t *)8, EFAULT);
    len = sizeof(addr);
    if (which == 1)
        expect_error(which, "a listening socket is ENOTCONN", lst_fd, &addr, &len, ENOTCONN);
    expect_error(which, "a file is ENOTSOCK", file_fd, &addr, &len, ENOTSOCK);

    printf("running: %s from one other thread\n", call_name[which]);
    fflush(stdout);
    run_threads(w, 1, which, 2 * nsocks, NULL);
    pthread_join(w[0].t, NULL);
    verdict(which, "calls of a thread that is not the leader", !w[0].bad, w[0].why);

    printf("running: %s, speed\n", call_name[which]);
    fflush(stdout);
    t0 = now();
    for (i = 0, n = 0; i < 50 && now() - t0 < 20; i++, n++)
        same(which, &socks[0], why, sizeof(why));
    ms = (now() - t0) * 1000 / (n ? n : 1);
    snprintf(d, sizeof(d), "%.1f ms per call", ms);
    printf("      (%s)\n", d);
    verdict(which, "a call takes less than 20 ms", ms < 20, d);

    printf("running: %s from %d threads at once\n", call_name[which], THREADS);
    fflush(stdout);
    run_threads(w, THREADS, which, 25, NULL);
    for (i = 0; i < THREADS; i++) {
        pthread_join(w[i].t, NULL);
        calls += w[i].calls;
        if (w[i].bad && !bad)
            snprintf(why, sizeof(why), "%s", w[i].why);
        bad += w[i].bad;
    }
    snprintf(d, sizeof(d), "%ld of %ld wrong, first: %s", bad, calls, why);
    verdict(which, "8 threads get their own answers", !bad, d);
}

static void countdown(const char *what, int seconds)
{
    for (; seconds > 0; seconds--) {
        printf("\r%s  %2d ", what, seconds);
        fflush(stdout);
        sleep(1);
    }
    printf("\n");
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    struct worker w[4];
    volatile int stop = 0;
    int i, which;

    setup();
    printf("namemove: PID %d  (%d sockets)\n", getpid(), nsocks);
    countdown("MIGRATE ME NOW", secs);

    checks(0);
    checks(1);

    /* calls in flight while the process is recalled: none may fail or answer something else */
    run_threads(w, 4, -1, 0, &stop);
    countdown("RECALL ME NOW", secs);
    stop = 1;
    for (i = 0; i < 4; i++)
        pthread_join(w[i].t, NULL);
    for (which = 0; which < 2; which++) {
        long calls = 0, bad = 0;
        char why[96] = "", d[160];

        for (i = which; i < 4; i += 2) {
            calls += w[i].calls;
            if (w[i].bad && !bad)
                snprintf(why, sizeof(why), "%s", w[i].why);
            bad += w[i].bad;
        }
        snprintf(d, sizeof(d), "%ld of %ld wrong, first: %s", bad, calls, why);
        verdict(which, "no wrong answer while the process is recalled", calls && !bad, d);
    }

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

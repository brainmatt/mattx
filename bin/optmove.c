/*
 * optmove.c - do setsockopt() and getsockopt() of a migrated process behave like the kernel's? (0100, 0101)
 *
 *     ./optmove [countdown seconds, default 30] [--negative]
 *
 * Start on the home node, migrate it at the first countdown, recall it at the second one. Run it as an ordinary user,
 * or the rights step is left out. Guard bytes surround the passed buffers. "running: ..." without a verdict means
 * that the call never came back.
 *
 * --negative adds two impossible lengths for setsockopt(). ONLY WITH 0100: the older module overflows a kernel buffer
 * on the node the process runs on.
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
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/netlink.h>

#ifndef SO_PEERGROUPS
#define SO_PEERGROUPS 59
#endif
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

#define GUARD 0xAA
#define THREADS 8

static const char *const call_name[2] = { "setsockopt", "getsockopt" };
static int fails, stepno;
static int tcp_fd, udp_fd, rx_fd, unix_fd, nl_fd, file_fd;
static int own_fd[THREADS];                     /* one UDP socket per thread */
static struct sockaddr_in rx_addr;
/* accept everything until the process is away: the home node's stale copy of this memory keeps saying so */
static struct sock_filter filter_code[] = { { BPF_RET | BPF_K, 0, 0, 0xffffffff } };

struct answer { int err; socklen_t len; unsigned char val[64]; };
struct query { const char *what; int *fd; int level, name; socklen_t len; struct answer ref; };

static struct query queries[] = {
    { "SO_TYPE",        &tcp_fd,  SOL_SOCKET,  SO_TYPE,        4,  { 0 } },
    { "SO_REUSEADDR",   &tcp_fd,  SOL_SOCKET,  SO_REUSEADDR,   4,  { 0 } },
    { "TCP_NODELAY",    &tcp_fd,  IPPROTO_TCP, TCP_NODELAY,    4,  { 0 } },
    { "TCP_CONGESTION", &tcp_fd,  IPPROTO_TCP, TCP_CONGESTION, 16, { 0 } },
    { "IP_TTL",         &udp_fd,  IPPROTO_IP,  IP_TTL,         4,  { 0 } },
    { "SO_PEERCRED uid/gid", &unix_fd, SOL_SOCKET, SO_PEERCRED, 12, { 0 } },
    { "SO_PEERGROUPS, too small", &unix_fd, SOL_SOCKET, SO_PEERGROUPS, 0, { 0 } },
};
#define NQ ((int)(sizeof(queries) / sizeof(queries[0])))

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(int which, const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s: %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, call_name[which], step,
           !ok && detail[0] ? "  (" : "", ok ? "" : detail, !ok && detail[0] ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

static void running(const char *what)
{
    printf("running: %s\n", what);
    fflush(stdout);
}

static double now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* the raw system calls: 0 or -errno */
static int set_raw(int fd, int level, int name, const void *val, long len)
{
    return syscall(SYS_setsockopt, fd, level, name, val, len) ? -errno : 0;
}

static int get_raw(int fd, int level, int name, void *val, socklen_t *len)
{
    return syscall(SYS_getsockopt, fd, level, name, val, len) ? -errno : 0;
}

static int set_int(int fd, int level, int name, int v) { return set_raw(fd, level, name, &v, sizeof(v)); }

static int get_int(int fd, int level, int name)
{
    int v = -1;
    socklen_t len = sizeof(v);
    int err = get_raw(fd, level, name, &v, &len);

    return err ? err : v;
}

static void ask(const struct query *q, struct answer *a)
{
    memset(a->val, GUARD, sizeof(a->val));
    a->len = q->len;
    a->err = get_raw(*q->fd, q->level, q->name, a->val, &a->len);
}

static int same(const struct query *q, char *why, size_t size)
{
    struct answer a;
    size_t n = sizeof(a.val);

    ask(q, &a);
    if (q->name == SO_PEERCRED && q->level == SOL_SOCKET) {     /* the pid in it is the home node's business */
        memcpy(a.val, q->ref.val, 4);
        n = 12;
    }
    if (a.err != q->ref.err)
        snprintf(why, size, "%s: %s, expected %s", q->what, strerror(-a.err), strerror(-q->ref.err));
    else if (a.len != q->ref.len)
        snprintf(why, size, "%s: length %u, expected %u", q->what, a.len, q->ref.len);
    else if (memcmp(a.val, q->ref.val, n))
        snprintf(why, size, "%s: another value or bytes beyond it", q->what);
    else
        return 1;
    return 0;
}

static void expect(int which, const char *step, int err, int want)
{
    char why[96];

    snprintf(why, sizeof(why), "%s", err ? strerror(-err) : "it succeeded");
    verdict(which, step, err == want, why);
}

static void setup(void)
{
    struct sockaddr_in in = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_nl nl = { .nl_family = AF_NETLINK };
    socklen_t len = sizeof(in);
    int lst, pair[2], i;

    lst = socket(AF_INET, SOCK_STREAM, 0);
    tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (lst < 0 || tcp_fd < 0 || bind(lst, (void *)&in, sizeof(in)) || listen(lst, 1) ||
        getsockname(lst, (void *)&in, &len) || connect(tcp_fd, (void *)&in, sizeof(in)) || accept(lst, NULL, NULL) < 0)
        die("TCP");

    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    rx_fd = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&rx_addr, 0, sizeof(rx_addr));
    rx_addr.sin_family = AF_INET;
    rx_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    len = sizeof(rx_addr);
    if (udp_fd < 0 || rx_fd < 0 || bind(rx_fd, (void *)&rx_addr, sizeof(rx_addr)) ||
        getsockname(rx_fd, (void *)&rx_addr, &len))
        die("UDP");
    for (i = 0; i < THREADS; i++)
        if ((own_fd[i] = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
            die("UDP");

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair))
        die("socketpair");
    unix_fd = pair[0];

    nl_fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    i = 1;                                      /* RTNLGRP_LINK: without a group there is no membership list */
    if (nl_fd < 0 || bind(nl_fd, (void *)&nl, sizeof(nl)) ||
        setsockopt(nl_fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &i, sizeof(i)))
        die("netlink");
    file_fd = open("/etc/hostname", O_RDONLY);

    if (set_int(tcp_fd, SOL_SOCKET, SO_REUSEADDR, 1) || set_int(tcp_fd, IPPROTO_TCP, TCP_NODELAY, 1) ||
        set_int(udp_fd, IPPROTO_IP, IP_TTL, 33))
        die("setup options");
    for (i = 0; i < NQ; i++)
        ask(&queries[i], &queries[i].ref);
}

struct worker { pthread_t t; int which, index; volatile int *stop; int rounds; long calls, bad; char why[96]; };

static void *hammer(void *arg)
{
    struct worker *w = arg;
    int i;

    for (i = 0; w->stop ? !*w->stop : i < w->rounds; i++) {
        char why[96] = "";
        int ok = 1;

        w->calls++;
        if (w->which == 1) {
            ok = same(&queries[(w->index + i) % NQ], why, sizeof(why));
        } else {
            /* good and bad calls side by side: every thread must get its own result */
            int bad = (w->index + i) % 2;
            int v = 1, err = set_raw(own_fd[w->index], SOL_SOCKET, SO_REUSEADDR, &v, bad ? 2 : 4);

            ok = err == (bad ? -EINVAL : 0);
            if (!ok)
                snprintf(why, sizeof(why), "a %s call returned %s", bad ? "bad" : "good", err ? strerror(-err) : "success");
        }
        if (!ok && !w->bad++)
            snprintf(w->why, sizeof(w->why), "%s", why);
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

static void threads_and_speed(int which)
{
    struct worker w[THREADS];
    char why[96] = "", d[160];
    long bad = 0, calls = 0;
    double t0, ms;
    int i, n;

    running(which ? "getsockopt from one other thread" : "setsockopt from one other thread");
    run_threads(w, 1, which, 2 * NQ, NULL);
    pthread_join(w[0].t, NULL);
    verdict(which, "calls of a thread that is not the leader", !w[0].bad, w[0].why);

    running(which ? "getsockopt, speed" : "setsockopt, speed");
    t0 = now();
    for (i = 0, n = 0; i < 50 && now() - t0 < 20; i++, n++) {
        if (which)
            get_int(tcp_fd, SOL_SOCKET, SO_TYPE);
        else
            set_int(tcp_fd, SOL_SOCKET, SO_REUSEADDR, 1);
    }
    ms = (now() - t0) * 1000 / (n ? n : 1);
    snprintf(d, sizeof(d), "%.1f ms per call", ms);
    printf("      (%s)\n", d);
    verdict(which, "a call takes less than 20 ms", ms < 20, d);

    running(which ? "getsockopt from 8 threads at once" : "setsockopt from 8 threads at once");
    run_threads(w, THREADS, which, 25, NULL);
    for (i = 0; i < THREADS; i++) {
        pthread_join(w[i].t, NULL);
        calls += w[i].calls;
        if (w[i].bad && !bad)
            snprintf(why, sizeof(why), "%s", w[i].why);
        bad += w[i].bad;
    }
    snprintf(d, sizeof(d), "%ld of %ld wrong, first: %s", bad, calls, why);
    verdict(which, "8 threads get their own results", !bad, d);
}

static void check_set(int negative)
{
    struct sock_fprog prog = { 1, filter_code };
    char big[8192], why[96], c;
    int one = 1, err, got;

    err = set_int(udp_fd, IPPROTO_IP, IP_TTL, 44);
    got = get_int(udp_fd, IPPROTO_IP, IP_TTL);
    snprintf(why, sizeof(why), "%s, reads back %d", err ? strerror(-err) : "succeeded", got);
    verdict(0, "a new value takes effect", !err && got == 44, why);
    set_int(udp_fd, IPPROTO_IP, IP_TTL, 33);            /* the thread steps compare with the value from setup */

    expect(0, "a bad value pointer is EFAULT", set_raw(tcp_fd, SOL_SOCKET, SO_REUSEADDR, (void *)8, 4), -EFAULT);
    expect(0, "a value of 2 bytes is EINVAL", set_raw(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, 2), -EINVAL);
    expect(0, "an unknown option is ENOPROTOOPT", set_int(tcp_fd, SOL_SOCKET, 0x7777, 1), -ENOPROTOOPT);
    expect(0, "a file is ENOTSOCK", set_int(file_fd, SOL_SOCKET, SO_REUSEADDR, 1), -ENOTSOCK);
    if (geteuid())
        expect(0, "SO_MARK needs a right this user does not have: EPERM", set_int(tcp_fd, SOL_SOCKET, SO_MARK, 1), -EPERM);
    else
        printf("note: running as root, the rights step is left out\n");

    memset(big, 0, sizeof(big));
    big[0] = 1;
    err = set_raw(tcp_fd, SOL_SOCKET, SO_REUSEADDR, big, sizeof(big));
    snprintf(why, sizeof(why), "%s", strerror(-err));
    verdict(0, "an 8192 byte value: done, or ENOBUFS", !err || err == -ENOBUFS, why);

    /* from now on the filter drops everything: if the call says it worked, it must have */
    filter_code[0].k = 0;
    err = set_raw(rx_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
    if (err) {
        expect(0, "a filter (an option with a pointer) is attached, or refused with EOPNOTSUPP", err, -EOPNOTSUPP);
    } else {
        sendto(udp_fd, "x", 1, 0, (void *)&rx_addr, sizeof(rx_addr));
        usleep(300000);
        got = recv(rx_fd, &c, 1, MSG_DONTWAIT);
        verdict(0, "a filter (an option with a pointer) is attached, or refused with EOPNOTSUPP", got < 0,
                "it says attached, but the packet still arrives");
    }

    if (negative) {
        running("setsockopt with a length of -1");
        expect(0, "a negative length is EINVAL", set_raw(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, -1), -EINVAL);
        running("setsockopt with a length of 2 GB");
        err = set_raw(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, 0x7fffffff);
        snprintf(why, sizeof(why), "%s", strerror(-err));
        verdict(0, "a huge length: done, or ENOBUFS", !err || err == -ENOBUFS, why);
    }
}

static void check_get(void)
{
    unsigned char buf[64];
    char why[96] = "", path[64], line[64];
    socklen_t len;
    int i, err, v, ok = 1;
    FILE *f;

    for (i = 0; i < NQ && ok; i++)
        ok = same(&queries[i], why, sizeof(why));
    verdict(1, "the values, lengths and errors seen at home", ok, why);

    memset(buf, GUARD, sizeof(buf));
    len = 2;
    err = get_raw(tcp_fd, SOL_SOCKET, SO_TYPE, buf, &len);
    snprintf(why, sizeof(why), "%s, length %u, third byte %02x", err ? strerror(-err) : "succeeded", len, buf[2]);
    verdict(1, "a 2 byte buffer: 2 bytes and length 2", !err && len == 2 && buf[0] == SOCK_STREAM && buf[2] == GUARD, why);

    memset(buf, GUARD, sizeof(buf));
    len = sizeof(buf);
    err = get_raw(tcp_fd, SOL_SOCKET, SO_TYPE, buf, &len);
    snprintf(why, sizeof(why), "%s, length %u, fifth byte %02x", err ? strerror(-err) : "succeeded", len, buf[4]);
    verdict(1, "a large buffer: length 4, the rest untouched", !err && len == 4 && buf[4] == GUARD, why);

    memset(buf, GUARD, sizeof(buf));
    len = 0;
    err = get_raw(nl_fd, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, buf, &len);
    snprintf(why, sizeof(why), "%s, length %u, first byte %02x", err ? strerror(-err) : "succeeded", len, buf[0]);
    verdict(1, "netlink asks for more than a 0 byte buffer: nothing written", !err && len && buf[0] == GUARD && buf[3] == GUARD, why);

    len = (socklen_t)-1;
    expect(1, "a negative length is EINVAL", get_raw(tcp_fd, SOL_SOCKET, SO_TYPE, buf, &len), -EINVAL);
    len = 4;
    expect(1, "a bad value pointer is EFAULT", get_raw(tcp_fd, SOL_SOCKET, SO_TYPE, (void *)8, &len), -EFAULT);
    expect(1, "a bad length pointer is EFAULT", get_raw(tcp_fd, SOL_SOCKET, SO_TYPE, buf, (socklen_t *)8), -EFAULT);
    len = 4;
    expect(1, "an unknown option is ENOPROTOOPT", get_raw(tcp_fd, SOL_SOCKET, 0x7777, buf, &len), -ENOPROTOOPT);
    expect(1, "a file is ENOTSOCK", get_raw(file_fd, SOL_SOCKET, SO_TYPE, buf, &len), -ENOTSOCK);

    v = -1;
    len = sizeof(v);
    err = get_raw(unix_fd, SOL_SOCKET, SO_PEERPIDFD, &v, &len);
    ok = err == -EOPNOTSUPP || err == -ENOPROTOOPT || err == -EINVAL;
    if (!err) {                                         /* it says it made a pidfd: then it must be one */
        snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", v);
        f = fopen(path, "r");
        while (f && fgets(line, sizeof(line), f))
            ok |= !strncmp(line, "Pid:", 4);
        if (f)
            fclose(f);
    }
    snprintf(why, sizeof(why), "%s, fd %d", err ? strerror(-err) : "succeeded without a pidfd", v);
    verdict(1, "SO_PEERPIDFD gives a pidfd, or is refused", ok, why);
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
    int secs = 30, negative = 0, i, which, got;
    struct worker w[4];
    volatile int stop = 0;
    char why[96] = "";

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--negative"))
            negative = 1;
        else
            secs = atoi(argv[i]);
    }
    setup();
    printf("optmove: PID %d\n", getpid());
    countdown("MIGRATE ME NOW", secs);

    check_get();                /* first the values from before the migration, then the changes */
    check_set(negative);
    threads_and_speed(1);       /* last: the older module can crash the process here */
    threads_and_speed(0);

    set_int(udp_fd, IPPROTO_IP, IP_TTL, 55);
    queries[4].ref.val[0] = 55;                         /* IP_TTL, for the hammering threads */
    run_threads(w, 4, -1, 0, &stop);
    countdown("RECALL ME NOW", secs);
    stop = 1;
    for (i = 0; i < 4; i++)
        pthread_join(w[i].t, NULL);
    for (which = 0; which < 2; which++) {
        long calls = 0, bad = 0;
        char d[160];

        for (i = which; i < 4; i += 2) {
            calls += w[i].calls;
            if (w[i].bad && !bad)
                snprintf(why, sizeof(why), "%s", w[i].why);
            bad += w[i].bad;
        }
        snprintf(d, sizeof(d), "%ld of %ld wrong, first: %s", bad, calls, why);
        verdict(which, "no wrong result while the process is recalled", calls && !bad, d);
    }
    got = get_int(udp_fd, IPPROTO_IP, IP_TTL);
    snprintf(why, sizeof(why), "reads %d", got);
    verdict(0, "a value set while away is still there at home", got == 55, why);

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

/*
 * epollmove.c - does an epoll instance created BEFORE a migration work natively afterwards? (0082, step 4a)
 *
 *     ./epollmove [countdown seconds, default 30]      then migrate it during the countdown
 *
 * Instance A is private: it moves to the target. Instance B has a dup()ed fd: it stays at home (the old hooks).
 * A stock kernel passes every step. A migrated run of an older module fails at the epoll_pwait steps.
 * The plain run also uses epoll_pwait / epoll_pwait2 on the instance that stays at home (0088, steps 10-20).
 *
 *     ./epollmove -r [countdown]                        migrate, then recall when it says so (0084, step 4b)
 * It changes the moved instances while away and checks them at home. A forked child keeps one instance shared.
 * It also creates an instance while away, which must come home too (0085, step 5a; steps 12-18).
 * Steps 19-20: sockets whose fd numbers are higher than the fd table at home had (0086).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define TAG 0x1122334400000000ULL   /* all 64 bits of data must survive the move */

static int fails;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

/* @pwait: epoll_pwait, else the plain epoll_wait system call. Expect exactly @want (-1: nothing) */
static void expect(int ep, int pwait, int want, int ms, const char *step)
{
    struct epoll_event ev[4];
    int n = pwait ? epoll_pwait(ep, ev, 4, ms, NULL) : (int)syscall(SYS_epoll_wait, ep, ev, 4, ms);
    int ok = want < 0 ? n == 0 : n == 1 && ev[0].data.u64 == (TAG | want);

    printf("%s  %s", ok ? "PASS" : "FAIL", step);
    if (!ok)
        printf(" (%s = %d, data 0x%llx %s)", pwait ? "epoll_pwait" : "epoll_wait", n,
               n > 0 ? (unsigned long long)ev[0].data.u64 : 0, n < 0 ? strerror(errno) : "");
    printf("\n");
    fflush(stdout);
    fails += !ok;
}

static void watch(int ep, int op, int fd, uint32_t events)
{
    struct epoll_event ev = { .events = events, .data.u64 = TAG | fd };

    if (epoll_ctl(ep, op, fd, &ev) < 0) {
        printf("FAIL  epoll_ctl(op %d, fd %d): %s\n", op, fd, strerror(errno));
        fails++;
    }
}

static void put8(int fd)
{
    uint64_t v = 1;

    if (write(fd, &v, sizeof(v)) != sizeof(v))
        die("eventfd write");
}

static void take(int fd)
{
    char buf[16];

    if (read(fd, buf, sizeof(buf)) <= 0)
        die("read");
}

static void put1(int fd)
{
    if (write(fd, "x", 1) != 1)
        die("write");
}

/* one byte written to @w must arrive at @r; never blocks for long */
static int passes(int w, int r)
{
    struct pollfd p = { .fd = r, .events = POLLIN };
    char c;

    return write(w, "x", 1) == 1 && poll(&p, 1, 3000) == 1 && read(r, &c, 1) == 1;
}

static void verdict(const char *step, int ok)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", step);
    fflush(stdout);
    fails += !ok;
}

static void countdown_sleep(int s)
{
    for (; s > 0; s--)
        sleep(1);
}

static void connect_pair(int ls, const struct sockaddr_in *a, int *cli, int *conn)
{
    *cli = socket(AF_INET, SOCK_STREAM, 0);
    if (*cli < 0 || connect(*cli, (const struct sockaddr *)a, sizeof(*a)) < 0)
        die("connect");
    *conn = accept(ls, NULL, NULL);
    if (*conn < 0)
        die("accept");
}

#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441
#endif

static volatile sig_atomic_t alarms;

static void on_alarm(int sig) { (void)sig; alarms++; }

static long now_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* the system call itself; @ms < 0: no timeout */
static int pwait2(int ep, struct epoll_event *ev, long ms, const sigset_t *mask, size_t size)
{
    struct { long long sec, nsec; } t = { ms / 1000, (ms % 1000) * 1000000 };

    return syscall(SYS_epoll_pwait2, ep, ev, 4, ms < 0 ? NULL : &t, mask, size);
}

/* 1: the system call left the register of its first argument alone, as every Linux system call does */
static int keeps_rdi(long nr, int ep, struct epoll_event *ev)
{
#ifdef __x86_64__
    register long r10 __asm__("r10") = 0;
    register long r8 __asm__("r8") = 0;
    register long r9 __asm__("r9") = 8;
    long rax = nr, rdi = ep;

    __asm__ volatile("syscall" : "+a"(rax), "+D"(rdi)
                     : "S"(ev), "d"(4L), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return rdi == ep && rax >= 0;
#else
    (void)nr; (void)ep; (void)ev;
    return 1;
#endif
}

/* @ep stays at home and watches @r; @w is the other end */
static void pwait_test(int ep, int w, int r)
{
    struct sigaction sa = { .sa_handler = on_alarm };
    sigset_t blocked, open_mask, shut_mask, cur;
    struct epoll_event ev[4];
    long t0, t;
    int n, err;

    sigaction(SIGALRM, &sa, NULL);
    sigemptyset(&open_mask);
    sigemptyset(&shut_mask);
    sigaddset(&shut_mask, SIGALRM);
    blocked = shut_mask;

    t0 = now_ms();
    n = epoll_pwait(ep, ev, 4, 1000, NULL);
    t = now_ms() - t0;
    verdict("10 epoll_pwait on the instance at home: times out", n == 0 && t >= 900);
    put1(w);
    expect(ep, 1, r, 3000, "11 epoll_pwait reports data");
    take(r);

    alarms = 0;
    alarm(1);
    t0 = now_ms();
    n = epoll_pwait(ep, ev, 4, 2500, &shut_mask);
    t = now_ms() - t0;
    verdict("12 a signal the wait mask blocks does not end the wait", n == 0 && t >= 2300 && alarms == 1);

    sigprocmask(SIG_BLOCK, &blocked, NULL);
    alarms = 0;
    alarm(1);
    t0 = now_ms();
    n = epoll_pwait(ep, ev, 4, 10000, &open_mask);
    err = errno;
    t = now_ms() - t0;
    verdict("13 a signal the wait mask unblocks ends it, handler run", n == -1 && err == EINTR && alarms == 1 && t < 5000);
    alarm(0);
    sigprocmask(SIG_BLOCK, NULL, &cur);
    verdict("14 and the old mask is back", sigismember(&cur, SIGALRM) == 1);
    alarms = 0;
    raise(SIGALRM);                             /* pending before the call */
    n = epoll_pwait(ep, ev, 4, 10000, &open_mask);
    err = errno;
    verdict("15 a pending signal is delivered by the wait", n == -1 && err == EINTR && alarms == 1);

    t0 = now_ms();
    n = pwait2(ep, ev, 1500, NULL, 8);
    t = now_ms() - t0;
    verdict("16 epoll_pwait2: times out", n == 0 && t >= 1400);
    put1(w);
    n = pwait2(ep, ev, 3000, NULL, 8);
    verdict("17 epoll_pwait2 reports data", n == 1 && ev[0].data.u64 == (TAG | r));
    take(r);
    alarms = 0;
    alarm(1);
    n = pwait2(ep, ev, -1, &open_mask, 8);
    err = errno;
    verdict("18 epoll_pwait2 without timeout, ended by an unblocked signal", n == -1 && err == EINTR && alarms == 1);
    alarm(0);
    n = pwait2(ep, ev, 0, &open_mask, 4);
    err = errno;
    verdict("19 a wrong mask size is still EINVAL", n == -1 && err == EINVAL);
    sigprocmask(SIG_UNBLOCK, &blocked, NULL);
    put1(w);                                    /* so that both calls return at once */
    verdict("20 epoll_wait and epoll_pwait keep the argument register",
            keeps_rdi(SYS_epoll_wait, ep, ev) && keeps_rdi(SYS_epoll_pwait, ep, ev));
    take(r);
}

static int recall_test(int countdown)
{
    struct sockaddr_in a = { .sin_family = AF_INET };
    socklen_t alen = sizeof(a);
    int hold[2], ls, cli, conn, cli2, conn2, cli3, conn3, efd, efd_c, efd_d, efd_e, late;
    int a_ep, c_ep, d_ep, d_dup, e_ep, i, eintr = 0, odd = 0;
    int cli4, conn4, n_ep, n_dup, n_high = 200;
    int cli5, conn5, s_high;
    struct epoll_event ev;
    pid_t child;
    char c;

    /* e_ep is shared with a forked child: it must stay at home. The child leaves when this process does. */
    efd_e = eventfd(0, 0);
    e_ep = epoll_create1(0);
    if (efd_e < 0 || e_ep < 0 || pipe2(hold, 0) < 0)
        die("setup e");
    watch(e_ep, EPOLL_CTL_ADD, efd_e, EPOLLIN);
    fflush(stdout);
    child = fork();
    if (child < 0)
        die("fork");
    if (child == 0) {
        close(hold[1]);
        while (read(hold[0], &c, 1) > 0)
            ;
        _exit(0);
    }
    close(hold[0]);

    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(ls, 4) < 0 ||
        getsockname(ls, (struct sockaddr *)&a, &alen) < 0)
        die("listener");
    connect_pair(ls, &a, &cli, &conn);
    efd = eventfd(0, 0);
    efd_c = eventfd(0, 0);
    efd_d = eventfd(0, 0);
    a_ep = epoll_create1(0);
    c_ep = epoll_create1(0);
    d_ep = epoll_create1(0);
    if (efd < 0 || efd_c < 0 || efd_d < 0 || a_ep < 0 || c_ep < 0 || d_ep < 0)
        die("setup");
    watch(a_ep, EPOLL_CTL_ADD, ls, EPOLLIN);
    watch(a_ep, EPOLL_CTL_ADD, conn, EPOLLIN | EPOLLET);
    watch(a_ep, EPOLL_CTL_ADD, efd, EPOLLIN);
    watch(c_ep, EPOLL_CTL_ADD, efd_c, EPOLLIN);
    watch(d_ep, EPOLL_CTL_ADD, efd_d, EPOLLIN);

    printf("epollmove -r: PID %d, epoll fds %d %d %d (move), %d (shared, stays) - MIGRATE ME NOW (%d s)\n",
           getpid(), a_ep, c_ep, d_ep, e_ep, countdown);
    fflush(stdout);
    countdown_sleep(countdown);

    /* away: change the instances */
    connect_pair(ls, &a, &cli2, &conn2);
    watch(a_ep, EPOLL_CTL_ADD, conn2, EPOLLIN);          /* ADD a new connection */
    watch(a_ep, EPOLL_CTL_DEL, efd, 0);                  /* DEL */
    ev.events = EPOLLIN;
    ev.data.u64 = TAG | 999;
    if (epoll_ctl(a_ep, EPOLL_CTL_MOD, ls, &ev) < 0)     /* MOD */
        die("MOD");
    late = eventfd(0, 0);                                /* born there: will be dropped */
    watch(a_ep, EPOLL_CTL_ADD, late, EPOLLIN);
    d_dup = dup(d_ep);
    connect_pair(ls, &a, &cli4, &conn4);                 /* sockets made away live at home */
    n_ep = epoll_create1(EPOLL_CLOEXEC);                 /* born there: must come home */
    if (n_ep < 0)
        die("born epoll");
    watch(n_ep, EPOLL_CTL_ADD, conn4, EPOLLIN | EPOLLET);
    watch(n_ep, EPOLL_CTL_ADD, cli, EPOLLIN);
    n_dup = dup(n_ep);
    if (n_dup < 0 || dup2(n_ep, n_high) != n_high)       /* a number the table at home may not have yet */
        die("dup born epoll");
    for (i = 0; i < 100; i++)                            /* files of that node: they push the numbers up */
        if (eventfd(0, 0) < 0)
            die("filler eventfd");
    connect_pair(ls, &a, &cli5, &conn5);                 /* high numbers there, low ones at home */
    s_high = dup2(cli5, 300);
    close(c_ep);                                         /* last: nothing reuses the number */
    put8(efd_e);
    expect(e_ep, 0, efd_e, 3000, "1 away: the shared instance works");
    take(efd_e);

    printf("epollmove -r: RECALL ME NOW (%d s)\n", countdown);
    fflush(stdout);
    for (i = 0; i < countdown; i++) {                    /* blocked in epoll_wait while the recall happens */
        int n = (int)syscall(SYS_epoll_wait, a_ep, &ev, 1, 1000);

        if (n < 0 && errno == EINTR)
            eintr++;
        else if (n != 0)
            odd++;
    }
    verdict("2 idle instance stayed idle over the recall", !odd);
    printf("note: epoll_wait returned EINTR %d time(s)\n", eintr);

    put1(cli2);
    expect(a_ep, 1, conn2, 3000, "3 the item added away is there");
    take(conn2);
    put8(efd);
    expect(a_ep, 0, -1, 1000, "4 the item deleted away stays deleted");
    take(efd);
    put1(cli);
    expect(a_ep, 1, conn, 3000, "5 the untouched edge-triggered item works");
    expect(a_ep, 1, -1, 1000, "6 and is still edge-triggered");
    take(conn);
    verdict("7 the instance closed away is closed", fcntl(c_ep, F_GETFD) == -1 && errno == EBADF);
    put8(efd_d);
    expect(d_dup, 0, efd_d, 3000, "8 the dup made away works");
    watch(d_ep, EPOLL_CTL_DEL, efd_d, 0);
    expect(d_dup, 0, -1, 1000, "9 and is the same instance");
    put8(efd_e);
    expect(e_ep, 0, efd_e, 3000, "10 the shared instance still works");
    cli3 = socket(AF_INET, SOCK_STREAM, 0);
    if (cli3 < 0 || connect(cli3, (struct sockaddr *)&a, sizeof(a)) < 0)
        die("connect");
    expect(a_ep, 1, 999, 3000, "11 the modified data is there");
    conn3 = accept(ls, NULL, NULL);
    if (conn3 < 0)
        die("accept");

    verdict("12 the instance born away is here, still close-on-exec", fcntl(n_ep, F_GETFD) == FD_CLOEXEC);
    put1(cli4);
    expect(n_ep, 1, conn4, 3000, "13 and watches a socket made away");
    expect(n_ep, 1, -1, 1000, "14 edge-triggered");
    take(conn4);
    put1(conn);
    expect(n_dup, 0, cli, 3000, "15 and an old socket, seen through its dup");
    take(cli);
    verdict("16 the dup at fd 200 is here", fcntl(n_high, F_GETFD) == 0);
    watch(n_high, EPOLL_CTL_DEL, cli, 0);
    put1(conn);
    expect(n_ep, 0, -1, 1000, "17 and all numbers are one instance");
    take(cli);
    put1(cli4);
    expect(n_high, 0, conn4, 3000, "18 which still works");
    take(conn4);
    verdict("19 sockets made away with high fd numbers are here", passes(cli5, conn5));
    verdict("20 the socket dup2()ed to fd 300 away is here", s_high == 300 && passes(300, conn5));

    printf("epollmove -r: %d FAIL(s)\n", fails);
    return fails != 0;
}

int main(int argc, char **argv)
{
    int recall = argc > 1 && !strcmp(argv[1], "-r");
    int countdown = argc > 1 + recall ? atoi(argv[1 + recall]) : 30;
    struct sockaddr_in a = { .sin_family = AF_INET };
    socklen_t alen = sizeof(a);
    int ls, cli, cli2, conn, conn2, efd, late, a_ep, b_ep, b_dup, p[2];

    if (recall)
        return recall_test(countdown);

    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(ls, 4) < 0 ||
        getsockname(ls, (struct sockaddr *)&a, &alen) < 0)
        die("listener");
    cli = socket(AF_INET, SOCK_STREAM, 0);
    if (cli < 0 || connect(cli, (struct sockaddr *)&a, sizeof(a)) < 0)
        die("connect");
    conn = accept(ls, NULL, NULL);
    efd = eventfd(0, 0);
    a_ep = epoll_create1(0);
    b_ep = epoll_create1(0);
    if (conn < 0 || efd < 0 || a_ep < 0 || b_ep < 0 || pipe2(p, 0) < 0)
        die("setup");
    b_dup = dup(b_ep);
    watch(a_ep, EPOLL_CTL_ADD, ls, EPOLLIN);
    watch(a_ep, EPOLL_CTL_ADD, conn, EPOLLIN | EPOLLET);
    watch(a_ep, EPOLL_CTL_ADD, efd, EPOLLIN);
    watch(b_ep, EPOLL_CTL_ADD, p[0], EPOLLIN);

    printf("epollmove: PID %d, epoll fd %d (moves) and %d (stays) - MIGRATE ME NOW (%d s)\n",
           getpid(), a_ep, b_ep, countdown);
    fflush(stdout);
    for (; countdown > 0; countdown--)
        sleep(1);

    expect(a_ep, 1, -1, 1000, "1 epoll_pwait: idle");
    put1(cli);
    expect(a_ep, 1, conn, 3000, "2 epoll_pwait: data wakes the old connection");
    expect(a_ep, 1, -1, 1000, "3 edge-triggered flag survived: no repeat");
    take(conn);
    put8(efd);
    expect(a_ep, 0, efd, 3000, "4 epoll_wait: the old eventfd wakes");
    take(efd);
    expect(a_ep, 0, -1, 1000, "5 quiet after read");

    cli2 = socket(AF_INET, SOCK_STREAM, 0);
    if (cli2 < 0 || connect(cli2, (struct sockaddr *)&a, sizeof(a)) < 0)
        die("connect");
    expect(a_ep, 1, ls, 3000, "6 the old listener reports a new connection");
    conn2 = accept(ls, NULL, NULL);
    if (conn2 < 0)
        die("accept");

    late = eventfd(0, 0);
    watch(a_ep, EPOLL_CTL_ADD, late, EPOLLIN);
    put8(late);
    expect(a_ep, 1, late, 3000, "7 a local eventfd joins the old instance");
    take(late);

    watch(a_ep, EPOLL_CTL_DEL, conn, 0);
    put1(cli);
    expect(a_ep, 1, -1, 1000, "8 DEL works: no more events");
    take(conn);

    put1(p[1]);
    expect(b_ep, 0, p[0], 3000, "9 the dup()ed instance stays at home and works");
    take(p[0]);

    pwait_test(b_ep, p[1], p[0]);

    close(a_ep);
    close(b_dup);
    close(b_ep);
    printf("epollmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

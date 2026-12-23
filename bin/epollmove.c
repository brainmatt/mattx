/*
 * epollmove.c - does an epoll instance created BEFORE a migration work natively afterwards? (0082, step 4a)
 *
 *     ./epollmove [countdown seconds, default 30]      then migrate it during the countdown
 *
 * Instance A is private: it moves to the target. Instance B has a dup()ed fd: it stays at home (the old hooks).
 * A stock kernel passes every step. A migrated run of an older module fails at the epoll_pwait steps.
 * Do NOT recall it: changes made to a moved instance are not yet written back (step 4b).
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

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    struct sockaddr_in a = { .sin_family = AF_INET };
    socklen_t alen = sizeof(a);
    int ls, cli, cli2, conn, conn2, efd, late, a_ep, b_ep, b_dup, p[2];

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

    close(a_ep);
    close(b_dup);
    close(b_ep);
    printf("epollmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

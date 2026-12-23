/*
 * pollwormhole.c - does readiness of a PROXY fd reach the Surrogate's own epoll / ppoll? (0078 prototype)
 *
 * The listener is created BEFORE the migration (a proxy on the Surrogate), the epoll instance and an eventfd
 * AFTER it (local to the Surrogate). Run it, migrate it during the countdown:
 *     ./pollwormhole [countdown seconds, default 30]
 * A stock kernel passes every step. With truthful_poll=0 a migrated run is expected to FAIL.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int fails;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void check(const char *step, int ok, const char *detail)
{
    printf("%s  %s %s\n", ok ? "PASS" : "FAIL", step, ok ? "" : detail);
    fflush(stdout);
    fails += !ok;
}

/* wait with epoll_pwait (not hooked by MattX) and expect exactly @want (-1: nothing) */
static void expect(int ep, int want, int ms, const char *step)
{
    struct epoll_event ev[4];
    int n = epoll_pwait(ep, ev, 4, ms, NULL);
    char got[128];

    snprintf(got, sizeof(got), "(epoll_pwait = %d, first fd %d, events 0x%x%s%s)", n,
             n > 0 ? ev[0].data.fd : -1, n > 0 ? ev[0].events : 0, n < 0 ? " " : "", n < 0 ? strerror(errno) : "");
    check(step, want < 0 ? n == 0 : n == 1 && ev[0].data.fd == want, got);
}

static void watch(int ep, int op, int fd, uint32_t events)
{
    struct epoll_event ev = { .events = events, .data.fd = fd };

    if (epoll_ctl(ep, op, fd, &ev) < 0)
        die("epoll_ctl");
}

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30, one = 1, ls, cli, conn, ep, efd;
    struct sockaddr_in a = { .sin_family = AF_INET };
    socklen_t alen = sizeof(a);
    struct pollfd pfd;
    uint64_t v = 1;
    char buf[16];

    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(ls, 4) < 0 ||
        getsockname(ls, (struct sockaddr *)&a, &alen) < 0)
        die("listener");
    printf("pollwormhole: PID %d, listener fd %d, port %d - MIGRATE ME NOW (%d s)\n",
           getpid(), ls, ntohs(a.sin_port), countdown);
    fflush(stdout);
    for (; countdown > 0; countdown--)
        sleep(1);

    ep = epoll_create1(0);
    efd = eventfd(0, 0);
    if (ep < 0 || efd < 0)
        die("epoll_create1/eventfd");
    watch(ep, EPOLL_CTL_ADD, ls, EPOLLIN);
    watch(ep, EPOLL_CTL_ADD, efd, EPOLLIN);
    expect(ep, -1, 1000, "1 idle listener is not ready");

    cli = socket(AF_INET, SOCK_STREAM, 0);
    if (cli < 0 || connect(cli, (struct sockaddr *)&a, sizeof(a)) < 0)
        die("connect");
    setsockopt(cli, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    expect(ep, ls, 3000, "2 a connection wakes the listener");
    conn = accept(ls, NULL, NULL);
    if (conn < 0)
        die("accept");
    expect(ep, -1, 1000, "3 listener is quiet after accept");

    watch(ep, EPOLL_CTL_ADD, conn, EPOLLIN);
    expect(ep, -1, 1000, "4 connection without data is not ready");
    if (write(cli, "x", 1) != 1)
        die("write");
    expect(ep, conn, 3000, "5 data wakes the connection (level)");
    if (read(conn, buf, sizeof(buf)) != 1)
        die("read");
    expect(ep, -1, 1000, "6 quiet after read");

    if (write(efd, &v, sizeof(v)) != sizeof(v))
        die("eventfd write");
    expect(ep, efd, 1000, "7 the local eventfd works in the same set");
    if (read(efd, &v, sizeof(v)) != sizeof(v))
        die("eventfd read");

    watch(ep, EPOLL_CTL_MOD, conn, EPOLLIN | EPOLLET);
    if (write(cli, "y", 1) != 1)
        die("write");
    expect(ep, conn, 3000, "8 edge-triggered: first edge");
    expect(ep, -1, 1000, "9 edge-triggered: no repeat");
    if (read(conn, buf, sizeof(buf)) != 1)
        die("read");
    if (write(cli, "z", 1) != 1)
        die("write");
    expect(ep, conn, 3000, "10 edge-triggered: next edge after a read");
    if (read(conn, buf, sizeof(buf)) != 1)
        die("read");

    pfd.fd = conn;
    pfd.events = POLLIN;
    {
        struct timespec ts = { .tv_sec = 1 };
        int n = ppoll(&pfd, 1, &ts, NULL);      /* not hooked either */

        check("11 ppoll: idle connection is not ready", n == 0, "(ppoll said ready)");
        if (write(cli, "w", 1) != 1)
            die("write");
        ts.tv_sec = 3;
        n = ppoll(&pfd, 1, &ts, NULL);
        check("12 ppoll: data wakes", n == 1 && (pfd.revents & POLLIN), "(no wakeup)");
        if (read(conn, buf, sizeof(buf)) != 1)
            die("read");
    }

    close(conn);
    close(cli);
    close(ls);
    close(efd);
    close(ep);
    printf("pollwormhole: %d FAIL(s)\n", fails);
    return fails != 0;
}

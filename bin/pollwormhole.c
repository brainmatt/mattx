/*
 * pollwormhole.c - does readiness of a PROXY fd reach the Surrogate's own epoll / ppoll? (0078 prototype)
 *
 * The listener is created BEFORE the migration (a proxy on the Surrogate), the epoll instance and an eventfd
 * AFTER it (local to the Surrogate). Run it, migrate it during the countdown:
 *     ./pollwormhole [countdown seconds, default 30]
 * Steps 13-19 are the socket calls (0079), on sockets created AFTER the migration.
 * Steps 26-31 are poll(), select() and pselect() on a proxy fd and a local fd in one set (0080).
 * Steps 32-35 are read() and write() on a socketpair() and a pipe(2) made AFTER the migration (0081).
 * Steps 36-49 are the other hooked calls on such local fds: they must not go to the home node (0083).
 * A stock kernel passes every step. With truthful_poll=0 a migrated run is expected to FAIL.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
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

/* wait for @fd; true if it was reported with all of @bits and none of @never */
static int ready(int ep, int fd, uint32_t bits, uint32_t never)
{
    struct epoll_event ev[4];
    int i, n = epoll_pwait(ep, ev, 4, 3000, NULL);

    for (i = 0; i < n; i++)
        if (ev[i].data.fd == fd)
            return (ev[i].events & bits) == bits && !(ev[i].events & never);
    return 0;
}

/* each call drains what it received: a level-triggered set must be quiet afterwards */
static void socket_calls(const struct sockaddr_in *srv, int ls)
{
    struct sockaddr_in u = { .sin_family = AF_INET };
    socklen_t ulen = sizeof(u), elen = sizeof(int);
    int ep = epoll_create1(0), cli, conn, us, uc, err = -1, r;
    char buf[16];
    struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
    struct mmsghdr mm = { .msg_hdr = { .msg_iov = &iov, .msg_iovlen = 1 } };

    if (ep < 0)
        die("epoll_create1");

    /* registered BEFORE connect: an unconnected socket is OUT|HUP, a connected one must not stay HUP */
    cli = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (cli < 0)
        die("socket");
    watch(ep, EPOLL_CTL_ADD, cli, EPOLLOUT);
    check("13 unconnected socket reports OUT|HUP", ready(ep, cli, EPOLLOUT | EPOLLHUP, 0), "(not reported)");
    r = connect(cli, (const struct sockaddr *)srv, sizeof(*srv));
    if (r < 0 && errno != EINPROGRESS)
        die("connect");
    r = ready(ep, cli, EPOLLOUT, EPOLLHUP | EPOLLERR);
    if (getsockopt(cli, SOL_SOCKET, SO_ERROR, &err, &elen) < 0)
        die("SO_ERROR");
    check("14 non-blocking connect: writable, no stale HUP", r && err == 0, "(stale or missing state)");
    conn = accept(ls, NULL, NULL);
    if (conn < 0)
        die("accept");
    watch(ep, EPOLL_CTL_DEL, cli, 0);
    watch(ep, EPOLL_CTL_ADD, conn, EPOLLIN);
    expect(ep, -1, 1000, "15 new connection is quiet");

    if (send(cli, "a", 1, 0) != 1)
        die("send");
    expect(ep, conn, 3000, "16 send() wakes the peer");
    if (recv(conn, buf, sizeof(buf), 0) != 1)
        die("recv");
    expect(ep, -1, 1000, "17 quiet after recv()");

    iov.iov_len = 1;
    if (sendmsg(cli, &msg, 0) != 1)
        die("sendmsg");
    expect(ep, conn, 3000, "18 sendmsg() wakes the peer");
    iov.iov_len = sizeof(buf);
    if (recvmsg(conn, &msg, 0) != 1)
        die("recvmsg");
    expect(ep, -1, 1000, "19 quiet after recvmsg()");

    watch(ep, EPOLL_CTL_DEL, conn, 0);
    watch(ep, EPOLL_CTL_ADD, cli, EPOLLOUT);
    if (send(cli, "b", 1, 0) != 1)
        die("send");
    check("20 writable again after a send", ready(ep, cli, EPOLLOUT, 0), "(no EPOLLOUT)");
    watch(ep, EPOLL_CTL_DEL, cli, 0);

    u.sin_addr.s_addr = inet_addr("127.0.0.1");
    us = socket(AF_INET, SOCK_DGRAM, 0);
    uc = socket(AF_INET, SOCK_DGRAM, 0);
    if (us < 0 || uc < 0 || bind(us, (struct sockaddr *)&u, sizeof(u)) < 0 ||
        getsockname(us, (struct sockaddr *)&u, &ulen) < 0 || connect(uc, (struct sockaddr *)&u, sizeof(u)) < 0)
        die("udp setup");
    watch(ep, EPOLL_CTL_ADD, us, EPOLLIN);
    expect(ep, -1, 1000, "21 idle UDP socket is quiet");

    if (sendto(uc, "c", 1, 0, NULL, 0) != 1)
        die("sendto");
    expect(ep, us, 3000, "22 datagram wakes");
    if (recvfrom(us, buf, sizeof(buf), 0, NULL, NULL) != 1)
        die("recvfrom");
    expect(ep, -1, 1000, "23 quiet after recvfrom()");

    iov.iov_len = 1;
    if (sendmmsg(uc, &mm, 1, 0) != 1)
        die("sendmmsg");
    expect(ep, us, 3000, "24 sendmmsg() wakes");
    iov.iov_len = sizeof(buf);
    if (recvmmsg(us, &mm, 1, 0, NULL) != 1)
        die("recvmmsg");
    expect(ep, -1, 1000, "25 quiet after recvmmsg()");

    close(us);
    close(uc);
    close(conn);
    close(cli);
    close(ep);
}

/* which of the two fds does this call report? bit 0: the proxy, bit 1: the local eventfd; -1: error */
static int ask(int how, int proxy, int local)
{
    struct pollfd p[2] = { { .fd = proxy, .events = POLLIN }, { .fd = local, .events = POLLIN } };
    struct timeval tv = { .tv_sec = 1 };
    struct timespec ts = { .tv_sec = 1 };
    fd_set in;
    int n, max = proxy > local ? proxy : local;

    FD_ZERO(&in);
    FD_SET(proxy, &in);
    FD_SET(local, &in);
    if (how == 0) {
        n = poll(p, 2, 1000);
        return n < 0 ? -1 : (!!(p[0].revents & POLLIN)) | (!!(p[1].revents & POLLIN)) << 1;
    }
    n = how == 1 ? (int)syscall(SYS_select, max + 1, &in, NULL, NULL, &tv) : pselect(max + 1, &in, NULL, NULL, &ts, NULL);
    return n < 0 ? -1 : (!!FD_ISSET(proxy, &in)) | (!!FD_ISSET(local, &in)) << 1;
}

static void mixed_sets(int proxy, int peer, int local)
{
    static const char *const name[] = { "poll", "select", "pselect" };
    char step[64], buf[16];
    uint64_t v = 1;
    int how, step_no = 26;

    for (how = 0; how < 3; how++) {
        snprintf(step, sizeof(step), "%d %s: only the local fd is ready", step_no++, name[how]);
        if (write(local, &v, sizeof(v)) != sizeof(v))
            die("eventfd write");
        check(step, ask(how, proxy, local) == 2, "(wrong set)");
        if (read(local, &v, sizeof(v)) != sizeof(v))
            die("eventfd read");

        snprintf(step, sizeof(step), "%d %s: only the proxy fd is ready", step_no++, name[how]);
        if (write(peer, "m", 1) != 1)
            die("write");
        check(step, ask(how, proxy, local) == 1, "(wrong set)");
        if (read(proxy, buf, sizeof(buf)) != 1)
            die("read");
        v = 1;
    }
}

/*
 * read()/write() by the leader thread on pipes and sockets that exist only on this node. socketpair() and pipe(2)
 * are not hooked (glibc's pipe() may use either number, so the syscall is named). Non-blocking: nothing can hang.
 */
static void local_pair(const char *wstep, const char *rstep, int rfd, int wfd)
{
    char buf[8] = "", why[96];
    ssize_t n;

    fcntl(rfd, F_SETFL, O_NONBLOCK);
    fcntl(wfd, F_SETFL, O_NONBLOCK);
    n = write(wfd, "node", 4);
    snprintf(why, sizeof(why), "(write = %zd %s)", n, n < 0 ? strerror(errno) : "");
    check(wstep, n == 4, why);
    n = read(rfd, buf, sizeof(buf));
    snprintf(why, sizeof(why), "(read = %zd %s)", n, n < 0 ? strerror(errno) : "");
    check(rstep, n == 4 && !memcmp(buf, "node", 4), why);
    close(rfd);
    close(wfd);
}

static void local_fds(void)
{
    int sv[2], p[2];

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
        die("socketpair");
    local_pair("32 socketpair: write", "33 socketpair: read", sv[0], sv[1]);
    if (syscall(SYS_pipe, p) < 0)
        die("pipe");
    local_pair("34 pipe: write", "35 pipe: read", p[0], p[1]);
}

static void native(const char *step, int ok)
{
    char why[96];

    snprintf(why, sizeof(why), "(%s)", ok ? "" : strerror(errno));
    check(step, ok, why);
}

/* Everything non-blocking: a call wrongly sent home must fail, not hang */
static void local_calls(void)
{
    char buf[8] = "";
    struct iovec iov = { .iov_base = buf, .iov_len = 4 };
    struct mmsghdr mm = { .msg_hdr = { .msg_iov = &iov, .msg_iovlen = 1 } };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
    struct sockaddr_storage ss;
    struct statx stx;
    socklen_t len;
    int sv[2], p[2], val = 65536, type = 0;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0 || syscall(SYS_pipe, p) < 0)
        die("socketpair/pipe");

    memcpy(buf, "node", 4);
    native("36 send()", send(sv[0], buf, 4, MSG_DONTWAIT) == 4);
    native("37 recv()", recv(sv[1], buf, 4, MSG_DONTWAIT) == 4);
    native("38 sendmsg()", sendmsg(sv[0], &msg, MSG_DONTWAIT) == 4);
    native("39 recvmsg()", recvmsg(sv[1], &msg, MSG_DONTWAIT) == 4);
    native("40 sendmmsg()", sendmmsg(sv[0], &mm, 1, MSG_DONTWAIT) == 1);
    native("41 recvmmsg()", recvmmsg(sv[1], &mm, 1, MSG_DONTWAIT, NULL) == 1);
    native("42 setsockopt()", setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) == 0);
    len = sizeof(type);
    native("43 getsockopt()", getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_STREAM);
    len = sizeof(ss);
    native("44 getsockname()", getsockname(sv[0], (struct sockaddr *)&ss, &len) == 0 && ss.ss_family == AF_UNIX);
    len = sizeof(ss);
    native("45 getpeername()", getpeername(sv[0], (struct sockaddr *)&ss, &len) == 0 && ss.ss_family == AF_UNIX);
    native("46 fcntl()", fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0 && (fcntl(sv[0], F_GETFL) & O_NONBLOCK));
    native("47 statx()", statx(sv[0], "", AT_EMPTY_PATH, STATX_TYPE, &stx) == 0 && S_ISSOCK(stx.stx_mode));
    native("48 lseek() on a pipe: ESPIPE", lseek(p[0], 0, SEEK_CUR) == -1 && errno == ESPIPE);
    native("49 fsync() on a pipe: EINVAL", fsync(p[1]) == -1 && errno == EINVAL);
    close(sv[0]);
    close(sv[1]);
    close(p[0]);
    close(p[1]);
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

    socket_calls(&a, ls);
    mixed_sets(conn, cli, efd);

    close(conn);
    close(cli);
    close(ls);
    close(efd);
    close(ep);
    local_fds();
    local_calls();
    printf("pollwormhole: %d FAIL(s)\n", fails);
    return fails != 0;
}

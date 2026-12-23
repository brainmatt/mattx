/*
 * dupmove.c - dup(), dup2(), F_DUPFD and the close-on-exec flag on a migrated process (0087)
 *
 *     ./dupmove [countdown seconds, default 30]     migrate it at the first countdown, recall it at the second
 *
 * A stock kernel passes every step. 0086 fails: a dup2() done away onto a number that another socket has at home
 * destroyed that socket (step 1), and the close-on-exec flag followed the file instead of the fd number.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int fails, ls;
static struct sockaddr_in addr;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", step);
    fflush(stdout);
    fails += !ok;
}

/* one byte written to @w must arrive at @r; never blocks for long */
static int passes(int w, int r)
{
    struct pollfd p = { .fd = r, .events = POLLIN };
    char c = 0;

    return write(w, "x", 1) == 1 && poll(&p, 1, 3000) == 1 && read(r, &c, 1) == 1 && c == 'x';
}

static int at_eof(int r)
{
    struct pollfd p = { .fd = r, .events = POLLIN };
    char c;

    return poll(&p, 1, 3000) == 1 && read(r, &c, 1) == 0;
}

static void connect_pair(int *cli, int *conn)
{
    *cli = socket(AF_INET, SOCK_STREAM, 0);
    if (*cli < 0 || connect(*cli, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        die("connect");
    *conn = accept(ls, NULL, NULL);
    if (*conn < 0)
        die("accept");
}

static int flag(int fd) { return fcntl(fd, F_GETFD); }

static void countdown_sleep(const char *what, int s)
{
    printf("dupmove: %s (%d s)\n", what, s);
    fflush(stdout);
    for (; s > 0; s--)
        sleep(1);
}

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    int p, pc, q, qc, r, rc, a, ac, b, bc, home_free, i, d, d3, dmin, dcx;
    socklen_t alen = sizeof(addr);

    signal(SIGPIPE, SIG_IGN);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0 || bind(ls, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(ls, 8) < 0 ||
        getsockname(ls, (struct sockaddr *)&addr, &alen) < 0)
        die("listener");
    connect_pair(&p, &pc);
    connect_pair(&q, &qc);
    connect_pair(&r, &rc);
    if (fcntl(p, F_SETFD, FD_CLOEXEC) < 0 || fcntl(r, F_SETFD, FD_CLOEXEC) < 0)
        die("F_SETFD");
    home_free = dup(0);                 /* the lowest free number: the next file opened AT HOME gets it */
    if (home_free < 0)
        die("dup");
    close(home_free);

    printf("dupmove: PID %d\n", getpid());
    countdown_sleep("MIGRATE ME NOW", countdown);

    /* away */
    for (i = 0; i < 10; i++)            /* files of that node, so that numbers there and at home differ */
        if (eventfd(0, 0) < 0)
            die("filler");
    connect_pair(&a, &ac);              /* a has the number home_free at home */
    connect_pair(&b, &bc);
    if (dup2(b, home_free) != home_free)
        die("dup2");
    verdict("1 dup2() onto that number leaves socket a alone", passes(a, ac));
    verdict("2 and the new number talks to b's peer", passes(home_free, bc));

    verdict("3 close-on-exec of an inherited socket is still set", flag(p) == FD_CLOEXEC && flag(q) == 0);
    d = dup(p);
    verdict("4 dup() does not copy it", d >= 0 && flag(d) == 0 && flag(p) == FD_CLOEXEC);
    d3 = dup3(pc, 100, O_CLOEXEC);
    verdict("5 dup3(O_CLOEXEC) sets it on the new number only", d3 == 100 && flag(d3) == FD_CLOEXEC && flag(pc) == 0);
    dmin = fcntl(q, F_DUPFD, 150);
    dcx = fcntl(q, F_DUPFD_CLOEXEC, 160);
    verdict("6 F_DUPFD and F_DUPFD_CLOEXEC", dmin >= 150 && flag(dmin) == 0 && dcx >= 160 && flag(dcx) == FD_CLOEXEC);
    verdict("7 F_SETFD sets and clears", fcntl(q, F_SETFD, FD_CLOEXEC) == 0 && flag(q) == FD_CLOEXEC &&
            fcntl(r, F_SETFD, 0) == 0 && flag(r) == 0);
    verdict("8 ioctl FIOCLEX and FIONCLEX", ioctl(qc, FIOCLEX) == 0 && flag(qc) == FD_CLOEXEC &&
            ioctl(rc, FIOCLEX) == 0 && ioctl(rc, FIONCLEX) == 0 && flag(rc) == 0);
    verdict("9 the file status flags are shared with a dup", fcntl(d, F_SETFL, O_NONBLOCK) == 0 &&
            (fcntl(p, F_GETFL) & O_NONBLOCK));

    countdown_sleep("RECALL ME NOW", countdown);

    verdict("10 socket a still talks to its peer", passes(a, ac));
    verdict("11 b and its duplicate both work", passes(b, bc) && passes(home_free, bc));
    close(b);
    verdict("12 closing one of them keeps the other", passes(home_free, bc));
    close(home_free);
    verdict("13 closing the last one closes the socket", at_eof(bc));
    verdict("14 the duplicates made away work", passes(d, pc) && passes(d3, p) && passes(dmin, qc) && passes(dcx, qc));
    verdict("15 flags set before and kept", flag(p) == FD_CLOEXEC && flag(d) == 0);
    verdict("16 flags of the new numbers", flag(d3) == FD_CLOEXEC && flag(pc) == 0 && flag(dmin) == 0 && flag(dcx) == FD_CLOEXEC);
    verdict("17 flags set away", flag(q) == FD_CLOEXEC && flag(qc) == FD_CLOEXEC);
    verdict("18 flags cleared away", flag(r) == 0 && flag(rc) == 0);

    printf("dupmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

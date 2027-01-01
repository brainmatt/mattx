/*
 * restartmove: a blocking system call on a Ghost FD that a signal restarts must still work (MattX 0139, F1 of #94).
 *
 *   bin/restartmove [seconds=20]     migrate the printed PID during the countdown, keep it there until the end
 *
 * Every step blocks in a message call on a socketpair. 500 ms later SIGALRM (SA_RESTART) interrupts it; the handler
 * makes the call possible (it sends the data, or it drains the full buffer) and returns. The kernel then restarts the
 * call, which must succeed. An errno such as EBADF means the restart ran with a sabotaged register.
 * The sockets are created after the countdown, so they are Ghost FDs when the process is migrated. Without
 * migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define ROUNDS 3
#define TEXT   "restartmove says hello"

enum what { FEED, DRAIN };

static volatile sig_atomic_t fired, feed_error;
static int peer_fd;
static enum what action;
static int fails, stepno;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void on_alarm(int sig)
{
    static const char hang[] = "FAIL  the call did not come back within 10 s after the signal\n";
    static char sink[4096];
    int saved = errno;

    (void)sig;
    if (++fired > 1) {
        if (write(1, hang, sizeof(hang) - 1) < 0)
            _exit(3);
        _exit(1);
    }
    if (action == FEED) {
        if (send(peer_fd, TEXT, sizeof(TEXT), 0) != (ssize_t)sizeof(TEXT))
            feed_error = errno ? errno : EIO;
    } else {
        while (recv(peer_fd, sink, sizeof(sink), MSG_DONTWAIT) > 0)
            ;
        if (errno != EAGAIN)
            feed_error = errno;
    }
    errno = saved;
}

/* first signal after 500 ms (it interrupts the call), a second one 10 s later is the hang guard */
static void arm(enum what a, int peer)
{
    struct itimerval it = { .it_value = { 0, 500000 }, .it_interval = { 10, 0 } };

    action = a;
    peer_fd = peer;
    fired = feed_error = 0;
    if (setitimer(ITIMER_REAL, &it, NULL))
        die("setitimer");
}

static void disarm(void)
{
    struct itimerval off = { { 0, 0 }, { 0, 0 } };

    setitimer(ITIMER_REAL, &off, NULL);
}

static void verdict(const char *call, int round, long ret, int err, long want, int data_ok)
{
    int ok = ret == want && data_ok && fired == 1 && !feed_error;

    printf("%s  %2d  %s, interrupted and restarted (round %d)", ok ? "PASS" : "FAIL", ++stepno, call, round);
    if (!ok) {
        printf("  (returned %ld", ret);
        if (ret < 0)
            printf(" %s", strerror(err));
        printf(", expected %ld", want);
        if (!data_ok)
            printf(", wrong data");
        if (fired != 1)
            printf(", signal handler ran %d times", (int)fired);
        if (feed_error)
            printf(", handler failed: %s", strerror(feed_error));
        printf(")");
    }
    printf("\n");
    fflush(stdout);
    fails += !ok;
}

static void pair(int type, int fd[2])
{
    if (socketpair(AF_UNIX, type, 0, fd))
        die("socketpair");
}

/* send without blocking until the socket refuses: the next blocking send has to wait */
static void fill(int fd)
{
    static char junk[4096];
    int small = 4096;

    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)))
        die("setsockopt(SO_SNDBUF)");
    while (send(fd, junk, sizeof(junk), MSG_DONTWAIT) > 0)
        ;
    if (errno != EAGAIN)
        die("filling the socket");
}

static void receive_step(int many, int round)
{
    char buf[64] = "";
    struct iovec iov = { buf, sizeof(buf) };
    struct mmsghdr mm = { .msg_hdr = { .msg_iov = &iov, .msg_iovlen = 1 } };
    int fd[2], err;
    long ret;

    pair(SOCK_DGRAM, fd);
    arm(FEED, fd[1]);
    if (many)
        ret = recvmmsg(fd[0], &mm, 1, 0, NULL);
    else
        ret = recvmsg(fd[0], &mm.msg_hdr, 0);
    err = errno;
    disarm();
    verdict(many ? "recvmmsg" : "recvmsg ", round, ret, err, many ? 1 : (long)sizeof(TEXT),
            !strncmp(buf, TEXT, sizeof(TEXT)));
    close(fd[0]);
    close(fd[1]);
}

static void send_step(int many, int round)
{
    char buf[64] = TEXT, got[64] = "";
    struct iovec iov = { buf, sizeof(TEXT) };
    struct mmsghdr mm = { .msg_hdr = { .msg_iov = &iov, .msg_iovlen = 1 } };
    int fd[2], err;
    long ret;

    pair(SOCK_DGRAM, fd);
    fill(fd[0]);
    arm(DRAIN, fd[1]);
    if (many)
        ret = sendmmsg(fd[0], &mm, 1, 0);
    else
        ret = sendmsg(fd[0], &mm.msg_hdr, 0);
    err = errno;
    disarm();
    /* the handler drained everything else: what is left in the queue is this message */
    if (ret > 0 && recv(fd[1], got, sizeof(got), MSG_DONTWAIT) < 0)
        got[0] = '\0';
    verdict(many ? "sendmmsg" : "sendmsg ", round, ret, err, many ? 1 : (long)sizeof(TEXT),
            !strncmp(got, TEXT, sizeof(TEXT)));
    close(fd[0]);
    close(fd[1]);
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 20;
    struct sigaction sa;

    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("restartmove: PID %d. Migrate it now, you have %d seconds.\n", getpid(), seconds);
    for (int i = 0; i < seconds; i++)
        sleep(1);
    printf("running...\n");

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sa.sa_flags = SA_RESTART | SA_NODEFER;      /* SA_NODEFER: the hang guard must reach a stuck handler too */
    if (sigaction(SIGALRM, &sa, NULL))
        die("sigaction");

    for (int round = 1; round <= ROUNDS; round++) {
        receive_step(0, round);
        receive_step(1, round);
        send_step(0, round);
        send_step(1, round);
    }

    printf("%s (%d steps, %d failed)\n", fails ? "FAILED" : "ALL OK", stepno, fails);
    return fails != 0;
}

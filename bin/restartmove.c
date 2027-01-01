/*
 * restartmove: a blocking system call on a Ghost FD that a signal restarts must still work (MattX 0139, F1 of #94).
 *
 *   bin/restartmove [seconds=20]     migrate the printed PID during the countdown, keep it there until the end
 *
 * First the message calls: every step blocks on a socketpair. 500 ms later SIGALRM (SA_RESTART) interrupts it; the handler
 * makes the call possible (it sends the data, or it drains the full buffer) and returns. The kernel then restarts the
 * call, which must succeed. An errno such as EBADF means the restart ran with a sabotaged register.
 *
 * Then inotify_add_watch() and inotify_rm_watch() (0142). The same signal is armed, but these calls finish in
 * milliseconds: a step whose call returned before the signal says SKIP, it has tested nothing. The home node answers a
 * cancelled inotify call with its real result, so only a home node that stays silent for more than 5 s makes VM2
 * restart it; that needs the throwaway delay patch on the home node.
 *
 * The sockets and the inotify instance are created BEFORE the countdown: only then are they Ghost FDs on the remote node (a socketpair() made
 * there is local and never reaches the MattX hooks). The tool says which kind it got. Without migrating, every step
 * passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define ROUNDS 3
#define TEXT   "restartmove says hello"

enum what { FEED, DRAIN, NOTHING };

static volatile sig_atomic_t fired, feed_error;
static int peer_fd;
static enum what action;
static int fails, stepno, skipped;
static int in_fd;                /* inotify instance, created before migration */
static char watched[] = "/tmp/restartmove-XXXXXX";
static int rx[2], tx[2];        /* rx: the receive steps block on it, tx: the send steps. Created before migration */

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void on_alarm(int sig)
{
    static const char hang[] = "FAIL  the call did not come back after the signal\n";
    static char sink[4096];
    int saved = errno;

    (void)sig;
    if (++fired > 1) {
        if (write(1, hang, sizeof(hang) - 1) < 0)
            _exit(3);
        _exit(1);
    }
    if (action == NOTHING)
        return;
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

/* first signal after 500 ms (it interrupts the call), a second one "guard" seconds later is the hang guard */
static void arm(enum what a, int peer, int guard)
{
    struct itimerval it = { .it_value = { 0, 500000 }, .it_interval = { guard, 0 } };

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

static void pair(int fd[2])
{
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fd))
        die("socketpair");
}

/* a step that failed can leave its data behind: the next one would not block */
static void drain(int fd[2])
{
    char buf[4096];

    for (int i = 0; i < 2; i++)
        while (recv(fd[i], buf, sizeof(buf), MSG_DONTWAIT) > 0)
            ;
}

/* a Ghost FD is a proxy file of MattX; on the home node (or without MattX) the link reads socket:[inode] */
static int is_ghost(int fd)
{
    char path[64], link[128] = "";

    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    if (readlink(path, link, sizeof(link) - 1) < 0)
        die("readlink(/proc/self/fd)");
    return strstr(link, "mattx") != NULL;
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
    int err;
    long ret;

    drain(rx);
    arm(FEED, rx[1], 10);
    if (many)
        ret = recvmmsg(rx[0], &mm, 1, 0, NULL);
    else
        ret = recvmsg(rx[0], &mm.msg_hdr, 0);
    err = errno;
    disarm();
    verdict(many ? "recvmmsg" : "recvmsg ", round, ret, err, many ? 1 : (long)sizeof(TEXT),
            !strncmp(buf, TEXT, sizeof(TEXT)));
}

static void send_step(int many, int round)
{
    char buf[64] = TEXT, got[64] = "";
    struct iovec iov = { buf, sizeof(TEXT) };
    struct mmsghdr mm = { .msg_hdr = { .msg_iov = &iov, .msg_iovlen = 1 } };
    int err;
    long ret;

    drain(tx);
    fill(tx[0]);
    arm(DRAIN, tx[1], 10);
    if (many)
        ret = sendmmsg(tx[0], &mm, 1, 0);
    else
        ret = sendmsg(tx[0], &mm.msg_hdr, 0);
    err = errno;
    disarm();
    /* the handler drained everything else: what is left in the queue is this message */
    if (ret > 0 && recv(tx[1], got, sizeof(got), MSG_DONTWAIT) < 0)
        got[0] = '\0';
    verdict(many ? "sendmmsg" : "sendmsg ", round, ret, err, many ? 1 : (long)sizeof(TEXT),
            !strncmp(got, TEXT, sizeof(TEXT)));
}

static void inotify_verdict(const char *call, int round, long ret, int err, int ok)
{
    ++stepno;
    if (ok && !fired) {
        printf("SKIP  %2d  %s (round %d): the call finished before the signal, nothing restarted\n", stepno, call, round);
        skipped++;
    } else if (ok) {
        printf("PASS  %2d  %s, interrupted and restarted (round %d)\n", stepno, call, round);
    } else {
        printf("FAIL  %2d  %s (round %d)  (returned %ld%s%s, signal handler ran %d times)\n", stepno, call, round, ret,
               ret < 0 ? " " : "", ret < 0 ? strerror(err) : "", (int)fired);
        fails++;
    }
    fflush(stdout);
}

static void inotify_steps(int round)
{
    int wd, err;
    long ret;

    arm(NOTHING, -1, 30);
    ret = inotify_add_watch(in_fd, watched, IN_MODIFY);
    err = errno;
    disarm();
    inotify_verdict("inotify_add_watch", round, ret, err, ret > 0);

    wd = inotify_add_watch(in_fd, watched, IN_MODIFY);  /* not interrupted: the watch the next call removes */
    if (wd < 0)
        die("inotify_add_watch");
    arm(NOTHING, -1, 30);
    ret = inotify_rm_watch(in_fd, wd);
    err = errno;
    disarm();
    inotify_verdict("inotify_rm_watch ", round, ret, err, ret == 0);
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 20;
    struct sigaction sa;
    int ghost, tmp;

    setvbuf(stdout, NULL, _IOLBF, 0);
    pair(rx);
    pair(tx);
    in_fd = inotify_init1(0);
    if (in_fd < 0)
        die("inotify_init1");
    tmp = mkstemp(watched);
    if (tmp < 0)
        die("mkstemp");
    close(tmp);
    printf("restartmove: PID %d. Migrate it now, you have %d seconds.\n", getpid(), seconds);
    for (int i = 0; i < seconds; i++)
        sleep(1);
    ghost = is_ghost(rx[0]) && is_ghost(tx[0]) && is_ghost(in_fd);
    printf("running on %s\n", ghost ? "Ghost FDs (migrated)" :
           "LOCAL FDs: not migrated, this run says nothing about the MattX hooks");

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

    for (int round = 1; round <= ROUNDS; round++)
        inotify_steps(round);

    unlink(watched);
    printf("%s (%d steps, %d failed, %d skipped, %s)\n", fails ? "FAILED" : "ALL OK", stepno, fails, skipped,
           ghost ? "Ghost FDs" : "LOCAL FDs only");
    return fails != 0;
}

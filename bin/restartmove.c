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
 * Last, 23 path calls (0146). Their hooks only take part with MATTXFS_ENABLED=false; in the default mode those steps
 * say SKIP. They too finish before the signal, so only the throwaway delay patch on the home node (1 s in the path
 * kworkers) makes VM2 restart them.
 *
 *   bin/restartmove thread [seconds=20]   (0155, F2) only the path calls and two openat() calls, all from a SECOND
 * thread, without signals: a thread that is not hooked runs them on the remote node's own filesystem. Meaningful with
 * MATTXFS_ENABLED=false only (with MattXFS no hook is involved and everything passes).
 *
 * The sockets, the inotify instance and every file the path calls work on are created BEFORE the countdown: only then are they Ghost FDs on the remote node (a socketpair() made
 * there is local and never reaches the MattX hooks). The tool says which kind it got. Without migrating, every step
 * passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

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

/* for the calls that finish by themselves: round 0 = the call is tested only once */
static void short_verdict(const char *call, int round, long ret, int err, int ok)
{
    char which[16] = "";

    if (round)
        snprintf(which, sizeof(which), " (round %d)", round);
    ++stepno;
    if (ok && !fired) {
        printf("SKIP  %2d  %s%s: the call finished before the signal, nothing restarted\n", stepno, call, which);
        skipped++;
    } else if (ok) {
        printf("PASS  %2d  %s, interrupted and restarted%s\n", stepno, call, which);
    } else {
        printf("FAIL  %2d  %s%s  (returned %ld%s%s, signal handler ran %d times)\n", stepno, call, which, ret,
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
    short_verdict("inotify_add_watch", round, ret, err, ret > 0);

    wd = inotify_add_watch(in_fd, watched, IN_MODIFY);  /* not interrupted: the watch the next call removes */
    if (wd < 0)
        die("inotify_add_watch");
    arm(NOTHING, -1, 30);
    ret = inotify_rm_watch(in_fd, wd);
    err = errno;
    disarm();
    short_verdict("inotify_rm_watch ", round, ret, err, ret == 0);
}

/* ---- the path calls ------------------------------------------------------------------------------------------ */

static char dir[] = "/tmp/restartmove-dir-XXXXXX";
static int dfd, cdfd;           /* the scratch directory and the fchdir() target, opened before migration */

static const char *const files[] = { "unlink", "unlinkat", "rename", "renameat", "renameat2", "source", "chmod",
                                     "fchmodat", "fchmodat2", "chown", "lchown", "fchownat", "truncate", "utimensat" };
static const char *const dirs[] = { "rmdir", "chdir", "fchdir" };
static const char *const made[] = { "mkdir", "mkdirat", "rename.new", "renameat.new", "renameat2.new", "link",
                                    "linkat", "symlink", "symlinkat" };

/* the full name of an entry of the scratch directory; a few buffers, so two of them fit in one call */
static const char *in_dir(const char *name)
{
    static char buf[4][128];
    static int i;

    i = (i + 1) % 4;
    snprintf(buf[i], sizeof(buf[i]), "%s/%s", dir, name);
    return buf[i];
}

static void path_setup(void)
{
    if (!mkdtemp(dir))
        die("mkdtemp");
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        int fd = open(in_dir(files[i]), O_CREAT | O_EXCL | O_WRONLY, 0600);

        if (fd < 0 || write(fd, "0123456789", 10) != 10)
            die(files[i]);
        close(fd);
    }
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        if (mkdir(in_dir(dirs[i]), 0700))
            die(dirs[i]);
    dfd = open(dir, O_RDONLY | O_DIRECTORY);
    cdfd = open(in_dir("fchdir"), O_RDONLY | O_DIRECTORY);
    if (dfd < 0 || cdfd < 0)
        die("open(directory)");
}

static void path_cleanup(void)
{
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++)
        unlink(in_dir(files[i]));
    for (size_t i = 0; i < sizeof(made) / sizeof(made[0]); i++)
        if (unlink(in_dir(made[i])))
            rmdir(in_dir(made[i]));
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        rmdir(in_dir(dirs[i]));
    rmdir(dir);
}

static int there(const char *name)
{
    struct stat st;

    return !lstat(in_dir(name), &st);
}

static int mode_is(const char *name, mode_t mode)
{
    struct stat st;

    return !stat(in_dir(name), &st) && (st.st_mode & 07777) == mode;
}

static int cwd_is(const char *want)
{
    char buf[256];

    return getcwd(buf, sizeof(buf)) && !strcmp(buf, want);
}

static int threaded;            /* 0155: the calls come from a second thread, no signal is armed */

static void thread_verdict(const char *call, long ret, int err, int ok)
{
    printf("%s  %2d  %s from the second thread", ok ? "PASS" : "FAIL", ++stepno, call);
    if (!ok)
        printf("  (returned %ld, %s)", ret, ret < 0 ? strerror(err) : "but the home node does not show it");
    printf("\n");
    fails += !ok;
}

/* one call with the signal armed; "done" is checked afterwards, without a signal */
#define STEP(name, call, done)                                          \
    do {                                                                \
        long ret_;                                                      \
        int err_;                                                       \
                                                                        \
        if (!threaded)                                                  \
            arm(NOTHING, -1, 30);                                       \
        ret_ = (call);                                                  \
        err_ = errno;                                                   \
        if (threaded) {                                                 \
            thread_verdict(name, ret_, err_, ret_ >= 0 && (done));      \
        } else {                                                        \
            disarm();                                                   \
            short_verdict(name, 0, ret_, err_, ret_ >= 0 && (done));    \
        }                                                               \
    } while (0)

static void path_steps(void)
{
    struct timespec times[2] = { { 1000000, 0 }, { 2000000, 0 } };
    char before[256], after[256];
    struct stat st;
    uid_t uid = getuid();
    gid_t gid = getgid();

    STEP("unlink", syscall(SYS_unlink, in_dir("unlink")), !there("unlink"));
    STEP("unlinkat", syscall(SYS_unlinkat, dfd, "unlinkat", 0), !there("unlinkat"));
    STEP("rmdir", syscall(SYS_rmdir, in_dir("rmdir")), !there("rmdir"));
    STEP("mkdir", syscall(SYS_mkdir, in_dir("mkdir"), 0700), there("mkdir"));
    STEP("mkdirat", syscall(SYS_mkdirat, dfd, "mkdirat", 0700), there("mkdirat"));
    STEP("rename", syscall(SYS_rename, in_dir("rename"), in_dir("rename.new")), there("rename.new"));
    STEP("renameat", syscall(SYS_renameat, dfd, "renameat", dfd, "renameat.new"), there("renameat.new"));
    STEP("renameat2", syscall(SYS_renameat2, dfd, "renameat2", dfd, "renameat2.new", 0), there("renameat2.new"));
    STEP("link", syscall(SYS_link, in_dir("source"), in_dir("link")), there("link"));
    STEP("linkat", syscall(SYS_linkat, dfd, "source", dfd, "linkat", 0), there("linkat"));
    STEP("symlink", syscall(SYS_symlink, "source", in_dir("symlink")), there("symlink"));
    STEP("symlinkat", syscall(SYS_symlinkat, "source", dfd, "symlinkat"), there("symlinkat"));
    STEP("chmod", syscall(SYS_chmod, in_dir("chmod"), 0640), mode_is("chmod", 0640));
    STEP("fchmodat", syscall(SYS_fchmodat, dfd, "fchmodat", 0640), mode_is("fchmodat", 0640));
    STEP("fchmodat2", syscall(SYS_fchmodat2, dfd, "fchmodat2", 0640, 0), mode_is("fchmodat2", 0640));
    STEP("chown", syscall(SYS_chown, in_dir("chown"), uid, gid), there("chown"));
    STEP("lchown", syscall(SYS_lchown, in_dir("lchown"), uid, gid), there("lchown"));
    STEP("fchownat", syscall(SYS_fchownat, dfd, "fchownat", uid, gid, 0), there("fchownat"));
    STEP("truncate", syscall(SYS_truncate, in_dir("truncate"), 3L),
         !stat(in_dir("truncate"), &st) && st.st_size == 3);
    STEP("utimensat", syscall(SYS_utimensat, dfd, "utimensat", times, 0),
         !stat(in_dir("utimensat"), &st) && st.st_mtime == 2000000);
    STEP("chdir", syscall(SYS_chdir, in_dir("chdir")), cwd_is(in_dir("chdir")));
    STEP("fchdir", syscall(SYS_fchdir, cdfd), cwd_is(in_dir("fchdir")));
    if (!getcwd(before, sizeof(before)))
        die("getcwd");
    STEP("getcwd", syscall(SYS_getcwd, after, sizeof(after)),
         !strcmp(before, after) && !strcmp(after, in_dir("fchdir")));
}

/* 0155: the descriptor must read the home file; it is closed again */
static int reads_source(long fd)
{
    char buf[16] = { 0 };
    int ok = fd >= 0 && read((int)fd, buf, 10) == 10 && !memcmp(buf, "0123456789", 10);

    if (fd >= 0)
        close((int)fd);
    return ok;
}

/* 0155 */
static void *thread_steps(void *arg)
{
    long fd;

    (void)arg;
    STEP("openat, full path", fd = syscall(SYS_openat, AT_FDCWD, in_dir("source"), O_RDONLY), reads_source(fd));
    STEP("openat below a directory fd", fd = syscall(SYS_openat, dfd, "source", O_RDONLY), reads_source(fd));
    path_steps();
    return NULL;
}

int main(int argc, char **argv)
{
    int seconds = 20;
    struct sigaction sa;
    int ghost, tmp;

    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "thread"))
            threaded = 1;
        else
            seconds = atoi(argv[i]);
    }
    pair(rx);
    pair(tx);
    in_fd = inotify_init1(0);
    if (in_fd < 0)
        die("inotify_init1");
    tmp = mkstemp(watched);
    if (tmp < 0)
        die("mkstemp");
    close(tmp);
    path_setup();
    printf("restartmove: PID %d. Migrate it now, you have %d seconds.\n", getpid(), seconds);
    for (int i = 0; i < seconds; i++)
        sleep(1);
    ghost = is_ghost(rx[0]) && is_ghost(tx[0]) && is_ghost(in_fd);
    printf("running on %s\n", ghost ? "Ghost FDs (migrated)" :
           "LOCAL FDs: not migrated, this run says nothing about the MattX hooks");

    if (threaded) {
        pthread_t th;

        if (pthread_create(&th, NULL, thread_steps, NULL))
            die("pthread_create");
        pthread_join(th, NULL);
    } else {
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
        path_steps();
    }

    path_cleanup();
    unlink(watched);
    printf("%s (%d steps, %d failed, %d skipped, %s)\n", fails ? "FAILED" : "ALL OK", stepno, fails, skipped,
           ghost ? "Ghost FDs" : "LOCAL FDs only");
    return fails != 0;
}

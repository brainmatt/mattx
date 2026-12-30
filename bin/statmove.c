/*
 * statmove: files, pipes and sockets that were open before the migration (MattX 0120): what fstat() says about them and
 * what can be set through them. Times and device number (0121), ftruncate() (0122), set-uid bit and size limit (0123).
 *
 *   bin/statmove [seconds=30]   migrate during the first countdown, recall during the second
 *
 * Run it from a directory it can write to. Without migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails, stepno;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, step, !ok ? "  (" : "", ok ? "" : detail, !ok ? ")" : "");
    fflush(stdout);
    fails += !ok;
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

static char detail[200];
static volatile sig_atomic_t xfsz;

static void on_xfsz(int sig) { (void)sig; xfsz++; }

/* fstat() of fd: a regular file, this inode, this size? */
static int file_is(int fd, ino_t ino, off_t size)
{
    struct stat st;

    if (fstat(fd, &st)) {
        snprintf(detail, sizeof(detail), "%s", strerror(errno));
        return 0;
    }
    snprintf(detail, sizeof(detail), "type %o, inode %lu, size %ld; expected a file, %lu, %ld", st.st_mode & S_IFMT,
             (unsigned long)st.st_ino, (long)st.st_size, (unsigned long)ino, (long)size);
    return S_ISREG(st.st_mode) && st.st_ino == ino && st.st_size == size;
}

static int type_is(int fd, mode_t type)
{
    struct stat st;

    if (fstat(fd, &st)) {
        snprintf(detail, sizeof(detail), "%s", strerror(errno));
        return 0;
    }
    snprintf(detail, sizeof(detail), "type %o instead of %o", st.st_mode & S_IFMT, type);
    return (st.st_mode & S_IFMT) == type;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    struct timespec when[2] = { { 0, UTIME_OMIT }, { 1000000000, 0 } };
    char name[64], block[1000];
    int rw, ro, copy, pipefd[2], sock[2], rc;
    struct stat before, st;

    setvbuf(stdout, NULL, _IOLBF, 0);
    snprintf(name, sizeof(name), "statmove-%d.tmp", (int)getpid());
    memset(block, 'x', sizeof(block));
    rw = open(name, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (rw < 0 || write(rw, block, sizeof(block)) != sizeof(block))
        die(name);
    ro = open(name, O_RDONLY);
    if (ro < 0 || pipe(pipefd) || socketpair(AF_UNIX, SOCK_STREAM, 0, sock) || fstat(rw, &before))
        die("setup");

    printf("statmove PID %d\n", (int)getpid());
    countdown("MIGRATE it now:", secs);
    printf("-- away --\n");

    verdict("fstat() of a file open for writing", file_is(rw, before.st_ino, 1000), detail);
    verdict("fstat() of a file open for reading", file_is(ro, before.st_ino, 1000), detail);
    rc = fstat(rw, &st);
    snprintf(detail, sizeof(detail), "%s: mtime %ld, ctime %ld, device %lu; expected %ld, %ld, %lu",
             rc ? strerror(errno) : "differs", rc ? 0L : (long)st.st_mtime, rc ? 0L : (long)st.st_ctime,
             rc ? 0UL : (unsigned long)st.st_dev, (long)before.st_mtime, (long)before.st_ctime, (unsigned long)before.st_dev);
    verdict("fstat() shows the times and the device it had",
            !rc && st.st_dev == before.st_dev && st.st_mtim.tv_sec == before.st_mtim.tv_sec &&
            st.st_mtim.tv_nsec == before.st_mtim.tv_nsec && st.st_ctim.tv_sec == before.st_ctim.tv_sec &&
            st.st_ctim.tv_nsec == before.st_ctim.tv_nsec, detail);
    sleep(1);
    if (write(rw, block, 500) != 500)
        die("write");
    verdict("fstat() sees what was written since", file_is(rw, before.st_ino, 1500), detail);
    rc = fstat(rw, &st);
    snprintf(detail, sizeof(detail), "mtime %ld, before the write %ld", rc ? 0L : (long)st.st_mtime, (long)before.st_mtime);
    verdict("fstat() sees the time of that write", !rc && st.st_mtime > before.st_mtime, detail);
    off_t end = lseek(rw, 0, SEEK_END);
    snprintf(detail, sizeof(detail), "%ld", (long)end);
    verdict("lseek(SEEK_END)", end == 1500, detail);
    copy = dup(rw);
    verdict("fstat() of a dup()", copy >= 0 && file_is(copy, before.st_ino, 1500), detail);
    verdict("fstat() of a pipe says pipe", type_is(pipefd[0], S_IFIFO), detail);
    verdict("fstat() of a socket says socket", type_is(sock[0], S_IFSOCK), detail);

    rc = fchmod(rw, 0600);
    if (!rc)
        rc = stat(name, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "the mode did not change");
    verdict("fchmod(), seen by path", !rc && (st.st_mode & 07777) == 0600, detail);
    rc = fchown(rw, getuid(), getgid());
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("fchown() to the owner it has", !rc, detail);
    rc = ftruncate(rw, 200);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    if (!rc)
        verdict("ftruncate()", file_is(rw, before.st_ino, 200), detail);
    else
        verdict("ftruncate()", 0, detail);
    rc = ftruncate(rw, 5000);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    if (!rc)
        verdict("ftruncate() to a bigger size", file_is(rw, before.st_ino, 5000), detail);
    else
        verdict("ftruncate() to a bigger size", 0, detail);
    rc = fchmod(rw, 0400);
    if (!rc)
        rc = ftruncate(rw, 300);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("ftruncate() after fchmod(0400): the descriptor stays writable", !rc, detail);
    if (fchmod(rw, 0600))
        printf("      (fchmod back to 0600: %s)\n", strerror(errno));
    errno = 0;
    rc = ftruncate(ro, 10);
    snprintf(detail, sizeof(detail), "returned %d, %s", rc, strerror(errno));
    verdict("ftruncate() of a read-only descriptor: EINVAL", rc == -1 && errno == EINVAL, detail);
    errno = 0;
    rc = ftruncate(pipefd[1], 10);
    snprintf(detail, sizeof(detail), "returned %d, %s", rc, strerror(errno));
    verdict("ftruncate() of a pipe: EINVAL", rc == -1 && errno == EINVAL, detail);
    errno = 0;
    rc = ftruncate(rw, -1);
    snprintf(detail, sizeof(detail), "returned %d, %s", rc, strerror(errno));
    verdict("ftruncate() to a negative size: EINVAL", rc == -1 && errno == EINVAL, detail);
    /* a process without CAP_FSETID loses the set-uid bit when it shortens the file, root keeps it */
    mode_t want = geteuid() ? 0 : S_ISUID;
    rc = fchmod(rw, 04755);
    if (!rc)
        rc = ftruncate(rw, 100);
    if (!rc)
        rc = stat(name, &st);
    snprintf(detail, sizeof(detail), "%s, mode %o", rc ? strerror(errno) : "wrong bit", rc ? 0 : st.st_mode & 07777);
    verdict("ftruncate() of a set-uid file: the bit goes (stays for root)", !rc && (st.st_mode & S_ISUID) == want, detail);
    if (fchmod(rw, 0600))
        printf("      (fchmod back to 0600: %s)\n", strerror(errno));

    struct rlimit old_limit, small_limit;
    signal(SIGXFSZ, on_xfsz);
    if (getrlimit(RLIMIT_FSIZE, &old_limit))
        die("getrlimit");
    small_limit = old_limit;
    small_limit.rlim_cur = 4096;
    if (setrlimit(RLIMIT_FSIZE, &small_limit))
        die("setrlimit");
    errno = 0;
    rc = ftruncate(rw, 10000);
    int err = errno;
    int inside = ftruncate(rw, 4000);
    if (setrlimit(RLIMIT_FSIZE, &old_limit))
        die("setrlimit");
    snprintf(detail, sizeof(detail), "returned %d, %s, %d signal(s)", rc, strerror(err), (int)xfsz);
    verdict("ftruncate() past the file size limit: EFBIG and SIGXFSZ", rc == -1 && err == EFBIG && xfsz == 1, detail);
    verdict("ftruncate() inside the limit still works", !inside && file_is(rw, before.st_ino, 4000), detail);

    rc = futimens(rw, when);
    if (!rc)
        rc = fstat(rw, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "the time did not change");
    verdict("futimens(), seen by fstat()", !rc && st.st_mtime == 1000000000, detail);

    /* what the file is now, whatever the steps above managed to do */
    if (stat(name, &st))
        die("stat");
    off_t size_away = st.st_size;

    countdown("RECALL it now:", secs);
    printf("-- back home --\n");

    verdict("back home: fstat() agrees on the size", file_is(rw, before.st_ino, size_away), detail);
    rc = stat(name, &st);
    snprintf(detail, sizeof(detail), "mode %o, time %ld", rc ? 0 : st.st_mode & 07777, rc ? 0L : (long)st.st_mtime);
    verdict("back home: mode and time are there", !rc && (st.st_mode & 07777) == 0600 && st.st_mtime == 1000000000,
            detail);
    verdict("back home: pipe and socket are still what they were",
            type_is(pipefd[0], S_IFIFO) && type_is(sock[0], S_IFSOCK), detail);

    unlink(name);
    printf("%s: %d of %d steps failed\n", fails ? "FAILED" : "ALL OK", fails, stepno);
    return fails ? 1 : 0;
}

/*
 * pathmove: the calls that name a file, for MattX without MattXFS (MATTXFS_ENABLED=false, MattX 0124 - 0129): after the
 * migration they must answer from the home node. Also lseek() and fsync() of a file opened before.
 *
 *   bin/pathmove [seconds=30]   migrate during the first countdown, recall during the second
 *
 * Run it from a directory it can write to, one that does NOT exist on the other node (so that nothing can pass by
 * finding a local file). Without migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif

static int fails, stepno;
static char detail[300];

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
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

/* the call must have failed with this errno */
static int fails_with(long rc, int want)
{
    int got = errno;

    snprintf(detail, sizeof(detail), "returned %ld, %s; expected -1, %s", rc, rc == -1 ? strerror(got) : "-",
             strerror(want));
    return rc == -1 && got == want;
}

static int succeeds(long rc)
{
    snprintf(detail, sizeof(detail), "returned %ld, %s", rc, rc < 0 ? strerror(errno) : "unexpected value");
    return rc == 0;
}

/* what a stat-like call said, against what the home node said before the migration */
static int same_file(int rc, const struct stat *st, const struct stat *want)
{
    if (rc) {
        snprintf(detail, sizeof(detail), "%s", strerror(errno));
        return 0;
    }
    snprintf(detail, sizeof(detail), "dev %lu ino %lu mode %o size %ld mtime %ld; expected %lu %lu %o %ld %ld",
             (unsigned long)st->st_dev, (unsigned long)st->st_ino, st->st_mode, (long)st->st_size, (long)st->st_mtime,
             (unsigned long)want->st_dev, (unsigned long)want->st_ino, want->st_mode, (long)want->st_size,
             (long)want->st_mtime);
    return st->st_dev == want->st_dev && st->st_ino == want->st_ino && st->st_mode == want->st_mode &&
           st->st_size == want->st_size && st->st_mtime == want->st_mtime && st->st_uid == want->st_uid &&
           st->st_gid == want->st_gid && st->st_nlink == want->st_nlink;
}

static int same_statx(int rc, const struct statx *s, const struct stat *want)
{
    if (rc) {
        snprintf(detail, sizeof(detail), "%s", strerror(errno));
        return 0;
    }
    snprintf(detail, sizeof(detail), "ino %llu mode %o size %llu mtime %lld; expected %lu %o %ld %ld",
             (unsigned long long)s->stx_ino, s->stx_mode, (unsigned long long)s->stx_size,
             (long long)s->stx_mtime.tv_sec, (unsigned long)want->st_ino, want->st_mode, (long)want->st_size,
             (long)want->st_mtime);
    return s->stx_ino == want->st_ino && s->stx_mode == want->st_mode && (off_t)s->stx_size == want->st_size &&
           s->stx_mtime.tv_sec == want->st_mtime;
}

static int same_fs(int rc, const struct statfs *a, const struct statfs *b)
{
    if (rc) {
        snprintf(detail, sizeof(detail), "%s", strerror(errno));
        return 0;
    }
    snprintf(detail, sizeof(detail), "type %lx bsize %ld blocks %lu; expected %lx %ld %lu", (long)a->f_type,
             (long)a->f_bsize, (unsigned long)a->f_blocks, (long)b->f_type, (long)b->f_bsize, (unsigned long)b->f_blocks);
    return a->f_type == b->f_type && a->f_bsize == b->f_bsize && a->f_blocks == b->f_blocks &&
           !memcmp(&a->f_fsid, &b->f_fsid, sizeof(a->f_fsid));
}

static int link_is(ssize_t n, const char *buf, const char *want, size_t room)
{
    size_t len = strlen(want) < room ? strlen(want) : room;

    if (n < 0) {
        snprintf(detail, sizeof(detail), "%s", strerror(errno));
        return 0;
    }
    snprintf(detail, sizeof(detail), "\"%.*s\" (%zd bytes), expected \"%.*s\"", (int)(n > 80 ? 80 : n), buf, n,
             (int)(len > 80 ? 80 : len), want);
    return (size_t)n == len && !memcmp(buf, want, len);
}

static struct stat file_ref[4];
static char names[4][16] = { "f0", "f1", "f2", "f3" };
static int wrong[4];

static void *stat_loop(void *arg)
{
    int i = (int)(long)arg, k;
    struct stat st;

    for (k = 0; k < 50; k++)
        if (stat(names[i], &st) || st.st_ino != file_ref[i].st_ino || st.st_size != file_ref[i].st_size)
            wrong[i]++;
    return NULL;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    static char top[64], longname[1000], block[8192], buf[4096], cwd[4096], target[600];
    struct stat ref, lref, dref, nref, st, longref;
    struct statfs fsref, fs;
    struct statx sx;
    pthread_t th[4];
    int opened, copy, dirfd, rootish = geteuid() == 0;
    long i;

    setvbuf(stdout, NULL, _IOLBF, 0);
    memset(block, 'x', sizeof(block));
    snprintf(top, sizeof(top), "pathmove-%d.d", (int)getpid());
    if (mkdir(top, 0755) || chdir(top) || !getcwd(cwd, sizeof(cwd)))
        die(top);

    /* file (1234 bytes), a link to it, a file without any permission, four more, and a path longer than 256 bytes */
    int fd = open("file", O_CREAT | O_WRONLY, 0640);
    if (fd < 0 || write(fd, block, 1234) != 1234 || fchmod(fd, 0640) || close(fd) || symlink("file", "link"))
        die("file");
    fd = open("locked", O_CREAT | O_WRONLY, 0);
    if (fd < 0 || close(fd))
        die("locked");
    for (i = 0; i < 4; i++) {
        fd = open(names[i], O_CREAT | O_WRONLY, 0644);
        if (fd < 0 || write(fd, block, 100 * (i + 1)) != 100 * (i + 1) || close(fd) || stat(names[i], &file_ref[i]))
            die(names[i]);
    }
    for (i = 0; i < 3; i++) {
        memset(longname + strlen(longname), 'a' + i, 120);
        if (mkdir(longname, 0755))
            die("long directory");
        strcat(longname, "/");
    }
    strcat(longname, "deep");
    fd = open(longname, O_CREAT | O_WRONLY, 0644);
    if (fd < 0 || write(fd, block, 77) != 77 || close(fd) || symlink(longname, "longlink"))
        die("long file");
    snprintf(target, sizeof(target), "%s", longname);
    opened = open("opened", O_CREAT | O_RDWR, 0644);
    if (opened < 0 || write(opened, block, 3000) != 3000)
        die("opened");
    if (stat("file", &ref) || lstat("link", &lref) || stat(".", &dref) || stat(longname, &longref) ||
        stat("locked", &nref) || statfs(".", &fsref))
        die("reference");

    printf("pathmove PID %d in %s\n", (int)getpid(), cwd);
    countdown("MIGRATE it now:", secs);
    printf("-- away --\n");

    /* 0124: lseek() and fsync() of a file opened before */
    verdict("lseek(SEEK_SET) and SEEK_CUR", lseek(opened, 100, SEEK_SET) == 100 && lseek(opened, 5, SEEK_CUR) == 105 &&
            (snprintf(detail, sizeof(detail), "wrong offset"), 1));
    verdict("lseek(SEEK_END)", lseek(opened, -10, SEEK_END) == 2990 && (snprintf(detail, sizeof(detail), "wrong offset"), 1));
    verdict("lseek() before the start: EINVAL", fails_with(lseek(opened, -1, SEEK_SET), EINVAL));
    copy = fcntl(opened, F_DUPFD, 500);
    verdict("fsync()", succeeds(fsync(opened)));
    verdict("fsync() of a dup()", copy >= 0 && succeeds(fsync(copy)));
    close(copy);

    /* 0125: statfs() */
    verdict("statfs()", same_fs(statfs(".", &fs), &fs, &fsref));
    verdict("statfs() of a path longer than 256 bytes", same_fs(statfs(longname, &fs), &fs, &fsref));
    verdict("statfs() of a missing file: ENOENT", fails_with(statfs("missing", &fs), ENOENT));
    verdict("statfs() into a bad buffer: EFAULT", fails_with(syscall(SYS_statfs, ".", (void *)1), EFAULT));

    /* 0126: stat(), lstat(), fstatat(), statx() */
    verdict("stat()", same_file(stat("file", &st), &st, &ref));
    verdict("stat() follows a link", same_file(stat("link", &st), &st, &ref));
    verdict("lstat() does not", same_file(lstat("link", &st), &st, &lref));
    verdict("stat() of a path longer than 256 bytes", same_file(stat(longname, &st), &st, &longref));
    verdict("fstatat(AT_FDCWD, \"\", AT_EMPTY_PATH) is the working directory",
            same_file(fstatat(AT_FDCWD, "", &st, AT_EMPTY_PATH), &st, &dref) || st.st_ino == dref.st_ino);
    dirfd = open(".", O_RDONLY | O_DIRECTORY);
    verdict("fstatat() relative to a directory opened after the migration",
            dirfd >= 0 && same_file(fstatat(dirfd, "file", &st, 0), &st, &ref));
    verdict("stat() of a missing file: ENOENT", fails_with(stat("missing", &st), ENOENT));
    verdict("stat() below a file: ENOTDIR", fails_with(stat("file/x", &st), ENOTDIR));
    verdict("fstatat() with unknown flags: EINVAL", fails_with(fstatat(AT_FDCWD, "file", &st, 0x40000), EINVAL));
    verdict("statx()", same_statx(statx(AT_FDCWD, "file", 0, STATX_BASIC_STATS, &sx), &sx, &ref));
    verdict("statx() relative to the directory",
            same_statx(statx(dirfd, "link", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &sx), &sx, &lref));
    fd = open("file", O_RDONLY);
    verdict("statx() of a descriptor", fd >= 0 && same_statx(statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx), &sx, &ref));
    close(fd);

    /* 0127: access(), faccessat(), faccessat2() */
    verdict("access()", succeeds(syscall(SYS_access, "file", R_OK | W_OK)));
    verdict("access(X_OK) without an x bit: EACCES", fails_with(syscall(SYS_access, "file", X_OK), EACCES));
    verdict("access() of a missing file: ENOENT", fails_with(syscall(SYS_access, "missing", F_OK), ENOENT));
    verdict("faccessat()", succeeds(syscall(SYS_faccessat, dirfd, "file", R_OK)));
    verdict("faccessat2(AT_EACCESS)", succeeds(syscall(SYS_faccessat2, AT_FDCWD, "link", R_OK, AT_EACCESS)));
    verdict("access() with a bad mode: EINVAL", fails_with(syscall(SYS_access, "file", 0100), EINVAL));
    verdict("access() of a file without permissions (root may)",
            rootish ? succeeds(syscall(SYS_access, "locked", R_OK)) : fails_with(syscall(SYS_access, "locked", R_OK), EACCES));

    /* 0128: readlink(), readlinkat() */
    verdict("readlink()", link_is(syscall(SYS_readlink, "link", buf, sizeof(buf)), buf, "file", sizeof(buf)));
    verdict("readlink() into a small buffer cuts", link_is(syscall(SYS_readlink, "link", buf, 2), buf, "file", 2));
    verdict("readlinkat() relative to the directory", link_is(readlinkat(dirfd, "link", buf, sizeof(buf)), buf, "file", sizeof(buf)));
    verdict("readlink() of a long target", link_is(readlink("longlink", buf, sizeof(buf)), buf, target, sizeof(buf)));
    verdict("readlink() of /proc/self/cwd", link_is(readlink("/proc/self/cwd", buf, sizeof(buf)), buf, cwd, sizeof(buf)));
    verdict("stat() of a file through /proc/self/cwd", same_file(stat("/proc/self/cwd/file", &st), &st, &ref));
    verdict("readlink() of a file that is no link: EINVAL", fails_with(readlink("file", buf, sizeof(buf)), EINVAL));
    verdict("readlink() into a bad buffer: EFAULT", fails_with(syscall(SYS_readlink, "link", (void *)1, 10), EFAULT));

    /* all of it from several threads at once */
    for (i = 0; i < 4; i++)
        if (pthread_create(&th[i], NULL, stat_loop, (void *)i))
            die("pthread_create");
    for (i = 0; i < 4; i++)
        pthread_join(th[i], NULL);
    snprintf(detail, sizeof(detail), "wrong answers per thread: %d %d %d %d", wrong[0], wrong[1], wrong[2], wrong[3]);
    verdict("stat() from 4 threads, 50 times each", !(wrong[0] | wrong[1] | wrong[2] | wrong[3]));
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (i = 0; i < 20; i++)
        if (stat("file", &st))
            break;
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ms = ((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6) / 20;
    printf("      (%.2f ms per stat())\n", ms);
    snprintf(detail, sizeof(detail), "%.1f ms", ms);
    verdict("a call takes less than 20 ms", ms < 20);
    close(dirfd);

    countdown("RECALL it now:", secs);
    printf("-- back home --\n");

    verdict("back home: the file offset", lseek(opened, 0, SEEK_CUR) == 2990 &&
            (snprintf(detail, sizeof(detail), "wrong offset"), 1));
    verdict("back home: stat()", same_file(stat("file", &st), &st, &ref));

    close(opened);
    unlink("opened"); unlink("link"); unlink("file"); unlink("locked"); unlink("longlink"); unlink(longname);
    for (i = 0; i < 4; i++)
        unlink(names[i]);
    for (i = 3; i > 0; i--) {
        longname[i * 121 - 1] = '\0';
        rmdir(longname);
    }
    if (!chdir(".."))
        rmdir(top);
    printf("%s: %d of %d steps failed\n", fails ? "FAILED" : "ALL OK", fails, stepno);
    return fails ? 1 : 0;
}

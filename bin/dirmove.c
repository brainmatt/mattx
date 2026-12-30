/*
 * dirmove: directories that were open before the migration: getdents64 (MattX 0117), everything else (0118).
 *
 * Setting mode and times of a directory (0119) is checked by path and by descriptor, away and back home.
 *
 *   bin/dirmove [seconds=30]   migrate during the first countdown, recall during the second
 *
 * Run it from a directory it can write to. Every name must show up exactly once. Without migrating, every step
 * passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define FILES 2000
#define THREADS 4

struct ent {
    uint64_t ino;
    int64_t off;
    unsigned short reclen;
    unsigned char type;
    char name[];
};

static int fails, stepno;
static char dirname_[64];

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

static long gd(int fd, void *buf, unsigned int size) { return syscall(SYS_getdents64, fd, buf, size); }

struct seen { unsigned char n[FILES]; int bad; };

/* one getdents64 call: -1 error (errno), 0 end, else the bytes */
static long one_call(int fd, unsigned int size, struct seen *s)
{
    char buf[32768] __attribute__((aligned(8)));
    long got = gd(fd, buf, size);

    for (long at = 0; at < got; ) {
        struct ent *e = (struct ent *)(buf + at);
        int i;

        if (e->name[0] == 'f' && sscanf(e->name + 1, "%d", &i) == 1 && i >= 0 && i < FILES) {
            if (s->n[i] < 255)
                s->n[i]++;
        } else if (strcmp(e->name, ".") && strcmp(e->name, "..")) {
            s->bad++;
        }
        if (!e->reclen) {
            s->bad++;
            break;
        }
        at += e->reclen;
    }
    return got;
}

static int exact(const struct seen *s, char *detail, size_t size)
{
    int missing = 0, twice = 0;

    for (int i = 0; i < FILES; i++) {
        missing += !s->n[i];
        twice += s->n[i] > 1;
    }
    snprintf(detail, size, "%d missing, %d seen twice, %d garbage", missing, twice, s->bad);
    return !missing && !twice && !s->bad;
}

/* read what is left of fd into s: 1 if it ends cleanly */
static int drain(int fd, unsigned int size, struct seen *s)
{
    long got;

    while ((got = one_call(fd, size, s)) > 0)
        ;
    return got == 0;
}

static int full(int fd, unsigned int size, char *detail, size_t dsize)
{
    struct seen s = { { 0 }, 0 };

    if (!drain(fd, size, &s)) {
        snprintf(detail, dsize, "getdents64: %s", strerror(errno));
        return 0;
    }
    return exact(&s, detail, dsize);
}

struct reader { int fd, ok; char detail[96]; };

static void *reader(void *arg)
{
    struct reader *r = arg;

    r->ok = 1;
    for (int pass = 0; pass < 3 && r->ok; pass++) {
        lseek(r->fd, 0, SEEK_SET);
        r->ok = full(r->fd, 1024, r->detail, sizeof(r->detail));
    }
    return NULL;
}

static volatile int stop_loop;
static int loop_passes, loop_bad;
static char loop_detail[96];

/* reads the whole directory again and again while the process is recalled */
static void *looper(void *arg)
{
    int fd = *(int *)arg;

    while (!stop_loop) {
        char detail[96];

        if (lseek(fd, 0, SEEK_SET) != 0 || !full(fd, 512, detail, sizeof(detail))) {
            if (!loop_bad++)
                strcpy(loop_detail, detail);
        }
        loop_passes++;
        usleep(20000);
    }
    return NULL;
}

static long raw_getdents(long fd, void *buf, long size, long *rdi_after)
{
    long ret, rdi = fd;

    __asm__ volatile("syscall" : "=a"(ret), "+D"(rdi) : "0"((long)SYS_getdents64), "S"(buf), "d"(size)
                     : "rcx", "r11", "memory");
    *rdi_after = rdi;
    return ret;
}

static int open_dir(void)
{
    int fd = open(dirname_, O_RDONLY | O_DIRECTORY);

    if (fd < 0)
        die("open directory");
    return fd;
}

/* the next name a small read returns, "" at the end or on an error */
static void next_name(int fd, char *name, size_t size)
{
    char buf[32] __attribute__((aligned(8)));
    long got = gd(fd, buf, sizeof(buf));

    snprintf(name, size, "%s", got > 0 ? ((struct ent *)buf)->name : "");
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    char path[128], detail[160], buf[4096] __attribute__((aligned(8)));
    int half, small, bad, rdonly, again, rew, timed, at, loopfd;
    struct reader readers[THREADS];
    pthread_t tid[THREADS], loop;
    struct seen s = { { 0 }, 0 };
    struct timespec a, b;
    long got, rdi;
    int ok, calls;
    char *ro;
    int shared, gone, locked, meta, dupfd = -1;
    struct stat before;
    char cwd[512], here[600], first[64], second[64], subdir[96];
    struct timespec when[2] = { { 0, UTIME_OMIT }, { 1000000000, 0 } };
    struct timespec when_fd[2] = { { 0, UTIME_OMIT }, { 1100000000, 0 } };

    setvbuf(stdout, NULL, _IOLBF, 0);
    snprintf(dirname_, sizeof(dirname_), "dirmove-%d.tmp", (int)getpid());
    if (mkdir(dirname_, 0755))
        die("mkdir");
    for (int i = 0; i < FILES; i++) {
        snprintf(path, sizeof(path), "%s/f%04d", dirname_, i);
        int fd = open(path, O_CREAT | O_WRONLY, 0644);
        if (fd < 0)
            die("create");
        close(fd);
    }
    /* all opened BEFORE the migration: these are the descriptors the home node has to serve */
    half = open_dir(); small = open_dir(); bad = open_dir(); rdonly = open_dir(); again = open_dir();
    rew = open_dir(); timed = open_dir(); at = open_dir(); loopfd = open_dir();
    for (int i = 0; i < THREADS; i++)
        readers[i].fd = open_dir();

    snprintf(subdir, sizeof(subdir), "%s-sub", dirname_);
    if (mkdir(subdir, 0700))
        die("mkdir");
    shared = open_dir(); gone = open_dir(); locked = open_dir(); meta = open_dir();
    if (fstat(meta, &before) || !getcwd(cwd, sizeof(cwd)))
        die("fstat / getcwd");

    printf("dirmove PID %d\n", (int)getpid());
    countdown("MIGRATE it now:", secs);
    printf("-- away --\n");

    /* half of one directory now, the rest after the recall */
    got = one_call(half, sizeof(buf), &s);
    for (int i = 0; got > 0 && i < 8; i++)
        got = one_call(half, sizeof(buf), &s);
    snprintf(detail, sizeof(detail), "getdents64: %s", got < 0 ? strerror(errno) : "ended early");
    verdict("read the first part of a directory", got > 0, detail);

    errno = 0;
    got = gd(small, buf, 8);
    ok = got == -1 && errno == EINVAL;
    snprintf(detail, sizeof(detail), "returned %ld, %s", got, strerror(errno));
    verdict("a buffer too small for one name: EINVAL", ok, detail);
    verdict("... and no name is lost by it", full(small, 4096, detail, sizeof(detail)), detail);

    errno = 0;
    got = gd(bad, (void *)8, 4096);
    ok = got == -1 && errno == EFAULT;
    snprintf(detail, sizeof(detail), "returned %ld, %s", got, strerror(errno));
    verdict("an unmapped buffer: EFAULT", ok, detail);
    verdict("... and no name is lost by it", full(bad, 4096, detail, sizeof(detail)), detail);

    ro = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED)
        die("mmap");
    memset(ro, 'x', 4096);
    mprotect(ro, 4096, PROT_READ);
    errno = 0;
    got = gd(rdonly, ro, 4096);
    ok = got == -1 && errno == EFAULT && ro[0] == 'x' && ro[100] == 'x';
    snprintf(detail, sizeof(detail), "returned %ld, buffer %s", got, ro[0] == 'x' ? "unchanged" : "OVERWRITTEN");
    verdict("a read-only buffer: EFAULT, not written", ok, detail);

    got = raw_getdents(again, buf, sizeof(buf), &rdi);
    snprintf(detail, sizeof(detail), "returned %ld, rdi %ld instead of %d", got, rdi, again);
    verdict("the fd register survives the call", got > 0 && rdi == again, detail);
    lseek(again, 0, SEEK_SET);
    verdict("a whole directory, 2000 names exactly once", full(again, 32768, detail, sizeof(detail)), detail);

    ok = full(rew, 4096, detail, sizeof(detail)) && lseek(rew, 0, SEEK_SET) == 0 && full(rew, 4096, detail, sizeof(detail));
    verdict("rewind and read again", ok, detail);

    for (int i = 0; i < THREADS; i++)
        if (pthread_create(&tid[i], NULL, reader, &readers[i]))
            die("pthread_create");
    ok = 1;
    detail[0] = 0;
    for (int i = 0; i < THREADS; i++) {
        pthread_join(tid[i], NULL);
        if (!readers[i].ok) {
            ok = 0;
            snprintf(detail, sizeof(detail), "thread %d: %s", i, readers[i].detail);
        }
    }
    verdict("4 threads, a directory each, at the same time", ok, detail);

    clock_gettime(CLOCK_MONOTONIC, &a);
    for (calls = 0; calls < 100; calls++)
        if (gd(timed, buf, 512) <= 0)
            break;
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ms = ((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6) / (calls ? calls : 1);
    snprintf(detail, sizeof(detail), "%d calls, %.1f ms each", calls, ms);
    printf("      (%.2f ms per call)\n", ms);
    verdict("a call takes less than 20 ms", calls == 100 && ms < 20, detail);

    int fd = openat(at, "f0001", O_RDONLY);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("openat() relative to the directory", fd >= 0, detail);
    if (fd >= 0)
        close(fd);
    struct stat st;
    int rc = fstatat(at, "f0001", &st, 0);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("fstatat() relative to the directory", !rc && S_ISREG(st.st_mode), detail);

    /* what else a program does with a directory descriptor */
    rc = fstat(meta, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "another inode");
    verdict("fstat() of the directory", !rc && S_ISDIR(st.st_mode) && st.st_ino == before.st_ino, detail);
    rc = fchmod(meta, 0750);
    if (!rc)
        rc = fstat(meta, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "the mode did not change");
    verdict("fchmod() of the directory", !rc && (st.st_mode & 07777) == 0750, detail);
    rc = fsync(meta);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("fsync() of the directory", !rc, detail);
    rc = flock(locked, LOCK_EX | LOCK_NB);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("flock() of the directory", !rc, detail);

    rc = fchdir(meta);
    if (!rc)
        rc = access("f0002", F_OK);
    snprintf(here, sizeof(here), "%s/%s", cwd, dirname_);
    snprintf(path, sizeof(path), "%s", strerror(errno));
    char now[600] = "";
    ok = !rc && getcwd(now, sizeof(now)) && !strcmp(now, here);
    snprintf(detail, sizeof(detail), "%.60s, cwd '%.80s'", rc ? path : "ok", now);
    verdict("fchdir() into it, relative names, getcwd()", ok, detail);
    if (chdir(cwd))
        die("chdir back");

    next_name(shared, first, sizeof(first));
    off_t mark = lseek(shared, 0, SEEK_CUR);
    next_name(shared, first, sizeof(first));
    lseek(shared, mark, SEEK_SET);
    next_name(shared, second, sizeof(second));
    snprintf(detail, sizeof(detail), "'%s' then '%s'", first, second);
    verdict("seeking back to a position (telldir/seekdir)", mark >= 0 && first[0] && !strcmp(first, second), detail);

    dupfd = dup(shared);
    lseek(shared, mark, SEEK_SET);
    next_name(dupfd, second, sizeof(second));
    snprintf(detail, sizeof(detail), "dup %d, '%s'", dupfd, second);
    verdict("a dup() shares the position", dupfd >= 0 && !strcmp(first, second), detail);
    close(gone);

    rc = chmod(subdir, 0711);
    if (!rc)
        rc = stat(subdir, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "the mode did not change");
    verdict("chmod() of a directory by path", !rc && (st.st_mode & 07777) == 0711, detail);
    rc = utimensat(AT_FDCWD, subdir, when, 0);
    if (!rc)
        rc = stat(subdir, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "the time did not change");
    verdict("setting the time of a directory by path", !rc && st.st_mtime == 1000000000, detail);
    rc = futimens(meta, when_fd);
    if (!rc)
        rc = fstat(meta, &st);
    snprintf(detail, sizeof(detail), "%s", rc ? strerror(errno) : "the time did not change");
    verdict("setting the time of a directory by descriptor", !rc && st.st_mtime == 1100000000, detail);

    if (pthread_create(&loop, NULL, looper, &loopfd))
        die("pthread_create");
    countdown("RECALL it now:", secs);
    stop_loop = 1;
    pthread_join(loop, NULL);
    printf("-- back home --\n");

    /* first: nothing has been opened since, so the number is still free */
    rc = fcntl(gone, F_GETFD);
    verdict("a descriptor closed away stays closed", rc == -1 && errno == EBADF, "it is open again");
    lseek(shared, mark, SEEK_SET);
    next_name(dupfd, second, sizeof(second));
    snprintf(detail, sizeof(detail), "'%s' instead of '%s'", second, first);
    verdict("the dup() made away is there and shares the position", !strcmp(first, second), detail);
    int other = open_dir();
    rc = flock(other, LOCK_EX | LOCK_NB);
    verdict("the flock() taken away is still held", rc == -1 && errno == EWOULDBLOCK, "it is free");
    close(other);
    rc = fstatat(at, "f0003", &st, 0);
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    verdict("fstatat() relative to the directory, back home", !rc, detail);

    rc = stat(subdir, &st);
    snprintf(detail, sizeof(detail), "mode %o, time %ld", rc ? 0 : st.st_mode & 07777, rc ? 0L : (long)st.st_mtime);
    verdict("mode and time set by path are there at home",
            !rc && (st.st_mode & 07777) == 0711 && st.st_mtime == 1000000000, detail);
    rc = fstat(meta, &st);
    snprintf(detail, sizeof(detail), "mode %o, time %ld", rc ? 0 : st.st_mode & 07777, rc ? 0L : (long)st.st_mtime);
    verdict("mode and time set by descriptor are there at home",
            !rc && (st.st_mode & 07777) == 0750 && st.st_mtime == 1100000000, detail);

    ok = drain(half, sizeof(buf), &s) && exact(&s, detail, sizeof(detail));
    verdict("the rest of the first directory: every name exactly once", ok, detail);
    snprintf(path, sizeof(path), "%d of %d passes wrong: %s", loop_bad, loop_passes, loop_detail);
    printf("      (%d passes)\n", loop_passes);
    verdict("reading over and over during the recall", !loop_bad && loop_passes > 0, path);

    for (int i = 0; i < FILES; i++) {
        snprintf(path, sizeof(path), "%s/f%04d", dirname_, i);
        unlink(path);
    }
    rmdir(dirname_);
    rmdir(subdir);
    printf("%s: %d of %d steps failed\n", fails ? "FAILED" : "ALL OK", fails, stepno);
    return fails ? 1 : 0;
}

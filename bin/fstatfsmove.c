/*
 * fstatfsmove: fstatfs() on files that were open when the process was migrated (MattX 0110).
 *
 *   bin/fstatfsmove [seconds=30]   migrate during the first countdown, recall during the second
 *
 * The answers taken at home, before the migration, are the reference. Without migrating, every step passes on a plain
 * Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#define OBJECTS 6
#define THREADS 8
#define ROUNDS 20

static struct object { const char *name; int fd; struct statfs home; } obj[OBJECTS] = {
    { "a file on /dev/shm", -1, { 0 } }, { "the directory /sys", -1, { 0 } }, { "a pipe (read end)", -1, { 0 } },
    { "a pipe (write end)", -1, { 0 } }, { "a TCP socket", -1, { 0 } }, { "a UNIX socket", -1, { 0 } },
};
static int fails, stepno;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, step, !ok ? "  (" : "", ok ? "" : detail, !ok ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

static void running(const char *what)
{
    printf("running: %s\n", what);
    fflush(stdout);
}

static double now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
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

/* the raw system call: 0 or -errno */
static long fsf(int fd, void *buf)
{
    return syscall(SYS_fstatfs, fd, buf) < 0 ? -errno : 0;
}

/* the fields that do not change while the filesystem is in use */
static int same(const struct statfs *a, const struct statfs *b)
{
    return a->f_type == b->f_type && a->f_bsize == b->f_bsize && a->f_frsize == b->f_frsize &&
           a->f_blocks == b->f_blocks && a->f_namelen == b->f_namelen && a->f_flags == b->f_flags &&
           !memcmp(&a->f_fsid, &b->f_fsid, sizeof(a->f_fsid));
}

static void compare_all(const char *when)
{
    char step[128], why[200];
    struct statfs st;
    int i;

    for (i = 0; i < OBJECTS; i++) {
        memset(&st, 0xab, sizeof(st));
        long r = fsf(obj[i].fd, &st);

        snprintf(step, sizeof(step), "%s: %s answers as at home", when, obj[i].name);
        snprintf(why, sizeof(why), "%ld, type %lx bsize %ld blocks %lu, at home type %lx bsize %ld blocks %lu", r,
                 (unsigned long)st.f_type, (long)st.f_bsize, (unsigned long)st.f_blocks,
                 (unsigned long)obj[i].home.f_type, (long)obj[i].home.f_bsize, (unsigned long)obj[i].home.f_blocks);
        verdict(step, !r && same(&st, &obj[i].home), why);
    }
}

struct worker { int index, calls, bad; };

static void *hammer(void *arg)
{
    struct worker *w = arg;
    struct object *o = &obj[w->index % OBJECTS];
    double end = now() + 20;
    struct statfs st;

    for (w->calls = 0; w->calls < ROUNDS && now() < end; w->calls++) {
        memset(&st, 0, sizeof(st));
        if (fsf(o->fd, &st) || !same(&st, &o->home))
            w->bad++;
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30, p[2], i, n, total;
    struct worker w[THREADS];
    pthread_t t[THREADS];
    char path[64], why[200];
    struct statvfs vfs;
    struct statfs st;
    unsigned char *ro;
    void *unmapped;
    double t0, ms;
    long r;

    snprintf(path, sizeof(path), "/dev/shm/fstatfsmove.%d", getpid());
    obj[0].fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    obj[1].fd = open("/sys", O_RDONLY | O_DIRECTORY);
    if (obj[0].fd < 0 || obj[1].fd < 0 || pipe(p))
        die("open");
    unlink(path);
    obj[2].fd = p[0];
    obj[3].fd = p[1];
    obj[4].fd = socket(AF_INET, SOCK_STREAM, 0);
    obj[5].fd = socket(AF_UNIX, SOCK_STREAM, 0);
    for (i = 0; i < OBJECTS; i++)
        if (obj[i].fd < 0 || fsf(obj[i].fd, &obj[i].home))
            die(obj[i].name);
    ro = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unmapped = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED || unmapped == MAP_FAILED)
        die("mmap");
    memset(ro, 0x5a, 4096);
    if (mprotect(ro, 4096, PROT_READ) || munmap(unmapped, 4096))
        die("mprotect");

    printf("fstatfsmove: PID %d\n", getpid());
    countdown("MIGRATE ME NOW", secs);

    compare_all("away");

    r = fstatvfs(obj[0].fd, &vfs) ? -errno : 0;
    snprintf(why, sizeof(why), "%ld, bsize %lu blocks %lu", r, r ? 0UL : vfs.f_bsize, r ? 0UL : (unsigned long)vfs.f_blocks);
    verdict("fstatvfs() of the file agrees", !r && vfs.f_bsize == (unsigned long)obj[0].home.f_bsize &&
            vfs.f_blocks == obj[0].home.f_blocks && vfs.f_namemax == (unsigned long)obj[0].home.f_namelen, why);

    r = fsf(999, &st);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("a closed fd is EBADF", r == -EBADF, why);
    r = fsf(obj[4].fd, NULL);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("a NULL buffer is EFAULT", r == -EFAULT, why);
    r = fsf(obj[4].fd, unmapped);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("an unmapped buffer is EFAULT", r == -EFAULT, why);
    r = fsf(obj[4].fd, ro);
    for (i = 0, n = 0; i < 4096; i++)
        n += ro[i] != 0x5a;
    snprintf(why, sizeof(why), "%ld, %d bytes overwritten", r, n);
    verdict("a read-only buffer is EFAULT and stays as it is", r == -EFAULT && !n, why);

    {
        unsigned long rdi = obj[4].fd;
        long ret;

        __asm__ volatile("syscall" : "=a"(ret), "+D"(rdi) : "0"((long)SYS_fstatfs), "S"(&st)
                         : "rcx", "r11", "memory");
        snprintf(why, sizeof(why), "returned %ld, rdi %ld instead of %d", ret, (long)rdi, obj[4].fd);
        verdict("the system call leaves rdi alone", !ret && rdi == (unsigned long)obj[4].fd, why);
    }

    running("speed");
    t0 = now();
    for (i = 0, n = 0; i < 50 && now() - t0 < 20; i++, n++)
        fsf(obj[2].fd, &st);
    ms = (now() - t0) * 1000 / (n ? n : 1);
    snprintf(why, sizeof(why), "%.1f ms per call", ms);
    printf("      (%s)\n", why);
    verdict("a call takes less than 20 ms", ms < 20, why);

    running("8 threads at once");
    for (i = 0; i < THREADS; i++) {
        w[i] = (struct worker){ .index = i };
        if (pthread_create(&t[i], NULL, hammer, &w[i]))
            die("thread");
    }
    for (i = 0, n = 0, total = 0; i < THREADS; i++) {
        pthread_join(t[i], NULL);
        n += w[i].bad;
        total += w[i].calls;
    }
    snprintf(why, sizeof(why), "%d of %d wrong", n, total);
    verdict("8 threads each get the answer for their own fd", !n && total, why);

    countdown("RECALL ME NOW", secs);
    compare_all("home again");

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

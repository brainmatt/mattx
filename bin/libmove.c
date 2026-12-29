/*
 * libmove: things a migrated process maps while it is away must still be there after the recall (MattX 0115 / 0116).
 *
 *   bin/libmove [seconds=30]   migrate during the first countdown, recall during the second
 *
 * Run it from a directory it can write to. Without migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define PG 4096
#define PAGES 64
#define MAX_SEGS 32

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

/* is there a mapping whose name contains 'name'? */
static int mapped(const char *name)
{
    char line[512];
    int found = 0;
    FILE *f = fopen("/proc/self/maps", "r");

    if (!f)
        die("/proc/self/maps");
    while (fgets(line, sizeof(line), f))
        if (strstr(line, name))
            found = 1;
    fclose(f);
    return found;
}

/* the read-only segments (ELF header, rodata, unwind tables) of a library, with a copy of their content */
struct seg { const char *start; size_t len; char *copy; };

static int snapshot(const char *lib, struct seg *s, int n)
{
    char line[512], perm[8];
    unsigned long a, b;
    FILE *f = fopen("/proc/self/maps", "r");

    if (!f)
        die("/proc/self/maps");
    while (n < MAX_SEGS && fgets(line, sizeof(line), f)) {
        if (!strstr(line, lib) || sscanf(line, "%lx-%lx %7s", &a, &b, perm) != 3 || strncmp(perm, "r--", 3))
            continue;
        s[n].start = (const char *)a;
        s[n].len = b - a;
        n++;
    }
    fclose(f);
    return n;
}

static int same(const struct seg *s, int from, int to, char *detail, size_t size)
{
    for (int i = from; i < to; i++)
        if (memcmp(s[i].start, s[i].copy, s[i].len)) {
            snprintf(detail, size, "the segment at %p (%zu bytes) changed", (const void *)s[i].start, s[i].len);
            return 0;
        }
    snprintf(detail, size, "no read-only segment found");
    return to > from;
}

static char pattern(int file, int page) { return (char)('A' + file * 7 + page % 23); }

static void make_file(const char *name, int file)
{
    char buf[PG];
    int fd = open(name, O_CREAT | O_TRUNC | O_WRONLY, 0644);

    if (fd < 0)
        die(name);
    for (int i = 0; i < PAGES; i++) {
        memset(buf, pattern(file, i), PG);
        if (write(fd, buf, PG) != PG)
            die("write");
    }
    close(fd);
}

static const char *map_file(const char *name)
{
    int fd = open(name, O_RDONLY);
    void *p;

    if (fd < 0)
        return NULL;
    p = mmap(NULL, PAGES * PG, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    return p == MAP_FAILED ? NULL : p;
}

/* first page that does not hold the file's content, or -1 */
static int bad_page(const char *p, int file, int from, int to)
{
    for (int i = from; i < to; i++)
        for (int k = 0; k < PG; k += 512)
            if (p[(size_t)i * PG + k] != pattern(file, i))
                return i;
    return -1;
}

static void *sleeper(void *arg)
{
    (void)arg;
    for (;;)
        sleep(1);
    return NULL;
}

/* pthread_cancel unwinds the thread with libgcc_s: run it in a child, so that an abort() is a result and not a crash */
static int cancel_in_child(char *detail, size_t size)
{
    int st;
    pid_t pid = fork();

    if (pid < 0)
        die("fork");
    if (!pid) {
        pthread_t t;
        void *res;

        alarm(20);
        if (pthread_create(&t, NULL, sleeper, NULL))
            _exit(3);
        usleep(100000);
        if (pthread_cancel(t) || pthread_join(t, &res) || res != PTHREAD_CANCELED)
            _exit(4);
        _exit(0);
    }
    if (waitpid(pid, &st, 0) != pid)
        die("waitpid");
    if (WIFSIGNALED(st))
        snprintf(detail, size, "killed by signal %d", WTERMSIG(st));
    else
        snprintf(detail, size, "exit status %d", WEXITSTATUS(st));
    return WIFEXITED(st) && !WEXITSTATUS(st);
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    static const char *libs[] = { "libz.so.1", "libbz2.so.1", "libm.so.6" };
    static const char *syms[] = { "zlibVersion", "BZ2_bzlibVersion", "cbrt" };
    struct seg seg[MAX_SEGS];
    char name1[64], name2[64], detail[160], version[64] = "";
    const char *early, *late, *lib = NULL;
    void *handle = NULL, *fn = NULL;
    int nlib, nseg, which = -1, had_vclock, had_gcc, vis_gcc;

    setvbuf(stdout, NULL, _IOLBF, 0);
    snprintf(name1, sizeof(name1), "libmove-early-%d.tmp", (int)getpid());
    snprintf(name2, sizeof(name2), "libmove-late-%d.tmp", (int)getpid());
    make_file(name1, 0);
    make_file(name2, 1);
    early = map_file(name1);
    if (!early)
        die("mmap at home");
    had_vclock = mapped("[vvar_vclock]");
    had_gcc = mapped("libgcc_s");
    for (int i = 0; i < 3 && which < 0; i++)
        if (!mapped(libs[i]))
            which = i;
    if (which < 0 || had_gcc) {
        printf("FATAL the libraries of this test are loaded already\n");
        return 2;
    }
    lib = libs[which];

    printf("libmove PID %d: it will load %s\n", (int)getpid(), lib);
    countdown("MIGRATE it now:", secs);

    printf("-- away: loading, mapping, first pthread_cancel --\n");
    handle = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    if (handle)
        fn = dlsym(handle, syms[which]);
    if (fn && which < 2)
        snprintf(version, sizeof(version), "%s", ((const char *(*)(void))fn)());
    verdict("load a library", fn != NULL, "dlopen/dlsym failed");
    nlib = fn ? snapshot(lib, seg, 0) : 0;

    late = map_file(name2);
    verdict("map a file read-only", late && bad_page(late, 1, 0, PAGES / 2) < 0, "cannot map it, or wrong content");

    {
        pthread_t t;
        void *res;

        if (pthread_create(&t, NULL, sleeper, NULL))
            die("pthread_create");
        usleep(100000);
        verdict("first pthread_cancel of the process",
                !pthread_cancel(t) && !pthread_join(t, &res) && res == PTHREAD_CANCELED, "the thread was not cancelled");
    }
    vis_gcc = mapped("libgcc_s");
    nseg = vis_gcc ? snapshot("libgcc_s", seg, nlib) : nlib;
    for (int i = 0; i < nseg; i++) {
        seg[i].copy = malloc(seg[i].len);
        if (!seg[i].copy)
            die("malloc");
        memcpy(seg[i].copy, seg[i].start, seg[i].len);
    }

    countdown("RECALL it now:", secs);
    printf("-- back home --\n");

    verdict("read-only segments of the library", same(seg, 0, nlib, detail, sizeof(detail)), detail);
    verdict("read-only segments of libgcc_s", same(seg, nlib, nseg, detail, sizeof(detail)), detail);
    if (fn && which < 2)
        verdict("call into the library", !strcmp(version, ((const char *(*)(void))fn)()), "wrong result");
    else
        verdict("call into the library", fn && ((double (*)(double))fn)(27.0) == 3.0, "wrong result");

    int bad = late ? bad_page(late, 1, 0, PAGES / 2) : 0;
    snprintf(detail, sizeof(detail), "page %d", bad);
    verdict("file mapped away: pages read there", late && bad < 0, detail);
    bad = late ? bad_page(late, 1, PAGES / 2, PAGES) : 0;
    snprintf(detail, sizeof(detail), "page %d", bad);
    verdict("file mapped away: pages never read there", late && bad < 0, detail);
    bad = bad_page(early, 0, 0, PAGES);
    snprintf(detail, sizeof(detail), "page %d", bad);
    verdict("file mapped before the migration", bad < 0, detail);

    verdict("[vvar_vclock] is still the kernel's mapping", !had_vclock || mapped("[vvar_vclock]"), "it is gone");

    verdict("pthread_cancel after the recall (child)", cancel_in_child(detail, sizeof(detail)), detail);

    unlink(name1);
    unlink(name2);
    printf("%s: %d of %d steps failed\n", fails ? "FAILED" : "ALL OK", fails, stepno);
    return fails ? 1 : 0;
}

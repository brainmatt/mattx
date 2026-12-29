/*
 * protmove: the memory protections of a migrated process (MattX 0111 / 0112), guard pages (0113 / 0114).
 *
 *   bin/protmove [seconds=30]   migrate during the first countdown, recall during the second
 *
 * Every access that may fault is caught, so a wrong protection is a FAIL and not a crash. Without migrating, every step
 * passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PG 4096
#define BLOCKS 64
#define BLOCK (16 * 1024)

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

/* ---- guarded accesses: 1 = it worked, 0 = SIGSEGV ---- */
static __thread sigjmp_buf jb;

static void on_segv(int sig) { (void)sig; siglongjmp(jb, 1); }

static int can_read(const volatile char *p, char *out)
{
    if (sigsetjmp(jb, 1))
        return 0;
    char c = *p;
    if (out)
        *out = c;
    return 1;
}

static int can_write(volatile char *p)
{
    if (sigsetjmp(jb, 1))
        return 0;
    *p = *p;
    return 1;
}

/* the return value of the code at p, or -1 if it cannot be executed */
static int can_run(const void *p)
{
    if (sigsetjmp(jb, 1))
        return -1;
    return ((int (*)(void))(uintptr_t)p)();
}

/* "rwx", "r--", "---" ... of the mapping that holds p */
static const char *perms(const void *p)
{
    static char out[4][8];
    static int n;
    char *r = out[n++ % 4], line[512], pm[8];
    unsigned long a, b;
    FILE *f = fopen("/proc/self/maps", "r");

    strcpy(r, "none");
    while (f && fgets(line, sizeof(line), f))
        if (sscanf(line, "%lx-%lx %4s", &a, &b, pm) == 3 && (unsigned long)p >= a && (unsigned long)p < b) {
            snprintf(r, 8, "%.3s", pm);
            break;
        }
    if (f)
        fclose(f);
    return r;
}

static int rwx_mappings(void)
{
    char line[512], pm[8];
    int n = 0;
    FILE *f = fopen("/proc/self/maps", "r");

    while (f && fgets(line, sizeof(line), f))
        if (sscanf(line, "%*x-%*x %4s", pm) == 1 && pm[1] == 'w' && pm[2] == 'x')
            n++;
    if (f)
        fclose(f);
    return n;
}

static const unsigned char code[] = { 0xb8, 42, 0, 0, 0, 0xc3 };      /* mov eax, 42; ret */
static const char rodata[PG] __attribute__((aligned(PG))) = "constant data";

/* one page with a byte pattern (and the test code at the start), then the protection asked for */
static char *page(int c, int prot)
{
    char *p = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        die("mmap");
    memset(p, c, PG);
    memcpy(p, code, sizeof(code));
    if (mprotect(p, PG, prot))
        die("mprotect");
    return p;
}

/* protection and content of a page; a PROT_NONE page is opened for a moment to look at its content */
static void expect(const char *step, char *p, const char *want, int c)
{
    char why[120], got = 0, pm[8];
    int readable;

    snprintf(pm, sizeof(pm), "%s", perms(p));
    if (!strcmp(want, "---")) {
        readable = !can_read(p + 100, NULL) && !mprotect(p, PG, PROT_READ) && can_read(p + 100, &got);
        mprotect(p, PG, PROT_NONE);
    } else {
        readable = can_read(p + 100, &got);
    }
    snprintf(why, sizeof(why), "protection %s, %s, byte '%c' instead of '%c'", pm, readable ? "read" : "not read as expected",
             got > 31 ? got : '?', c);
    verdict(step, !strcmp(pm, want) && readable && got == c, why);
}

/* guard regions (Linux 6.13+): marks inside a mapping, /proc/self/maps does not show them */
#ifndef MADV_GUARD_INSTALL
#define MADV_GUARD_INSTALL 102
#define MADV_GUARD_REMOVE 103
#endif

/* three read-write pages filled with 'k', optionally with a guard on the middle one */
static char *three(int guarded)
{
    char *p = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        die("mmap");
    memset(p, 'k', 3 * PG);
    if (guarded && madvise(p + PG, PG, MADV_GUARD_INSTALL))
        die("madvise");
    return p;
}

/* the middle page faults, both neighbours still have their content */
static void expect_guard(const char *step, char *p)
{
    char a = 0, b = 0, why[96];
    int faults = !can_read(p + PG + 100, NULL), sides = can_read(p + 100, &a) && can_read(p + 2 * PG + 100, &b);

    snprintf(why, sizeof(why), "middle page %s, neighbours %s", faults ? "faults" : "can be read",
             sides && a == 'k' && b == 'k' ? "good" : "bad");
    verdict(step, faults && sides && a == 'k' && b == 'k', why);
}

/* a thread with its own malloc arena and a guard page below its stack */
static sem_t go, done;
static char *guard, *blocks[BLOCKS];

static void *arena_thread(void *arg)
{
    pthread_attr_t a;
    void *stack;
    size_t size, gsize;
    int i;

    (void)arg;
    free(malloc(100));
    if (pthread_getattr_np(pthread_self(), &a) || pthread_attr_getstack(&a, &stack, &size) ||
        pthread_attr_getguardsize(&a, &gsize))
        die("thread attributes");
    guard = (char *)stack - gsize;
    sem_post(&done);
    sem_wait(&go);
    for (i = 0; i < BLOCKS; i++)        /* the arena grows: mprotect() inside its PROT_NONE reservation */
        if ((blocks[i] = malloc(BLOCK)))
            memset(blocks[i], 'm', BLOCK);
    sem_post(&done);
    for (;;)
        pause();                        /* never touches its arena again */
    return NULL;
}

static int blocks_good(void)
{
    char c;
    int i, n = 0;

    for (i = 0; i < BLOCKS; i++)
        n += blocks[i] && can_read(blocks[i] + BLOCK - 1, &c) && c == 'm' && can_read(blocks[i] + 64, &c) && c == 'm';
    return n;
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30, rwx_home, p[2], n;
    struct sigaction sa = { .sa_handler = on_segv };
    char *ro, *none, *rw, *rx, *noexec, *reserve, *to_ro, *to_none, *to_rw, *fresh;
    char why[160], *gkeep = NULL, *gdrop = NULL, *gnew = NULL;
    int guards;
    pthread_t t;
    long r;

    sigaction(SIGSEGV, &sa, NULL);
    if (pipe(p))
        die("pipe");
    ro = page('a', PROT_READ);
    none = page('b', PROT_NONE);
    rw = page('c', PROT_READ | PROT_WRITE);
    rx = page('d', PROT_READ | PROT_EXEC);
    noexec = page('e', PROT_READ | PROT_WRITE);
    reserve = page('f', PROT_NONE);
    to_ro = page('g', PROT_READ | PROT_WRITE);
    to_none = page('h', PROT_READ | PROT_WRITE);
    to_rw = page('i', PROT_READ);
    {
        char *probe = three(0);

        guards = !madvise(probe + PG, PG, MADV_GUARD_INSTALL);
        munmap(probe, 3 * PG);
    }
    if (guards) {
        gkeep = three(1);
        gdrop = three(1);
        gnew = three(0);
    } else {
        printf("SKIP  this kernel has no guard regions, their steps are left out\n");
    }
    sem_init(&go, 0, 0);
    sem_init(&done, 0, 0);
    if (pthread_create(&t, NULL, arena_thread, NULL))
        die("thread");
    sem_wait(&done);
    rwx_home = rwx_mappings();

    printf("protmove: PID %d\n", getpid());
    countdown("MIGRATE ME NOW", secs);

    n = rwx_mappings();
    snprintf(why, sizeof(why), "%d now, %d at home", n, rwx_home);
    verdict("away: no new writable + executable memory", n == rwx_home, why);
    expect("away: the read-only page", ro, "r--", 'a');
    verdict("away: writing to it faults", !can_write(ro + 100), "the write went through");
    expect("away: the PROT_NONE page", none, "---", 'b');
    expect("away: the read-write page", rw, "rw-", 'c');
    n = can_run(rx);
    snprintf(why, sizeof(why), "%s, returned %d", perms(rx), n);
    verdict("away: the code page runs and is not writable", n == 42 && !can_write(rx + 100), why);
    n = can_run(noexec);
    snprintf(why, sizeof(why), "%s, returned %d", perms(noexec), n);
    verdict("away: a data page cannot be executed", n == -1, why);
    verdict("away: constants of the program are read-only", !can_write((char *)rodata + 100), perms(rodata));
    verdict("away: the guard page of a thread stack faults", !can_read(guard, NULL), perms(guard));
    r = syscall(SYS_fstatfs, p[0], ro) < 0 ? -errno : 0;
    snprintf(why, sizeof(why), "%ld", r);
    verdict("away: a system call cannot write into a read-only page", r == -EFAULT, why);

    if (guards) {
        expect_guard("away: a guard region set at home", gkeep);
        n = !madvise(gdrop + PG, PG, MADV_GUARD_REMOVE) && can_write(gdrop + PG + 100);
        if (n)
            gdrop[PG + 100] = 'R';
        verdict("away: a guard region can be removed", n, "the page still faults");
        r = madvise(gnew + PG, PG, MADV_GUARD_INSTALL) ? -errno : 0;
        snprintf(why, sizeof(why), "madvise %ld", r);
        verdict("away: a new guard region works", !r && !can_read(gnew + PG + 100, NULL), why);
    }

    /* changes made away */
    n = !mprotect(reserve, PG, PROT_READ | PROT_WRITE);
    if (n && can_write(reserve + 100))
        memset(reserve + 100, 'F', 100);
    if (can_write(to_ro + 100))
        memset(to_ro + 100, 'G', 100);
    n &= !mprotect(to_ro, PG, PROT_READ);
    if (can_write(to_none + 100))
        memset(to_none + 100, 'H', 100);
    n &= !mprotect(to_none, PG, PROT_NONE);
    n &= !mprotect(to_rw, PG, PROT_READ | PROT_WRITE);
    if (n && can_write(to_rw + 100))
        memset(to_rw + 100, 'I', 100);
    fresh = page('j', PROT_READ);
    verdict("away: protections can be changed", n && !can_write(to_ro + 100) && !can_read(to_none + 100, NULL), "they cannot");
    sem_post(&go);
    sem_wait(&done);
    snprintf(why, sizeof(why), "%d of %d good", blocks_good(), BLOCKS);
    verdict("away: a thread fills its own malloc arena", blocks_good() == BLOCKS, why);

    countdown("RECALL ME NOW", secs);

    expect("home again: the read-only page", ro, "r--", 'a');
    expect("home again: the PROT_NONE page", none, "---", 'b');
    expect("home again: the read-write page", rw, "rw-", 'c');
    n = can_run(rx);
    snprintf(why, sizeof(why), "%s, returned %d", perms(rx), n);
    verdict("home again: the code page runs and is not writable", n == 42 && !can_write(rx + 100), why);
    n = can_run(noexec);
    snprintf(why, sizeof(why), "%s, returned %d", perms(noexec), n);
    verdict("home again: a data page cannot be executed", n == -1, why);
    expect("home again: opened and written away", reserve, "rw-", 'F');
    expect("home again: written, then read-only away", to_ro, "r--", 'G');
    expect("home again: written, then PROT_NONE away", to_none, "---", 'H');
    expect("home again: made writable and written away", to_rw, "rw-", 'I');
    expect("home again: a page mapped away", fresh, "r--", 'j');
    snprintf(why, sizeof(why), "%d of %d good", blocks_good(), BLOCKS);
    verdict("home again: the data in the thread's malloc arena", blocks_good() == BLOCKS, why);
    verdict("home again: the guard page of the thread stack faults", !can_read(guard, NULL), perms(guard));
    if (guards) {
        char c = 0;

        expect_guard("home again: the guard region set at home", gkeep);
        n = can_read(gdrop + PG + 100, &c);
        snprintf(why, sizeof(why), "%s", n ? "wrong content" : "the page faults");
        verdict("home again: the removed guard region stays removed, data kept", n && c == 'R', why);
        expect_guard("home again: the guard region set away", gnew);
    }
    n = rwx_mappings();
    snprintf(why, sizeof(why), "%d now, %d before", n, rwx_home);
    verdict("home again: no new writable + executable memory", n == rwx_home, why);

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    fflush(stdout);
    _exit(fails ? 1 : 0);       /* no atexit work in a process whose memory may be damaged */
}

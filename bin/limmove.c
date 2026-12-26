/*
 * limmove: resource limits of a migrated process (MattX 0105 / 0106).
 *
 *   bin/limmove [seconds=30]
 *
 * Migrate it during the first countdown, recall it during the second one. It lowers some of its own limits before the
 * migration. Without migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define THREADS 8
#define NRES 16
#define MIB (1024 * 1024UL)

struct lim { uint64_t cur, max; };

static const char *const res_name[NRES] = {
    "CPU", "FSIZE", "DATA", "STACK", "CORE", "RSS", "NPROC", "NOFILE",
    "MEMLOCK", "AS", "LOCKS", "SIGPENDING", "MSGQUEUE", "NICE", "RTPRIO", "RTTIME"
};

static struct lim want[NRES];
static int fails, stepno;
static void *unmapped;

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
static int pr(pid_t pid, int res, const void *new, void *old)
{
    return syscall(SYS_prlimit64, pid, res, new, old) ? -errno : 0;
}

static struct lim get(int res)
{
    struct lim l = { 0, 0 };

    if (pr(0, res, NULL, &l))
        l.cur = l.max = 0xdead;
    return l;
}

/* lowers or sets the soft limit and remembers it */
static int set_soft(pid_t pid, int res, uint64_t cur)
{
    struct lim l = { cur < want[res].max ? cur : want[res].max, want[res].max };
    int err = pr(pid, res, &l, NULL);

    if (!err)
        want[res] = l;
    return err;
}

/* every limit as expected? */
static int all_as_wanted(char *why, size_t size)
{
    int i;

    for (i = 0; i < NRES; i++) {
        struct lim l = get(i);

        if (l.cur != want[i].cur || l.max != want[i].max) {
            snprintf(why, size, "%s: %llu/%llu, expected %llu/%llu", res_name[i], (unsigned long long)l.cur,
                     (unsigned long long)l.max, (unsigned long long)want[i].cur, (unsigned long long)want[i].max);
            return 0;
        }
    }
    return 1;
}

/* what the kernel of this node says: one line per resource, in the order of the resource numbers */
static int proc_as_wanted(char *why, size_t size)
{
    FILE *f = fopen("/proc/self/limits", "r");
    char line[256], soft[32], hard[32];
    int i = -1, ok = 1;

    if (!f) {
        snprintf(why, size, "/proc/self/limits: %s", strerror(errno));
        return 0;
    }
    while (ok && i < NRES && fgets(line, sizeof(line), f)) {
        if (i >= 0 && strlen(line) > 26 && sscanf(line + 26, "%31s %31s", soft, hard) == 2) {
            uint64_t c = strcmp(soft, "unlimited") ? strtoull(soft, NULL, 10) : ~0ULL;
            uint64_t m = strcmp(hard, "unlimited") ? strtoull(hard, NULL, 10) : ~0ULL;

            if (c != want[i].cur || m != want[i].max) {
                snprintf(why, size, "%s: %s/%s here, getrlimit expects %llu/%llu", res_name[i], soft, hard,
                         (unsigned long long)want[i].cur, (unsigned long long)want[i].max);
                ok = 0;
            }
        }
        i++;
    }
    fclose(f);
    if (ok && i != NRES) {
        snprintf(why, size, "only %d lines", i);
        ok = 0;
    }
    return ok;
}

/* the first dup() that must fail is the one that would get fd number 'NOFILE soft' */
static int nofile_enforced(char *why, size_t size)
{
    static int fd[4096];
    int n = 0, top = -1, err, i;

    while (n < 4096 && (fd[n] = dup(1)) >= 0)
        top = fd[n++];
    err = errno;
    for (i = 0; i < n; i++)
        close(fd[i]);
    snprintf(why, size, "highest fd %d, then %s; the limit is %llu", top, strerror(err), (unsigned long long)want[RLIMIT_NOFILE].cur);
    return n < 4096 && err == EMFILE && top == (int)want[RLIMIT_NOFILE].cur - 1;
}

static int fsize_enforced(char *why, size_t size)
{
    int fd = memfd_create("limmove", 0), ok, err = 0;

    if (fd < 0) {
        snprintf(why, size, "memfd_create: %s", strerror(errno));
        return 0;
    }
    ok = !ftruncate(fd, want[RLIMIT_FSIZE].cur);
    if (ftruncate(fd, want[RLIMIT_FSIZE].cur + 4096))
        err = errno;
    close(fd);
    snprintf(why, size, "up to the limit: %s, beyond it: %s", ok ? "done" : "refused", err ? strerror(err) : "done");
    return ok && err == EFBIG;
}

static void expect(const char *step, int err, int wanted)
{
    verdict(step, err == wanted, err ? strerror(-err) : "it succeeded");
}

static void setup(void)
{
    struct lim l;
    int i;

    signal(SIGXFSZ, SIG_IGN);           /* ftruncate() beyond FSIZE: EFBIG instead of the signal */
    for (i = 0; i < NRES; i++) {
        want[i] = get(i);
        if (want[i].cur == 0xdead)
            die("prlimit");
    }
    if (set_soft(0, RLIMIT_NOFILE, 200) || set_soft(0, RLIMIT_FSIZE, MIB) || set_soft(0, RLIMIT_STACK, 6 * MIB) ||
        set_soft(0, RLIMIT_MEMLOCK, 32768) || set_soft(0, RLIMIT_MSGQUEUE, 1000) || set_soft(0, RLIMIT_CORE, 12345))
        die("set");
    /* not enforced by Linux: a step may spoil it without harm */
    l.cur = 500;
    l.max = 999;
    if (want[RLIMIT_LOCKS].max < 999)
        l.cur = l.max = want[RLIMIT_LOCKS].max;
    if (pr(0, RLIMIT_LOCKS, &l, NULL))
        die("set LOCKS");
    want[RLIMIT_LOCKS] = l;

    unmapped = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unmapped == MAP_FAILED || munmap(unmapped, 4096))
        die("mmap");
}

static void check_reads(void)
{
    char why[200] = "";
    int ok;

    ok = all_as_wanted(why, sizeof(why));
    verdict("getrlimit: all 16 limits as at home", ok, why);
    ok = proc_as_wanted(why, sizeof(why));
    verdict("/proc/self/limits says the same", ok, why);
    ok = nofile_enforced(why, sizeof(why));
    verdict("NOFILE is enforced", ok, why);
    ok = fsize_enforced(why, sizeof(why));
    verdict("FSIZE is enforced", ok, why);
}

static void check_sets(void)
{
    struct lim l, old;
    struct rlimit rl;
    char why[200] = "";
    int err, ok, status = 0;
    pid_t child;

    err = set_soft(0, RLIMIT_NOFILE, 150);
    ok = !err && nofile_enforced(why, sizeof(why));
    verdict("prlimit: a lowered NOFILE takes effect", ok, err ? strerror(-err) : why);
    ok = proc_as_wanted(why, sizeof(why));
    verdict("/proc/self/limits shows the change", ok, why);

    rl.rlim_cur = MIB / 2;
    rl.rlim_max = want[RLIMIT_FSIZE].max;
    err = syscall(SYS_setrlimit, RLIMIT_FSIZE, &rl) ? -errno : 0;
    if (!err)
        want[RLIMIT_FSIZE].cur = MIB / 2;
    ok = !err && fsize_enforced(why, sizeof(why));
    verdict("setrlimit: a lowered FSIZE takes effect", ok, err ? strerror(-err) : why);

    err = set_soft(getpid(), RLIMIT_MSGQUEUE, 900);
    memset(&old, 0, sizeof(old));
    if (!err)
        err = pr(getpid(), RLIMIT_MSGQUEUE, NULL, &old);
    snprintf(why, sizeof(why), "%s, reads %llu", err ? strerror(-err) : "succeeded", (unsigned long long)old.cur);
    verdict("prlimit(getpid()) means this process", !err && old.cur == 900, why);

    memset(&old, 0, sizeof(old));
    l = (struct lim){ 800, want[RLIMIT_MSGQUEUE].max };
    err = pr(0, RLIMIT_MSGQUEUE, &l, &old);
    if (!err)
        want[RLIMIT_MSGQUEUE].cur = 800;
    snprintf(why, sizeof(why), "%s, old value %llu", err ? strerror(-err) : "succeeded", (unsigned long long)old.cur);
    verdict("set and read the old value in one call", !err && old.cur == 900, why);

    if (geteuid()) {
        l = (struct lim){ want[RLIMIT_LOCKS].cur, want[RLIMIT_LOCKS].max + 1 };
        expect("raising a hard limit is EPERM", pr(0, RLIMIT_LOCKS, &l, NULL), -EPERM);
    } else
        printf("note: running as root, the rights step is left out\n");
    l = (struct lim){ 10, 5 };
    expect("soft above hard is EINVAL", pr(0, RLIMIT_LOCKS, &l, NULL), -EINVAL);
    expect("an unknown resource is EINVAL", pr(0, 99, NULL, &old), -EINVAL);
    expect("a bad pointer for the old value is EFAULT", pr(0, RLIMIT_CPU, NULL, unmapped), -EFAULT);
    err = pr(0, RLIMIT_LOCKS, unmapped, NULL);
    old = get(RLIMIT_LOCKS);
    snprintf(why, sizeof(why), "%s, LOCKS is now %llu/%llu", err ? strerror(-err) : "it succeeded",
             (unsigned long long)old.cur, (unsigned long long)old.max);
    verdict("a bad pointer for the new value is EFAULT and changes nothing",
            err == -EFAULT && old.cur == want[RLIMIT_LOCKS].cur && old.max == want[RLIMIT_LOCKS].max, why);
    want[RLIMIT_LOCKS] = get(RLIMIT_LOCKS);             /* the later steps go on with what is there */

    fflush(stdout);
    child = fork();
    if (!child)
        _exit(all_as_wanted(why, sizeof(why)) ? 0 : 1);
    ok = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
    snprintf(why, sizeof(why), "fork %d, status %d", child, status);
    verdict("a child inherits the limits", ok, why);
}

struct worker { pthread_t t; int rounds; volatile int *stop; long calls, bad; char why[96]; };

static void *reader(void *arg)
{
    struct worker *w = arg;
    int i;

    for (i = 0; w->stop ? !*w->stop : i < w->rounds; i++) {
        int res = (i * 7 + (int)w->rounds) % NRES;
        struct lim l = get(res);

        w->calls++;
        if ((l.cur != want[res].cur || l.max != want[res].max) && !w->bad++)
            snprintf(w->why, sizeof(w->why), "%s reads %llu/%llu", res_name[res], (unsigned long long)l.cur,
                     (unsigned long long)l.max);
    }
    return NULL;
}

static void *setter(void *arg)
{
    int err = set_soft(0, RLIMIT_MEMLOCK, 16384);

    (void)arg;
    return (void *)(long)err;
}

static void crowd(const char *step, int n, int rounds, int secs)
{
    struct worker w[THREADS];
    volatile int stop = 0;
    long calls = 0, bad = 0;
    char d[160], why[96] = "";
    int i;

    for (i = 0; i < n; i++) {
        memset(&w[i], 0, sizeof(w[i]));
        w[i].rounds = rounds + i;
        w[i].stop = secs ? &stop : NULL;
        if (pthread_create(&w[i].t, NULL, reader, &w[i]))
            die("thread");
    }
    if (secs) {
        countdown("RECALL ME NOW", secs);
        stop = 1;
    }
    for (i = 0; i < n; i++) {
        pthread_join(w[i].t, NULL);
        calls += w[i].calls;
        if (w[i].bad && !bad)
            snprintf(why, sizeof(why), "%s", w[i].why);
        bad += w[i].bad;
    }
    snprintf(d, sizeof(d), "%ld of %ld wrong, first: %s", bad, calls, why);
    verdict(step, calls && !bad, d);
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30, i, n, ok;
    char why[200] = "";
    pthread_t t;
    void *ret;
    double t0, ms;

    setup();
    printf("limmove: PID %d\n", getpid());
    countdown("MIGRATE ME NOW", secs);

    check_reads();
    check_sets();

    running("a limit set by one other thread");
    if (pthread_create(&t, NULL, setter, NULL))
        die("thread");
    pthread_join(t, &ret);
    ok = !ret && get(RLIMIT_MEMLOCK).cur == want[RLIMIT_MEMLOCK].cur;
    verdict("a thread that is not the leader sets a limit", ok, ret ? strerror(-(int)(long)ret) : "it reads another value");

    running("speed");
    t0 = now();
    for (i = 0, n = 0; i < 50 && now() - t0 < 20; i++, n++)
        get(RLIMIT_NOFILE);
    ms = (now() - t0) * 1000 / (n ? n : 1);
    snprintf(why, sizeof(why), "%.1f ms per read", ms);
    printf("      (%s)\n", why);
    verdict("a read takes less than 20 ms", ms < 20, why);

    running("8 threads at once");
    crowd("8 threads read their own results", THREADS, 25, 0);
    crowd("no wrong result while the process is recalled", 4, 0, secs);
    ok = all_as_wanted(why, sizeof(why));
    verdict("the changes made away are still there at home", ok, why);
    ok = proc_as_wanted(why, sizeof(why)) && nofile_enforced(why, sizeof(why)) && fsize_enforced(why, sizeof(why));
    verdict("and they are enforced at home", ok, why);

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

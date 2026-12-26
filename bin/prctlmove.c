/*
 * prctlmove: prctl() and per-thread state of a migrated process (MattX 0107 / 0108 / 0109).
 *
 *   bin/prctlmove [seconds=30]             migrate during the first countdown, recall during the second
 *   bin/prctlmove --seccomp [seconds=30]   has a seccomp filter before the countdown: MattX (0109) must refuse to move it
 *
 * Without migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define THREADS 8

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

/* the raw system call: the result or -errno */
static long pc(long option, unsigned long a2, unsigned long a3)
{
    long r = syscall(SYS_prctl, option, a2, a3, 0UL, 0UL);

    return r < 0 ? -errno : r;
}

/* one line of a file in /proc, without the newline */
static void proc_line(const char *path, const char *prefix, char *out, size_t size)
{
    FILE *f = fopen(path, "r");
    char line[256];

    snprintf(out, size, "?");
    if (!f)
        return;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, prefix, strlen(prefix))) {
            line[strcspn(line, "\n")] = 0;
            snprintf(out, size, "%s", line + strlen(prefix));
            break;
        }
    }
    fclose(f);
}

/* what the calling thread sees of itself */
struct self { char name[32], comm[32], nnp_proc[32]; long nnp; };

static void look(struct self *s)
{
    memset(s, 0, sizeof(*s));
    if (pc(PR_GET_NAME, (unsigned long)s->name, 0))
        strcpy(s->name, "(error)");
    proc_line("/proc/thread-self/comm", "", s->comm, sizeof(s->comm));
    s->nnp = pc(PR_GET_NO_NEW_PRIVS, 0, 0);
    proc_line("/proc/thread-self/status", "NoNewPrivs:\t", s->nnp_proc, sizeof(s->nnp_proc));
}

static int named(const struct self *s, const char *name)
{
    return !strcmp(s->name, name) && !strcmp(s->comm, name);
}

/* two threads that exist across both migrations and report on request */
struct keeper { pthread_t t; sem_t go, done; const char *name; int nnp; char rename[16]; struct self seen; };

static void *keep(void *arg)
{
    struct keeper *k = arg;

    pc(PR_SET_NAME, (unsigned long)k->name, 0);
    if (k->nnp && pc(PR_SET_NO_NEW_PRIVS, 1, 0))
        die("no_new_privs");
    for (;;) {
        sem_post(&k->done);
        sem_wait(&k->go);
        if (k->rename[0]) {
            pc(PR_SET_NAME, (unsigned long)k->rename, 0);
            k->rename[0] = 0;
        }
        look(&k->seen);
    }
    return NULL;
}

static struct keeper keepers[2] = { { .name = "pm-worker1", .nnp = 1 }, { .name = "pm-worker2" } };

static const struct self *ask(int i)
{
    sem_post(&keepers[i].go);
    sem_wait(&keepers[i].done);
    return &keepers[i].seen;
}

static struct sock_filter deny_getppid[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

/* a filter for this thread only: getppid() must be EPERM from now on */
static void *sandboxed(void *arg)
{
    struct sock_fprog prog = { sizeof(deny_getppid) / sizeof(deny_getppid[0]), deny_getppid };
    static char why[96];
    long set, got;

    (void)arg;
    pc(PR_SET_NO_NEW_PRIVS, 1, 0);
    set = pc(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (unsigned long)&prog);
    got = syscall(SYS_getppid) < 0 ? -errno : 0;
    snprintf(why, sizeof(why), "install %ld, getppid() %s", set, got ? strerror(-got) : "succeeded");
    return set == 0 && got == -EPERM ? NULL : why;
}

static void *inherits(void *arg)
{
    (void)arg;
    return (void *)pc(PR_GET_NO_NEW_PRIVS, 0, 0);
}

struct crowd_arg { int index; long bad; };

static void *renamer(void *arg)
{
    struct crowd_arg *c = arg;
    char want[16], got[16];
    int i;

    for (i = 0; i < 20; i++) {
        snprintf(want, sizeof(want), "pm-%d-%d", c->index, i);
        pc(PR_SET_NAME, (unsigned long)want, 0);
        memset(got, 0, sizeof(got));
        pc(PR_GET_NAME, (unsigned long)got, 0);
        c->bad += !!strcmp(want, got);
    }
    return NULL;
}

static int pdeath(void)
{
    int sig = -1;
    long r = pc(PR_GET_PDEATHSIG, (unsigned long)&sig, 0);

    return r ? (int)r : sig;
}

static void check_state(const char *main_name, const char *name1, const char *name2, const char *when)
{
    char step[96], why[160];
    struct self s;
    const struct self *a, *b;
    struct stat st;

    look(&s);
    snprintf(step, sizeof(step), "%s: the main thread has its name", when);
    snprintf(why, sizeof(why), "'%s', /proc says '%s', expected '%s'", s.name, s.comm, main_name);
    verdict(step, named(&s, main_name), why);
    a = ask(0);
    b = ask(1);
    snprintf(step, sizeof(step), "%s: the other threads have their own names", when);
    snprintf(why, sizeof(why), "'%s'/'%s' and '%s'/'%s'", a->name, a->comm, b->name, b->comm);
    verdict(step, named(a, name1) && named(b, name2), why);
    snprintf(step, sizeof(step), "%s: no_new_privs of the thread that set it", when);
    snprintf(why, sizeof(why), "prctl %ld, /proc %s", a->nnp, a->nnp_proc);
    verdict(step, a->nnp == 1 && !strcmp(a->nnp_proc, "1"), why);
    snprintf(step, sizeof(step), "%s: the process is still not dumpable", when);
    stat("/proc/self/status", &st);
    snprintf(why, sizeof(why), "prctl %ld, /proc owner %u", pc(PR_GET_DUMPABLE, 0, 0), st.st_uid);
    verdict(step, pc(PR_GET_DUMPABLE, 0, 0) == 0 && (!geteuid() || st.st_uid == 0), why);
}

int main(int argc, char **argv)
{
    int secs = 30, filtered = 0, i, n, sig;
    struct crowd_arg crowd[THREADS];
    pthread_t t[THREADS];
    char why[160], buf[32];
    struct self s;
    void *ret;
    double t0, ms;
    long r;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seccomp"))
            filtered = 1;
        else
            secs = atoi(argv[i]);
    }

    if (filtered) {
        struct sock_filter allow = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        struct sock_fprog prog = { 1, &allow };

        if (pc(PR_SET_NO_NEW_PRIVS, 1, 0) || pc(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (unsigned long)&prog))
            die("seccomp");
        printf("prctlmove: PID %d has a seccomp filter\n", getpid());
        countdown("MIGRATE ME NOW", secs);
        printf("Done. With 0109 the migration was refused: see dmesg on the home node.\n");
        return 0;
    }

    signal(SIGUSR1, SIG_IGN);
    signal(SIGUSR2, SIG_IGN);
    unmapped = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unmapped == MAP_FAILED || munmap(unmapped, 4096))
        die("mmap");
    if (pc(PR_SET_NAME, (unsigned long)"pm-main", 0) || pc(PR_SET_PDEATHSIG, SIGUSR1, 0))
        die("prctl");
    for (i = 0; i < 2; i++) {
        sem_init(&keepers[i].go, 0, 0);
        sem_init(&keepers[i].done, 0, 0);
        if (pthread_create(&keepers[i].t, NULL, keep, &keepers[i]))
            die("thread");
        sem_wait(&keepers[i].done);
    }
    if (pc(PR_SET_DUMPABLE, 0, 0))
        die("dumpable");

    printf("prctlmove: PID %d\n", getpid());
    countdown("MIGRATE ME NOW", secs);

    check_state("pm-main", "pm-worker1", "pm-worker2", "away");

    strcpy(keepers[1].rename, "pm-renamed");
    ask(1);
    look(&s);
    snprintf(why, sizeof(why), "worker '%s'/'%s', main '%s'", keepers[1].seen.name, keepers[1].seen.comm, s.name);
    verdict("a thread renames itself and nobody else", named(&keepers[1].seen, "pm-renamed") && named(&s, "pm-main"), why);
    r = pc(PR_SET_NAME, (unsigned long)"pm-away", 0);
    look(&s);
    snprintf(why, sizeof(why), "%ld, '%s', /proc '%s'", r, s.name, s.comm);
    verdict("the main thread renames itself", !r && named(&s, "pm-away"), why);

    snprintf(why, sizeof(why), "prctl %ld, /proc %s", s.nnp, s.nnp_proc);
    verdict("the main thread has no no_new_privs yet", s.nnp == 0 && !strcmp(s.nnp_proc, "0"), why);
    r = pc(PR_SET_NO_NEW_PRIVS, 1, 0);
    look(&s);
    snprintf(why, sizeof(why), "set %ld, prctl %ld, /proc %s", r, s.nnp, s.nnp_proc);
    verdict("no_new_privs set now is in force here", !r && s.nnp == 1 && !strcmp(s.nnp_proc, "1"), why);
    ret = NULL;
    if (!pthread_create(&t[0], NULL, inherits, NULL))
        pthread_join(t[0], &ret);
    verdict("a new thread inherits it", ret == (void *)1, "it does not");

    ret = "no thread";
    if (!pthread_create(&t[0], NULL, sandboxed, NULL))
        pthread_join(t[0], &ret);
    verdict("a seccomp filter installed now is enforced", !ret, ret ? (char *)ret : "");

    sig = pdeath();
    snprintf(why, sizeof(why), "%d", sig);
    verdict("the parent death signal set at home is read", sig == SIGUSR1, why);
    r = pc(PR_SET_PDEATHSIG, SIGUSR2, 0);
    sig = pdeath();
    snprintf(why, sizeof(why), "set %ld, reads %d", r, sig);
    verdict("the parent death signal can be changed", !r && sig == SIGUSR2, why);
    r = pc(PR_SET_PDEATHSIG, 1000, 0);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("a bad signal number is EINVAL", r == -EINVAL, why);
    r = pc(PR_GET_PDEATHSIG, (unsigned long)unmapped, 0);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("a bad pointer for the signal is EFAULT", r == -EFAULT, why);
    r = pc(PR_GET_NAME, (unsigned long)unmapped, 0);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("a bad pointer for the name is EFAULT", r == -EFAULT, why);
    r = pc(0x7777, 0, 0);
    snprintf(why, sizeof(why), "%ld", r);
    verdict("an unknown option is EINVAL", r == -EINVAL, why);

    running("speed");
    t0 = now();
    for (i = 0, n = 0; i < 50 && now() - t0 < 20; i++, n++)
        pc(PR_GET_NAME, (unsigned long)buf, 0);
    ms = (now() - t0) * 1000 / (n ? n : 1);
    snprintf(why, sizeof(why), "%.1f ms per call", ms);
    printf("      (%s)\n", why);
    verdict("a call takes less than 20 ms", ms < 20, why);

    running("8 threads at once");
    for (i = 0; i < THREADS; i++) {
        crowd[i] = (struct crowd_arg){ .index = i };
        if (pthread_create(&t[i], NULL, renamer, &crowd[i]))
            die("thread");
    }
    for (i = 0, n = 0; i < THREADS; i++) {
        pthread_join(t[i], NULL);
        n += crowd[i].bad;
    }
    snprintf(why, sizeof(why), "%d of %d wrong", n, THREADS * 20);
    verdict("8 threads each keep their own name", !n, why);

    countdown("RECALL ME NOW", secs);
    check_state("pm-away", "pm-worker1", "pm-renamed", "home again");
    look(&s);
    snprintf(why, sizeof(why), "prctl %ld, /proc %s", s.nnp, s.nnp_proc);
    verdict("home again: the no_new_privs set away is kept", s.nnp == 1 && !strcmp(s.nnp_proc, "1"), why);
    sig = pdeath();
    snprintf(why, sizeof(why), "%d", sig);
    verdict("home again: the parent death signal set away is kept", sig == SIGUSR2, why);

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

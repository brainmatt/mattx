/*
 * contmove.c - does the frozen Deputy of a migrated process stay frozen when somebody sends it SIGCONT? (0095)
 *
 *     ./contmove [countdown seconds, default 30]     run it on the home node, migrate the printed PID (not the others),
 *                                                    recall it at the second countdown
 *
 * The test itself stays on the home node and watches the state of the migrated child in /proc. It passes only for a
 * migrated process: without a migration step 1 fails.
 *
 * The handler records who sent each SIGCONT. Step 8 counts only the ones this test causes (its own sends and the
 * kernel's orphan one), step 9 lists every other one: MattX's own wake-ups, which the program should not see. (0096)
 * A thread that blocks SIGCONT must have none pending at the end, step 10. (0097)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>

static int fails, stepno;
static char dir[] = "/tmp/contmove-XXXXXX";
static pid_t tester;                                /* the sender of the signals of steps 2-5 */

#define MAX_CONTS 64
static struct { int pid, code, tid; } conts[MAX_CONTS];
static int nconts;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, step, detail[0] ? "  (" : "", detail, detail[0] ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

static const char *path(const char *name)
{
    static char p[128];

    snprintf(p, sizeof(p), "%s/%s", dir, name);
    return p;
}

static void put_line(const char *name, int a, int b)
{
    char tmp[160];
    FILE *f;

    snprintf(tmp, sizeof(tmp), "%s.tmp", path(name));
    f = fopen(tmp, "w");
    if (!f)
        return;
    fprintf(f, "%d %d\n", a, b);
    fclose(f);
    rename(tmp, path(name));
}

static int get_line(const char *name, int *a, int *b, int seconds)
{
    int i;

    for (i = 0; i < seconds * 10; i++) {
        FILE *f = fopen(path(name), "r");

        if (f) {
            int n = fscanf(f, "%d %d", a, b);

            fclose(f);
            if (n == 2)
                return 1;
        }
        usleep(100000);
    }
    return 0;
}

/* the states of all threads, e.g. "TT": 1 if every one of them is stopped */
static int all_stopped(pid_t pid, char *states, size_t size)
{
    char p[64], line[512];
    struct dirent *e;
    size_t n = 0;
    int ok = 1;
    DIR *d;

    snprintf(p, sizeof(p), "/proc/%d/task", pid);
    d = opendir(p);
    if (!d) {
        snprintf(states, size, "gone");
        return 0;
    }
    while ((e = readdir(d))) {
        char sp[128], *s;
        FILE *f;

        if (e->d_name[0] == '.')
            continue;
        snprintf(sp, sizeof(sp), "/proc/%d/task/%.16s/stat", pid, e->d_name);
        f = fopen(sp, "r");
        if (!f)
            continue;
        if (fgets(line, sizeof(line), f) && (s = strrchr(line, ')')) && n + 1 < size) {
            states[n++] = s[2];
            ok &= s[2] == 'T';
        }
        fclose(f);
    }
    closedir(d);
    states[n] = 0;
    return ok && n;
}

/* judge one way of sending SIGCONT, and stop the process again if it woke up, so that the next step stands alone */
static void stays_frozen(const char *step, pid_t pid)
{
    char states[64], d[96];
    int ok;

    sleep(1);
    ok = all_stopped(pid, states, sizeof(states));
    snprintf(d, sizeof(d), "thread states %s", states);
    verdict(step, ok, ok ? "" : d);
    if (!ok) {
        kill(pid, SIGSTOP);
        sleep(1);
    }
}

static void on_cont(int sig, siginfo_t *si, void *ctx)
{
    int i = __atomic_fetch_add(&nconts, 1, __ATOMIC_SEQ_CST);

    (void)sig;
    (void)ctx;
    if (i < MAX_CONTS) {
        conts[i].pid = si->si_pid;
        conts[i].code = si->si_code;
        conts[i].tid = (int)syscall(SYS_gettid);
    }
}

/* ours: the kernel's orphaned group (SI_KERNEL), or sent by the test process */
static int from_test(int i)
{
    return conts[i].code == SI_KERNEL || conts[i].pid == tester;
}

static void *idle_thread(void *arg)
{
    (void)arg;
    put_line("tid", (int)syscall(SYS_gettid), 0);
    for (;;)
        sleep(1);
    return NULL;
}

/* blocks SIGCONT: a wake-up that is queued for it stays pending instead of running the handler */
static void *blocked_thread(void *arg)
{
    sigset_t set, pending;

    (void)arg;
    sigemptyset(&set);
    sigaddset(&set, SIGCONT);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    put_line("blocking", 1, 0);
    while (access(path("finish"), F_OK))
        sleep(1);
    sigemptyset(&pending);
    sigpending(&pending);
    put_line("blocked", sigismember(&pending, SIGCONT), 0);
    return NULL;
}

/* the process to migrate */
static void subject(void)
{
    struct sigaction sa;
    int ticks = 0, ours = 0, others = 0, n, i;
    pthread_t t, blocker;
    FILE *f;
    int x, y;

    signal(SIGHUP, SIG_IGN);                        /* like nohup */
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_cont;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGCONT, &sa, NULL);
    setpgid(0, 0);
    if (pthread_create(&t, NULL, idle_thread, NULL) || pthread_create(&blocker, NULL, blocked_thread, NULL))
        _exit(1);
    if (!get_line("blocking", &x, &y, 5))
        _exit(1);
    put_line("pid", getpid(), 0);
    while (access(path("finish"), F_OK) && ticks < 3600) {
        sleep(1);
        ticks++;
    }
    pthread_join(blocker, NULL);                    /* its answer is written before the result */
    n = __atomic_load_n(&nconts, __ATOMIC_SEQ_CST);
    f = fopen(path("others"), "w");
    for (i = 0; i < n && i < MAX_CONTS; i++) {
        if (from_test(i)) {
            ours++;
            continue;
        }
        others++;
        if (f)
            fprintf(f, "      from PID %d, si_code %d, handled by thread %d\n", conts[i].pid, conts[i].code, conts[i].tid);
    }
    if (f)
        fclose(f);
    put_line("result", ticks, ours);
    put_line("wakes", others, n);                   /* written after "others" is complete */
    _exit(0);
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

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    int go[2], pid, tid, x, ticks, got, others, total;
    char line[160];
    FILE *f;
    union sigval v = { 0 };
    char states[64], d[96];
    pid_t parent;

    tester = getpid();
    if (!mkdtemp(dir) || pipe(go))
        die("setup");

    /* me -> a parent in a process group of its own -> the subject: when the parent exits, the subject's group is orphaned */
    parent = fork();
    if (parent < 0)
        die("fork");
    if (parent == 0) {
        char c;

        close(go[1]);
        setpgid(0, 0);
        if (fork() == 0) {
            close(go[0]);
            subject();
        }
        if (read(go[0], &c, 1) < 0)
            _exit(1);
        _exit(0);
    }
    close(go[0]);
    if (!get_line("pid", &pid, &x, 5) || !get_line("tid", &tid, &x, 5))
        die("subject");

    printf("contmove: migrate PID %d  (this test is PID %d and stays here; directory %s)\n", pid, getpid(), dir);
    countdown("MIGRATE IT NOW", secs);

    x = all_stopped(pid, states, sizeof(states));
    snprintf(d, sizeof(d), "thread states %s", states);
    verdict("the Deputy is frozen", x, x ? "" : d);
    if (!x) {
        printf("PID %d was not migrated, giving up\n", pid);
        kill(pid, SIGKILL);
        return 1;
    }

    kill(pid, SIGCONT);
    stays_frozen("kill(SIGCONT)", pid);
    syscall(SYS_tgkill, pid, tid, SIGCONT);
    stays_frozen("tgkill(SIGCONT) to another thread", pid);
    sigqueue(pid, SIGCONT, v);
    stays_frozen("sigqueue(SIGCONT)", pid);
    killpg(pid, SIGCONT);
    stays_frozen("killpg(SIGCONT), what fg does", pid);

    if (write(go[1], "x", 1) != 1)                  /* the parent exits: the kernel sends SIGHUP + SIGCONT */
        die("pipe");
    close(go[1]);
    stays_frozen("orphaned process group (logout with a stopped job)", pid);

    countdown("RECALL IT NOW", secs);
    put_line("finish", 0, 0);
    got = get_line("result", &ticks, &x, 20);
    snprintf(d, sizeof(d), got ? "%d ticks" : "no result within 20 s", ticks);
    verdict("after the recall it carries on and finishes", got, d);
    snprintf(d, sizeof(d), "handler ran %d times", got ? x : -1);
    verdict("none of the dropped signals arrives later", got && x == 0, got && x == 0 ? "" : d);

    got = get_line("wakes", &others, &total, 5);
    snprintf(d, sizeof(d), "handler ran %d times for other senders", got ? others : -1);
    verdict("MattX's wake-ups are invisible to the program", got && others == 0, got && others == 0 ? "" : d);
    f = fopen(path("others"), "r");
    if (f) {
        while (fgets(line, sizeof(line), f))
            fputs(line, stdout);
        fclose(f);
    }

    got = get_line("blocked", &x, &total, 5);
    verdict("nothing is left pending for a thread that blocks SIGCONT", got && x == 0,
            got && x == 0 ? "" : got ? "SIGCONT is pending" : "no answer");

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

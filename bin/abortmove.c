/*
 * abortmove -- a migration that fails on the target must not take the process with it (0152 / 0153).
 *
 *   sudo bin/abortmove [seconds]        (default: watch for 90 seconds)
 *
 * The tool forks a child that sends a heartbeat ten times a second. Migrate the CHILD (the PID it prints) to a node
 * that cannot finish the import. The parent stays at home, so it can tell what happened even if the child never comes
 * back. It needs root to read the kernel log.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAUSE_LIMIT 20.0        /* longer than this is a FAIL */

struct beat { uint64_t seq; double t; };

static int fails, stepno;

static double now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void step(int ok, const char *what)
{
    printf("%s  %2d  %s\n", ok ? "PASS" : "FAIL", ++stepno, what);
    if (!ok)
        fails++;
}

static void child(int fd)
{
    int null = open("/dev/null", O_RDWR);
    struct beat b = { 0, 0 };

    setpgid(0, 0);                      /* Ctrl-Z in the shell must not stop the guinea pig */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (null >= 0) {
        dup2(null, 0);
        dup2(null, 1);
        dup2(null, 2);
        if (null > 2)
            close(null);
    }
    for (;;) {
        b.seq++;
        b.t = now();
        if (write(fd, &b, sizeof(b)) != sizeof(b))
            _exit(1);
        usleep(100000);
    }
}

/* the process state letter of /proc/<pid>/stat: T = stopped (frozen, or a Deputy) */
static char state_of(pid_t pid)
{
    char path[64], buf[512], *p;
    ssize_t n;
    int fd;

    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return '?';
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return '?';
    buf[n] = '\0';
    p = strrchr(buf, ')');
    return p && p[1] ? p[2] : '?';
}

/* shows the MattX lines of the kernel log that name the child */
static int kernel_lines(int kmsg, pid_t pid)
{
    char rec[8192], key[32], *text, *p;
    int found = 0;
    ssize_t n;

    snprintf(key, sizeof(key), "PID %d", pid);
    while (kmsg >= 0) {
        n = read(kmsg, rec, sizeof(rec) - 1);
        if (n < 0 && errno == EPIPE)
            continue;                   /* records were overwritten, go on with the next one */
        if (n <= 0)
            break;
        rec[n] = '\0';
        text = strchr(rec, ';');
        if (!text || !strstr(++text, "MattX"))
            continue;
        text[strcspn(text, "\n")] = '\0';
        p = strstr(text, key);
        if (!p || isdigit((unsigned char)p[strlen(key)]))
            continue;
        printf("      kernel: %s\n", text);
        found = 1;
    }
    return found;
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 90;
    int p[2], kmsg, logged = 0, lost = 0, paused = 0;
    double end, longest = 0;
    double arrived = 0;                 /* 0154: when the parent got the last beat, on the PARENT's clock */
    struct beat b, last = { 0, 0 };
    pid_t pid;
    char st;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (seconds < 1)
        seconds = 90;
    kmsg = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (kmsg < 0) {
        perror("abortmove: /dev/kmsg (run it as root)");
        return 2;
    }
    lseek(kmsg, 0, SEEK_END);
    if (pipe(p)) {
        perror("pipe");
        return 2;
    }
    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        close(p[0]);
        child(p[1]);
    }
    close(p[1]);
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    printf("abortmove: migrate PID %d now (the child, not this one). Watching for %d seconds.\n", pid, seconds);

    end = now() + seconds;
    while (now() < end) {
        struct pollfd pf = { .fd = p[0], .events = POLLIN };

        poll(&pf, 1, 200);
        while (read(p[0], &b, sizeof(b)) == sizeof(b)) {
            if (last.seq) {
                double gap = b.t - last.t;

                if (b.seq != last.seq + 1)
                    lost++;
                if (gap > longest)
                    longest = gap;
                if (gap > 1.0)
                    printf("      running again after a pause of %.1f s\n", gap);
                paused = 0;
            }
            last = b;
            arrived = now();
        }
        /* 0154: never now() - last.t: a migrated child stamps its beats with the clock of the other node */
        if (!paused && last.seq && now() - arrived > 1.0) {
            printf("      paused ...\n");
            paused = 1;
        }
        logged |= kernel_lines(kmsg, pid);
    }

    st = state_of(pid);
    if (last.seq && now() - arrived > longest)
        longest = now() - arrived;
    if (st == 'T' && last.seq && now() - arrived < 2.0)
        printf("the child runs on the other node: the migration SUCCEEDED, the pause times compare two clocks\n");
    printf("longest pause: %.1f s\n", longest);
    step(logged || longest > 1.0, "a migration was attempted (kernel log or a pause)");
    step(last.seq && now() - arrived < 2.0, "the process is running again");
    step(st != 'T' && st != '?', "it runs here on the home node (not a stopped Deputy)");
    step(longest <= PAUSE_LIMIT, "it was never paused for more than 20 s");
    step(!lost, "no heartbeat lost or repeated");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    printf("%s (%d steps, %d failed)\n", fails ? "FAILED" : "ALL OK", stepno, fails);
    return fails ? 1 : 0;
}

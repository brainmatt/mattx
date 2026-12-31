/*
 * shmnsmove: two containers with the SAME shmid must not see each other (MattX 0137, 0138). Needs root.
 *
 *   sudo bin/shmnsmove [seconds=30]   migrate BOTH printed PIDs during the first countdown, recall both in the second
 *
 * Side A and side B each live in an IPC namespace of their own, where their data segment gets the same shmid. In each,
 * a PEER stays at home and a CHILD that attached the segment is migrated. Both run ping-pong rounds on their segment at
 * the same time: a side must never read anything but its own bytes. Use a coherent DSM mode. Without migrating, every
 * step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SIZE    (64 * 1024)
#define TEXT    64
#define RUN_SEC 10

struct mailbox { volatile int req, done; int result; char want[TEXT], put[TEXT]; };

static struct mailbox *box;
static char side;
static int fails, stepno;
static char detail[200];

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
{
    printf("%s  %c%d  %s%s%s%s\n", ok ? "PASS" : "FAIL", side, ++stepno, step, !ok ? "  (" : "", ok ? "" : detail,
           !ok ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

static void msleep_(int ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };

    nanosleep(&t, NULL);
}

static double now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* 1 when p holds want, waiting up to 2 s (a byte of the other node may take a moment) */
static int reads(const char *p, const char *want)
{
    for (int n = 0; n < 2000; n++) {
        if (!strncmp(p, want, TEXT))
            return 1;
        msleep_(1);
    }
    snprintf(detail, sizeof(detail), "read \"%.24s\", expected \"%.24s\"", p, want);
    return 0;
}

/* the peer (stays home): read want, answer with put */
static void peer(pid_t child, char *data, int boxid, int dataid)
{
    int status, seen = 0;

    for (;;) {
        if (waitpid(child, &status, WNOHANG) == child)
            break;
        if (box->req == seen) {
            msleep_(1);
            continue;
        }
        seen = box->req;
        __sync_synchronize();
        box->result = reads(data, box->want);
        if (!box->result)
            printf("      %c: the peer at home %s\n", side, detail);
        memcpy(data + 4096, box->put, TEXT);
        __sync_synchronize();
        box->done = seen;
    }
    shmctl(boxid, IPC_RMID, NULL);
    shmctl(dataid, IPC_RMID, NULL);
    exit(WIFEXITED(status) ? WEXITSTATUS(status) : 2);
}

static int ask(const char *want, const char *put)
{
    int seq = box->req + 1;

    snprintf(box->want, TEXT, "%s", want);
    snprintf(box->put, TEXT, "%s", put);
    __sync_synchronize();
    box->req = seq;
    for (int n = 0; n < 10000; n++) {
        if (box->done == seq)
            return box->result;
        msleep_(1);
    }
    snprintf(detail, sizeof(detail), "the peer did not answer in 10 s");
    return 0;
}

static void run_child(char *data, int seconds)
{
    char own[TEXT], put[TEXT], back[TEXT];
    double end;
    int rounds = 0, bad = 0;

    snprintf(own, TEXT, "side %c from home", side);
    sleep(seconds + 1);                                 /* MIGRATE: print after the launcher's countdown */

    verdict("away: the data from before the migration is its own", reads(data, own));

    end = now() + RUN_SEC;
    while (now() < end && bad < 5) {
        snprintf(put, TEXT, "side %c away %d", side, rounds);
        snprintf(back, TEXT, "side %c home %d", side, rounds);
        memcpy(data, put, TEXT);
        if (!ask(put, back) || !reads(data + 4096, back)) {
            bad++;
            printf("      %c: round %d: %s\n", side, rounds, detail);
        }
        rounds++;
    }
    snprintf(detail, sizeof(detail), "%d bad of %d rounds", bad, rounds);
    printf("      %c: %d rounds\n", side, rounds);
    verdict("ping-pong with the peer while the other container does the same", !bad && rounds);

    sleep(seconds + 2);                                 /* RECALL */
    snprintf(put, TEXT, "side %c back", side);
    memcpy(data, put, TEXT);
    verdict("back home: it and the peer still share the segment", ask(put, put) && reads(data + 4096, put));
    printf("%c: %s, %d of %d steps failed\n", side, fails ? "FAILED" : "ALL OK", fails, stepno);
    exit(fails ? 1 : 0);
}

static void run_side(int seconds, int report)
{
    int boxid, dataid, info[2];
    char *data;
    pid_t child;

    if (unshare(CLONE_NEWIPC))
        die("unshare(CLONE_NEWIPC), run as root");
    /* the data segments of both sides get the same id, the mailboxes must not: they carry the test itself */
    if (side == 'A') {
        boxid = shmget(IPC_PRIVATE, sizeof(*box), IPC_CREAT | 0600);
        dataid = shmget(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
    } else {
        int filler = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);

        dataid = shmget(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
        boxid = shmget(IPC_PRIVATE, sizeof(*box), IPC_CREAT | 0600);
        shmctl(filler, IPC_RMID, NULL);
    }
    if (boxid < 0 || dataid < 0)
        die("shmget");
    box = shmat(boxid, NULL, 0);
    data = shmat(dataid, NULL, 0);
    if (box == (void *)-1 || data == (void *)-1)
        die("shmat");
    memset(box, 0, sizeof(*box));
    snprintf(data, TEXT, "side %c from home", side);

    child = fork();
    if (child < 0)
        die("fork");
    if (!child) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(report);
        run_child(data, seconds);                       /* does not return */
    }
    info[0] = child;
    info[1] = dataid;
    if (write(report, info, sizeof(info)) != sizeof(info))
        die("write");
    close(report);
    peer(child, data, boxid, dataid);                   /* does not return */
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
    int seconds = argc > 1 ? atoi(argv[1]) : 30;
    int info[2][2], status, bad = 0;
    pid_t sides[2];

    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < 2; i++) {
        int fd[2];

        if (pipe(fd))
            die("pipe");
        sides[i] = fork();
        if (sides[i] < 0)
            die("fork");
        if (!sides[i]) {
            close(fd[0]);
            side = 'A' + i;
            run_side(seconds, fd[1]);                   /* does not return */
        }
        close(fd[1]);
        if (read(fd[0], info[i], sizeof(info[i])) != sizeof(info[i]))
            exit(2);
        close(fd[0]);
    }
    printf("shmnsmove: migrate PIDs %d (A) and %d (B)\n", info[0][0], info[1][0]);
    if (info[0][1] != info[1][1]) {
        printf("FATAL the two segments have different ids (%d, %d): nothing would be tested\n", info[0][1], info[1][1]);
        exit(2);
    }
    printf("shmnsmove: both data segments have shmid %d, each in its own IPC namespace\n", info[0][1]);
    countdown("MIGRATE both now:", seconds);
    printf("-- away, %d s of rounds --\n", RUN_SEC);
    sleep(RUN_SEC + 2);
    countdown("RECALL both now: ", seconds);
    for (int i = 0; i < 2; i++)
        bad += waitpid(sides[i], &status, 0) != sides[i] || !WIFEXITED(status) || WEXITSTATUS(status);
    printf("%s\n", bad ? "FAILED" : "ALL OK");
    return bad ? 1 : 0;
}

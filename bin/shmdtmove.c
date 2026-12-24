/*
 * shmdtmove.c - can a migrated process detach the SysV segments it attached before the migration? (0091)
 *
 *     ./shmdtmove [countdown seconds, default 30]     migrate it at the countdown; it finishes on the target
 *
 * Run it with the DSM settings in which the MESI write-notify is active (as for mpitest). A stock kernel passes every
 * step. A migrated run of 0090 gets EINVAL from shmdt() (steps 2-4 and 9).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>

#define SEGS 2
static const size_t size[SEGS] = { 36 * 1024, 4 * 1024 * 1024 };   /* the sizes UCX used */

static int id[SEGS + 1] = { -1, -1, -1 };
static int fails;

static void cleanup(void)
{
    int i;

    for (i = 0; i <= SEGS; i++)
        if (id[i] >= 0)
            shmctl(id[i], IPC_RMID, NULL);
}

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", step);
    fflush(stdout);
    fails += !ok;
}

/* is nothing mapped at @p? mincore() looks without touching the page */
static int unmapped(void *p)
{
    unsigned char v;

    errno = 0;
    return mincore(p, 4096, &v) == -1 && errno == ENOMEM;
}

static long attached(int shmid)
{
    /* room to spare: MattX (up to 0091) writes 128 bytes back for a forwarded shmctl(), more than a shmid_ds */
    union { struct shmid_ds ds; char room[256]; } u;

    memset(&u, 0, sizeof(u));
    return shmctl(shmid, IPC_STAT, &u.ds) ? -1 : (long)u.ds.shm_nattch;
}

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    char *p[SEGS], *q;
    int i, s, ok, detached = 1, gone = 1, counted = 1, data = 1, first;

    atexit(cleanup);
    for (i = 0; i < SEGS; i++) {
        id[i] = shmget(IPC_PRIVATE, size[i], IPC_CREAT | 0600);
        if (id[i] < 0)
            die("shmget");
        p[i] = shmat(id[i], NULL, 0);
        if (p[i] == (void *)-1)
            die("shmat");
        strcpy(p[i], "before the migration");
    }

    printf("shmdtmove: PID %d, segments %d %d - MIGRATE ME NOW (%d s)\n", getpid(), id[0], id[1], countdown);
    fflush(stdout);
    for (s = countdown; s > 0; s--)
        sleep(1);

    ok = 1;
    for (i = 0; i < SEGS; i++) {
        ok &= !strcmp(p[i], "before the migration");
        strcpy(p[i] + 4096, "written away");
    }
    verdict("1 the segments attached before are usable", ok);

    for (i = 0; i < SEGS; i++) {
        errno = 0;
        first = shmdt(p[i]);
        if (first)
            printf("note: shmdt of segment %d: %s\n", id[i], strerror(errno));
        detached &= !first;
        gone &= !first && unmapped(p[i]);     /* after a failed shmdt the old address is not touched again */
        counted &= attached(id[i]) == 0;
    }
    verdict("2 shmdt() of those segments succeeds", detached);
    verdict("3 and the addresses are gone", gone);
    verdict("4 and the home node counts no attachment", counted);

    sleep(1);
    for (i = 0; i < SEGS; i++) {
        q = shmat(id[i], NULL, 0);
        data &= q != (void *)-1 && !strcmp(q + 4096, "written away") && !strcmp(q, "before the migration");
        if (q != (void *)-1)
            data &= !shmdt(q);
    }
    verdict("5 what was written is there after attaching again", data);

    id[SEGS] = shmget(IPC_PRIVATE, size[0], IPC_CREAT | 0600);
    q = id[SEGS] < 0 ? (void *)-1 : shmat(id[SEGS], NULL, 0);
    ok = q != (void *)-1;
    if (ok) {
        strcpy(q, "born away");
        ok = !strcmp(q, "born away");
        ok &= !shmdt(q) && unmapped(q);
    }
    verdict("6 a segment attached away detaches", ok);

    errno = 0;
    verdict("7 shmdt() of an address with nothing there is EINVAL", shmdt((void *)0x10000) == -1 && errno == EINVAL);

    q = shmat(id[0], NULL, 0);
    ok = q != (void *)-1 && !shmdt(q);
    errno = 0;
    verdict("8 a second shmdt() of the same address is EINVAL", ok && shmdt(q) == -1 && errno == EINVAL);
    errno = 0;
    verdict("9 also for a segment from before the migration", detached && shmdt(p[0]) == -1 && errno == EINVAL);

    printf("shmdtmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

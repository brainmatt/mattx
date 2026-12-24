/*
 * shmctlmove.c - does shmctl() of a migrated process behave like a local one? (0092)
 *
 *     ./shmctlmove [countdown seconds, default 30]     migrate it at the countdown; it finishes on the target
 *
 * A stock kernel passes every step. A migrated run of 0091 writes past the buffer, ignores what IPC_SET passes and
 * leaves the IPC_INFO, SHM_INFO and SHM_STAT buffers empty. Such a run may leave a segment owned by root: see "ipcs -m".
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ipc.h>
#include <sys/shm.h>

#define SIZE (36 * 1024)
#define FILL 0xa5

/* every result buffer has room behind the structure, to see what gets written there */
union buf {
    struct shmid_ds ds;
    struct shminfo info;
    struct shm_info used;
    unsigned char raw[256];
};

static int id[2] = { -1, -1 };      /* [0] is changed by the IPC_SET steps, [1] is only looked at */
static int fails;

static void cleanup(void)
{
    int i;

    for (i = 0; i < 2; i++)
        if (id[i] >= 0)
            shmctl(id[i], IPC_RMID, NULL);
}

static void verdict(const char *step, int ok)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", step);
    fflush(stdout);
    fails += !ok;
}

static int ctl(int shmid, int cmd, union buf *b)
{
    memset(b, FILL, sizeof(*b));
    return shmctl(shmid, cmd, &b->ds);
}

/* nothing behind the first @len bytes was touched */
static int clean_behind(const union buf *b, size_t len)
{
    size_t i;

    for (i = len; i < sizeof(b->raw); i++)
        if (b->raw[i] != FILL)
            return 0;
    return 1;
}

static int fails_with(int ret, int err) { return ret == -1 && errno == err; }

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    union buf b, set;
    struct shminfo before;
    int i, s, max, ok;
    uid_t uid = geteuid();
    gid_t gid = getegid();

    atexit(cleanup);
    for (i = 0; i < 2; i++) {
        id[i] = shmget(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
        if (id[i] < 0) {
            perror("FATAL shmget");
            return 2;
        }
    }
    if (ctl(0, IPC_INFO, &b) < 0) {
        perror("FATAL IPC_INFO");
        return 2;
    }
    before = b.info;

    printf("shmctlmove: PID %d, segments %d %d - MIGRATE ME NOW (%d s)\n", getpid(), id[0], id[1], countdown);
    fflush(stdout);
    for (s = countdown; s > 0; s--)
        sleep(1);

    ok = !ctl(id[1], IPC_STAT, &b) && b.ds.shm_segsz == SIZE && (b.ds.shm_perm.mode & 0777) == 0600;
    verdict("1 IPC_STAT reports the segment", ok);
    verdict("2 IPC_STAT writes nothing behind struct shmid_ds", clean_behind(&b, sizeof(b.ds)));

    max = ctl(0, IPC_INFO, &b);
    verdict("3 IPC_INFO fills its buffer, and only that",
            max >= 0 && b.info.shmmax == before.shmmax && b.info.shmmni == before.shmmni && clean_behind(&b, sizeof(b.info)));
    i = ctl(0, SHM_INFO, &b);
    verdict("4 so does SHM_INFO",
            i >= 0 && b.used.used_ids >= 2 && b.used.used_ids < 100000 && clean_behind(&b, sizeof(b.used)));

    ok = 0;
    for (i = 0; i <= max && !ok; i++)
        if (ctl(i, SHM_STAT, &b) == id[1])
            ok = b.ds.shm_segsz == SIZE && clean_behind(&b, sizeof(b.ds));
    verdict("5 SHM_STAT by index finds the segment", ok);

    errno = 0;
    verdict("6 IPC_STAT into a bad address is EFAULT", fails_with(shmctl(id[1], IPC_STAT, (struct shmid_ds *)16), EFAULT));

    /* from here on segment 0 is changed */
    ok = !ctl(id[0], IPC_STAT, &set);
    set.ds.shm_perm.mode = 0640;
    ok = ok && !shmctl(id[0], IPC_SET, &set.ds);
    ok = ok && !ctl(id[0], IPC_STAT, &b) && (b.ds.shm_perm.mode & 0777) == 0640;
    verdict("7 IPC_SET sets the mode that was passed", ok);
    verdict("8 and keeps owner and group", ok && b.ds.shm_perm.uid == uid && b.ds.shm_perm.gid == gid);
    errno = 0;
    verdict("9 IPC_SET from a bad address is EFAULT", fails_with(shmctl(id[0], IPC_SET, (struct shmid_ds *)16), EFAULT));

    ok = !shmctl(id[0], IPC_RMID, NULL);
    errno = 0;
    ok = ok && ctl(id[0], IPC_STAT, &b) == -1 && (errno == EINVAL || errno == EIDRM);
    verdict("10 IPC_RMID removes the segment", ok);
    if (ok)
        id[0] = -1;

    printf("shmctlmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

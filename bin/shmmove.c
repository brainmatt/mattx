/*
 * shmmove: shmget(), shmat(), shmctl() and shmdt() of a migrated process (MattX 0130 - 0136).
 *
 *   bin/shmmove [seconds=30]   migrate the printed PID during the first countdown, recall it during the second
 *
 * The parent stays at home as the PEER: it attaches the segments the migrated child creates and reads and writes them,
 * so every data step goes through the DSM engine (use a coherent DSM mode). Without migrating, every step passes on a
 * plain Linux kernel.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <stddef.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SIZE  (64 * 1024)
#define TEXT  64
#define SLOTS 8

enum { CMD_CHECK = 1, CMD_ATTACH, CMD_SWAP, CMD_DETACH, CMD_QUIT };

/* the mailbox: a segment both sides have attached since before the migration */
struct mailbox {
    volatile int req, done;
    int cmd, shmid, result;
    char want[TEXT], put[TEXT];
    int nids;
    int ids[512];                   /* every segment the child made: the parent removes what is left */
};

static struct mailbox *box;
static int fails, stepno;
static char detail[200];
static pthread_mutex_t ids_lock = PTHREAD_MUTEX_INITIALIZER;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
{
    printf("%s  %2d  %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, step, !ok ? "  (" : "", ok ? "" : detail, !ok ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

/* call it right after the call that must succeed / fail, errno is still its */
static int succeeds(long rc)
{
    if (rc == -1)
        snprintf(detail, sizeof(detail), "returned -1, %s", strerror(errno));
    return rc != -1;
}

static int fails_with(long rc, int want)
{
    int got = errno;

    if (rc != -1 || got != want)
        snprintf(detail, sizeof(detail), "returned %ld, %s; expected -1, %s", rc, rc == -1 ? strerror(got) : "Success",
                 strerror(want));
    return rc == -1 && got == want;
}

static __thread sigjmp_buf jb;

static void on_segv(int sig) { (void)sig; siglongjmp(jb, 1); }

/* 1 = the byte could be written, 0 = SIGSEGV */
static int can_write(volatile char *p)
{
    if (sigsetjmp(jb, 1))
        return 0;
    *p = 'X';
    return 1;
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

static void msleep_(int ms)
{
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };

    nanosleep(&t, NULL);
}

static int new_segment(key_t key, size_t size, int flags)
{
    int id = shmget(key, size, flags);

    if (id >= 0 && (flags & IPC_CREAT)) {
        pthread_mutex_lock(&ids_lock);
        if (box->nids < (int)(sizeof(box->ids) / sizeof(box->ids[0])))
            box->ids[box->nids++] = id;
        pthread_mutex_unlock(&ids_lock);
    }
    return id;
}

static void *attach(int id, const void *addr, int flags)
{
    void *p = shmat(id, addr, flags);

    if (p == (void *)-1)
        snprintf(detail, sizeof(detail), "shmat: %s", strerror(errno));
    return p;
}

/* ---- the peer (stays home) ---- */
static void peer(pid_t child)
{
    char *held = NULL;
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
        box->result = 0;
        if (box->cmd == CMD_CHECK) {                /* attach, read want, write put, detach */
            char *p = shmat(box->shmid, NULL, 0);

            if (p != (void *)-1) {
                box->result = !strncmp(p, box->want, TEXT);
                memcpy(p + 4096, box->put, TEXT);
                shmdt(p);
            }
        } else if (box->cmd == CMD_ATTACH) {
            held = shmat(box->shmid, NULL, 0);
            box->result = held != (void *)-1;
        } else if (box->cmd == CMD_SWAP && held && held != (void *)-1) {
            box->result = !strncmp(held, box->want, TEXT);
            memcpy(held + 4096, box->put, TEXT);
        } else if (box->cmd == CMD_DETACH && held && held != (void *)-1) {
            box->result = !shmdt(held);
            held = NULL;
        }
        __sync_synchronize();
        box->done = seen;
    }
    for (int i = 0; i < box->nids; i++)
        shmctl(box->ids[i], IPC_RMID, NULL);
    exit(WIFEXITED(status) ? WEXITSTATUS(status) : 2);
}

static int ask(int cmd, int shmid, const char *want, const char *put)
{
    int n, seq = box->req + 1;

    box->cmd = cmd;
    box->shmid = shmid;
    snprintf(box->want, TEXT, "%s", want ? want : "");
    snprintf(box->put, TEXT, "%s", put ? put : "");
    __sync_synchronize();
    box->req = seq;
    for (n = 0; n < 10000; n++) {
        if (box->done == seq)
            return box->result;
        msleep_(1);
    }
    snprintf(detail, sizeof(detail), "the peer did not answer in 10 s");
    return 0;
}

/* a byte that the other node wrote may take a moment in the lazy modes */
static int reads(const char *p, const char *want)
{
    for (int n = 0; n < 2000; n++) {
        if (!strncmp(p, want, TEXT))
            return 1;
        msleep_(1);
    }
    snprintf(detail, sizeof(detail), "read \"%.20s\", expected \"%.20s\"", p, want);
    return 0;
}

static int unmapped(void *p)
{
    unsigned char v;

    return mincore(p, 4096, &v) == -1 && errno == ENOMEM;
}

static long nattch(int id)
{
    struct shmid_ds ds;

    return shmctl(id, IPC_STAT, &ds) ? -1 : (long)ds.shm_nattch;
}

static void *thread_loop(void *arg)
{
    long bad = 0;

    for (int i = 0; i < 25; i++) {
        int id = new_segment(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
        char *p = id < 0 ? (void *)-1 : shmat(id, NULL, 0);

        if (p == (void *)-1) {
            bad++;
        } else {
            snprintf(p, TEXT, "thread %ld %d", (long)arg, i);
            bad += atoi(p + 7) != (long)arg || shmdt(p) != 0;
        }
        if (id >= 0)
            bad += shmctl(id, IPC_RMID, NULL) != 0;
    }
    return (void *)bad;
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 30;
    int boxid, before, rosg, id, id2, keyid, i, ok;
    char *old, *ro, *p, *q, *r;
    struct sigaction sa = { .sa_handler = on_segv };
    struct shmid_ds ds;
    key_t key;
    pid_t child;
    pthread_t th[4];

    setvbuf(stdout, NULL, _IOLBF, 0);
    boxid = shmget(IPC_PRIVATE, sizeof(struct mailbox), IPC_CREAT | 0600);
    before = shmget(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
    if (boxid < 0 || before < 0)
        die("shmget");
    box = shmat(boxid, NULL, 0);
    old = shmat(before, NULL, 0);
    if (box == (void *)-1 || old == (void *)-1)
        die("shmat");
    memset(box, 0, sizeof(*box));
    box->ids[box->nids++] = boxid;
    box->ids[box->nids++] = before;
    strcpy(old, "attached before the migration");
    /* one more segment, of which the child keeps only a read-only attach */
    rosg = shmget(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
    q = rosg < 0 ? (void *)-1 : shmat(rosg, NULL, 0);
    ro = rosg < 0 ? (void *)-1 : shmat(rosg, NULL, SHM_RDONLY);
    if (q == (void *)-1 || ro == (void *)-1)
        die("read-only segment");
    box->ids[box->nids++] = rosg;
    strcpy(q, "read-only from home");
    shmdt(q);
    sigaction(SIGSEGV, &sa, NULL);

    child = fork();
    if (child < 0)
        die("fork");
    if (child)
        peer(child);                                /* does not return */
    prctl(PR_SET_PDEATHSIG, SIGKILL);

    key = 0x4d580000 | (getpid() & 0xffff);
    printf("shmmove: migrate PID %d\n", getpid());
    countdown("MIGRATE it now:", seconds);
    printf("-- away --\n");

    /* shmget() (0130) */
    id = new_segment(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
    verdict("shmget(IPC_PRIVATE)", succeeds(id));
    keyid = new_segment(key, SIZE, IPC_CREAT | IPC_EXCL | 0600);
    ok = succeeds(keyid);
    if (ok) {
        i = shmget(key, 0, 0);
        ok = i == keyid;
        if (!ok)
            snprintf(detail, sizeof(detail), "lookup gave %d, created %d", i, keyid);
    }
    verdict("shmget() of a key: create, then find the same segment", ok);
    verdict("shmget(IPC_EXCL) again: EEXIST", fails_with(shmget(key, SIZE, IPC_CREAT | IPC_EXCL | 0600), EEXIST));
    verdict("shmget() of a missing key: ENOENT", fails_with(shmget(key ^ 0x10000000, SIZE, 0), ENOENT));
    verdict("shmget() of a key with a bigger size: EINVAL", fails_with(shmget(key, 2 * SIZE, 0), EINVAL));

    /* shmctl() (0131) */
    memset(&ds, 0, sizeof(ds));
    ok = succeeds(shmctl(id, IPC_STAT, &ds));
    if (ok && (ds.shm_segsz != SIZE || (ds.shm_perm.mode & 0777) != 0600 || ds.shm_nattch != 0)) {
        snprintf(detail, sizeof(detail), "size %zu mode %o nattch %lu", ds.shm_segsz, ds.shm_perm.mode & 0777,
                 (unsigned long)ds.shm_nattch);
        ok = 0;
    }
    verdict("shmctl(IPC_STAT)", ok);
    r = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ok = fails_with(shmctl(id, IPC_STAT, (struct shmid_ds *)r), EFAULT);
    if (r != MAP_FAILED && *(volatile long *)(r + offsetof(struct shmid_ds, shm_segsz)) != 0) {
        snprintf(detail, sizeof(detail), "the read-only buffer was written");
        ok = 0;
    }
    verdict("shmctl(IPC_STAT) into a read-only buffer: EFAULT, buffer untouched", ok);
    verdict("shmctl(IPC_STAT) into a bad address: EFAULT", fails_with(shmctl(id, IPC_STAT, (struct shmid_ds *)16), EFAULT));
    ds.shm_perm.mode = 0640;
    ok = succeeds(shmctl(id, IPC_SET, &ds)) && succeeds(shmctl(id, IPC_STAT, &ds));
    if (ok && (ds.shm_perm.mode & 0777) != 0640) {
        snprintf(detail, sizeof(detail), "mode %o", ds.shm_perm.mode & 0777);
        ok = 0;
    }
    verdict("shmctl(IPC_SET) changes the mode", ok);
    verdict("shmctl(IPC_SET) from a bad address: EFAULT", fails_with(shmctl(id, IPC_SET, (struct shmid_ds *)16), EFAULT));
    verdict("shmctl() of a bad id: EINVAL", fails_with(shmctl(0x7ffffff0, IPC_STAT, &ds), EINVAL));

    /* shmat() (0133) */
    p = attach(id, NULL, 0);
    ok = p != (void *)-1;
    if (ok) {
        strcpy(p, "written away");
        ok = reads(p, "written away");
    }
    verdict("shmat() of a new segment, write and read", ok);
    ok = p != (void *)-1 && ask(CMD_CHECK, id, "written away", "from home");
    if (!ok && !detail[0])
        snprintf(detail, sizeof(detail), "the peer read something else");
    verdict("the peer at home reads what was written away", ok);
    verdict("and its answer is read away", p != (void *)-1 && reads(p + 4096, "from home"));

    /* take the room where the home node would put the next segment: this process has mapped memory since it left */
    for (i = 0; i < 8; i++)
        if (mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED)
            die("mmap");
    q = attach(keyid, NULL, 0);
    ok = q != (void *)-1;
    if (ok) {
        strcpy(q, "after eight mmaps");
        ok = ask(CMD_CHECK, keyid, "after eight mmaps", "");
        if (!ok)
            snprintf(detail, sizeof(detail), "the peer read something else");
        ok &= succeeds(shmdt(q));
    }
    verdict("shmat() still works after the process has mapped more memory", ok);

    r = mmap(NULL, SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(r, SIZE);
    q = attach(keyid, r, 0);
    ok = q == r;
    if (!ok && q != (void *)-1)
        snprintf(detail, sizeof(detail), "attached at %p, asked for %p", q, r);
    verdict("shmat() at an address of the caller", ok);
    if (q != (void *)-1)
        shmdt(q);

    r = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    strcpy(r, "do not touch");
    ok = fails_with((long)shmat(keyid, r, 0), EINVAL);
    if (ok && strcmp(r, "do not touch")) {
        snprintf(detail, sizeof(detail), "the mapping there was replaced");
        ok = 0;
    }
    verdict("shmat() onto a mapping: EINVAL, the mapping stays", ok);
    verdict("shmat() of a bad id: EINVAL", fails_with((long)shmat(0x7ffffff0, NULL, 0), EINVAL));

    q = attach(id, NULL, SHM_RDONLY);
    ok = q != (void *)-1 && reads(q, "written away");
    if (q != (void *)-1)
        shmdt(q);
    verdict("shmat(SHM_RDONLY) reads the data", ok);

    /* shmdt() (0132) */
    ok = p != (void *)-1;
    if (ok) {
        long n = nattch(id);

        if (n != 1) {
            snprintf(detail, sizeof(detail), "nattch %ld before", n);
            ok = 0;
        }
        ok = ok && succeeds(shmdt(p));
        if (ok && !unmapped(p)) {
            snprintf(detail, sizeof(detail), "still mapped");
            ok = 0;
        }
        if (ok && (n = nattch(id)) != 0) {
            snprintf(detail, sizeof(detail), "nattch %ld after", n);
            ok = 0;
        }
    }
    verdict("shmdt(): the address is gone and the home node counts no attach", ok);
    verdict("a second shmdt(): EINVAL", p != (void *)-1 && fails_with(shmdt(p), EINVAL));
    q = attach(id, NULL, 0);
    ok = q != (void *)-1 && reads(q, "written away");
    if (q != (void *)-1)
        shmdt(q);
    verdict("the data is there after attaching again", ok);

    /* read-only attaches stay read-only (0136) */
    ok = reads(ro, "read-only from home");
    if (ok && can_write(ro + 8192)) {
        snprintf(detail, sizeof(detail), "the write went through");
        ok = 0;
    }
    verdict("a read-only attach from before the migration: reads, a write raises SIGSEGV", ok);
    verdict("and mprotect(PROT_WRITE) on it: EACCES", fails_with(mprotect(ro, 4096, PROT_READ | PROT_WRITE), EACCES));
    q = attach(id, NULL, SHM_RDONLY);
    ok = q != (void *)-1 && reads(q, "written away");
    if (ok && can_write(q + 8192)) {
        snprintf(detail, sizeof(detail), "the write went through");
        ok = 0;
    }
    verdict("shmat(SHM_RDONLY) after the migration: a write raises SIGSEGV", ok);
    verdict("and mprotect(PROT_WRITE) on it: EACCES",
            q != (void *)-1 && fails_with(mprotect(q, 4096, PROT_READ | PROT_WRITE), EACCES));
    if (q != (void *)-1)
        shmdt(q);

    /* the common idiom: attach, then mark for removal */
    id2 = new_segment(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
    q = id2 < 0 ? (void *)-1 : attach(id2, NULL, 0);
    ok = q != (void *)-1;
    if (ok) {
        strcpy(q, "before RMID");
        ok = ask(CMD_ATTACH, id2, NULL, NULL) && ask(CMD_SWAP, id2, "before RMID", "peer before") &&
             reads(q + 4096, "peer before") && succeeds(shmctl(id2, IPC_RMID, NULL));
        if (ok) {
            strcpy(q, "after RMID");
            ok = ask(CMD_SWAP, id2, "after RMID", "peer after") && reads(q + 4096, "peer after");
            if (!ok)
                snprintf(detail, sizeof(detail), "home and away see different data after IPC_RMID");
        }
        ask(CMD_DETACH, id2, NULL, NULL);
        shmdt(q);
    }
    verdict("attach, IPC_RMID, both sides still see each other's writes", ok);
    verdict("after the last detach the removed segment is gone", id2 >= 0 && shmctl(id2, IPC_STAT, &ds) == -1);

    /* the same with the removal before the first data access */
    id2 = new_segment(IPC_PRIVATE, SIZE, IPC_CREAT | 0600);
    q = id2 < 0 ? (void *)-1 : attach(id2, NULL, 0);
    ok = q != (void *)-1;
    if (ok) {
        ok = ask(CMD_ATTACH, id2, NULL, NULL) && succeeds(shmctl(id2, IPC_RMID, NULL));
        if (ok) {
            strcpy(q, "first write");
            ok = ask(CMD_SWAP, id2, "first write", "first answer") && reads(q + 4096, "first answer");
            strcpy(q, "second write");
            ok = ok && ask(CMD_SWAP, id2, "second write", "second answer") && reads(q + 4096, "second answer");
            if (!ok)
                snprintf(detail, sizeof(detail), "home and away see different data");
        }
        ask(CMD_DETACH, id2, NULL, NULL);
        shmdt(q);
    }
    verdict("IPC_RMID before the first access, both sides see each other's writes",
            ok && shmctl(id2, IPC_STAT, &ds) == -1);

    /* threads and speed */
    long bad = 0;
    for (i = 0; i < 4; i++)
        if (pthread_create(&th[i], NULL, thread_loop, (void *)(long)i))
            die("pthread_create");
    for (i = 0; i < 4; i++) {
        void *res;

        pthread_join(th[i], &res);
        bad += (long)res;
    }
    if (bad)
        snprintf(detail, sizeof(detail), "%ld bad rounds of 100", bad);
    verdict("get, attach, detach, remove from 4 threads, 25 times each", !bad);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < 100; i++)
        shmctl(id, IPC_STAT, &ds);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = ((t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6) / 100;
    printf("      (%.2f ms per shmctl())\n", ms);
    snprintf(detail, sizeof(detail), "%.1f ms", ms);
    verdict("a call takes less than 20 ms", ms < 20);

    p = attach(id, NULL, 0);
    if (p != (void *)-1)
        strcpy(p, "attached away");

    countdown("RECALL it now: ", seconds);
    printf("-- back home --\n");

    verdict("a segment attached away is still there", p != (void *)-1 && reads(p, "attached away"));
    verdict("and can be detached", p != (void *)-1 && succeeds(shmdt(p)) && nattch(id) == 0);
    ok = reads(ro, "read-only from home") && !can_write(ro + 8192);
    if (!ok && !detail[0])
        snprintf(detail, sizeof(detail), "writable");
    verdict("the read-only attach is still read-only", ok && succeeds(shmdt(ro)));
    verdict("the segment from before the migration too", reads(old, "attached before the migration") && succeeds(shmdt(old)));

    printf("%s: %d of %d steps failed\n", fails ? "FAILED" : "ALL OK", fails, stepno);
    exit(fails ? 1 : 0);
}

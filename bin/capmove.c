/*
 * capmove: a migrated process must keep the identity it had, no more and no less (MattX 0149). Needs root.
 *
 *   bin/capmove caps [seconds]   a root process that gave up capabilities   (migrate during the countdown)
 *   bin/capmove ids  [seconds]   a root process with another effective user and group, and its own group list
 *   bin/capmove drop [seconds]   a process that gives up root AFTER the migration (migrate, later recall)
 *   bin/capmove threads [seconds]   a multi-threaded process that gave up root (0150): every thread must stay nobody
 *
 * caps and ids change the identity, take a snapshot, wait for the migration and compare. drop migrates as root, then
 * becomes nobody on the remote node: a bind() to a privileged port on a socket that lives at home must be refused, and
 * after the recall the process must still be nobody. Without migrating, every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define NOBODY 65534
#define GROUP  4242
#define PORT   999

struct identity {
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;
    gid_t groups[32];
    int ngroups;
    unsigned long long eff, prm, inh, bnd, amb;
    int securebits;
};

static int fails, stepno;
static const char *who = "";    /* threads mode: which thread the step is about */

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void snapshot(struct identity *id)
{
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];

    memset(id, 0, sizeof(*id));
    if (getresuid(&id->ruid, &id->euid, &id->suid) || getresgid(&id->rgid, &id->egid, &id->sgid))
        die("getresuid");
    id->ngroups = getgroups(32, id->groups);
    if (id->ngroups < 0)
        die("getgroups");
    if (syscall(SYS_capget, &h, d))
        die("capget");
    id->eff = d[0].effective | (unsigned long long)d[1].effective << 32;
    id->prm = d[0].permitted | (unsigned long long)d[1].permitted << 32;
    id->inh = d[0].inheritable | (unsigned long long)d[1].inheritable << 32;
    for (int c = 0; c < 64; c++) {
        if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) == 1)
            id->bnd |= 1ULL << c;
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, c, 0, 0) == 1)
            id->amb |= 1ULL << c;
    }
    id->securebits = prctl(PR_GET_SECUREBITS);
}

static void check(int ok, const char *what, const char *want, const char *got)
{
    printf("%s  %2d  %s%s", ok ? "PASS" : "FAIL", ++stepno, who, what);
    if (!ok)
        printf("  (expected %s, got %s)", want, got);
    printf("\n");
    fflush(stdout);
    fails += !ok;
}

static void check_mask(const char *what, unsigned long long want, unsigned long long got)
{
    char a[32], b[32];

    snprintf(a, sizeof(a), "%016llx", want);
    snprintf(b, sizeof(b), "%016llx", got);
    check(want == got, what, a, b);
}

static void check_three(const char *what, unsigned int r, unsigned int e, unsigned int s, unsigned int r2,
                        unsigned int e2, unsigned int s2)
{
    char a[48], b[48];

    snprintf(a, sizeof(a), "%u/%u/%u", r, e, s);
    snprintf(b, sizeof(b), "%u/%u/%u", r2, e2, s2);
    check(r == r2 && e == e2 && s == s2, what, a, b);
}

static void group_list(char *buf, size_t len, const struct identity *id)
{
    size_t n = snprintf(buf, len, "[");

    for (int i = 0; i < id->ngroups && n < len; i++)
        n += snprintf(buf + n, len - n, "%s%u", i ? " " : "", id->groups[i]);
    if (n < len)
        snprintf(buf + n, len - n, "]");
}

static void compare(const struct identity *a, const struct identity *b)
{
    char x[256], y[256];

    check_three("user ids (real/effective/saved)", a->ruid, a->euid, a->suid, b->ruid, b->euid, b->suid);
    check_three("group ids (real/effective/saved)", a->rgid, a->egid, a->sgid, b->rgid, b->egid, b->sgid);
    group_list(x, sizeof(x), a);
    group_list(y, sizeof(y), b);
    check(!strcmp(x, y), "supplementary groups", x, y);
    check_mask("effective capabilities", a->eff, b->eff);
    check_mask("permitted capabilities", a->prm, b->prm);
    check_mask("inheritable capabilities", a->inh, b->inh);
    check_mask("bounding set", a->bnd, b->bnd);
    check_mask("ambient set", a->amb, b->amb);
    check_mask("securebits", a->securebits, b->securebits);
}

static void drop_capabilities(void)
{
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    const int gone[] = { CAP_SYS_NICE, CAP_NET_BIND_SERVICE };

    if (syscall(SYS_capget, &h, d))
        die("capget");
    d[0].inheritable |= 1U << CAP_NET_RAW;
    if (syscall(SYS_capset, &h, d))
        die("capset(inheritable)");
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0))
        die("ambient raise");
    if (prctl(PR_CAPBSET_DROP, CAP_SYS_NICE, 0, 0, 0) || prctl(PR_CAPBSET_DROP, CAP_SYS_MODULE, 0, 0, 0))
        die("bounding set drop");
    if (prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP))
        die("securebits");
    for (size_t i = 0; i < sizeof(gone) / sizeof(gone[0]); i++) {
        d[0].effective &= ~(1U << gone[i]);
        d[0].permitted &= ~(1U << gone[i]);
    }
    if (syscall(SYS_capset, &h, d))
        die("capset(drop)");
}

/* the second thread of the threads mode: it takes its own snapshot when the main thread asks for it */
static volatile int look, looked;
static struct identity thread_identity;

static void *second_thread(void *arg)
{
    (void)arg;
    while (!look)
        usleep(100000);
    snapshot(&thread_identity);
    looked = 1;
    return NULL;
}

/* a Ghost FD is a proxy file of MattX; on the home node the link reads socket:[inode] */
static int is_ghost(int fd)
{
    char path[64], link[128] = "";

    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    if (readlink(path, link, sizeof(link) - 1) < 0)
        die("readlink(/proc/self/fd)");
    return strstr(link, "mattx") != NULL;
}

/* one sleep() per second: a migration can cut the running one short */
static void countdown(const char *what, int seconds)
{
    printf("capmove: PID %d. %s it now, you have %d seconds.\n", getpid(), what, seconds);
    for (int i = 0; i < seconds; i++)
        sleep(1);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    int seconds = argc > 2 ? atoi(argv[2]) : 20;
    int caps = !strcmp(mode, "caps"), ids = !strcmp(mode, "ids"), drop = !strcmp(mode, "drop");
    int threads = !strcmp(mode, "threads");
    int sock, ghost;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!caps && !ids && !drop && !threads) {
        fprintf(stderr, "usage: %s caps|ids|drop|threads [seconds]\n", argv[0]);
        return 2;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "capmove needs root\n");
        return 2;
    }
    sock = socket(AF_INET, SOCK_STREAM, 0);     /* before the migration: a Ghost FD on the remote node */
    if (sock < 0)
        die("socket");

    if (ids) {
        const gid_t g = GROUP;

        if (setgroups(1, &g) || setresgid(0, NOBODY, 0) || setresuid(0, NOBODY, 0))
            die("changing the ids");
    } else if (caps) {
        drop_capabilities();
    }

    if (threads) {
        struct identity before, after;
        pthread_t t;

        /* the thread first: glibc changes the identity of all threads, as in any server that drops root */
        if (pthread_create(&t, NULL, second_thread, NULL))
            die("pthread_create");
        if (setgroups(0, NULL) || setresgid(NOBODY, NOBODY, NOBODY) || setresuid(NOBODY, NOBODY, NOBODY))
            die("becoming nobody");
        snapshot(&before);
        countdown("Migrate", seconds);
        ghost = is_ghost(sock);
        printf("running on %s\n", ghost ? "the remote node (Ghost FD)" : "the HOME node: this run says nothing about MattX");
        snapshot(&after);
        look = 1;
        for (int i = 0; i < 100 && !looked; i++)
            usleep(100000);
        if (!looked) {
            printf("FATAL the second thread does not answer\n");
            return 2;
        }
        who = "main thread: ";
        compare(&before, &after);
        who = "second thread: ";
        compare(&before, &thread_identity);
    } else if (caps || ids) {
        struct identity before, after;

        snapshot(&before);
        countdown("Migrate", seconds);
        ghost = is_ghost(sock);
        printf("running on %s\n", ghost ? "the remote node (Ghost FD)" : "the HOME node: this run says nothing about MattX");
        snapshot(&after);
        compare(&before, &after);
        if (caps) {
            int r = setpriority(PRIO_PROCESS, 0, -5);

            check(r < 0, "setpriority(-5) without CAP_SYS_NICE is refused", "an error", "success");
        }
    } else {
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        struct identity before, after;
        int r, err;

        countdown("Migrate", seconds);
        ghost = is_ghost(sock);
        printf("running on %s\n", ghost ? "the remote node (Ghost FD)" : "the HOME node: this run says nothing about MattX");
        if (setresgid(NOBODY, NOBODY, NOBODY) || setgroups(0, NULL) || setresuid(NOBODY, NOBODY, NOBODY))
            die("becoming nobody");
        snapshot(&before);
        check(before.euid == NOBODY && !before.eff, "the process is nobody, without capabilities", "nobody", "something else");
        r = bind(sock, (struct sockaddr *)&addr, sizeof(addr));
        err = errno;
        check(r < 0 && err == EACCES, "bind() to a privileged port is refused", "EACCES", r ? strerror(err) : "success");
        countdown("Recall", seconds);
        printf("running on %s\n", is_ghost(sock) ? "the REMOTE node still: recall it in time" : "the home node");
        snapshot(&after);
        compare(&before, &after);
    }

    printf("%s (%d steps, %d failed, %s)\n", fails ? "FAILED" : "ALL OK", stepno, fails,
           ghost ? "migrated" : "NOT migrated");
    return fails != 0;
}

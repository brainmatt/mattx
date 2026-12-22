/*
 * thrsocktest.c - issue #94 (F2, patch 0068): do the NON-LEADER threads of a migrated process work?
 *
 * Every probe runs twice: once with the LEADER thread doing the focused calls (control)
 * and once with a long-lived WORKER thread (non-leader, created before the migration so it
 * is part of the gang). PASS/FAIL lines are greppable.
 *
 *   probe NET   : worker does socket()+bind()+listen(); a connect() to it must succeed
 *                 and accept() must return. A native local socket (socket() not proxied)
 *                 shows up as "connect refused"; a ghost fd used from the wrong thread
 *                 shows up as ENOTSOCK.
 *   probe GHOST : leader owns a listening ghost socket + an unconnected socket. The
 *                 focused thread does connect(), poll(POLLIN), read(), write().
 *   probe UDP   : the focused thread does sendto() of a datagram to a leader-owned UDP socket and
 *                 recvfrom() of the answer (with the source address) - 0070
 *   probe STORM : the leader and STORM_THREADS more threads run socket+bind+listen+connect+accept
 *                 at the same moment, STORM_ITERS times each. Many threads in one process is what a
 *                 thread pool does; it needs a ticket per thread for every one of these calls - 0070..0073
 *   probe DUP   : the focused thread does F_DUPFD_CLOEXEC (minimum 100), dup2() and dup2(fd, fd) on a
 *                 leader-owned ghost listener; a connection is accepted through the duplicate - 0074
 *   probe EPOLL : the focused thread does epoll_ctl(ADD/MOD/DEL) on an epoll instance created BEFORE the
 *                 migration, watching a socket created AFTER it - 0076, and on a NEW instance - 0075.
 *   probe PRCTL : prctl(PR_GET_DUMPABLE)        (sabotaged-but-never-proxied -> EINVAL)
 *   probe RLIM  : getrlimit(RLIMIT_NOFILE)      (same, prlimit64)
 *   probe INOT  : inotify_add_watch / rm_watch on an inotify fd the leader created
 *                 (sabotaged-but-never-proxied -> EBADF)
 *
 * Build:  make thrsocktest   (gcc -O2 -Wall -pthread -o bin/thrsocktest bin/thrsocktest.c)
 * Run  :  thrsocktest [rounds=6] [interval_s=10] [base_port=39500]
 * MattX:  echo "include thrsocktest" > /proc/mattx/admin   (then start it on the home node;
 *         round 1 is the pre-migration baseline, later rounds run after the migration)
 * Exit code = number of FAILs (a hang is reported by a watchdog and exits 99).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static int g_round, g_fails;
static int g_port;

#define LOG(who, probe, verdict, ...) do { \
    printf("[round %d] %-6s %-7s %s ", g_round, probe, who, verdict); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); \
    if (verdict[0] == 'F') g_fails++; } while (0)

/* ---------- worker thread mailbox: run a function on the non-leader thread ---------- */
static pthread_mutex_t mb_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t mb_cv = PTHREAD_COND_INITIALIZER;
static void (*mb_fn)(void *);
static void *mb_arg;
static int mb_busy, mb_stop;
static pid_t worker_tid;

static void *worker_main(void *unused)
{
    (void)unused;
    pthread_mutex_lock(&mb_lock);
    worker_tid = syscall(SYS_gettid);
    pthread_cond_broadcast(&mb_cv);
    while (!mb_stop) {
        if (mb_fn) {
            void (*fn)(void *) = mb_fn; void *a = mb_arg;
            mb_fn = NULL;
            pthread_mutex_unlock(&mb_lock);
            fn(a);
            pthread_mutex_lock(&mb_lock);
            mb_busy = 0;
            pthread_cond_broadcast(&mb_cv);
        } else
            pthread_cond_wait(&mb_cv, &mb_lock);
    }
    pthread_mutex_unlock(&mb_lock);
    return NULL;
}

static void run_on_worker(void (*fn)(void *), void *arg)
{
    pthread_mutex_lock(&mb_lock);
    mb_fn = fn; mb_arg = arg; mb_busy = 1;
    pthread_cond_broadcast(&mb_cv);
    while (mb_busy) pthread_cond_wait(&mb_cv, &mb_lock);
    pthread_mutex_unlock(&mb_lock);
}

/* a "who" is 0 = leader (direct call), 1 = worker (non-leader) */
static void run_as(int who, void (*fn)(void *), void *arg)
{
    if (who) run_on_worker(fn, arg); else fn(arg);
}
static const char *whoname(int who) { return who ? "WORKER" : "leader"; }

static struct sockaddr_in addr_of(int port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

/* ---------- probe NET ---------- */
struct net_ctx { int port; int ls; const char *step; int err; };

static void net_listen(void *p)
{
    struct net_ctx *c = p;
    struct sockaddr_in a = addr_of(c->port);
    c->ls = socket(AF_INET, SOCK_STREAM, 0);
    if (c->ls < 0) { c->step = "socket"; c->err = errno; return; }
    if (bind(c->ls, (struct sockaddr *)&a, sizeof(a)) < 0) { c->step = "bind"; c->err = errno; return; }
    if (listen(c->ls, 4) < 0) { c->step = "listen"; c->err = errno; return; }
    c->step = NULL;
}

static void net_accept(void *p)
{
    struct net_ctx *c = p;
    int fd = accept(c->ls, NULL, NULL);
    if (fd < 0) { c->step = "accept"; c->err = errno; return; }
    close(fd);
    c->step = NULL;
}

static void net_close(void *p)
{
    struct net_ctx *c = p;
    if (c->ls >= 0) close(c->ls);
}

static void probe_net(int who)
{
    struct net_ctx c = { .port = g_port++ };
    int cs, rc;
    struct sockaddr_in a = addr_of(c.port);

    run_as(who, net_listen, &c);
    if (c.step) { LOG(whoname(who), "NET", "FAIL", "%s: %s", c.step, strerror(c.err)); return; }

    cs = socket(AF_INET, SOCK_STREAM, 0);          /* the connecting side is always the leader */
    rc = connect(cs, (struct sockaddr *)&a, sizeof(a));
    if (rc < 0) {
        LOG(whoname(who), "NET", "FAIL", "leader connect to the thread's listener: %s%s", strerror(errno),
            errno == ECONNREFUSED ? " (listener is NOT on the home node: socket() was not proxied)" : "");
        close(cs); return;
    }
    run_as(who, net_accept, &c);
    if (c.step) LOG(whoname(who), "NET", "FAIL", "%s: %s", c.step, strerror(c.err));
    else LOG(whoname(who), "NET", "PASS", "socket+bind+listen+accept (listener fd %d)", c.ls);
    close(cs);
    run_as(who, net_close, &c);
}

/* ---------- probe GHOST ---------- */
struct ghost_ctx { int cs, port; const char *step; int err; char got; };

static void ghost_connect(void *p)
{
    struct ghost_ctx *c = p;
    struct sockaddr_in a = addr_of(c->port);
    if (connect(c->cs, (struct sockaddr *)&a, sizeof(a)) < 0) { c->step = "connect"; c->err = errno; return; }
    c->step = NULL;
}

static void ghost_io(void *p)
{
    struct ghost_ctx *c = p;
    struct pollfd pfd = { .fd = c->cs, .events = POLLIN };
    int r = poll(&pfd, 1, 3000);
    if (r < 0) { c->step = "poll"; c->err = errno; return; }
    if (r == 0 || !(pfd.revents & POLLIN)) { c->step = "poll (no POLLIN within 3s)"; c->err = ETIMEDOUT; return; }
    if (read(c->cs, &c->got, 1) != 1) { c->step = "read"; c->err = errno; return; }
    if (write(c->cs, "y", 1) != 1) { c->step = "write"; c->err = errno; return; }
    c->step = NULL;
}

static void probe_ghost(int who)
{
    struct ghost_ctx c = { .port = g_port++ };
    struct sockaddr_in a = addr_of(c.port);
    int ls = socket(AF_INET, SOCK_STREAM, 0), conn;
    char back = 0;

    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(ls, 4) < 0) {
        LOG(whoname(who), "GHOST", "FAIL", "leader setup: %s", strerror(errno)); return;
    }
    c.cs = socket(AF_INET, SOCK_STREAM, 0);
    run_as(who, ghost_connect, &c);
    if (c.step) { LOG(whoname(who), "GHOST", "FAIL", "%s: %s", c.step, strerror(c.err)); goto out; }
    conn = accept(ls, NULL, NULL);
    if (conn < 0) { LOG(whoname(who), "GHOST", "FAIL", "leader accept: %s", strerror(errno)); goto out; }
    if (write(conn, "x", 1) != 1) { LOG(whoname(who), "GHOST", "FAIL", "leader write: %s", strerror(errno)); close(conn); goto out; }
    run_as(who, ghost_io, &c);
    if (c.step) LOG(whoname(who), "GHOST", "FAIL", "%s: %s", c.step, strerror(c.err));
    else if (read(conn, &back, 1) != 1 || back != 'y') LOG(whoname(who), "GHOST", "FAIL", "leader did not get the reply byte");
    else LOG(whoname(who), "GHOST", "PASS", "connect+poll+read+write on a leader-owned ghost fd");
    close(conn);
out:
    close(c.cs); close(ls);
}

/* ---------- probe UDP ---------- */
struct udp_ctx { int cs, port; const char *step; int err; char got; int from_port; };

static void udp_send(void *p)
{
    struct udp_ctx *c = p;
    struct sockaddr_in a = addr_of(c->port);
    if (sendto(c->cs, "u", 1, 0, (struct sockaddr *)&a, sizeof(a)) != 1) { c->step = "sendto"; c->err = errno; return; }
    c->step = NULL;
}

static void udp_recv(void *p)
{
    struct udp_ctx *c = p;
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    memset(&from, 0, sizeof(from));
    if (recvfrom(c->cs, &c->got, 1, 0, (struct sockaddr *)&from, &fl) != 1) { c->step = "recvfrom"; c->err = errno; return; }
    c->from_port = ntohs(from.sin_port);
    c->step = NULL;
}

static void probe_udp(int who)
{
    struct udp_ctx c = { .port = g_port++ };
    struct sockaddr_in a = addr_of(c.port), from;
    socklen_t fl = sizeof(from);
    char buf = 0;
    int ls = socket(AF_INET, SOCK_DGRAM, 0);

    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0) {
        LOG(whoname(who), "UDP", "FAIL", "leader setup: %s", strerror(errno)); if (ls >= 0) close(ls); return;
    }
    c.cs = socket(AF_INET, SOCK_DGRAM, 0);
    run_as(who, udp_send, &c);
    if (c.step) { LOG(whoname(who), "UDP", "FAIL", "%s: %s", c.step, strerror(c.err)); goto out; }
    memset(&from, 0, sizeof(from));
    if (recvfrom(ls, &buf, 1, 0, (struct sockaddr *)&from, &fl) != 1 || buf != 'u') {
        LOG(whoname(who), "UDP", "FAIL", "leader did not receive the datagram: %s", strerror(errno)); goto out;
    }
    if (sendto(ls, "v", 1, 0, (struct sockaddr *)&from, fl) != 1) {
        LOG(whoname(who), "UDP", "FAIL", "leader sendto: %s", strerror(errno)); goto out;
    }
    run_as(who, udp_recv, &c);
    if (c.step) LOG(whoname(who), "UDP", "FAIL", "%s: %s", c.step, strerror(c.err));
    else if (c.got != 'v' || c.from_port != c.port) LOG(whoname(who), "UDP", "FAIL", "answer '%c' from port %d (expected 'v' from %d)", c.got, c.from_port, c.port);
    else LOG(whoname(who), "UDP", "PASS", "sendto + recvfrom(src_addr) from a leader-owned datagram socket");
out:
    close(c.cs); close(ls);
}

/* ---------- probe STORM: many threads, every one with its own socket calls at the same time ---------- */
#define STORM_THREADS 3
#define STORM_ITERS   20
enum { S_SOCKET, S_BIND, S_LISTEN, S_CONNECT, S_ACCEPT, S_N };
static const char *st_name[S_N] = { "socket", "bind", "listen", "connect", "accept" };
static pthread_t storm_t[STORM_THREADS];
static pthread_mutex_t st_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t st_cv = PTHREAD_COND_INITIALIZER;
static int st_gen, st_done, st_stop, st_port;
static int st_cnt[S_N], st_first[S_N];

static void st_fail(int step, int err)
{
    __sync_fetch_and_add(&st_cnt[step], 1);
    __sync_val_compare_and_swap(&st_first[step], 0, err);
}

static void storm_loop(void)
{
    int i;
    for (i = 0; i < STORM_ITERS; i++) {
        struct sockaddr_in a = addr_of(__sync_fetch_and_add(&st_port, 1));
        int ls, cs = -1, as = -1;

        ls = socket(AF_INET, SOCK_STREAM, 0);
        if (ls < 0) { st_fail(S_SOCKET, errno); continue; }
        if (bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0) { st_fail(S_BIND, errno); goto closeall; }
        if (listen(ls, 4) < 0) { st_fail(S_LISTEN, errno); goto closeall; }
        cs = socket(AF_INET, SOCK_STREAM, 0);
        if (cs < 0) { st_fail(S_SOCKET, errno); goto closeall; }
        if (connect(cs, (struct sockaddr *)&a, sizeof(a)) < 0) { st_fail(S_CONNECT, errno); goto closeall; }
        as = accept(ls, NULL, NULL);
        if (as < 0) st_fail(S_ACCEPT, errno);
closeall:
        if (as >= 0) close(as);
        if (cs >= 0) close(cs);
        close(ls);
    }
}

static void *storm_main(void *unused)
{
    int seen = 0;
    (void)unused;
    pthread_mutex_lock(&st_lock);
    for (;;) {
        while (!st_stop && st_gen == seen) pthread_cond_wait(&st_cv, &st_lock);
        if (st_stop) break;
        seen = st_gen;
        pthread_mutex_unlock(&st_lock);
        storm_loop();
        pthread_mutex_lock(&st_lock);
        st_done++;
        pthread_cond_broadcast(&st_cv);
    }
    pthread_mutex_unlock(&st_lock);
    return NULL;
}

static void probe_storm(void)
{
    int s, total = 0, off = 0;
    char msg[256] = "";

    memset(st_cnt, 0, sizeof(st_cnt)); memset(st_first, 0, sizeof(st_first));
    st_port = g_port;
    g_port += (STORM_THREADS + 1) * STORM_ITERS + 8;

    pthread_mutex_lock(&st_lock);
    st_done = 0; st_gen++;
    pthread_cond_broadcast(&st_cv);
    pthread_mutex_unlock(&st_lock);

    storm_loop();                                    /* the leader takes part */

    pthread_mutex_lock(&st_lock);
    while (st_done < STORM_THREADS) pthread_cond_wait(&st_cv, &st_lock);
    pthread_mutex_unlock(&st_lock);

    for (s = 0; s < S_N; s++) {
        total += st_cnt[s];
        if (st_cnt[s])
            off += snprintf(msg + off, sizeof(msg) - off, "%s x%d (first: %s) ", st_name[s], st_cnt[s], strerror(st_first[s]));
    }
    if (total) LOG("ALL", "STORM", "FAIL", "%s", msg);
    else LOG("ALL", "STORM", "PASS", "%d threads x %d iterations of socket+bind+listen+connect+accept", STORM_THREADS + 1, STORM_ITERS);
}

/* ---------- probe DUP ---------- */
struct dup_ctx { int ls, d1, d2; const char *step; int err; };

static void do_dup(void *p)
{
    struct dup_ctx *c = p;
    c->d1 = fcntl(c->ls, F_DUPFD_CLOEXEC, 100);
    if (c->d1 < 0) { c->step = "F_DUPFD_CLOEXEC"; c->err = errno; return; }
    if (c->d1 < 100 || !(fcntl(c->d1, F_GETFD) & FD_CLOEXEC)) { c->step = "F_DUPFD_CLOEXEC (number below 100 or no CLOEXEC)"; c->err = 0; return; }
    c->d2 = dup2(c->ls, 200);
    if (c->d2 != 200) { c->step = "dup2 (not the requested number)"; c->err = c->d2 < 0 ? errno : 0; return; }
    if (dup2(c->ls, c->ls) != c->ls) { c->step = "dup2(fd, fd)"; c->err = errno; return; }
    c->step = NULL;
}

static void probe_dup(int who)
{
    struct dup_ctx c = { .d1 = -1, .d2 = -1 };
    int port = g_port++, cs = -1, as = -1;
    struct sockaddr_in a = addr_of(port);

    c.ls = socket(AF_INET, SOCK_STREAM, 0);
    if (c.ls < 0 || bind(c.ls, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(c.ls, 4) < 0) {
        LOG(whoname(who), "DUP", "FAIL", "leader setup: %s", strerror(errno)); goto out;
    }
    run_as(who, do_dup, &c);
    if (c.step) { LOG(whoname(who), "DUP", "FAIL", "%s: %s", c.step, strerror(c.err)); goto out; }
    cs = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(cs, (struct sockaddr *)&a, sizeof(a)) < 0 || (as = accept(c.d1, NULL, NULL)) < 0)
        LOG(whoname(who), "DUP", "FAIL", "connect/accept through the duplicate: %s", strerror(errno));
    else
        LOG(whoname(who), "DUP", "PASS", "F_DUPFD_CLOEXEC -> %d, dup2 -> %d, accept through the duplicate", c.d1, c.d2);
out:
    if (as >= 0) close(as);
    if (cs >= 0) close(cs);
    if (c.d2 >= 0) close(c.d2);
    if (c.d1 >= 0) close(c.d1);
    if (c.ls >= 0) close(c.ls);
}

/* ---------- probe EPOLL ---------- */
static int g_epfd = -1;                 /* created by the leader before the migration */
struct ep_ctx { int epfd, fd, op, own; const char *step; int err; };

static void do_epoll_ctl(void *p)
{
    struct ep_ctx *c = p;
    struct epoll_event ev = { .events = EPOLLIN, .data.u32 = 0x4d617474 };
    errno = 0;
    c->step = NULL;
    if (epoll_ctl(c->epfd, c->op, c->fd, &ev) < 0) { c->step = "epoll_ctl"; c->err = errno; }
}

static void do_epoll_create(void *p)
{
    struct ep_ctx *c = p;
    c->own = epoll_create1(EPOLL_CLOEXEC);
    c->step = NULL;
    if (c->own < 0) { c->step = "epoll_create1"; c->err = errno; }
}

/* one listener, created now (after the migration), on @epfd: ADD, MOD, wait for a connection, DEL */
static int epoll_round(int who, int epfd, const char *what)
{
    struct ep_ctx c = { .epfd = epfd };
    struct epoll_event got = { 0 };
    int port = g_port++, cs = -1, ok = 0, n;
    struct sockaddr_in a = addr_of(port);

    c.fd = socket(AF_INET, SOCK_STREAM, 0);
    if (c.fd < 0 || bind(c.fd, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(c.fd, 4) < 0) {
        LOG(whoname(who), "EPOLL", "FAIL", "%s: leader setup: %s", what, strerror(errno)); goto out;
    }
    c.op = EPOLL_CTL_ADD; run_as(who, do_epoll_ctl, &c);
    if (c.step) { LOG(whoname(who), "EPOLL", "FAIL", "%s: ADD: %s", what, strerror(c.err)); goto out; }
    c.op = EPOLL_CTL_MOD; run_as(who, do_epoll_ctl, &c);
    if (c.step) { LOG(whoname(who), "EPOLL", "FAIL", "%s: MOD: %s", what, strerror(c.err)); goto out; }
    cs = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(cs, (struct sockaddr *)&a, sizeof(a)) < 0) { LOG(whoname(who), "EPOLL", "FAIL", "%s: connect: %s", what, strerror(errno)); goto out; }
    n = epoll_wait(epfd, &got, 1, 3000);
    if (n != 1 || got.data.u32 != 0x4d617474) {
        LOG(whoname(who), "EPOLL", "FAIL", "%s: epoll_wait = %d (%s): the listener is not watched", what, n, n < 0 ? strerror(errno) : "no event");
        goto out;
    }
    c.op = EPOLL_CTL_DEL; run_as(who, do_epoll_ctl, &c);
    if (c.step) { LOG(whoname(who), "EPOLL", "FAIL", "%s: DEL: %s", what, strerror(c.err)); goto out; }
    ok = 1;
out:
    if (cs >= 0) close(cs);
    if (c.fd >= 0) close(c.fd);
    return ok;
}

static void probe_epoll(int who)
{
    struct ep_ctx c = { .own = -1 };

    if (!epoll_round(who, g_epfd, "old instance")) return;
    run_as(who, do_epoll_create, &c);
    if (c.step) { LOG(whoname(who), "EPOLL", "FAIL", "%s: %s", c.step, strerror(c.err)); return; }
    if (epoll_round(who, c.own, "new instance"))
        LOG(whoname(who), "EPOLL", "PASS", "ADD/MOD/wait/DEL on the old instance %d and a new one %d", g_epfd, c.own);
    close(c.own);
}

/* ---------- probes PRCTL / RLIM ---------- */
struct simple_ctx { int rc, err; long v; };

static void do_prctl(void *p)
{
    struct simple_ctx *c = p;
    errno = 0; c->rc = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0); c->err = errno; c->v = c->rc;
}

static void do_rlim(void *p)
{
    struct simple_ctx *c = p;
    struct rlimit rl = { 0 };
    errno = 0; c->rc = getrlimit(RLIMIT_NOFILE, &rl); c->err = errno; c->v = (long)rl.rlim_cur;
}

static void probe_simple(int who, const char *name, void (*fn)(void *), int want_positive)
{
    struct simple_ctx c = { 0 };
    run_as(who, fn, &c);
    if (c.rc < 0) LOG(whoname(who), name, "FAIL", "errno %d (%s)", c.err, strerror(c.err));
    else if (want_positive && c.v <= 0) LOG(whoname(who), name, "FAIL", "rc=%d value=%ld (expected > 0)", c.rc, c.v);
    else LOG(whoname(who), name, "PASS", "rc=%d value=%ld", c.rc, c.v);
}

/* ---------- probe INOT ---------- */
struct inot_ctx { int ifd, wd, rm, err_add, err_rm; };

static void do_inotify(void *p)
{
    struct inot_ctx *c = p;
    errno = 0; c->wd = inotify_add_watch(c->ifd, "/tmp", IN_CREATE); c->err_add = errno;
    if (c->wd < 0) return;
    errno = 0; c->rm = inotify_rm_watch(c->ifd, c->wd); c->err_rm = errno;
}

static void probe_inotify(int who)
{
    struct inot_ctx c = { 0 };
    c.ifd = inotify_init1(0);
    if (c.ifd < 0) { LOG(whoname(who), "INOT", "FAIL", "leader inotify_init1: %s", strerror(errno)); return; }
    run_as(who, do_inotify, &c);
    if (c.wd < 0) LOG(whoname(who), "INOT", "FAIL", "inotify_add_watch: %s", strerror(c.err_add));
    else if (c.rm < 0) LOG(whoname(who), "INOT", "FAIL", "inotify_rm_watch: %s", strerror(c.err_rm));
    else LOG(whoname(who), "INOT", "PASS", "add_watch(wd %d) + rm_watch", c.wd);
    close(c.ifd);
}

/* ---------- watchdog: a hang is a result, too ---------- */
static volatile int wd_progress;
static void *watchdog(void *unused)
{
    int last = -1;
    (void)unused;
    for (;;) {
        sleep(25);
        if (wd_progress == last) {
            printf("[round %d] WATCHDOG: no probe finished for 25s - HANG (a blocked call in a non-leader thread?)\n", g_round);
            fflush(stdout); _exit(99);
        }
        last = wd_progress;
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int rounds = argc > 1 ? atoi(argv[1]) : 6;
    int interval = argc > 2 ? atoi(argv[2]) : 10;
    pthread_t w, d;
    int r, who;

    g_port = argc > 3 ? atoi(argv[3]) : 39500;
    pthread_create(&w, NULL, worker_main, NULL);
    for (r = 0; r < STORM_THREADS; r++)
        pthread_create(&storm_t[r], NULL, storm_main, NULL);
    pthread_create(&d, NULL, watchdog, NULL);
    pthread_mutex_lock(&mb_lock);
    while (!worker_tid) pthread_cond_wait(&mb_cv, &mb_lock);
    pthread_mutex_unlock(&mb_lock);
    g_epfd = epoll_create1(0);      /* before the migration: round 1 runs at home */
    printf("thrsocktest: leader tid %d, worker (non-leader) tid %d, %d rounds every %ds\n",
           (int)getpid(), (int)worker_tid, rounds, interval);
    fflush(stdout);

    for (r = 1; r <= rounds; r++) {
        g_round = r;
        for (who = 0; who <= 1; who++) {          /* leader first (control), then the non-leader */
            probe_net(who);              wd_progress++;
            probe_ghost(who);            wd_progress++;
            probe_udp(who);              wd_progress++;
            probe_dup(who);              wd_progress++;
            probe_epoll(who);            wd_progress++;
            probe_simple(who, "PRCTL", do_prctl, 0); wd_progress++;
            probe_simple(who, "RLIM", do_rlim, 1);   wd_progress++;
            probe_inotify(who);          wd_progress++;
        }
        probe_storm();                   wd_progress++;   /* all threads at once */
        if (r < rounds) sleep(interval);
    }
    pthread_mutex_lock(&mb_lock); mb_stop = 1; pthread_cond_broadcast(&mb_cv); pthread_mutex_unlock(&mb_lock);
    pthread_join(w, NULL);
    pthread_mutex_lock(&st_lock); st_stop = 1; pthread_cond_broadcast(&st_cv); pthread_mutex_unlock(&st_lock);
    for (r = 0; r < STORM_THREADS; r++) pthread_join(storm_t[r], NULL);
    printf("thrsocktest: %d FAIL(s)\n", g_fails);
    return g_fails;
}

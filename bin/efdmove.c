/*
 * efdmove.c - does an eventfd created on the target come home at the recall? (0089)
 *
 *     ./efdmove [countdown seconds, default 30]     migrate it at the first countdown, recall it at the second
 *
 * A stock kernel passes every step. A migrated run of 0088 loses every eventfd born away (steps 2-11).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>

static int fails;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", step);
    fflush(stdout);
    fails += !ok;
}

static int put(int fd, uint64_t v) { return write(fd, &v, sizeof(v)) == sizeof(v); }

/* the value read, -1 if nothing arrives within 1 s or the fd is no good; never blocks for long */
static long long get(int fd)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    uint64_t v;

    if (poll(&p, 1, 1000) != 1 || !(p.revents & POLLIN) || read(fd, &v, sizeof(v)) != sizeof(v))
        return -1;
    return (long long)v;
}

static int reports(int ep, int fd)
{
    struct epoll_event ev[4];
    int n = epoll_wait(ep, ev, 4, 2000);

    return n == 1 && ev[0].data.fd == fd;
}

static void watch(int ep, int fd)
{
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };

    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0)
        die("epoll_ctl");
}

static int blocking_fd;

static void *sleeper(void *arg)
{
    uint64_t v = 0;

    (void)arg;
    if (read(blocking_fd, &v, sizeof(v)) != sizeof(v))  /* blocked here while the recall happens */
        return (void *)-1L;
    return (void *)(long)v;
}

static void countdown_sleep(const char *what, int s)
{
    printf("efdmove: %s (%d s)\n", what, s);
    fflush(stdout);
    for (; s > 0; s--)
        sleep(1);
}

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    int old_ep, old_efd, e, d, sem, ec, ep, i, ok;
    pthread_t thread;
    struct timespec until;
    void *res = NULL;

    old_ep = epoll_create1(0);
    old_efd = eventfd(0, 0);
    if (old_ep < 0 || old_efd < 0)
        die("setup");
    watch(old_ep, old_efd);

    printf("efdmove: PID %d\n", getpid());
    countdown_sleep("MIGRATE ME NOW", countdown);

    /* away: everything here is born on that node */
    e = eventfd(5, 0);
    sem = eventfd(3, EFD_SEMAPHORE | EFD_NONBLOCK);
    ec = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    ep = epoll_create1(0);
    blocking_fd = eventfd(0, 0);
    if (e < 0 || sem < 0 || ec < 0 || ep < 0 || blocking_fd < 0)
        die("eventfd");
    d = dup(e);
    if (d < 0 || dup2(e, 300) != 300 || !put(e, 2))
        die("dup");
    watch(ep, ec);
    watch(old_ep, ec);                  /* an instance from before the migration */
    if (pthread_create(&thread, NULL, sleeper, NULL))
        die("pthread_create");
    put(ec, 1);
    verdict("1 away: eventfds and epoll work", reports(ep, ec) && get(ec) == 1);

    countdown_sleep("RECALL ME NOW", countdown);

    verdict("2 the counter kept its value (5 + 2)", get(d) == 7);
    verdict("3 dup and fd 300 are the same eventfd", put(300, 4) && get(e) == 4);
    for (i = 0, ok = 1; i < 3; i++)
        ok &= get(sem) == 1;
    verdict("4 semaphore mode: three times 1, then empty", ok && get(sem) == -1);
    verdict("5 close-on-exec", fcntl(ec, F_GETFD) == FD_CLOEXEC && fcntl(sem, F_GETFD) == 0 && fcntl(e, F_GETFD) == 0);
    verdict("6 O_NONBLOCK", (fcntl(ec, F_GETFL) & O_NONBLOCK) && (fcntl(sem, F_GETFL) & O_NONBLOCK) &&
            fcntl(e, F_GETFL) >= 0 && !(fcntl(e, F_GETFL) & O_NONBLOCK));
    {
        uint64_t v;

        errno = 0;                      /* a lost fd has nothing to read either: it must say EAGAIN, not EBADF */
        verdict("7 an empty eventfd came back empty", read(ec, &v, sizeof(v)) == -1 && errno == EAGAIN);
    }
    put(ec, 1);
    verdict("8 the epoll instance born away still watches it", reports(ep, ec));
    verdict("9 and so does the older instance", reports(old_ep, ec));
    get(ec);
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 3;
    ok = put(blocking_fd, 9) && !pthread_timedjoin_np(thread, &res, &until);
    verdict("10 a thread blocked in read() over the recall is woken", ok && (long)res == 9);
    close(e);
    verdict("11 closing one number keeps the others", put(d, 1) && get(300) == 1);
    verdict("12 the eventfd from before the migration", put(old_efd, 1) && reports(old_ep, old_efd) && get(old_efd) == 1);

    printf("efdmove: %d FAIL(s)\n", fails);
    return fails != 0;
}

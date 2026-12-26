/*
 * ctlmove: fcntl() (all but the locks that wait) and ioctl() of ghost fds (MattX 0103 / 0104).
 *
 *   bin/ctlmove [seconds=30]
 *
 * Run it in a terminal, migrate it during the first countdown, recall it during the second one. Without migrating,
 * every step passes on a plain Linux kernel.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define THREADS 8
#define GUARD 0xa5
#define DUPFD_QUERY 1027        /* F_DUPFD_QUERY, Linux 6.10 */
#define O_LARGEFILE_BIT 0100000 /* what open() adds on x86_64, F_GETFL shows it */
#define KTERMIOS 36             /* sizeof(struct termios) of the kernel */

static int fails, stepno;
static int udp_fd, rx_fd, pfd[2], have_tty, have_dupq;
static struct sockaddr_in rx_addr;
static void *unmapped;

static int home_flags, home_pipe, home_index, home_conf_len;
static unsigned char home_conf[4096], home_termios[KTERMIOS];
static struct winsize home_ws;
static int home_sid;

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

/* the raw system calls: the result or -errno */
static long fc(int fd, long cmd, long arg)
{
    long r = syscall(SYS_fcntl, fd, cmd, arg);

    return r < 0 ? -errno : r;
}

static long io(int fd, unsigned long cmd, void *arg)
{
    long r = syscall(SYS_ioctl, fd, cmd, arg);

    return r < 0 ? -errno : r;
}

static const char *say(long r)
{
    static __thread char buf[64];

    if (r < 0)
        snprintf(buf, sizeof(buf), "%s", strerror(-r));
    else
        snprintf(buf, sizeof(buf), "returned %ld", r);
    return buf;
}

static void expect(const char *step, long r, long want)
{
    verdict(step, r == want, say(r));
}

static int conf(int fd, void *buf, int len, int *out)
{
    struct ifconf c;
    long r;

    c.ifc_len = len;
    c.ifc_buf = buf;
    r = io(fd, SIOCGIFCONF, &c);
    *out = c.ifc_len;
    return r;
}

static void setup(void)
{
    socklen_t len = sizeof(rx_addr);
    struct ifreq ifr;
    int probe;

    udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    rx_fd = socket(AF_INET, SOCK_DGRAM, 0);
    rx_addr.sin_family = AF_INET;
    rx_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (udp_fd < 0 || rx_fd < 0 || bind(rx_fd, (void *)&rx_addr, sizeof(rx_addr)) ||
        getsockname(rx_fd, (void *)&rx_addr, &len) || pipe(pfd))
        die("sockets");
    if (sendto(udp_fd, "hello", 5, 0, (void *)&rx_addr, sizeof(rx_addr)) != 5)
        die("send");            /* stays queued: FIONREAD says 5 */

    unmapped = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unmapped == MAP_FAILED || munmap(unmapped, 4096))
        die("mmap");

    home_flags = fc(udp_fd, F_GETFL, 0);
    home_pipe = fc(pfd[1], F_GETPIPE_SZ, 0);
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    if (io(udp_fd, SIOCGIFINDEX, &ifr))
        die("SIOCGIFINDEX");
    home_index = ifr.ifr_ifindex;
    if (conf(udp_fd, home_conf, sizeof(home_conf), &home_conf_len))
        die("SIOCGIFCONF");
    probe = dup(udp_fd);
    have_dupq = fc(udp_fd, DUPFD_QUERY, probe) == 1;
    close(probe);

    have_tty = isatty(0);
    if (have_tty) {
        signal(SIGTTOU, SIG_IGN);       /* tcsetpgrp() from a background job */
        if (io(0, TCGETS, home_termios) || io(0, TIOCGWINSZ, &home_ws))
            die("terminal");
        home_sid = tcgetsid(0);
    }
}

static void check_fcntl(void)
{
    struct { struct flock fl; unsigned char after[64]; } lk;
    struct f_owner_ex ex;
    char why[96], c;
    long r, r2, got, got2;
    int i, a, ok;

    got = fc(udp_fd, F_GETFL, 0);
    got2 = fc(pfd[1], F_GETPIPE_SZ, 0);
    snprintf(why, sizeof(why), "flags %lo/%o, pipe size %ld/%d", got, home_flags, got2, home_pipe);
    verdict("fcntl: flags and pipe size as at home", got == home_flags && got2 == home_pipe, why);

    r = fc(udp_fd, F_SETFL, home_flags | O_NONBLOCK);
    got = fc(udp_fd, F_GETFL, 0);
    r2 = recv(udp_fd, &c, 1, 0) < 0 ? -errno : 0;
    fc(udp_fd, F_SETFL, home_flags);
    snprintf(why, sizeof(why), "%s, flags %lo, recv %s", say(r), got, say(r2));
    verdict("fcntl: F_SETFL sets O_NONBLOCK", !r && got == (home_flags | O_NONBLOCK) && r2 == -EAGAIN, why);

    r = fc(udp_fd, F_SETFL, home_flags | O_LARGEFILE_BIT | O_NONBLOCK);
    got = fc(udp_fd, F_GETFL, 0);
    r2 = fc(udp_fd, F_SETFL, home_flags | O_LARGEFILE_BIT);
    got2 = fc(udp_fd, F_GETFL, 0);
    fc(udp_fd, F_SETFL, home_flags);
    snprintf(why, sizeof(why), "set: %s, flags %lo; clear: %s, flags %lo", say(r), got, say(r2), got2);
    verdict("fcntl: F_SETFL of flags that contain O_LARGEFILE", !r && !r2 && (got & ~O_LARGEFILE_BIT) == (home_flags | O_NONBLOCK) &&
            (got2 & ~O_LARGEFILE_BIT) == home_flags, why);

    r = fc(udp_fd, F_SETOWN, getpid());
    got = fc(udp_fd, F_GETOWN, 0);
    if (getpid() <= 4096)
        printf("note: PID %d is not above 4096, the next step cannot show the pointer guess\n", getpid());
    snprintf(why, sizeof(why), "%s, owner %ld", say(r), got);
    verdict("fcntl: F_SETOWN, F_GETOWN", !r && got == getpid(), why);
    memset(&ex, 0, sizeof(ex));
    r = fc(udp_fd, F_GETOWN_EX, (long)&ex);
    snprintf(why, sizeof(why), "%s, pid %d", say(r), ex.pid);
    verdict("fcntl: F_GETOWN_EX", !r && ex.pid == getpid(), why);

    r = fc(pfd[1], F_SETPIPE_SZ, 131072);
    got = fc(pfd[1], F_GETPIPE_SZ, 0);
    snprintf(why, sizeof(why), "%s, size %ld", say(r), got);
    verdict("fcntl: F_SETPIPE_SZ 131072", r == 131072 && got == 131072, why);

    memset(&lk, GUARD, sizeof(lk));
    memset(&lk.fl, 0, sizeof(lk.fl));
    lk.fl.l_type = F_WRLCK;
    r = fc(pfd[0], F_GETLK, (long)&lk.fl);
    for (i = 0, ok = 1; i < (int)sizeof(lk.after); i++)
        ok &= lk.after[i] == GUARD;
    snprintf(why, sizeof(why), "%s, type %d, bytes behind it %s", say(r), lk.fl.l_type, ok ? "intact" : "overwritten");
    verdict("fcntl: F_GETLK fills the struct and nothing else", !r && lk.fl.l_type == F_UNLCK && ok, why);

    expect("fcntl: a bad pointer is EFAULT", fc(pfd[0], F_GETLK, (long)unmapped), -EFAULT);
    expect("fcntl: an unknown command is EINVAL", fc(udp_fd, 0x7777, 0), -EINVAL);

    if (have_dupq) {
        a = dup(udp_fd);
        r = fc(udp_fd, DUPFD_QUERY, a);
        r2 = fc(udp_fd, DUPFD_QUERY, rx_fd);
        close(a);
        snprintf(why, sizeof(why), "duplicate: %ld, other: %ld", r, r2);
        verdict("fcntl: F_DUPFD_QUERY of a duplicate made here", r == 1 && r2 == 0, why);
    } else
        printf("note: this kernel has no F_DUPFD_QUERY, step left out\n");
}

static void check_ioctl(void)
{
    static unsigned char buf[4096];
    struct { int n; unsigned char after[64]; } q;
    struct ifreq ifr;
    char why[96];
    long r, got;
    int i, len, on, ok;

    memset(&q, GUARD, sizeof(q));
    r = io(udp_fd, FIONREAD, &q.n);             /* udp_fd has nothing queued */
    r = r ? r : io(rx_fd, FIONREAD, &q.n);
    for (i = 0, ok = 1; i < (int)sizeof(q.after); i++)
        ok &= q.after[i] == GUARD;
    snprintf(why, sizeof(why), "%s, %d bytes, memory behind the int %s", say(r), q.n, ok ? "intact" : "overwritten");
    verdict("ioctl: FIONREAD fills the int and nothing else", !r && q.n == 5 && ok, why);

    on = 1;
    r = io(udp_fd, FIONBIO, &on);
    got = fc(udp_fd, F_GETFL, 0);
    on = 0;
    io(udp_fd, FIONBIO, &on);
    snprintf(why, sizeof(why), "%s, flags %lo", say(r), got);
    verdict("ioctl: FIONBIO", !r && got == (home_flags | O_NONBLOCK) && fc(udp_fd, F_GETFL, 0) == home_flags, why);

    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    r = io(udp_fd, SIOCGIFFLAGS, &ifr);
    ok = !r && (ifr.ifr_flags & IFF_LOOPBACK);
    r = io(udp_fd, SIOCGIFADDR, &ifr);
    ok &= !r && ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    r = io(udp_fd, SIOCGIFINDEX, &ifr);
    ok &= !r && ifr.ifr_ifindex == home_index;
    verdict("ioctl: SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFINDEX of lo", ok, say(r));

    len = -1;
    r = conf(udp_fd, NULL, 0, &len);
    snprintf(why, sizeof(why), "%s, length %d, at home %d", say(r), len, home_conf_len);
    verdict("ioctl: SIOCGIFCONF asks for the length", !r && len == home_conf_len, why);
    memset(buf, GUARD, sizeof(buf));
    r = conf(udp_fd, buf, sizeof(buf), &len);
    ok = !r && len == home_conf_len && !strncmp((char *)buf, (char *)home_conf, IFNAMSIZ) && buf[len] == GUARD;
    snprintf(why, sizeof(why), "%s, length %d, first name '%.15s'", say(r), len, buf[0] == GUARD ? "(nothing written)" : (char *)buf);
    verdict("ioctl: SIOCGIFCONF fills the list", ok, why);
    memset(buf, GUARD, sizeof(buf));
    r = conf(udp_fd, buf, sizeof(struct ifreq), &len);
    snprintf(why, sizeof(why), "%s, length %d", say(r), len);
    verdict("ioctl: SIOCGIFCONF with room for one entry", !r && len == sizeof(struct ifreq) && buf[0] != GUARD &&
            buf[sizeof(struct ifreq)] == GUARD, why);

    expect("ioctl: a bad pointer is EFAULT", io(rx_fd, FIONREAD, unmapped), -EFAULT);
    expect("ioctl: an unknown command is ENOTTY", io(udp_fd, 0x7777, NULL), -ENOTTY);
    expect("ioctl: a terminal command on a socket is ENOTTY", io(udp_fd, TCGETS, buf), -ENOTTY);
}

static void check_tty(void)
{
    struct { unsigned char t[KTERMIOS]; unsigned char after[64]; } tc;
    struct winsize ws;
    char why[96];
    long r;
    int i, ok, pg = -1, sid = -1;

    if (!have_tty) {
        printf("note: stdin is not a terminal, the terminal steps are left out\n");
        return;
    }
    memset(&tc, GUARD, sizeof(tc));
    r = io(0, TCGETS, tc.t);
    for (i = 0, ok = 1; i < (int)sizeof(tc.after); i++)
        ok &= tc.after[i] == GUARD;
    snprintf(why, sizeof(why), "%s, memory behind it %s", say(r), ok ? "intact" : "overwritten");
    verdict("terminal: TCGETS fills the struct and nothing else", !r && ok, why);
    r = io(0, TIOCGWINSZ, &ws);
    snprintf(why, sizeof(why), "%s, %ux%u", say(r), ws.ws_col, ws.ws_row);
    verdict("terminal: TIOCGWINSZ", !r && ws.ws_col == home_ws.ws_col && ws.ws_row == home_ws.ws_row, why);
    r = io(0, TIOCGPGRP, &pg);
    snprintf(why, sizeof(why), "%s, group %d", say(r), pg);
    verdict("terminal: tcgetpgrp", !r && pg > 0, why);
    r = io(0, TIOCGSID, &sid);
    snprintf(why, sizeof(why), "%s, session %d, at home %d", say(r), sid, home_sid);
    verdict("terminal: tcgetsid", !r && sid == home_sid, why);
    expect("terminal: tcsetpgrp to the group that has it", io(0, TIOCSPGRP, &pg), 0);
}

/* every thread asks for different things: each one must get its own answer */
static int one_query(int which, char *why, size_t size)
{
    struct ifreq ifr;
    long r = 0, want = 0;
    int n = -1;

    switch (which % 4) {
    case 0: r = fc(udp_fd, F_GETFL, 0); want = home_flags; break;
    case 1: r = fc(pfd[1], F_GETPIPE_SZ, 0); want = 131072; break;
    case 2: r = io(rx_fd, FIONREAD, &n); r = r ? r : n; want = 5; break;
    default:
        memset(&ifr, 0, sizeof(ifr));
        strcpy(ifr.ifr_name, "lo");
        r = io(udp_fd, SIOCGIFINDEX, &ifr);
        r = r ? r : ifr.ifr_ifindex;
        want = home_index;
    }
    if (r == want)
        return 1;
    snprintf(why, size, "query %d: %s, expected %ld", which % 4, say(r), want);
    return 0;
}

struct worker { pthread_t t; int index, rounds; volatile int *stop; long calls, bad; char why[96]; };

static void *hammer(void *arg)
{
    struct worker *w = arg;
    int i;

    for (i = 0; w->stop ? !*w->stop : i < w->rounds; i++) {
        char why[96];

        w->calls++;
        if (!one_query(w->index + i, why, sizeof(why)) && !w->bad++)
            snprintf(w->why, sizeof(w->why), "%s", why);
    }
    return NULL;
}

/* starts n threads; without stop they run 'rounds' calls and are collected at once */
static void crowd(const char *step, int n, int rounds, int secs)
{
    struct worker w[THREADS];
    volatile int stop = 0;
    long calls = 0, bad = 0;
    char d[160], why[96] = "";
    int i;

    for (i = 0; i < n; i++) {
        memset(&w[i], 0, sizeof(w[i]));
        w[i].index = i;
        w[i].rounds = rounds;
        w[i].stop = secs ? &stop : NULL;
        if (pthread_create(&w[i].t, NULL, hammer, &w[i]))
            die("thread");
    }
    if (secs) {
        countdown("RECALL ME NOW", secs);
        stop = 1;
    }
    for (i = 0; i < n; i++) {
        pthread_join(w[i].t, NULL);
        calls += w[i].calls;
        if (w[i].bad && !bad)
            snprintf(why, sizeof(why), "%s", w[i].why);
        bad += w[i].bad;
    }
    snprintf(d, sizeof(d), "%ld of %ld wrong, first: %s", bad, calls, why);
    verdict(step, calls && !bad, d);
}

int main(int argc, char **argv)
{
    int secs = argc > 1 ? atoi(argv[1]) : 30, i, n;
    char d[64];
    double t0, ms;

    setup();
    printf("ctlmove: PID %d\n", getpid());
    countdown("MIGRATE ME NOW", secs);

    check_fcntl();
    check_ioctl();
    check_tty();

    fc(pfd[1], F_SETPIPE_SZ, 131072);
    running("calls from one other thread");
    crowd("calls of a thread that is not the leader", 1, 8, 0);
    running("speed");
    t0 = now();
    for (i = 0, n = 0; i < 50 && now() - t0 < 20; i++, n++)
        fc(udp_fd, F_GETFL, 0);
    ms = (now() - t0) * 1000 / (n ? n : 1);
    snprintf(d, sizeof(d), "%.1f ms per call", ms);
    printf("      (%s)\n", d);
    verdict("a call takes less than 20 ms", ms < 20, d);
    running("8 threads at once");
    crowd("8 threads get their own results", THREADS, 25, 0);
    crowd("no wrong result while the process is recalled", 4, 0, secs);
    verdict("flags and pipe size are still there at home",
            fc(udp_fd, F_GETFL, 0) == home_flags && fc(pfd[1], F_GETPIPE_SZ, 0) == 131072, "they differ");

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

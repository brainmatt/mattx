/*
 * identmove.c - is a socket call of a migrated process still made by THAT process? (0093)
 *
 *     sudo ./identmove [countdown seconds, default 30]     migrate the printed PID during the countdown
 *
 * A stock kernel passes every step. As root the test keeps a root helper on the home node (never migrate it) and
 * drops itself to uid 65534 (nobody); the PID to migrate is the one it prints. Without root, steps 4 and 5 are skipped.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>

#define NOBODY 65534
#define MANY 300
#define CONNS 100

static int fails, stepno;

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, step, detail[0] ? "  (" : "", detail, detail[0] ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

static void skip(const char *step) { printf("SKIP  %2d  %s (needs root)\n", ++stepno, step); }

/* the call must be refused with exactly this errno */
static void refused(const char *step, int ret, int want)
{
    int e = errno;

    verdict(step, ret < 0 && e == want, ret < 0 ? strerror(e) : "it was ALLOWED");
}

static void saw_uid(const char *step, int uid)
{
    char d[64];

    if (uid < 0)
        snprintf(d, sizeof(d), "no answer");
    else
        snprintf(d, sizeof(d), "uid seen %d, mine %d", uid, (int)getuid());
    verdict(step, uid == (int)getuid(), d);
}

static socklen_t unaddr(struct sockaddr_un *a, const char *path)
{
    memset(a, 0, sizeof(*a));
    a->sun_family = AF_UNIX;
    snprintf(a->sun_path, sizeof(a->sun_path), "%s", path);
    return sizeof(*a);
}

static int unsock(int type, const char *path, mode_t mode, int passcred)
{
    struct sockaddr_un a;
    socklen_t len = unaddr(&a, path);
    int fd = socket(AF_UNIX, type, 0), one = 1;

    if (fd < 0 || bind(fd, (struct sockaddr *)&a, len) || chmod(path, mode))
        die(path);
    if (passcred && setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)))
        die("SO_PASSCRED");
    if (type == SOCK_STREAM && listen(fd, 8))
        die("listen");
    return fd;
}

static int peer_uid(int fd)
{
    struct ucred c;
    socklen_t len = sizeof(c);

    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &len) ? -1 : (int)c.uid;
}

/* one message, the uid of its SCM_CREDENTIALS */
static int cred_uid(int fd)
{
    char byte, ctl[CMSG_SPACE(sizeof(struct ucred))];
    struct iovec iov = { &byte, 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof(ctl) };
    struct pollfd p = { .fd = fd, .events = POLLIN };
    struct cmsghdr *h;

    if (poll(&p, 1, 3000) != 1 || recvmsg(fd, &m, 0) < 1)
        return -1;
    for (h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
        if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_CREDENTIALS)
            return (int)((struct ucred *)CMSG_DATA(h))->uid;
    return -1;
}

static void report(int fd, int v) { if (write(fd, &v, sizeof(v)) != sizeof(v)) _exit(1); }

/* the next number the helper reports, -1 if none within 5 s */
static int answer(int fd)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int v;

    return poll(&p, 1, 5000) == 1 && read(fd, &v, sizeof(v)) == sizeof(v) ? v : -1;
}

/* stays on the home node: listens in @dir, connects to a path written to the command pipe */
static void helper(int cmd, int rep)
{
    int priv = unsock(SOCK_STREAM, "private.sock", 0600, 0);
    int privdg = unsock(SOCK_DGRAM, "private.dgram", 0600, 0);
    int pub = unsock(SOCK_STREAM, "public.sock", 0666, 1);
    int pubdg = unsock(SOCK_DGRAM, "public.dgram", 0666, 1);
    struct pollfd p[3] = { { .fd = pub, .events = POLLIN }, { .fd = pubdg, .events = POLLIN }, { .fd = cmd, .events = POLLIN } };

    (void)priv;
    (void)privdg;
    report(rep, 0);                                 /* ready */
    for (;;) {
        if (poll(p, 3, -1) < 0)
            continue;
        if (p[0].revents) {
            int c = accept(pub, NULL, NULL);

            if (c >= 0) {
                report(rep, peer_uid(c));
                report(rep, cred_uid(c));
                close(c);
            }
        }
        if (p[1].revents)
            report(rep, cred_uid(pubdg));
        if (p[2].revents) {
            struct sockaddr_un a;
            char path[100];
            ssize_t n = read(cmd, path, sizeof(path) - 1);
            int c;

            if (n <= 0)
                _exit(0);
            path[n] = 0;
            c = socket(AF_UNIX, SOCK_STREAM, 0);
            if (connect(c, (struct sockaddr *)&a, unaddr(&a, path)))
                report(rep, -1);
            else
                report(rep, peer_uid(c));
            close(c);
        }
    }
}

int main(int argc, char **argv)
{
    int countdown = argc > 1 ? atoi(argv[1]) : 30;
    int root = geteuid() == 0, cmd[2], rep[2], i, n, fd, lowport = 0, ls, one;
    char dir[] = "/tmp/identmove-XXXXXX", name[32], d[96];
    struct sockaddr_un un;
    struct sockaddr_in in = { .sin_family = AF_INET };
    socklen_t len;
    struct stat st;
    static int many[MANY], cl[CONNS], sv[CONNS];
    FILE *f;
    pid_t pid;

    signal(SIGPIPE, SIG_IGN);
    f = fopen("/proc/sys/net/ipv4/ip_unprivileged_port_start", "r");
    if (f) {
        if (fscanf(f, "%d", &n) == 1 && n > 1)
            lowport = n > 1020 ? 1019 : n - 1;
        fclose(f);
    }

    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir) || mkdir("mine", 0755))
        die("setup dir");
    if (root && chown("mine", NOBODY, NOBODY))
        die("chown");
    if (pipe(cmd) || pipe(rep))
        die("pipe");
    pid = fork();
    if (pid < 0)
        die("fork");
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(cmd[1]);
        close(rep[0]);
        helper(cmd[0], rep[1]);
    }
    close(cmd[0]);
    close(rep[1]);
    if (answer(rep[0]) != 0)
        die("helper");

    if (root && (setgroups(0, NULL) || setgid(NOBODY) || setuid(NOBODY)))
        die("drop privileges");
    if (chdir("mine"))
        die("chdir");
    umask(077);

    printf("identmove: PID %d  (uid %d, directory %s)\n", getpid(), (int)getuid(), dir);
    for (i = countdown; i > 0; i--) {
        printf("\rMIGRATE ME NOW  %2d ", i);
        fflush(stdout);
        sleep(1);
    }
    printf("\n");

    /* 1-3: privileged calls stay refused */
    fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    refused("raw ICMP socket is refused", fd, EPERM);
    if (fd >= 0)
        close(fd);
    fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    refused("packet socket is refused", fd, EPERM);
    if (fd >= 0)
        close(fd);
    if (lowport) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        in.sin_port = htons(lowport);
        in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        refused("bind of a privileged TCP port is refused", bind(fd, (struct sockaddr *)&in, sizeof(in)), EACCES);
        close(fd);
    } else {
        printf("SKIP  %2d  no privileged ports on this system\n", ++stepno);
    }

    /* 4-5: root-only UNIX sockets */
    if (root) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        snprintf(d, sizeof(d), "%s/private.sock", dir);
        len = unaddr(&un, d);
        refused("connect to a root-only UNIX socket is refused", connect(fd, (struct sockaddr *)&un, len), EACCES);
        close(fd);
        fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        snprintf(d, sizeof(d), "%s/private.dgram", dir);
        len = unaddr(&un, d);
        refused("sendto a root-only UNIX datagram socket is refused",
                (int)sendto(fd, "x", 1, 0, (struct sockaddr *)&un, len), EACCES);
        close(fd);
    } else {
        skip("connect to a root-only UNIX socket");
        skip("sendto a root-only UNIX datagram socket");
    }

    /* 6-7: what the other side learns about me on a connected socket */
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    snprintf(d, sizeof(d), "%s/public.sock", dir);
    len = unaddr(&un, d);
    if (connect(fd, (struct sockaddr *)&un, len)) {
        verdict("server sees my uid at connect (SO_PEERCRED)", 0, strerror(errno));
        verdict("server gets my uid with written bytes (SCM_CREDENTIALS)", 0, "not connected");
    } else {
        saw_uid("server sees my uid at connect (SO_PEERCRED)", answer(rep[0]));
        n = (int)write(fd, "w", 1);
        saw_uid("server gets my uid with written bytes (SCM_CREDENTIALS)", n == 1 ? answer(rep[0]) : -1);
    }
    close(fd);

    /* 8: the same for a datagram */
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    snprintf(d, sizeof(d), "%s/public.dgram", dir);
    len = unaddr(&un, d);
    n = (int)sendto(fd, "x", 1, 0, (struct sockaddr *)&un, len);
    saw_uid("server gets my uid with a datagram (SCM_CREDENTIALS)", n == 1 ? answer(rep[0]) : -1);
    close(fd);

    /* 9-10: my own listener, bound by a RELATIVE path */
    snprintf(name, sizeof(name), "u-%d.sock", getpid());
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    len = unaddr(&un, name);
    if (bind(fd, (struct sockaddr *)&un, len)) {
        verdict("relative bind lands in my directory, mine, with my umask", 0, strerror(errno));
    } else if (stat(name, &st)) {
        verdict("relative bind lands in my directory, mine, with my umask", 0, "bind succeeded, but no file here");
    } else {
        snprintf(d, sizeof(d), "owner %d, mode %o", (int)st.st_uid, (unsigned)st.st_mode & 0777);
        verdict("relative bind lands in my directory, mine, with my umask", st.st_uid == getuid() && !(st.st_mode & 077), d);
    }
    if (listen(fd, 4) || chmod(name, 0666)) {
        verdict("a client of my listener sees my uid (SO_PEERCRED)", 0, strerror(errno));
    } else {
        snprintf(d, sizeof(d), "%s/mine/%s", dir, name);
        if (write(cmd[1], d, strlen(d)) != (ssize_t)strlen(d))
            die("command pipe");
        saw_uid("a client of my listener sees my uid (SO_PEERCRED)", answer(rep[0]));
    }
    close(fd);
    unlink(name);

    /* 11: relative connect */
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    len = unaddr(&un, "../public.sock");
    n = connect(fd, (struct sockaddr *)&un, len);
    verdict("relative connect resolves in my directory", n == 0, n ? strerror(errno) : "");
    if (!n) {
        answer(rep[0]);
        if (write(fd, "w", 1) == 1)
            answer(rep[0]);
    }
    close(fd);

    /* 12: many sockets at once */
    for (n = 0; n < MANY; n++)
        if ((many[n] = socket(AF_INET, SOCK_STREAM, 0)) < 0)
            break;
    snprintf(d, sizeof(d), "%d of %d%s%s", n, MANY, n < MANY ? ", then " : "", n < MANY ? strerror(errno) : "");
    verdict("hundreds of sockets open at once", n == MANY, d);
    for (i = 0; i < n; i++)
        close(many[i]);

    /* 13: many accepted connections at once */
    ls = socket(AF_INET, SOCK_STREAM, 0);
    in.sin_port = 0;
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    len = sizeof(in);
    one = bind(ls, (struct sockaddr *)&in, sizeof(in)) || listen(ls, 16) || getsockname(ls, (struct sockaddr *)&in, &len);
    for (n = 0; !one && n < CONNS; n++) {
        cl[n] = socket(AF_INET, SOCK_STREAM, 0);
        if (cl[n] < 0 || connect(cl[n], (struct sockaddr *)&in, sizeof(in)))
            break;
        sv[n] = accept(ls, NULL, NULL);
        if (sv[n] < 0)
            break;
    }
    snprintf(d, sizeof(d), "%d of %d%s%s", n, CONNS, n < CONNS ? ", then " : "", n < CONNS ? strerror(errno) : "");
    verdict("a hundred accepted connections at once", n == CONNS, d);

    printf("%s: %d failed step(s)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;                           /* the kernel closes the rest; the helper dies with me */
}

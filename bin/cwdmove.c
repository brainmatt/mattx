/*
 * cwdmove.c - does the working directory travel with a migrated process, and back? (0094)
 *
 *     ./cwdmove [countdown seconds, default 30]     migrate it at the first countdown, recall it at the second
 *
 * A stock kernel passes every step. Run it as a normal user: a build without 0094 puts the Surrogate in "/".
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

static int fails, stepno;
static char top[] = "/tmp/cwdmove-XXXXXX";

static void die(const char *what) { printf("FATAL %s: %s\n", what, strerror(errno)); exit(2); }

static void verdict(const char *step, int ok, const char *detail)
{
    printf("%s  %2d  %s%s%s%s\n", ok ? "PASS" : "FAIL", ++stepno, step, detail[0] ? "  (" : "", detail, detail[0] ? ")" : "");
    fflush(stdout);
    fails += !ok;
}

/* the absolute path of @rel below the test directory */
static const char *abspath(const char *rel)
{
    static char p[PATH_MAX];

    snprintf(p, sizeof(p), "%s%s%s", top, rel[0] ? "/" : "", rel);
    return p;
}

static void in_dir(const char *step, const char *rel)
{
    char now[PATH_MAX], d[PATH_MAX + 32];
    int ok;

    if (!getcwd(now, sizeof(now))) {
        verdict(step, 0, strerror(errno));
        return;
    }
    ok = !strcmp(now, abspath(rel));
    snprintf(d, sizeof(d), "%s", ok ? "" : now);
    verdict(step, ok, d);
}

static int put_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int ok = fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text);

    if (fd >= 0)
        close(fd);
    return ok;
}

static int has_text(const char *path, const char *text)
{
    char buf[64] = "";
    int fd = open(path, O_RDONLY);
    int ok = fd >= 0 && read(fd, buf, sizeof(buf) - 1) == (ssize_t)strlen(text) && !strcmp(buf, text);

    if (fd >= 0)
        close(fd);
    return ok;
}

/* create by a relative name, look for it by the absolute path: did it land where I think I am? */
static void file_lands(const char *step, const char *name, const char *dir)
{
    char rel[256];
    int made = put_file(name, "made");
    int e = errno;

    snprintf(rel, sizeof(rel), "%s%s%s", dir, dir[0] ? "/" : "", name);
    verdict(step, made && has_text(abspath(rel), "made"), made ? (has_text(abspath(rel), "made") ? "" : "it landed elsewhere") : strerror(e));
}

/* a UNIX socket bound by a relative name (the home node resolves it) must show up where the process is */
static void socket_lands(const char *step, const char *name, const char *dir)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    char rel[256];
    struct stat st;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0), ok;

    snprintf(a.sun_path, sizeof(a.sun_path), "%s", name);
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a))) {
        verdict(step, 0, strerror(errno));
    } else {
        snprintf(rel, sizeof(rel), "%s%s%s", dir, dir[0] ? "/" : "", name);
        ok = !stat(abspath(rel), &st) && S_ISSOCK(st.st_mode) && !stat(name, &st);
        verdict(step, ok, ok ? "" : "not where the process is");
    }
    if (fd >= 0)
        close(fd);
}

static void *thread_chdir(void *res)
{
    *(int *)res = chdir("inner") ? errno : 0;
    return NULL;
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
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    int err = 0, fd, n;
    pthread_t t;

    if (!mkdtemp(top) || chmod(top, 0755) || chdir(top) || mkdir("sub", 0755) || mkdir("sub/inner", 0755) ||
        !put_file("here.txt", "here") || !put_file("sub/mark", "mark"))
        die("setup");

    printf("cwdmove: PID %d  (directory %s)\n", getpid(), top);
    countdown("MIGRATE ME NOW", secs);

    in_dir("getcwd() is still my directory", "");
    verdict("a relative open reads my file", has_text("here.txt", "here"), "");
    file_lands("a relative create lands in my directory", "made.txt", "");
    socket_lands("a relative UNIX socket lands in my directory", "s1.sock", "");

    n = chdir("sub");
    verdict("chdir(\"sub\")", n == 0, n ? strerror(errno) : "");
    in_dir("getcwd() follows", "sub");
    file_lands("a relative create follows", "made2.txt", "sub");
    socket_lands("a relative UNIX socket follows (the home node uses the new directory)", "s2.sock", "sub");

    if (pthread_create(&t, NULL, thread_chdir, &err) || pthread_join(t, NULL))
        die("thread");
    verdict("chdir() from another thread", err == 0, err ? strerror(err) : "");
    socket_lands("a relative UNIX socket follows that too", "s3.sock", "sub/inner");

    fd = open("..", O_RDONLY | O_DIRECTORY);
    n = fd < 0 ? -1 : fchdir(fd);
    verdict("fchdir(\"..\")", n == 0, n ? strerror(errno) : "");
    if (fd >= 0)
        close(fd);
    socket_lands("a relative UNIX socket follows fchdir()", "s4.sock", "sub");

    countdown("RECALL ME NOW", secs);

    in_dir("after the recall I am where I went while away", "sub");
    verdict("a relative open after the recall", has_text("mark", "mark"), "");

    printf("%s: %d failed step(s)   (directory %s)\n", fails ? "FAILED" : "OK", fails, top);
    return fails ? 1 : 0;
}

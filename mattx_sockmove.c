/*
 * MattX - The Modern Single System Image (SSI) Cluster
 *
 * Copyright (c) 2026 by Matthias Rechenburg
 * All rights reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

/*
 * SOCKETPAIR MOVE (0090, step 5b): a socketpair() the application creates on the target is NATIVE there. At the recall
 * the queued data is PEEKED (the Surrogate loses nothing), and the home node creates a new pair, sends the data into it
 * again and installs it at the same fd numbers: duplicates, O_NONBLOCK, close-on-exec, buffer sizes, timeouts,
 * shutdown() and an already closed end.
 *
 * Not carried, with a warning: a pair shared with another process; passed descriptors or urgent data in the queue;
 * queued datagrams/seqpackets (their boundaries); SO_PASSCRED; SO_PEEK_OFF; more than MATTX_SK_END_MAX queued for one
 * end or MATTX_SK_DATA_MAX in total. SO_PEERCRED names the MattX worker after the recall.
 */

#include "mattx.h"
#include <linux/net.h>
#include <linux/uio.h>
#include <linux/skbuff.h>
#include <net/af_unix.h>

// One open socket file of the frozen Surrogate
struct mattx_sk_file {
    struct file *file;          // held
    u32 fd;                     // lowest number
    u32 nfds;
    s32 pair;                   // -1: not (or not yet) part of a pair that goes home
    u8 end;
    bool seen;
};

struct mattx_sk_fdref {
    u16 file;                   // index into the files
    u16 fd;
    u8 cloexec;
};

static struct socket *mattx_unix_socket(struct file *f)
{
    struct socket *sock = sock_from_file(f);

    return sock && sock->sk && sock->sk->sk_family == AF_UNIX ? sock : NULL;
}

static bool mattx_sk_passcred(struct socket *sock)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
    return sock->sk->sk_scm_credentials || sock->sk->sk_scm_pidfd;
#else
    return test_bit(SOCK_PASSCRED, &sock->flags) || test_bit(SOCK_PASSPIDFD, &sock->flags);
#endif
}

// Is something queued for @sk that cannot be sent again: a passed descriptor, urgent data, a datagram or seqpacket?
static bool mattx_sk_queue_stays(struct sock *sk)
{
    if (atomic_read(&unix_sk(sk)->scm_stat.nr_fds))
        return true;
#if IS_ENABLED(CONFIG_AF_UNIX_OOB)
    if (READ_ONCE(unix_sk(sk)->oob_skb))
        return true;
#endif
    return sk->sk_type != SOCK_STREAM && !skb_queue_empty_lockless(&sk->sk_receive_queue);
}

// The other socket, held, or NULL
static struct sock *mattx_sk_peer_get(struct sock *sk)
{
    struct sock *peer;

    unix_state_lock(sk);
    peer = unix_peer(sk);
    if (peer)
        sock_hold(peer);
    unix_state_unlock(sk);
    return peer;
}

/*
 * Copies what is queued for the stream socket @sock into @data (@size bytes) without consuming it. Returns the byte
 * count; @size means "that much or more". -EIO: a peek stops before the end of the queue, so it cannot be copied.
 */
static int mattx_sk_peek(struct socket *sock, u8 *data, size_t size)
{
    struct kvec vec = { .iov_base = data, .iov_len = size };
    struct msghdr msg = {};
    u8 more;
    int got;

    if (skb_queue_empty_lockless(&sock->sk->sk_receive_queue))
        return 0;
    got = kernel_recvmsg(sock, &msg, &vec, 1, size, MSG_PEEK | MSG_DONTWAIT);
    if (got <= 0)
        return got == -EAGAIN ? 0 : got;
    if (got < size) {
        // proof that this was all: a second peek, starting behind it, must find nothing
        struct msghdr msg2 = {};
        struct kvec one = { .iov_base = &more, .iov_len = 1 };
        int rest;

        WRITE_ONCE(sock->sk->sk_peek_off, got);
        rest = kernel_recvmsg(sock, &msg2, &one, 1, 1, MSG_PEEK | MSG_DONTWAIT);
        WRITE_ONCE(sock->sk->sk_peek_off, -1);
        if (rest > 0)
            return -EIO;
    }
    return got;
}

static u32 mattx_sk_timeout_ms(long t)
{
    return t == MAX_SCHEDULE_TIMEOUT ? 0 : max_t(u32, 1, min_t(u64, jiffies_to_msecs(t), U32_MAX));
}

// Fills @e for the end @sock and peeks its queue into @data (room for @room bytes). False: the pair cannot go home.
static bool mattx_sk_read_end(struct socket *sock, u32 fd, u8 *data, size_t room, struct mattx_sk_end *e)
{
    struct sock *sk = sock->sk;
    size_t cap = min_t(size_t, MATTX_SK_END_MAX, room);
    int len = 0;

    if (mattx_sk_queue_stays(sk)) {
        printk(KERN_WARNING "MattX:[RETURN] socketpair at fd %u: queued messages, descriptors or urgent data cannot go home\n", fd);
        return false;
    }
    if (mattx_sk_passcred(sock) || READ_ONCE(sk->sk_peek_off) >= 0) {
        printk(KERN_WARNING "MattX:[RETURN] socketpair at fd %u uses SO_PASSCRED or SO_PEEK_OFF: it cannot go home\n", fd);
        return false;
    }
    if (sk->sk_type == SOCK_STREAM)
        len = mattx_sk_peek(sock, data, cap + 1);          // @data has one byte to spare
    if (len < 0) {
        printk(KERN_WARNING "MattX:[RETURN] socketpair at fd %u: the queued bytes cannot all be read (%d): it cannot go home\n", fd, len);
        return false;
    }
    if (len > cap) {
        printk(KERN_WARNING "MattX:[RETURN] socketpair at fd %u: more than %zu bytes queued: too much to take home\n", fd, cap);
        return false;
    }
    e->present = 1;
    e->flags = 0;
    e->shutdown = READ_ONCE(sk->sk_shutdown) & SHUTDOWN_MASK;
    e->sndbuf = READ_ONCE(sk->sk_sndbuf);
    e->rcvbuf = READ_ONCE(sk->sk_rcvbuf);
    e->userlocks = sk->sk_userlocks & (SOCK_SNDBUF_LOCK | SOCK_RCVBUF_LOCK);
    e->rcvtimeo_ms = mattx_sk_timeout_ms(READ_ONCE(sk->sk_rcvtimeo));
    e->sndtimeo_ms = mattx_sk_timeout_ms(READ_ONCE(sk->sk_sndtimeo));
    e->data_len = len;
    return true;
}

// Surrogate side of a recall, @task frozen. Always writes a header; returns the bytes used (<= MATTX_SK_EXT_MAX).
size_t mattx_sk_pack_place(struct task_struct *task, void *dst)
{
    struct mattx_sk_hdr hdr = { .magic = MATTX_SK_EXT_MAGIC };
    struct files_struct *files = task->files;
    struct mattx_sk_file *sf;
    struct mattx_sk_fdref *refs;
    struct mattx_sk_pair *pairs;
    u8 *data, *out = (u8 *)dst + sizeof(hdr);
    u32 i, k, n = 0, nsf = 0;

    sf = kvcalloc(MATTX_SK_MAX_FDS, sizeof(*sf), GFP_KERNEL);
    refs = kvcalloc(MATTX_SK_MAX_FDS, sizeof(*refs), GFP_KERNEL);
    pairs = kvcalloc(MATTX_SK_MAX_PAIRS, sizeof(*pairs), GFP_KERNEL);
    data = kvmalloc(MATTX_SK_DATA_MAX + 1, GFP_KERNEL);
    if (!files || !sf || !refs || !pairs || !data)
        goto out;

    spin_lock(&files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(files);

        for (i = 0; i < fdt->max_fds && i < MATTX_MFS_FD_BASE; i++) {
            struct file *f = rcu_dereference_raw(fdt->fd[i]);

            if (!f || !mattx_unix_socket(f))
                continue;
            if (n == MATTX_SK_MAX_FDS) {
                printk(KERN_WARNING "MattX:[RETURN] more than %d socket numbers: the rest is lost\n", MATTX_SK_MAX_FDS);
                break;
            }
            for (k = 0; k < nsf && sf[k].file != f; k++)
                ;
            if (k == nsf) {
                sf[k].file = get_file(f);
                sf[k].fd = i;
                sf[k].pair = -1;
                nsf++;
            }
            sf[k].nfds++;
            refs[n].file = k;
            refs[n].fd = i;
            refs[n].cloexec = test_bit(i, fdt->close_on_exec) ? 1 : 0;
            n++;
        }
    }
    spin_unlock(&files->file_lock);

    for (i = 0; i < nsf; i++) {
        struct socket *sock = mattx_unix_socket(sf[i].file), *other = NULL;
        struct mattx_sk_pair p = {};
        struct sock *peer;
        u32 before = hdr.data_len;
        int j = -1;
        bool ok;

        if (sf[i].seen)
            continue;
        sf[i].seen = true;
        peer = mattx_sk_peer_get(sock->sk);
        // socketpair() ends are connected to each other and have no name
        if (!peer || unix_sk(sock->sk)->addr || unix_sk(peer)->addr) {
            printk(KERN_WARNING "MattX:[RETURN] unix socket at fd %u is not one end of a socketpair: it is lost\n", sf[i].fd);
            goto next;
        }
        for (k = 0; k < nsf; k++)
            if (k != i && mattx_unix_socket(sf[k].file)->sk == peer) {
                j = k;
                other = mattx_unix_socket(sf[k].file);
                sf[k].seen = true;
                break;
            }
        ok = file_count(sf[i].file) <= sf[i].nfds + 1;      // its numbers here and our one reference
        if (j >= 0)
            ok &= file_count(sf[j].file) <= sf[j].nfds + 1;
        else
            ok &= sock_flag(peer, SOCK_DEAD);               // else the other end lives in another process
        if (!ok) {
            printk(KERN_WARNING "MattX:[RETURN] socketpair at fd %u is shared with another process here: it cannot go home\n", sf[i].fd);
            goto next;
        }
        if (hdr.npairs == MATTX_SK_MAX_PAIRS) {
            printk(KERN_WARNING "MattX:[RETURN] more than %d socketpairs: fd %u is lost\n", MATTX_SK_MAX_PAIRS, sf[i].fd);
            goto next;
        }
        p.type = sock->type;
        ok = mattx_sk_read_end(sock, sf[i].fd, data + hdr.data_len, MATTX_SK_DATA_MAX - hdr.data_len, &p.end[0]);
        if (ok) {
            hdr.data_len += p.end[0].data_len;
            p.end[0].flags = sf[i].file->f_flags & O_NONBLOCK;
        }
        if (ok && other) {
            ok = mattx_sk_read_end(other, sf[j].fd, data + hdr.data_len, MATTX_SK_DATA_MAX - hdr.data_len, &p.end[1]);
            if (ok) {
                hdr.data_len += p.end[1].data_len;
                p.end[1].flags = sf[j].file->f_flags & O_NONBLOCK;
            }
        }
        if (!ok) {
            hdr.data_len = before;
            goto next;
        }
        sf[i].pair = hdr.npairs;
        sf[i].end = 0;
        if (other) {
            sf[j].pair = hdr.npairs;
            sf[j].end = 1;
        }
        pairs[hdr.npairs++] = p;
        mattx_dbg("[RETURN] 0090: socketpair at fd %u%s goes home (%u + %u bytes queued)\n", sf[i].fd,
                  other ? "" : " (other end closed)", p.end[0].data_len, p.end[1].data_len);
next:
        if (peer)
            sock_put(peer);
    }

    memcpy(out, pairs, (size_t)hdr.npairs * sizeof(*pairs));
    out += (size_t)hdr.npairs * sizeof(*pairs);
    for (k = 0; k < n; k++) {
        const struct mattx_sk_file *s = &sf[refs[k].file];
        struct mattx_sk_ent e;

        if (s->pair < 0)
            continue;
        e.fd = refs[k].fd;
        e.pair = s->pair;
        e.end = s->end;
        e.cloexec = refs[k].cloexec;
        memcpy(out, &e, sizeof(e));
        out += sizeof(e);
        hdr.count++;
    }
    memcpy(out, data, hdr.data_len);
out:
    if (sf)
        for (i = 0; i < nsf; i++)
            fput(sf[i].file);
    kvfree(sf);
    kvfree(refs);
    kvfree(pairs);
    kvfree(data);
    memcpy(dst, &hdr, sizeof(hdr));
    return sizeof(hdr) + (size_t)hdr.npairs * sizeof(struct mattx_sk_pair) +
           (size_t)hdr.count * sizeof(struct mattx_sk_ent) + hdr.data_len;
}

// The parts of a socketpair extension; the arrays are packed structs, so they may be read in place.
struct mattx_sk_view {
    struct mattx_sk_hdr hdr;
    const struct mattx_sk_pair *pairs;
    const struct mattx_sk_ent *ents;
    const u8 *data;
};

// Reads the extension at @p, which may use @left bytes. Returns the first byte behind it, or NULL: damaged.
static const u8 *mattx_sk_parse(const u8 *p, size_t left, struct mattx_sk_view *v)
{
    size_t need;
    u64 sum = 0;
    u32 i;

    if (left < sizeof(v->hdr))
        return NULL;
    memcpy(&v->hdr, p, sizeof(v->hdr));
    if (v->hdr.magic != MATTX_SK_EXT_MAGIC || v->hdr.npairs > MATTX_SK_MAX_PAIRS || v->hdr.count > MATTX_SK_MAX_FDS ||
        v->hdr.data_len > MATTX_SK_DATA_MAX)
        return NULL;
    need = sizeof(v->hdr) + (size_t)v->hdr.npairs * sizeof(*v->pairs) + (size_t)v->hdr.count * sizeof(*v->ents) +
           v->hdr.data_len;
    if (left < need)
        return NULL;
    v->pairs = (const void *)(p + sizeof(v->hdr));
    v->ents = (const void *)(v->pairs + v->hdr.npairs);
    v->data = (const u8 *)(v->ents + v->hdr.count);
    for (i = 0; i < v->hdr.npairs; i++)
        sum += (u64)v->pairs[i].end[0].data_len + v->pairs[i].end[1].data_len;
    if (sum != v->hdr.data_len)
        return NULL;
    return p + need;
}

// Is @fd among the entries of the extension at @sk_ext (as written by mattx_sk_pack_place())?
bool mattx_sk_listed(const void *sk_ext, u32 fd)
{
    struct mattx_sk_view v;
    u32 k;

    if (!mattx_sk_parse(sk_ext, MATTX_SK_EXT_MAX, &v))
        return false;
    for (k = 0; k < v.hdr.count; k++)
        if (v.ents[k].fd == fd)
            return true;
    return false;
}

// The socketpair extension of a return blueprint follows the eventfd extension.
static const u8 *mattx_sk_find(const struct mattx_migration_req *req, size_t req_len, struct mattx_sk_view *v)
{
    const u8 *p = mattx_ext_after_efd(req, req_len);

    return p ? mattx_sk_parse(p, (const u8 *)req + req_len - p, v) : NULL;
}

const u8 *mattx_ext_after_sk(const struct mattx_migration_req *req, size_t req_len)
{
    struct mattx_sk_view v;

    return mattx_sk_find(req, req_len, &v);
}

// Sends the queued bytes into @to from its other end @from, whatever the send buffer of @from says.
static int mattx_sk_refill(struct socket *from, const u8 *data, size_t len)
{
    int sndbuf = READ_ONCE(from->sk->sk_sndbuf), ret = 0;

    WRITE_ONCE(from->sk->sk_sndbuf, 4 * MATTX_SK_END_MAX);
    while (len) {
        struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
        struct kvec vec = { .iov_base = (void *)data, .iov_len = len };
        int sent = kernel_sendmsg(from, &msg, &vec, 1, len);

        if (sent <= 0) {
            ret = sent ? sent : -EIO;
            break;
        }
        data += sent;
        len -= sent;
    }
    WRITE_ONCE(from->sk->sk_sndbuf, sndbuf);
    return ret;
}

static void mattx_sk_options(struct sock *sk, const struct mattx_sk_end *e)
{
    lock_sock(sk);
    WRITE_ONCE(sk->sk_sndbuf, e->sndbuf);
    WRITE_ONCE(sk->sk_rcvbuf, e->rcvbuf);
    sk->sk_userlocks |= e->userlocks & (SOCK_SNDBUF_LOCK | SOCK_RCVBUF_LOCK);
    WRITE_ONCE(sk->sk_rcvtimeo, e->rcvtimeo_ms ? (long)msecs_to_jiffies(e->rcvtimeo_ms) : MAX_SCHEDULE_TIMEOUT);
    WRITE_ONCE(sk->sk_sndtimeo, e->sndtimeo_ms ? (long)msecs_to_jiffies(e->sndtimeo_ms) : MAX_SCHEDULE_TIMEOUT);
    release_sock(sk);
}

// Puts @file at every number of end @end of pair @pi.
static void mattx_sk_install(struct files_struct *files, const struct mattx_sk_view *v, u32 pi, u32 end, struct file *file)
{
    u32 k;

    for (k = 0; k < v->hdr.count; k++) {
        const struct mattx_sk_ent *ent = &v->ents[k];
        u32 fd = ent->fd;
        struct file *old = NULL;
        struct fdtable *fdt;
        bool fits;

        if (ent->pair != pi || ent->end != end)
            continue;
        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        fits = fd < fdt->max_fds;
        if (fits) {
            old = rcu_dereference_raw(fdt->fd[fd]);
            rcu_assign_pointer(fdt->fd[fd], get_file(file));
            mattx_files_set_slot_locked(files, fd, ent->cloexec);
        }
        spin_unlock(&files->file_lock);
        if (old)
            filp_close(old, files);             // a file the application does not know
        if (!fits)
            printk(KERN_WARNING "MattX:[RECALL] socketpair: fd %u does not fit the Deputy's table: it is lost\n", fd);
        else
            mattx_dbg("[RECALL] 0090: socket at fd %u is here\n", fd);
    }
}

// Creates pair @pi with its queued data @data (end 0's bytes, then end 1's) in network namespace @net.
static int mattx_sk_build(struct files_struct *files, struct net *net, const struct mattx_sk_view *v, u32 pi, const u8 *data)
{
    const struct mattx_sk_pair *p = &v->pairs[pi];
    struct socket *sock[2] = { NULL, NULL };
    struct file *file[2] = { NULL, NULL };
    int e, err;

    for (e = 0; e < 2; e++) {
        err = __sock_create(net, AF_UNIX, p->type, 0, &sock[e], 0);
        if (err) {
            sock[e] = NULL;
            goto out;
        }
    }
    err = sock[0]->ops->socketpair(sock[0], sock[1]);
    if (err)
        goto out;
    // end e reads what the other end sends
    for (e = 0; e < 2; e++) {
        if (p->end[e].data_len) {
            err = mattx_sk_refill(sock[1 - e], data, p->end[e].data_len);
            if (err)
                goto out;
        }
        data += p->end[e].data_len;
    }
    for (e = 0; e < 2; e++) {
        struct file *f;

        if (!p->end[e].present)
            continue;
        mattx_sk_options(sock[e]->sk, &p->end[e]);
        f = sock_alloc_file(sock[e], p->end[e].flags & O_NONBLOCK, NULL);
        if (IS_ERR(f)) {
            err = PTR_ERR(f);
            sock[e] = NULL;                     // sock_alloc_file() released it
            goto out;
        }
        file[e] = f;
    }
    // after the data: a shut down end takes no more
    for (e = 0; e < 2; e++)
        if (p->end[0].present && p->end[1].present && p->end[e].shutdown)
            kernel_sock_shutdown(sock[e], p->end[e].shutdown - 1);     // RCV_SHUTDOWN 1 -> SHUT_RD 0, and so on
    for (e = 0; e < 2; e++)
        if (file[e])
            mattx_sk_install(files, v, pi, e, file[e]);
out:
    for (e = 0; e < 2; e++) {
        if (file[e])
            fput(file[e]);
        else if (sock[e])
            sock_release(sock[e]);              // the closed end of the application: released at once
    }
    return err;
}

// Home side, after the fd numbers are restored and before the epoll instances are built.
void mattx_sk_restore(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len, bool fds_ok)
{
    struct files_struct *files = NULL;
    const struct cred *cred, *old_cred;
    struct net *net = NULL;
    struct mattx_sk_view v;
    const u8 *data;
    u32 k, top = 0;

    if (!mattx_sk_find(req, req_len, &v) || !v.hdr.npairs)
        return;

    task_lock(deputy);
    files = deputy->files;
    if (files)
        atomic_inc(&files->count);
    if (deputy->nsproxy)
        net = get_net(deputy->nsproxy->net_ns);
    task_unlock(deputy);

    if (!files || !net || !fds_ok || !real_put_files_struct) {
        printk(KERN_WARNING "MattX:[RECALL] %u socketpair(s) created on the target are NOT rebuilt: they are lost\n", v.hdr.npairs);
        goto out;
    }
    for (k = 0; k < v.hdr.count; k++)
        if (v.ents[k].fd < MATTX_MFS_FD_BASE)
            top = max_t(u32, top, v.ents[k].fd);
    if (mattx_files_grow(files, top))
        printk(KERN_WARNING "MattX:[RECALL] the Deputy's fd table could not be grown to fd %u\n", top);

    cred = get_task_cred(deputy);
    old_cred = override_creds(cred);
    data = v.data;
    for (k = 0; k < v.hdr.npairs; k++) {
        int err = mattx_sk_build(files, net, &v, k, data);

        if (err)
            printk(KERN_WARNING "MattX:[RECALL] socketpair %u cannot be created (%d): it is lost\n", k, err);
        data += (size_t)v.pairs[k].end[0].data_len + v.pairs[k].end[1].data_len;
    }
    revert_creds(old_cred);
    put_cred(cred);
out:
    if (net)
        put_net(net);
    if (files && real_put_files_struct)
        real_put_files_struct(files);
}

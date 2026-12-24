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
 * EVENTFD MOVE (0089, step 5b): an eventfd the application creates on the target is NATIVE there (wakeups between its
 * threads never cross the network). At the recall its state travels home and the home node creates it anew at the same
 * fd numbers: counter, semaphore mode, O_NONBLOCK, close-on-exec, duplicates.
 *
 * Not carried, with a warning: an eventfd shared with another process (two copies would no longer wake each other) and
 * a counter above 32 bits (eventfd2() takes no more, and a module cannot write() to an eventfd).
 */

#include "mattx.h"
#include <linux/eventfd.h>
#include <linux/seq_file.h>

static bool mattx_is_eventfd(struct file *f)
{
    return f->f_op != &mattx_fops && f->f_op->show_fdinfo &&
           !strcmp(f->f_path.dentry->d_name.name, "[eventfd]");
}

// Counter and mode from the fdinfo text. False: not readable.
static bool mattx_efd_state(struct file *f, u64 *value, int *semaphore)
{
    char buf[192];
    struct seq_file m;
    const char *p;

    memset(&m, 0, sizeof(m));
    m.buf = buf;
    m.size = sizeof(buf) - 1;
    f->f_op->show_fdinfo(&m, f);
    if (seq_has_overflowed(&m))
        return false;
    buf[m.count] = '\0';
    p = strstr(buf, "eventfd-count:");
    if (!p || sscanf(p, "eventfd-count: %llx", value) != 1)
        return false;
    p = strstr(buf, "eventfd-semaphore:");
    return p && sscanf(p, "eventfd-semaphore: %d", semaphore) == 1;
}

// Surrogate side of a recall, @task frozen. Always writes a header; returns the bytes used (<= MATTX_EFD_EXT_MAX).
size_t mattx_efd_pack_place(struct task_struct *task, void *dst)
{
    struct mattx_efd_ext_hdr hdr = { .magic = MATTX_EFD_EXT_MAGIC, .count = 0 };
    struct files_struct *files = task->files;
    u8 *out = (u8 *)dst + sizeof(hdr);
    struct file **held;                 // one reference per fd number
    u32 *fds, i, k, n = 0;
    u8 *cx, *done;

    held = kvcalloc(MATTX_EFD_MAX, sizeof(*held), GFP_KERNEL);
    fds = kvcalloc(MATTX_EFD_MAX, sizeof(*fds), GFP_KERNEL);
    cx = kvzalloc(MATTX_EFD_MAX, GFP_KERNEL);
    done = kvzalloc(MATTX_EFD_MAX, GFP_KERNEL);
    if (!files || !held || !fds || !cx || !done)
        goto out;

    spin_lock(&files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(files);

        for (i = 0; i < fdt->max_fds && i < MATTX_MFS_FD_BASE; i++) {
            struct file *f = rcu_dereference_raw(fdt->fd[i]);

            if (!f || !mattx_is_eventfd(f))
                continue;
            if (n == MATTX_EFD_MAX) {
                printk(KERN_WARNING "MattX:[RETURN] more than %d eventfd numbers: the rest is lost\n", MATTX_EFD_MAX);
                break;
            }
            held[n] = get_file(f);
            fds[n] = i;
            cx[n] = test_bit(i, fdt->close_on_exec) ? 1 : 0;
            n++;
        }
    }
    spin_unlock(&files->file_lock);

    for (i = 0; i < n; i++) {
        u32 nfds = 0, group = hdr.count;
        u64 value = 0;
        int semaphore = 0;

        if (done[i])
            continue;
        for (k = i; k < n; k++)
            if (held[k] == held[i]) {
                done[k] = 1;
                nfds++;
            }
        // a private one is referenced by its numbers here and by our one reference per number
        if (file_count(held[i]) > 2 * nfds) {
            printk(KERN_WARNING "MattX:[RETURN] eventfd at fd %u is shared with another process here: it cannot go home\n", fds[i]);
            continue;
        }
        if (!mattx_efd_state(held[i], &value, &semaphore) || value > U32_MAX) {
            printk(KERN_WARNING "MattX:[RETURN] eventfd at fd %u (counter %llu) cannot go home\n", fds[i], value);
            continue;
        }
        for (k = i; k < n; k++) {
            struct mattx_efd_ent e;

            if (held[k] != held[i])
                continue;
            e.fd = fds[k];
            e.group = group;
            e.value = value;
            e.flags = (semaphore ? MATTX_EFD_F_SEMAPHORE : 0) | (cx[k] ? MATTX_EFD_F_CLOEXEC : 0) |
                      ((held[i]->f_flags & O_NONBLOCK) ? MATTX_EFD_F_NONBLOCK : 0);
            memcpy(out + (size_t)hdr.count * sizeof(e), &e, sizeof(e));
            hdr.count++;
            mattx_dbg("[RETURN] 0089: eventfd at fd %u goes home (counter %u, flags 0x%x)\n", e.fd, e.value, e.flags);
        }
    }
    for (i = 0; i < n; i++)
        fput(held[i]);
out:
    kvfree(held);
    kvfree(fds);
    kvfree(cx);
    kvfree(done);
    memcpy(dst, &hdr, sizeof(hdr));
    return sizeof(hdr) + (size_t)hdr.count * sizeof(struct mattx_efd_ent);
}

// Is @fd among the entries of the extension at @efd_ext (as written by mattx_efd_pack_place())?
bool mattx_efd_listed(const void *efd_ext, u32 fd)
{
    struct mattx_efd_ext_hdr hdr;
    struct mattx_efd_ent e;
    u32 k;

    memcpy(&hdr, efd_ext, sizeof(hdr));
    for (k = 0; k < hdr.count; k++) {
        memcpy(&e, (const u8 *)efd_ext + sizeof(hdr) + (size_t)k * sizeof(e), sizeof(e));
        if (e.fd == fd)
            return true;
    }
    return false;
}

// The eventfd extension of a return blueprint: it follows the fd extension. NULL: none, or the message is damaged.
static const u8 *mattx_efd_find(const struct mattx_migration_req *req, size_t req_len, struct mattx_efd_ext_hdr *hdr)
{
    const u8 *end = (const u8 *)req + req_len, *p = mattx_ext_after_sig(req, req_len);
    struct mattx_fd_ext_hdr fh;

    if (!p || (size_t)(end - p) < sizeof(fh))
        return NULL;
    memcpy(&fh, p, sizeof(fh));
    p += sizeof(fh);
    if (fh.magic != MATTX_FD_EXT_MAGIC || fh.count > MAX_CARRY_FDS ||
        (size_t)(end - p) < (size_t)fh.count * sizeof(struct mattx_fd_ext_ent))
        return NULL;
    p += (size_t)fh.count * sizeof(struct mattx_fd_ext_ent);
    if ((size_t)(end - p) < sizeof(*hdr))
        return NULL;
    memcpy(hdr, p, sizeof(*hdr));
    p += sizeof(*hdr);
    if (hdr->magic != MATTX_EFD_EXT_MAGIC || hdr->count > MATTX_EFD_MAX ||
        (size_t)(end - p) < (size_t)hdr->count * sizeof(struct mattx_efd_ent))
        return NULL;
    return p;
}

const u8 *mattx_ext_after_efd(const struct mattx_migration_req *req, size_t req_len)
{
    struct mattx_efd_ext_hdr hdr;
    const u8 *p = mattx_efd_find(req, req_len, &hdr);

    return p ? p + (size_t)hdr.count * sizeof(struct mattx_efd_ent) : NULL;
}

// Creates the eventfd of the entries with group @g and puts it at their numbers. current->files is the Deputy's table.
static int mattx_efd_build(const u8 *body, u32 count, u32 g)
{
    struct files_struct *files = current->files;
    struct mattx_efd_ent e;
    struct pt_regs regs;
    struct file *efd;
    long tmp;
    u32 k;

    memcpy(&e, body + (size_t)g * sizeof(e), sizeof(e));
    memset(&regs, 0, sizeof(regs));
    regs.di = e.value;
    regs.si = ((e.flags & MATTX_EFD_F_SEMAPHORE) ? EFD_SEMAPHORE : 0) | ((e.flags & MATTX_EFD_F_NONBLOCK) ? EFD_NONBLOCK : 0);
    tmp = real_sys_eventfd2(&regs);
    if (tmp < 0)
        return tmp;
    efd = fget(tmp);
    close_fd(tmp);
    if (!efd)
        return -EBADF;

    for (k = g; k < count; k++) {
        struct file *old = NULL;
        struct fdtable *fdt;
        bool fits;

        memcpy(&e, body + (size_t)k * sizeof(e), sizeof(e));
        if (e.group != g)
            continue;
        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        fits = e.fd < fdt->max_fds;
        if (fits) {
            old = rcu_dereference_raw(fdt->fd[e.fd]);
            rcu_assign_pointer(fdt->fd[e.fd], get_file(efd));
            mattx_files_set_slot_locked(files, e.fd, e.flags & MATTX_EFD_F_CLOEXEC);
        }
        spin_unlock(&files->file_lock);
        if (old)
            filp_close(old, files);             // a file the application does not know
        if (!fits)
            printk(KERN_WARNING "MattX:[RECALL] eventfd: fd %u does not fit the Deputy's table: it is lost\n", e.fd);
        else
            mattx_dbg("[RECALL] 0089: eventfd at fd %u is here\n", e.fd);
    }
    fput(efd);
    return 0;
}

// Home side, after the fd numbers are restored and before the epoll instances are built.
void mattx_efd_restore(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len, bool fds_ok)
{
    struct files_struct *files, *saved;
    struct mattx_efd_ext_hdr hdr;
    struct mattx_efd_ent e;
    const u8 *body = mattx_efd_find(req, req_len, &hdr);
    u32 k, top = 0;

    if (!body || !hdr.count)
        return;

    task_lock(deputy);
    files = deputy->files;
    if (files)
        atomic_inc(&files->count);
    task_unlock(deputy);

    if (!files || !fds_ok || !real_sys_eventfd2 || !real_put_files_struct) {
        printk(KERN_WARNING "MattX:[RECALL] %u eventfd number(s) created on the target are NOT rebuilt: they are lost\n", hdr.count);
        goto out;
    }
    for (k = 0; k < hdr.count; k++) {
        memcpy(&e, body + (size_t)k * sizeof(e), sizeof(e));
        if (e.fd < MATTX_MFS_FD_BASE)
            top = max(top, e.fd);
    }
    if (mattx_files_grow(files, top))
        printk(KERN_WARNING "MattX:[RECALL] the Deputy's fd table could not be grown to fd %u\n", top);

    // Identity theft: the eventfds are created in the Deputy's table
    task_lock(current);
    saved = current->files;
    current->files = files;
    task_unlock(current);

    for (k = 0; k < hdr.count; k++) {
        int err;

        memcpy(&e, body + (size_t)k * sizeof(e), sizeof(e));
        if (e.group != k)
            continue;
        err = mattx_efd_build(body, hdr.count, k);
        if (err)
            printk(KERN_WARNING "MattX:[RECALL] eventfd at fd %u cannot be created (%d): it is lost\n", e.fd, err);
    }

    task_lock(current);
    current->files = saved;
    task_unlock(current);
out:
    if (files && real_put_files_struct)
        real_put_files_struct(files);
}

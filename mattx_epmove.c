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
 * EPOLL MOVE (0082, step 4a of the truthful ghost poll): an epoll instance created BEFORE a migration moves to the
 * target and becomes a NATIVE instance there, with the same fd number and the same interest list. It watches the
 * Ghost files, whose ->poll tells the truth (mattx_gpoll.c), so epoll_wait, epoll_pwait, epoll_ctl and local fds
 * all work without a hook.
 *
 * Home side: read the interest list of the frozen Deputy and send it behind the blueprint (the stub never sees it).
 * Target side: the import kworker borrows the fd table of the stub and calls the real epoll functions.
 *
 * An instance moves only if nobody else can depend on the original: one fd, not shared with another process, not
 * watched by another epoll, every item still the file at its number, no epoll or signalfd target. Everything else,
 * and every failure on the target, stays a Ghost fd of the instance at home, as before.
 */

#include "mattx.h"
#include <linux/eventpoll.h>
#include <linux/seq_file.h>

#define MATTX_EP_SHOW_BUF (256 * 1024)

static bool mattx_is_eventpoll(struct file *f)
{
    return f->f_op != &mattx_fops && f->f_op->show_fdinfo &&
           !strcmp(f->f_path.dentry->d_name.name, "[eventpoll]");
}

// May @tf (the file at @tfd) be watched by an instance that moves? NULL: yes, else the reason why not.
static const char *mattx_ep_target_check(struct file *ep, struct files_struct *files, u32 tfd, unsigned long toff)
{
    const char *why = NULL;
    struct file *tf = NULL;
    struct fdtable *fdt;

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    if (tfd < fdt->max_fds && tfd < MAX_CARRY_FDS)
        tf = rcu_dereference_raw(fdt->fd[tfd]);
    if (!tf)
        why = "a watched fd number is closed";
    else if (mattx_is_eventpoll(tf))
        why = "it watches another epoll instance";
    else if (!strcmp(tf->f_path.dentry->d_name.name, "[signalfd]"))
        why = "it watches a signalfd";
    spin_unlock(&files->file_lock);
    if (why)
        return why;

    // the tasks are frozen, so the table does not change: only the pointers are compared
    if (real_get_epoll_tfile(ep, tfd, toff) != tf)
        return "a watched fd number holds another file than the one registered";
    return NULL;
}

// Append instance @fd to @dst + *used. False: it stays at home.
static bool mattx_ep_pack_one(struct file *ep, struct files_struct *files, u32 fd, bool cloexec, char *buf,
                              u8 *dst, size_t *used, u32 *total_items, const char *tag)
{
    struct mattx_ep_inst inst = { .fd = fd, .cloexec = cloexec, .nitems = 0 };
    size_t ipos = *used + sizeof(inst);
    struct seq_file m;
    const char *why = NULL;
    char *p, *line;

    memset(&m, 0, sizeof(m));
    m.buf = buf;
    m.size = MATTX_EP_SHOW_BUF - 1;
    ep->f_op->show_fdinfo(&m, ep);
    if (seq_has_overflowed(&m)) {
        why = "too many items";
        goto out;
    }
    buf[m.count] = '\0';

    p = buf;
    while ((line = strsep(&p, "\n")) != NULL) {
        struct mattx_ep_item it, prev;
        unsigned long long data;
        unsigned int events;
        unsigned long toff = 0;
        int tfd;
        u32 k;

        if (!*line)
            continue;
        if (sscanf(line, "tfd: %d events: %x data: %llx", &tfd, &events, &data) != 3 || tfd < 0) {
            why = "its fdinfo cannot be read";
            break;
        }
        if (*total_items + inst.nitems >= MATTX_EP_MAX_ITEMS) {
            why = "too many items";
            break;
        }
        for (k = 0; k < inst.nitems; k++) {
            memcpy(&prev, dst + *used + sizeof(inst) + (size_t)k * sizeof(prev), sizeof(prev));
            if (prev.tfd == (u32)tfd)
                toff++;
        }
        why = mattx_ep_target_check(ep, files, tfd, toff);
        if (why)
            break;
        it.tfd = tfd;
        it.events = events;
        it.data = data;
        memcpy(dst + ipos, &it, sizeof(it));
        ipos += sizeof(it);
        inst.nitems++;
    }
out:
    if (why) {
        mattx_dbg("[%s] 0082: epoll fd %u stays at home: %s\n", tag, fd, why);
        return false;
    }
    memcpy(dst + *used, &inst, sizeof(inst));
    *used = ipos;
    *total_items += inst.nitems;
    mattx_dbg("[%s] 0082: epoll fd %u moves to the target with %u item(s)\n", tag, fd, inst.nitems);
    return true;
}

// Home side. @task and its gang are frozen. Always writes a header; returns the bytes used (<= MATTX_EP_EXT_MAX).
size_t mattx_ep_pack_place(struct task_struct *task, void *dst, const char *tag)
{
    struct mattx_ep_ext_hdr hdr = { .magic = MATTX_EP_EXT_MAGIC, .count = 0 };
    struct files_struct *files = task->files;
    size_t used = sizeof(hdr);
    u32 total_items = 0, i = 0;
    char *buf = NULL;

    if (!files || !real_get_epoll_tfile || !real_do_epoll_ctl)
        goto out;
    // a table shared with another process (CLONE_FILES without CLONE_THREAD): nothing in it is private
    if (atomic_read(&files->count) > get_nr_threads(task)) {
        mattx_dbg("[%s] 0082: the fd table is shared, epoll instances stay at home\n", tag);
        goto out;
    }
    buf = kvmalloc(MATTX_EP_SHOW_BUF, GFP_KERNEL);
    if (!buf)
        goto out;

    for (;;) {
        struct file *ep = NULL;
        bool cloexec = false;
        struct fdtable *fdt;

        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        for (; i < fdt->max_fds && i < MAX_CARRY_FDS; i++) {
            struct file *f = rcu_dereference_raw(fdt->fd[i]);

            if (!f || !mattx_is_eventpoll(f))
                continue;
            // a second reference: a dup() or a forked child. f_ep: some epoll watches this one
            if (file_count(f) != 1 || READ_ONCE(f->f_ep)) {
                mattx_dbg("[%s] 0082: epoll fd %u stays at home: shared or watched by another epoll\n", tag, i);
                continue;
            }
            ep = get_file(f);
            cloexec = test_bit(i, fdt->close_on_exec);
            break;
        }
        spin_unlock(&files->file_lock);
        if (!ep)
            break;
        if (hdr.count < MATTX_EP_MAX_INST &&
            mattx_ep_pack_one(ep, files, i, cloexec, buf, dst, &used, &total_items, tag))
            hdr.count++;
        fput(ep);
        i++;
    }
    kvfree(buf);
out:
    memcpy(dst, &hdr, sizeof(hdr));
    return used;
}

// Put @file into slot @fd, which is in use; returns what was there
static struct file *mattx_ep_swap(struct files_struct *files, u32 fd, struct file *file)
{
    struct fdtable *fdt;
    struct file *old;

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    old = rcu_dereference_raw(fdt->fd[fd]);
    rcu_assign_pointer(fdt->fd[fd], file);
    spin_unlock(&files->file_lock);
    return old;
}

// Replace the Ghost at inst->fd by a native instance with the same items. current->files is the stub's table.
static int mattx_ep_restore_one(const struct mattx_ep_inst *inst, const u8 *items)
{
    struct files_struct *files = current->files;
    struct mattx_fake_fd_info *info;
    struct file *ghost = NULL, *ep;
    struct fdtable *fdt;
    struct pt_regs regs;
    long tmp;
    u32 k;
    int err;

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    if (inst->fd < fdt->max_fds)
        ghost = rcu_dereference_raw(fdt->fd[inst->fd]);
    spin_unlock(&files->file_lock);
    if (!ghost || ghost->f_op != &mattx_fops)
        return -EBADF;

    memset(&regs, 0, sizeof(regs));
    tmp = real_sys_epoll_create1(&regs);       // lands on a free number, never on the Ghost's
    if (tmp < 0)
        return tmp;
    ep = fget(tmp);
    close_fd(tmp);
    if (!ep)
        return -EBADF;

    mattx_ep_swap(files, inst->fd, ep);        // our reference moves into the slot
    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    if (inst->cloexec)
        __set_bit(inst->fd, fdt->close_on_exec);
    else
        __clear_bit(inst->fd, fdt->close_on_exec);
    spin_unlock(&files->file_lock);

    for (k = 0; k < inst->nitems; k++) {
        struct mattx_ep_item it;
        struct epoll_event ev;

        memcpy(&it, items + (size_t)k * sizeof(it), sizeof(it));
        ev.events = (__force __poll_t)it.events;
        ev.data = it.data;
        err = real_do_epoll_ctl(inst->fd, EPOLL_CTL_ADD, it.tfd, &ev, false);
        if (err) {
            mattx_dbg("[IMPORT] 0082: epoll fd %u: ADD of fd %u failed (%d)\n", inst->fd, it.tfd, err);
            mattx_ep_swap(files, inst->fd, ghost);
            fput(ep);
            return err;
        }
    }

    // The original at home stays as it is: the Ghost goes WITHOUT sending a CLOSE
    info = ghost->private_data;
    ghost->private_data = NULL;
    kfree(info);
    fput(ghost);
    return 0;
}

// Target side, after the Ghost fds are injected into the (stopped) stub.
void mattx_ep_restore(struct task_struct *stub, const struct mattx_migration_req *req, size_t req_len)
{
    const u8 *base = (const u8 *)req, *end = base + req_len, *p;
    struct files_struct *files, *saved;
    struct mattx_ep_ext_hdr hdr;
    u32 i;

    p = mattx_ext_after_sig(req, req_len);
    if (!p || (size_t)(end - p) < sizeof(hdr))
        return;
    memcpy(&hdr, p, sizeof(hdr));
    p += sizeof(hdr);
    if (hdr.magic != MATTX_EP_EXT_MAGIC || !hdr.count || hdr.count > MATTX_EP_MAX_INST)
        return;
    if (!real_sys_epoll_create1 || !real_do_epoll_ctl || !real_put_files_struct) {
        printk(KERN_WARNING "MattX:[IMPORT] epoll functions not resolved: %u instance(s) stay at home\n", hdr.count);
        return;
    }

    task_lock(stub);
    files = stub->files;
    if (files)
        atomic_inc(&files->count);
    task_unlock(stub);
    if (!files)
        return;

    // Identity theft: fds are created and looked up in the stub's table
    task_lock(current);
    saved = current->files;
    current->files = files;
    task_unlock(current);

    for (i = 0; i < hdr.count; i++) {
        struct mattx_ep_inst inst;
        size_t len;
        int err;

        if ((size_t)(end - p) < sizeof(inst))
            break;
        memcpy(&inst, p, sizeof(inst));
        p += sizeof(inst);
        len = (size_t)inst.nitems * sizeof(struct mattx_ep_item);
        if (inst.nitems > MATTX_EP_MAX_ITEMS || (size_t)(end - p) < len)
            break;
        err = mattx_ep_restore_one(&inst, p);
        if (err)
            printk(KERN_WARNING "MattX:[IMPORT] epoll fd %u could not be rebuilt (%d): it stays at home\n", inst.fd, err);
        else
            mattx_dbg("[IMPORT] 0082: epoll fd %u is native here, %u item(s)\n", inst.fd, inst.nitems);
        p += len;
    }

    task_lock(current);
    current->files = saved;
    task_unlock(current);
    real_put_files_struct(files);
}

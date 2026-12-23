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
 *
 * RECALL (0084, step 4b): the target remembers each instance it built and the fd it came from. At the recall the
 * current interest list travels home behind the return blueprint and the home node builds a FRESH instance from it
 * (a moved instance has no other user at home, so nothing points at the old one). Closed there: closed here. Items
 * of files that exist only on the target are dropped. If anything fails, the original stays as it was.
 *
 * BORN HERE (0085, step 5a): an instance the application created on the target goes home the same way. There is no
 * original, so it is only built and put at its fd numbers. If that fails, the instance is lost.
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

// The interest list of @ep as text in @buf (MATTX_EP_SHOW_BUF bytes). False: it does not fit.
static bool mattx_ep_show(struct file *ep, char *buf)
{
    struct seq_file m;

    memset(&m, 0, sizeof(m));
    m.buf = buf;
    m.size = MATTX_EP_SHOW_BUF - 1;
    ep->f_op->show_fdinfo(&m, ep);
    if (seq_has_overflowed(&m))
        return false;
    buf[m.count] = '\0';
    return true;
}

// The next item of the text at *p: 1 found, 0 no more, -1 unreadable
static int mattx_ep_next(char **p, struct mattx_ep_item *it)
{
    unsigned long long data;
    unsigned int events;
    char *line;
    int tfd;

    while ((line = strsep(p, "\n")) != NULL) {
        if (!*line)
            continue;
        if (sscanf(line, "tfd: %d events: %x data: %llx", &tfd, &events, &data) != 3 || tfd < 0)
            return -1;
        it->tfd = tfd;
        it->events = events;
        it->data = data;
        return 1;
    }
    return 0;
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
    const char *why = NULL;
    struct mattx_ep_item it, prev;
    char *p = buf;
    int got;

    if (!mattx_ep_show(ep, buf)) {
        why = "too many items";
        goto out;
    }
    while ((got = mattx_ep_next(&p, &it)) > 0) {
        unsigned long toff = 0;
        u32 k;

        if (*total_items + inst.nitems >= MATTX_EP_MAX_ITEMS) {
            why = "too many items";
            break;
        }
        for (k = 0; k < inst.nitems; k++) {
            memcpy(&prev, dst + *used + sizeof(inst) + (size_t)k * sizeof(prev), sizeof(prev));
            if (prev.tfd == it.tfd)
                toff++;
        }
        why = mattx_ep_target_check(ep, files, it.tfd, toff);
        if (why)
            break;
        memcpy(dst + ipos, &it, sizeof(it));
        ipos += sizeof(it);
        inst.nitems++;
    }
    if (got < 0)
        why = "its fdinfo cannot be read";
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

// 0084: the instances built here, to be written back at the recall
struct mattx_ep_moved {
    struct list_head node;
    u32 orig_pid;
    int home_node;
    u32 origin;             // the fd of the original at home
    struct file *file;      // held, so that it cannot be confused with a later file
};
static LIST_HEAD(mattx_ep_moved_list);
static DEFINE_SPINLOCK(mattx_ep_moved_lock);

static void mattx_ep_remember(u32 orig_pid, int home_node, u32 origin, struct file *file)
{
    struct mattx_ep_moved *m = kmalloc(sizeof(*m), GFP_KERNEL);

    if (!m) {
        printk(KERN_WARNING "MattX:[IMPORT] no memory: changes to epoll fd %u will not be written back\n", origin);
        return;
    }
    m->orig_pid = orig_pid;
    m->home_node = home_node;
    m->origin = origin;
    m->file = get_file(file);
    spin_lock(&mattx_ep_moved_lock);
    list_add_tail(&m->node, &mattx_ep_moved_list);
    spin_unlock(&mattx_ep_moved_lock);
}

// The guest is gone (@orig_pid 0: all of them). Atomic context is fine: fput() defers.
void mattx_ep_forget(u32 orig_pid, int home_node)
{
    struct mattx_ep_moved *m, *tmp;

    spin_lock(&mattx_ep_moved_lock);
    list_for_each_entry_safe(m, tmp, &mattx_ep_moved_list, node) {
        if (orig_pid && (m->orig_pid != orig_pid || m->home_node != home_node))
            continue;
        list_del(&m->node);
        fput(m->file);
        kfree(m);
    }
    spin_unlock(&mattx_ep_moved_lock);
}

// Replace the Ghost at inst->fd by a native instance with the same items. current->files is the stub's table.
static int mattx_ep_restore_one(const struct mattx_ep_inst *inst, const u8 *items, u32 orig_pid, int home_node)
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

    mattx_ep_remember(orig_pid, home_node, inst->fd, ep);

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
    mattx_ep_forget(req->orig_pid, req->home_node);    // leftovers of an earlier stay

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
        err = mattx_ep_restore_one(&inst, p, req->orig_pid, req->home_node);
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

/* ------------------------------------------------ RECALL (0084) ------------------------------------------------ */

// One instance of the frozen Surrogate (remembered, or born here), appended to @dst + *used
static void mattx_epr_pack_one(struct files_struct *files, struct file *ep, u32 origin, u32 orig_pid, char *buf,
                               u32 *seen, u8 *dst, size_t *used, u32 *total_items, u32 *count)
{
    struct mattx_epr_inst inst = { .origin = origin };
    struct mattx_epr_fd fds[MATTX_EPR_MAX_FDS];
    struct mattx_ep_item it;
    size_t pos;
    struct fdtable *fdt;
    u32 i, nseen = 0, dropped = 0, label = origin;
    bool too_many = false, born = origin == MATTX_EPR_BORN;
    char *p = buf;
    int got;

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    for (i = 0; i < fdt->max_fds && i < MAX_CARRY_FDS; i++) {
        if (rcu_dereference_raw(fdt->fd[i]) != ep)
            continue;
        if (inst.nfds == MATTX_EPR_MAX_FDS) {
            too_many = true;
            break;
        }
        fds[inst.nfds].fd = i;
        fds[inst.nfds].cloexec = test_bit(i, fdt->close_on_exec) ? 1 : 0;
        inst.nfds++;
    }
    spin_unlock(&files->file_lock);
    if (born) {
        if (!inst.nfds)
            return;
        label = fds[0].fd;
    }
    if (too_many)
        goto keep;
    // our references (the caller's, and the record's if there is one) come on top of the fds
    if (inst.nfds && file_count(ep) > inst.nfds + (born ? 1 : 2))
        printk(KERN_WARNING "MattX:[RETURN] epoll fd %u is shared with another process here (forked after the migration?): only this process's view goes home\n", label);

    pos = *used + sizeof(inst) + (size_t)inst.nfds * sizeof(fds[0]);
    if (inst.nfds) {
        if (!mattx_ep_show(ep, buf))
            goto keep;
        while ((got = mattx_ep_next(&p, &it)) > 0) {
            struct file *raw, *tf = NULL;
            bool at_home = false;
            unsigned long toff = 0;
            u32 k;

            if (nseen == MATTX_EP_MAX_ITEMS || *total_items + inst.nitems >= MATTX_EP_MAX_ITEMS)
                goto keep;
            for (k = 0; k < nseen; k++)
                if (seen[k] == it.tfd)
                    toff++;
            seen[nseen++] = it.tfd;
            raw = real_get_epoll_tfile(ep, it.tfd, toff);

            spin_lock(&files->file_lock);
            fdt = files_fdtable(files);
            if (it.tfd < fdt->max_fds && it.tfd < MAX_CARRY_FDS)
                tf = rcu_dereference_raw(fdt->fd[it.tfd]);
            if (tf && tf == raw && tf->f_op == &mattx_fops) {
                struct mattx_fake_fd_info *fi = tf->private_data;

                at_home = fi && fi->orig_pid == orig_pid && fi->remote_fd < MATTX_MFS_FD_BASE;
            }
            spin_unlock(&files->file_lock);

            if (!at_home) {
                mattx_dbg("[RETURN] 0084: epoll fd %u: item fd %u is dropped (a file of this node, or its number was reused)\n",
                          label, it.tfd);
                dropped++;
                continue;
            }
            memcpy(dst + pos, &it, sizeof(it));
            pos += sizeof(it);
            inst.nitems++;
        }
        if (got < 0)
            goto keep;
    }
    memcpy(dst + *used, &inst, sizeof(inst));
    memcpy(dst + *used + sizeof(inst), fds, (size_t)inst.nfds * sizeof(fds[0]));
    *used = pos;
    *total_items += inst.nitems;
    (*count)++;
    mattx_dbg("[RETURN] 0084: epoll fd %u goes home: %u fd(s), %u item(s), %u dropped%s\n", label, inst.nfds, inst.nitems, dropped,
              born ? " (0085: born here)" : "");
    return;
keep:
    if (born)
        printk(KERN_WARNING "MattX:[RETURN] epoll fd %u was created here and cannot be sent home: it is lost\n", label);
    else
        printk(KERN_WARNING "MattX:[RETURN] epoll fd %u cannot be written back: home keeps it as it was at the migration\n", origin);
}

// 0085: the next instance in @files at or after *fd that is not one of @known and was not met at a lower fd. Held.
static struct file *mattx_epr_next_born(struct files_struct *files, u32 *fd, struct file **known, u32 nknown)
{
    struct file *ep = NULL;
    struct fdtable *fdt;
    u32 i, k;

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    for (i = *fd; i < fdt->max_fds && i < MAX_CARRY_FDS; i++) {
        struct file *f = rcu_dereference_raw(fdt->fd[i]);

        if (!f || !mattx_is_eventpoll(f))
            continue;
        for (k = 0; k < nknown && known[k] != f; k++)
            ;
        if (k < nknown)
            continue;
        for (k = 0; k < i && rcu_dereference_raw(fdt->fd[k]) != f; k++)
            ;
        if (k < i)                              // a dup: it went with the lower number
            continue;
        ep = get_file(f);
        break;
    }
    spin_unlock(&files->file_lock);
    *fd = i + 1;
    return ep;
}

// Surrogate side of a recall, @task frozen. Always writes a header; returns the bytes used (<= MATTX_EPR_EXT_MAX).
size_t mattx_epr_pack_place(struct task_struct *task, u32 orig_pid, int home_node, void *dst)
{
    struct mattx_ep_ext_hdr hdr = { .magic = MATTX_EPR_EXT_MAGIC, .count = 0 };
    struct file *eps[MATTX_EP_MAX_INST];
    u32 origin[MATTX_EP_MAX_INST];
    struct mattx_ep_moved *m;
    size_t used = sizeof(hdr);
    u32 n = 0, i, total_items = 0, *seen = NULL;
    char *buf = NULL;

    spin_lock(&mattx_ep_moved_lock);
    list_for_each_entry(m, &mattx_ep_moved_list, node) {
        if (m->orig_pid != orig_pid || m->home_node != home_node || n == MATTX_EP_MAX_INST)
            continue;
        eps[n] = get_file(m->file);
        origin[n++] = m->origin;
    }
    spin_unlock(&mattx_ep_moved_lock);

    if (task->files && real_get_epoll_tfile) {
        buf = kvmalloc(MATTX_EP_SHOW_BUF, GFP_KERNEL);
        seen = kvmalloc_array(MATTX_EP_MAX_ITEMS, sizeof(*seen), GFP_KERNEL);
    }
    for (i = 0; i < n; i++) {
        if (buf && seen)
            mattx_epr_pack_one(task->files, eps[i], origin[i], orig_pid, buf, seen, dst, &used, &total_items, &hdr.count);
    }
    // 0085: what is left in the table was created here (@eps stays held until this is done)
    if (buf && seen) {
        u32 fd = 0;
        struct file *ep;

        while ((ep = mattx_epr_next_born(task->files, &fd, eps, n)) != NULL) {
            if (hdr.count < MATTX_EP_MAX_INST)
                mattx_epr_pack_one(task->files, ep, MATTX_EPR_BORN, orig_pid, buf, seen, dst, &used, &total_items, &hdr.count);
            else
                printk(KERN_WARNING "MattX:[RETURN] more than %d epoll instances: the one at fd %u is lost\n", MATTX_EP_MAX_INST, fd - 1);
            fput(ep);
        }
    }
    for (i = 0; i < n; i++)
        fput(eps[i]);
    kvfree(buf);
    kvfree(seen);
    memcpy(dst, &hdr, sizeof(hdr));
    return used;
}

// The extension behind the fd extension of a return blueprint
static const u8 *mattx_epr_find(const struct mattx_migration_req *req, size_t req_len, struct mattx_ep_ext_hdr *hdr)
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
    if (hdr->magic != MATTX_EPR_EXT_MAGIC || !hdr->count || hdr->count > MATTX_EP_MAX_INST)
        return NULL;
    return p + sizeof(*hdr);
}

// The next instance at *p. False: the message is damaged.
static bool mattx_epr_take(const u8 **p, const u8 *end, struct mattx_epr_inst *inst, const u8 **fds, const u8 **items)
{
    size_t flen, ilen;

    if ((size_t)(end - *p) < sizeof(*inst))
        return false;
    memcpy(inst, *p, sizeof(*inst));
    *p += sizeof(*inst);
    if (inst->nfds > MATTX_EPR_MAX_FDS || inst->nitems > MATTX_EP_MAX_ITEMS)
        return false;
    flen = (size_t)inst->nfds * sizeof(struct mattx_epr_fd);
    ilen = (size_t)inst->nitems * sizeof(struct mattx_ep_item);
    if ((size_t)(end - *p) < flen + ilen)
        return false;
    *fds = *p;
    *items = *p + flen;
    *p += flen + ilen;
    return true;
}

struct mattx_ep_sync {
    struct file *orig[MATTX_EP_MAX_INST];      // the originals in the Deputy, held
};

// Home side, BEFORE the fd numbers are restored: hold the originals where they are now
struct mattx_ep_sync *mattx_ep_sync_prepare(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len)
{
    const u8 *end = (const u8 *)req + req_len, *p, *fds, *items;
    struct files_struct *files = deputy->files;
    struct mattx_ep_ext_hdr hdr;
    struct mattx_ep_sync *s;
    u32 i;

    p = mattx_epr_find(req, req_len, &hdr);
    if (!p || !files)
        return NULL;
    s = kzalloc(sizeof(*s), GFP_KERNEL);
    if (!s)
        return NULL;
    for (i = 0; i < hdr.count; i++) {
        struct mattx_epr_inst inst;
        struct fdtable *fdt;
        struct file *f;

        if (!mattx_epr_take(&p, end, &inst, &fds, &items))
            break;
        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        f = inst.origin < fdt->max_fds ? rcu_dereference_raw(fdt->fd[inst.origin]) : NULL;
        if (f && mattx_is_eventpoll(f))
            s->orig[i] = get_file(f);
        spin_unlock(&files->file_lock);
    }
    return s;
}

// Close the original, if it is still where it was. current->files is the Deputy's table.
static void mattx_ep_drop_original(u32 origin, struct file *orig)
{
    struct files_struct *files = current->files;
    struct file *f = NULL;
    struct fdtable *fdt;

    spin_lock(&files->file_lock);
    fdt = files_fdtable(files);
    if (origin < fdt->max_fds && rcu_dereference_raw(fdt->fd[origin]) == orig) {
        f = orig;
        rcu_assign_pointer(fdt->fd[origin], NULL);
        mattx_files_put_slot_locked(files, origin);
    }
    spin_unlock(&files->file_lock);
    if (f)
        filp_close(f, files);
}

// 0085: the Deputy's table may be smaller than the Surrogate's: dup2() grows it. current->files is the Deputy's table.
static int mattx_ep_grow_table(int fd, u32 top)
{
    struct files_struct *files = current->files;
    struct pt_regs regs;
    u32 max_fds;
    long ret;

    spin_lock(&files->file_lock);
    max_fds = files_fdtable(files)->max_fds;
    spin_unlock(&files->file_lock);
    if (top < max_fds)
        return 0;
    if (top >= MAX_CARRY_FDS || !real_sys_dup2)
        return -EMFILE;
    memset(&regs, 0, sizeof(regs));
    regs.di = fd;
    regs.si = top;                              // beyond the table, so nothing is there
    ret = real_sys_dup2(&regs);
    if (ret < 0)
        return ret;
    close_fd(top);
    return 0;
}

// @orig: the file to replace, NULL for an instance born on the target (0085)
static int mattx_ep_sync_one(const struct mattx_epr_inst *inst, const u8 *fds, const u8 *items, struct file *orig)
{
    struct files_struct *files = current->files;
    struct mattx_epr_fd fd;
    struct fdtable *fdt;
    struct file *ep;
    struct pt_regs regs;
    u32 k, top = 0, label = inst->origin;
    long tmp;
    int ret;

    if (!inst->nfds) {                          // the application closed it
        if (orig)
            mattx_ep_drop_original(inst->origin, orig);
        return 0;
    }
    for (k = 0; k < inst->nfds; k++) {
        memcpy(&fd, fds + (size_t)k * sizeof(fd), sizeof(fd));
        if (!k && !orig)
            label = fd.fd;
        top = max(top, fd.fd);
    }

    memset(&regs, 0, sizeof(regs));
    tmp = real_sys_epoll_create1(&regs);
    if (tmp < 0)
        return tmp;
    ret = mattx_ep_grow_table(tmp, top);
    if (ret) {
        close_fd(tmp);
        return ret;
    }

    for (k = 0; k < inst->nitems; k++) {
        struct mattx_ep_item it;
        struct epoll_event ev;
        struct file *tf = NULL;
        bool usable;
        int err;

        memcpy(&it, items + (size_t)k * sizeof(it), sizeof(it));
        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        if (it.tfd < fdt->max_fds && it.tfd != tmp)
            tf = rcu_dereference_raw(fdt->fd[it.tfd]);
        // a signalfd would be watched on the signals of this kworker
        usable = tf && strcmp(tf->f_path.dentry->d_name.name, "[signalfd]");
        spin_unlock(&files->file_lock);
        ev.events = (__force __poll_t)it.events;
        ev.data = it.data;
        err = usable ? real_do_epoll_ctl(tmp, EPOLL_CTL_ADD, it.tfd, &ev, false) : -EBADF;
        if (err)
            printk(KERN_WARNING "MattX:[RECALL] epoll fd %u: fd %u could not be added (%d), the item is lost\n",
                   label, it.tfd, err);
    }

    ep = fget(tmp);
    close_fd(tmp);
    if (!ep)
        return -EBADF;

    if (orig)
        mattx_ep_drop_original(inst->origin, orig);
    for (k = 0; k < inst->nfds; k++) {
        struct file *old;

        memcpy(&fd, fds + (size_t)k * sizeof(fd), sizeof(fd));
        spin_lock(&files->file_lock);
        fdt = files_fdtable(files);
        old = rcu_dereference_raw(fdt->fd[fd.fd]);
        rcu_assign_pointer(fdt->fd[fd.fd], get_file(ep));
        mattx_files_set_slot_locked(files, fd.fd, fd.cloexec);
        spin_unlock(&files->file_lock);
        if (old)
            filp_close(old, files);             // a file the application does not know
    }
    fput(ep);
    return 0;
}

// Home side, AFTER the fd numbers are restored (@fds_ok) and before the Deputy is woken. Frees @s.
void mattx_ep_sync_apply(struct mattx_ep_sync *s, struct task_struct *deputy, const struct mattx_migration_req *req,
                         size_t req_len, bool fds_ok)
{
    const u8 *end = (const u8 *)req + req_len, *p, *fds, *items;
    struct files_struct *files, *saved;
    struct mattx_ep_ext_hdr hdr;
    u32 i;

    if (!s)
        return;
    p = mattx_epr_find(req, req_len, &hdr);

    task_lock(deputy);
    files = deputy->files;
    if (files)
        atomic_inc(&files->count);
    task_unlock(deputy);

    if (!p || !files || !fds_ok || !real_sys_epoll_create1 || !real_do_epoll_ctl || !real_put_files_struct) {
        printk(KERN_WARNING "MattX:[RECALL] the epoll instances are NOT written back: they are as they were at the migration, those created on the target are lost\n");
    } else {
        task_lock(current);
        saved = current->files;
        current->files = files;
        task_unlock(current);

        for (i = 0; i < hdr.count; i++) {
            struct mattx_epr_inst inst;
            struct mattx_epr_fd first = { 0 };
            bool born;
            int err;

            if (!mattx_epr_take(&p, end, &inst, &fds, &items))
                break;
            born = inst.origin == MATTX_EPR_BORN;
            if (!born && !s->orig[i])
                continue;
            if (born && inst.nfds)
                memcpy(&first, fds, sizeof(first));
            err = mattx_ep_sync_one(&inst, fds, items, s->orig[i]);
            if (err && born)
                printk(KERN_WARNING "MattX:[RECALL] epoll fd %u, created on the target, cannot be built here (%d): it is lost\n", first.fd, err);
            else if (err)
                printk(KERN_WARNING "MattX:[RECALL] epoll fd %u not written back (%d): it is as it was at the migration\n", inst.origin, err);
            else if (born)
                mattx_dbg("[RECALL] 0085: epoll fd %u, created on the target, is here: %u fd(s), %u item(s)\n", first.fd, inst.nfds, inst.nitems);
            else
                mattx_dbg("[RECALL] 0084: epoll fd %u written back: %u fd(s), %u item(s)\n", inst.origin, inst.nfds, inst.nitems);
        }

        task_lock(current);
        current->files = saved;
        task_unlock(current);
    }
    if (files && real_put_files_struct)
        real_put_files_struct(files);
    for (i = 0; i < MATTX_EP_MAX_INST; i++)
        if (s->orig[i])
            fput(s->orig[i]);
    kfree(s);
}

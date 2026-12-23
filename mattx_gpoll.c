// SPDX-License-Identifier: GPL-2.0
/*
 * 0078 (PROTOTYPE): "truthful ghost poll".
 *
 * A proxy FD on the Surrogate used to claim "always ready". With truthful_poll=1 its ->poll reports what the
 * home node's file really says, so the Surrogate's OWN epoll / ppoll can wait for proxy and local FDs together.
 *
 * Surrogate: per polled proxy file a wait queue and a cached mask. POLL_ARM tells home which bits are already
 *            known; an I/O on the proxy takes bits out of the cache again and re-arms.
 * Home:      per armed proxy a watch: a wait queue entry on the Deputy's file (the way fs/aio.c does IOCB_CMD_POLL).
 *            When the file shows a bit that is not known yet, ONE event goes back and the watch is gone.
 *            No thread sleeps and the Deputy is not woken.
 */
#include <linux/hashtable.h>
#include <linux/poll.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/moduleparam.h>
#include "mattx.h"

static bool truthful_poll;      // Surrogate side switch; the home side always serves POLL_ARM
module_param(truthful_poll, bool, 0644);
MODULE_PARM_DESC(truthful_poll, "PROTOTYPE: proxy FDs report real readiness and guests create epoll instances natively");

bool mattx_gpoll_enabled(void)
{
    return READ_ONCE(truthful_poll);
}

/* ---------------------------------------------------------------- Surrogate side */

struct mattx_gpoll {
    struct hlist_node node;         // gpoll_hash, keyed by the proxy file
    struct file *file;              // no reference: ->release removes the entry
    wait_queue_head_t wq;
    struct work_struct arm_work;
    u32 id, seq;
    __poll_t mask;                  // what the home node has reported and no I/O has consumed
    int home_node;
    u32 orig_pid, remote_fd;
};

static DEFINE_HASHTABLE(gpoll_hash, 6);
static DEFINE_SPINLOCK(gpoll_lock);
static u32 gpoll_next_id;

static void mattx_gpoll_arm_fn(struct work_struct *work)
{
    struct mattx_gpoll *gp = container_of(work, struct mattx_gpoll, arm_work);
    struct mattx_poll_arm arm;
    struct mattx_link *link;

    memset(&arm, 0, sizeof(arm));
    spin_lock(&gpoll_lock);
    arm.orig_pid = gp->orig_pid;
    arm.remote_fd = gp->remote_fd;
    arm.watch_id = gp->id;
    arm.seq = gp->seq;
    arm.have = (__force u32)gp->mask;
    spin_unlock(&gpoll_lock);

    link = READ_ONCE(cluster_map[gp->home_node]);
    if (!link || mattx_comm_send(link, MATTX_MSG_POLL_ARM, &arm, sizeof(arm)) < 0)
        mattx_dbg("[GPOLL] ARM for PID %u fd %u was not sent\n", arm.orig_pid, arm.remote_fd);
}

static struct mattx_gpoll *mattx_gpoll_find_locked(struct file *file)
{
    struct mattx_gpoll *gp;

    hash_for_each_possible(gpoll_hash, gp, node, (unsigned long)file)
        if (gp->file == file)
            return gp;
    return NULL;
}

__poll_t mattx_gpoll_poll(struct file *file, struct poll_table_struct *wait)
{
    struct mattx_fake_fd_info *fi = file->private_data;
    struct mattx_gpoll *gp, *fresh;
    __poll_t mask;

    spin_lock(&gpoll_lock);
    gp = mattx_gpoll_find_locked(file);
    spin_unlock(&gpoll_lock);

    if (!gp) {
        fresh = kzalloc(sizeof(*fresh), GFP_ATOMIC);
        if (!fresh)
            return EPOLLERR;
        fresh->file = file;
        fresh->home_node = fi->home_node;
        fresh->orig_pid = fi->orig_pid;
        fresh->remote_fd = fi->remote_fd;
        init_waitqueue_head(&fresh->wq);
        INIT_WORK(&fresh->arm_work, mattx_gpoll_arm_fn);

        spin_lock(&gpoll_lock);
        gp = mattx_gpoll_find_locked(file);         // another thread may have been faster
        if (!gp) {
            gp = fresh;
            fresh = NULL;
            gp->id = ++gpoll_next_id;
            hash_add(gpoll_hash, &gp->node, (unsigned long)file);
            schedule_work(&gp->arm_work);
        }
        spin_unlock(&gpoll_lock);
        kfree(fresh);
    }

    poll_wait(file, &gp->wq, wait);                 // register first, then look: no lost wakeup
    spin_lock(&gpoll_lock);
    mask = gp->mask;
    spin_unlock(&gpoll_lock);
    return mask;
}

// An I/O on the proxy used up @bits: forget them and ask home again (it answers at once if they still hold)
void mattx_gpoll_consume(u32 orig_pid, u32 remote_fd, __poll_t bits)
{
    struct mattx_gpoll *gp;
    int bkt;

    spin_lock(&gpoll_lock);
    hash_for_each(gpoll_hash, bkt, gp, node) {
        if (gp->orig_pid != orig_pid || gp->remote_fd != remote_fd)
            continue;
        gp->mask &= ~bits;
        gp->seq++;                                  // an event still on the wire is stale now
        schedule_work(&gp->arm_work);
    }
    spin_unlock(&gpoll_lock);
}

void mattx_gpoll_release(struct file *file)
{
    struct mattx_poll_disarm dis;
    struct mattx_gpoll *gp;
    struct mattx_link *link;

    spin_lock(&gpoll_lock);
    gp = mattx_gpoll_find_locked(file);
    if (gp)
        hash_del(&gp->node);
    spin_unlock(&gpoll_lock);
    if (!gp)
        return;

    cancel_work_sync(&gp->arm_work);                // no ARM may follow the DISARM
    dis.watch_id = gp->id;
    link = READ_ONCE(cluster_map[gp->home_node]);
    if (link)
        mattx_comm_send(link, MATTX_MSG_POLL_DISARM, &dis, sizeof(dis));
    kfree(gp);
}

static void handle_poll_event(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_poll_event *ev = payload;
    struct mattx_gpoll *gp;
    int bkt;

    if (!ev || hdr->length < sizeof(*ev))
        return;

    spin_lock(&gpoll_lock);
    hash_for_each(gpoll_hash, bkt, gp, node) {
        if (gp->id != ev->watch_id || gp->home_node != hdr->sender_id || gp->seq != ev->seq)
            continue;
        gp->mask |= (__force __poll_t)ev->mask;
        schedule_work(&gp->arm_work);               // keep watching for the bits we do not have yet
        wake_up_poll(&gp->wq, ev->mask);
        break;
    }
    spin_unlock(&gpoll_lock);
}

/* ---------------------------------------------------------------- Home side */

struct mattx_watch {
    struct list_head list;          // watches; only touched on watch_wq
    int node;                       // who asked
    u32 id, seq;
    __poll_t have;
    struct file *file;              // holds a reference
    struct work_struct fire;
    struct wait_queue_entry wait[2];
    struct wait_queue_head *head[2];
    int nheads;
};

struct mattx_watch_pt {
    poll_table pt;
    struct mattx_watch *w;
};

// One ordered queue for ARM, DISARM, firing and teardown: they cannot race with each other
static struct workqueue_struct *watch_wq;
static LIST_HEAD(watches);

static void mattx_watch_drop(struct mattx_watch *w)
{
    int i;

    for (i = 0; i < w->nheads; i++) {
        struct wait_queue_head *head;

        rcu_read_lock();                            // POLLFREE: the queue head may be going away
        head = smp_load_acquire(&w->head[i]);
        if (head) {
            spin_lock_irq(&head->lock);
            list_del_init(&w->wait[i].entry);
            spin_unlock_irq(&head->lock);
        }
        rcu_read_unlock();
    }
    cancel_work(&w->fire);                          // no wakeup can queue it again
    list_del(&w->list);
    fput(w->file);
    kfree(w);
}

static void mattx_watch_send(int node, u32 id, u32 seq, __poll_t mask)
{
    struct mattx_poll_event ev = { .watch_id = id, .seq = seq, .mask = (__force u32)mask };
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_POLL_EVENT, &ev, sizeof(ev));
}

static void mattx_watch_check(struct mattx_watch *w, __poll_t mask)
{
    if (!(mask & ~w->have))
        return;                                     // nothing new: stay on the wait queue
    mattx_watch_send(w->node, w->id, w->seq, mask);
    mattx_watch_drop(w);
}

static void mattx_watch_fire_fn(struct work_struct *work)
{
    struct mattx_watch *w = container_of(work, struct mattx_watch, fire);

    mattx_watch_check(w, vfs_poll(w->file, NULL));
}

static int mattx_watch_wake(struct wait_queue_entry *wait, unsigned int mode, int sync, void *key)
{
    struct mattx_watch *w = wait->private;

    if (key_to_poll(key) & POLLFREE) {
        list_del_init(&wait->entry);
        smp_store_release(&w->head[wait - w->wait], NULL);
    }
    queue_work(watch_wq, &w->fire);
    return 1;
}

static void mattx_watch_queue_proc(struct file *file, struct wait_queue_head *head, struct poll_table_struct *pt)
{
    struct mattx_watch *w = container_of(pt, struct mattx_watch_pt, pt)->w;
    int i = w->nheads;

    if (i >= ARRAY_SIZE(w->wait)) {
        pr_warn_once("MattX:[GPOLL] a file with more than %zu wait queues is only partly watched\n", ARRAY_SIZE(w->wait));
        return;
    }
    init_waitqueue_func_entry(&w->wait[i], mattx_watch_wake);
    w->wait[i].private = w;
    w->head[i] = head;
    w->nheads = i + 1;
    add_wait_queue(head, &w->wait[i]);
}

struct mattx_watch_msg {
    struct work_struct work;
    int node;
    bool disarm;
    struct mattx_poll_arm arm;      // DISARM uses watch_id only
};

static struct mattx_watch *mattx_watch_find(int node, u32 id)
{
    struct mattx_watch *w;

    list_for_each_entry(w, &watches, list)
        if (w->node == node && w->id == id)
            return w;
    return NULL;
}

static void mattx_watch_msg_fn(struct work_struct *work)
{
    struct mattx_watch_msg *m = container_of(work, struct mattx_watch_msg, work);
    struct mattx_watch *w = mattx_watch_find(m->node, m->arm.watch_id);
    struct mattx_watch_pt wpt;
    struct file *file;

    if (m->disarm) {
        if (w)
            mattx_watch_drop(w);
        goto out;
    }
    if (w) {                                        // re-arm of a watch that is still waiting
        w->seq = m->arm.seq;
        w->have = (__force __poll_t)m->arm.have;
        mattx_watch_check(w, vfs_poll(w->file, NULL));
        goto out;
    }

    file = mattx_get_deputy_file(m->arm.orig_pid, m->arm.remote_fd);
    w = file ? kzalloc(sizeof(*w), GFP_KERNEL) : NULL;
    if (!w) {
        if (file)
            fput(file);
        mattx_watch_send(m->node, m->arm.watch_id, m->arm.seq, EPOLLERR | EPOLLHUP);
        goto out;
    }
    w->node = m->node;
    w->id = m->arm.watch_id;
    w->seq = m->arm.seq;
    w->have = (__force __poll_t)m->arm.have;
    w->file = file;
    INIT_WORK(&w->fire, mattx_watch_fire_fn);
    list_add(&w->list, &watches);

    init_poll_funcptr(&wpt.pt, mattx_watch_queue_proc);
    wpt.w = w;
    mattx_watch_check(w, vfs_poll(file, &wpt.pt));  // registered before looked at: no lost wakeup
out:
    kfree(m);
}

static void mattx_watch_post(int node, bool disarm, const struct mattx_poll_arm *arm)
{
    struct mattx_watch_msg *m;

    if (node < 0 || node >= MAX_NODES || !watch_wq)
        return;
    m = kzalloc(sizeof(*m), GFP_KERNEL);
    if (!m)
        return;
    m->node = node;
    m->disarm = disarm;
    m->arm = *arm;
    INIT_WORK(&m->work, mattx_watch_msg_fn);
    queue_work(watch_wq, &m->work);
}

static void handle_poll_arm(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    if (payload && hdr->length >= sizeof(struct mattx_poll_arm))
        mattx_watch_post(hdr->sender_id, false, payload);
}

static void handle_poll_disarm(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_poll_arm arm = { 0 };

    if (!payload || hdr->length < sizeof(struct mattx_poll_disarm))
        return;
    arm.watch_id = ((struct mattx_poll_disarm *)payload)->watch_id;
    mattx_watch_post(hdr->sender_id, true, &arm);
}

/* ---------------------------------------------------------------- node loss, setup, teardown */

struct mattx_watch_purge {
    struct work_struct work;
    int node;                       // -1: all
};

static void mattx_watch_purge_fn(struct work_struct *work)
{
    struct mattx_watch_purge *p = container_of(work, struct mattx_watch_purge, work);
    struct mattx_watch *w, *tmp;

    list_for_each_entry_safe(w, tmp, &watches, list)
        if (p->node < 0 || w->node == p->node)
            mattx_watch_drop(w);
}

static void mattx_watch_purge(int node)
{
    struct mattx_watch_purge p = { .node = node };

    if (!watch_wq)
        return;
    INIT_WORK_ONSTACK(&p.work, mattx_watch_purge_fn);
    queue_work(watch_wq, &p.work);
    flush_work(&p.work);
    destroy_work_on_stack(&p.work);
}

void mattx_gpoll_node_gone(int node)
{
    struct mattx_gpoll *gp;
    int bkt;

    mattx_watch_purge(node);                        // its watches hold files of our Deputies

    spin_lock(&gpoll_lock);                         // proxies homed there: report the hangup
    hash_for_each(gpoll_hash, bkt, gp, node) {
        if (gp->home_node != node)
            continue;
        gp->mask |= EPOLLERR | EPOLLHUP;
        wake_up_poll(&gp->wq, gp->mask);
    }
    spin_unlock(&gpoll_lock);
}

void mattx_gpoll_init(void)
{
    BUILD_BUG_ON(MATTX_MSG_POLL_DISARM >= 256);     // size of the handler table
    watch_wq = alloc_ordered_workqueue("mattx_gpoll", WQ_MEM_RECLAIM);
    if (!watch_wq)
        pr_err("MattX:[GPOLL] no workqueue: truthful_poll will not work with this node as home\n");
    mattx_register_handler(MATTX_MSG_POLL_ARM, handle_poll_arm);
    mattx_register_handler(MATTX_MSG_POLL_EVENT, handle_poll_event);
    mattx_register_handler(MATTX_MSG_POLL_DISARM, handle_poll_disarm);
}

// Called when no receiver thread is left: nothing can post any more
void mattx_gpoll_exit(void)
{
    if (!watch_wq)
        return;
    mattx_watch_purge(-1);
    destroy_workqueue(watch_wq);
    watch_wq = NULL;
}

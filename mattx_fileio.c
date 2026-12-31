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
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * Commercial licensing options are available upon request.
 */

#include <linux/statfs.h>
#include <linux/prctl.h>
#include <asm/ioctls.h>
#include <linux/sockios.h>
#include <linux/if.h>
#include <linux/eventfd.h>
#include "mattx.h"
#include "mattx_inotify.h"
#include <linux/wait.h>
#include <linux/poll.h>
#include <linux/namei.h> // For kern_path
#include <linux/fs_struct.h> // For get_fs_pwd (cwd of the Deputy)
#include <linux/nsproxy.h>
#include <linux/un.h>                 // 0093: struct sockaddr_un
#include <linux/highmem.h> // Required for kmap_local_page
#include <linux/pagemap.h> // Required for read_mapping_page
#include <linux/dirent.h>  // 0117: struct linux_dirent64
#include <linux/securebits.h> // 0127: issecure()
#include <linux/moduleparam.h>
#include <linux/random.h>
#include <asm/syscall.h>
#include <linux/compat.h>      // in_compat_syscall()
#include <net/tcp_states.h>   // TCP_CLOSE (0054a: the end of a stream while a MSG_PEEK|MSG_WAITALL waits)

#define MAX_VFS_RPC 64

// --- DSM chaos knobs (QA only, both default 0 = off) ---
// A random delay of 0..N ms stretches the race windows of the MESI protocol (issue #66, P3):
//   dsm_chaos_inv_ms   VM2: the INVALIDATE kworker sleeps before it works (a late INVALIDATE)
//   dsm_chaos_fetch_ms VM1: the page-fault (fetch) reply is held back (a late page)
static unsigned int dsm_chaos_inv_ms;
static unsigned int dsm_chaos_fetch_ms;
module_param_named(dsm_chaos_inv_ms, dsm_chaos_inv_ms, uint, 0644);
module_param_named(dsm_chaos_fetch_ms, dsm_chaos_fetch_ms, uint, 0644);
MODULE_PARM_DESC(dsm_chaos_inv_ms, "QA: random delay (0..N ms) in the VM2 INVALIDATE kworker, 0 = off");
MODULE_PARM_DESC(dsm_chaos_fetch_ms, "QA: random delay (0..N ms) before the VM1 page-fault reply, 0 = off");

static void mattx_dsm_chaos_delay(unsigned int max_ms)
{
    unsigned int ms;

    if (!max_ms) return;
    ms = get_random_u32_below(max_ms + 1);
    if (ms) msleep(ms);
}


// --- VFS RPC Registry ---
// This allows mattxfs.ko to sleep while waiting for network replies
struct vfs_rpc_ctx {
    u64 req_id;
    wait_queue_head_t wq;
    bool done;
    int error;
    struct kstat stat;
    struct mattx_dirent *dirents;
    u32 dirent_count;
    u64 new_offset;

    int remote_fd;
    ssize_t bytes_rw;
    void *data_buf;
    size_t data_cap; // size of data_buf: a reply can never write more than this
    loff_t ret_offset;

    bool in_use;    
};


static struct vfs_rpc_ctx vfs_rpc_registry[MAX_VFS_RPC];
static DEFINE_SPINLOCK(vfs_rpc_lock);
static u64 next_req_id = 1;

/*
 * (mattx_vfs_rpc_wait() is gone: read, write and open wait on their own ticket now (issue #67, P3). The slot of this
 * registry is still shared by lseek, getattr, readdir, fsync and unlink. History: a slot that was given up after an
 * interrupt kept the result of an EARLIER request, a read of 16 bytes "returned" the 30 bytes of the previous reply
 * and hardened usercopy turned that into a kernel BUG ("lost at cycle N" of the pingpong test). A ticket belongs to
 * exactly one waiter, so that cannot happen to the three syscalls that moved.)
 */

/*
 * MESI_MODE of DSM mode 2:  0 = lazy (Sweeper)   1 = atomic (synchronous shootdowns, write-notify, folio fence)
 *                           2 = atomic + P3 (acknowledged INVALIDATEs, bounded FLUSH waits; issue #66)
 * Mode 1 behaves exactly as before P3: fire-and-forget INVALIDATEs, unbounded FLUSH waits.
 */
extern int config_mesi_mode;    // mattx_main.c

static inline bool mattx_mesi_p3(void)
{
    return config_dsm_mode == 2 && config_mesi_mode >= 2;
}

/*
 * Wait for the reply of a DSM FLUSH_REQ in @slot (VM1, kworker context), at most MATTX_FLUSH_TIMEOUT_MS. The
 * waits used to be unbounded: a VM2 that died between the FLUSH_REQ and its reply hung the transaction of the
 * page (and with it every fault in its stripe) for ever. Returns the error of the reply, or -ETIMEDOUT. The slot
 * is released in every case: a reply that arrives later finds no in-use slot with its req_id and is dropped, and
 * data_buf is cleared under the lock, so a late reply can never write into the buffer of the caller.
 */
#define MATTX_FLUSH_TIMEOUT_MS 5000

static int mattx_flush_wait(int slot, u32 shmid, unsigned long offset)
{
    int err;

    if (!mattx_mesi_p3()) {
        // MESI_MODE < 2: the wait of the old days, unbounded
        wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);
        err = vfs_rpc_registry[slot].error;
        spin_lock(&vfs_rpc_lock);
        vfs_rpc_registry[slot].in_use = false;
        spin_unlock(&vfs_rpc_lock);
        return err;
    }

    wait_event_timeout(vfs_rpc_registry[slot].wq, READ_ONCE(vfs_rpc_registry[slot].done),
                       msecs_to_jiffies(MATTX_FLUSH_TIMEOUT_MS));

    spin_lock(&vfs_rpc_lock);
    err = vfs_rpc_registry[slot].done ? vfs_rpc_registry[slot].error : -ETIMEDOUT;
    vfs_rpc_registry[slot].in_use = false;
    vfs_rpc_registry[slot].data_buf = NULL;
    spin_unlock(&vfs_rpc_lock);

    if (err == -ETIMEDOUT)
        printk(KERN_WARNING "MattX:[MESI_VM1] FLUSH-TIMEOUT: no answer for SHMID %u Offset %lu within %d ms, going on without the dirty page\n",
               shmid, offset, MATTX_FLUSH_TIMEOUT_MS);
    return err;
}


// ============================================================================
// THE GLOBAL NODE-LOCAL MESI DIRECTORY (VM1)
// ============================================================================
struct mattx_dsm_master_dir *mattx_global_dsm_dir;
int mattx_dsm_dir_cap;
DEFINE_SPINLOCK(mattx_dsm_lock);

/*
 * The master directory has one entry per SYSV segment, sized by the segment (npages): there is no limit on
 * the size of a segment or on the number of segments. The array of entries grows on demand and its entries
 * never move inside it, so an index stays valid. Everything below needs mattx_dsm_lock unless it says
 * otherwise. The sharers of a page (a bitmap of MAX_NODES bits) are allocated lazily, one small mask per page
 * that really is shared (xarray: page index -> u64[MAX_NODES / 64]); a bigger chunk could not be allocated
 * under the spinlock.
 */
#define MATTX_DSM_MASK_WORDS (MAX_NODES / 64)

static bool mattx_dsm_pin_owner_exported(u32 pid);

// The tables of a segment and its file reference, as taken out of a directory entry
struct mattx_dsm_dir_tabs {
    struct file *file;
    u8 *state;
    u32 *owner;
    struct xarray *masks;
};

// Frees the tables of a segment. May sleep: never under a spinlock.
static void mattx_dsm_tabs_release(struct mattx_dsm_dir_tabs *t)
{
    if (t->masks) {
        unsigned long idx;
        void *entry;

        xa_for_each(t->masks, idx, entry)
            kfree(entry);
        xa_destroy(t->masks);
        kfree(t->masks);
    }
    kvfree(t->state);
    kvfree(t->owner);
    if (t->file)
        fput(t->file);
    memset(t, 0, sizeof(*t));
}

// Takes the tables out of a directory entry (the entry keeps none)
static void mattx_dsm_dir_detach_tabs(struct mattx_dsm_master_dir *dir, struct mattx_dsm_dir_tabs *t)
{
    t->state = dir->page_state;
    t->owner = dir->page_owner_pid;
    t->masks = dir->page_shared_mask;
    t->file = dir->file;
    dir->file = NULL;
    dir->page_state = NULL;
    dir->page_owner_pid = NULL;
    dir->page_shared_mask = NULL;
    dir->npages = 0;
}

// The directory of a segment, or NULL if the segment is unknown or the page is beyond its end. A shmid is only
// unique inside its IPC namespace (0138).
struct mattx_dsm_master_dir *mattx_dsm_dir_lookup(u32 ipc_ns, u32 shmid, unsigned long page_idx)
{
    int d;

    for (d = 0; d < mattx_dsm_dir_cap; d++) {
        struct mattx_dsm_master_dir *dir = &mattx_global_dsm_dir[d];

        if (dir->in_use && dir->shmid == shmid && dir->ipc_ns == ipc_ns)
            return page_idx < dir->npages ? dir : NULL;
    }
    return NULL;
}

// The same for a native mapping, which knows the segment itself: the inode of its SYSV file
struct mattx_dsm_master_dir *mattx_dsm_dir_lookup_inode(struct inode *inode, unsigned long page_idx)
{
    int d;

    for (d = 0; d < mattx_dsm_dir_cap; d++) {
        struct mattx_dsm_master_dir *dir = &mattx_global_dsm_dir[d];

        if (dir->in_use && file_inode(dir->file) == inode)
            return page_idx < dir->npages ? dir : NULL;
    }
    return NULL;
}

// The sharers of a page, or NULL if nobody shares it
u64 *mattx_dsm_mask(struct mattx_dsm_master_dir *dir, unsigned long page_idx)
{
    return xa_load(dir->page_shared_mask, page_idx);
}

// The sharers of a page; creates the mask if there is none (GFP_ATOMIC: we hold the spinlock). NULL: out of memory.
u64 *mattx_dsm_mask_get(struct mattx_dsm_master_dir *dir, unsigned long page_idx)
{
    u64 *mask = xa_load(dir->page_shared_mask, page_idx);
    void *old;

    if (mask)
        return mask;
    mask = kzalloc(sizeof(u64) * MATTX_DSM_MASK_WORDS, GFP_ATOMIC);
    if (!mask)
        return NULL;
    old = xa_store(dir->page_shared_mask, page_idx, mask, GFP_ATOMIC);
    if (xa_is_err(old)) {
        kfree(mask);
        return NULL;
    }
    return mask;
}

// Nobody shares the page any more
void mattx_dsm_mask_clear(struct mattx_dsm_master_dir *dir, unsigned long page_idx)
{
    kfree(xa_erase(dir->page_shared_mask, page_idx));
}

// Registers a segment in the directory unless it is there already. @file is a SYSV file of the segment, the entry
// takes its own reference. May sleep: call it without any lock.
int mattx_dsm_dir_register(u32 ipc_ns, u32 shmid, u32 home_pid, unsigned long npages, struct file *file)
{
    struct mattx_dsm_dir_tabs mine = { 0 };
    struct mattx_dsm_master_dir *grown = NULL, *old = NULL;
    int grown_cap = 0, slot = -1, ret = 0, d;
    bool known = false;

    if (!npages || !file)
        return -EINVAL;

    spin_lock(&mattx_dsm_lock);
    for (d = 0; d < mattx_dsm_dir_cap; d++) {
        if (mattx_global_dsm_dir[d].in_use && mattx_global_dsm_dir[d].shmid == shmid &&
                mattx_global_dsm_dir[d].ipc_ns == ipc_ns) {
            known = true;
            break;
        }
    }
    spin_unlock(&mattx_dsm_lock);
    if (known)
        return 0;

    // The tables are sized by the segment: allocated before we take the spinlock (MATTX_PAGE_INVALID is 0)
    mine.state = kvzalloc(npages, GFP_KERNEL);
    mine.owner = kvcalloc(npages, sizeof(u32), GFP_KERNEL);
    mine.masks = kmalloc(sizeof(*mine.masks), GFP_KERNEL);
    if (!mine.state || !mine.owner || !mine.masks) {
        ret = -ENOMEM;
        goto out;
    }
    xa_init(mine.masks);
    mine.file = get_file(file);

    for (;;) {
        int need = 0;

        spin_lock(&mattx_dsm_lock);
        for (d = 0; d < mattx_dsm_dir_cap; d++) {
            if (mattx_global_dsm_dir[d].in_use && mattx_global_dsm_dir[d].shmid == shmid &&
                mattx_global_dsm_dir[d].ipc_ns == ipc_ns) {
                slot = -2;                  // somebody registered it meanwhile
                break;
            }
        }
        if (slot == -1) {
            for (d = 0; d < mattx_dsm_dir_cap; d++) {
                if (!mattx_global_dsm_dir[d].in_use) {
                    slot = d;
                    break;
                }
            }
        }
        if (slot == -1 && grown && grown_cap > mattx_dsm_dir_cap) {
            // No free entry: grow with the array we allocated outside the lock (the entries keep their index)
            if (mattx_dsm_dir_cap)
                memcpy(grown, mattx_global_dsm_dir, mattx_dsm_dir_cap * sizeof(*grown));
            old = mattx_global_dsm_dir;
            slot = mattx_dsm_dir_cap;
            mattx_global_dsm_dir = grown;
            mattx_dsm_dir_cap = grown_cap;
            grown = NULL;
        }
        if (slot >= 0) {
            struct mattx_dsm_master_dir *dir = &mattx_global_dsm_dir[slot];

            dir->in_use = true;
            dir->shmid = shmid;
            dir->ipc_ns = ipc_ns;
            dir->home_pid = home_pid;
            dir->npages = npages;
            dir->sweep_pos = 0;
            dir->file = mine.file;
            dir->page_state = mine.state;
            dir->page_owner_pid = mine.owner;
            dir->page_shared_mask = mine.masks;
            memset(&mine, 0, sizeof(mine));             // the directory owns them now
        } else if (slot == -1) {
            need = mattx_dsm_dir_cap ? mattx_dsm_dir_cap * 2 : 8;
        }
        spin_unlock(&mattx_dsm_lock);

        if (slot >= 0) {
            mattx_dbg("[MESI_VM1] Dynamically registered SHMID %u in Global Directory at slot %d (%lu pages)\n", shmid, slot, npages);
            break;
        }
        if (slot == -2)
            break;

        kvfree(grown);
        grown = kvcalloc(need, sizeof(*grown), GFP_KERNEL);
        grown_cap = need;
        if (!grown) {
            ret = -ENOMEM;
            break;
        }
    }

out:
    kvfree(old);
    kvfree(grown);
    mattx_dsm_tabs_release(&mine);      // unused if the segment was known or something failed
    return ret;
}

// Does a remote process still own a page of the segment? Its Funeral Flush may be on the way. Under mattx_dsm_lock.
static bool mattx_dsm_dir_remote_owner(struct mattx_dsm_master_dir *dir)
{
    unsigned long p;

    for (p = 0; p < dir->npages; p++) {
        // lock order: mattx_dsm_lock, then export_lock (nobody takes them the other way round)
        if (dir->page_state[p] == MATTX_PAGE_EXCLUSIVE && dir->page_owner_pid[p] != 0 &&
            mattx_dsm_pin_owner_exported(dir->page_owner_pid[p]))
            return true;
    }
    return false;
}

/*
 * THE GARBAGE COLLECTOR (VM1): frees the entries of the segments nobody maps any more. Called by the sweeper thread.
 * shmctl(IPC_RMID) does not end a segment that is still attached, so the call itself says nothing: the mappings do.
 * A remote process that has a segment attached has it attached through its Deputy, which therefore maps it.
 * i_mmap_lock_read keeps a new mapping (and with it a new fetch) out between the look and the removal.
 */
void mattx_dsm_dir_reap(void)
{
    int d;

    for (d = 0; ; d++) {
        struct mattx_dsm_dir_tabs dead = { 0 };
        struct file *f = NULL;
        u32 shmid = 0;

        spin_lock(&mattx_dsm_lock);
        if (d >= mattx_dsm_dir_cap) {
            spin_unlock(&mattx_dsm_lock);
            return;
        }
        if (mattx_global_dsm_dir[d].in_use) {
            f = get_file(mattx_global_dsm_dir[d].file);
            shmid = mattx_global_dsm_dir[d].shmid;
        }
        spin_unlock(&mattx_dsm_lock);
        if (!f)
            continue;

        i_mmap_lock_read(f->f_mapping);
        if (!mapping_mapped(f->f_mapping)) {
            struct mattx_dsm_master_dir *dir;

            spin_lock(&mattx_dsm_lock);
            dir = &mattx_global_dsm_dir[d];
            if (dir->in_use && dir->shmid == shmid && dir->file == f && !mattx_dsm_dir_remote_owner(dir)) {
                dir->in_use = false;
                mattx_dsm_dir_detach_tabs(dir, &dead);
            }
            spin_unlock(&mattx_dsm_lock);
        }
        i_mmap_unlock_read(f->f_mapping);
        fput(f);

        if (dead.state) {
            mattx_dbg("[MESI_VM1] Garbage Collector: nobody maps SHMID %u any more. Directory slot %d freed.\n", shmid, d);
            mattx_dsm_tabs_release(&dead);
        }
    }
}

// Module unload: gives the whole directory back
void mattx_dsm_dir_exit(void)
{
    struct mattx_dsm_master_dir *dirs;
    int cap, d;

    spin_lock(&mattx_dsm_lock);
    dirs = mattx_global_dsm_dir;
    cap = mattx_dsm_dir_cap;
    mattx_global_dsm_dir = NULL;
    mattx_dsm_dir_cap = 0;
    spin_unlock(&mattx_dsm_lock);

    for (d = 0; d < cap; d++) {
        struct mattx_dsm_dir_tabs t;

        mattx_dsm_dir_detach_tabs(&dirs[d], &t);
        mattx_dsm_tabs_release(&t);
    }
    kvfree(dirs);
}

/*
 * THE SEGMENT PINS (VM1)
 *
 * The Eternal Owner of the RAM of a SYSV segment is the SEGMENT, not the mapping of one Deputy. The Data
 * Bombs of the Funeral Flush used to find the segment through the VMAs of the Deputy, but the shmdt() of the
 * Surrogate is executed natively inside the Deputy BEFORE the bombs are sent: the VMA was gone by the time
 * they arrived and every bomb was dropped without a word (and the directory kept the dead owner EXCLUSIVE).
 * So the first fault of a Surrogate pins the SYSV file here, and the bombs write through the pin.
 *
 * A pin lives as long as its owner (the Deputy that has the segment attached) is exported to another node:
 * the sweeper thread lets go of the pins whose owner has no export entry any more. Without a pin (modes
 * 0/1, or the owner came home) the bombs fall back to the VMAs of the Deputy, as before.
 */
struct mattx_dsm_pin {
    struct list_head node;
    u32 ipc_ns;             // 0138: (ipc_ns, shmid) names the segment
    u32 shmid;
    u32 owner_pid;          // the Deputy that gave us the file
    struct file *file;      // the SYSV file of its VMA (we hold a reference)
};
static LIST_HEAD(mattx_dsm_pins);
static DEFINE_SPINLOCK(mattx_dsm_pin_lock);

// Pins @file for @shmid unless it is pinned already. The caller keeps its own reference. May sleep.
static void mattx_dsm_pin_file(u32 ipc_ns, u32 shmid, u32 owner_pid, struct file *file)
{
    struct mattx_dsm_pin *p, *n;

    n = kzalloc(sizeof(*n), GFP_KERNEL);
    if (!n) {
        mattx_dbg("[DSM_SYNC] No memory to pin SHMID %u: its Data Bombs depend on the Deputy's mapping\n", shmid);
        return;
    }

    spin_lock(&mattx_dsm_pin_lock);
    list_for_each_entry(p, &mattx_dsm_pins, node) {
        if (p->shmid == shmid && p->ipc_ns == ipc_ns) {
            p->owner_pid = owner_pid;       // the latest Deputy that faulted keeps it alive
            spin_unlock(&mattx_dsm_pin_lock);
            kfree(n);
            return;
        }
    }
    n->ipc_ns = ipc_ns;
    n->shmid = shmid;
    n->owner_pid = owner_pid;
    n->file = get_file(file);
    list_add(&n->node, &mattx_dsm_pins);
    spin_unlock(&mattx_dsm_pin_lock);

    mattx_dbg("[DSM_SYNC] Pinned the SYSV file of SHMID %u (owner Deputy PID %u)\n", shmid, owner_pid);
}

// The pinned file of @shmid with a reference for the caller (fput it), or NULL
static struct file *mattx_dsm_pin_get(u32 ipc_ns, u32 shmid)
{
    struct mattx_dsm_pin *p;
    struct file *f = NULL;

    spin_lock(&mattx_dsm_pin_lock);
    list_for_each_entry(p, &mattx_dsm_pins, node) {
        if (p->shmid == shmid && p->ipc_ns == ipc_ns) {
            f = get_file(p->file);
            break;
        }
    }
    spin_unlock(&mattx_dsm_pin_lock);
    return f;
}

// Is @pid exported to another node right now?
static bool mattx_dsm_pin_owner_exported(u32 pid)
{
    bool found = false;
    int i;

    spin_lock(&export_lock);
    for (i = 0; i < export_count; i++) {
        if (export_registry[i].orig_pid == pid) {
            found = true;
            break;
        }
    }
    spin_unlock(&export_lock);
    return found;
}

// Lets go of the pins whose owner is not exported any more. Called by the sweeper thread; may sleep.
static void mattx_dsm_pin_reap(void)
{
    struct mattx_dsm_pin *p, *tmp;
    LIST_HEAD(dead);

    spin_lock(&mattx_dsm_pin_lock);
    list_for_each_entry_safe(p, tmp, &mattx_dsm_pins, node) {
        // lock order: mattx_dsm_pin_lock, then export_lock (nobody takes them the other way round)
        if (!mattx_dsm_pin_owner_exported(p->owner_pid))
            list_move(&p->node, &dead);
    }
    spin_unlock(&mattx_dsm_pin_lock);

    list_for_each_entry_safe(p, tmp, &dead, node) {
        mattx_dbg("[DSM_SYNC] Unpinned SHMID %u: its owner Deputy PID %u is not exported any more\n", p->shmid, p->owner_pid);
        list_del(&p->node);
        fput(p->file);
        kfree(p);
    }
}

// Module unload: lets go of all pins
static void mattx_dsm_pin_exit(void)
{
    struct mattx_dsm_pin *p, *tmp;
    LIST_HEAD(dead);

    spin_lock(&mattx_dsm_pin_lock);
    list_splice_init(&mattx_dsm_pins, &dead);
    spin_unlock(&mattx_dsm_pin_lock);

    list_for_each_entry_safe(p, tmp, &dead, node) {
        list_del(&p->node);
        fput(p->file);
        kfree(p);
    }
}

/*
 * ATOMIC MESI (MESI_MODE=1) - VM1 SIDE (issue #66)
 *
 * The invariant of the atomic engine: as long as a remote node holds a copy of a page, VM1 must not own a
 * writable PTE of it. Whenever the directory hands a page to a remote node (first share, a VM1-owned page
 * that gets a sharer, write-acquire) the native PTEs are ripped out of EVERY process of this node that maps
 * the segment: unmap_mapping_range() on the pinned SYSV file works on the address_space, so no Deputy, no
 * task lookup and no mmap lock are needed. The next native access faults and meets the directory (the
 * shmem_fault kretprobe), instead of writing silently like the Sweeper allowed for up to 50ms.
 *
 * MESI_MODE=0 (lazy) keeps the Sweeper exactly as it was, none of this runs.
 *
 * Known limit of this step: a native READ fault maps the page writable again (shm_vm_ops has no
 * page_mkwrite), so a native read-then-write stays invisible until the next transition. The Sweeper that
 * used to re-arm the trap is switched off in atomic mode, so this hole is deterministic (dsmreadwritetest
 * rw / rwfield) until the write-notify step.
 */
// The atomic engine only exists inside Mode 2 (MESI_MODE 1 = atomic, 2 = atomic + P3, see mattx_mesi_p3())
static inline bool mattx_mesi_atomic(void)
{
    return config_dsm_mode == 2 && config_mesi_mode >= 1;
}

// Rips the native PTEs of one page of @shmid out of all processes of this node. false: nothing was done
static bool mattx_dsm_vm1_shootdown(u32 ipc_ns, u32 shmid, unsigned long offset, const char *why)
{
    struct file *f;

    if (!real_unmap_mapping_range)
        return false;

    f = mattx_dsm_pin_get(ipc_ns, shmid);
    if (!f) {
        mattx_dbg("[MESI_VM1] Atomic shootdown (%s): SHMID %u has no pin, Offset %lu was NOT shot down\n", why, shmid, offset);
        return false;
    }
    real_unmap_mapping_range(f->f_mapping, offset, PAGE_SIZE, 1);
    fput(f);
    mattx_dbg("[MESI_VM1] Atomic shootdown (%s): ripped the native PTEs of SHMID %u Offset %lu\n", why, shmid, offset);
    return true;
}

/*
 * THE FOLIO FENCE (VM1), issue #66
 *
 * A native fault is not atomic: shmem_fault() returns the page LOCKED, and the kernel installs the PTE only
 * afterwards, still under that folio lock. The directory decision of the shmem_fault kretprobe (entry) can
 * therefore be overtaken by a fetch or a write-acquire, which changes the directory and rips the PTEs out
 * BEFORE the faulting task has installed its own: the task then owns a (writable) PTE of a page a remote node
 * holds, and its stores are invisible from now on (FAULT-RACE: dsmreadwritetest atomic froze at seq 237: the
 * fetch of page 0 passed between the entry check of the manager's write fault and its PTE install).
 *
 * The fence closes that window from both sides:
 *   - the pump (fetch, write-acquire) holds the folio lock around "directory change + shootdown": it waits until
 *     an in-flight fault has installed its PTE (which the shootdown then rips out), and a fault that starts later
 *     waits in shmem_fault() until the shootdown is done
 *   - the ret handler of the shmem_fault kretprobe asks the directory once more while it holds the folio lock
 *     (mattx_fault_sync_now): a fault that waited, or that raced, sees the NEW state and goes the sync way
 * Lock order: txn stripe -> folio lock -> mattx_dsm_lock (spinlock) -> i_mmap_rwsem (inside the shootdown); the
 * same order as the rmap walk (folio lock, then i_mmap_rwsem). The ret handler only takes folio -> spinlock.
 * Nothing that faults a page (access_process_vm, the pump) may run inside the fence: it would lock the folio again.
 * A page that is not in the page cache has no PTE, there is nothing to fence (the first touch is not covered).
 *
 * MESI_MODE=0 (lazy): no fence.
 */
struct mattx_dsm_fence {
    struct file *file;
    struct folio *folio;
};

static void mattx_dsm_vm1_fence_begin(struct mattx_dsm_fence *fc, u32 ipc_ns, u32 shmid, unsigned long offset)
{
    fc->file = NULL;
    fc->folio = NULL;
    if (!mattx_mesi_atomic())
        return;

    fc->file = mattx_dsm_pin_get(ipc_ns, shmid);
    if (!fc->file)
        return;
    fc->folio = filemap_get_folio(fc->file->f_mapping, offset / PAGE_SIZE);
    if (IS_ERR(fc->folio)) {
        fc->folio = NULL;
        return;
    }
    folio_lock(fc->folio);
}

static void mattx_dsm_vm1_fence_end(struct mattx_dsm_fence *fc)
{
    if (fc->folio) {
        folio_unlock(fc->folio);
        folio_put(fc->folio);
        fc->folio = NULL;
    }
    if (fc->file) {
        fput(fc->file);
        fc->file = NULL;
    }
}

// Copies one page of @shmid out of the page cache of its SYSV file without ever creating a PTE (the old pump,
// access_process_vm(), faulted the page into the Deputy's mm writable again, right after the shootdown).
// PAGE_SIZE: copied. -ENOENT: no pin, or the page is not in the page cache (never touched or swapped out):
// a zero page must not be invented, the caller falls back to the pump
static int mattx_dsm_vm1_copy_page(u32 ipc_ns, u32 shmid, unsigned long offset, void *dst)
{
    struct file *f = mattx_dsm_pin_get(ipc_ns, shmid);
    struct folio *folio;
    int ret = -ENOENT;

    if (!f)
        return -ENOENT;

    folio = filemap_get_folio(f->f_mapping, offset / PAGE_SIZE);
    if (!IS_ERR(folio)) {
        if (folio_test_uptodate(folio)) {
            void *kaddr = kmap_local_page(folio_file_page(folio, offset / PAGE_SIZE));

            memcpy(dst, kaddr, PAGE_SIZE);
            kunmap_local(kaddr);
            ret = PAGE_SIZE;
        }
        folio_put(folio);
    }
    fput(f);
    return ret;
}

/*
 * THE PAGE TRANSACTION (VM1), issue #66
 *
 * The directory is changed by three kworkers: the fetch (VM2 read), the write-acquire (VM2 write) and the native
 * sync worker (VM1 fault). Each of them reads the directory, talks to a remote node (the FLUSH round trip alone
 * takes 0.5 to 11 ms) and writes the directory again - with nothing around it. A newer fetch and write-acquire
 * overtook a FLUSH round trip, and when its reply arrived the sync worker wrote SHARED / owner 0 / empty mask over
 * the fresh EXCLUSIVE grant: VM2 went on writing, VM1 read stale RAM from then on (2 of 138 FLUSH round trips of
 * the dsmreadwritetest run, ctl froze at seq 61).
 *
 * Every transaction of one page now holds the mutex of its stripe from the first read of the directory until the
 * reply (or the INVALIDATEs) have left. The stripes are hashed from (shmid, page): different pages mostly run
 * in parallel, the same page is serialized. The native fault intercept (a kretprobe) cannot sleep and takes no
 * lock: it only schedules the sync worker, which re-reads the directory after it got the mutex.
 *
 * MESI_MODE=0 (lazy) takes no lock.
 */
#define MATTX_DSM_TXN_STRIPES   64
static struct mutex mattx_dsm_txn_locks[MATTX_DSM_TXN_STRIPES];

static void mattx_dsm_txn_init(void)
{
    for (int i = 0; i < MATTX_DSM_TXN_STRIPES; i++)
        mutex_init(&mattx_dsm_txn_locks[i]);
}

// Starts the transaction of one page: the held stripe, NULL when nothing is locked (MESI_MODE is not atomic)
static struct mutex *mattx_dsm_txn_begin(u32 shmid, unsigned long page_idx, const char *who)
{
    struct mutex *m;
    unsigned int h;

    if (!mattx_mesi_atomic())
        return NULL;

    h = shmid * 2654435761u + (unsigned int)page_idx * 40503u;
    m = &mattx_dsm_txn_locks[(h ^ (h >> 16)) % MATTX_DSM_TXN_STRIPES];
    if (!mutex_trylock(m)) {
        mattx_dbg("[MESI_VM1] Atomic: %s of Page %lu of SHMID %u waits for the transaction in flight\n", who, page_idx, shmid);
        mutex_lock(m);
    }
    return m;
}

static void mattx_dsm_txn_end(struct mutex *m)
{
    if (m)
        mutex_unlock(m);
}

/*
 * THE ORDERED WORKQUEUE OF THE DATA BOMBS (VM1)
 *
 * The bombs of a dying Surrogate are applied by kworkers, but its PROCESS_EXIT notice is handled inline by
 * the receiver thread: the Deputy could be woken for its funeral (and the export entry dropped) while bombs
 * were still queued. The bombs go through one ordered workqueue instead, and mattx_dsm_update_barrier()
 * (called by the exit handler before it touches anything) waits until every bomb received so far is applied.
 */
static struct workqueue_struct *mattx_dsm_wq;

// Returns when every Data Bomb received before the call has been applied. May sleep: process context only.
void mattx_dsm_update_barrier(void)
{
    if (mattx_dsm_wq) {
        mattx_dbg("[DSM_SYNC] Barrier: waiting for the queued Data Bombs...\n");
        flush_workqueue(mattx_dsm_wq);
    }
}

// --- THE HPC FAST-PATH HELPER ---
bool is_hpc_local_lib(const char *path) {
    if (!path) return false;
    if (strncmp(path, "/lib/", 5) == 0) return true;
    if (strncmp(path, "/lib64/", 7) == 0) return true;
    if (strncmp(path, "/usr/lib/", 9) == 0) return true;
    if (strncmp(path, "/usr/lib64/", 11) == 0) return true;
    if (strncmp(path, "/etc/ld.so.cache", 16) == 0) return true;
    if (strncmp(path, "/usr/share/locale/", 18) == 0) return true;
    if (strncmp(path, "/proc/", 6) == 0) return true; // Localize /proc!
    if (strncmp(path, "/sys/", 5) == 0) return true;  // Localize /sys!    
    return false;
}
EXPORT_SYMBOL(is_hpc_local_lib);

/*
 * 0050a: which node really serves an open of a MattXFS path (and so every later request on that file)?
 * With LOCAL_LIBS the HPC fast path of mattx_rpc_vfs_open() opens a library of the local trees (/usr/lib ...) on THIS
 * node, in THIS node's mfs_open_files[] and hands back THIS node's slot number. The caller has to remember that node
 * next to the slot: with the home node beside a local slot number every read, close or lock went to the wrong table
 * (EBADF -> SIGBUS in a mapped library, or - worse - the bytes of whatever file sat in that slot at home, and the
 * close closed it). One decision point: mattx_rpc_vfs_open() and MattXFS both ask here.
 */
int mattx_vfs_open_node(int node_id, const char *path)
{
    if (node_id != my_node_id && config_hpc_local_libs && is_hpc_local_lib(path))
        return my_node_id;
    return node_id;
}
EXPORT_SYMBOL(mattx_vfs_open_node);

// --- The VFS Proxy (Fake FDs) ---

// Forward declaration for the universal remote file fetcher
static struct file *mattx_get_remote_file(u32 orig_pid, int remote_fd);

// Helper to safely check if the RPC is done while we are sleeping
bool check_rpc_done(pid_t pid) {
    bool done = false;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (mattx_pid_shares_tgid_with_guest(pid, guest_registry[i].local_pid)) {
            done = guest_registry[i].rpc_done;
            break;
        }
    }
    spin_unlock(&guest_lock);
    return done;
}

// Identity Spoofing Helpers ---
static const struct cred *mattx_override_creds(u32 uid, u32 gid, struct cred **new_cred_out) {
    struct cred *new_cred = prepare_creds();
    if (!new_cred) return NULL;
    
    new_cred->uid = make_kuid(&init_user_ns, uid);
    new_cred->euid = new_cred->uid;
    new_cred->fsuid = new_cred->uid;
    new_cred->gid = make_kgid(&init_user_ns, gid);
    new_cred->egid = new_cred->gid;
    new_cred->fsgid = new_cred->gid;
    
    *new_cred_out = new_cred;
    return override_creds(new_cred);
}

static void mattx_revert_creds(const struct cred *old_cred, struct cred *new_cred) {
    if (old_cred) revert_creds(old_cred);
    if (new_cred) put_cred(new_cred);
}

/*
 * 0093: a socket call that a kworker makes for a migrated process must be that process: its credentials (capability
 * checks, permissions of a UNIX socket path, SO_PEERCRED / SCM_CREDENTIALS), and for a UNIX socket PATH also its
 * root and working directory. A kworker is root in "/".
 */
static struct task_struct *mattx_deputy_get(u32 orig_pid)
{
    struct task_struct *deputy;

    rcu_read_lock();
    deputy = pid_task(find_vpid(orig_pid), PIDTYPE_PID);
    if (deputy) get_task_struct(deputy);
    rcu_read_unlock();
    return deputy;
}

// The fs_struct of the Deputy for ONE path lookup. Returns what mattx_cwd_return() puts back, NULL: nothing borrowed.
static struct fs_struct *mattx_cwd_borrow(struct task_struct *deputy)
{
    struct fs_struct *old = NULL, *fs;

    if (!deputy)
        return NULL;
    task_lock(deputy);
    fs = deputy->fs;            // the Deputy is stopped; the same assumption as mattx_execute_as_deputy()
    task_unlock(deputy);
    if (fs) {
        task_lock(current);
        old = current->fs;
        current->fs = fs;
        task_unlock(current);
    }
    return old;
}

static void mattx_cwd_return(struct fs_struct *old)
{
    if (!old)
        return;
    task_lock(current);
    current->fs = old;
    task_unlock(current);
}

static bool mattx_addr_is_unix_path(const struct sockaddr_storage *addr, int addrlen)
{
    return addr && addrlen > (int)offsetof(struct sockaddr_un, sun_path) && addr->ss_family == AF_UNIX &&
           ((const struct sockaddr_un *)addr)->sun_path[0];
}

// MattXFS slots are numbered from 1000 on the wire, so a native fd of the Deputy must stay below that
#define MATTX_NATIVE_FD_LIMIT 1000UL

/*
 * 0093: install @file into the Deputy's table like the Deputy itself would: lowest free number, the table grows,
 * RLIMIT_NOFILE of the Deputy, O_CLOEXEC. Takes over the file reference only when it returns an fd (>= 0).
 */
static int mattx_deputy_fd_install(struct task_struct *deputy, struct file *file, unsigned int flags)
{
    struct files_struct *files, *old_files;
    unsigned long nofile;
    int fd;

    if (!deputy || (READ_ONCE(deputy->flags) & PF_EXITING))
        return -ESRCH;
    task_lock(deputy);
    files = deputy->files;
    task_unlock(deputy);
    if (!files)
        return -ESRCH;
    nofile = min(task_rlimit(deputy, RLIMIT_NOFILE), MATTX_NATIVE_FD_LIMIT);

    task_lock(current);
    old_files = current->files;
    current->files = files;
    task_unlock(current);

    if (real_get_unused_fd_flags) {
        fd = real_get_unused_fd_flags(flags, nofile);
    } else {
        fd = get_unused_fd_flags(flags);        // limit of the kworker, not of the Deputy
        if (fd >= (int)MATTX_NATIVE_FD_LIMIT) {
            put_unused_fd(fd);
            fd = -EMFILE;
        }
    }
    if (fd >= 0)
        fd_install(fd, file);

    task_lock(current);
    current->files = old_files;
    task_unlock(current);
    return fd;
}


/*
 * The scratchpad of mattx_execute_as_deputy() is ONE area below the stopped Deputy's stack: orig_pid is per PROCESS, so two
 * Surrogate threads of one process (two kworkers, one Deputy) used the same path / buffer area at the same time and
 * overwrote each other's path before the real syscall ran: harmless for stat, destructive for unlink / rename (issue #67,
 * P3, K-F4). One mutex per Deputy would need a place in every Deputy; a small hashed array (by the Deputy's pid) serialises the
 * borrowed section of the SAME Deputy and lets different Deputies run in parallel (a collision of two Deputies only waits).
 */
#define MATTX_DEPUTY_LOCKS 64
static struct mutex mattx_deputy_scratch_lock[MATTX_DEPUTY_LOCKS];

static struct mutex *mattx_deputy_scratch_mutex(struct task_struct *deputy)
{
    return &mattx_deputy_scratch_lock[hash_32((u32)deputy->pid, ilog2(MATTX_DEPUTY_LOCKS))];
}

/*
 * The argument registers of an x86_64 system call, numbered like the existing callers do (1 = di, 2 = si, 3 = dx, 4 = r10,
 * 5 = r8, 6 = r9): the helper below patches the user pointers / the FD it has made into the call's own register image.
 */
static void mattx_regs_set_arg(struct pt_regs *regs, int idx, unsigned long val)
{
    switch (idx) {
    case 1: regs->di = val; break;
    case 2: regs->si = val; break;
    case 3: regs->dx = val; break;
    case 4: regs->r10 = val; break;
    case 5: regs->r8 = val; break;
    case 6: regs->r9 = val; break;
    }
}

/*
 * THE MATTXFS FD IMPLANT: an FD >= 1000 is in the export registry, raw syscalls cannot see it. It is put temporarily into
 * the Deputy's native FD table. Returns the temporary FD (and the file, holding the two references that the unimplant
 * releases) or -errno.
 */
static int mattx_deputy_implant_fd(struct task_struct *deputy, int fd, struct file **mapped_out)
{
    struct file *mapped_file = mattx_get_remote_file(deputy->pid, fd);
    int temp_fd = -1;

    if (!mapped_file)
        return -EBADF;

    spin_lock(&deputy->files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(deputy->files);
        int j;

        for (j = 3; j < fdt->max_fds; j++) {
            if (!rcu_dereference_raw(fdt->fd[j])) {
                rcu_assign_pointer(fdt->fd[j], mapped_file);
                __set_bit(j, fdt->open_fds);
                temp_fd = j;
                break;
            }
        }
    }
    spin_unlock(&deputy->files->file_lock);

    if (temp_fd < 0) {
        fput(mapped_file);
        return -EMFILE;
    }
    *mapped_out = mapped_file;
    return temp_fd;
}

// Clean up the temporary implant!
static void mattx_deputy_unimplant_fd(struct task_struct *deputy, int temp_fd, struct file *mapped_file)
{
    spin_lock(&deputy->files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(deputy->files);

        rcu_assign_pointer(fdt->fd[temp_fd], NULL);
        __clear_bit(temp_fd, fdt->open_fds);
    }
    spin_unlock(&deputy->files->file_lock);
    fput(mapped_file); // Release the FD table reference
    fput(mapped_file); // Release the mattx_get_remote_file reference
}

/*
 * --- THE IDENTITY THEFT HELPER --- (issue #67, P3: the general form)
 * Two user paths (path / path2, for rename, link, symlink) and two directory FDs (fd_to_map / fd2_to_map, renameat) can be
 * patched into the call; the scratchpad below the stopped Deputy's stack holds path at sp-8192, the out buffer at sp-4096
 * and path2 at sp-12288. The registers are named by their argument index (mattx_regs_set_arg). path2 NULL and fd2_to_map < 1000
 * make it the single-path form; mattx_execute_as_deputy() below is exactly that.
 */
static int mattx_execute_as_deputy_full(struct task_struct *deputy, long (*syscall_fn)(const struct pt_regs *), struct pt_regs *regs,
                                        const char *path, int path_reg, const char *path2, int path2_reg,
                                        void *out_buf, size_t out_size, int buf_reg,
                                        int fd_to_map, int fd_reg, int fd2_to_map, int fd2_reg,
                                        const void *in_buf, size_t in_size, int in_reg) {
    int ret = -ESRCH;
    int temp_fd = -1, temp_fd2 = -1;
    struct file *mapped_file = NULL, *mapped_file2 = NULL;
    if (!deputy) return ret;

    mutex_lock(mattx_deputy_scratch_mutex(deputy));
    mattx_dbg("[KWORKER] Identity Theft of Deputy %d: scratchpad locked\n", deputy->pid);

    kthread_use_mm(deputy->mm);
    struct fs_struct *old_fs = current->fs;
    struct files_struct *old_files = current->files;
    const struct cred *old_cred = override_creds(deputy->cred);
    
    current->fs = deputy->fs;
    current->files = deputy->files;

    unsigned long scratchpad = task_pt_regs(deputy)->sp - 8192; 
    unsigned long path_ptr = scratchpad;
    unsigned long buf_ptr = scratchpad + 4096;
    unsigned long path2_ptr = scratchpad - 4096;

    if (path) {
        if (copy_to_user((void __user *)path_ptr, path, strlen(path) + 1)) {
            ret = -EFAULT;
            goto out;
        }
        mattx_regs_set_arg(regs, path_reg, path_ptr);
    }

    if (path2) {
        if (copy_to_user((void __user *)path2_ptr, path2, strlen(path2) + 1)) {
            ret = -EFAULT;
            goto out;
        }
        mattx_regs_set_arg(regs, path2_reg, path2_ptr);
    }

    // An INPUT blob (utimensat: the two timespecs) goes into the slot of path2 and is passed by pointer in register in_reg:
    // a call has either a second path or an input blob, never both. in_size is at most 4096 bytes.
    if (in_buf && in_size > 0) {
        if (path2 || in_size > 4096) {
            ret = -EINVAL;
            goto out;
        }
        if (copy_to_user((void __user *)path2_ptr, in_buf, in_size)) {
            ret = -EFAULT;
            goto out;
        }
        mattx_regs_set_arg(regs, in_reg, path2_ptr);
    }

    if (out_buf && out_size > 0)
        mattx_regs_set_arg(regs, buf_reg, buf_ptr);

    // --- THE MATTXFS FD IMPLANT ---
    // If the FD is >= 1000, it's in the export registry. Raw syscalls can't see it!
    // We temporarily implant it into the Deputy's native FD table.
    if (fd_to_map >= 1000) {
        temp_fd = mattx_deputy_implant_fd(deputy, fd_to_map, &mapped_file);
        if (temp_fd < 0) {
            ret = temp_fd;
            temp_fd = -1;
            goto out;
        }
        mattx_regs_set_arg(regs, fd_reg, temp_fd);
    }
    if (fd2_to_map >= 1000) {
        temp_fd2 = mattx_deputy_implant_fd(deputy, fd2_to_map, &mapped_file2);
        if (temp_fd2 < 0) {
            ret = temp_fd2;
            temp_fd2 = -1;
            goto unimplant;
        }
        mattx_regs_set_arg(regs, fd2_reg, temp_fd2);
    }

    ret = syscall_fn(regs);

    if (ret >= 0 && out_buf && out_size > 0) {
        if (copy_from_user(out_buf, (void __user *)buf_ptr, out_size)) {
            mattx_dbg("[KWORKER] Warning: Failed to read out_buf from scratchpad!\n");
        }
    }

unimplant:
    if (temp_fd2 >= 0)
        mattx_deputy_unimplant_fd(deputy, temp_fd2, mapped_file2);
    if (temp_fd >= 0)
        mattx_deputy_unimplant_fd(deputy, temp_fd, mapped_file);

out:
    current->fs = old_fs;
    current->files = old_files;
    revert_creds(old_cred);
    kthread_unuse_mm(deputy->mm);

    mutex_unlock(mattx_deputy_scratch_mutex(deputy));
    return ret;
}

// The two paths / two FDs form (rename, link, symlink): no input blob
static int mattx_execute_as_deputy_ex(struct task_struct *deputy, long (*syscall_fn)(const struct pt_regs *), struct pt_regs *regs,
                                      const char *path, int path_reg, const char *path2, int path2_reg,
                                      void *out_buf, size_t out_size, int buf_reg,
                                      int fd_to_map, int fd_reg, int fd2_to_map, int fd2_reg) {
    return mattx_execute_as_deputy_full(deputy, syscall_fn, regs, path, path_reg, path2, path2_reg, out_buf, out_size, buf_reg,
                                        fd_to_map, fd_reg, fd2_to_map, fd2_reg, NULL, 0, 0);
}

// The single path / single FD form that every caller before the two-path calls uses
static int mattx_execute_as_deputy(struct task_struct *deputy, long (*syscall_fn)(const struct pt_regs *), struct pt_regs *regs, const char *path, int path_reg, void *out_buf, size_t out_size, int buf_reg, int fd_to_map, int fd_reg) {
    return mattx_execute_as_deputy_ex(deputy, syscall_fn, regs, path, path_reg, NULL, 0, out_buf, out_size, buf_reg,
                                      fd_to_map, fd_reg, -1, 0);
}


// Global File Table for MattXFS ---
// This holds the real files opened on behalf of remote MattXFS clients
static struct file *mfs_open_files[MAX_EXPORT_FILES];
// Which node opened the file in each slot (valid while the slot is in use): when that node dies, so do its files
// (and the locks they hold), see mattx_vfs_node_gone(). Both arrays are protected by mfs_file_lock.
static int mfs_open_owner[MAX_EXPORT_FILES];
static DEFINE_SPINLOCK(mfs_file_lock);

/*
 * 0051b: the ONE place that looks a MattXFS slot up for a request. A slot number only means something on the node that
 * holds the table, and only for the node that opened it (mfs_open_owner[]): a request with a slot of ANOTHER node's file
 * is the signature of the bug class of 0050a (a wrong node stored next to a slot number), or of a stale close that hits
 * a slot meanwhile reused by another node. @sender is the node the request came from (my_node_id for the local fast path
 * of the home node's own MattXFS mount).
 * Module parameter mfs_owner_check: 0 = off, 1 = warn (default: logged, the request is served as before),
 * 2 = refuse (-EBADF / nothing closed). Not caught: a stale close from the SAME node that hits a slot it reused
 * itself (that needs a generation count in the slot).
 */
static unsigned int mfs_owner_check = 1;
module_param_named(mfs_owner_check, mfs_owner_check, uint, 0644);
MODULE_PARM_DESC(mfs_owner_check, "MattXFS slot owner check: 0 off, 1 warn (default), 2 refuse the request");

static void mattx_mfs_slot_report(const char *op, int slot, int sender, int owner, bool served)
{
    if ((unsigned int)slot >= MAX_EXPORT_FILES)
        printk_ratelimited(KERN_WARNING "MattX:[VFS] %s from Node %d: slot %d is out of range (0..%d)\n",
                           op, sender, slot, MAX_EXPORT_FILES - 1);
    else if (owner == -1)
        mattx_dbg("[VFS] %s from Node %d: slot %d is empty (closed already, or never opened)\n", op, sender, slot);
    else if (owner != sender && READ_ONCE(mfs_owner_check))
        printk_ratelimited(KERN_WARNING "MattX:[VFS] %s: slot %d is owned by Node %d, the request came from Node %d (%s)\n",
                           op, slot, owner, sender, served ? "served, mfs_owner_check=1" : "REFUSED, mfs_owner_check=2");
}

// The file of @slot with a reference taken, or NULL
static struct file *mattx_mfs_slot_get(int slot, int sender, const char *op)
{
    struct file *f = NULL;
    int owner = -1;

    spin_lock(&mfs_file_lock);
    if ((unsigned int)slot < MAX_EXPORT_FILES && mfs_open_files[slot]) {
        owner = mfs_open_owner[slot];
        if (owner == sender || READ_ONCE(mfs_owner_check) < 2) {
            f = mfs_open_files[slot];
            get_file(f);
        }
    }
    spin_unlock(&mfs_file_lock);
    if (!f || owner != sender)
        mattx_mfs_slot_report(op, slot, sender, owner, f != NULL);
    return f;
}

// The file of @slot, taken OUT of the table (the caller owns the reference and fput()s it outside the lock), or NULL
static struct file *mattx_mfs_slot_take(int slot, int sender, const char *op)
{
    struct file *f = NULL;
    int owner = -1;

    spin_lock(&mfs_file_lock);
    if ((unsigned int)slot < MAX_EXPORT_FILES && mfs_open_files[slot]) {
        owner = mfs_open_owner[slot];
        if (owner == sender || READ_ONCE(mfs_owner_check) < 2) {
            f = mfs_open_files[slot];
            mfs_open_files[slot] = NULL;
        }
    }
    spin_unlock(&mfs_file_lock);
    if (!f || owner != sender)
        mattx_mfs_slot_report(op, slot, sender, owner, f != NULL);
    return f;
}

#include <linux/version.h>
#include <linux/falloc.h>
#include <linux/hash.h>
#include <linux/log2.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
typedef struct mnt_idmap mattx_idmap_t;
#else
typedef struct user_namespace mattx_idmap_t;
#endif

/*
 * The inode_operations of the Ghost files (issue #67, P3). A Ghost file is a file on the ONE inode that the kernel
 * shares between all its anonymous files (eventfd, epoll, timerfd, pidfd ...); every file has its own dentry, which is
 * how we tell them apart (the name of the dentry is the name given to anon_inode_getfile()). Overwriting i_op of that
 * inode used to take the kernel's own anon-inode operations away from all the other anonymous files of the node:
 * fstat() of an eventfd ended in mattx_fake_getattr() (-EIO), and a setattr fell back to simple_setattr() on the
 * shared inode. Now the kernel's operations are saved when ours are installed, and everything that is not a Ghost
 * file is passed to them.
 */
static const struct inode_operations *mattx_anon_orig_iops;     // the kernel's i_op of the shared anonymous inode
static struct inode *mattx_anon_iops_inode;                     // the inode we changed (a reference is held), for the unload

static bool mattx_dentry_is_ghost(const struct dentry *dentry)
{
    return str_has_prefix(dentry->d_name.name, "mattx_") != 0;      // mattx_vfs_proxy, mattx_epoll_proxy, mattx_pipe_proxy
}

void mattx_ghost_install_iops(struct file *fake_file)
{
    struct inode *inode = fake_file->f_inode;
    const struct inode_operations *cur;

    if (!inode)
        return;
    cur = READ_ONCE(inode->i_op);
    if (cur == &mattx_iops)
        return;

    // Save the kernel's operations BEFORE ours become visible (a racing installer stores the very same pointer)
    smp_store_release(&mattx_anon_orig_iops, cur);
    if (!READ_ONCE(mattx_anon_iops_inode)) {
        ihold(inode);
        if (cmpxchg(&mattx_anon_iops_inode, NULL, inode))
            iput(inode);                // somebody else was first
    }
    WRITE_ONCE(inode->i_op, &mattx_iops);
    mattx_dbg("[GHOST] inode_operations installed (kernel's own: getattr %pS, setattr %pS)\n",
              cur ? cur->getattr : NULL, cur ? cur->setattr : NULL);
}

static void mattx_ghost_uninstall_iops(void)
{
    struct inode *inode = xchg(&mattx_anon_iops_inode, NULL);

    if (!inode)
        return;
    if (READ_ONCE(inode->i_op) == &mattx_iops)
        WRITE_ONCE(inode->i_op, smp_load_acquire(&mattx_anon_orig_iops));       // our ops are about to leave with the module
    iput(inode);
    mattx_dbg("[GHOST] inode_operations of the anonymous inode restored\n");
}

// What the kernel would have done with an anonymous file that is not ours
static int mattx_anon_getattr_chain(mattx_idmap_t *idmap, const struct path *path, struct kstat *stat, u32 request_mask, unsigned int query_flags)
{
    const struct inode_operations *orig = smp_load_acquire(&mattx_anon_orig_iops);

    if (orig && orig->getattr)
        return orig->getattr(idmap, path, stat, request_mask, query_flags);
    generic_fillattr(idmap, request_mask, d_inode(path->dentry), stat);
    return 0;
}

static int mattx_anon_setattr_chain(mattx_idmap_t *idmap, struct dentry *dentry, struct iattr *attr)
{
    const struct inode_operations *orig = smp_load_acquire(&mattx_anon_orig_iops);

    if (orig && orig->setattr)
        return orig->setattr(idmap, dentry, attr);
    return simple_setattr(idmap, dentry, attr);
}

// The Fake File Getattr Operation (Runs on Node 2) ---
static int mattx_fake_getattr(mattx_idmap_t *idmap, const struct path *path, struct kstat *stat, u32 request_mask, unsigned int query_flags) {
    struct file *file = NULL;
    struct mattx_fake_fd_info *fd_info = NULL;
    struct mattx_sys_statx_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    pid_t my_pid = current->pid;
    int i;
    int ret_error = -EIO;

    // An eventfd, an epoll fd ... of this node: not our business
    if (!mattx_dentry_is_ghost(path->dentry))
        return mattx_anon_getattr_chain(idmap, path, stat, request_mask, query_flags);

    // We need to find the file associated with this dentry to get the private_data
    // Since this is an anonymous inode, we can check if it belongs to current process
    rcu_read_lock();
    if (current->files) {
        struct fdtable *fdt = files_fdtable(current->files);
        for (i = 0; i < fdt->max_fds; i++) {
            file = rcu_dereference(fdt->fd[i]);
            if (file && file->f_path.dentry == path->dentry && file->f_op == &mattx_fops) {
                fd_info = file->private_data;
                break;
            }
        }
    }
    rcu_read_unlock();

    if (!fd_info) return -EIO;
    link = READ_ONCE(cluster_map[fd_info->home_node]);
    if (!link) return -EIO;

    // 0063: the thread that asks waits on its own ticket. The old per-guest slot was found by the TGID of the caller,
    // which a forked child of the Surrogate (its own TGID: bash's pipeline, glibc's fstat() of stdout) never has:
    // it attached no wait queue, nobody woke it, it slept for ever (issue #87).
    t = mattx_ticket_add(fd_info->orig_pid, fd_info->home_node, sizeof(struct statx));
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = fd_info->orig_pid;
    req.fd = fd_info->remote_fd;
    req.mask = request_mask;
    req.flags = query_flags;
    req.req_id = t->req_id;

    mattx_dbg("[WORMHOLE] Surrogate %d requesting GETATTR for FD %u (req %u). Sleeping...\n", my_pid, req.fd, req.req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_STATX_REQ, &req, sizeof(req)) < 0) {
        ret_error = -EIO;
        goto out;
    }

    // Sleep until the home node replies; interrupted (signal, freeze of a migration or recall) the wait sends the CANCEL
    // and still hands back the real result (a stat consumes nothing, so -EINTR is restarted, not shown to the application)
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        ret_error = mattx_ticket_errno(-EINTR);
        goto out;
    }
    ret_error = (int)mattx_ticket_errno(t->retval);

    if (ret_error == 0) {
        const struct statx *s = t->data;

        if (!s || t->data_len < sizeof(*s)) {
            ret_error = -EBADF;
        } else {
            // Manually convert statx back to kstat for the VFS layer
            stat->result_mask = s->stx_mask;
            stat->blksize = s->stx_blksize;
            stat->attributes = s->stx_attributes;
            stat->nlink = s->stx_nlink;
            stat->uid = make_kuid(current_user_ns(), s->stx_uid);
            stat->gid = make_kgid(current_user_ns(), s->stx_gid);
            stat->mode = s->stx_mode;
            stat->ino = s->stx_ino;
            stat->size = s->stx_size;
            stat->blocks = s->stx_blocks;
            stat->attributes_mask = s->stx_attributes_mask;
            stat->atime.tv_sec = s->stx_atime.tv_sec;
            stat->atime.tv_nsec = s->stx_atime.tv_nsec;
            stat->btime.tv_sec = s->stx_btime.tv_sec;
            stat->btime.tv_nsec = s->stx_btime.tv_nsec;
            stat->ctime.tv_sec = s->stx_ctime.tv_sec;
            stat->ctime.tv_nsec = s->stx_ctime.tv_nsec;
            stat->mtime.tv_sec = s->stx_mtime.tv_sec;
            stat->mtime.tv_nsec = s->stx_mtime.tv_nsec;
            stat->rdev = MKDEV(s->stx_rdev_major, s->stx_rdev_minor);
            stat->dev = MKDEV(s->stx_dev_major, s->stx_dev_minor);
        }
    }

out:
    mattx_dbg("[WORMHOLE] Surrogate %d woke up! GETATTR result: %d (Size: %lld, req %u).\n", my_pid, ret_error,
              ret_error ? 0LL : (long long)stat->size, req.req_id);
    mattx_ticket_del(t);
    return ret_error;
}

/*
 * setattr on a Ghost file (issue #67, P3). Without a .setattr the kernel's simple_setattr() changed the shared
 * anonymous inode and returned 0: nothing happened at the home node, and the bogus size / mode stayed on the shared
 * inode. ftruncate() comes with the open file (ATTR_FILE), fchmod() / fchown() / futimens() with the dentry (every
 * Ghost file has its own, see above): the fd_info names the Deputy's file, which is changed at the home node
 * (SYS_FSETATTR_REQ: size, mode, owner, times). Note that the kernel holds the inode lock of the SHARED anonymous
 * inode meanwhile: Ghost setattrs of one node are serialised.
 */
static int mattx_fake_setattr(mattx_idmap_t *idmap, struct dentry *dentry, struct iattr *attr)
{
    struct mattx_fake_fd_info fi = {};
    bool ghost = false;
    int i;

    if (!mattx_dentry_is_ghost(dentry))
        return mattx_anon_setattr_chain(idmap, dentry, attr);

    if ((attr->ia_valid & ATTR_FILE) && attr->ia_file && attr->ia_file->f_op == &mattx_fops) {
        struct mattx_fake_fd_info *p = attr->ia_file->private_data;

        if (p) {
            fi = *p;
            ghost = true;
        }
    } else {
        // No file given: find the Ghost file of the caller that owns this dentry (every file has its own dentry)
        rcu_read_lock();
        if (current->files) {
            struct fdtable *fdt = files_fdtable(current->files);

            for (i = 0; i < fdt->max_fds; i++) {
                struct file *file = rcu_dereference(fdt->fd[i]);

                if (file && file->f_path.dentry == dentry && file->f_op == &mattx_fops && file->private_data) {
                    fi = *(struct mattx_fake_fd_info *)file->private_data;
                    ghost = true;
                    break;
                }
            }
        }
        rcu_read_unlock();
    }
    if (!ghost)
        return -EOPNOTSUPP;             // a mattx proxy file that is not ours to change

    mattx_dbg("[GHOST] SETATTR valid 0x%x (size %lld) on FD %u of PID %u (Node %d)\n", attr->ia_valid, (long long)attr->ia_size,
              fi.remote_fd, fi.orig_pid, fi.home_node);
    return mattx_wormhole_fsetattr(fi.orig_pid, fi.home_node, fi.remote_fd, attr);
}

const struct inode_operations mattx_iops = {
    .getattr = mattx_fake_getattr,
    .setattr = mattx_fake_setattr,
};

// --- NEW: The Fake File LSeek Operation (Runs on Node 2) ---
static loff_t mattx_fake_llseek(struct file *file, loff_t offset, int whence) {
    struct mattx_fake_fd_info *fd_info = file->private_data;
    struct mattx_sys_lseek_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    pid_t my_pid = current->pid;
    loff_t ret_offset;

    if (!fd_info) return -EIO;
    link = READ_ONCE(cluster_map[fd_info->home_node]);
    if (!link) return -EIO;

    // 0063: own ticket (see mattx_fake_getattr(): a forked child of the Surrogate never found the per-guest slot)
    t = mattx_ticket_add(fd_info->orig_pid, fd_info->home_node, 0);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = fd_info->orig_pid;
    req.fd = fd_info->remote_fd;
    req.offset = offset;
    req.whence = whence;
    req.req_id = t->req_id;

    mattx_dbg("[WORMHOLE] Surrogate %d seeking FD %u (offset %lld, whence %d, req %u). Sleeping...\n", my_pid, req.fd, offset, whence, req.req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_LSEEK_REQ, &req, sizeof(req)) < 0) {
        ret_offset = -EIO;
        goto out;
    }

    // Sleep until the home node replies (interrupted: CANCEL, and the real result if it was already there)
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        ret_offset = mattx_ticket_errno(-EINTR);
        goto out;
    }
    ret_offset = mattx_ticket_errno(t->retval);

    // Update local f_pos
    if (ret_offset >= 0) {
        file->f_pos = ret_offset;
    }

out:
    mattx_dbg("[WORMHOLE] Surrogate %d woke up! Seek result: %lld (req %u).\n", my_pid, ret_offset, req.req_id);
    mattx_ticket_del(t);
    return ret_offset;
}

/*
 * FSYNC (Surrogate side, issue #67, P2): the thread that called fsync() waits for the real result on its
 * own ticket. It used to share the per-guest slot (rpc_done / rpc_wq / rpc_fsync_res) with every other
 * proxied call of the process: an fsync that was interrupted left its late reply behind, and that reply
 * answered the NEXT call of any thread. The kprobe fallback also froze the whole thread group.
 *
 * Called in process context of the calling thread: from mattx_fake_fsync() below (fsync, fdatasync and
 * sync_file_range style callers all arrive through ->fsync) and from the task_work of the fsync()
 * kretprobe (mattx_fsync_tw_fn in mattx_hooks.c). The home node cannot abort a flush that is under way:
 * an interruption sends the generic CANCEL and the home node answers with the real result if the flush
 * finishes soon, otherwise the caller returns -EINTR (allowed by POSIX) and the late reply is dropped.
 */
int mattx_wormhole_fsync(u32 orig_pid, int home_node, u32 remote_fd, loff_t start, loff_t end, int datasync)
{
    struct mattx_sys_fsync_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    pid_t my_pid = current->pid;
    int ret;

    if (home_node < 0 || home_node >= MAX_NODES) return -EIO;
    link = READ_ONCE(cluster_map[home_node]);
    if (!link) return -EIO;

    // Only THIS thread waits, on its own ticket: no shared per-guest slot, no wake-up mix-ups
    t = mattx_ticket_add(orig_pid, home_node, 0);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = orig_pid;
    req.fd = remote_fd;
    req.start = start;
    req.end = end;
    req.datasync = datasync;
    req.req_id = t->req_id;

    mattx_dbg("[WORMHOLE] Surrogate %d requesting FSYNC for FD %u (datasync %d, req %u). Sleeping...\n", my_pid, req.fd, datasync, req.req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FSYNC_REQ, &req, sizeof(req)) < 0) {
        ret = -EIO;
        goto out;
    }

    // Sleep until Node 1 replies. If we are interrupted (signal, freeze of a migration or recall)
    // the wait cancels the request and still hands back the real result if the flush finished meanwhile.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        ret = mattx_ticket_errno(-EINTR);       // 0036a: restarted, not shown to the application
        goto out;
    }
    ret = (int)mattx_ticket_errno(t->retval);

out:
    mattx_dbg("[WORMHOLE] Surrogate %d woke up! FSYNC result: %d (req %u).\n", my_pid, ret, req.req_id);
    mattx_ticket_del(t);
    return ret;
}
EXPORT_SYMBOL(mattx_wormhole_fsync);

// --- NEW: The Fake File FSync Operation (Runs on Node 2) ---
static int mattx_fake_fsync(struct file *file, loff_t start, loff_t end, int datasync) {
    struct mattx_fake_fd_info *fd_info = file->private_data;

    if (!fd_info || !cluster_map[fd_info->home_node]) return -EIO;

    return mattx_wormhole_fsync(fd_info->orig_pid, fd_info->home_node, fd_info->remote_fd, start, end, datasync);
}

/*
 * FLOCK (Surrogate side, issue #67, P3): flock() on a Ghost file. Without a .flock fop the kernel recorded the lock
 * on the anonymous inode of the Ghost file: it excluded nobody, neither another node nor the native processes of
 * the home node. Now the lock is taken on the Deputy's real file, on the home node (SYS_FLOCK_REQ), so a Surrogate
 * and a native process, or two Surrogates, exclude each other like two processes on one machine. The thread waits
 * on its own ticket; interrupted (signal, freeze of a migration or recall) it sends the generic CANCEL and returns
 * -ERESTARTSYS unless the final answer is already there (a lock granted at the moment of the cancel is the real
 * result). The Surrogate kernel records nothing locally: the lock goes with the Deputy's file (CLOSE_REQ).
 */
int mattx_wormhole_flock(u32 orig_pid, int home_node, u32 remote_fd, int cmd, int type)
{
    struct mattx_sys_flock_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    int ret;

    if (home_node < 0 || home_node >= MAX_NODES) return -EIO;
    link = READ_ONCE(cluster_map[home_node]);
    if (!link)
        return type == F_UNLCK ? 0 : -EIO;     // the home node is gone, and its locks with it

    t = mattx_ticket_add(orig_pid, home_node, 0);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = orig_pid;
    req.fd = remote_fd;
    req.req_id = t->req_id;
    req.cmd = cmd;
    req.type = type;

    mattx_dbg("[WORMHOLE] Surrogate %d requesting FLOCK cmd %d type %d for FD %u (req %u). Sleeping...\n",
              current->pid, cmd, type, remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FLOCK_REQ, &req, sizeof(req)) < 0)
        ret = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        ret = (int)mattx_ticket_errno(-EINTR);  // not granted: restart the system call (0039a: only if a signal / task_work is pending)
    else
        ret = (int)mattx_ticket_errno(t->retval);   // 0039a: the final answer of a cancelled request is -EINTR: restart

    mattx_dbg("[WORMHOLE] Surrogate %d woke up! FLOCK result: %d (req %u).\n", current->pid, ret, req.req_id);
    mattx_ticket_del(t);
    return ret;
}
EXPORT_SYMBOL(mattx_wormhole_flock);

/*
 * FSETATTR (Surrogate side, issue #67, P3): ftruncate() / fchmod() / fchown() / futimens() of a Ghost file, see
 * mattx_fake_setattr(). The thread waits on its own ticket; interrupted (signal, migration freeze) it returns
 * -ERESTARTSYS unless the final answer is already there (all of these changes are idempotent).
 */
int mattx_wormhole_fsetattr(u32 orig_pid, int home_node, u32 remote_fd, const struct iattr *attr)
{
    struct mattx_sys_fsetattr_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    int ret;

    if ((attr->ia_valid & ATTR_SIZE) && attr->ia_size < 0) return -EINVAL;

    memset(&req, 0, sizeof(req));
    req.a.valid = mattx_setattr_valid_from_iattr(attr, &req.a);
    if (!req.a.valid) return 0;                 // nothing for the home node (only "now" times with a size, ctime ...)

    if (home_node < 0 || home_node >= MAX_NODES) return -EIO;
    link = READ_ONCE(cluster_map[home_node]);
    if (!link) return -EIO;

    t = mattx_ticket_add(orig_pid, home_node, 0);
    if (!t) return -ENOMEM;

    req.orig_pid = orig_pid;
    req.fd = remote_fd;
    req.req_id = t->req_id;

    mattx_dbg("[WORMHOLE] Surrogate %d requesting FSETATTR valid 0x%x (size %lld) for FD %u (req %u). Sleeping...\n",
              current->pid, req.a.valid, (long long)req.a.size, remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FSETATTR_REQ, &req, sizeof(req)) < 0)
        ret = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        ret = (int)mattx_ticket_errno(-EINTR);      // 0039b: -ERESTARTSYS only if a signal / task_work is pending
    else
        ret = (int)mattx_ticket_errno(t->retval);   // 0039b: the final answer of a cancelled request is -EINTR: restart

    mattx_dbg("[WORMHOLE] Surrogate %d woke up! FSETATTR result: %d (req %u).\n", current->pid, ret, req.req_id);
    mattx_ticket_del(t);
    return ret;
}
EXPORT_SYMBOL(mattx_wormhole_fsetattr);

/*
 * FALLOCATE (Surrogate side, issue #67, P3): fallocate() / posix_fallocate() of a Ghost file. The thread waits on its own
 * ticket. COLLAPSE_RANGE / INSERT_RANGE cannot be done twice: interrupted they return -EINTR (the application must look),
 * every other mode restarts the system call with -ERESTARTSYS.
 */
int mattx_wormhole_fallocate(u32 orig_pid, int home_node, u32 remote_fd, int mode, loff_t offset, loff_t len)
{
    struct mattx_sys_fallocate_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    int ret;

    if (home_node < 0 || home_node >= MAX_NODES) return -EIO;
    link = READ_ONCE(cluster_map[home_node]);
    if (!link) return -EIO;

    t = mattx_ticket_add(orig_pid, home_node, 0);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = orig_pid;
    req.fd = remote_fd;
    req.req_id = t->req_id;
    req.mode = mode;
    req.offset = offset;
    req.len = len;

    mattx_dbg("[WORMHOLE] Surrogate %d requesting FALLOCATE mode 0x%x off %lld len %lld for FD %u (req %u). Sleeping...\n",
              current->pid, mode, (long long)offset, (long long)len, remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FALLOCATE_REQ, &req, sizeof(req)) < 0)
        ret = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        ret = (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)) ? -EINTR : (int)mattx_ticket_errno(-EINTR);
    else if (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE))
        ret = (int)t->retval;                       // 0039c: cannot be done twice, the -EINTR stays visible
    else
        ret = (int)mattx_ticket_errno(t->retval);   // 0039c: the final answer of a cancelled request is -EINTR: restart

    mattx_dbg("[WORMHOLE] Surrogate %d woke up! FALLOCATE result: %d (req %u).\n", current->pid, ret, req.req_id);
    mattx_ticket_del(t);
    return ret;
}
EXPORT_SYMBOL(mattx_wormhole_fallocate);

static long mattx_fake_fallocate(struct file *file, int mode, loff_t offset, loff_t len)
{
    struct mattx_fake_fd_info *fd_info = file->private_data;

    if (!fd_info) return -EIO;
    return mattx_wormhole_fallocate(fd_info->orig_pid, fd_info->home_node, fd_info->remote_fd, mode, offset, len);
}

static int mattx_fake_flock(struct file *file, int cmd, struct file_lock *fl)
{
    struct mattx_fake_fd_info *fd_info = file->private_data;

    if (!fd_info) return -EIO;
    return mattx_wormhole_flock(fd_info->orig_pid, fd_info->home_node, fd_info->remote_fd, cmd, fl->c.flc_type);
}

// --- NEW: The Fake File Read Operation (Runs on Node 2) ---
/*
 * One READ_REQ on a ticket of its own (issue #67, P2). The bytes go to buf (read(2)) or, for readv / preadv /
 * sendfile / splice (issue #67, P3), straight into the iov_iter. positional: preadv, read at ppos and leave the
 * file position of the Deputy's file alone. The caller advances its own position.
 */
static ssize_t mattx_fake_read_chunk(struct mattx_fake_fd_info *fd_info, size_t count, bool positional, loff_t ppos,
                                     char __user *buf, struct iov_iter *to)
{
    struct mattx_sys_read_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    pid_t my_pid = current->pid;
    ssize_t ret;

    // Cap one request (0034: 1 MB instead of 4096). The home node still answers with at most 4096 bytes for
    // pipes / sockets / ttys, whatever is asked here.
    size_t to_read = min_t(size_t, count, MATTX_SYS_READ_MAX);

    if (!fd_info || fd_info->home_node < 0 || fd_info->home_node >= MAX_NODES) return -EIO;
    link = READ_ONCE(cluster_map[fd_info->home_node]);
    if (!link) return -EIO;

    // Only THIS thread waits, on its own ticket: no shared per-guest slot, no wake-up mix-ups
    t = mattx_ticket_add(fd_info->orig_pid, fd_info->home_node, to_read);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = fd_info->orig_pid;
    req.fd = fd_info->remote_fd;
    req.count = to_read;
    req.req_id = t->req_id;
    req.flags = positional ? MATTX_READ_POSITIONAL : 0;
    req.pos = positional ? ppos : 0;

    mattx_dbg("[WORMHOLE] Surrogate %d requesting %zu bytes from FD %u%s (req %u). Sleeping...\n", my_pid, to_read, req.fd,
              positional ? " at a given offset" : "", req.req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_READ_REQ, &req, sizeof(req)) < 0) {
        ret = -EIO;
        goto out;
    }

    // Sleep until Node 1 replies. If we are interrupted (signal, freeze of a migration or recall)
    // the wait cancels the request and still hands back the bytes if the read had already happened.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        ret = mattx_ticket_errno(-EINTR);       // 0036a: restarted, not shown to the application
        goto out;
    }

    ret = mattx_ticket_errno(t->retval);        // 0036a: the final answer of a cancelled read is -EINTR
    if (ret > 0) {
        if (!t->data || (size_t)ret > t->data_len) {
            ret = -EIO;
        } else if (to) {
            if (copy_to_iter(t->data, ret, to) != (size_t)ret)
                ret = -EFAULT;
        } else if (copy_to_user(buf, t->data, ret)) {
            ret = -EFAULT;
        }
    }

out:
    mattx_dbg("[WORMHOLE] Surrogate %d woke up! Read %zd bytes (req %u).\n", my_pid, ret, req.req_id);
    mattx_ticket_del(t);
    return ret;
}

/*
 * A read of any size on a proxy fd (read, pread64, readv, preadv, ...). One request carries at most MATTX_SYS_READ_MAX
 * bytes; a regular file at home answers a full chunk, so the next chunk is asked for until count is served, a reply is
 * short (EOF) or an error comes. A pipe / socket / tty answers 4096 bytes at most, so a reply is never a full chunk
 * there and this never sends a second request that could block: it behaves exactly like one plain read().
 * After a partial result the bytes read so far are returned (POSIX), the error is seen by the next call.
 * Only the first chunk may wait for data of the caller's choosing; the others are plain file reads.
 */
static ssize_t mattx_fake_read_one(struct mattx_fake_fd_info *fd_info, size_t count, bool positional, loff_t ppos,
                                   char __user *buf, struct iov_iter *to)
{
    size_t done = 0;

    for (;;) {
        size_t want = min_t(size_t, count - done, MATTX_SYS_READ_MAX);
        ssize_t ret = mattx_fake_read_chunk(fd_info, want, positional, ppos + done, buf ? buf + done : NULL, to);

        if (ret < 0)
            return done ? (ssize_t)done : ret;
        done += ret;
        if (ret != MATTX_SYS_READ_MAX || done >= count)
            break;          // short reply (EOF, pipe, ...), or everything served
    }
    return done;
}

/*
 * Plain (stream) or positional? A proxy file has to tell read(2)/readv(2)/write(2)/writev(2) (they use and advance the
 * file position of the Deputy's file) from pread64/preadv/pwrite64/pwritev (they carry their own offset, the Deputy's
 * position must not move). ksys_read()/ksys_write()/vfs_readv()... pass a COPY of f_pos, so the address of f_pos never
 * tells (the 2> log of a migrated process was once overwritten from byte 0), and comparing the copy with f_pos is racy:
 * a proxy is an anon_inode file without FMODE_ATOMIC_POS (no f_pos_lock), so when two threads write() the same fd the copy of
 * the one that lost the race differs from f_pos by what the other one has written, and that plain write() was taken for a
 * pwrite64() at a stale offset (#80 review, 0034d).
 *
 * The syscall number is therefore authoritative whenever the call comes from one of the eight syscalls above. Everything
 * else (sendfile/splice/copy_file_range with an explicit offset, io_uring, 32 bit compat, no syscall at all) keeps the
 * comparison: there the caller itself chose the offset and the copy is not a snapshot of a shared position.
 */
enum mattx_pos_mode { MATTX_POS_UNKNOWN, MATTX_POS_STREAM, MATTX_POS_EXPLICIT };

static enum mattx_pos_mode mattx_syscall_pos_mode(bool write)
{
#if defined(__NR_read) && defined(__NR_pread64) && defined(__NR_readv) && defined(__NR_preadv) && defined(__NR_preadv2) && \
    defined(__NR_write) && defined(__NR_pwrite64) && defined(__NR_writev) && defined(__NR_pwritev) && defined(__NR_pwritev2)
    struct pt_regs *regs = task_pt_regs(current);
    int nr;

    if (!regs || in_compat_syscall())
        return MATTX_POS_UNKNOWN;       // the 32 bit numbers are not these ones
    nr = syscall_get_nr(current, regs);

    if (write) {
        if (nr == __NR_write || nr == __NR_writev)
            return MATTX_POS_STREAM;
        if (nr == __NR_pwrite64 || nr == __NR_pwritev)
            return MATTX_POS_EXPLICIT;
    } else {
        if (nr == __NR_read || nr == __NR_readv)
            return MATTX_POS_STREAM;
        if (nr == __NR_pread64 || nr == __NR_preadv)
            return MATTX_POS_EXPLICIT;
    }
    if (nr == (write ? __NR_pwritev2 : __NR_preadv2)) {
        unsigned long args[6];

        syscall_get_arguments(current, regs, args);
        // glibc / python: an offset of -1 means "current position" (a plain readv/writev with flags)
        return args[3] == (unsigned long)-1 ? MATTX_POS_STREAM : MATTX_POS_EXPLICIT;
    }
#endif
    return MATTX_POS_UNKNOWN;
}

// The scalar ->read/->write (read(2), write(2), pread64(), pwrite64(), and the callers of "unknown" kind)
static bool mattx_scalar_is_positional(struct file *file, const loff_t *pos, bool write)
{
    enum mattx_pos_mode mode;

    if (!pos || pos == &file->f_pos)
        return false;
    mode = mattx_syscall_pos_mode(write);
    if (mode == MATTX_POS_STREAM) {
        if (*pos != file->f_pos)
            mattx_dbg("[POS] plain %s on a shared proxy fd: f_pos moved under us (copy %lld, f_pos %lld), stays stream\n",
                      write ? "write" : "read", (long long)*pos, (long long)file->f_pos);
        return false;
    }
    if (mode == MATTX_POS_EXPLICIT)
        return true;
    return *pos != file->f_pos;
}

// The iov_iter variants (readv/writev/preadv/pwritev, sendfile, splice): ki_pos is a copy of f_pos for readv/writev
// (see above), the offset of the caller for preadv/pwritev, sendfile(offset) and friends.
static bool mattx_iter_is_positional(struct kiocb *iocb, bool write)
{
    enum mattx_pos_mode mode = mattx_syscall_pos_mode(write);

    if (mode == MATTX_POS_STREAM) {
        if (iocb->ki_pos != iocb->ki_filp->f_pos)
            mattx_dbg("[POS] plain %sv on a shared proxy fd: f_pos moved under us (copy %lld, f_pos %lld), stays stream\n",
                      write ? "write" : "read", (long long)iocb->ki_pos, (long long)iocb->ki_filp->f_pos);
        return false;
    }
    if (mode == MATTX_POS_EXPLICIT)
        return true;
    return iocb->ki_pos != iocb->ki_filp->f_pos;
}

static void mattx_fake_consume(struct file *file, __poll_t bits)
{
    struct mattx_fake_fd_info *fd_info = file->private_data;

    if (fd_info)
        mattx_gpoll_consume(fd_info->orig_pid, fd_info->remote_fd, bits);
}

static ssize_t mattx_fake_read(struct file *file, char __user *buf, size_t count, loff_t *pos) {
    bool positional = mattx_scalar_is_positional(file, pos, false);
    ssize_t ret = mattx_fake_read_one(file->private_data, count, positional, positional ? *pos : 0, buf, NULL);

    mattx_fake_consume(file, MATTX_POLL_IN_BITS);

    if (ret > 0 && pos)
        *pos += ret; // Advance the file position!
    return ret;
}

// readv / preadv / sendfile / splice (read(2) keeps the scalar fop). preadv() passes its own offset: ki_pos then
// differs from the file position (read(2) and readv() start at f_pos), so it is read THERE and f_pos stays.
static ssize_t mattx_fake_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
    struct file *file = iocb->ki_filp;
    bool positional = mattx_iter_is_positional(iocb, false);
    ssize_t ret;

    if (!iov_iter_count(to))
        return 0;
    ret = mattx_fake_read_one(file->private_data, iov_iter_count(to), positional, iocb->ki_pos, NULL, to);
    mattx_fake_consume(file, MATTX_POLL_IN_BITS);
    if (ret > 0)
        iocb->ki_pos += ret;
    return ret;
}

/*
 * WRITE (Surrogate side, issue #67 P2): the thread that called write() waits for the real result on its
 * own ticket. It used to be fire-and-forget: the Surrogate was told "written" before anything happened, so
 * EPIPE / EAGAIN / EBADF never reached the application, a full pipe could not slow the writer down
 * (the home node queued without limit) and one blocked write held up every forwarded write of the node.
 *
 * Called in process context of the writing thread, from mattx_fake_write() below (the write() of a Ghost
 * file). A blocking write writes everything (chunk by chunk); it stops early on an error, an interruption, or a short write (non-blocking file).
 */
// One request of at most MATTX_WRITE_CHUNK bytes. Bytes written (0 .. chunk) or -errno; -EINTR: interrupted
// before anything was written.
static long mattx_wormhole_write_one(u32 orig_pid, int home_node, u32 remote_fd, struct iov_iter *from, size_t chunk,
                                     bool positional, loff_t pos)
{
    struct mattx_sys_write_req *req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    link = READ_ONCE(cluster_map[home_node]);
    if (!link)
        return -EIO;

    req = kmalloc(sizeof(*req) + chunk, GFP_KERNEL);
    if (!req)
        return -ENOMEM;

    if (chunk && copy_from_iter(req->data, chunk, from) != chunk) {
        kfree(req);
        return -EFAULT;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(orig_pid, home_node, 0);
    if (!t) {
        kfree(req);
        return -ENOMEM;
    }

    req->orig_pid = orig_pid;
    req->fd = remote_fd;
    req->req_id = t->req_id;
    req->len = chunk;
    req->flags = positional ? MATTX_WRITE_POSITIONAL : 0;
    req->pad = 0;
    req->pos = positional ? pos : 0;

    mattx_dbg("[RPC] Thread %d: %s(fd=%u, %zu bytes%s) as req %u, sleeping on its own ticket...\n", current->pid,
              positional ? "pwrite" : "write", remote_fd, chunk, positional ? ", at a given offset" : "", t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_WRITE_REQ, req, sizeof(*req) + chunk) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: WRITE_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands
    // back the bytes if the home node had already written them; otherwise the system call is restarted (0036a).
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = mattx_ticket_errno(t->retval);
        if (ret > (long)chunk)
            ret = -EIO;         // more than we sent: protocol error
    } else {
        ret = mattx_ticket_errno(-EINTR);
    }

done:
    mattx_ticket_del(t);
    kfree(req);
    return ret;
}

/*
 * The bytes come from an iov_iter: ONE iterator, so a writev() is cut into requests of MATTX_WRITE_CHUNK bytes that
 * are not bounded by the segments (a writev() of small pieces is one request, not one per piece: atomic for
 * everything up to a chunk). positional (pwrite64 / pwritev): written at pos + the bytes already written, the file
 * position of the Deputy's file stays.
 */
static ssize_t mattx_wormhole_write_iter(u32 orig_pid, int home_node, u32 remote_fd, struct iov_iter *from,
                                         bool positional, loff_t pos)
{
    size_t total = 0;

    if (home_node < 0 || home_node >= MAX_NODES)
        return -EIO;

    do {
        size_t chunk = min_t(size_t, iov_iter_count(from), MATTX_WRITE_CHUNK);
        long r = mattx_wormhole_write_one(orig_pid, home_node, remote_fd, from, chunk, positional, pos + total);

        if (r < 0) {
            if (r == -EPIPE)
                send_sig(SIGPIPE, current, 0);  // the SIGPIPE of the real write(2) goes to the writing thread
            return total ? (ssize_t)total : r;  // bytes already written win over the error
        }
        total += r;
        if ((size_t)r < chunk) {
            iov_iter_revert(from, chunk - r);   // short: what was not written stays in the iterator
            break;                              // non-blocking file, full buffer, nothing more fits
        }
    } while (iov_iter_count(from));

    mattx_dbg("[RPC] Illusion Complete! write(fd=%u) returned %zu (thread %d)\n", remote_fd, total, current->pid);
    return total;
}

// positional (pwrite64): written at pos + the bytes already written, the file position of the Deputy's file stays
ssize_t mattx_wormhole_write(u32 orig_pid, int home_node, u32 remote_fd, const char __user *ubuf, size_t count,
                             bool positional, loff_t pos)
{
    struct iov_iter from;
    int err = import_ubuf(ITER_SOURCE, (void __user *)ubuf, count, &from);

    if (err)
        return err;
    return mattx_wormhole_write_iter(orig_pid, home_node, remote_fd, &from, positional, pos);
}

static ssize_t mattx_fake_write(struct file *file, const char __user *buf, size_t count, loff_t *pos) {
    struct mattx_fake_fd_info *fd_info = file->private_data;
    ssize_t ret;

    // pwrite64() calls us with the offset of the caller: it must be written THERE, not at the position of the
    // Deputy's file, and that position must stay where it is (write(2) must NOT be taken for it, see above)
    bool positional = mattx_scalar_is_positional(file, pos, true);

    if (!fd_info || !cluster_map[fd_info->home_node]) return count; 

    ret = mattx_wormhole_write(fd_info->orig_pid, fd_info->home_node, fd_info->remote_fd, buf, count,
                               positional, positional ? *pos : 0);
    mattx_fake_consume(file, MATTX_POLL_OUT_BITS);
    if (ret > 0 && pos)
        *pos += ret;
    return ret;
}

// writev / pwritev / sendfile / splice (write(2) keeps the scalar fop). Like mattx_fake_read_iter(): pwritev()
// passes its own offset (ki_pos != f_pos); it is written THERE and the Deputy's file position stays.
static ssize_t mattx_fake_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
    struct file *file = iocb->ki_filp;
    struct mattx_fake_fd_info *fd_info = file->private_data;
    bool positional = mattx_iter_is_positional(iocb, true);
    ssize_t ret;

    if (!fd_info || fd_info->home_node < 0 || fd_info->home_node >= MAX_NODES || !READ_ONCE(cluster_map[fd_info->home_node]))
        return -EIO;
    ret = mattx_wormhole_write_iter(fd_info->orig_pid, fd_info->home_node, fd_info->remote_fd, from,
                                    positional, positional ? iocb->ki_pos : 0);
    mattx_fake_consume(file, MATTX_POLL_OUT_BITS);
    if (ret > 0)
        iocb->ki_pos += ret;
    return ret;
}

static int mattx_fake_release(struct inode *inode, struct file *file) {
    struct mattx_fake_fd_info *fd_info = file->private_data;
    struct mattx_sys_close_req req;

    mattx_gpoll_release(file);      // 0078: DISARM goes out before the CLOSE

    if (fd_info) {
        bool is_migrating = false;
        bool owner_gone = true;

        // 0060 (issue #87): decide by the file's OWNER (the Surrogate of fd_info->orig_pid), not by
        // the task that drops the last reference. A child of a Surrogate (fork without any hook)
        // holds the same ghost files; if it outlives the Surrogate (recall, exit) it is not in the
        // guest_registry at all. Looking up current->tgid found nothing, so its release sent a
        // CLOSE_REQ that closed the REAL fd of the Deputy that is back home.
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == fd_info->orig_pid &&
                guest_registry[i].home_node == fd_info->home_node) {
                owner_gone = false;
                is_migrating = guest_registry[i].is_migrating;
                break;
            }
        }
        spin_unlock(&guest_lock);

        if (owner_gone) {
            mattx_dbg("[WORMHOLE] Orphan release: the Surrogate of PID %u (Node %d) is gone. CLOSE of Remote FD %u NOT sent (the Deputy's fd stays alone).\n",
                      fd_info->orig_pid, fd_info->home_node, fd_info->remote_fd);
        } else if (cluster_map[fd_info->home_node] && !is_migrating) {
            req.orig_pid = fd_info->orig_pid;
            req.remote_fd = fd_info->remote_fd;

            mattx_dbg("[WORMHOLE] Surrogate closed FD %u. Sending CLOSE_REQ to Node %d...\n", req.remote_fd, fd_info->home_node);
            mattx_comm_send(cluster_map[fd_info->home_node], MATTX_MSG_SYS_CLOSE_REQ, &req, sizeof(req));
        } else if (is_migrating) {
            mattx_dbg("[WORMHOLE] Surrogate is migrating! Shielding Remote FD %u from closure.\n", fd_info->remote_fd);
        }
        kfree(fd_info);
    }
    return 0;
}

// "Yes, this Fake FD is always ready for read/write!" - THE PACIFIER!
// When the app actually tries to read/write, our Kprobes will intercept it
// and do the real blocking over the TCP Wormhole!
static __poll_t mattx_fake_poll(struct file *file, struct poll_table_struct *wait) {
    struct mattx_fake_fd_info *fd_info = file->private_data;

    // 0078/0080: tell the truth. MattXFS export slots are regular files, they stay "always ready".
    if (fd_info && fd_info->remote_fd < MATTX_MFS_FD_BASE)
        return mattx_gpoll_poll(file, wait);

    return EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP;
}


const struct file_operations mattx_fops = {
    .llseek = mattx_fake_llseek,
    .fsync = mattx_fake_fsync,
    .fallocate = mattx_fake_fallocate,
    .flock = mattx_fake_flock,
    .read = mattx_fake_read,
    .write = mattx_fake_write,
    .read_iter = mattx_fake_read_iter,
    .write_iter = mattx_fake_write_iter,
    .splice_read = copy_splice_read,
    .splice_write = iter_file_splice_write,
    .poll = mattx_fake_poll, // THE PACIFIER!
    .release = mattx_fake_release,
    .owner = THIS_MODULE,
};

// --- Network Handlers for File I/O ---


/*
 * kernel_write() refuses files that have no ->write_iter, and an eventfd only has a plain
 * ->write (kernel: "kernel write not supported for file [eventfd]", -EINVAL). A Surrogate's
 * write() to an eventfd that lives on the home node was therefore dropped there, the eventfd
 * never became readable, and whoever epoll_wait()ed on it never woke up (mattx#14).
 * Signal the eventfd through its own interface instead.
 */
static ssize_t mattx_wormhole_kernel_write(struct file *file, const void *buf, size_t len, loff_t *pos)
{
    if (file->f_op && file->f_op->write && !file->f_op->write_iter) {
        struct eventfd_ctx *ctx = eventfd_ctx_fileget(file);

        if (!IS_ERR(ctx)) {
            u64 val, n;

            if (len < sizeof(val)) {
                eventfd_ctx_put(ctx);
                return -EINVAL;
            }
            memcpy(&val, buf, sizeof(val));
            if (val == U64_MAX) {
                eventfd_ctx_put(ctx);
                return -EINVAL;
            }
            // eventfd_signal() adds 1; a reader only cares that the counter is non-zero, so
            // a large increment is capped (the exact total is not reproduced).
            for (n = 0; n < min_t(u64, val, 1024); n++)
                eventfd_signal(ctx);
            eventfd_ctx_put(ctx);
            return sizeof(val);
        }
    }
    return kernel_write(file, buf, len, pos);
}

/*
 * FORWARDED WRITES (MATTX_MSG_SYSCALL_FWD)
 *
 * A Surrogate's write() to a pipe/socket/eventfd/... that lives on the home node is
 * fire-and-forget: the Surrogate has already moved on, so these writes must be applied in the
 * order they arrived.
 *
 * They used to run kernel_write() inline in the per-link receiver kthread. A write that blocks
 * (full pipe or socket buffer) froze EVERY message from that node, including the READ_REQ that
 * would have drained the pipe: the receiver-thread stall.
 *
 * Now the receiver only queues the write on one FIFO and returns; a single work item drains the
 * FIFO in order. A blocked write stalls this FIFO only, never the receiver kthread.
 */
struct mattx_fwd_write {
    struct list_head node;
    struct mattx_syscall_req req;   // req.data[] is a flexible array: must stay the LAST member
};

// --- Long-waiting kworkers (poll / epoll_wait proxies) ---
// mattx_poll_worker() and mattx_epoll_wait_kworker() sit in a loop for as long as the Surrogate's
// poll()/epoll_wait() lasts, which can be forever. On the system workqueue nothing could stop them at
// rmmod, so they kept running (or sleeping in schedule_timeout) in module text that rmmod had freed:
// "Oops: int3" in a kworker, a kdump reboot of the node (reproduced every time by unloading a home
// node whose guests run an epoll/poll loop on another node). They now run on a workqueue of their own:
// mattx_exit() sets mattx_unloading (the loops return at their next 10 ms tick) and then
// destroy_workqueue() waits until none is left. Falls back to the system workqueue if the allocation
// fails; that is the old behaviour.
static struct workqueue_struct *mattx_wait_wq;
static bool mattx_unloading;

static void mattx_queue_wait_work(struct work_struct *work) {
    queue_work(mattx_wait_wq ? mattx_wait_wq : system_wq, work);
}

// Called first thing in mattx_exit(): tell the waiters to leave.
struct file *mattx_get_deputy_file(u32 orig_pid, int remote_fd) {
    return mattx_get_remote_file(orig_pid, remote_fd);
}

void mattx_fileio_waiters_stop(void) {
    WRITE_ONCE(mattx_unloading, true);
}

// Called once nothing can queue a waiter any more (the receiver threads are gone).
void mattx_fileio_waiters_destroy(void) {
    mattx_gpoll_exit();                     // 0078: drops the watches and the files they hold
    mattx_ep_forget(0, 0);                  // 0084: the epoll instances still remembered
    if (mattx_dsm_wq) {
        destroy_workqueue(mattx_dsm_wq);    // drains the Data Bombs that are still queued
        mattx_dsm_wq = NULL;
    }
    if (mattx_wait_wq) {
        destroy_workqueue(mattx_wait_wq);
        mattx_wait_wq = NULL;
    }
}

static LIST_HEAD(mattx_fwd_write_list);
static DEFINE_SPINLOCK(mattx_fwd_write_lock);
static bool mattx_fwd_write_running;    // a drain work item is queued or running
static bool mattx_fwd_write_stopping;   // set by mattx_fileio_exit(): accept no more writes
static void mattx_fwd_write_drain(struct work_struct *work);
static DECLARE_WORK(mattx_fwd_write_work, mattx_fwd_write_drain);

// Applies ONE forwarded write on the home node. Runs in the drain work item, so it may sleep.
static void mattx_fwd_write_apply(struct mattx_syscall_req *req) {
    struct task_struct *deputy = NULL;
    struct file *file = NULL;
    int i;

    if (req->fd >= 1000) {
        int slot = req->fd - 1000;
        spin_lock(&export_lock);
        for (i = 0; i < export_count; i++) {
            if (export_registry[i].orig_pid == req->orig_pid) {
                if (slot < MAX_EXPORT_FILES && export_registry[i].remote_files[slot]) {
                    file = export_registry[i].remote_files[slot];
                    get_file(file);
                }
                break;
            }
        }
        spin_unlock(&export_lock);
    } else {
        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy) {
            struct files_struct *files = deputy->files;
            if (files) {
                spin_lock(&files->file_lock);
                struct fdtable *fdt = files_fdtable(files);
                if (req->fd < fdt->max_fds) {
                    file = rcu_dereference_raw(fdt->fd[req->fd]);
                    if (file) get_file(file);
                }
                spin_unlock(&files->file_lock);
            }
        }
    }

    if (file) {
        loff_t pos = file->f_pos;
        ssize_t ret;
        const struct cred *old_cred = NULL;

        if (deputy) {
            if (deputy->mm) kthread_use_mm(deputy->mm);
            old_cred = override_creds(deputy->cred);
        }

        ret = mattx_wormhole_kernel_write(file, req->data, req->len, &pos);

        if (deputy) {
            revert_creds(old_cred);
            if (deputy->mm) kthread_unuse_mm(deputy->mm);
        }

        if (ret >= 0) {
            file->f_pos = pos;
        } else {
            printk(KERN_ERR "MattX:[WORMHOLE] kernel_write failed for FD %u with error %zd\n", req->fd, ret);
        }
        fput(file);
    }
    if (deputy) put_task_struct(deputy);
}

static void mattx_fwd_write_drain(struct work_struct *work) {
    struct mattx_fwd_write *w;

    spin_lock(&mattx_fwd_write_lock);
    while (!list_empty(&mattx_fwd_write_list)) {
        w = list_first_entry(&mattx_fwd_write_list, struct mattx_fwd_write, node);
        list_del(&w->node);
        spin_unlock(&mattx_fwd_write_lock);

        mattx_fwd_write_apply(&w->req);   // may sleep (full pipe/socket): fine, we are not the receiver
        kfree(w);

        spin_lock(&mattx_fwd_write_lock);
    }
    mattx_fwd_write_running = false;
    spin_unlock(&mattx_fwd_write_lock);
}

static void handle_syscall_fwd(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_syscall_req *req = payload;
    struct mattx_fwd_write *w;
    size_t len;
    bool kick = false;
    bool stopping;

    if (!payload || hdr->length < sizeof(*req)) return;

    // Never trust req->len beyond what really arrived in this message
    len = min_t(size_t, req->len, hdr->length - sizeof(*req));

    w = kmalloc(sizeof(*w) + len, GFP_KERNEL);
    if (!w) {
        printk(KERN_ERR "MattX:[WORMHOLE] Forwarded write for FD %u dropped: out of memory\n", req->fd);
        return;
    }
    memcpy(&w->req, req, sizeof(*req));
    w->req.len = len;
    memcpy(w->req.data, req->data, len);

    spin_lock(&mattx_fwd_write_lock);
    stopping = mattx_fwd_write_stopping;
    if (!stopping) {
        list_add_tail(&w->node, &mattx_fwd_write_list);
        if (!mattx_fwd_write_running) {
            mattx_fwd_write_running = true;
            kick = true;
        }
    }
    spin_unlock(&mattx_fwd_write_lock);

    if (stopping) {
        kfree(w);   // module is unloading
        return;
    }
    if (kick) schedule_work(&mattx_fwd_write_work);
}

static void handle_sys_close_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_close_req *req = payload;
        struct file *f_to_close = NULL;
        
        mattx_dbg("[RPC] Received CLOSE request for Remote FD %u from Node %u\n", req->remote_fd, hdr->sender_id);

        if (req->remote_fd >= 1000) {
            // Legacy Exported FD logic (for MattXFS files)
            int slot = req->remote_fd - 1000;
            spin_lock(&export_lock);
            for (int i = 0; i < export_count; i++) {
                if (export_registry[i].orig_pid == req->orig_pid) {
                    if (slot < MAX_EXPORT_FILES && export_registry[i].remote_files[slot]) {
                        f_to_close = export_registry[i].remote_files[slot];
                        export_registry[i].remote_files[slot] = NULL;
                    }
                    break;
                }
            }
            spin_unlock(&export_lock);
        } else if (req->remote_fd >= 0) {
            // --- THE NATIVE CLOSE UPGRADE (Kworker Edition) ---
            // We do NOT wake up the Deputy! The Kworker safely plucks the FD 
            // out of the Deputy's table and closes it!
            struct task_struct *deputy = NULL;
            rcu_read_lock();
            deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
            if (deputy) get_task_struct(deputy);
            rcu_read_unlock();

            if (deputy && deputy->files) {
                spin_lock(&deputy->files->file_lock);
                struct fdtable *fdt = files_fdtable(deputy->files);
                if (req->remote_fd < fdt->max_fds) {
                    f_to_close = rcu_dereference_raw(fdt->fd[req->remote_fd]);
                    if (f_to_close) {
                        rcu_assign_pointer(fdt->fd[req->remote_fd], NULL);
                        // 0061: give the slot back like a real close does (next_fd, full_fds_bits, close_on_exec), see mattx.h
                        mattx_files_put_slot_locked(deputy->files, req->remote_fd);
                        mattx_dbg("[RPC] Remote FD %u: slot given back to the Deputy's allocator (next_fd now %u)\n",
                                  req->remote_fd, deputy->files->next_fd);
                    }
                }
                spin_unlock(&deputy->files->file_lock);
                put_task_struct(deputy);
            }
        }
        
        if (f_to_close) {
            fput(f_to_close);
            mattx_dbg("[RPC] Successfully closed Remote FD %u\n", req->remote_fd);
        }
    }
}


/*
 * READ_REQ (the IPC Wormhole read: pipe / FIFO / socket / eventfd / proxy fds)
 *
 * Runs in its own kworker (a blocking read must never run in the per-link receiver kthread, see
 * the receiver-thread stall) and is CANCELLABLE: the Surrogate thread that asked sleeps on its own
 * ticket (mattx_ticket_wait) and, when it is interrupted (signal, or the freeze of a migration or
 * recall), sends MATTX_MSG_SYS_REQ_CANCEL. Every request gets exactly ONE reply:
 *   - the real result, if the read had already happened (the bytes are never thrown away), or
 *   - -EINTR, if the cancel came first and nothing was consumed.
 * So a recalled Surrogate can no longer leave an orphan kworker behind that swallows the next bytes.
 */
struct mattx_read_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_read_req req;
    int target_node;
};

static atomic_t mattx_cancellable_inflight = ATOMIC_INIT(0);   // cancellable kworkers (read, recvfrom, ...) that still run
static bool mattx_cancellable_stopping;                        // set by mattx_fileio_exit()

static bool mattx_req_take_cancelled(int sender, u32 orig_pid, u32 req_id);

/*
 * Reads up to count bytes from a Deputy file for a Surrogate without ever blocking where the
 * Surrogate's CANCEL cannot reach us: wait for readiness (poll) in short sleeps, checking for a
 * cancel / unload / lost link on every round, then do ONE plain read. Files without ->poll
 * (regular files) and O_NONBLOCK files cannot block for long: they get the plain read at once.
 * Returns the bytes read, 0 (EOF) or -errno; -EINTR means "cancelled, nothing was consumed".
 * *abandoned is set when nobody is left to answer (module unloading, link gone).
 */
static ssize_t mattx_read_cancellable(struct file *file, struct task_struct *deputy, void *buf, size_t count,
                                      loff_t *pos, int sender, u32 orig_pid, u32 req_id, bool *abandoned)
{
    const struct cred *old_cred = NULL;
    unsigned long delay_us = 200;
    unsigned long deadline = 0;
    bool timed = false;
    ssize_t ret;

    if (file->f_op && file->f_op->poll && !(file->f_flags & O_NONBLOCK)) {
        struct socket *sock = sock_from_file(file);

        // SO_RCVTIMEO of a socket is honoured, like the plain read of a socket would
        if (sock && sock->sk && READ_ONCE(sock->sk->sk_rcvtimeo) != MAX_SCHEDULE_TIMEOUT) {
            deadline = jiffies + READ_ONCE(sock->sk->sk_rcvtimeo);
            timed = true;
        }

        for (;;) {
            __poll_t mask;

            if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
                mattx_dbg("[WORMHOLE] READ for PID %u req %u cancelled by the Surrogate, nothing consumed\n", orig_pid, req_id);
                return -EINTR;
            }
            if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
                *abandoned = true;
                return -EINTR;
            }

            mask = vfs_poll(file, NULL);
            if (mask & (EPOLLIN | EPOLLRDNORM | EPOLLRDHUP | EPOLLHUP | EPOLLERR))
                break;      // data, EOF or an error is waiting: the read below returns at once
            if (timed && time_after(jiffies, deadline))
                return -EAGAIN;

            usleep_range(delay_us, delay_us + delay_us / 2);    // 0.2 ms ... ~10 ms
            if (delay_us < 10000)
                delay_us *= 2;
        }
    }

    if (deputy) {
        if (deputy->mm) kthread_use_mm(deputy->mm);
        old_cred = override_creds(deputy->cred);
    }
    ret = kernel_read(file, buf, count, pos);
    if (deputy) {
        revert_creds(old_cred);
        if (deputy->mm) kthread_unuse_mm(deputy->mm);
    }
    return ret;
}

static void mattx_read_kworker(struct work_struct *work) {
    struct mattx_read_kworker_ctx *ctx = container_of(work, struct mattx_read_kworker_ctx, work);
    struct mattx_sys_read_req *req = &ctx->req;
    struct mattx_sys_read_reply fail = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    struct mattx_sys_read_reply *reply = NULL;
    struct task_struct *deputy = NULL;
    struct file *file = NULL;
    struct mattx_link *link;
    bool abandoned = false;
    // 0034: up to MATTX_SYS_READ_MAX for a regular file, 4096 for a file with ->poll (decided below, once the file is known).
    // The legacy rpc worker (the (fallback) path of read) still asks for 4096.
    size_t count = min_t(size_t, req->count, MATTX_SYS_READ_MAX);
    ssize_t ret = -EBADF;
    int i;

    mattx_dbg("[WORMHOLE] Received READ request for FD %u (req %u) from Node %d. Reading from Deputy (kworker)...\n", req->fd, req->req_id, ctx->target_node);

    if (req->fd >= 1000) {
        int slot = req->fd - 1000;
        spin_lock(&export_lock);
        for (i = 0; i < export_count; i++) {
            if (export_registry[i].orig_pid == req->orig_pid) {
                if (slot < MAX_EXPORT_FILES && export_registry[i].remote_files[slot]) {
                    file = export_registry[i].remote_files[slot];
                    get_file(file);
                }
                break;
            }
        }
        spin_unlock(&export_lock);
    } else {
        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy) {
            struct files_struct *files = deputy->files;
            if (files) {
                spin_lock(&files->file_lock);
                struct fdtable *fdt = files_fdtable(files);
                if (req->fd < fdt->max_fds) {
                    file = rcu_dereference_raw(fdt->fd[req->fd]);
                    if (file) get_file(file);
                }
                spin_unlock(&files->file_lock);
            }
            // The Deputy reference is kept until we are done with deputy->mm and deputy->cred
        }
    }

    if (file) {
        bool positional = req->flags & MATTX_READ_POSITIONAL;
        bool malformed = (req->flags & ~MATTX_READ_POSITIONAL) || (positional && req->pos < 0);

        if (malformed)
            printk(KERN_ERR "MattX:[WORMHOLE] READ_REQ %u of PID %u malformed (flags 0x%x, pos %lld)\n",
                   req->req_id, req->orig_pid, req->flags, (long long)req->pos);
        if (file->f_op && file->f_op->poll)
            count = min_t(size_t, count, 4096);     // pipe / socket / tty: short reads are normal, keep the replies small
        reply = malformed ? NULL : kvmalloc(sizeof(*reply) + count, GFP_KERNEL);   // up to 1 MB: not a kmalloc
        if (malformed) {
            ret = -EINVAL;
        } else if (positional && !(file->f_mode & FMODE_PREAD)) {
            ret = -ESPIPE;      // pread() of a pipe / socket / stream: the Surrogate's proxy cannot tell, we can
        } else if (reply) {
            loff_t pos = positional ? req->pos : file->f_pos;   // preadv: the offset of the caller, f_pos is not touched

            // Reads straight into the reply buffer; may wait, but can be cancelled
            ret = mattx_read_cancellable(file, deputy, reply->data, count, &pos,
                                         ctx->target_node, req->orig_pid, req->req_id, &abandoned);
            if (ret >= 0 && !positional) {
                file->f_pos = pos;
            }
        } else {
            ret = -ENOMEM;
        }
        fput(file);
    }
    if (deputy) put_task_struct(deputy);

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (abandoned || !link) {
        mattx_dbg("[WORMHOLE] READ for FD %u (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else if (reply) {
        reply->orig_pid = req->orig_pid;
        reply->req_id = req->req_id;
        reply->bytes_read = ret;
        reply->error = (ret < 0) ? ret : 0;
        mattx_comm_send(link, MATTX_MSG_SYS_READ_REPLY, reply, sizeof(*reply) + (ret > 0 ? ret : 0));
    } else {
        // No such FD (-EBADF) or out of memory (-ENOMEM): still answer, the Surrogate is waiting!
        fail.bytes_read = ret;
        fail.error = ret;
        mattx_comm_send(link, MATTX_MSG_SYS_READ_REPLY, &fail, sizeof(fail));
    }

    if (reply) kvfree(reply);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_read_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_read_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(struct mattx_sys_read_req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] READ_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_read_kworker);
    memcpy(&ctx->req, payload, sizeof(ctx->req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_read_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply (read(2) SIGSTOP fallback, no task_work): it still goes through the per-guest slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_read_reply) &&
        ((struct mattx_sys_read_reply *)payload)->req_id) {
        struct mattx_sys_read_reply *reply = (struct mattx_sys_read_reply *)payload;
        size_t datalen = hdr->length - sizeof(*reply);
        long retval = reply->bytes_read;

        if (retval > 0 && (size_t)retval > datalen)
            retval = -EIO;      // the reply claims more bytes than it carries

        mattx_dbg("[RPC] Received READ_REPLY for Orig PID %u req %u. Bytes read: %zd\n",
                  reply->orig_pid, reply->req_id, reply->bytes_read);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval,
                                   reply->data, retval > 0 ? retval : 0))
            mattx_dbg("[RPC] READ_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    if (payload) {
        struct mattx_sys_read_reply *reply = (struct mattx_sys_read_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received READ_REPLY for Orig PID %u. Bytes read: %zd\n", reply->orig_pid, reply->bytes_read);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                
                guest_registry[i].rpc_read_bytes = reply->bytes_read;
                
                if (reply->bytes_read > 0) {
                    guest_registry[i].rpc_read_buf = kmalloc(reply->bytes_read, GFP_ATOMIC);
                    if (guest_registry[i].rpc_read_buf) {
                        memcpy(guest_registry[i].rpc_read_buf, reply->data, reply->bytes_read);
                    } else {
                        guest_registry[i].rpc_read_bytes = -ENOMEM;
                    }
                } else {
                    guest_registry[i].rpc_read_buf = NULL;
                }

                guest_registry[i].rpc_done = true;
                
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


// === DATA PLANE: WRITE (issue #67, P2) ===
/*
 * WRITE_REQ (write() of a Surrogate to a pipe / FIFO / socket / eventfd / file of the Deputy)
 *
 * Same contract as the wormhole read: the request runs in its own kworker (a blocked write never holds up
 * the receiver kthread or another write: the global FIFO of the old fire-and-forget path is gone), is
 * CANCELLABLE, and gets exactly ONE reply (req_id echoed): the real result (bytes that were written are
 * never thrown away) or -EINTR when the Surrogate's CANCEL came first and nothing was written.
 *
 * Waiting is done here, so the blocking semantics are the application's, not the kworker's:
 *   - Sockets are only ever written with MSG_DONTWAIT | MSG_NOSIGNAL: O_NONBLOCK sockets get -EAGAIN at
 *     once (kernel_sendmsg() does not add the O_NONBLOCK of the file, the old code BLOCKED the kworker),
 *     SO_SNDTIMEO is honoured, SIGPIPE is raised on the Surrogate thread, not here.
 *   - Pipes and FIFOs: the write runs in an interruptible Engine 2 helper, the kworker watches it (CANCEL / unload /
 *     lost link every 10 ms). No poll-then-write, so there is no race with another writer and a write that
 *     needs more room than EPOLLOUT promised stays cancellable.
 *   - Eventfds and every other file with ->poll: wait for writability (poll, short sleeps,
 *     cancel check on every round), then ONE plain write, exactly like mattx_read_cancellable().
 *   - O_NONBLOCK files: plain write at once (-EAGAIN).
 */
struct mattx_write_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_write_req req;     // req.data[] is a flexible array: must stay the LAST member
};

static void mattx_write_reply_send(int node, u32 orig_pid, u32 req_id, long retval)
{
    struct mattx_sys_write_reply reply = { .orig_pid = orig_pid, .req_id = req_id, .retval = retval };
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_WRITE_REPLY, &reply, sizeof(reply));
}

// The Deputy's file (or the exported MattXFS file for fd >= 1000) with a reference, or NULL. *deputy_out is
// the Deputy with a reference (the caller puts it) or NULL for exported files.
static struct file *mattx_wormhole_lookup(u32 orig_pid, u32 fd, struct task_struct **deputy_out)
{
    struct task_struct *deputy = NULL;
    struct file *file = NULL;
    int i;

    *deputy_out = NULL;
    if (fd >= 1000) {
        int slot = fd - 1000;

        spin_lock(&export_lock);
        for (i = 0; i < export_count; i++) {
            if (export_registry[i].orig_pid == orig_pid) {
                if (slot < MAX_EXPORT_FILES && export_registry[i].remote_files[slot]) {
                    file = export_registry[i].remote_files[slot];
                    get_file(file);
                }
                break;
            }
        }
        spin_unlock(&export_lock);
        return file;
    }

    rcu_read_lock();
    deputy = pid_task(find_vpid(orig_pid), PIDTYPE_PID);
    if (deputy)
        get_task_struct(deputy);
    rcu_read_unlock();

    if (deputy) {
        struct files_struct *files = deputy->files;

        if (files) {
            spin_lock(&files->file_lock);
            {
                struct fdtable *fdt = files_fdtable(files);

                if (fd < fdt->max_fds) {
                    file = rcu_dereference_raw(fdt->fd[fd]);
                    if (file)
                        get_file(file);
                }
            }
            spin_unlock(&files->file_lock);
        }
    }
    *deputy_out = deputy;
    return file;
}

// Writes to a socket without ever blocking where the Surrogate's CANCEL cannot reach us.
// Returns the bytes sent, or -errno; -EINTR: cancelled, nothing was sent. *abandoned: nobody is left to answer.
static ssize_t mattx_write_sock_cancellable(struct socket *sock, struct file *file, const void *buf, size_t count,
                                            int sender, u32 orig_pid, u32 req_id, bool *abandoned)
{
    bool nonblock = file->f_flags & O_NONBLOCK;
    long sndtimeo = nonblock ? 0 : READ_ONCE(sock->sk->sk_sndtimeo);
    bool timed = !nonblock && sndtimeo != MAX_SCHEDULE_TIMEOUT;
    unsigned long deadline = jiffies + sndtimeo;
    DEFINE_WAIT_FUNC(wait, woken_wake_function);
    size_t total = 0;
    ssize_t result;
    ssize_t ret;

    // On the wait queue BEFORE the first look, so that no wake-up can slip between look and sleep
    add_wait_queue(sk_sleep(sock->sk), &wait);

    for (;;) {
        struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
        struct kvec iov = { .iov_base = (void *)((const char *)buf + total), .iov_len = count - total };

        // 1. Try: never blocks
        ret = kernel_sendmsg(sock, &msg, &iov, 1, count - total);
        if (ret > 0) {
            total += ret;
            if (total >= count) {
                result = total;
                goto out;
            }
            continue;                           // a stream took part of it: the rest right away
        }
        if (ret == 0) {                         // nothing to send (count == 0), or nothing taken
            result = total;
            goto out;
        }
        if (ret != -EAGAIN) {                   // a real error (EPIPE, ECONNRESET, ...): bytes in hand win
            result = total ? (ssize_t)total : ret;
            goto out;
        }

        // 2. The send buffer is full right now
        if (nonblock || (timed && time_after(jiffies, deadline))) {
            result = total ? (ssize_t)total : -EAGAIN;
            goto out;
        }
        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] WRITE for PID %u req %u cancelled by the Surrogate (%zu bytes in hand)\n", orig_pid, req_id, total);
            result = total ? (ssize_t)total : -EINTR;
            goto out;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            result = -EINTR;
            goto out;
        }

        // 3. Sleep until the socket wakes us (room in the send buffer, an error), or 10 ms, or the SO_SNDTIMEO deadline
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(deadline - jiffies) < to)
                to = (long)(deadline - jiffies) > 0 ? (long)(deadline - jiffies) : 1;
            wait_woken(&wait, TASK_INTERRUPTIBLE, to);
        }
    }

out:
    remove_wait_queue(sk_sleep(sock->sk), &wait);
    return result;
}

struct mattx_write_blk_arg { struct file *file; const void *buf; size_t count; const struct cred *cred; };

// Runs in the Engine 2 helper: the write to a full FIFO / pipe sleeps interruptibly until room or a signal arrives.
static long mattx_write_blk_fn(void *p)
{
    struct mattx_write_blk_arg *a = p;
    const struct cred *old_cred = NULL;
    loff_t pos = 0;                 // a FIFO / pipe is a stream: no position
    ssize_t r;

    if (a->cred)
        old_cred = override_creds(a->cred);
    r = mattx_wormhole_kernel_write(a->file, a->buf, a->count, &pos);
    if (a->cred)
        revert_creds(old_cred);
    if (r == -ERESTARTSYS || r == -ERESTARTNOINTR || r == -ERESTARTNOHAND || r == -ERESTART_RESTARTBLOCK)
        r = -EINTR;
    return (long)r;
}

// Writes to a pipe / FIFO / eventfd / file: wait for writability (cancellable), then ONE plain write.
static ssize_t mattx_write_file_cancellable(struct file *file, struct task_struct *deputy, const void *buf, size_t count,
                                            int sender, u32 orig_pid, u32 req_id, bool *abandoned,
                                            bool positional, loff_t ppos)
{
    const struct cred *old_cred = NULL;
    unsigned long delay_us = 200;
    loff_t pos = positional ? ppos : file->f_pos;   // pwrite64: the offset of the caller, f_pos is not touched
    ssize_t ret;

    if (positional && !(file->f_mode & FMODE_PWRITE))
        return -ESPIPE;     // pwrite() of a pipe / socket / stream: the Surrogate's proxy cannot tell, we can

    /*
     * A pipe or FIFO write that may block runs in an interruptible Engine 2 helper instead of poll-then-write
     * (issue #67, P3). EPOLLOUT only says that SOME room exists: a write of more than that blocks inside the
     * kernel until a reader drains the rest, and another writer can take the room between the poll and the write.
     * Both left the kworker parked where the CANCEL of the Surrogate could not reach it. The helper takes the
     * signal; bytes already written when it is interrupted are reported (the real result), never lost.
     */
    if (S_ISFIFO(file_inode(file)->i_mode) && !(file->f_flags & O_NONBLOCK)) {
        struct mattx_write_blk_arg arg = { .file = file, .buf = buf, .count = count };
        struct mattx_blocker *b;
        bool cancelled = false;

        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] WRITE for PID %u req %u cancelled by the Surrogate, nothing written\n", orig_pid, req_id);
            return -EINTR;
        }

        // The Deputy's credentials, pinned for as long as the helper runs (the Deputy may die meanwhile)
        arg.cred = deputy ? get_task_cred(deputy) : NULL;
        mattx_dbg("[WORMHOLE] WRITE to a pipe/FIFO for PID %u req %u (%zu bytes) may block: interruptible helper\n", orig_pid, req_id, count);
        b = mattx_blocker_start("write", mattx_write_blk_fn, &arg);
        if (IS_ERR(b)) {
            if (arg.cred)
                put_cred(arg.cred);
            return PTR_ERR(b);
        }
        while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
            if (!cancelled && mattx_req_take_cancelled(sender, orig_pid, req_id)) {
                mattx_dbg("[WORMHOLE] WRITE for PID %u req %u cancelled by the Surrogate, kicking the helper\n", orig_pid, req_id);
                cancelled = true;
            }
            if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
                *abandoned = true;
                cancelled = true;
            }
            if (cancelled)
                mattx_blocker_kick(b);      // every round: a signal that came too early is lost
        }
        ret = (ssize_t)mattx_blocker_finish(b);
        if (arg.cred)
            put_cred(arg.cred);
        return ret;
    }

    if (file->f_op && file->f_op->poll && !(file->f_flags & O_NONBLOCK)) {
        for (;;) {
            __poll_t mask;

            if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
                mattx_dbg("[WORMHOLE] WRITE for PID %u req %u cancelled by the Surrogate, nothing written\n", orig_pid, req_id);
                return -EINTR;
            }
            if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
                *abandoned = true;
                return -EINTR;
            }

            mask = vfs_poll(file, NULL);
            if (mask & (EPOLLOUT | EPOLLWRNORM | EPOLLERR | EPOLLHUP))
                break;      // room, or no reader left (the write below returns -EPIPE at once)

            usleep_range(delay_us, delay_us + delay_us / 2);    // 0.2 ms ... ~10 ms
            if (delay_us < 10000)
                delay_us *= 2;
        }
    }

    if (deputy) {
        if (deputy->mm) kthread_use_mm(deputy->mm);
        old_cred = override_creds(deputy->cred);
    }
    ret = mattx_wormhole_kernel_write(file, buf, count, &pos);
    if (deputy) {
        revert_creds(old_cred);
        if (deputy->mm) kthread_unuse_mm(deputy->mm);
    }
    if (ret >= 0 && !positional)
        file->f_pos = pos;
    return ret;
}

static void mattx_write_kworker(struct work_struct *work)
{
    struct mattx_write_kworker_ctx *ctx = container_of(work, struct mattx_write_kworker_ctx, work);
    struct mattx_sys_write_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct file *file;
    bool abandoned = false;
    ssize_t ret = -EBADF;

    mattx_dbg("[WORMHOLE] Received WRITE request for FD %u (req %u, %u bytes) from Node %d. Writing to Deputy file (kworker)...\n",
              req->fd, req->req_id, req->len, ctx->target_node);

    file = mattx_wormhole_lookup(req->orig_pid, req->fd, &deputy);
    if (file) {
        struct socket *sock = sock_from_file(file);

        if (sock && sock->sk) {
            struct task_struct *task = mattx_deputy_get(req->orig_pid);
            const struct cred *cred = task ? get_task_cred(task) : NULL;

            if (cred) {         // 0093: SCM_CREDENTIALS of the bytes are the Deputy's
                const struct cred *old_cred = override_creds(cred);

                ret = mattx_write_sock_cancellable(sock, file, req->data, req->len,
                                                   ctx->target_node, req->orig_pid, req->req_id, &abandoned);
                revert_creds(old_cred);
                put_cred(cred);
            } else {
                ret = -ESRCH;
            }
            if (task) put_task_struct(task);
        } else
            ret = mattx_write_file_cancellable(file, deputy, req->data, req->len,
                                               ctx->target_node, req->orig_pid, req->req_id, &abandoned,
                                               req->flags & MATTX_WRITE_POSITIONAL, req->pos);
        fput(file);
    }
    if (deputy)
        put_task_struct(deputy);

    if (abandoned) {
        mattx_dbg("[WORMHOLE] WRITE for FD %u (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] WRITE for FD %u (req %u) done: %zd\n", req->fd, req->req_id, ret);
        mattx_write_reply_send(ctx->target_node, req->orig_pid, req->req_id, ret);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_write_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_write_req *req = payload;
    struct mattx_write_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (req->len > MATTX_WRITE_CHUNK || req->len > hdr->length - sizeof(*req)) {
        printk(KERN_ERR "MattX:[WORMHOLE] WRITE_REQ %u of PID %u malformed (len %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->len, hdr->length);
        mattx_write_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    if ((req->flags & ~MATTX_WRITE_POSITIONAL) || ((req->flags & MATTX_WRITE_POSITIONAL) && req->pos < 0)) {
        printk(KERN_ERR "MattX:[WORMHOLE] WRITE_REQ %u of PID %u malformed (flags 0x%x, pos %lld)\n",
               req->req_id, req->orig_pid, req->flags, (long long)req->pos);
        mattx_write_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->len, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] WRITE_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_write_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_write_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->len);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_write_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_write_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received WRITE_REPLY for Orig PID %u req %u. Result: %lld\n", reply->orig_pid, reply->req_id, (long long)reply->retval);
    if (!reply->req_id || !mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, (long)reply->retval, NULL, 0))
        mattx_dbg("[RPC] WRITE_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}


// === DATA PLANE: SEND engine (sendto and sendmsg, issue #67 P2) ===
/*
 * The socket send of a Surrogate for a socket that lives on the home node, without ever blocking where the
 * Surrogate's CANCEL cannot reach us. Same contract as the recv side: the kworker of the request is
 * CANCELLABLE and sends exactly ONE reply: the real result (bytes that were sent are never thrown away) or
 * -EINTR when the CANCEL came first and nothing was sent.
 *
 * The socket is only ever written with MSG_DONTWAIT | MSG_NOSIGNAL; the waiting is done here, so the blocking
 * semantics are the application's, not the kworker's:
 *   - MSG_DONTWAIT, or an O_NONBLOCK socket: -EAGAIN at once when the send buffer is full. The kernel's own
 *     sendto() adds the O_NONBLOCK of the file, kernel_sendmsg() does not: the old code BLOCKED the kworker
 *     for a non-blocking socket, and ignored the flags of the application altogether.
 *   - SO_SNDTIMEO is honoured (-EAGAIN when it expires).
 *   - A stream socket takes the data chunk by chunk (a cancel or an error after some bytes returns them).
 *     A datagram / seqpacket socket takes a message whole or not at all: if this request is only a part of
 *     what the application asked for (total_len > len) the answer is -EMSGSIZE, never a truncated datagram.
 *   - SIGPIPE is raised on the Surrogate thread (unless MSG_NOSIGNAL), not on the kworker.
 * The wait sleeps on the socket's own wait queue (sk_sleep): room in the send buffer and errors wake us at
 * once, and a 10 ms ceiling looks at cancel / unload / lost link.
 */
static ssize_t mattx_send_cancellable(struct socket *sock, struct file *file, struct sockaddr_storage *addr, int addrlen,
                                      const void *buf, size_t len, size_t total_len, int flags,
                                      int sender, u32 orig_pid, u32 req_id, bool *abandoned, struct task_struct *cwd_of)
{
    bool nonblock = (flags & MSG_DONTWAIT) || (file->f_flags & O_NONBLOCK);
    long sndtimeo = nonblock ? 0 : READ_ONCE(sock->sk->sk_sndtimeo);
    bool timed = !nonblock && sndtimeo != MAX_SCHEDULE_TIMEOUT;
    unsigned long deadline = jiffies + sndtimeo;
    int kflags = (flags & MATTX_SEND_FLAGS) | MSG_DONTWAIT | MSG_NOSIGNAL;
    DEFINE_WAIT_FUNC(wait, woken_wake_function);
    size_t total = 0;
    ssize_t result;
    ssize_t ret;

    if (total_len > len && sock->type != SOCK_STREAM)
        return -EMSGSIZE;

    // On the wait queue BEFORE the first look, so that no wake-up can slip between look and sleep
    add_wait_queue(sk_sleep(sock->sk), &wait);

    for (;;) {
        struct msghdr msg = { .msg_flags = kflags };
        struct kvec iov = { .iov_base = (void *)((const char *)buf + total), .iov_len = len - total };

        if (addr && addrlen > 0) {
            msg.msg_name = addr;
            msg.msg_namelen = addrlen;
        }

        // 1. Try: never blocks
        {
            struct fs_struct *old_fs = mattx_cwd_borrow(cwd_of);

            ret = kernel_sendmsg(sock, &msg, &iov, 1, len - total);
            mattx_cwd_return(old_fs);
        }
        if (ret > 0) {
            total += ret;
            if (total >= len) {
                result = total;
                goto out;
            }
            continue;                           // a stream took part of it: the rest right away
        }
        if (ret == 0) {                         // nothing to send (len == 0), or nothing taken
            result = total;
            goto out;
        }
        if (ret != -EAGAIN) {                   // a real error (EPIPE, ECONNRESET, ...): bytes in hand win
            result = total ? (ssize_t)total : ret;
            goto out;
        }

        // 2. The send buffer is full right now
        if (nonblock || (timed && time_after(jiffies, deadline))) {
            result = total ? (ssize_t)total : -EAGAIN;
            goto out;
        }
        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] SEND for PID %u req %u cancelled by the Surrogate (%zu bytes in hand)\n", orig_pid, req_id, total);
            result = total ? (ssize_t)total : -EINTR;
            goto out;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            result = -EINTR;
            goto out;
        }

        // 3. Sleep until the socket wakes us (room in the send buffer, an error), or 10 ms, or the SO_SNDTIMEO deadline
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(deadline - jiffies) < to)
                to = (long)(deadline - jiffies) > 0 ? (long)(deadline - jiffies) : 1;
            wait_woken(&wait, TASK_INTERRUPTIBLE, to);
        }
    }

out:
    remove_wait_queue(sk_sleep(sock->sk), &wait);
    return result;
}

// The file of the request (a socket of the Deputy) and the send: shared by the sendto and sendmsg kworkers.
static ssize_t mattx_send_proxy(int sender, u32 orig_pid, u32 req_id, u32 fd, struct sockaddr_storage *addr, int addrlen,
                                const void *buf, size_t len, size_t total_len, int flags, bool *abandoned)
{
    struct file *file = mattx_get_remote_file(orig_pid, fd);
    struct socket *sock;
    ssize_t ret;

    if (!file)
        return -EBADF;
    sock = sock_from_file(file);
    if (!sock || !sock->sk)
        ret = -ENOTSOCK;
    else {
        struct task_struct *deputy = mattx_deputy_get(orig_pid);
        const struct cred *cred = deputy ? get_task_cred(deputy) : NULL;

        if (cred) {             // 0093: send as the Deputy (SCM_CREDENTIALS, permissions of the destination)
            const struct cred *old_cred = override_creds(cred);

            ret = mattx_send_cancellable(sock, file, addr, addrlen, buf, len, total_len, flags,
                                         sender, orig_pid, req_id, abandoned,
                                         mattx_addr_is_unix_path(addr, addrlen) ? deputy : NULL);
            revert_creds(old_cred);
            put_cred(cred);
        } else {
            ret = -ESRCH;
        }
        if (deputy) put_task_struct(deputy);
    }
    fput(file);
    return ret;
}


// === DATA PLANE: LSEEK ===
/*
 * LSEEK_REQ (0063): the thread of the Surrogate that called lseek() waits on its own ticket, the reply echoes the req_id.
 * It runs in its own kworker (mattx_wait_wq) like FSYNC, so the receiver thread never waits; a CANCEL mark is consumed
 * after the answer. req_id 0 is the legacy request (kprobe fallback, per-guest slot).
 */
struct mattx_lseek_kworker_ctx { struct work_struct work; struct mattx_sys_lseek_req req; int target_node; };

static void mattx_lseek_reply_send(int node, u32 orig_pid, u32 req_id, loff_t ret)
{
    struct mattx_sys_lseek_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.result_offset = ret;
    reply.error = (ret < 0) ? ret : 0;
    reply.req_id = req_id;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_LSEEK_REPLY, &reply, sizeof(reply));
}

static void mattx_lseek_kworker(struct work_struct *work) {
    struct mattx_lseek_kworker_ctx *ctx = container_of(work, struct mattx_lseek_kworker_ctx, work);
    struct mattx_sys_lseek_req *req = &ctx->req;
    loff_t ret = -EBADF;

    if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        mattx_dbg("[WORMHOLE] LSEEK for FD %u (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        struct file *file = mattx_get_remote_file(req->orig_pid, req->fd);

        if (file) {
            ret = vfs_llseek(file, req->offset, req->whence);
            fput(file);
        }
        mattx_dbg("[WORMHOLE] LSEEK for FD %u (req %u, offset %lld, whence %d) from Node %d done: %lld\n",
                  req->fd, req->req_id, req->offset, req->whence, ctx->target_node, ret);
        mattx_lseek_reply_send(ctx->target_node, req->orig_pid, req->req_id, ret);
    }

    // A CANCEL that came in meanwhile is of no use any more: the real result was sent
    if (req->req_id)
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_lseek_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_lseek_req *req = payload;
    struct mattx_lseek_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] LSEEK_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_lseek_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_lseek_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// === DATA PLANE: FSYNC ===
/*
 * FSYNC_REQ (fsync()/fdatasync() on a file that lives on the home node): the flush can take seconds, so it
 * runs in its own kworker on mattx_wait_wq (never in the receiver kthread) and gets exactly ONE reply with
 * the req_id echoed. A flush that is under way cannot be aborted; a CANCEL that arrives before it starts
 * skips it (-EINTR). req_id 0 is the legacy request (fallback without task_work).
 */
struct mattx_fsync_kworker_ctx { struct work_struct work; struct mattx_sys_fsync_req req; int target_node; };

static void mattx_fsync_reply_send(int node, u32 orig_pid, u32 req_id, int ret)
{
    struct mattx_sys_fsync_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.error = ret;
    reply.req_id = req_id;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FSYNC_REPLY, &reply, sizeof(reply));
}

static void mattx_fsync_kworker(struct work_struct *work) {
    struct mattx_fsync_kworker_ctx *ctx = container_of(work, struct mattx_fsync_kworker_ctx, work);
    struct mattx_sys_fsync_req *req = &ctx->req;
    bool abandoned = false;
    int ret = -EBADF;

    if (req->req_id && mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FSYNC for FD %u (req %u) cancelled by the Surrogate before the flush, skipped\n", req->fd, req->req_id);
        ret = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
    } else {
        struct file *file = mattx_get_remote_file(req->orig_pid, req->fd);

        if (file) {
            mattx_dbg("[WORMHOLE] FSYNC for FD %u (req %u, datasync %d) from Node %d. Flushing (kworker)...\n",
                      req->fd, req->req_id, req->datasync, ctx->target_node);
            ret = vfs_fsync_range(file, req->start, req->end, req->datasync);
            fput(file);
            // A CANCEL that came in during the flush is of no use any more: consume it, the real result is sent
            if (req->req_id)
                mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);
        }
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FSYNC for FD %u (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FSYNC for FD %u (req %u) done: %d\n", req->fd, req->req_id, ret);
        mattx_fsync_reply_send(ctx->target_node, req->orig_pid, req->req_id, ret);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_fsync_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_fsync_req *req = payload;
    struct mattx_fsync_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] FSYNC_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_fsync_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_fsync_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// === DATA PLANE: STATX ===
/*
 * STATX_REQ (0063): fstat() of a Ghost file. Same skeleton as LSEEK and FSYNC: own kworker, own ticket on the Surrogate,
 * req_id echoed. req_id 0 is the legacy request (kprobe fallback, per-guest slot).
 */
struct mattx_statx_kworker_ctx { struct work_struct work; struct mattx_sys_statx_req req; int target_node; };

static void mattx_statx_reply_send(int node, struct mattx_sys_statx_reply *reply)
{
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_STATX_REPLY, reply, sizeof(*reply));
}

// struct kstat as the struct statx of the wire (zeroed by the caller)
static void mattx_fill_statx(struct statx *s, const struct kstat *k)
{
    s->stx_mask = k->result_mask;
    s->stx_blksize = k->blksize;
    s->stx_attributes = k->attributes;
    s->stx_attributes_mask = k->attributes_mask;
    s->stx_nlink = k->nlink;
    s->stx_uid = from_kuid_munged(&init_user_ns, k->uid);
    s->stx_gid = from_kgid_munged(&init_user_ns, k->gid);
    s->stx_mode = k->mode;
    s->stx_ino = k->ino;
    s->stx_size = k->size;
    s->stx_blocks = k->blocks;
    s->stx_atime.tv_sec = k->atime.tv_sec;
    s->stx_atime.tv_nsec = k->atime.tv_nsec;
    s->stx_btime.tv_sec = k->btime.tv_sec;
    s->stx_btime.tv_nsec = k->btime.tv_nsec;
    s->stx_ctime.tv_sec = k->ctime.tv_sec;
    s->stx_ctime.tv_nsec = k->ctime.tv_nsec;
    s->stx_mtime.tv_sec = k->mtime.tv_sec;
    s->stx_mtime.tv_nsec = k->mtime.tv_nsec;
    s->stx_rdev_major = MAJOR(k->rdev);
    s->stx_rdev_minor = MINOR(k->rdev);
    s->stx_dev_major = MAJOR(k->dev);
    s->stx_dev_minor = MINOR(k->dev);
}

static void mattx_statx_kworker(struct work_struct *work) {
    struct mattx_statx_kworker_ctx *ctx = container_of(work, struct mattx_statx_kworker_ctx, work);
    struct mattx_sys_statx_req *req = &ctx->req;
    struct mattx_sys_statx_reply *reply;

    reply = kzalloc(sizeof(*reply), GFP_KERNEL);        // struct statx is too big for a comfortable kworker stack
    if (!reply) {
        struct mattx_sys_statx_reply oom;

        memset(&oom, 0, sizeof(oom));
        oom.orig_pid = req->orig_pid;
        oom.req_id = req->req_id;
        oom.error = -ENOMEM;
        mattx_statx_reply_send(ctx->target_node, &oom);
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        mattx_dbg("[WORMHOLE] STATX for FD %u (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        struct file *file = mattx_get_remote_file(req->orig_pid, req->fd);
        int ret = -EBADF;

        reply->orig_pid = req->orig_pid;
        reply->req_id = req->req_id;

        if (file) {
            struct kstat stat;
            ret = vfs_getattr(&file->f_path, &stat, req->mask, req->flags & AT_STATX_SYNC_TYPE);
            if (ret == 0)
                mattx_fill_statx(&reply->statx_buf, &stat);
            fput(file);
        }

        reply->error = ret;
        mattx_dbg("[WORMHOLE] STATX for FD %u (req %u) from Node %d done: %d\n", req->fd, req->req_id, ctx->target_node, ret);
        mattx_statx_reply_send(ctx->target_node, reply);
    }
    kfree(reply);

    // A CANCEL that came in meanwhile is of no use any more: the real result was sent
    if (req->req_id)
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_statx_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_statx_req *req = payload;
    struct mattx_statx_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_statx_reply oom;

        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] STATX_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        memset(&oom, 0, sizeof(oom));
        oom.orig_pid = req->orig_pid;
        oom.req_id = req->req_id;
        oom.error = -ENOMEM;
        mattx_statx_reply_send(hdr->sender_id, &oom);
        return;
    }
    INIT_WORK(&ctx->work, mattx_statx_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// === CONTROL PLANE: DUP (Kworker Native Injector) ===
struct mattx_dup_kworker_ctx { struct work_struct work; struct mattx_sys_dup_req req; int target_node; };

static void mattx_dup_kworker(struct work_struct *work) {
    struct mattx_dup_kworker_ctx *ctx = container_of(work, struct mattx_dup_kworker_ctx, work);
    struct file *file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.old_remote_fd);
    struct mattx_sys_dup_reply reply;
    int new_fd = -EBADF;
    struct file *file_to_close = NULL;

    if (file) {
        struct task_struct *deputy = NULL;
        rcu_read_lock(); deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();
        
        struct files_struct *files = NULL;

        if (deputy) {
            task_lock(deputy);
            files = deputy->files;
            if (files)
                atomic_inc(&files->count);
            task_unlock(deputy);
        }
        if (files && real_put_files_struct) {
            int target_fd = ctx->req.new_local_fd;
            // 0061: F_DUPFD(_CLOEXEC) wants the lowest free slot >= its argument, exactly like the Surrogate's own pick
            int min_fd = (ctx->req.min_fd > 3 && ctx->req.min_fd < (u32)INT_MAX) ? (int)ctx->req.min_fd : 3;
            struct fdtable *fdt;
            u32 want;

            // 0086: a dup2() target, or a free slot for dup(), may lie beyond the Deputy's table: grow it first
            spin_lock(&files->file_lock);
            fdt = files_fdtable(files);
            if (target_fd >= 0) {
                want = target_fd;
            } else {
                for (want = min_fd; want < fdt->max_fds && rcu_dereference_raw(fdt->fd[want]); want++)
                    ;
            }
            spin_unlock(&files->file_lock);

            if (!mattx_files_grow(files, want)) {
                spin_lock(&files->file_lock);
                fdt = files_fdtable(files);
                if (target_fd < 0) { // Dynamic dup()
                    for (int j = min_fd; j < fdt->max_fds && j < MATTX_MFS_FD_BASE; j++) {
                        if (!rcu_dereference_raw(fdt->fd[j])) { target_fd = j; break; }
                    }
                }

                if (target_fd >= 0 && target_fd < fdt->max_fds) {
                    file_to_close = rcu_dereference_raw(fdt->fd[target_fd]); // In case dup2 overwrites an existing FD!
                    rcu_assign_pointer(fdt->fd[target_fd], file);
                    __set_bit(target_fd, fdt->open_fds);
                    // 0055b: dup()/dup2() clear the close_on_exec bit of the slot, F_DUPFD_CLOEXEC sets it
                    if (ctx->req.cloexec) __set_bit(target_fd, fdt->close_on_exec);
                    else __clear_bit(target_fd, fdt->close_on_exec);
                    get_file(file); // Increment refcount for the new FD slot!
                    new_fd = target_fd;
                }
                spin_unlock(&files->file_lock);

                // Safely close the overwritten file OUTSIDE the spinlock!
                if (file_to_close) fput(file_to_close);
            }
            real_put_files_struct(files);
        }
        if (deputy) put_task_struct(deputy);
        fput(file); // Release the reference we got from mattx_get_remote_file
    }

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;         // the ticket of the thread that waits for this dup (0 = legacy)
    reply.new_remote_fd = new_fd;
    reply.error = (new_fd < 0) ? new_fd : 0;
    if (cluster_map[ctx->target_node]) mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_DUP_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_dup_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_dup_req *req = payload;
    struct mattx_dup_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) {
        INIT_WORK(&ctx->work, mattx_dup_kworker);
        // A request shorter than the struct comes from a Surrogate without req_id: a legacy request (req_id 0)
        memset(&ctx->req, 0, sizeof(ctx->req));
        memcpy(&ctx->req, req, min_t(size_t, hdr->length, sizeof(*req))); ctx->target_node = hdr->sender_id;
        schedule_work(&ctx->work);
    }
}




// --- UNIVERSAL REMOTE FILE FETCHER ---
// Safely retrieves a struct file* whether it's a MattXFS file (>= 1000) or a Native Socket (< 1000)
static struct file *mattx_get_remote_file(u32 orig_pid, int remote_fd) {
    struct file *file = NULL;
    
    if (remote_fd >= 1000) {
        int slot = remote_fd - 1000;
        spin_lock(&export_lock);
        for (int i = 0; i < export_count; i++) {
            if (export_registry[i].orig_pid == orig_pid) {
                if (slot < MAX_EXPORT_FILES && export_registry[i].remote_files[slot]) {
                    file = export_registry[i].remote_files[slot];
                    get_file(file); 
                }
                break;
            }
        }
        spin_unlock(&export_lock);
    } else if (remote_fd >= 0) {
        // Native Deputy FD!
        struct task_struct *deputy = NULL;
        rcu_read_lock();
        deputy = pid_task(find_vpid(orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy) {
            if (deputy->files) {
                spin_lock(&deputy->files->file_lock);
                struct fdtable *fdt = files_fdtable(deputy->files);
                if (remote_fd < fdt->max_fds) {
                    file = rcu_dereference_raw(fdt->fd[remote_fd]);
                    if (file) get_file(file); 
                }
                spin_unlock(&deputy->files->file_lock);
            }
            put_task_struct(deputy);
        }
    }
    return file;
}



// --- DATA PLANE: SOCKET (Kworker Native Injector) ---
struct mattx_socket_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_socket_req req;
    int target_node;
};

static void mattx_socket_kworker(struct work_struct *work) {
    struct mattx_socket_kworker_ctx *ctx = container_of(work, struct mattx_socket_kworker_ctx, work);
    struct mattx_sys_socket_reply reply;
    struct socket *sock = NULL;
    struct file *file = NULL;
    struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
    const struct cred *cred = NULL, *old_cred;
    struct net *net = NULL;
    int remote_fd = -1;
    int err = -ESRCH;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;         // the ticket of the thread that waits for this socket (0 = legacy)

    // Strip non-type flags for sock_create, but keep them for the file!
    int type = ctx->req.type & SOCK_TYPE_MASK;
    int file_flags = ctx->req.type & (O_CLOEXEC | O_NONBLOCK);

    // 0093: the Deputy's network namespace and credentials, not the kworker's
    if (deputy) {
        task_lock(deputy);
        if (deputy->nsproxy)
            net = get_net(deputy->nsproxy->net_ns);
        task_unlock(deputy);
        cred = get_task_cred(deputy);
    }

    if (net && cred) {
        old_cred = override_creds(cred);

        // 1. Create the socket like the Deputy's own socket() (kern = 0: capability and LSM checks apply)
        if (ctx->req.type & ~(SOCK_TYPE_MASK | O_CLOEXEC | O_NONBLOCK))
            err = -EINVAL;
        else
            err = __sock_create(net, ctx->req.domain, type, ctx->req.protocol, &sock, 0);

        if (err == 0) {
            // 2. Allocate a file for the socket (on failure it releases the socket itself)
            file = sock_alloc_file(sock, file_flags, NULL);
            if (IS_ERR(file)) {
                err = PTR_ERR(file);
                mattx_dbg("[KWORKER] Failed to allocate file for socket (err: %d)\n", err);
            } else {
                // --- THE NATIVE INJECTOR ---
                remote_fd = mattx_deputy_fd_install(deputy, file, file_flags);
                if (remote_fd < 0) {
                    err = remote_fd;
                    remote_fd = -1;
                    fput(file);
                    mattx_dbg("[KWORKER] No FD for the new socket (err: %d)\n", err);
                } else {
                    mattx_dbg("[KWORKER] Successfully injected socket into Deputy Native FD: %d (cloexec=%d)\n", remote_fd, !!(file_flags & O_CLOEXEC));
                }
            }
        } else {
            mattx_dbg("[KWORKER] sock_create failed (err: %d)\n", err);
        }
        revert_creds(old_cred);
    }
    if (cred) put_cred(cred);
    if (net) put_net(net);
    if (deputy) put_task_struct(deputy);

    reply.remote_fd = remote_fd;
    reply.error = err;

    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_SOCKET_REPLY, &reply, sizeof(reply));
    }

    kfree(ctx);
}

static void handle_sys_socket_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_socket_req *req = payload;
        struct mattx_socket_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
        
        if (ctx) {
            INIT_WORK(&ctx->work, mattx_socket_kworker);
            // A request of a Surrogate that is older than the req_id has no such field: it is a legacy request (req_id 0)
            memset(&ctx->req, 0, sizeof(ctx->req));
            memcpy(&ctx->req, req, min_t(size_t, hdr->length, sizeof(*req)));
            ctx->target_node = hdr->sender_id;
            
            mattx_dbg("[RPC] Dispatching SOCKET_REQ to Kworker...\n");
            schedule_work(&ctx->work);
        }
    }
}


// --- DATA PLANE: BIND (Kworker Native Injector) ---
struct mattx_bind_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_bind_req req;
    int target_node;
};

static void mattx_bind_kworker(struct work_struct *work) {
    struct mattx_bind_kworker_ctx *ctx = container_of(work, struct mattx_bind_kworker_ctx, work);
    struct mattx_sys_bind_reply reply;
    struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
    struct mm_struct *mm = deputy ? get_task_mm(deputy) : NULL;
    struct pt_regs regs;
    int err = -ESRCH;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;         // the ticket of the thread that waits for this bind (0 = legacy)

    // 0093: the real bind() as the Deputy (credentials, LSM, working directory and umask for a UNIX socket path)
    if (ctx->req.addrlen < 0 || (size_t)ctx->req.addrlen > sizeof(ctx->req.addr)) {
        err = -EINVAL;
    } else if (mm && real_sys_bind) {
        memset(&regs, 0, sizeof(regs));
        regs.di = ctx->req.fd;
        regs.dx = ctx->req.addrlen;
        err = mattx_execute_as_deputy_full(deputy, real_sys_bind, &regs, NULL, 0, NULL, 0, NULL, 0, 0, -1, 0, -1, 0,
                                           &ctx->req.addr, ctx->req.addrlen, 2);
        mattx_dbg("[KWORKER] Executed bind as the Deputy. Result: %d\n", err);
    }
    if (mm) mmput(mm);
    if (deputy) put_task_struct(deputy);

    reply.error = err;
    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_BIND_REPLY, &reply, sizeof(reply));
    }
    kfree(ctx);
}

static void handle_sys_bind_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_bind_req *req = payload;
        struct mattx_bind_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
        if (ctx) {
            INIT_WORK(&ctx->work, mattx_bind_kworker);
            // A request of a Surrogate that is older than the req_id has no such field: it is a legacy request (req_id 0)
            memset(&ctx->req, 0, sizeof(ctx->req));
            memcpy(&ctx->req, req, min_t(size_t, hdr->length, sizeof(*req)));
            ctx->target_node = hdr->sender_id;
            
            mattx_dbg("[RPC] Dispatching BIND_REQ to Kworker...\n");
            schedule_work(&ctx->work);
        }
    }
}

// --- DATA PLANE: CONNECT (Kworker Native Injector & Smart Waiter) ---
/*
 * CONNECT_REQ (connect() on a socket that lives on the home node)
 *
 * Same contract as the wormhole read, recvfrom and accept: its own kworker, CANCELLABLE, exactly ONE
 * reply (req_id echoed): the real result, or -EINTR when the Surrogate's CANCEL came first.
 *
 * kernel_connect() is only ever called with O_NONBLOCK, so it never sleeps where the CANCEL cannot
 * reach us. The waiting is done here, on the socket's own wait queue (the state change of the
 * handshake wakes it, like sk_state_change of any socket), and the blocking semantics are the
 * application's, like the kernel's own connect():
 *   - an O_NONBLOCK socket returns -EINPROGRESS at once and the handshake runs on,
 *   - SO_SNDTIMEO of the socket is honoured (-EINPROGRESS when it expires, the handshake runs on),
 *   - a cancel returns -EINTR and does NOT abort the handshake: a repeated connect() then answers
 *     -EALREADY / 0 / -EISCONN natively (exactly what the kernel does after a signal).
 * The old 50 ms poll loop (no timeout, no cancel) is gone.
 */
struct mattx_connect_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_connect_req req;
    int target_node;
};

// Connects without ever blocking in kernel_connect(). 0: connected. -EINPROGRESS: non-blocking socket /
// SO_SNDTIMEO expired. -EINTR: cancelled, or nobody is left to answer (*abandoned: unload, link gone).
// Other: the real error of the connect or of the handshake.
static int mattx_connect_cancellable(struct socket *sock, struct file *file, struct sockaddr_storage *addr,
                                     int addrlen, int sender, u32 orig_pid, u32 req_id, bool *abandoned,
                                     struct task_struct *cwd_of)
{
    bool nonblock = file->f_flags & O_NONBLOCK;
    long sndtimeo = nonblock ? 0 : READ_ONCE(sock->sk->sk_sndtimeo);
    bool timed = !nonblock && sndtimeo != MAX_SCHEDULE_TIMEOUT;
    unsigned long deadline = jiffies + sndtimeo;
    bool connecting = false;
    DEFINE_WAIT_FUNC(wait, woken_wake_function);
    int err;

    // On the wait queue BEFORE the first look, so that no wake-up can slip between look and sleep
    add_wait_queue(sk_sleep(sock->sk), &wait);

    for (;;) {
        // 1. Look: never blocks
        if (!connecting) {
            struct fs_struct *old_fs = mattx_cwd_borrow(cwd_of);

            err = kernel_connect(sock, MATTX_SA_CAST(addr), addrlen, O_NONBLOCK);
            mattx_cwd_return(old_fs);
            mattx_dbg("[KWORKER] Executed kernel_connect natively. Result: %d (NonBlock: %d)\n", err, nonblock);
            if (err == -EINPROGRESS) {
                // The handshake is under way: from now on we only wait for its end
                connecting = true;
                if (!nonblock)
                    mattx_dbg("[CONNECT_DEBUG] Blocking connect returned -EINPROGRESS. Waiting for the handshake...\n");
            } else if (err == -EAGAIN && !nonblock && sock->sk->sk_family == AF_UNIX) {
                // The listener's backlog is full: a blocking connect() waits for room. Try again below.
            } else {
                break;                          // connected (0) or a real error
            }
        } else {
            __poll_t mask = vfs_poll(file, NULL);

            if (mask & (EPOLLOUT | EPOLLERR | EPOLLHUP)) {
                mattx_dbg("[CONNECT_DEBUG] Socket handshake complete! Leaving the wait.\n");
                // Check the final socket error state to see if the handshake succeeded!
                err = -sock_error(sock->sk);    // sock_error() returns positive: we need negative
                mattx_dbg("[CONNECT_DEBUG] Final handshake result: %d\n", err);
                break;
            }
        }

        // 2. Not connected yet
        if (nonblock)
            break;                              // err stays -EINPROGRESS
        if (timed && time_after(jiffies, deadline))
            break;                              // err stays -EINPROGRESS (-EAGAIN for a full AF_UNIX backlog)
        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] CONNECT for PID %u req %u cancelled by the Surrogate, handshake keeps running\n", orig_pid, req_id);
            err = -EINTR;
            break;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            err = -EINTR;
            break;
        }

        // 3. Sleep until the socket wakes us (or 10 ms, or the SO_SNDTIMEO deadline)
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(deadline - jiffies) < to)
                to = (long)(deadline - jiffies) > 0 ? (long)(deadline - jiffies) : 1;
            wait_woken(&wait, TASK_INTERRUPTIBLE, to);
        }
    }

    remove_wait_queue(sk_sleep(sock->sk), &wait);
    return err;
}

static void mattx_connect_kworker(struct work_struct *work) {
    struct mattx_connect_kworker_ctx *ctx = container_of(work, struct mattx_connect_kworker_ctx, work);
    struct mattx_sys_connect_reply reply;
    struct file *file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
    struct mattx_link *link;
    bool abandoned = false;
    int err = -EBADF;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;

    mattx_dbg("[WORMHOLE] Received CONNECT request for FD %u (req %u) from Node %d (kworker)...\n", ctx->req.fd, ctx->req.req_id, ctx->target_node);

    if (file) {
        struct socket *sock = sock_from_file(file);

        if (!sock || !sock->sk) {
            err = -ENOTSOCK;
        } else if (ctx->req.addrlen < 0 || (size_t)ctx->req.addrlen > sizeof(ctx->req.addr)) {
            err = -EINVAL;
        } else {
            struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
            const struct cred *cred = deputy ? get_task_cred(deputy) : NULL;

            if (cred) {         // 0093: connect as the Deputy
                const struct cred *old_cred = override_creds(cred);

                err = mattx_connect_cancellable(sock, file, &ctx->req.addr, ctx->req.addrlen,
                                                ctx->target_node, ctx->req.orig_pid, ctx->req.req_id, &abandoned,
                                                mattx_addr_is_unix_path(&ctx->req.addr, ctx->req.addrlen) ? deputy : NULL);
                revert_creds(old_cred);
                put_cred(cred);
            } else {
                err = -ESRCH;
            }
            if (deputy) put_task_struct(deputy);
        }
        fput(file);
    }

    reply.error = err;

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (abandoned || !link) {
        mattx_dbg("[WORMHOLE] CONNECT for FD %u (req %u): nobody left to answer, reply dropped\n", ctx->req.fd, ctx->req.req_id);
    } else {
        mattx_comm_send(link, MATTX_MSG_SYS_CONNECT_REPLY, &reply, sizeof(reply));
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_connect_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_connect_req *req = payload;
    struct mattx_connect_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] CONNECT_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_connect_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;

    mattx_dbg("[RPC] Dispatching CONNECT_REQ to Kworker...\n");
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}



static void handle_sys_lseek_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_lseek_reply *reply = (struct mattx_sys_lseek_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received LSEEK_REPLY for Orig PID %u req %u. Result: %lld\n", reply->orig_pid, reply->req_id, reply->result_offset);

        // 0063: a ticket request: only the thread that asked is woken
        if (reply->req_id) {
            if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->result_offset, NULL, 0))
                mattx_dbg("[RPC] LSEEK_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
            return;
        }

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                
                guest_registry[i].rpc_lseek_res = reply->result_offset;
                guest_registry[i].rpc_done = true;
                
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}

static void handle_sys_statx_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_statx_reply *reply = (struct mattx_sys_statx_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received STATX_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);

        // 0063: a ticket request: only the thread that asked is woken; the statx buffer travels in the ticket
        if (reply->req_id) {
            bool ok;

            if (reply->error == 0 && hdr->length < sizeof(*reply)) {
                mattx_dbg("[RPC] STATX_REPLY req %u: message too short (%u of %zu bytes), dropped\n", reply->req_id, hdr->length, sizeof(*reply));
                return;
            }
            ok = (reply->error == 0) ?
                mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, 0, &reply->statx_buf, sizeof(reply->statx_buf)) :
                mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0);

            if (!ok)
                mattx_dbg("[RPC] STATX_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
            return;
        }

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                
                if (reply->error == 0) {
                    guest_registry[i].rpc_statx_buf = kmalloc(sizeof(struct statx), GFP_ATOMIC);
                    if (guest_registry[i].rpc_statx_buf) {
                        memcpy(guest_registry[i].rpc_statx_buf, &reply->statx_buf, sizeof(struct statx));
                    }
                } else {
                    guest_registry[i].rpc_statx_buf = NULL;
                }
                
                guest_registry[i].rpc_done = true;
                
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}

static void handle_sys_dup_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_dup_reply) &&
        ((struct mattx_sys_dup_reply *)payload)->req_id) {
        struct mattx_sys_dup_reply *reply = (struct mattx_sys_dup_reply *)payload;
        // The ticket's result is the new remote FD, or -errno
        long retval = reply->error ? reply->error : (reply->new_remote_fd >= 0 ? reply->new_remote_fd : -EIO);

        mattx_dbg("[RPC] Received DUP_REPLY for Orig PID %u req %u. New remote FD: %d, error %d\n",
                  reply->orig_pid, reply->req_id, reply->new_remote_fd, reply->error);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, NULL, 0)) {
            mattx_dbg("[RPC] DUP_REPLY req %u: nobody waits for it any more\n", reply->req_id);
            // Nobody will ever claim the second FD the home node created: close it there instead of leaking it
            if (reply->error == 0 && reply->new_remote_fd >= 0) {
                struct mattx_sys_close_req close_req = { .orig_pid = reply->orig_pid, .remote_fd = reply->new_remote_fd };

                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            }
        }
        return;
    }

    if (payload) {
        struct mattx_sys_dup_reply *reply = (struct mattx_sys_dup_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received DUP_REPLY for Orig PID %u. New Remote FD: %d\n", reply->orig_pid, reply->new_remote_fd);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                guest_registry[i].rpc_remote_fd = reply->new_remote_fd;
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}

// Surrogate side: a reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
// req_id 0 is the legacy reply (fallback without task_work): it goes through the per-guest slot.
static void handle_sys_fsync_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_fsync_reply *reply = (struct mattx_sys_fsync_reply *)payload;
    int i;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FSYNC_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);

    if (reply->req_id) {
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
            mattx_dbg("[RPC] FSYNC_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
            guest_registry[i].rpc_fsync_res = reply->error;
            guest_registry[i].rpc_done = true;
            if (guest_registry[i].rpc_wq) {
                wake_up_interruptible(guest_registry[i].rpc_wq);
            }
            break;
        }
    }
    spin_unlock(&guest_lock);
}

static void handle_sys_socket_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_socket_reply) &&
        ((struct mattx_sys_socket_reply *)payload)->req_id) {
        struct mattx_sys_socket_reply *reply = (struct mattx_sys_socket_reply *)payload;
        // The ticket's result is the new remote FD, or -errno
        long retval = reply->error ? reply->error : (reply->remote_fd >= 0 ? reply->remote_fd : -EIO);

        mattx_dbg("[RPC] Received SOCKET_REPLY for Orig PID %u req %u. Remote FD: %d, error %d\n",
                  reply->orig_pid, reply->req_id, reply->remote_fd, reply->error);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, NULL, 0)) {
            mattx_dbg("[RPC] SOCKET_REPLY req %u: nobody waits for it any more\n", reply->req_id);
            // The thread gave up for good (dead link, killed) and nobody will ever claim the socket the
            // home node created for it: close the orphaned FD there instead of leaking it.
            if (reply->error == 0 && reply->remote_fd >= 0) {
                struct mattx_sys_close_req close_req = { .orig_pid = reply->orig_pid, .remote_fd = reply->remote_fd };

                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            }
        }
        return;
    }

    if (payload) {
        struct mattx_sys_socket_reply *reply = (struct mattx_sys_socket_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received SOCKET_REPLY for Orig PID %u. Remote FD: %d\n", reply->orig_pid, reply->remote_fd);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                guest_registry[i].rpc_remote_fd = reply->remote_fd;
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}

static void handle_sys_connect_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_connect_reply) &&
        ((struct mattx_sys_connect_reply *)payload)->req_id) {
        struct mattx_sys_connect_reply *reply = (struct mattx_sys_connect_reply *)payload;

        mattx_dbg("[RPC] Received CONNECT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
        // Nothing to clean up if the thread gave up: a connected socket simply stays connected on the home node
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
            mattx_dbg("[RPC] CONNECT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    if (payload) {
        struct mattx_sys_connect_reply *reply = (struct mattx_sys_connect_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received CONNECT_REPLY for Orig PID %u. Error: %d\n", reply->orig_pid, reply->error);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                // We reuse rpc_fsync_res to store generic error codes for now to save space
                guest_registry[i].rpc_fsync_res = reply->error;
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


// --- DATA PLANE: LISTEN (Kworker Native Injector) ---
struct mattx_listen_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_listen_req req;
    int target_node;
};

static void mattx_listen_kworker(struct work_struct *work) {
    struct mattx_listen_kworker_ctx *ctx = container_of(work, struct mattx_listen_kworker_ctx, work);
    struct mattx_sys_listen_reply reply;
    struct file *file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
    int err = -EBADF;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;         // the ticket of the thread that waits for this listen (0 = legacy)

    if (file) {
        struct socket *sock = sock_from_file(file);
        if (sock) {
            // Execute natively in the Kworker!
            struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
            const struct cred *cred = deputy ? get_task_cred(deputy) : NULL;

            if (cred) {         // 0093: SO_PEERCRED of the accepted connections is the Deputy, not root
                const struct cred *old_cred = override_creds(cred);

                err = kernel_listen(sock, ctx->req.backlog);
                revert_creds(old_cred);
                put_cred(cred);
            } else {
                err = -ESRCH;
            }
            if (deputy) put_task_struct(deputy);
            mattx_dbg("[KWORKER] Executed kernel_listen natively. Result: %d\n", err);
        } else {
            err = -ENOTSOCK;
        }
        fput(file);
    }

    reply.error = err;
    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_LISTEN_REPLY, &reply, sizeof(reply));
    }
    kfree(ctx);
}

static void handle_sys_listen_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_listen_req *req = payload;
        struct mattx_listen_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
        if (ctx) {
            INIT_WORK(&ctx->work, mattx_listen_kworker);
            // A request of a Surrogate that is older than the req_id has no such field: it is a legacy request (req_id 0)
            memset(&ctx->req, 0, sizeof(ctx->req));
            memcpy(&ctx->req, req, min_t(size_t, hdr->length, sizeof(*req)));
            ctx->target_node = hdr->sender_id;
            
            mattx_dbg("[RPC] Dispatching LISTEN_REQ to Kworker...\n");
            schedule_work(&ctx->work);
        }
    }
}



static void handle_sys_generic_int_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // We can reuse this logic for bind, listen, connect, fsync since they all return an integer
    // The payload structs happen to have 'orig_pid' and 'error' in the exact same memory layout
    if (payload) {
        struct mattx_sys_connect_reply *reply = (struct mattx_sys_connect_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received Integer REPLY (Err: %d) for Orig PID %u\n", reply->error, reply->orig_pid);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                guest_registry[i].rpc_fsync_res = reply->error;
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


static void handle_sys_bind_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot of the generic int reply.
    if (payload && hdr->length >= sizeof(struct mattx_sys_bind_reply) &&
        ((struct mattx_sys_bind_reply *)payload)->req_id) {
        struct mattx_sys_bind_reply *reply = (struct mattx_sys_bind_reply *)payload;

        mattx_dbg("[RPC] Received BIND_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
        // Nothing to clean up if the thread gave up: a bound socket simply stays bound on the home node
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
            mattx_dbg("[RPC] BIND_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    handle_sys_generic_int_reply(link, hdr, payload);
}

static void handle_sys_listen_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot of the generic int reply.
    if (payload && hdr->length >= sizeof(struct mattx_sys_listen_reply) &&
        ((struct mattx_sys_listen_reply *)payload)->req_id) {
        struct mattx_sys_listen_reply *reply = (struct mattx_sys_listen_reply *)payload;

        mattx_dbg("[RPC] Received LISTEN_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
        // Nothing to clean up if the thread gave up: a listening socket simply keeps listening on the home node
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
            mattx_dbg("[RPC] LISTEN_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    handle_sys_generic_int_reply(link, hdr, payload);
}

static void handle_sys_epoll_ctl_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot of the generic int reply.
    if (payload && hdr->length >= sizeof(struct mattx_sys_epoll_ctl_reply) &&
        ((struct mattx_sys_epoll_ctl_reply *)payload)->req_id) {
        struct mattx_sys_epoll_ctl_reply *reply = (struct mattx_sys_epoll_ctl_reply *)payload;

        mattx_dbg("[RPC] Received EPOLL_CTL_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
            mattx_dbg("[RPC] EPOLL_CTL_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    handle_sys_generic_int_reply(link, hdr, payload);
}

// === DATA PLANE: SENDTO ===
/*
 * SEND_REQ (sendto()/send() on a socket that lives on the home node): the kworker of the request runs on
 * mattx_wait_wq, is CANCELLABLE (see mattx_send_cancellable()) and gets exactly ONE reply with the req_id
 * echoed. The destination address of sendto() (UDP, unix datagram) is carried in the request.
 */
struct mattx_sendto_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_send_req req;      // req.data[] is a flexible array: must stay the LAST member
};

static void mattx_send_reply_send(int node, u32 orig_pid, u32 req_id, ssize_t ret)
{
    struct mattx_sys_send_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    // Zeroed: the old reply went out with uninitialised padding, and the legacy Surrogate read that padding as the result
    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.bytes_sent = ret;
    reply.error = (ret < 0) ? ret : 0;
    reply.req_id = req_id;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_SEND_REPLY, &reply, sizeof(reply));
}

static void mattx_sendto_kworker(struct work_struct *work) {
    struct mattx_sendto_kworker_ctx *ctx = container_of(work, struct mattx_sendto_kworker_ctx, work);
    struct mattx_sys_send_req *req = &ctx->req;
    size_t total_len = max_t(size_t, req->total_len, req->len);    // 0: legacy request
    bool abandoned = false;
    ssize_t ret;

    mattx_dbg("[WORMHOLE] Received SEND request for FD %u (req %u, %zu bytes of %zu, addrlen %d) from Node %d. Sending (kworker)...\n",
              req->fd, req->req_id, req->len, total_len, req->addrlen, ctx->target_node);

    ret = mattx_send_proxy(ctx->target_node, req->orig_pid, req->req_id, req->fd,
                           req->addrlen > 0 ? &req->addr : NULL, req->addrlen,
                           req->data, req->len, total_len, req->flags, &abandoned);

    if (abandoned) {
        mattx_dbg("[WORMHOLE] SEND for FD %u (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] SEND for FD %u (req %u) done: %zd\n", req->fd, req->req_id, ret);
        mattx_send_reply_send(ctx->target_node, req->orig_pid, req->req_id, ret);
    }

    kvfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_send_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_send_req *req = payload;
    struct mattx_sendto_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (req->len > MATTX_SEND_CHUNK || req->len > hdr->length - sizeof(*req) ||
        req->addrlen < 0 || req->addrlen > (int)sizeof(req->addr)) {
        printk(KERN_ERR "MattX:[WORMHOLE] SEND_REQ %u of PID %u malformed (len %zu, addrlen %d, message %u bytes)\n",
               req->req_id, req->orig_pid, req->len, req->addrlen, hdr->length);
        mattx_send_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kvmalloc(sizeof(*ctx) + req->len, GFP_KERNEL);   // the receiver kthread may sleep (it kvmalloc()s the payload as well)
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] SEND_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_send_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_sendto_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->len);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: a reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
// req_id 0 is the legacy reply (fallback without task_work): it goes through the per-guest slot.
static void handle_sys_send_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_send_reply *reply = payload;
    ssize_t result;
    int i;

    if (!payload || hdr->length < sizeof(*reply)) return;
    result = (reply->bytes_sent >= 0) ? reply->bytes_sent : reply->error;

    mattx_dbg("[RPC] Received SEND_REPLY for Orig PID %u req %u. Result: %zd\n", reply->orig_pid, reply->req_id, result);

    if (reply->req_id) {
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, result, NULL, 0))
            mattx_dbg("[RPC] SEND_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
            guest_registry[i].rpc_fsync_res = result;
            guest_registry[i].rpc_done = true;
            if (guest_registry[i].rpc_wq)
                wake_up_interruptible(guest_registry[i].rpc_wq);
            break;
        }
    }
    spin_unlock(&guest_lock);
}


// === DATA PLANE: RECVFROM ===
/*
 * 0054a: MSG_PEEK|MSG_WAITALL on a stream socket. MSG_WAITALL is emulated by taking chunks until the buffer is full, but
 * a peek takes nothing: the same bytes would be seen again and again. The kernel's tcp_recvmsg() waits until the whole
 * length is VISIBLE in the queue (or the stream ends); that is what the two cancellable receivers below do for a peek:
 * look again whenever the socket wakes us, and do not consume. This is true when nothing more can arrive.
 */
static bool mattx_stream_ended(struct socket *sock)
{
    struct sock *sk = sock->sk;

    return READ_ONCE(sk->sk_err) || (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) || READ_ONCE(sk->sk_state) == TCP_CLOSE;
}

/*
 * RECV_REQ (recv()/recvfrom() on a socket that lives on the home node)
 *
 * Same contract as the wormhole read: the request runs in its own kworker, is CANCELLABLE, and gets
 * exactly ONE reply (req_id echoed): the real result (bytes that were received are never thrown
 * away) or -EINTR when the Surrogate's CANCEL came first and nothing was consumed.
 *
 * The socket is only ever read with MSG_DONTWAIT; the waiting is done here, so the blocking
 * semantics are the application's, not the kworker's:
 *   - MSG_DONTWAIT, or an O_NONBLOCK socket: -EAGAIN at once when nothing is queued. The kernel's own
 *     recvfrom() adds the O_NONBLOCK of the file, kernel_recvmsg() does not: the old code BLOCKED
 *     the kworker for a non-blocking socket.
 *   - SO_RCVTIMEO is honoured (-EAGAIN when it expires).
 *   - MSG_WAITALL is honoured for stream sockets (a cancel or an error after some bytes returns them).
 * The wait sleeps on the socket's own wait queue (sk_sleep, like sk_wait_data): data, EOF and errors
 * wake us at once, and a 10 ms ceiling looks at cancel / unload / lost link.
 */
struct mattx_recvfrom_kworker_ctx {
    struct work_struct work;
    u32 orig_pid;
    u32 req_id;
    int fd;
    size_t size;
    int flags;
    bool want_addr;     // 0054b: the caller passed a src_addr: send the source address back
    int target_node;
};

// Returns the bytes received (for MSG_TRUNC on a datagram: its real length), 0 (EOF) or -errno;
// -EINTR: cancelled, nothing consumed. *abandoned: nobody is left to answer (unload, link gone).
// *addrlen / *addr (only when want_addr) describe the LAST message that was received, like the recvmsg() receiver:
// 0 for a stream socket, the source address for UDP and other datagram sockets.
static ssize_t mattx_recv_cancellable(struct socket *sock, struct file *file, void *buf, size_t size, int flags,
                                      bool want_addr, struct sockaddr_storage *addr, int *addrlen,
                                      int sender, u32 orig_pid, u32 req_id, bool *abandoned)
{
    bool nonblock = (flags & MSG_DONTWAIT) || (file->f_flags & O_NONBLOCK);
    bool waitall = (flags & MSG_WAITALL) && !(flags & MSG_PEEK) && sock->type == SOCK_STREAM;
    bool peekall = (flags & MSG_WAITALL) && (flags & MSG_PEEK) && sock->type == SOCK_STREAM;   // 0054a
    long rcvtimeo = nonblock ? 0 : READ_ONCE(sock->sk->sk_rcvtimeo);
    bool timed = !nonblock && rcvtimeo != MAX_SCHEDULE_TIMEOUT;
    unsigned long deadline = jiffies + rcvtimeo;
    DEFINE_WAIT_FUNC(wait, woken_wake_function);
    size_t total = 0;
    size_t peeked = 0;                          // 0054a: bytes seen by a peek (still queued, not consumed)
    ssize_t result;
    ssize_t ret;

    if (want_addr)
        *addrlen = 0;

    // On the wait queue BEFORE the first look, so that no wake-up can slip between look and sleep
    add_wait_queue(sk_sleep(sock->sk), &wait);

    for (;;) {
        struct msghdr msg = {0};
        struct sockaddr_storage src;
        struct kvec iov = { .iov_base = buf + total, .iov_len = size - total };

        // Like the kernel's own recvfrom(): the length starts at 0, a protocol that has a source address (UDP, UNIX
        // datagrams, ...) fills it in and sets the length. A TCP socket leaves it at 0.
        memset(&src, 0, sizeof(src));
        if (want_addr) {
            msg.msg_name = &src;
            msg.msg_namelen = 0;
        }

        // 1. Look: never blocks
        ret = kernel_recvmsg(sock, &msg, &iov, 1, size - total, (flags & ~MSG_WAITALL) | MSG_DONTWAIT);
        if (ret >= 0 && want_addr) {
            *addrlen = min_t(int, max_t(int, msg.msg_namelen, 0), (int)sizeof(src));
            if (*addrlen > 0)
                memcpy(addr, &src, *addrlen);
        }
        if (ret > 0 && peekall && (size_t)ret < size && !mattx_stream_ended(sock)) {
            // 0054a: PEEK|WAITALL and not all of it is visible yet: nothing was consumed, wait for more and look again
            peeked = ret;
            mattx_dbg("[WORMHOLE] RECV PEEK|WAITALL for PID %u req %u: %zd of %zu bytes visible, waiting for more\n", orig_pid, req_id, ret, size);
            ret = -EAGAIN;
        } else if (ret > 0) {
            peeked = 0;
        }
        if (ret > 0) {
            if ((size_t)ret > size - total) {   // MSG_TRUNC: the real length of a datagram
                result = ret;
                goto out;
            }
            total += ret;
            if (!waitall || total >= size) {
                result = total;
                goto out;
            }
            continue;                           // MSG_WAITALL: more, right away
        }
        if (ret != -EAGAIN) {                   // EOF (0) or a real error: bytes in hand win
            result = total ? (ssize_t)total : ret;
            goto out;
        }

        // 2. Nothing (more) queued right now
        if (nonblock || (timed && time_after(jiffies, deadline))) {
            // a peek that saw some bytes returns them (like the kernel); nothing was consumed
            result = total ? (ssize_t)total : peeked ? (ssize_t)peeked : -EAGAIN;
            goto out;
        }
        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] RECV for PID %u req %u cancelled by the Surrogate (%zu bytes in hand)\n", orig_pid, req_id, total);
            result = total ? (ssize_t)total : -EINTR;
            goto out;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            result = -EINTR;
            goto out;
        }

        // 3. Sleep until the socket wakes us (or 10 ms, or the SO_RCVTIMEO deadline)
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(deadline - jiffies) < to)
                to = (long)(deadline - jiffies) > 0 ? (long)(deadline - jiffies) : 1;
            wait_woken(&wait, TASK_INTERRUPTIBLE, to);
        }
    }

out:
    remove_wait_queue(sk_sleep(sock->sk), &wait);
    return result;
}

static void mattx_recvfrom_kworker(struct work_struct *work) {
    struct mattx_recvfrom_kworker_ctx *ctx = container_of(work, struct mattx_recvfrom_kworker_ctx, work);
    struct mattx_sys_recv_reply fail = { .orig_pid = ctx->orig_pid, .req_id = ctx->req_id };
    struct mattx_sys_recv_reply *reply = NULL;
    struct file *file = mattx_get_remote_file(ctx->orig_pid, ctx->fd);
    struct mattx_link *link;
    // The Surrogate asks for at most 4096 bytes per request as well
    size_t count = min_t(size_t, ctx->size, 4096);
    // 0054b: with want_addr the source address travels in a slot in front of the data
    size_t slot = ctx->want_addr ? sizeof(struct sockaddr_storage) : 0;
    struct sockaddr_storage srcaddr;
    int srclen = 0;
    bool abandoned = false;
    ssize_t ret = -EBADF;

    memset(&srcaddr, 0, sizeof(srcaddr));
    mattx_dbg("[WORMHOLE] Received RECV request for FD %d (req %u) from Node %d (kworker)%s...\n", ctx->fd, ctx->req_id, ctx->target_node,
              ctx->want_addr ? ", wants the source address" : "");

    if (file) {
        struct socket *sock = sock_from_file(file);
        if (sock && sock->sk) {
            reply = kmalloc(sizeof(*reply) + slot + count, GFP_KERNEL);
            if (reply) {
                memset(reply, 0, sizeof(*reply) + slot);
                // Receives straight into the reply buffer; may wait, but can be cancelled
                ret = mattx_recv_cancellable(sock, file, reply->data + slot, count, ctx->flags,
                                             ctx->want_addr, &srcaddr, &srclen,
                                             ctx->target_node, ctx->orig_pid, ctx->req_id, &abandoned);
            } else {
                ret = -ENOMEM;
            }
        } else {
            ret = -ENOTSOCK;
        }
        fput(file);
    }

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (abandoned || !link) {
        mattx_dbg("[WORMHOLE] RECV for FD %d (req %u): nobody left to answer, reply dropped\n", ctx->fd, ctx->req_id);
    } else if (reply) {
        // Only what fits travels (bytes_recv may be bigger: MSG_TRUNC)
        size_t n = ret > 0 ? min_t(size_t, ret, count) : 0;

        reply->orig_pid = ctx->orig_pid;
        reply->req_id = ctx->req_id;
        reply->bytes_recv = ret;
        reply->error = (ret < 0) ? ret : 0;
        reply->want_addr = ctx->want_addr;
        if (ctx->want_addr) {
            reply->addrlen = (ret >= 0) ? srclen : 0;
            if (reply->addrlen > 0)
                memcpy(reply->data, &srcaddr, reply->addrlen);
            mattx_dbg("[WORMHOLE] RECV for FD %d (req %u): source address %d bytes, family %d\n", ctx->fd, ctx->req_id, reply->addrlen,
                      reply->addrlen > 0 ? (int)srcaddr.ss_family : 0);
        }
        mattx_comm_send(link, MATTX_MSG_SYS_RECV_REPLY, reply, sizeof(*reply) + slot + n);
    } else {
        // No such socket (-EBADF / -ENOTSOCK) or out of memory: still answer, the Surrogate is waiting!
        fail.bytes_recv = ret;
        fail.error = ret;
        mattx_comm_send(link, MATTX_MSG_SYS_RECV_REPLY, &fail, sizeof(fail));
    }

    kfree(reply);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_recv_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_recv_req *req = payload;
    struct mattx_recvfrom_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] RECV_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_recvfrom_kworker);
    ctx->orig_pid = req->orig_pid;
    ctx->req_id = req->req_id;
    ctx->fd = req->fd;
    ctx->size = req->size;
    ctx->flags = req->flags;
    ctx->want_addr = req->want_addr != 0;
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work); // Dispatch to the Data Plane!
}


static void handle_sys_recv_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_recv_reply) &&
        ((struct mattx_sys_recv_reply *)payload)->req_id) {
        struct mattx_sys_recv_reply *reply = (struct mattx_sys_recv_reply *)payload;
        size_t datalen = hdr->length - sizeof(*reply);
        long retval = reply->bytes_recv;
        // MSG_TRUNC: retval is the real length of a datagram, only what fitted travelled with it
        size_t n = retval > 0 ? min_t(size_t, retval, datalen) : 0;
        bool done;

        mattx_dbg("[RPC] Received RECV_REPLY for Orig PID %u req %u. Bytes recv: %zd\n",
                  reply->orig_pid, reply->req_id, reply->bytes_recv);
        if (reply->want_addr) {
            // 0054b: [source address slot][data]. The ticket gets the reply from addrlen on: struct mattx_recvfrom_blob
            const size_t slot = sizeof(struct sockaddr_storage);

            BUILD_BUG_ON(offsetof(struct mattx_sys_recv_reply, data) - offsetof(struct mattx_sys_recv_reply, addrlen) !=
                         offsetof(struct mattx_recvfrom_blob, addr));
            BUILD_BUG_ON(offsetof(struct mattx_recvfrom_blob, data) - offsetof(struct mattx_recvfrom_blob, addr) != sizeof(struct sockaddr_storage));
            if (retval >= 0 && (datalen < slot || reply->addrlen < 0 || reply->addrlen > (int)slot)) {
                mattx_dbg("[RPC] RECV_REPLY req %u: malformed source address slot (%zu bytes, addrlen %d)\n", reply->req_id, datalen, reply->addrlen);
                retval = -EIO;
            }
            if (retval >= 0) {
                n = retval > 0 ? min_t(size_t, retval, datalen - slot) : 0;
                done = mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, &reply->addrlen,
                                             offsetof(struct mattx_recvfrom_blob, data) + n);
            } else {
                done = mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, NULL, 0);
            }
        } else {
            done = mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, reply->data, n);
        }
        if (!done)
            mattx_dbg("[RPC] RECV_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    if (payload) {
        struct mattx_sys_recv_reply *reply = (struct mattx_sys_recv_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received RECV_REPLY for Orig PID %u. Bytes recv: %zd\n", reply->orig_pid, reply->bytes_recv);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                
                guest_registry[i].rpc_read_bytes = reply->bytes_recv; 
                
                if (reply->bytes_recv > 0) {
                    guest_registry[i].rpc_read_buf = kmalloc(reply->bytes_recv, GFP_ATOMIC);
                    if (guest_registry[i].rpc_read_buf) {
                        memcpy(guest_registry[i].rpc_read_buf, reply->data, reply->bytes_recv);
                    } else {
                        guest_registry[i].rpc_read_bytes = -ENOMEM;
                    }
                } else {
                    guest_registry[i].rpc_read_buf = NULL;
                }

                guest_registry[i].rpc_done = true;
                
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


// --- DATA PLANE: ACCEPT4 (Kworker Native Injector) ---
/*
 * ACCEPT_REQ (accept()/accept4() on a listening socket that lives on the home node)
 *
 * Same contract as the wormhole read and recvfrom: its own kworker, CANCELLABLE, exactly ONE reply
 * (req_id echoed): the real result - an accepted connection is never thrown away - or -EINTR when the
 * Surrogate's CANCEL came first and nothing was accepted.
 *
 * kernel_accept() is only ever called with O_NONBLOCK, the waiting is done here, on the listening
 * socket's own wait queue (a new connection wakes it, like sk_data_ready of any socket), so the
 * blocking semantics are the application's:
 *   - an O_NONBLOCK listening socket returns -EAGAIN at once when no connection is pending,
 *   - SO_RCVTIMEO of the listening socket is honoured (-EAGAIN), like the kernel's own accept().
 * (The SOCK_NONBLOCK / SOCK_CLOEXEC of accept4() belong to the NEW socket, see below.)
 */
struct mattx_accept_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_accept_req req;
    int target_node;
};

// Waits for a pending connection of the listening socket. 0: *newsock is the accepted socket.
// -EAGAIN: non-blocking socket / SO_RCVTIMEO expired. -EINTR: cancelled (nothing was accepted), or
// nobody is left to answer (*abandoned: unload, link gone). Other: a real error of kernel_accept().
static int mattx_accept_cancellable(struct socket *sock, struct file *file, struct socket **newsock,
                                    int sender, u32 orig_pid, u32 req_id, bool *abandoned)
{
    bool nonblock = file->f_flags & O_NONBLOCK;
    long rcvtimeo = nonblock ? 0 : READ_ONCE(sock->sk->sk_rcvtimeo);
    bool timed = !nonblock && rcvtimeo != MAX_SCHEDULE_TIMEOUT;
    unsigned long deadline = jiffies + rcvtimeo;
    DEFINE_WAIT_FUNC(wait, woken_wake_function);
    int err;

    // On the wait queue BEFORE the first look, so that no wake-up can slip between look and sleep
    add_wait_queue(sk_sleep(sock->sk), &wait);

    for (;;) {
        // 1. Look: never blocks
        err = kernel_accept(sock, newsock, O_NONBLOCK);
        if (err != -EAGAIN)
            break;                              // a connection (0) or a real error

        // 2. No connection pending right now
        if (nonblock || (timed && time_after(jiffies, deadline)))
            break;                              // err stays -EAGAIN
        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] ACCEPT for PID %u req %u cancelled by the Surrogate, nothing accepted\n", orig_pid, req_id);
            err = -EINTR;
            break;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            err = -EINTR;
            break;
        }

        // 3. Sleep until the listening socket wakes us (or 10 ms, or the SO_RCVTIMEO deadline)
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(deadline - jiffies) < to)
                to = (long)(deadline - jiffies) > 0 ? (long)(deadline - jiffies) : 1;
            wait_woken(&wait, TASK_INTERRUPTIBLE, to);
        }
    }

    remove_wait_queue(sk_sleep(sock->sk), &wait);
    return err;
}

static void mattx_accept_kworker(struct work_struct *work) {
    struct mattx_accept_kworker_ctx *ctx = container_of(work, struct mattx_accept_kworker_ctx, work);
    struct mattx_sys_accept_reply reply;
    struct file *file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
    struct socket *sock = NULL;
    struct socket *newsock = NULL;
    struct file *newfile = NULL;
    struct task_struct *deputy = NULL;
    struct mattx_link *link;
    bool abandoned = false;
    int remote_fd = -1;
    int err = -EBADF;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;

    mattx_dbg("[WORMHOLE] Received ACCEPT request for FD %u (req %u) from Node %d (kworker)...\n", ctx->req.fd, ctx->req.req_id, ctx->target_node);

    if (file) {
        sock = sock_from_file(file);
        if (sock && sock->sk) {
            // 1. Wait for a connection, cancellable. Never blocks inside kernel_accept().
            err = mattx_accept_cancellable(sock, file, &newsock, ctx->target_node,
                                           ctx->req.orig_pid, ctx->req.req_id, &abandoned);

            if (err == 0 && newsock) {
                // 2. Map accept4 flags (SOCK_NONBLOCK, SOCK_CLOEXEC) to file flags
                int file_flags = ctx->req.flags & (O_CLOEXEC | O_NONBLOCK);
                newfile = sock_alloc_file(newsock, file_flags, NULL);

                if (IS_ERR(newfile)) {
                    err = PTR_ERR(newfile);     // sock_alloc_file() released the socket
                } else {
                    // --- THE NATIVE INJECTOR ---
                    rcu_read_lock();
                    deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID);
                    if (deputy) get_task_struct(deputy);
                    rcu_read_unlock();

                    // 0093: a native fd (the table grows); it used to be a free slot of the table as it was
                    remote_fd = mattx_deputy_fd_install(deputy, newfile, file_flags);

                    if (remote_fd < 0) {
                        err = remote_fd;
                        remote_fd = -1;
                        fput(newfile);
                    } else {
                        err = 0;
                        mattx_dbg("[KWORKER] Successfully injected accepted socket into Deputy Native FD: %d (cloexec=%d)\n", remote_fd, !!(file_flags & O_CLOEXEC));

                        // 3. Extract the peer name (client IP) natively!
                        if (newsock->ops && newsock->ops->getname) {
                            int len = newsock->ops->getname(newsock, (struct sockaddr *)&reply.addr, 2); // 2 = peer
                            if (len > 0) {
                                reply.addrlen = len;
                            }
                        }
                    }
                    if (deputy) put_task_struct(deputy);
                }
            }
        } else {
            err = -ENOTSOCK;
        }
        fput(file);
    }

    reply.remote_fd = remote_fd;
    reply.error = err;

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (abandoned || !link) {
        mattx_dbg("[WORMHOLE] ACCEPT for FD %u (req %u): nobody left to answer, reply dropped\n", ctx->req.fd, ctx->req.req_id);
    } else {
        mattx_comm_send(link, MATTX_MSG_SYS_ACCEPT_REPLY, &reply, sizeof(reply));
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_accept_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_accept_req *req = payload;
    struct mattx_accept_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] ACCEPT_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_accept_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;

    mattx_dbg("[RPC] Dispatching ACCEPT_REQ to Kworker...\n");
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}


static void handle_sys_accept_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_accept_reply) &&
        ((struct mattx_sys_accept_reply *)payload)->req_id) {
        struct mattx_sys_accept_reply *reply = (struct mattx_sys_accept_reply *)payload;
        // The ticket's result is the new remote FD, or -errno; the peer address travels as its data
        long retval = reply->error ? reply->error : reply->remote_fd;
        size_t alen = (reply->error == 0 && reply->addrlen > 0 && reply->addrlen <= sizeof(reply->addr)) ? reply->addrlen : 0;

        mattx_dbg("[RPC] Received ACCEPT_REPLY for Orig PID %u req %u. New Remote FD: %d, error %d\n",
                  reply->orig_pid, reply->req_id, reply->remote_fd, reply->error);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, &reply->addr, alen)) {
            mattx_dbg("[RPC] ACCEPT_REPLY req %u: nobody waits for it any more\n", reply->req_id);
            // The thread gave up for good (dead link, killed) and nobody will ever claim the connection
            // the home node accepted for it: close the orphaned FD there instead of leaking it.
            if (reply->error == 0 && reply->remote_fd >= 0) {
                struct mattx_sys_close_req close_req = { .orig_pid = reply->orig_pid, .remote_fd = reply->remote_fd };

                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            }
        }
        return;
    }

    if (payload) {
        struct mattx_sys_accept_reply *reply = (struct mattx_sys_accept_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received ACCEPT_REPLY for Orig PID %u. New Remote FD: %d\n", reply->orig_pid, reply->remote_fd);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {

                if (reply->error == 0) {
                    guest_registry[i].rpc_remote_fd = reply->remote_fd;
                    
                    // FIXED: Only allocate if addrlen is valid and sane!
                    if (reply->addrlen > 0 && reply->addrlen <= sizeof(struct sockaddr_storage)) {
                        guest_registry[i].rpc_read_buf = kmalloc(reply->addrlen, GFP_ATOMIC);
                        if (guest_registry[i].rpc_read_buf) {
                            memcpy(guest_registry[i].rpc_read_buf, &reply->addr, reply->addrlen);
                            guest_registry[i].rpc_fsync_res = reply->addrlen; 
                        } else {
                            guest_registry[i].rpc_fsync_res = 0;
                        }
                    } else {
                        guest_registry[i].rpc_fsync_res = 0;
                    }
                }
                
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


// --- THE TRUE POLL WORKER (Stack Diet Edition) ---
/*
 * POLL_REQ (poll(), and select()/pselect6() translated to poll, on files that live on the home node)
 *
 * Same contract as the wormhole read, recvfrom, accept and connect: its own kworker, CANCELLABLE,
 * exactly ONE reply (req_id echoed): the real result, or -EINTR when the Surrogate's CANCEL came first.
 *
 * The wait is event-driven like the kernel's own do_poll(): the files are resolved ONCE and held for the
 * whole wait, the poll table registers this kworker on the wait queue of every file in the first round
 * and the kworker sleeps until one of them wakes it. The sleep is capped at 10 ms so that the cancel, the
 * unload and the lost-link checks still run. The timeout is the application's: 0 is one round, < 0 is
 * infinite, > 0 is a deadline.
 *
 * Requests with a ticket (req_id != 0: poll(), select() and pselect6()) report like native poll(): POLLERR,
 * POLLHUP (and POLLNVAL for an FD that does not exist) are always reported, whether asked for or not; the
 * Surrogate maps them to what its syscall reports. Only the SIGSTOP fallback (req_id 0) keeps the old "only
 * what was asked for" mask, because its events translation expects exactly that.
 */
struct mattx_poll_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_poll_req req;
    int target_node;
};

// The Deputy is alive as long as its entry exists in the export registry
static bool mattx_poll_deputy_alive(u32 orig_pid)
{
    bool alive = false;
    int i;

    spin_lock(&export_lock);
    for (i = 0; i < export_count; i++) {
        if (export_registry[i].orig_pid == orig_pid) {
            alive = true;
            break;
        }
    }
    spin_unlock(&export_lock);
    return alive;
}

/*
 * The state of one poll wait. struct poll_wqueues alone is ~0.8 KB (it carries the inline poll table
 * entries) and the reply is ~0.3 KB: together they must not live on a kworker's stack (frame size).
 */
struct mattx_poll_state {
    struct poll_wqueues table;
    struct file *files[16];
    struct mattx_sys_poll_reply reply;
};

// Always answer: a failed allocation used to leave the Surrogate waiting forever. noinline_for_stack: the
// reply on this function's stack is only paid for in the (rare) case that it is needed.
static noinline_for_stack void mattx_poll_answer_nomem(struct mattx_poll_kworker_ctx *ctx)
{
    struct mattx_sys_poll_reply fail;
    struct mattx_link *link;

    memset(&fail, 0, sizeof(fail));
    fail.orig_pid = ctx->req.orig_pid;
    fail.req_id = ctx->req.req_id;
    fail.error = -ENOMEM;
    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_POLL_REPLY, &fail, sizeof(fail));
}

// The wait: fills st->reply (revents, retval or error). *abandoned: nobody is left to answer (unload, link gone).
static noinline_for_stack void mattx_poll_wait(struct mattx_poll_kworker_ctx *ctx, struct mattx_poll_state *st,
                                               bool *abandoned)
{
    struct mattx_sys_poll_req *req = &ctx->req;
    struct mattx_sys_poll_reply *reply = &st->reply;
    struct poll_wqueues *table = &st->table;
    bool timed = (req->timeout >= 0);
    unsigned long expire = 0;
    // A ticketed request reports like native poll(): POLLERR/POLLHUP/POLLNVAL are always reported
    __poll_t always = req->req_id ? (EPOLLERR | EPOLLHUP | EPOLLNVAL) : 0;
    int nfds = reply->nfds;
    int j;

    if (timed)
        expire = jiffies + msecs_to_jiffies(req->timeout);

    poll_initwait(table);

    // --- THE WAIT QUEUE LOOP ---
    for (;;) {
        int ready_count = 0;

        if (!mattx_poll_deputy_alive(req->orig_pid)) {
            reply->error = -ESRCH;
            break;
        }

        // 1. Look: never blocks. The first round registers us on every file's wait queue.
        for (j = 0; j < nfds; j++) {
            struct file *f = st->files[j];
            short events = reply->fds[j].events;
            __poll_t mask = 0;

            reply->fds[j].revents = 0;
            if (reply->fds[j].fd < 0)
                continue;                               // a negative FD is ignored, like native poll()

            if (f) {
                // What is reported: what was asked for, plus POLLERR/POLLHUP for a ticketed (native) poll()
                __poll_t keep = (__poll_t)(u16)events | always;

                table->pt._key = (__poll_t)(u16)events | EPOLLERR | EPOLLHUP;
                mask = vfs_poll(f, &table->pt) & keep;
            } else {
                mask = always & EPOLLNVAL;              // no such FD
            }

            reply->fds[j].revents = mask;
            if (mask)
                ready_count++;
        }
        table->pt._qproc = NULL;                        // registered: the next rounds only look

        if (ready_count > 0) {
            reply->retval = ready_count;
            break;
        }
        if (table->error) {
            reply->error = table->error;
            break;
        }

        // 2. Nothing ready
        if (timed && time_after_eq(jiffies, expire)) {
            reply->retval = 0;
            break;
        }
        if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
            mattx_dbg("[RPC] POLL for PID %u req %u cancelled by the Surrogate\n", req->orig_pid, req->req_id);
            reply->error = -EINTR;
            break;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
            *abandoned = true;
            break;
        }

        // 3. Sleep until one of the files wakes us (or 10 ms, or the deadline)
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(expire - jiffies) < to)
                to = (long)(expire - jiffies) > 0 ? (long)(expire - jiffies) : 1;

            set_current_state(TASK_INTERRUPTIBLE);
            if (!READ_ONCE(table->triggered))
                schedule_timeout(to);
            __set_current_state(TASK_RUNNING);
            smp_store_mb(table->triggered, 0);
        }
    }

    poll_freewait(table);
}

static void mattx_poll_kworker(struct work_struct *work) {
    struct mattx_poll_kworker_ctx *ctx = container_of(work, struct mattx_poll_kworker_ctx, work);
    struct mattx_sys_poll_req *req = &ctx->req;
    struct mattx_poll_state *st;
    struct mattx_sys_poll_reply *reply;
    struct mattx_link *link;
    bool abandoned = false;
    int nfds = req->nfds;
    int j;

    // --- THE STACK DIET FIX ---
    // Move large structs off the kernel stack and onto the heap!
    st = kzalloc(sizeof(*st), GFP_KERNEL);
    if (!st) {
        mattx_poll_answer_nomem(ctx);
        goto out_ctx;
    }
    reply = &st->reply;

    reply->orig_pid = req->orig_pid;
    reply->req_id = req->req_id;

    if (nfds < 0 || nfds > 16) {
        reply->error = -EINVAL;
        goto answer;
    }
    reply->nfds = nfds;
    memcpy(reply->fds, req->fds, sizeof(struct mattx_pollfd) * nfds);

    mattx_dbg("[RPC] Poll Worker started for Deputy PID %u (req %u, Timeout: %dms)\n", req->orig_pid, req->req_id, req->timeout);

    // The files are resolved once and held for the whole wait, like the fdget() of the native poll()
    for (j = 0; j < nfds; j++) {
        int remote_fd = reply->fds[j].fd;

        reply->fds[j].revents = 0;
        if (remote_fd >= 0)
            st->files[j] = mattx_get_remote_file(req->orig_pid, remote_fd);
    }

    mattx_poll_wait(ctx, st, &abandoned);

    for (j = 0; j < nfds; j++) {
        if (st->files[j])
            fput(st->files[j]);
    }

answer:
    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (abandoned || !link) {
        mattx_dbg("[RPC] POLL for PID %u (req %u): nobody left to answer, reply dropped\n", req->orig_pid, req->req_id);
    } else {
        mattx_dbg("[RPC] Sending POLL_REPLY (Ready: %d, error %d, req %u) back to Node %d...\n", reply->retval, reply->error, req->req_id, ctx->target_node);
        // POLL_REPLY is data, not a droppable control message: mattx_comm_send_ctrl() uses mutex_trylock and
        // silently drops the message when the send mutex is busy. The Surrogate then waits forever (poll
        // with an infinite timeout). A kworker may simply wait for the mutex.
        mattx_comm_send(link, MATTX_MSG_SYS_POLL_REPLY, reply, sizeof(*reply));
    }
    kfree(st);

out_ctx:
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}


static void handle_sys_poll_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_poll_req *req = (struct mattx_sys_poll_req *)payload;
    struct mattx_poll_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[RPC] POLL_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_poll_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;

    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_poll_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply (the SIGSTOP fallback of poll, select and pselect6): it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_poll_reply) &&
        ((struct mattx_sys_poll_reply *)payload)->req_id) {
        struct mattx_sys_poll_reply *reply = (struct mattx_sys_poll_reply *)payload;
        // The ticket's result is the number of ready entries, or -errno; the revents travel as its data
        long retval = reply->error ? reply->error : reply->retval;
        size_t dlen = (reply->error == 0 && reply->nfds > 0 && reply->nfds <= 16) ? reply->nfds * sizeof(struct mattx_pollfd) : 0;

        mattx_dbg("[RPC] Received POLL_REPLY for Orig PID %u req %u. Ready FDs: %d, error %d\n",
                  reply->orig_pid, reply->req_id, reply->retval, reply->error);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, reply->fds, dlen))
            mattx_dbg("[RPC] POLL_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    if (payload) {
        struct mattx_sys_poll_reply *reply = (struct mattx_sys_poll_reply *)payload;
        int i;

        mattx_dbg("[RPC] Received POLL_REPLY for Orig PID %u. Ready FDs: %d\n", reply->orig_pid, reply->retval);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                
                guest_registry[i].rpc_fsync_res = reply->retval; // Store the return value
                
                // Allocate a buffer to hold the updated array and pass it to the worker
                guest_registry[i].rpc_read_buf = kmalloc(sizeof(struct mattx_sys_poll_reply), GFP_ATOMIC);
                if (guest_registry[i].rpc_read_buf) {
                    memcpy(guest_registry[i].rpc_read_buf, reply, sizeof(struct mattx_sys_poll_reply));
                }
                
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


// --- THE DEPUTY HIJACK: Epoll Create ---
struct mattx_epoll_hijack_ctx {
    struct callback_head cb;
    int flags;
    u32 orig_pid;
    u32 req_id;             // the Surrogate thread's ticket (0 = legacy)
    int target_node;
};

/*
 * THE DEPUTY GUARD (VM1)
 *
 * The Deputy-side callbacks below (mattx_*_cb) are task_work that the RPC handlers queue onto a Deputy thread.
 * They run a native syscall as that thread, so they need a live thread with a files table. They can run at the
 * worst moment: the Native Funeral (mattx_guest.c) makes one Deputy thread call do_group_exit() and SIGKILLs
 * its siblings, and do_exit() runs exit_files() BEFORE exit_task_work(): a callback that is still pending then
 * runs with current->files == NULL (NULL deref in fdget() inside the native epoll_wait, seen on AlmaLinux 10).
 * The thread that called do_group_exit() has no SIGKILL pending itself, so fatal_signal_pending() alone does
 * not catch it, PF_EXITING does.
 *
 * A callback that finds its Deputy thread dying runs NO native syscall, touches no user memory, does not stop
 * the thread, and only answers its Surrogate with -ESRCH (the flat, per syscall mattx_*_fail() helpers) so a
 * Surrogate that is still alive is not left waiting. The same helpers answer when the work could not be
 * queued (the Deputy is exiting, or task_work_add() failed): no more leaked ctx, no more silent drop.
 */
static inline bool mattx_deputy_dying(void)
{
    return (READ_ONCE(current->flags) & PF_EXITING) ||
           (READ_ONCE(current->signal->flags) & SIGNAL_GROUP_EXIT) ||
           fatal_signal_pending(current) ||
           !READ_ONCE(current->files);
}

// The Deputy cannot execute the epoll_create1 (it is exiting, or the work was not queued): tell the Surrogate
static void mattx_epoll_hijack_fail(struct mattx_epoll_hijack_ctx *ctx, int err) {
    struct mattx_sys_epoll_create_reply reply;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->orig_pid;
    reply.remote_fd = err;
    reply.error = err;
    reply.req_id = ctx->req_id;
    mattx_dbg("[GUARD] epoll_create1 of PID %u not executed (Deputy exiting or not reachable), answering %d\n", ctx->orig_pid, err);
    if (cluster_map[ctx->target_node])
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_EPOLL_CREATE_REPLY, &reply, sizeof(reply));
}

// This runs INSIDE the Deputy on VM1!
static void mattx_epoll_hijack_cb(struct callback_head *cb) {
    struct mattx_epoll_hijack_ctx *ctx = container_of(cb, struct mattx_epoll_hijack_ctx, cb);
    if (mattx_deputy_dying()) {
        mattx_epoll_hijack_fail(ctx, -ESRCH);
        kfree(ctx);
        return;                 // no SIGSTOP: this thread is on its way out
    }
    struct pt_regs regs;
    int fd = -ENOSYS;
    struct mattx_sys_epoll_create_reply reply;

    memset(&reply, 0, sizeof(reply));

    // Build a dummy pt_regs to pass the flags to the x86_64 syscall wrapper
    memset(&regs, 0, sizeof(regs));
    regs.di = ctx->flags;

    if (real_sys_epoll_create1) {
        fd = real_sys_epoll_create1(&regs);
        mattx_dbg("[HIJACK] Deputy executed epoll_create1 natively. Result FD: %d\n", fd);
    }

    reply.orig_pid = ctx->orig_pid;
    reply.req_id = ctx->req_id;
    reply.remote_fd = fd;
    reply.error = (fd < 0) ? fd : 0;

    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_EPOLL_CREATE_REPLY, &reply, sizeof(reply));
    }

    kfree(ctx);
    send_sig(SIGSTOP, current, 0); // Let the kernel freeze us natively!
}

static void handle_sys_epoll_create_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_epoll_create_req wire, *req = &wire;
        struct task_struct *deputy = NULL;

        // A request shorter than the struct comes from a Surrogate without req_id: a legacy request (req_id 0)
        memset(&wire, 0, sizeof(wire));
        memcpy(&wire, payload, min_t(size_t, hdr->length, sizeof(wire)));

        mattx_dbg("[RPC] Received EPOLL_CREATE_REQ from Node %u for PID %u\n", hdr->sender_id, req->orig_pid);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy) {
            struct mattx_epoll_hijack_ctx *ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
            if (ctx) {
                ctx->flags = req->flags;
                ctx->orig_pid = req->orig_pid;
                ctx->req_id = req->req_id;
                ctx->target_node = hdr->sender_id;
                
                init_task_work(&ctx->cb, mattx_epoll_hijack_cb);
                if (!(READ_ONCE(deputy->flags) & PF_EXITING) && real_task_work_add &&
                    !real_task_work_add(deputy, &ctx->cb, TWA_SIGNAL)) {
                    // Nudge the Deputy to wake up and execute our injected code!
                    mattx_wake(deputy);
                } else {
                    mattx_epoll_hijack_fail(ctx, -ESRCH);
                    kfree(ctx);
                }
            }
            put_task_struct(deputy);
        } else {
            // No Deputy: answer, a waiting thread must not sleep for ever
            struct mattx_epoll_hijack_ctx none = { .orig_pid = req->orig_pid, .req_id = req->req_id, .target_node = hdr->sender_id };

            mattx_epoll_hijack_fail(&none, -ESRCH);
        }
    }
}


static void handle_sys_epoll_create_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_epoll_create_reply) &&
        ((struct mattx_sys_epoll_create_reply *)payload)->req_id) {
        struct mattx_sys_epoll_create_reply *reply = payload;
        long retval = reply->error ? reply->error : (reply->remote_fd >= 0 ? reply->remote_fd : -EIO);

        mattx_dbg("[RPC] Received EPOLL_CREATE_REPLY for Orig PID %u req %u. Remote FD: %d, error %d\n",
                  reply->orig_pid, reply->req_id, reply->remote_fd, reply->error);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, NULL, 0)) {
            mattx_dbg("[RPC] EPOLL_CREATE_REPLY req %u: nobody waits for it any more\n", reply->req_id);
            // Close the epoll instance nobody will ever claim instead of leaking it in the Deputy
            if (reply->error == 0 && reply->remote_fd >= 0) {
                struct mattx_sys_close_req close_req = { .orig_pid = reply->orig_pid, .remote_fd = reply->remote_fd };

                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            }
        }
        return;
    }

    if (payload) {
        struct mattx_sys_epoll_create_reply *reply = payload;
        int i;
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                guest_registry[i].rpc_remote_fd = reply->remote_fd; // Actually save the FD!
                guest_registry[i].rpc_fsync_res = reply->error;
                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) wake_up_interruptible(guest_registry[i].rpc_wq);
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}


// --- THE DEPUTY HIJACK: Epoll Ctl ---
struct mattx_epoll_ctl_ctx {
    struct callback_head cb;
    struct mattx_sys_epoll_ctl_req req;
    int target_node;
};


static void mattx_epoll_ctl_fail(struct mattx_epoll_ctl_ctx *ctx, int err) {
    struct mattx_sys_epoll_ctl_reply reply;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.error = err;
    reply.req_id = ctx->req.req_id;
    mattx_dbg("[GUARD] epoll_ctl of PID %u not executed (Deputy exiting or not reachable), answering %d\n", ctx->req.orig_pid, err);
    if (cluster_map[ctx->target_node])
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_EPOLL_CTL_REPLY, &reply, sizeof(reply));
}

static void mattx_epoll_ctl_cb(struct callback_head *cb) {
    struct mattx_epoll_ctl_ctx *ctx = container_of(cb, struct mattx_epoll_ctl_ctx, cb);
    if (mattx_deputy_dying()) {
        mattx_epoll_ctl_fail(ctx, -ESRCH);
        kfree(ctx);
        return;                 // no SIGSTOP: this thread is on its way out
    }
    struct pt_regs *task_regs = task_pt_regs(current); // We are the Deputy!
    struct pt_regs regs;
    int ret = -EFAULT;
    struct mattx_sys_epoll_ctl_reply reply;

    // --- THE USER-SPACE SCRATCHPAD HACK ---
    // x86_64 has a 128-byte "red zone" below the stack pointer.
    // We safely allocate space below that to pass our struct!
    unsigned long user_ptr = task_regs->sp - 128 - sizeof(struct epoll_event);

    // Copy the event struct to the Deputy's user-space stack
    if (copy_to_user((void __user *)user_ptr, &ctx->req.event, sizeof(struct epoll_event)) == 0) {
        memset(&regs, 0, sizeof(regs));
        regs.di = ctx->req.epfd;
        regs.si = ctx->req.op;
        regs.dx = ctx->req.fd;
        regs.r10 = user_ptr; // Pass the perfectly valid USER pointer!

        if (real_sys_epoll_ctl) {
            ret = real_sys_epoll_ctl(&regs);
            mattx_dbg("[HIJACK] Deputy executed epoll_ctl natively. Result: %d\n", ret);
        }
    }

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.error = ret;
    reply.req_id = ctx->req.req_id;

    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_EPOLL_CTL_REPLY, &reply, sizeof(reply));
    }

    kfree(ctx);
    send_sig(SIGSTOP, current, 0); // Let the kernel freeze us natively!
}


static void handle_sys_epoll_ctl_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_epoll_ctl_req wire, *req = &wire;
        struct task_struct *deputy = NULL;

        // A request shorter than the struct comes from a Surrogate without req_id: a legacy request (req_id 0)
        memset(&wire, 0, sizeof(wire));
        memcpy(&wire, payload, min_t(size_t, hdr->length, sizeof(wire)));

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy) {
            struct mattx_epoll_ctl_ctx *ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
            if (ctx) {
                memcpy(&ctx->req, req, sizeof(*req));
                ctx->target_node = hdr->sender_id;
                
                init_task_work(&ctx->cb, mattx_epoll_ctl_cb);
                if (!(READ_ONCE(deputy->flags) & PF_EXITING) && real_task_work_add &&
                    !real_task_work_add(deputy, &ctx->cb, TWA_SIGNAL)) {
                    mattx_wake(deputy);
                } else {
                    mattx_epoll_ctl_fail(ctx, -ESRCH);
                    kfree(ctx);
                }
            }
            put_task_struct(deputy);
        } else {
            // No Deputy: answer, a waiting thread must not sleep for ever
            struct mattx_epoll_ctl_ctx none = { .req = *req, .target_node = hdr->sender_id };

            mattx_epoll_ctl_fail(&none, -ESRCH);
        }
    }
}

// --- THE DEPUTY HIJACK: Epoll Wait ---
struct mattx_epoll_wait_ctx {
    struct callback_head cb;
    struct mattx_sys_epoll_wait_req req;
    int target_node;
};

// --- Home side: epoll_wait requests the Surrogate gave up on ---
struct mattx_epoll_cancelled {
    struct list_head node;
    int sender; // Surrogate node that gave up (req_id is a per-node counter!)
    u32 orig_pid;
    u32 req_id;
    unsigned long when;
};
static LIST_HEAD(mattx_epoll_cancelled_list);
static DEFINE_SPINLOCK(mattx_epoll_cancelled_lock);
#define MATTX_EPOLL_CANCELLED_MAX 256
static int mattx_epoll_cancelled_count;

#define MATTX_EPOLL_CANCELLED_TTL (60 * HZ)

// Caller holds mattx_epoll_cancelled_lock. The list is in arrival order: oldest entries first.
static void mattx_epoll_cancelled_expire_locked(void)
{
    struct mattx_epoll_cancelled *c;

    while (!list_empty(&mattx_epoll_cancelled_list)) {
        c = list_first_entry(&mattx_epoll_cancelled_list, struct mattx_epoll_cancelled, node);
        if (!time_after(jiffies, c->when + MATTX_EPOLL_CANCELLED_TTL))
            break;
        mattx_dbg("[RPC] Expiring stale epoll cancel (node %d, PID %u, req %u)\n",
                  c->sender, c->orig_pid, c->req_id);
        list_del(&c->node);
        kfree(c);
        mattx_epoll_cancelled_count--;
    }
}

// True (and the entry is consumed) if this request was cancelled.
static bool mattx_epoll_take_cancelled(int sender, u32 orig_pid, u32 req_id)
{
    struct mattx_epoll_cancelled *c, *tmp;
    bool hit = false;

    spin_lock(&mattx_epoll_cancelled_lock);
    mattx_epoll_cancelled_expire_locked();    
    list_for_each_entry_safe(c, tmp, &mattx_epoll_cancelled_list, node) {
        if (c->sender == sender && c->orig_pid == orig_pid && c->req_id == req_id) {
            list_del(&c->node);
            kfree(c);
            mattx_epoll_cancelled_count--;
            hit = true;
            break;
        }
    }
    spin_unlock(&mattx_epoll_cancelled_lock);
    return hit;
}

// Peek without consuming (the kworker polls this every 10 ms).
static bool mattx_epoll_is_cancelled(int sender, u32 orig_pid, u32 req_id)
{
    struct mattx_epoll_cancelled *c;
    bool hit = false;

    spin_lock(&mattx_epoll_cancelled_lock);
    mattx_epoll_cancelled_expire_locked();
    list_for_each_entry(c, &mattx_epoll_cancelled_list, node) {
        if (c->sender == sender && c->orig_pid == orig_pid && c->req_id == req_id) {
            hit = true;
            break;
        }
    }
    spin_unlock(&mattx_epoll_cancelled_lock);
    return hit;
}


// --- Home side: generic CANCEL registry (ticket-based requests, MATTX_MSG_SYS_REQ_CANCEL) ---
// A Surrogate thread that gives up on a proxied request (signal, freeze for a migration or recall)
// names it by (its node, orig_pid, req_id). The kworker serving the request polls this list.
struct mattx_req_cancelled {
    struct list_head node;
    int sender;         // Surrogate node: req_id is a per-node counter
    u32 orig_pid;
    u32 req_id;
    unsigned long when;
};
static LIST_HEAD(mattx_req_cancelled_list);
static DEFINE_SPINLOCK(mattx_req_cancelled_lock);
static int mattx_req_cancelled_count;
#define MATTX_REQ_CANCELLED_MAX 256
#define MATTX_REQ_CANCELLED_TTL (60 * HZ)

// Caller holds mattx_req_cancelled_lock. The list is in arrival order: oldest entries first.
static void mattx_req_cancelled_expire_locked(void)
{
    struct mattx_req_cancelled *c;

    while (!list_empty(&mattx_req_cancelled_list)) {
        c = list_first_entry(&mattx_req_cancelled_list, struct mattx_req_cancelled, node);
        if (mattx_req_cancelled_count <= MATTX_REQ_CANCELLED_MAX &&
            !time_after(jiffies, c->when + MATTX_REQ_CANCELLED_TTL))
            break;
        list_del(&c->node);
        kfree(c);
        mattx_req_cancelled_count--;
    }
}

// True (and the entry is consumed) if the Surrogate cancelled this request
static bool mattx_req_take_cancelled(int sender, u32 orig_pid, u32 req_id)
{
    struct mattx_req_cancelled *c, *tmp;
    bool hit = false;

    spin_lock(&mattx_req_cancelled_lock);
    mattx_req_cancelled_expire_locked();
    list_for_each_entry_safe(c, tmp, &mattx_req_cancelled_list, node) {
        if (c->sender == sender && c->orig_pid == orig_pid && c->req_id == req_id) {
            list_del(&c->node);
            kfree(c);
            mattx_req_cancelled_count--;
            hit = true;
            break;
        }
    }
    spin_unlock(&mattx_req_cancelled_lock);
    return hit;
}

static void handle_sys_req_cancel(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_req_cancel *cancel = payload;
    struct mattx_req_cancelled *c;

    if (!payload || hdr->length < sizeof(*cancel)) return;

    c = kmalloc(sizeof(*c), GFP_KERNEL);
    if (!c) {
        printk(KERN_ERR "MattX:[RPC] CANCEL for PID %u req %u dropped: out of memory\n", cancel->orig_pid, cancel->req_id);
        return;
    }
    c->sender = hdr->sender_id;
    c->orig_pid = cancel->orig_pid;
    c->req_id = cancel->req_id;
    c->when = jiffies;

    spin_lock(&mattx_req_cancelled_lock);
    list_add_tail(&c->node, &mattx_req_cancelled_list);
    mattx_req_cancelled_count++;
    mattx_req_cancelled_expire_locked();
    spin_unlock(&mattx_req_cancelled_lock);

    mattx_dbg("[RPC] CANCEL from Node %d for PID %u req %u\n", hdr->sender_id, cancel->orig_pid, cancel->req_id);
}

static void mattx_req_cancelled_purge(void)
{
    struct mattx_req_cancelled *c, *tmp;

    spin_lock(&mattx_req_cancelled_lock);
    list_for_each_entry_safe(c, tmp, &mattx_req_cancelled_list, node) {
        list_del(&c->node);
        kfree(c);
    }
    mattx_req_cancelled_count = 0;
    spin_unlock(&mattx_req_cancelled_lock);
}


void mattx_epoll_cancelled_purge(void)
{
    struct mattx_epoll_cancelled *c, *tmp;

    mattx_req_cancelled_purge();    // the generic CANCEL registry goes with the epoll one

    spin_lock(&mattx_epoll_cancelled_lock);
    list_for_each_entry_safe(c, tmp, &mattx_epoll_cancelled_list, node) {
        list_del(&c->node);
        kfree(c);
    }
    mattx_epoll_cancelled_count = 0;
    spin_unlock(&mattx_epoll_cancelled_lock);
}


// --- Surrogate side: threads waiting for an epoll_wait reply ---
static LIST_HEAD(mattx_epoll_pending_list);
static DEFINE_SPINLOCK(mattx_epoll_pending_lock);
static atomic_t mattx_epoll_req_seq = ATOMIC_INIT(0);

struct mattx_epoll_pending *mattx_epoll_pending_add(u32 orig_pid, int home_node)
{
    struct mattx_epoll_pending *p = kzalloc(sizeof(*p), GFP_KERNEL);

    if (!p)
        return NULL;
    p->orig_pid = orig_pid;
    p->home_node = home_node;
    p->req_id = (u32)atomic_inc_return(&mattx_epoll_req_seq);
    init_completion(&p->done);
    spin_lock(&mattx_epoll_pending_lock);
    list_add_tail(&p->node, &mattx_epoll_pending_list);
    spin_unlock(&mattx_epoll_pending_lock);
    return p;
}

void mattx_epoll_pending_del(struct mattx_epoll_pending *p)
{
    spin_lock(&mattx_epoll_pending_lock);
    list_del_init(&p->node);
    spin_unlock(&mattx_epoll_pending_lock);
    kfree(p->events);
    kfree(p);
}


/*
 * THE TICKET (Surrogate side): one proxied request that exactly ONE thread waits for.
 *
 * Only the calling thread sleeps (the other threads of the process keep running, which they must:
 * one of them is usually what makes the call return), and the reply finds its waiter by req_id
 * instead of through a slot that is shared by the whole process. The syscall-specific parts stay
 * flat and per syscall (own _req/_reply, task_work function, reply handler and home kworker); only
 * this small skeleton is shared: id, list, completion, result and an optional data buffer.
 */
static LIST_HEAD(mattx_ticket_list);
static DEFINE_SPINLOCK(mattx_ticket_lock);
static atomic_t mattx_ticket_seq = ATOMIC_INIT(0);

// How long an interrupted thread waits for the home node's final answer to its CANCEL. The home
// kworkers look at their cancel flag every few ms, so this only matters if the home node is dead.
#define MATTX_TICKET_CANCEL_WAIT (5 * HZ)

struct mattx_ticket *mattx_ticket_add(u32 orig_pid, int home_node, size_t data_cap)
{
    struct mattx_ticket *t = kzalloc(sizeof(*t), GFP_KERNEL);
    u32 id;

    if (!t)
        return NULL;
    do {
        id = (u32)atomic_inc_return(&mattx_ticket_seq);
    } while (!id);              // 0 is reserved: "no ticket" (legacy replies)
    t->orig_pid = orig_pid;
    t->home_node = home_node;
    t->req_id = id;
    t->data_cap = data_cap;
    init_completion(&t->done);
    spin_lock(&mattx_ticket_lock);
    list_add_tail(&t->node, &mattx_ticket_list);
    spin_unlock(&mattx_ticket_lock);
    return t;
}

void mattx_ticket_del(struct mattx_ticket *t)
{
    if (!t)
        return;
    spin_lock(&mattx_ticket_lock);
    list_del_init(&t->node);
    spin_unlock(&mattx_ticket_lock);
    kvfree(t->data);
    kfree(t);
}

// Reply handler side. False if nobody waits for this reply any more (the waiter gave up).
bool mattx_ticket_complete(int home_node, u32 orig_pid, u32 req_id, long retval, const void *data, size_t len)
{
    struct mattx_ticket *t;
    void *copy = NULL;
    bool found = false;

    if (data && len) {
        copy = kvmalloc(len, GFP_KERNEL);       // a MattXFS read reply can carry up to MATTX_VFS_READ_MAX
        if (copy)
            memcpy(copy, data, len);
        else
            retval = -ENOMEM;
    }

    spin_lock(&mattx_ticket_lock);
    list_for_each_entry(t, &mattx_ticket_list, node) {
        if (t->req_id == req_id && t->orig_pid == orig_pid && t->home_node == home_node) {
            if (copy && len > t->data_cap) {    // more than the waiter asked for: protocol error
                kvfree(copy);
                copy = NULL;
                retval = -EIO;
            }
            kvfree(t->data);
            t->data = copy;
            t->data_len = copy ? len : 0;
            copy = NULL;                        // now owned by the ticket
            t->retval = retval;
            complete(&t->done);
            found = true;
            break;
        }
    }
    spin_unlock(&mattx_ticket_lock);

    kvfree(copy);                               // nobody waits: drop it
    return found;
}

/* Coverage counters (/sys/module/mattx/parameters/ticket_*): waits interrupted by a freeze/signal (CANCEL sent), and
 * those that got a final answer to the CANCEL. A cancelled wait is the interrupted path every ticketed syscall has. */
static atomic_long_t mattx_ticket_cancels = ATOMIC_LONG_INIT(0), mattx_ticket_cancel_answered = ATOMIC_LONG_INIT(0);
MATTX_COUNTER_PARAM(ticket_cancels, mattx_ticket_cancels);
MATTX_COUNTER_PARAM(ticket_cancel_answered, mattx_ticket_cancel_answered);

/*
 * Waits for the reply. 0: the reply is in (t->retval, t->data). The wait is interruptible so that a
 * signal, or the freeze that precedes a migration or recall (a task_work), can always stop the
 * thread. Then the home node is told to finish the request (MATTX_MSG_SYS_REQ_CANCEL) and we wait,
 * bounded and killable, for its FINAL answer: either the real result (the request had already
 * completed, e.g. the bytes a read consumed: they are never thrown away) or -EINTR (cancelled, nothing
 * consumed). -EINTR: no reply could be obtained at all (dying task, lost link, dead home node).
 * A timeout (MAX_SCHEDULE_TIMEOUT = none) that elapses is handled like an interruption.
 */
int mattx_ticket_wait(struct mattx_ticket *t, long timeout)
{
    struct mattx_sys_req_cancel cancel = { .orig_pid = t->orig_pid, .req_id = t->req_id };
    struct mattx_link *link;
    long rc;

    rc = wait_for_completion_interruptible_timeout(&t->done, timeout);
    if (rc > 0)
        return 0;

    if (t->home_node < 0 || t->home_node >= MAX_NODES)
        return -EINTR;
    link = READ_ONCE(cluster_map[t->home_node]);    // we may have slept for a very long time
    if (!link) {
        mattx_dbg("[RPC] PID %u req %u: link to node %d is gone, CANCEL not sent\n", t->orig_pid, t->req_id, t->home_node);
        return -EINTR;
    }
    if (mattx_comm_send(link, MATTX_MSG_SYS_REQ_CANCEL, &cancel, sizeof(cancel)) < 0) {
        mattx_dbg("[RPC] PID %u req %u: CANCEL send failed\n", t->orig_pid, t->req_id);
        return -EINTR;
    }

    atomic_long_inc(&mattx_ticket_cancels);
    rc = wait_for_completion_killable_timeout(&t->done, MATTX_TICKET_CANCEL_WAIT);
    if (rc > 0) {
        atomic_long_inc(&mattx_ticket_cancel_answered);
        return 0;
    }
    mattx_dbg("[RPC] PID %u req %u: no answer to the CANCEL, giving up\n", t->orig_pid, t->req_id);
    return -EINTR;
}

/*
 * Same, but only a FATAL signal ends the wait (0032a). A page fault cannot be restarted by the filesystem: an ordinary signal
 * (the SIGSTOP of a migration freeze, a timer, SIGCHLD) that interrupted the read would end in SIGBUS, and a retry loop
 * would spin because the signal stays pending until the task is back in user mode. The stop / handler simply comes after the fault.
 */
int mattx_ticket_wait_killable(struct mattx_ticket *t)
{
    struct mattx_sys_req_cancel cancel = { .orig_pid = t->orig_pid, .req_id = t->req_id };
    struct mattx_link *link;

    if (wait_for_completion_killable(&t->done) == 0)
        return 0;

    if (t->home_node < 0 || t->home_node >= MAX_NODES)
        return -EINTR;
    link = READ_ONCE(cluster_map[t->home_node]);
    if (!link || mattx_comm_send(link, MATTX_MSG_SYS_REQ_CANCEL, &cancel, sizeof(cancel)) < 0)
        return -EINTR;
    if (wait_for_completion_killable_timeout(&t->done, MATTX_TICKET_CANCEL_WAIT) > 0)
        return 0;
    return -EINTR;
}


/*
 * ENGINE 2: an interruptible helper kthread for the waits that have no poll interface (issue #67, P2).
 *
 * Reads, receives, writes and sends wait by polling readiness and then make ONE plain call (Engine 1).
 * Some waits cannot be polled: the open of a FIFO that has no partner yet, a blocking POSIX lock
 * (F_SETLKW), ... The kernel sleeps in them, interruptibly, and only a signal makes them return.
 * kworkers do not take signals, so such a call runs in a small kthread that does (allow_signal, the way
 * lockd and nfsd do it). The kworker of the request owns the helper: it waits in short rounds, checks
 * CANCEL / unload / lost link and calls mattx_blocker_kick() when the Surrogate gave up.
 *
 * The signal is sent again every round: a kthread ignores every signal until it has called
 * allow_signal(), so one that arrives too early is lost. mattx_blocker_finish() joins the helper
 * (kthread_stop), so it can never outlive the kworker, and the kworker is counted in
 * mattx_cancellable_inflight for rmmod.
 */
struct mattx_blocker {
    struct task_struct *task;
    struct completion done;
    long (*fn)(void *arg);
    void *arg;
    long ret;
};

static int mattx_blocker_thread(void *data)
{
    struct mattx_blocker *b = data;

    allow_signal(SIGKILL);
    b->ret = b->fn(b->arg);
    flush_signals(current);
    complete(&b->done);
    return 0;
}

struct mattx_blocker *mattx_blocker_start(const char *name, long (*fn)(void *arg), void *arg)
{
    struct mattx_blocker *b = kzalloc(sizeof(*b), GFP_KERNEL);
    struct task_struct *task;

    if (!b)
        return ERR_PTR(-ENOMEM);
    init_completion(&b->done);
    b->fn = fn;
    b->arg = arg;

    task = kthread_create(mattx_blocker_thread, b, "mattx-blk/%s", name);
    if (IS_ERR(task)) {
        long err = PTR_ERR(task);

        kfree(b);
        return ERR_PTR(err);
    }
    get_task_struct(task);          // kthread_stop() and the kicks stay valid after the helper has exited
    b->task = task;
    wake_up_process(task);
    return b;
}

// True: fn has returned (its result is ready). False: still running after the timeout.
bool mattx_blocker_wait(struct mattx_blocker *b, unsigned long timeout)
{
    return wait_for_completion_timeout(&b->done, timeout) > 0 || completion_done(&b->done);
}

void mattx_blocker_kick(struct mattx_blocker *b)
{
    if (!completion_done(&b->done))
        send_sig(SIGKILL, b->task, 1);
}

long mattx_blocker_finish(struct mattx_blocker *b)
{
    long ret;

    kthread_stop(b->task);          // joins; the helper has returned, or returns as soon as fn does
    put_task_struct(b->task);
    ret = b->ret;
    kfree(b);
    return ret;
}


/*
 * === DATA PLANE: OPENAT (kprobe fallback, issue #67, P2) ===
 *
 * OPEN_REQ: the open runs in its own kworker on mattx_wait_wq, is CANCELLABLE and gets exactly ONE reply
 * with the req_id echoed. The open of a FIFO that has no partner yet (and a few other files) sleeps in the
 * kernel until something happens elsewhere: such an open runs in an Engine 2 helper kthread that a signal
 * can interrupt (mattx_open_cancellable()), everything else is a plain filp_open().
 *
 * mattx_open_cancellable() is shared with the MattXFS open (handle_vfs_open_req).
 */

// The helper kthread of Engine 2 for a blocking open: wears the identity and calls filp_open().
struct mattx_open_blk_arg {
    const char *path;
    int flags;
    umode_t mode;
    const struct cred *cred;
};

static long mattx_open_blk_fn(void *arg)
{
    struct mattx_open_blk_arg *a = arg;
    const struct cred *old_cred = override_creds(a->cred);
    struct file *f = filp_open(a->path, a->flags, a->mode);

    revert_creds(old_cred);
    // A kick (SIGKILL) interrupts the open: tell the kworker so
    if (IS_ERR(f) && (PTR_ERR(f) == -ERESTARTSYS || PTR_ERR(f) == -ERESTARTNOINTR))
        f = ERR_PTR(-EINTR);
    return (long)f;
}

/*
 * Opens 'path' wearing 'cred'. A FIFO that is opened without O_NONBLOCK and not O_RDWR waits for its
 * partner: that open is run by an interruptible helper and watched every 10 ms for a CANCEL of the Surrogate,
 * an unloading module and a lost link. Every other file is opened at once. The classification is a plain
 * lookup before the open: a file that is swapped for a FIFO in between is opened without the cancel (rare).
 * Returns the file or ERR_PTR; -EINTR: cancelled, nothing is left open. *abandoned: nobody is left to answer.
 */
static struct file *mattx_open_cancellable(const char *path, int flags, umode_t mode, const struct cred *cred,
                                           int sender, u32 orig_pid, u32 req_id, bool *abandoned)
{
    struct mattx_open_blk_arg arg = { .path = path, .flags = flags, .mode = mode, .cred = cred };
    struct mattx_blocker *b;
    struct file *f;
    bool may_block = false;
    bool cancelled = false;

    if (req_id && mattx_req_take_cancelled(sender, orig_pid, req_id)) {
        mattx_dbg("[WORMHOLE] OPEN for PID %u req %u cancelled by the Surrogate before it started\n", orig_pid, req_id);
        return ERR_PTR(-EINTR);
    }

    if (!(flags & O_NONBLOCK) && (flags & O_ACCMODE) != O_RDWR) {
        const struct cred *old_cred = override_creds(cred);
        struct path p;

        if (kern_path(path, LOOKUP_FOLLOW, &p) == 0) {
            may_block = S_ISFIFO(d_inode(p.dentry)->i_mode);
            path_put(&p);
        }
        revert_creds(old_cred);
    }

    if (!may_block) {
        const struct cred *old_cred = override_creds(cred);

        f = filp_open(path, flags, mode);
        revert_creds(old_cred);
        return f;
    }

    mattx_dbg("[WORMHOLE] OPEN '%s' for PID %u req %u may block (FIFO): interruptible helper\n", path, orig_pid, req_id);
    b = mattx_blocker_start("open", mattx_open_blk_fn, &arg);
    if (IS_ERR(b))
        return ERR_CAST(b);

    while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
        if (!cancelled && req_id && mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] OPEN for PID %u req %u cancelled by the Surrogate, kicking the helper\n", orig_pid, req_id);
            cancelled = true;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            cancelled = true;
        }
        if (cancelled)
            mattx_blocker_kick(b);      // every round: a signal that came too early is lost
    }

    f = (struct file *)mattx_blocker_finish(b);
    if (cancelled) {
        // The open and the cancel met: nothing may stay open for a Surrogate that gave up
        if (!IS_ERR(f))
            fput(f);
        return ERR_PTR(-EINTR);
    }
    return f;
}

struct mattx_open_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_open_req req;      // must stay the LAST member: the path follows it (req.pathlen bytes)
};

static void mattx_open_reply_send(int node, u32 orig_pid, u32 req_id, int remote_fd, int err)
{
    struct mattx_sys_open_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.remote_fd = remote_fd;
    reply.error = err;
    reply.req_id = req_id;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_OPEN_REPLY, &reply, sizeof(reply));
}

/*
 * A relative path is relative to a base directory, not to the kworker's: the Deputy's working directory (AT_FDCWD) or,
 * for openat(dirfd, ...), the directory the Surrogate's Ghost dirfd stands for (the Deputy's file 'dirfd'; issue #67,
 * P3). The base is read as text (d_path) with a reference on it, so it cannot vanish meanwhile; the Deputy's
 * fs_struct itself is never borrowed, so a Deputy that dies in the middle of the open cannot pull it out from under
 * us. Opening 'base/name' by text keeps the real openat semantics for ".." and symlinks (file_open_root() would make
 * the directory the ROOT of the lookup). out must hold PATH_MAX bytes.
 */
static int mattx_open_resolve_path(struct task_struct *deputy, u32 orig_pid, int dirfd, const char *name, char *out)
{
    struct path pwd;
    char *page, *cwd;
    int n;

    if (name[0] == '/') {                   // an absolute path ignores the base, like the kernel
        strscpy(out, name, PATH_MAX);
        return 0;
    }

    if (dirfd == AT_FDCWD) {
        task_lock(deputy);
        if (!deputy->fs) {
            task_unlock(deputy);
            return -ESRCH;
        }
        get_fs_pwd(deputy->fs, &pwd);
        task_unlock(deputy);
    } else {
        struct file *df = mattx_get_remote_file(orig_pid, dirfd);
        bool isdir;

        if (!df) {
            mattx_dbg("[KWORKER] openat: the Deputy has no FD %d\n", dirfd);
            return -EBADF;
        }
        pwd = df->f_path;
        path_get(&pwd);
        isdir = d_is_dir(pwd.dentry);
        fput(df);
        if (!isdir) {
            path_put(&pwd);
            return -ENOTDIR;
        }
    }

    if (d_unlinked(pwd.dentry)) {           // the directory was removed: nothing can be created or found in it
        path_put(&pwd);
        return -ENOENT;
    }
    page = (char *)__get_free_page(GFP_KERNEL);
    if (!page) {
        path_put(&pwd);
        return -ENOMEM;
    }
    cwd = d_path(&pwd, page, PAGE_SIZE);
    path_put(&pwd);
    if (IS_ERR(cwd) || cwd[0] != '/') {     // "(unreachable)": the directory is outside this root
        free_page((unsigned long)page);
        return -ENOENT;
    }
    n = snprintf(out, PATH_MAX, "%s%s%s", cwd, strcmp(cwd, "/") ? "/" : "", name);
    free_page((unsigned long)page);
    if (dirfd != AT_FDCWD)
        mattx_dbg("[KWORKER] openat(dirfd=%d, '%s') -> '%s'\n", dirfd, name, out);
    return n >= PATH_MAX ? -ENAMETOOLONG : 0;
}

static void mattx_open_kworker(struct work_struct *work) {
    struct mattx_open_kworker_ctx *ctx = container_of(work, struct mattx_open_kworker_ctx, work);
    struct mattx_sys_open_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    const struct cred *cred = NULL;
    struct file *filp = NULL;
    char *path = NULL;
    bool abandoned = false;
    int remote_fd = -1;
    int err = -ESRCH;

    req->filename[req->pathlen - 1] = '\0';      // validated by handle_sys_open_req(), belt and braces

    rcu_read_lock();
    deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
    if (deputy) get_task_struct(deputy);
    rcu_read_unlock();

    if (deputy) {
        path = kmalloc(PATH_MAX, GFP_KERNEL);
        // Temporarily wear the Deputy's face so file permissions are checked correctly (a reference
        // that stays valid for the helper kthread of a blocking open as well)
        cred = get_task_cred(deputy);
        if (!path) {
            err = -ENOMEM;
        } else {
            err = mattx_open_resolve_path(deputy, req->orig_pid, req->dirfd, req->filename, path);
        }

        if (!err) {
            // Open the file natively in the kernel! (No user-space scratchpad needed!)
            filp = mattx_open_cancellable(path, req->flags, req->mode, cred,
                                          ctx->target_node, req->orig_pid, req->req_id, &abandoned);
            if (IS_ERR(filp)) {
                err = PTR_ERR(filp);
                mattx_dbg("[KWORKER] Failed to open file '%s' (err: %d)\n", path, err);
            } else if (abandoned) {
                fput(filp);
                err = -EINTR;
            } else {
                // --- THE NATIVE INJECTOR ---
                // Forcefully inject the open file into the sleeping Deputy's FD table!
                // 0093: a native fd (the table grows); it used to be a free slot of the table as it was
                remote_fd = mattx_deputy_fd_install(deputy, filp, req->flags);
                if (remote_fd < 0) {
                    err = remote_fd;
                    remote_fd = -1;
                }

                if (remote_fd == -1) {
                    fput(filp);
                } else {
                    mattx_dbg("[KWORKER] Successfully injected '%s' into Deputy Native FD: %d\n", path, remote_fd);
                }
            }
        }
        put_cred(cred);
        kfree(path);
        put_task_struct(deputy);
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] OPEN '%s' (req %u): nobody left to answer, reply dropped\n", req->filename, req->req_id);
    } else {
        mattx_open_reply_send(ctx->target_node, req->orig_pid, req->req_id, remote_fd, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_open_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_open_req *req = payload;
    struct mattx_open_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + req->pathlen ||
        req->filename[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] OPEN_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_open_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -1, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] OPEN_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_open_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -1, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_open_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;

    mattx_dbg("[RPC] Dispatching OPEN_REQ for '%s' (req %u) to Kworker...\n", req->filename, req->req_id);
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: a reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
// req_id 0 is the legacy reply (fallback without task_work): it goes through the per-guest slot.
static void handle_sys_open_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_open_reply *reply = (struct mattx_sys_open_reply *)payload;
    int i;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received OPEN_REPLY for Orig PID %u req %u. Remote FD is %d, error %d.\n",
              reply->orig_pid, reply->req_id, reply->remote_fd, reply->error);

    if (reply->req_id) {
        long retval = reply->error ? reply->error : reply->remote_fd;

        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, NULL, 0)) {
            mattx_dbg("[RPC] OPEN_REPLY req %u: nobody waits for it any more\n", reply->req_id);
            // The thread gave up for good and nobody will claim the file the home node opened for it
            if (reply->error == 0 && reply->remote_fd >= 0) {
                struct mattx_sys_close_req close_req = { .orig_pid = reply->orig_pid, .remote_fd = reply->remote_fd };

                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            }
        }
        return;
    }

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
            guest_registry[i].rpc_remote_fd = reply->remote_fd;
            guest_registry[i].rpc_done = true;
            if (guest_registry[i].rpc_wq) {
                wake_up_interruptible(guest_registry[i].rpc_wq);
            }
            break;
        }
    }
    spin_unlock(&guest_lock);
}


/*
 * === DATA PLANE: F_SETLKW / F_OFD_SETLKW (issue #67, P2) ===
 *
 * SETLKW_REQ: the blocking lock of a Surrogate thread on a file of the Deputy. It used to be a task_work on the
 * Deputy thread (woken for it): the lock wait slept IN the Deputy, could not be cancelled, and every other fcntl
 * of that process queued behind it on the same thread.
 *
 * Now the request runs in its own kworker (mattx_wait_wq, CANCELLABLE, exactly ONE reply with the req_id echoed)
 * and the wait itself in an Engine 2 helper kthread that wears the Deputy's identity (files, mm, cred) and runs
 * the native fcntl on a scratchpad flock below the stopped Deputy's stack, like mattx_execute_as_deputy(). The
 * kernel's own lock wait stays: wait queue fairness and EDEADLK detection. The lock owner is the Deputy's files
 * table, so the locks belong to the Deputy process exactly as before; the Deputy is never woken.
 *
 * A lock wait lasts as long as another process holds the lock, and the Deputy can be killed meanwhile: the
 * helper must not run on a files table / mm that exit_files() / exit_mm() frees under it. So both are pinned for
 * the whole wait (files->count under the task_lock, released with put_files_struct(), which is resolved at load;
 * get_mm / mmput), and the struct file is pinned too. A Deputy that starts dying kicks the helper.
 *
 * Known wart: the kernel records the pid of the CALLING thread as the pid of a classic POSIX lock, so F_GETLK's
 * l_pid and /proc/locks show the helper kthread (F_OFD_SETLKW has no pid). Owner and deadlock detection are right.
 */
struct mattx_setlkw_kworker_ctx {
    struct work_struct work;
    struct mattx_sys_setlkw_req req;
    int target_node;
};

struct mattx_setlkw_blk_arg {
    struct task_struct *deputy;
    struct files_struct *files;     // pinned
    struct mm_struct *mm;           // pinned
    const struct cred *cred;        // pinned
    int fd;
    int cmd;
    struct flock fl;
};

// The helper kthread of Engine 2: runs the native fcntl as the Deputy. Blocks in the kernel's lock wait.
static long mattx_setlkw_blk_fn(void *arg)
{
    struct mattx_setlkw_blk_arg *a = arg;
    struct files_struct *old_files;
    const struct cred *old_cred;
    struct pt_regs regs;
    unsigned long scratch;
    long ret;

    memset(&regs, 0, sizeof(regs));
    kthread_use_mm(a->mm);
    old_cred = override_creds(a->cred);
    task_lock(current);
    old_files = current->files;
    current->files = a->files;
    task_unlock(current);

    scratch = task_pt_regs(a->deputy)->sp - 8192;       // below the stack of the stopped Deputy
    if (copy_to_user((void __user *)scratch, &a->fl, sizeof(a->fl))) {
        ret = -EFAULT;
    } else {
        regs.di = a->fd;
        regs.si = a->cmd;
        regs.dx = scratch;
        ret = real_sys_fcntl(&regs);
    }

    // Always give the helper's own files table back: do_exit() puts what is in current->files
    task_lock(current);
    current->files = old_files;
    task_unlock(current);
    revert_creds(old_cred);
    kthread_unuse_mm(a->mm);

    // A kick (SIGKILL) interrupts the wait
    if (ret == -ERESTARTSYS || ret == -ERESTARTNOINTR || ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK)
        ret = -EINTR;
    return ret;
}

static void mattx_setlkw_reply_send(int node, u32 orig_pid, u32 req_id, long ret)
{
    struct mattx_sys_setlkw_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.retval = ret;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_SETLKW_REPLY, &reply, sizeof(reply));
}

static inline bool mattx_task_dying(struct task_struct *t)
{
    return (READ_ONCE(t->flags) & PF_EXITING) || fatal_signal_pending(t);
}

static void mattx_setlkw_kworker(struct work_struct *work) {
    struct mattx_setlkw_kworker_ctx *ctx = container_of(work, struct mattx_setlkw_kworker_ctx, work);
    struct mattx_sys_setlkw_req *req = &ctx->req;
    struct mattx_setlkw_blk_arg arg;
    struct mattx_blocker *b;
    struct task_struct *deputy = NULL;
    struct files_struct *files = NULL;
    struct mm_struct *mm = NULL;
    const struct cred *cred = NULL;
    struct file *file = NULL;
    bool abandoned = false;
    bool cancelled = false;
    long ret = -ESRCH;

    mattx_dbg("[WORMHOLE] Received SETLKW request for FD %d (cmd %d, req %u) from Node %d (kworker)...\n",
              req->fd, req->cmd, req->req_id, ctx->target_node);

    if (!real_sys_fcntl || !real_put_files_struct) {
        ret = -EOPNOTSUPP;
        goto reply;
    }
    if ((req->cmd != F_SETLKW && req->cmd != F_OFD_SETLKW) || req->fd < 0) {
        ret = -EINVAL;
        goto reply;
    }

    rcu_read_lock();
    deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
    if (deputy) get_task_struct(deputy);
    rcu_read_unlock();
    if (!deputy)
        goto reply;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] SETLKW for PID %u req %u cancelled by the Surrogate before it started\n", req->orig_pid, req->req_id);
        ret = -EINTR;
        goto put_deputy;
    }

    // The struct file stays alive whatever happens to the Deputy's fd table (and -EBADF comes early)
    file = mattx_get_remote_file(req->orig_pid, req->fd);
    if (!file) {
        ret = -EBADF;
        goto put_deputy;
    }

    // Pin what the helper borrows for the whole wait
    task_lock(deputy);
    files = deputy->files;
    if (files)
        atomic_inc(&files->count);
    task_unlock(deputy);
    mm = get_task_mm(deputy);
    cred = get_task_cred(deputy);
    if (!files || !mm || mattx_task_dying(deputy)) {
        ret = -ESRCH;
        goto unpin;
    }

    memset(&arg, 0, sizeof(arg));
    arg.deputy = deputy;
    arg.files = files;
    arg.mm = mm;
    arg.cred = cred;
    arg.fd = req->fd;
    arg.cmd = req->cmd;
    arg.fl = req->fl;

    b = mattx_blocker_start("setlkw", mattx_setlkw_blk_fn, &arg);
    if (IS_ERR(b)) {
        ret = PTR_ERR(b);
        goto unpin;
    }

    while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
        if (!cancelled && mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
            mattx_dbg("[WORMHOLE] SETLKW for PID %u req %u cancelled by the Surrogate, kicking the helper\n", req->orig_pid, req->req_id);
            cancelled = true;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
            abandoned = true;
            cancelled = true;
        }
        if (mattx_task_dying(deputy))
            cancelled = true;               // the Deputy is going away: its locks go with it
        if (cancelled)
            mattx_blocker_kick(b);          // every round: a signal that came too early is lost
    }

    // A lock that was granted while the cancel was on its way is reported as granted: the Surrogate waits for
    // this final answer, so it never believes it failed to get a lock it holds.
    ret = mattx_blocker_finish(b);

unpin:
    if (cred) put_cred(cred);
    if (mm) mmput(mm);
    if (files) real_put_files_struct(files);
    if (file) fput(file);
put_deputy:
    put_task_struct(deputy);
reply:
    if (abandoned) {
        mattx_dbg("[WORMHOLE] SETLKW for FD %d (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] SETLKW for FD %d (req %u) done: %ld\n", req->fd, req->req_id, ret);
        mattx_setlkw_reply_send(ctx->target_node, req->orig_pid, req->req_id, ret);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_setlkw_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_setlkw_req *req = payload;
    struct mattx_setlkw_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] SETLKW_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_setlkw_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_setlkw_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (mattx_ticket_*). A reply nobody waits for any
// more means the thread was killed or the link was lost for good: the lock stays with the Deputy until it closes
// the file or exits.
static void handle_sys_setlkw_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_setlkw_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply) || !reply->req_id) return;

    mattx_dbg("[RPC] Received SETLKW_REPLY for Orig PID %u req %u. Result: %lld\n", reply->orig_pid, reply->req_id, (long long)reply->retval);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->retval, NULL, 0))
        mattx_dbg("[RPC] SETLKW_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

static void mattx_epoll_wait_fail(struct mattx_epoll_wait_ctx *ctx, int err) {
    struct mattx_sys_epoll_wait_reply reply;    // no events: the flexible array stays empty

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;
    reply.retval = err;
    mattx_dbg("[GUARD] epoll_wait %u of PID %u not executed (Deputy exiting or not reachable), answering %d\n", ctx->req.req_id, ctx->req.orig_pid, err);
    if (cluster_map[ctx->target_node])
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_EPOLL_WAIT_REPLY, &reply, sizeof(reply));
}

static void mattx_epoll_wait_cb(struct callback_head *cb) {
    struct mattx_epoll_wait_ctx *ctx = container_of(cb, struct mattx_epoll_wait_ctx, cb);
    if (mattx_deputy_dying()) {
        mattx_epoll_wait_fail(ctx, -ESRCH);
        kfree(ctx);
        return;                 // no SIGSTOP: this thread is on its way out
    }
    struct pt_regs *task_regs = task_pt_regs(current);
    struct pt_regs regs;
    int ret = -EFAULT;
    struct epoll_event *events_buf = NULL;
    
    // --- THE USER-SPACE SCRATCHPAD HACK ---
    size_t alloc_size = ctx->req.maxevents * sizeof(struct epoll_event);
    unsigned long user_ptr = task_regs->sp - 128 - alloc_size;

    memset(&regs, 0, sizeof(regs));
    regs.di = ctx->req.epfd;
    regs.si = user_ptr; // Pass the perfectly valid USER pointer!
    regs.dx = ctx->req.maxevents;
    regs.r10 = ctx->req.timeout;

    if (real_sys_epoll_wait) {
        ret = real_sys_epoll_wait(&regs);
        mattx_dbg("[HIJACK] Deputy executed epoll_wait natively. Result: %d\n", ret);
    }

    size_t reply_size = sizeof(struct mattx_sys_epoll_wait_reply) + (ret > 0 ? ret * sizeof(struct epoll_event) : 0);
    struct mattx_sys_epoll_wait_reply *reply = kzalloc(reply_size, GFP_KERNEL);
    
    if (reply) {
        reply->orig_pid = ctx->req.orig_pid;
        reply->req_id = ctx->req.req_id;
        reply->retval = ret;
        
        // Read the results back from the user-space scratchpad!
        if (ret > 0) {
            events_buf = kzalloc(alloc_size, GFP_KERNEL);
            if (events_buf) {
                if (copy_from_user(events_buf, (void __user *)user_ptr, ret * sizeof(struct epoll_event)) == 0) {
                    memcpy(reply->events, events_buf, ret * sizeof(struct epoll_event));
                }
                kfree(events_buf);
            }
        }

        if (cluster_map[ctx->target_node]) {
            mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_EPOLL_WAIT_REPLY, reply, reply_size);
        }
        kfree(reply);
    }

    kfree(ctx);
    send_sig(SIGSTOP, current, 0); // Let the kernel freeze us natively!
}


// --- THE HYBRID WAITER: Kworker Wait Queue ---
static void mattx_epoll_wait_kworker(struct work_struct *work) {
    struct mattx_rpc_work *rpc = container_of(work, struct mattx_rpc_work, work);
    struct file *epoll_file = mattx_get_remote_file(rpc->orig_pid, rpc->remote_fd);
    unsigned long expire = jiffies + msecs_to_jiffies(rpc->timeout_ms);
    bool has_timeout = (rpc->timeout_ms >= 0);
    bool ready = false;

    // 1. The Kworker sleeps and waits for the epoll instance to trigger!
    if (epoll_file) {

        // --- THE WAIT QUEUE LOOP ---
        while (1) {
            bool abort = false;

            // rmmod mattx is waiting for us (see mattx_wait_wq): leave without replying
            if (READ_ONCE(mattx_unloading)) {
                fput(epoll_file);
                kfree(rpc);
                return;
            }
            
            // Check the Kill-Switch!
            spin_lock(&export_lock);
            for (int k = 0; k < export_count; k++) {
                if (export_registry[k].orig_pid == rpc->orig_pid) {
                    abort = export_registry[k].abort_rpc;
                    break;
                }
            }
            spin_unlock(&export_lock);

            if (abort) {
                mattx_dbg("[RPC] Kill-Switch activated! Aborting orphaned kworker for PID %d\n", rpc->orig_pid);
                kfree(rpc);
                return; // Exit cleanly without touching the Deputy!
            }

            if (mattx_epoll_is_cancelled(rpc->home_node, rpc->orig_pid, rpc->epoll_req_id)) {
                mattx_epoll_take_cancelled(rpc->home_node, rpc->orig_pid, rpc->epoll_req_id);
                mattx_dbg("[RPC] epoll_wait request %u of PID %u cancelled by the Surrogate\n", rpc->epoll_req_id, rpc->orig_pid);
                fput(epoll_file);
                kfree(rpc);
                return;
            }

            struct poll_wqueues table;
            poll_initwait(&table);
            __poll_t mask = vfs_poll(epoll_file, &table.pt);
            
            if (mask & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
                ready = true;
                poll_freewait(&table);
                break;
            }
            
            if (has_timeout && time_after(jiffies, expire)) {
                poll_freewait(&table);
                break;
            }
            
            schedule_timeout_interruptible(msecs_to_jiffies(10));
            poll_freewait(&table);
        }
        fput(epoll_file);
    }

    // 2. The events are ready!
    // --- THE LATE ABORT SHIELD ---
    // Check the Kill-Switch ONE LAST TIME before injecting the task_work!
    // If a Recall happened while we were breaking out of the loop, we must abort!
    bool late_abort = false;
    spin_lock(&export_lock);
    for (int k = 0; k < export_count; k++) {
        if (export_registry[k].orig_pid == rpc->orig_pid) {
            late_abort = export_registry[k].abort_rpc;
            break;
        }
    }
    spin_unlock(&export_lock);

    if (late_abort) {
        mattx_dbg("[RPC] Late Kill-Switch activated! Aborting orphaned kworker for PID %d\n", rpc->orig_pid);
        kfree(rpc);
        return; // Exit cleanly without touching the Deputy!
    }

    // The Surrogate may have given up while we were breaking out of the loop.
    if (mattx_epoll_take_cancelled(rpc->home_node, rpc->orig_pid, rpc->epoll_req_id)) {
        kfree(rpc);
        return;
    }

    // Inject task_work into the Deputy to grab them instantly!
    struct task_struct *deputy = NULL;
    rcu_read_lock();
    deputy = pid_task(find_vpid(rpc->orig_pid), PIDTYPE_PID);
    if (deputy) get_task_struct(deputy);
    rcu_read_unlock();

    if (deputy) {
        struct mattx_epoll_wait_ctx *ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
        if (ctx) {
            ctx->req.orig_pid = rpc->orig_pid;
            ctx->req.epfd = rpc->remote_fd;
            ctx->req.maxevents = rpc->epoll_maxevents;
            ctx->req.timeout = 0; // INSTANT GRAB! No sleeping, no -EINTR!
            ctx->req.req_id = rpc->epoll_req_id;
            ctx->target_node = rpc->home_node; 
            
            init_task_work(&ctx->cb, mattx_epoll_wait_cb);
            if (!(READ_ONCE(deputy->flags) & PF_EXITING) && real_task_work_add &&
                !real_task_work_add(deputy, &ctx->cb, TWA_SIGNAL)) {
                mattx_wake(deputy);
            } else {
                // The Deputy is on its way out (the Funeral): nobody can execute this wait any more
                mattx_epoll_wait_fail(ctx, -ESRCH);
                kfree(ctx);
            }
        }
        put_task_struct(deputy);
    } else {
        // Deputy died while we were waiting!
        size_t reply_size = sizeof(struct mattx_sys_epoll_wait_reply);
        struct mattx_sys_epoll_wait_reply *reply = kzalloc(reply_size, GFP_KERNEL);
        if (reply) {
            reply->orig_pid = rpc->orig_pid;
            reply->req_id = rpc->epoll_req_id;
            reply->retval = -ESRCH;
            if (cluster_map[rpc->home_node]) {
                mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_EPOLL_WAIT_REPLY, reply, reply_size);
            }
            kfree(reply);
        }
    }
    kfree(rpc);
}

static void handle_sys_epoll_wait_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_epoll_wait_req *req = payload;
        
        // Spawn the Kworker to do the waiting so the Deputy stays free!
        struct mattx_rpc_work *rpc = kmalloc(sizeof(*rpc), GFP_ATOMIC);
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_epoll_wait_kworker);
            rpc->orig_pid = req->orig_pid;
            rpc->remote_fd = req->epfd;
            rpc->epoll_maxevents = req->maxevents;
            rpc->timeout_ms = req->timeout;
            rpc->epoll_req_id = req->req_id;
            rpc->home_node = hdr->sender_id; // Target node to send reply to
            mattx_queue_wait_work(&rpc->work);
        }
    }
}


static void handle_sys_epoll_wait_cancel(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_epoll_wait_cancel *req = payload;
        struct mattx_epoll_cancelled *c = kmalloc(sizeof(*c), GFP_KERNEL);

        if (!c)
            return;
        c->orig_pid = req->orig_pid;
        c->req_id = req->req_id;
        c->when = jiffies;
        c->sender = hdr->sender_id;
        spin_lock(&mattx_epoll_cancelled_lock);
        mattx_epoll_cancelled_expire_locked();
        // A cancel for a request that already finished is never consumed: keep the list bounded.
        if (mattx_epoll_cancelled_count >= MATTX_EPOLL_CANCELLED_MAX) {
            struct mattx_epoll_cancelled *old = list_first_entry(&mattx_epoll_cancelled_list, struct mattx_epoll_cancelled, node);
            list_del(&old->node);
            kfree(old);
            mattx_epoll_cancelled_count--;
        }
        list_add_tail(&c->node, &mattx_epoll_cancelled_list);
        mattx_epoll_cancelled_count++;
        spin_unlock(&mattx_epoll_cancelled_lock);
    }
}

static void handle_sys_epoll_wait_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_epoll_wait_reply *reply = payload;
        struct mattx_epoll_pending *p, *found = NULL;
        struct epoll_event *events = NULL;

        // Copy the events first: kmalloc(GFP_ATOMIC) under the lock below would work too, but
        // this keeps the critical section down to the lookup.
        if (reply->retval > 0) {
            size_t data_size = reply->retval * sizeof(struct epoll_event);
            events = kmalloc(data_size, GFP_KERNEL);
            if (events)
                memcpy(events, reply->events, data_size);
        }

        spin_lock(&mattx_epoll_pending_lock);
        list_for_each_entry(p, &mattx_epoll_pending_list, node) {
            if (p->orig_pid == reply->orig_pid && p->req_id == reply->req_id && p->home_node == hdr->sender_id) {
                found = p;
                break;
            }
        }
        if (found) {
            found->retval = (reply->retval > 0 && !events) ? -ENOMEM : reply->retval;
            found->events = events;
            events = NULL;
            complete(&found->done);
        }
        spin_unlock(&mattx_epoll_pending_lock);

        kfree(events); // nobody is waiting for this reply any more (killed, or an old request)
    }
}


/*
 * getsockname() of a ghost socket (0098): a kworker asks the socket of the Deputy's file itself. The Deputy is not
 * woken and nothing is written into it. (Unlike the system call, this does not ask the security module.)
 */
struct mattx_getsockname_kworker_ctx { struct work_struct work; struct mattx_sys_getsockname_req req; int target_node; };

static void mattx_getsockname_kworker(struct work_struct *work)
{
    struct mattx_getsockname_kworker_ctx *ctx = container_of(work, struct mattx_getsockname_kworker_ctx, work);
    struct mattx_sys_getsockname_reply reply;
    struct mattx_link *link;
    struct socket *sock;
    struct file *file;
    int err = -EBADF, len;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;

    file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
    if (file) {
        sock = sock_from_file(file);
        if (!sock) {
            err = -ENOTSOCK;
        } else {
            len = sock->ops->getname(sock, (struct sockaddr *)&reply.addr, 0);   // 0 = own name
            if (len < 0) {
                err = len;
            } else {
                err = 0;
                reply.addrlen = len;
            }
        }
        fput(file);
    }
    reply.error = err;
    mattx_dbg("[WORMHOLE] getsockname of FD %d for PID %u: %d (length %d)\n", ctx->req.fd, ctx->req.orig_pid, err, reply.addrlen);

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) mattx_comm_send(link, MATTX_MSG_SYS_GETSOCKNAME_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_getsockname_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getsockname_req *req = payload;
    struct mattx_getsockname_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) return;
    INIT_WORK(&ctx->work, mattx_getsockname_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    schedule_work(&ctx->work);
}

static void handle_sys_getsockname_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getsockname_reply *reply = payload;
    size_t len = 0;

    if (!payload || hdr->length < sizeof(*reply)) return;
    if (!reply->error && reply->addrlen > 0 && reply->addrlen <= sizeof(reply->addr))
        len = reply->addrlen;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, len ? &reply->addr : NULL, len);
}

/* getpeername() of a ghost socket (0099): as getsockname() above */
struct mattx_getpeername_kworker_ctx { struct work_struct work; struct mattx_sys_getpeername_req req; int target_node; };

static void mattx_getpeername_kworker(struct work_struct *work)
{
    struct mattx_getpeername_kworker_ctx *ctx = container_of(work, struct mattx_getpeername_kworker_ctx, work);
    struct mattx_sys_getpeername_reply reply;
    struct mattx_link *link;
    struct socket *sock;
    struct file *file;
    int err = -EBADF, len;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;

    file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
    if (file) {
        sock = sock_from_file(file);
        if (!sock) {
            err = -ENOTSOCK;
        } else {
            len = sock->ops->getname(sock, (struct sockaddr *)&reply.addr, 1);   // 1 = peer name
            if (len < 0) {
                err = len;
            } else {
                err = 0;
                reply.addrlen = len;
            }
        }
        fput(file);
    }
    reply.error = err;
    mattx_dbg("[WORMHOLE] getpeername of FD %d for PID %u: %d (length %d)\n", ctx->req.fd, ctx->req.orig_pid, err, reply.addrlen);

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) mattx_comm_send(link, MATTX_MSG_SYS_GETPEERNAME_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_getpeername_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getpeername_req *req = payload;
    struct mattx_getpeername_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) return;
    INIT_WORK(&ctx->work, mattx_getpeername_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    schedule_work(&ctx->work);
}

static void handle_sys_getpeername_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getpeername_reply *reply = payload;
    size_t len = 0;

    if (!payload || hdr->length < sizeof(*reply)) return;
    if (!reply->error && reply->addrlen > 0 && reply->addrlen <= sizeof(reply->addr))
        len = reply->addrlen;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, len ? &reply->addr : NULL, len);
}

// --- THE DEPUTY HIJACK: SETSOCKOPT ---
/*
 * setsockopt() (0100): a kworker runs the real system call with the Deputy's memory, files and credentials, like
 * bind(). The Deputy stays frozen. The lengths come from the wire and are checked before anything is copied.
 */
struct mattx_setsockopt_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_setsockopt_req req;    // req.optval[] is a flexible array: must stay the LAST member
};

static void mattx_setsockopt_reply_send(int node, u32 orig_pid, u32 req_id, int err)
{
    struct mattx_sys_setsockopt_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.error = err;
    reply.req_id = req_id;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_SETSOCKOPT_REPLY, &reply, sizeof(reply));
}

static void mattx_setsockopt_kworker(struct work_struct *work)
{
    struct mattx_setsockopt_kworker_ctx *ctx = container_of(work, struct mattx_setsockopt_kworker_ctx, work);
    struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
    struct mm_struct *mm = deputy ? get_task_mm(deputy) : NULL;
    struct pt_regs regs;
    int err = -ESRCH;

    if (mm && !(READ_ONCE(deputy->flags) & PF_EXITING) && real_sys_setsockopt) {
        memset(&regs, 0, sizeof(regs));
        regs.di = ctx->req.fd;
        regs.si = ctx->req.level;
        regs.dx = ctx->req.optname;
        regs.r8 = ctx->req.optlen;
        err = mattx_execute_as_deputy_full(deputy, real_sys_setsockopt, &regs, NULL, 0, NULL, 0, NULL, 0, 0, -1, 0, -1, 0,
                                           ctx->req.optval, ctx->req.optlen, 4);
    }
    if (mm) mmput(mm);
    if (deputy) put_task_struct(deputy);

    mattx_dbg("[WORMHOLE] setsockopt(FD %d, level %d, option %d) for PID %u: %d\n", ctx->req.fd, ctx->req.level, ctx->req.optname, ctx->req.orig_pid, err);
    mattx_setsockopt_reply_send(ctx->target_node, ctx->req.orig_pid, ctx->req.req_id, err);
    kfree(ctx);
}

static void handle_sys_setsockopt_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_setsockopt_req *req = payload;
    struct mattx_setsockopt_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (req->optlen < 0 || req->optlen > MATTX_SOCKOPT_MAX || hdr->length < sizeof(*req) + req->optlen) {
        mattx_setsockopt_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }
    ctx = kmalloc(sizeof(*ctx) + req->optlen, GFP_KERNEL);
    if (!ctx) {
        mattx_setsockopt_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_setsockopt_kworker);
    ctx->target_node = hdr->sender_id;
    memcpy(&ctx->req, req, sizeof(*req) + req->optlen);
    schedule_work(&ctx->work);
}

static void handle_sys_setsockopt_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_setsockopt_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0);
}

// --- THE DEPUTY HIJACK: GETSOCKOPT ---
/*
 * getsockopt() (0101): a kworker runs the real system call with the Deputy's memory, files and credentials. Most
 * protocols take user pointers only, so value and length live for the call below the Deputy's stack pointer (the
 * scratch area of mattx_execute_as_deputy_full(), with its lock). The Deputy stays frozen.
 */
struct mattx_getsockopt_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_getsockopt_req req;    // req.optval[] is a flexible array: must stay the LAST member
};

static void mattx_getsockopt_reply_send(int node, u32 orig_pid, u32 req_id, int err, int optlen, const void *val, size_t bytes)
{
    struct mattx_sys_getsockopt_reply *reply = kzalloc(sizeof(*reply) + bytes, GFP_KERNEL);
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (!reply)
        return;                 // the waiter stays interruptible
    reply->orig_pid = orig_pid;
    reply->error = err;
    reply->req_id = req_id;
    reply->optlen = optlen;
    if (bytes)
        memcpy(reply->optval, val, bytes);
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_GETSOCKOPT_REPLY, reply, sizeof(*reply) + bytes);
    kfree(reply);
}

static int mattx_deputy_getsockopt(struct task_struct *deputy, struct mm_struct *mm, struct mattx_sys_getsockopt_req *req,
                                   int *newlen, size_t *bytes)
{
    const struct cred *old_cred;
    struct files_struct *old_files;
    unsigned long val_ptr, len_ptr;
    struct pt_regs regs;
    int ret = -EFAULT;

    mutex_lock(mattx_deputy_scratch_mutex(deputy));
    kthread_use_mm(mm);
    old_files = current->files;
    current->files = deputy->files;
    old_cred = override_creds(deputy->cred);

    val_ptr = task_pt_regs(deputy)->sp - 8192 - MATTX_SOCKOPT_MAX;
    len_ptr = task_pt_regs(deputy)->sp - 8192;

    if (req->optlen && copy_to_user((void __user *)val_ptr, req->optval, req->optlen))
        goto out;
    if (put_user(req->optlen, (int __user *)len_ptr))
        goto out;

    memset(&regs, 0, sizeof(regs));
    regs.di = req->fd;
    regs.si = req->level;
    regs.dx = req->optname;
    regs.r10 = val_ptr;
    regs.r8 = len_ptr;
    ret = real_sys_getsockopt(&regs);

    if (get_user(*newlen, (int __user *)len_ptr))
        *newlen = req->optlen;
    if (!ret && *newlen > 0) {
        *bytes = min(*newlen, req->optlen);             // never more than the caller's buffer
        if (*bytes && copy_from_user(req->optval, (void __user *)val_ptr, *bytes)) {
            *bytes = 0;
            ret = -EFAULT;
        }
    }

out:
    current->files = old_files;
    revert_creds(old_cred);
    kthread_unuse_mm(mm);
    mutex_unlock(mattx_deputy_scratch_mutex(deputy));
    return ret;
}

static void mattx_getsockopt_kworker(struct work_struct *work)
{
    struct mattx_getsockopt_kworker_ctx *ctx = container_of(work, struct mattx_getsockopt_kworker_ctx, work);
    struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
    struct mm_struct *mm = deputy ? get_task_mm(deputy) : NULL;
    int err = -ESRCH, newlen = ctx->req.optlen;
    size_t bytes = 0;

    if (mm && !(READ_ONCE(deputy->flags) & PF_EXITING) && real_sys_getsockopt)
        err = mattx_deputy_getsockopt(deputy, mm, &ctx->req, &newlen, &bytes);
    if (mm) mmput(mm);
    if (deputy) put_task_struct(deputy);

    mattx_dbg("[WORMHOLE] getsockopt(FD %d, level %d, option %d) for PID %u: %d (length %d)\n", ctx->req.fd, ctx->req.level, ctx->req.optname, ctx->req.orig_pid, err, newlen);
    mattx_getsockopt_reply_send(ctx->target_node, ctx->req.orig_pid, ctx->req.req_id, err, newlen, ctx->req.optval, bytes);
    kfree(ctx);
}

static void handle_sys_getsockopt_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getsockopt_req *req = payload;
    struct mattx_getsockopt_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (req->optlen < 0 || req->optlen > MATTX_SOCKOPT_MAX || hdr->length < sizeof(*req) + req->optlen) {
        mattx_getsockopt_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL, 0, NULL, 0);
        return;
    }
    ctx = kmalloc(sizeof(*ctx) + req->optlen, GFP_KERNEL);
    if (!ctx) {
        mattx_getsockopt_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM, 0, NULL, 0);
        return;
    }
    INIT_WORK(&ctx->work, mattx_getsockopt_kworker);
    ctx->target_node = hdr->sender_id;
    memcpy(&ctx->req, req, sizeof(*req) + req->optlen);
    schedule_work(&ctx->work);
}

static void handle_sys_getsockopt_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getsockopt_reply *reply = payload;
    size_t bytes;

    if (!payload || hdr->length < sizeof(*reply)) return;
    bytes = min_t(size_t, hdr->length - sizeof(*reply), MATTX_SOCKOPT_MAX);
    // the ticket takes optlen and, right behind it, the bytes of the value
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, &reply->optlen, sizeof(int) + bytes);
}

// === DATA PLANE: SENDMSG (Scatter/Gather) ===
/*
 * SENDMSG_REQ (sendmsg() on a socket that lives on the home node, issue #67 P2): the Surrogate has already
 * flattened msg_iov into one buffer (and carried msg_name). The kworker of the request runs on mattx_wait_wq,
 * is CANCELLABLE (the engine is mattx_send_cancellable(), shared with sendto) and gets exactly ONE reply with
 * the req_id echoed. Ancillary data (msg_control, SCM_RIGHTS) is not carried.
 */
struct mattx_sendmsg_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_sendmsg_req req;   // req.data[] is a flexible array: must stay the LAST member
};

static void mattx_sendmsg_reply_send(int node, u32 orig_pid, u32 req_id, ssize_t ret)
{
    struct mattx_sys_sendmsg_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.bytes_sent = ret;
    reply.error = (ret < 0) ? ret : 0;
    reply.req_id = req_id;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_SENDMSG_REPLY, &reply, sizeof(reply));
}

static void mattx_sendmsg_kworker(struct work_struct *work) {
    struct mattx_sendmsg_kworker_ctx *ctx = container_of(work, struct mattx_sendmsg_kworker_ctx, work);
    struct mattx_sys_sendmsg_req *req = &ctx->req;
    size_t total_len = max_t(size_t, req->total_len, req->datalen);    // 0: legacy request
    bool abandoned = false;
    ssize_t ret;

    mattx_dbg("[WORMHOLE] Received SENDMSG request for FD %d (req %u, %zu bytes of %zu, addrlen %d) from Node %d. Sending (kworker)...\n",
              req->fd, req->req_id, req->datalen, total_len, req->addrlen, ctx->target_node);

    ret = mattx_send_proxy(ctx->target_node, req->orig_pid, req->req_id, req->fd,
                           req->addrlen > 0 ? &req->addr : NULL, req->addrlen,
                           req->data, req->datalen, total_len, req->flags, &abandoned);

    if (abandoned) {
        mattx_dbg("[WORMHOLE] SENDMSG for FD %d (req %u): nobody left to answer, reply dropped\n", req->fd, req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] SENDMSG for FD %d (req %u) done: %zd\n", req->fd, req->req_id, ret);
        mattx_sendmsg_reply_send(ctx->target_node, req->orig_pid, req->req_id, ret);
    }

    kvfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_sendmsg_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_sendmsg_req *req = payload;
    struct mattx_sendmsg_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // Never trust datalen beyond what really arrived in this message
    if (req->datalen > MATTX_SEND_CHUNK || req->datalen > hdr->length - sizeof(*req) ||
        req->addrlen < 0 || req->addrlen > (int)sizeof(req->addr)) {
        printk(KERN_ERR "MattX:[WORMHOLE] SENDMSG_REQ %u of PID %u malformed (datalen %zu, addrlen %d, message %u bytes)\n",
               req->req_id, req->orig_pid, req->datalen, req->addrlen, hdr->length);
        mattx_sendmsg_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kvmalloc(sizeof(*ctx) + req->datalen, GFP_KERNEL);   // the receiver kthread may sleep (it kvmalloc()s the payload as well)
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] SENDMSG_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_sendmsg_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_sendmsg_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->datalen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}


// Surrogate side: a reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
// req_id 0 is the legacy reply (fallback without task_work): it goes through the per-guest slot.
static void handle_sys_sendmsg_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload && hdr->length >= sizeof(struct mattx_sys_sendmsg_reply)) {
        struct mattx_sys_sendmsg_reply *reply = payload;
        int i;

        mattx_dbg("[RPC] Received SENDMSG_REPLY for Orig PID %u req %u. Bytes sent: %zd\n", reply->orig_pid, reply->req_id, reply->bytes_sent);

        if (reply->req_id) {
            long result = (reply->bytes_sent >= 0) ? reply->bytes_sent : reply->error;

            if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, result, NULL, 0))
                mattx_dbg("[RPC] SENDMSG_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
            return;
        }

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                // Store the result (bytes sent if successful, or the negative error code)
                guest_registry[i].rpc_fsync_res = (reply->bytes_sent >= 0) ? reply->bytes_sent : reply->error;
                guest_registry[i].rpc_done = true;
                
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}



// === DATA PLANE: RECVMSG (Scatter/Gather) ===
/*
 * RECVMSG_REQ (recvmsg() on a socket that lives on the home node)
 *
 * Same contract as RECV_REQ and the wormhole read: the request runs in its own kworker, is
 * CANCELLABLE, and gets exactly ONE reply (req_id echoed): the real result (bytes that were received
 * are never thrown away) or -EINTR when the Surrogate's CANCEL came first and nothing was consumed.
 *
 * The socket is only ever read with MSG_DONTWAIT; the waiting is done here, so the blocking semantics
 * are the application's, not the kworker's:
 *   - MSG_DONTWAIT, or an O_NONBLOCK socket: -EAGAIN at once when nothing is queued. The kernel's own
 *     recvmsg() adds the O_NONBLOCK of the file, kernel_recvmsg() does not: the old code BLOCKED the
 *     kworker for a non-blocking socket.
 *   - SO_RCVTIMEO is honoured (-EAGAIN when it expires).
 *   - MSG_WAITALL is honoured for stream sockets (a cancel or an error after some bytes returns them).
 *
 * What travels back: the bytes, the source address (when the caller passed msg_name) and msg_flags
 * (MSG_TRUNC, MSG_EOR, MSG_OOB, MSG_CTRUNC). Ancillary data (msg_control, SCM_RIGHTS) is NOT carried:
 * the home socket is read without a control buffer, so the kernel discards it and reports MSG_CTRUNC.
 */
struct mattx_recvmsg_kworker_ctx {
    struct work_struct work;
    u32 orig_pid;
    u32 req_id;
    int fd;
    int flags;
    int addrlen;        // > 0: the caller wants the source address
    size_t datalen;
    int target_node;
};

// Returns the bytes received (for MSG_TRUNC on a datagram: its real length), 0 (EOF) or -errno;
// -EINTR: cancelled, nothing consumed. *abandoned: nobody is left to answer (unload, link gone).
// *addrlen / *addr / *msg_flags describe the LAST message that was received (only set when ret >= 0).
static ssize_t mattx_recvmsg_cancellable(struct socket *sock, struct file *file, void *buf, size_t size, int flags,
                                         bool want_addr, struct sockaddr_storage *addr, int *addrlen, int *msg_flags,
                                         int sender, u32 orig_pid, u32 req_id, bool *abandoned)
{
    bool nonblock = (flags & MSG_DONTWAIT) || (file->f_flags & O_NONBLOCK);
    bool waitall = (flags & MSG_WAITALL) && !(flags & MSG_PEEK) && sock->type == SOCK_STREAM;
    bool peekall = (flags & MSG_WAITALL) && (flags & MSG_PEEK) && sock->type == SOCK_STREAM;   // 0054a
    long rcvtimeo = nonblock ? 0 : READ_ONCE(sock->sk->sk_rcvtimeo);
    bool timed = !nonblock && rcvtimeo != MAX_SCHEDULE_TIMEOUT;
    unsigned long deadline = jiffies + rcvtimeo;
    DEFINE_WAIT_FUNC(wait, woken_wake_function);
    size_t total = 0;
    size_t peeked = 0;                          // 0054a: bytes seen by a peek (still queued, not consumed)
    ssize_t result;
    ssize_t ret;

    // On the wait queue BEFORE the first look, so that no wake-up can slip between look and sleep
    add_wait_queue(sk_sleep(sock->sk), &wait);

    for (;;) {
        struct msghdr msg = {0};
        struct sockaddr_storage src;
        struct kvec iov = { .iov_base = buf + total, .iov_len = size - total };

        // Like the kernel's own recvmsg(): the length starts at 0, a protocol that has a source address
        // (UDP, UNIX datagrams, ...) fills it in and sets the length. A TCP socket leaves it at 0.
        memset(&src, 0, sizeof(src));
        if (want_addr) {
            msg.msg_name = &src;
            msg.msg_namelen = 0;
        }

        // 1. Look: never blocks
        ret = kernel_recvmsg(sock, &msg, &iov, 1, size - total, (flags & ~MSG_WAITALL) | MSG_DONTWAIT);
        if (ret >= 0) {
            *msg_flags = msg.msg_flags & (MSG_TRUNC | MSG_EOR | MSG_OOB | MSG_CTRUNC);
            if (want_addr) {
                *addrlen = min_t(int, max_t(int, msg.msg_namelen, 0), (int)sizeof(src));
                if (*addrlen > 0)
                    memcpy(addr, &src, *addrlen);
            }
        }
        if (ret > 0 && peekall && (size_t)ret < size && !mattx_stream_ended(sock)) {
            // 0054a: PEEK|WAITALL and not all of it is visible yet: nothing was consumed, wait for more and look again
            peeked = ret;
            mattx_dbg("[WORMHOLE] RECVMSG PEEK|WAITALL for PID %u req %u: %zd of %zu bytes visible, waiting for more\n", orig_pid, req_id, ret, size);
            ret = -EAGAIN;
        } else if (ret > 0) {
            peeked = 0;
        }
        if (ret > 0) {
            if ((size_t)ret > size - total) {   // MSG_TRUNC: the real length of a datagram
                result = ret;
                goto out;
            }
            total += ret;
            if (!waitall || total >= size) {
                result = total;
                goto out;
            }
            continue;                           // MSG_WAITALL: more, right away
        }
        if (ret != -EAGAIN) {                   // EOF (0) or a real error: bytes in hand win
            result = total ? (ssize_t)total : ret;
            goto out;
        }

        // 2. Nothing (more) queued right now
        if (nonblock || (timed && time_after(jiffies, deadline))) {
            // a peek that saw some bytes returns them (like the kernel); nothing was consumed
            result = total ? (ssize_t)total : peeked ? (ssize_t)peeked : -EAGAIN;
            goto out;
        }
        if (mattx_req_take_cancelled(sender, orig_pid, req_id)) {
            mattx_dbg("[WORMHOLE] RECVMSG for PID %u req %u cancelled by the Surrogate (%zu bytes in hand)\n", orig_pid, req_id, total);
            result = total ? (ssize_t)total : -EINTR;
            goto out;
        }
        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[sender])) {
            *abandoned = true;
            result = -EINTR;
            goto out;
        }

        // 3. Sleep until the socket wakes us (or 10 ms, or the SO_RCVTIMEO deadline)
        {
            long to = msecs_to_jiffies(10);

            if (timed && (long)(deadline - jiffies) < to)
                to = (long)(deadline - jiffies) > 0 ? (long)(deadline - jiffies) : 1;
            wait_woken(&wait, TASK_INTERRUPTIBLE, to);
        }
    }

out:
    remove_wait_queue(sk_sleep(sock->sk), &wait);
    return result;
}

static void mattx_recvmsg_kworker(struct work_struct *work) {
    struct mattx_recvmsg_kworker_ctx *ctx = container_of(work, struct mattx_recvmsg_kworker_ctx, work);
    struct mattx_sys_recvmsg_reply fail = { .orig_pid = ctx->orig_pid, .req_id = ctx->req_id };
    struct mattx_sys_recvmsg_reply *reply = NULL;
    struct file *file = mattx_get_remote_file(ctx->orig_pid, ctx->fd);
    struct mattx_link *link;
    // The Surrogate asks for at most 4096 bytes per request as well
    size_t count = min_t(size_t, ctx->datalen, 4096);
    bool abandoned = false;
    ssize_t ret = -EBADF;

    mattx_dbg("[WORMHOLE] Received RECVMSG request for FD %d (req %u) from Node %d (kworker)...\n", ctx->fd, ctx->req_id, ctx->target_node);

    if (file) {
        struct socket *sock = sock_from_file(file);
        if (sock && sock->sk) {
            reply = kzalloc(sizeof(*reply) + count, GFP_KERNEL);
            if (reply) {
                // Receives straight into the reply buffer; may wait, but can be cancelled
                ret = mattx_recvmsg_cancellable(sock, file, reply->data, count, ctx->flags,
                                                ctx->addrlen > 0, &reply->addr, &reply->addrlen, &reply->msg_flags,
                                                ctx->target_node, ctx->orig_pid, ctx->req_id, &abandoned);
            } else {
                ret = -ENOMEM;
            }
        } else {
            ret = -ENOTSOCK;
        }
        fput(file);
    }

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (abandoned || !link) {
        mattx_dbg("[WORMHOLE] RECVMSG for FD %d (req %u): nobody left to answer, reply dropped\n", ctx->fd, ctx->req_id);
    } else if (reply) {
        // Only what fits travels (bytes_recv may be bigger: MSG_TRUNC)
        size_t n = ret > 0 ? min_t(size_t, ret, count) : 0;

        // The legacy (SIGSTOP fallback) reply path cannot cope with a length beyond the data it got
        if (!ctx->req_id && ret > 0)
            ret = n;

        reply->orig_pid = ctx->orig_pid;
        reply->req_id = ctx->req_id;
        reply->bytes_recv = ret;
        reply->error = (ret < 0) ? ret : 0;
        mattx_dbg("[WORMHOLE] RECVMSG for FD %d (req %u): %zd bytes, addrlen %d, msg_flags 0x%x\n", ctx->fd, ctx->req_id, ret, reply->addrlen, reply->msg_flags);
        mattx_comm_send(link, MATTX_MSG_SYS_RECVMSG_REPLY, reply, sizeof(*reply) + n);
    } else {
        // No such socket (-EBADF / -ENOTSOCK) or out of memory: still answer, the Surrogate is waiting!
        fail.bytes_recv = ret;
        fail.error = ret;
        mattx_comm_send(link, MATTX_MSG_SYS_RECVMSG_REPLY, &fail, sizeof(fail));
    }

    kfree(reply);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_recvmsg_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_recvmsg_req *req = payload;
    struct mattx_recvmsg_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] RECVMSG_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_recvmsg_kworker);
    ctx->orig_pid = req->orig_pid;
    ctx->req_id = req->req_id;
    ctx->fd = req->fd;
    ctx->flags = req->flags & MATTX_RECVMSG_FLAGS;
    ctx->addrlen = req->addrlen;
    ctx->datalen = req->datalen;
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work); // Dispatch to the Data Plane!
}


static void handle_sys_recvmsg_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    // A reply that carries a ticket id belongs to exactly one waiting thread (mattx_ticket_*).
    // req_id 0 is the legacy reply of the SIGSTOP fallback path: it goes through the slot below.
    if (payload && hdr->length >= sizeof(struct mattx_sys_recvmsg_reply) &&
        ((struct mattx_sys_recvmsg_reply *)payload)->req_id) {
        struct mattx_sys_recvmsg_reply *reply = (struct mattx_sys_recvmsg_reply *)payload;
        // The ticket carries everything from addrlen on: [addrlen][msg_flags][sockaddr][data]
        size_t metalen = offsetof(struct mattx_sys_recvmsg_reply, data) - offsetof(struct mattx_sys_recvmsg_reply, addrlen);
        size_t datalen = hdr->length - sizeof(*reply);
        long retval = reply->bytes_recv;
        // MSG_TRUNC: retval is the real length of a datagram, only what fitted travelled with it
        size_t n = retval > 0 ? min_t(size_t, retval, datalen) : 0;

        mattx_dbg("[RPC] Received RECVMSG_REPLY for Orig PID %u req %u. Bytes recv: %zd\n",
                  reply->orig_pid, reply->req_id, reply->bytes_recv);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, &reply->addrlen, metalen + n))
            mattx_dbg("[RPC] RECVMSG_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
        return;
    }

    if (payload) {
        struct mattx_sys_recvmsg_reply *reply = payload;
        int i;

        mattx_dbg("[RPC] Received RECVMSG_REPLY for Orig PID %u. Bytes recv: %zd\n", reply->orig_pid, reply->bytes_recv);

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                
                int retval = (reply->bytes_recv >= 0) ? reply->bytes_recv : reply->error;
                guest_registry[i].rpc_fsync_res = retval;
                
                if (retval > 0) {
                    // --- THE MEMORY PACKING TRICK ---
                    // We allocate one contiguous block for: [DATA] + [SOCKADDR] + [ADDRLEN]
                    size_t buf_size = retval + sizeof(struct sockaddr_storage) + sizeof(int);
                    guest_registry[i].rpc_read_buf = kmalloc(buf_size, GFP_ATOMIC);
                    
                    if (guest_registry[i].rpc_read_buf) {
                        char *ptr = (char *)guest_registry[i].rpc_read_buf;
                        
                        // 1. Copy the flattened data payload
                        memcpy(ptr, reply->data, retval);
                        ptr += retval;
                        
                        // 2. Copy the sockaddr struct
                        memcpy(ptr, &reply->addr, sizeof(struct sockaddr_storage));
                        ptr += sizeof(struct sockaddr_storage);
                        
                        // 3. Copy the addrlen integer
                        memcpy(ptr, &reply->addrlen, sizeof(int));
                    }
                } else {
                    guest_registry[i].rpc_read_buf = NULL;
                }

                guest_registry[i].rpc_done = true;
                if (guest_registry[i].rpc_wq) {
                    wake_up_interruptible(guest_registry[i].rpc_wq);
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
}



/*
 * uname() of a Surrogate answers with the HOME node's struct new_utsname, as the Deputy sees it. Served in a kworker, like
 * pipe2: the receiver kthread's own UTS namespace is not the Deputy's (a Deputy in a container or after unshare(CLONE_NEWUTS)
 * has its own hostname), so the kworker copies the name out of the Deputy's own UTS namespace, under task_lock(Deputy).
 * No Deputy (already gone): the namespace of the kworker, as before.
 */
struct mattx_uname_kworker_ctx { struct work_struct work; struct mattx_sys_uname_req req; int target_node; };
static void mattx_uname_kworker(struct work_struct *work) {
    struct mattx_uname_kworker_ctx *ctx = container_of(work, struct mattx_uname_kworker_ctx, work);
    struct mattx_sys_uname_reply reply;
    struct task_struct *deputy = NULL;
    struct mattx_link *link;
    bool copied = false;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;
    reply.error = 0;

    rcu_read_lock(); deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();
    if (deputy) {
        // Copy under task_lock(): it pins nsproxy, which is NULL once the Deputy has exited (a zombie can still be found by pid)
        task_lock(deputy);
        if (deputy->nsproxy) {
            memcpy(&reply.uts, &deputy->nsproxy->uts_ns->name, sizeof(reply.uts));   // uts_sem is not exported to modules
            copied = true;
        }
        task_unlock(deputy);
        put_task_struct(deputy);
    }
    if (!copied)
        memcpy(&reply.uts, utsname(), sizeof(reply.uts));       // no (live) Deputy: this kworker's namespace, as before

    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) mattx_comm_send(link, MATTX_MSG_SYS_UNAME_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_uname_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_uname_req *req = payload;
    struct mattx_uname_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);    // receiver kthread: may sleep. A dropped request would leave the Surrogate waiting for ever
    if (!ctx) return;
    INIT_WORK(&ctx->work, mattx_uname_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    schedule_work(&ctx->work);
}

static void handle_sys_uname_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_uname_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    // A request with a ticket id: only its own thread is woken (the data are the struct new_utsname of the home node)
    if (reply->req_id) {
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                                   reply->error ? NULL : &reply->uts, reply->error ? 0 : sizeof(reply->uts)))
            mattx_dbg("[RPC] UNAME_REPLY req %u: nobody waits for it any more\n", reply->req_id);
        return;
    }

    // req_id 0: a request of a node with the old (SIGSTOP + worker) uname path, which is gone: nobody waits for it
    mattx_dbg("[RPC] UNAME_REPLY without a ticket id from node %d ignored\n", hdr->sender_id);
}




// --- THE DEPUTY HIJACK: RESOURCE LIMITS (0106) ---
// The Surrogate changed a limit of the process; the kworker sets it on the Deputy with the Deputy's credentials.
struct mattx_prlimit_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_prlimit64_req req; };

static void mattx_prlimit_reply_send(int node, u32 orig_pid, u32 req_id, int err)
{
    struct mattx_sys_prlimit64_reply reply = { .orig_pid = orig_pid, .error = err, .req_id = req_id };
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_PRLIMIT64_REPLY, &reply, sizeof(reply));
}

static void mattx_prlimit_kworker(struct work_struct *work)
{
    struct mattx_prlimit_kworker_ctx *ctx = container_of(work, struct mattx_prlimit_kworker_ctx, work);
    struct task_struct *deputy = mattx_deputy_get(ctx->req.orig_pid);
    struct mm_struct *mm = deputy ? get_task_mm(deputy) : NULL;
    int err = -ESRCH;

    if (mm && !(READ_ONCE(deputy->flags) & PF_EXITING) && real_sys_prlimit64) {
        struct rlimit64 val = { .rlim_cur = ctx->req.cur, .rlim_max = ctx->req.max };
        const struct cred *old_cred;
        unsigned long uptr;
        struct pt_regs regs;

        mutex_lock(mattx_deputy_scratch_mutex(deputy));
        kthread_use_mm(mm);
        old_cred = override_creds(deputy->cred);
        uptr = task_pt_regs(deputy)->sp - 8192 - sizeof(val);
        err = -EFAULT;
        if (!copy_to_user((void __user *)uptr, &val, sizeof(val))) {
            memset(&regs, 0, sizeof(regs));
            regs.di = ctx->req.orig_pid;
            regs.si = ctx->req.resource;
            regs.dx = uptr;
            err = real_sys_prlimit64(&regs);
        }
        revert_creds(old_cred);
        kthread_unuse_mm(mm);
        mutex_unlock(mattx_deputy_scratch_mutex(deputy));
    }
    if (mm) mmput(mm);
    if (deputy) put_task_struct(deputy);

    mattx_dbg("[WORMHOLE] limit %u of PID %u set to %llu/%llu: %d\n", ctx->req.resource, ctx->req.orig_pid, ctx->req.cur, ctx->req.max, err);
    mattx_prlimit_reply_send(ctx->target_node, ctx->req.orig_pid, ctx->req.req_id, err);
    kfree(ctx);
}

static void handle_sys_prlimit64_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_prlimit64_req *req = payload;
    struct mattx_prlimit_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        mattx_prlimit_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_prlimit_kworker);
    ctx->target_node = hdr->sender_id;
    ctx->req = *req;
    schedule_work(&ctx->work);
}

// --- THE PARENT DEATH SIGNAL (0107) ---
// The one prctl() that concerns the home node: the signal belongs to the Deputy, whose parent is the real parent.
static void handle_sys_prctl_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_prctl_req *req = payload;
    struct mattx_sys_prctl_reply reply = {};
    struct task_struct *deputy;

    if (!payload || hdr->length < sizeof(*req)) return;
    reply.orig_pid = req->orig_pid;
    reply.req_id = req->req_id;
    reply.error = -ESRCH;

    deputy = mattx_deputy_get(req->orig_pid);
    if (deputy && !(READ_ONCE(deputy->flags) & PF_EXITING)) {
        if (req->option == PR_GET_PDEATHSIG) {
            reply.sig = READ_ONCE(deputy->pdeath_signal);
            reply.error = 0;
        } else if (req->option == PR_SET_PDEATHSIG && req->sig >= 0 && req->sig <= _NSIG) {
            WRITE_ONCE(deputy->pdeath_signal, req->sig);
            reply.error = 0;
        } else {
            reply.error = -EINVAL;
        }
    }
    if (deputy) put_task_struct(deputy);

    mattx_dbg("[WORMHOLE] prctl(option %d) for PID %u: %d\n", req->option, req->orig_pid, reply.error);
    if (cluster_map[hdr->sender_id])
        mattx_comm_send(cluster_map[hdr->sender_id], MATTX_MSG_SYS_PRCTL_REPLY, &reply, sizeof(reply));
}

static void handle_sys_prctl_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_prctl_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, &reply->sig, sizeof(int));
}

static void handle_sys_prlimit64_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_prlimit64_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0);
}



// --- THE DEPUTY HIJACK: FCNTL (0103) ---
struct mattx_fcntl_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_sys_fcntl_req req;     // req.data[] is a flexible array: must stay the LAST member
};

static void mattx_fcntl_reply_send(int node, u32 orig_pid, u32 req_id, int res, const void *data, u32 len)
{
    struct mattx_sys_fcntl_reply *reply = kzalloc(sizeof(*reply) + len, GFP_KERNEL);
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (!reply)
        return;                 // the waiter stays interruptible
    reply->orig_pid = orig_pid;
    reply->error = res;
    reply->req_id = req_id;
    reply->out_len = len;
    if (len)
        memcpy(reply->data, data, len);
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FCNTL_REPLY, reply, sizeof(*reply) + len);
    kfree(reply);
}

static int mattx_deputy_fcntl(struct task_struct *deputy, struct mm_struct *mm, struct mattx_sys_fcntl_req *req, void *buf)
{
    u32 size = max(req->in_len, req->out_len);
    const struct cred *old_cred;
    struct files_struct *old_files;
    unsigned long uptr;
    struct pt_regs regs;
    int ret = -EFAULT;

    mutex_lock(mattx_deputy_scratch_mutex(deputy));
    kthread_use_mm(mm);
    old_files = current->files;
    current->files = deputy->files;     // the owner of a POSIX lock is the files table
    old_cred = override_creds(deputy->cred);

    uptr = task_pt_regs(deputy)->sp - 8192 - MATTX_CTL_MAX;
    if (size && copy_to_user((void __user *)uptr, buf, size))
        goto out;

    memset(&regs, 0, sizeof(regs));
    regs.di = req->fd;
    regs.si = req->cmd;
    regs.dx = size ? uptr : req->arg;
    ret = real_sys_fcntl(&regs);
    if (ret == -ERESTARTSYS)
        ret = -EINTR;
    // F_GETOWN may return a negative process group: the out_len test comes first
    if (req->out_len && ret >= 0 && copy_from_user(buf, (void __user *)uptr, req->out_len))
        ret = -EFAULT;

out:
    current->files = old_files;
    revert_creds(old_cred);
    kthread_unuse_mm(mm);
    mutex_unlock(mattx_deputy_scratch_mutex(deputy));
    return ret;
}

static void mattx_fcntl_kworker(struct work_struct *work)
{
    struct mattx_fcntl_kworker_ctx *ctx = container_of(work, struct mattx_fcntl_kworker_ctx, work);
    struct mattx_sys_fcntl_req *req = &ctx->req;
    struct task_struct *deputy = mattx_deputy_get(req->orig_pid);
    struct mm_struct *mm = deputy ? get_task_mm(deputy) : NULL;
    u32 size = max(req->in_len, req->out_len);
    void *buf = size ? kzalloc(size, GFP_KERNEL) : NULL;
    int res = -ESRCH;

    if (size && !buf) {
        res = -ENOMEM;
    } else if (mm && !(READ_ONCE(deputy->flags) & PF_EXITING) && real_sys_fcntl) {
        if (req->in_len)
            memcpy(buf, req->data, req->in_len);
        res = mattx_deputy_fcntl(deputy, mm, req, buf);
    }
    if (mm) mmput(mm);
    if (deputy) put_task_struct(deputy);

    mattx_dbg("[WORMHOLE] fcntl(FD %d, command %d) for PID %u: %d\n", req->fd, req->cmd, req->orig_pid, res);
    mattx_fcntl_reply_send(ctx->target_node, req->orig_pid, req->req_id, res, buf, res >= 0 || !req->out_len ? req->out_len : 0);
    kfree(buf);
    kfree(ctx);
}

static void handle_sys_fcntl_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fcntl_req *req = payload;
    struct mattx_fcntl_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (req->in_len > MATTX_CTL_MAX || req->out_len > MATTX_CTL_MAX || hdr->length < sizeof(*req) + req->in_len) {
        mattx_fcntl_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL, NULL, 0);
        return;
    }
    ctx = kmalloc(sizeof(*ctx) + req->in_len, GFP_KERNEL);
    if (!ctx) {
        mattx_fcntl_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM, NULL, 0);
        return;
    }
    INIT_WORK(&ctx->work, mattx_fcntl_kworker);
    ctx->target_node = hdr->sender_id;
    memcpy(&ctx->req, req, sizeof(*req) + req->in_len);
    schedule_work(&ctx->work);
}

static void handle_sys_fcntl_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fcntl_reply *reply = payload;
    size_t len;

    if (!payload || hdr->length < sizeof(*reply)) return;
    len = min_t(size_t, reply->out_len, hdr->length - sizeof(*reply));
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, len ? reply->data : NULL, len);
}

// --- THE DEPUTY HIJACK: IOCTL (0104) ---
/*
 * A kworker runs the call with the Deputy's memory, files and credentials. The exception are tcgetpgrp(), tcsetpgrp()
 * and tcgetsid(): the tty layer only answers a task whose controlling terminal it is, so these three run as a task_work
 * of the Deputy itself, which is frozen again right after. SIGCONT wakes a whole thread group, so this is done for a
 * single-threaded Deputy only (ENOTTY otherwise).
 */
struct mattx_ioctl_ctx {
    struct work_struct work;
    struct callback_head cb;
    int target_node;
    struct mattx_sys_ioctl_req req;     // req.data[] is a flexible array: must stay the LAST member
};

static void mattx_ioctl_reply_send(int node, u32 orig_pid, u32 req_id, int res, int ifc_len, const void *data, size_t len)
{
    struct mattx_sys_ioctl_reply *reply = kzalloc(sizeof(*reply) + len, GFP_KERNEL);
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (!reply)
        return;                 // the waiter stays interruptible
    reply->orig_pid = orig_pid;
    reply->error = res;
    reply->req_id = req_id;
    reply->ifc_len = ifc_len;
    if (len)
        memcpy(reply->data, data, len);
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_IOCTL_REPLY, reply, sizeof(*reply) + len);
    kfree(reply);
}

/*
 * The call itself, with the Deputy's memory and files current. buf holds req->in_len bytes on entry and the result on
 * return (*len bytes of it).
 */
static int mattx_ioctl_run(struct task_struct *deputy, struct mattx_sys_ioctl_req *req, void *buf, int *ifc_len, size_t *len)
{
    bool ifconf = req->cmd == SIOCGIFCONF;
    u32 size = max(req->in_len, req->out_len);
    unsigned long uptr = task_pt_regs(deputy)->sp - 8192 - MATTX_CTL_MAX - 64;
    unsigned long list = uptr + 64;
    struct pt_regs regs;
    int ret;

    if (ifconf) {
        struct ifconf ifc = { .ifc_len = req->out_len };

        ifc.ifc_buf = req->arg ? (void __user *)list : NULL;
        if (copy_to_user((void __user *)uptr, &ifc, sizeof(ifc)))
            return -EFAULT;
    } else if (size && copy_to_user((void __user *)uptr, buf, size)) {
        return -EFAULT;
    }

    memset(&regs, 0, sizeof(regs));
    regs.di = req->fd;
    regs.si = req->cmd;
    regs.dx = (ifconf || size) ? uptr : req->arg;
    ret = real_sys_ioctl(&regs);
    if (ret < 0)
        return ret;

    if (ifconf) {
        if (get_user(*ifc_len, &((struct ifconf __user *)uptr)->ifc_len))
            return -EFAULT;
        if (req->arg && *ifc_len > 0)
            *len = min_t(u32, *ifc_len, req->out_len);
        if (*len && copy_from_user(buf, (void __user *)list, *len))
            return -EFAULT;
    } else if (req->out_len) {
        if (copy_from_user(buf, (void __user *)uptr, req->out_len))
            return -EFAULT;
        *len = req->out_len;
    }
    return ret;
}

static void mattx_ioctl_finish(struct mattx_ioctl_ctx *ctx, int res, int ifc_len, const void *buf, size_t len)
{
    mattx_dbg("[WORMHOLE] ioctl(FD %d, 0x%x) for PID %u: %d\n", ctx->req.fd, ctx->req.cmd, ctx->req.orig_pid, res);
    mattx_ioctl_reply_send(ctx->target_node, ctx->req.orig_pid, ctx->req.req_id, res, ifc_len, buf, res >= 0 ? len : 0);
    kfree(ctx);
}

// task_work of the Deputy: tcgetpgrp(), tcsetpgrp(), tcgetsid()
static void mattx_ioctl_deputy_cb(struct callback_head *cb)
{
    struct mattx_ioctl_ctx *ctx = container_of(cb, struct mattx_ioctl_ctx, cb);
    int val = 0, ifc_len = 0, res;
    size_t len = 0;

    if (mattx_deputy_dying()) {
        mattx_ioctl_finish(ctx, -ESRCH, 0, NULL, 0);
        return;                 // no SIGSTOP: this thread is on its way out
    }
    if (ctx->req.in_len)
        memcpy(&val, ctx->req.data, ctx->req.in_len);
    mutex_lock(mattx_deputy_scratch_mutex(current));
    res = mattx_ioctl_run(current, &ctx->req, &val, &ifc_len, &len);
    mutex_unlock(mattx_deputy_scratch_mutex(current));
    if (res == -ERESTARTSYS)
        res = -EIO;             // a background group asking for the terminal: never restarted here
    mattx_ioctl_finish(ctx, res, ifc_len, &val, len);
    send_sig(SIGSTOP, current, 0);      // freeze again
}

static void mattx_ioctl_kworker(struct work_struct *work)
{
    struct mattx_ioctl_ctx *ctx = container_of(work, struct mattx_ioctl_ctx, work);
    struct mattx_sys_ioctl_req *req = &ctx->req;
    struct task_struct *deputy = mattx_deputy_get(req->orig_pid);
    struct mm_struct *mm = deputy ? get_task_mm(deputy) : NULL;
    u32 size = max(req->in_len, req->out_len);
    void *buf = size ? kzalloc(size, GFP_KERNEL) : NULL;
    int res = -ESRCH, ifc_len = 0;
    size_t len = 0;

    if (size && !buf) {
        res = -ENOMEM;
    } else if (mm && !(READ_ONCE(deputy->flags) & PF_EXITING) && real_sys_ioctl) {
        const struct cred *old_cred;
        struct files_struct *old_files;

        if (req->in_len)
            memcpy(buf, req->data, req->in_len);
        mutex_lock(mattx_deputy_scratch_mutex(deputy));
        kthread_use_mm(mm);
        old_files = current->files;
        current->files = deputy->files;
        old_cred = override_creds(deputy->cred);
        res = mattx_ioctl_run(deputy, req, buf, &ifc_len, &len);
        current->files = old_files;
        revert_creds(old_cred);
        kthread_unuse_mm(mm);
        mutex_unlock(mattx_deputy_scratch_mutex(deputy));
        if (res == -ERESTARTSYS)
            res = -EINTR;
    }
    if (mm) mmput(mm);
    if (deputy) put_task_struct(deputy);

    mattx_ioctl_finish(ctx, res, ifc_len, buf, len);
    kfree(buf);
}

static void handle_sys_ioctl_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_ioctl_req *req = payload;
    struct mattx_ioctl_ctx *ctx;
    struct task_struct *deputy;
    bool job_control;
    int err = -ESRCH;

    if (!payload || hdr->length < sizeof(*req)) return;
    job_control = req->cmd == TIOCGPGRP || req->cmd == TIOCSPGRP || req->cmd == TIOCGSID;
    if (req->in_len > MATTX_CTL_MAX || req->out_len > MATTX_CTL_MAX || hdr->length < sizeof(*req) + req->in_len ||
        (job_control && max(req->in_len, req->out_len) != sizeof(int))) {
        mattx_ioctl_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL, 0, NULL, 0);
        return;
    }
    ctx = kmalloc(sizeof(*ctx) + req->in_len, GFP_KERNEL);
    if (!ctx) {
        mattx_ioctl_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM, 0, NULL, 0);
        return;
    }
    ctx->target_node = hdr->sender_id;
    memcpy(&ctx->req, req, sizeof(*req) + req->in_len);

    if (!job_control) {
        INIT_WORK(&ctx->work, mattx_ioctl_kworker);
        schedule_work(&ctx->work);
        return;
    }

    deputy = mattx_deputy_get(req->orig_pid);
    if (deputy && !(READ_ONCE(deputy->flags) & PF_EXITING) && real_task_work_add && real_sys_ioctl) {
        if (!thread_group_empty(deputy)) {
            mattx_dbg("[WORMHOLE] ioctl(0x%x): PID %u has more than one thread, its Deputy is not woken\n", req->cmd, req->orig_pid);
            err = -ENOTTY;
        } else {
            init_task_work(&ctx->cb, mattx_ioctl_deputy_cb);
            if (!real_task_work_add(deputy, &ctx->cb, TWA_SIGNAL)) {
                mattx_wake(deputy);
                put_task_struct(deputy);
                return;
            }
        }
    }
    if (deputy) put_task_struct(deputy);
    mattx_ioctl_finish(ctx, err, 0, NULL, 0);
}

static void handle_sys_ioctl_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_ioctl_reply *reply = payload;
    size_t n;

    if (!payload || hdr->length < sizeof(*reply)) return;
    n = min_t(size_t, hdr->length - sizeof(*reply), MATTX_CTL_MAX);
    // the ticket takes ifc_len and, right behind it, the bytes
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, &reply->ifc_len, sizeof(int) + n);
}

// --- THE PATH CALLS OF KPROBE MODE (0125 - 0128): what their kworkers share ---
/*
 * The kworker becomes the Deputy for one path operation: its credentials, its root and working directory. No syscall,
 * and none of the Deputy's memory or fd table is used.
 */
struct mattx_as_deputy {
    struct task_struct *deputy;
    const struct cred *cred;
    const struct cred *old_cred;
    struct fs_struct *old_fs;
};

static int mattx_as_deputy_begin(struct mattx_as_deputy *as, u32 orig_pid)
{
    as->deputy = mattx_deputy_get(orig_pid);
    if (!as->deputy)
        return -ESRCH;
    if (READ_ONCE(as->deputy->flags) & PF_EXITING)
        goto gone;
    as->cred = get_task_cred(as->deputy);
    as->old_cred = override_creds(as->cred);
    as->old_fs = mattx_cwd_borrow(as->deputy);
    if (as->old_fs)
        return 0;
    revert_creds(as->old_cred);
    put_cred(as->cred);
gone:
    put_task_struct(as->deputy);
    return -ESRCH;
}

static void mattx_as_deputy_end(struct mattx_as_deputy *as)
{
    mattx_cwd_return(as->old_fs);
    revert_creds(as->old_cred);
    put_cred(as->cred);
    put_task_struct(as->deputy);
}

/*
 * Look a path up as the Deputy (call between mattx_as_deputy_begin() and _end()). dfd is AT_FDCWD or the number of a
 * directory the Deputy has open. "/proc/self/..." means the Deputy, not this kworker.
 */
static int mattx_deputy_lookup(u32 orig_pid, int dfd, const char *name, unsigned int flags, bool empty_ok, struct path *p)
{
    char *self = NULL, *page, *dir, *joined;
    struct file *file;
    int err;

    if (!name[0]) {
        if (!empty_ok)
            return -ENOENT;
        if (dfd == AT_FDCWD)
            return kern_path(".", flags, p);
        file = mattx_get_remote_file(orig_pid, dfd);
        if (!file)
            return -EBADF;
        *p = file->f_path;
        path_get(p);
        fput(file);
        return 0;
    }
    if (str_has_prefix(name, "/proc/self/")) {
        self = kasprintf(GFP_KERNEL, "/proc/%u/%s", orig_pid, name + strlen("/proc/self/"));
        if (!self)
            return -ENOMEM;
        name = self;
    }
    if (name[0] == '/' || dfd == AT_FDCWD) {
        err = kern_path(name, flags, p);
        kfree(self);
        return err;
    }

    file = mattx_get_remote_file(orig_pid, dfd);
    if (!file) {
        err = -EBADF;
    } else if (!S_ISDIR(file_inode(file)->i_mode)) {
        err = -ENOTDIR;
    } else if (d_unlinked(file->f_path.dentry)) {
        err = -ENOENT;
    } else {
        page = (char *)__get_free_page(GFP_KERNEL);
        err = -ENOMEM;
        if (page) {
            dir = d_path(&file->f_path, page, PAGE_SIZE);
            if (IS_ERR(dir)) {
                err = PTR_ERR(dir);
            } else {
                joined = kasprintf(GFP_KERNEL, "%s/%s", dir, name);
                if (joined) {
                    err = kern_path(joined, flags, p);
                    kfree(joined);
                }
            }
            free_page((unsigned long)page);
        }
    }
    if (file)
        fput(file);
    return err;
}

// Is the path tail of a request whole and terminated?
static bool mattx_path_tail_ok(u32 length, size_t base, const char *path, u32 pathlen)
{
    return pathlen >= 1 && pathlen <= PATH_MAX && length >= base + (size_t)pathlen && path[pathlen - 1] == '\0';
}

// 0: run the request; -EINTR: the Surrogate cancelled it; 1: nobody left to answer
static int mattx_path_work_begin(int node, u32 orig_pid, u32 req_id)
{
    if (mattx_req_take_cancelled(node, orig_pid, req_id))
        return -EINTR;
    if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[node]))
        return 1;
    return 0;
}

static void mattx_path_reply(int node, u32 type, void *reply, size_t len)
{
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (link)
        mattx_comm_send(link, type, reply, len);
}

// --- STATFS (0125) ---
struct mattx_statfs_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_statfs_req req; };

static void mattx_statfs_kworker(struct work_struct *work)
{
    struct mattx_statfs_kworker_ctx *ctx = container_of(work, struct mattx_statfs_kworker_ctx, work);
    struct mattx_sys_statfs_req *req = &ctx->req;
    struct mattx_sys_statfs_reply reply;
    struct mattx_as_deputy as;
    struct kstatfs st = {};
    struct path p;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = req->orig_pid;
    reply.req_id = req->req_id;
    reply.error = begin;

    if (!begin) {
        reply.error = mattx_as_deputy_begin(&as, req->orig_pid);
        if (!reply.error) {
            reply.error = mattx_deputy_lookup(req->orig_pid, AT_FDCWD, req->path, LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT, false, &p);
            if (!reply.error) {
                reply.error = vfs_statfs(&p, &st);
                path_put(&p);
            }
            mattx_as_deputy_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // too late to be of use
    }
    if (!reply.error) {
        reply.buf.f_type = st.f_type;
        reply.buf.f_bsize = st.f_bsize;
        reply.buf.f_blocks = st.f_blocks;
        reply.buf.f_bfree = st.f_bfree;
        reply.buf.f_bavail = st.f_bavail;
        reply.buf.f_files = st.f_files;
        reply.buf.f_ffree = st.f_ffree;
        reply.buf.f_fsid = st.f_fsid;
        reply.buf.f_namelen = st.f_namelen;
        reply.buf.f_frsize = st.f_frsize;
        reply.buf.f_flags = st.f_flags;
    }
    mattx_dbg("[WORMHOLE] statfs('%s') for PID %u: %d\n", req->path, req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_STATFS_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_statfs_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_statfs_req *req = payload;
    struct mattx_statfs_kworker_ctx *ctx = NULL;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (mattx_path_tail_ok(hdr->length, sizeof(*req), req->path, req->pathlen))
        ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        struct mattx_sys_statfs_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_STATFS_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_statfs_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_statfs_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_statfs_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                          reply->error ? NULL : &reply->buf, reply->error ? 0 : sizeof(reply->buf));
}

// --- FSTATFS (0110) ---
// Only the VFS is asked about the Deputy's file, with the Deputy's credentials (LSM): no syscall, no memory or fd table
// of the Deputy is borrowed, and the Deputy stays frozen.
struct mattx_fstatfs_kworker_ctx { struct work_struct work; struct mattx_sys_fstatfs_req req; int target_node; };
static void mattx_fstatfs_kworker(struct work_struct *work) {
    struct mattx_fstatfs_kworker_ctx *ctx = container_of(work, struct mattx_fstatfs_kworker_ctx, work);
    struct mattx_sys_fstatfs_reply reply;
    struct task_struct *deputy;
    struct kstatfs st = {};
    struct file *file;

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;
    reply.error = -ESRCH;

    deputy = mattx_deputy_get(ctx->req.orig_pid);
    if (deputy && !(READ_ONCE(deputy->flags) & PF_EXITING)) {
        reply.error = -EBADF;
        file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
        if (file) {
            const struct cred *cred = get_task_cred(deputy);
            const struct cred *old = override_creds(cred);

            reply.error = vfs_statfs(&file->f_path, &st);
            revert_creds(old);
            put_cred(cred);
            fput(file);
        }
    }
    if (deputy) put_task_struct(deputy);

    if (!reply.error) {
        reply.buf.f_type = st.f_type;
        reply.buf.f_bsize = st.f_bsize;
        reply.buf.f_blocks = st.f_blocks;
        reply.buf.f_bfree = st.f_bfree;
        reply.buf.f_bavail = st.f_bavail;
        reply.buf.f_files = st.f_files;
        reply.buf.f_ffree = st.f_ffree;
        reply.buf.f_fsid = st.f_fsid;
        reply.buf.f_namelen = st.f_namelen;
        reply.buf.f_frsize = st.f_frsize;
        reply.buf.f_flags = st.f_flags;
    }
    mattx_dbg("[WORMHOLE] fstatfs(fd %d) for PID %u: %d\n", ctx->req.fd, ctx->req.orig_pid, reply.error);
    if (cluster_map[ctx->target_node]) mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_FSTATFS_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_fstatfs_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_fstatfs_req *req = payload;
    struct mattx_fstatfs_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) return;
    INIT_WORK(&ctx->work, mattx_fstatfs_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    schedule_work(&ctx->work);
}

static void handle_sys_fstatfs_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_fstatfs_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                          reply->error ? NULL : &reply->buf, reply->error ? 0 : sizeof(reply->buf));
}

// --- NEWFSTATAT (0126) ---
struct mattx_newfstatat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_newfstatat_req req; };

static void mattx_newfstatat_kworker(struct work_struct *work)
{
    struct mattx_newfstatat_kworker_ctx *ctx = container_of(work, struct mattx_newfstatat_kworker_ctx, work);
    struct mattx_sys_newfstatat_req *req = &ctx->req;
    struct mattx_sys_newfstatat_reply reply;
    struct mattx_as_deputy as;
    struct kstat st;
    struct path p;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = req->orig_pid;
    reply.req_id = req->req_id;
    reply.error = begin;

    if (!begin) {
        if (req->flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE))
            reply.error = -EINVAL;
        else
            reply.error = mattx_as_deputy_begin(&as, req->orig_pid);
        if (!reply.error) {
            unsigned int look = (req->flags & AT_SYMLINK_NOFOLLOW ? 0 : LOOKUP_FOLLOW) |
                                (req->flags & AT_NO_AUTOMOUNT ? 0 : LOOKUP_AUTOMOUNT);

            reply.error = mattx_deputy_lookup(req->orig_pid, req->dfd, req->path, look, req->flags & AT_EMPTY_PATH, &p);
            if (!reply.error) {
                reply.error = vfs_getattr(&p, &st, STATX_BASIC_STATS, req->flags & AT_STATX_SYNC_TYPE);
                path_put(&p);
            }
            mattx_as_deputy_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);
    }
    if (!reply.error) {
        reply.buf.st_dev = new_encode_dev(st.dev);
        reply.buf.st_ino = st.ino;
        reply.buf.st_nlink = st.nlink;
        reply.buf.st_mode = st.mode;
        reply.buf.st_uid = from_kuid_munged(&init_user_ns, st.uid);
        reply.buf.st_gid = from_kgid_munged(&init_user_ns, st.gid);
        reply.buf.st_rdev = new_encode_dev(st.rdev);
        reply.buf.st_size = st.size;
        reply.buf.st_blksize = st.blksize;
        reply.buf.st_blocks = st.blocks;
        reply.buf.st_atime = st.atime.tv_sec;
        reply.buf.st_atime_nsec = st.atime.tv_nsec;
        reply.buf.st_mtime = st.mtime.tv_sec;
        reply.buf.st_mtime_nsec = st.mtime.tv_nsec;
        reply.buf.st_ctime = st.ctime.tv_sec;
        reply.buf.st_ctime_nsec = st.ctime.tv_nsec;
    }
    mattx_dbg("[WORMHOLE] fstatat(%d, '%s') for PID %u: %d\n", req->dfd, req->path, req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_NEWFSTATAT_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_newfstatat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_newfstatat_req *req = payload;
    struct mattx_newfstatat_kworker_ctx *ctx = NULL;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (mattx_path_tail_ok(hdr->length, sizeof(*req), req->path, req->pathlen))
        ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_newfstatat_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_NEWFSTATAT_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_newfstatat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_newfstatat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_newfstatat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                          reply->error ? NULL : &reply->buf, reply->error ? 0 : sizeof(reply->buf));
}

// --- STATX BY PATH (0126) ---
struct mattx_statxat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_statxat_req req; };

static void mattx_statxat_kworker(struct work_struct *work)
{
    struct mattx_statxat_kworker_ctx *ctx = container_of(work, struct mattx_statxat_kworker_ctx, work);
    struct mattx_sys_statxat_req *req = &ctx->req;
    struct mattx_sys_statxat_reply reply;
    struct mattx_as_deputy as;
    struct kstat st;
    struct path p;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = req->orig_pid;
    reply.req_id = req->req_id;
    reply.error = begin;

    if (!begin) {
        if ((req->mask & STATX__RESERVED) || (req->flags & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE ||
            (req->flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE)))
            reply.error = -EINVAL;
        else
            reply.error = mattx_as_deputy_begin(&as, req->orig_pid);
        if (!reply.error) {
            unsigned int look = (req->flags & AT_SYMLINK_NOFOLLOW ? 0 : LOOKUP_FOLLOW) |
                                (req->flags & AT_NO_AUTOMOUNT ? 0 : LOOKUP_AUTOMOUNT);

            reply.error = mattx_deputy_lookup(req->orig_pid, req->dfd, req->path, look, req->flags & AT_EMPTY_PATH, &p);
            if (!reply.error) {
                reply.error = vfs_getattr(&p, &st, req->mask, req->flags & AT_STATX_SYNC_TYPE);
                if (!reply.error)
                    mattx_fill_statx(&reply.buf, &st);
                path_put(&p);
            }
            mattx_as_deputy_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);
    }
    mattx_dbg("[WORMHOLE] statx(%d, '%s') for PID %u: %d\n", req->dfd, req->path, req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_STATXAT_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_statxat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_statxat_req *req = payload;
    struct mattx_statxat_kworker_ctx *ctx = NULL;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (mattx_path_tail_ok(hdr->length, sizeof(*req), req->path, req->pathlen))
        ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_statxat_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_STATXAT_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_statxat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_statxat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_statxat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                          reply->error ? NULL : &reply->buf, reply->error ? 0 : sizeof(reply->buf));
}

// --- FACCESSAT2 (0127) ---
struct mattx_faccessat2_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_faccessat2_req req; };

/*
 * What the kernel's faccessat() does, with the identity of the Deputy already worn: without AT_EACCESS the REAL user and
 * group ids decide, and a real uid that is not root has no capabilities for this check.
 */
static int mattx_deputy_access(const struct mattx_sys_faccessat2_req *req)
{
    const struct cred *real_old = NULL;
    struct cred *real = NULL;
    struct path p;
    struct inode *inode;
    int mode = req->mode, err;

    if (mode & ~S_IRWXO)
        return -EINVAL;
    if (req->flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
        return -EINVAL;

    if (!(req->flags & AT_EACCESS)) {
        real = prepare_creds();         // a copy of the Deputy's: they are the current ones
        if (!real)
            return -ENOMEM;
        real->fsuid = real->uid;
        real->fsgid = real->gid;
        if (!issecure(SECURE_NO_SETUID_FIXUP)) {
            if (!uid_eq(real->uid, make_kuid(real->user_ns, 0)))
                cap_clear(real->cap_effective);
            else
                real->cap_effective = real->cap_permitted;
        }
        real_old = override_creds(real);
    }

    err = mattx_deputy_lookup(req->orig_pid, req->dfd, req->path, req->flags & AT_SYMLINK_NOFOLLOW ? 0 : LOOKUP_FOLLOW,
                              req->flags & AT_EMPTY_PATH, &p);
    if (!err) {
        inode = d_inode(p.dentry);
        if ((mode & MAY_EXEC) && S_ISREG(inode->i_mode) &&
            ((p.mnt->mnt_flags & MNT_NOEXEC) || (p.mnt->mnt_sb->s_iflags & SB_I_NOEXEC))) {
            err = -EACCES;
        } else {
            err = inode_permission(mnt_idmap(p.mnt), inode, MAY_ACCESS | mode);
            if (!err && (mode & MAY_WRITE) && !special_file(inode->i_mode) && __mnt_is_readonly(p.mnt))
                err = -EROFS;
        }
        path_put(&p);
    }

    if (real) {
        revert_creds(real_old);
        put_cred(real);
    }
    return err;
}

static void mattx_faccessat2_kworker(struct work_struct *work)
{
    struct mattx_faccessat2_kworker_ctx *ctx = container_of(work, struct mattx_faccessat2_kworker_ctx, work);
    struct mattx_sys_faccessat2_req *req = &ctx->req;
    struct mattx_sys_faccessat2_reply reply;
    struct mattx_as_deputy as;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = req->orig_pid;
    reply.req_id = req->req_id;
    reply.error = begin;

    if (!begin) {
        reply.error = mattx_as_deputy_begin(&as, req->orig_pid);
        if (!reply.error) {
            reply.error = mattx_deputy_access(req);
            mattx_as_deputy_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);
    }
    mattx_dbg("[WORMHOLE] faccessat(%d, '%s', %d, 0x%x) for PID %u: %d\n", req->dfd, req->path, req->mode, req->flags,
              req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_FACCESSAT2_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_faccessat2_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_faccessat2_req *req = payload;
    struct mattx_faccessat2_kworker_ctx *ctx = NULL;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (mattx_path_tail_ok(hdr->length, sizeof(*req), req->path, req->pathlen))
        ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_faccessat2_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_FACCESSAT2_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_faccessat2_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_faccessat2_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_faccessat2_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0);
}

// --- READLINK (0128) ---
/*
 * readlink() with the identity of the Deputy already worn: up to @size bytes of the target into @out, returns the number.
 * A link of /proc (exe, cwd, fd/N) names no text to copy: it is followed and the path of what it stands for is returned,
 * which is what the kernel's own readlink() of it does.
 */
static int mattx_deputy_readlink(u32 orig_pid, int dfd, const char *name, char *out, u32 size)
{
    DEFINE_DELAYED_CALL(done);
    struct path p, target;
    const char *link;
    char *page = NULL;
    char self[16];
    int err, len;

    if (!size)
        return -EINVAL;
    if (!strcmp(name, "/proc/self")) {
        len = min_t(u32, scnprintf(self, sizeof(self), "%u", orig_pid), size);
        memcpy(out, self, len);
        return len;
    }
    err = mattx_deputy_lookup(orig_pid, dfd, name, 0, false, &p);
    if (err)
        return err;
    if (!d_is_symlink(p.dentry)) {
        err = -EINVAL;
    } else if (d_inode(p.dentry)->i_op->readlink) {
        err = mattx_deputy_lookup(orig_pid, dfd, name, LOOKUP_FOLLOW, false, &target);
        if (!err) {
            page = (char *)__get_free_page(GFP_KERNEL);
            link = page ? d_path(&target, page, PAGE_SIZE) : ERR_PTR(-ENOMEM);
            if (IS_ERR(link)) {
                err = PTR_ERR(link);
            } else {
                len = min_t(u32, strlen(link), size);
                memcpy(out, link, len);
                err = len;
            }
            free_page((unsigned long)page);
            path_put(&target);
        }
    } else {
        link = vfs_get_link(p.dentry, &done);
        if (IS_ERR(link)) {
            err = PTR_ERR(link);
        } else {
            len = min_t(u32, strlen(link), size);
            memcpy(out, link, len);
            err = len;
            do_delayed_call(&done);
        }
    }
    path_put(&p);
    return err;
}

struct mattx_readlink_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_readlink_req req; };

static void mattx_readlink_kworker(struct work_struct *work)
{
    struct mattx_readlink_kworker_ctx *ctx = container_of(work, struct mattx_readlink_kworker_ctx, work);
    struct mattx_sys_readlink_req *req = &ctx->req;
    u32 size = min_t(u32, req->bufsiz, PATH_MAX);
    struct mattx_sys_readlink_reply *reply, fail = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    struct mattx_as_deputy as;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);
    int err = begin;

    reply = kzalloc(sizeof(*reply) + size, GFP_KERNEL);
    if (!begin) {
        err = -ENOMEM;
        if (reply)
            err = mattx_as_deputy_begin(&as, req->orig_pid);
        if (!err) {
            err = mattx_deputy_readlink(req->orig_pid, AT_FDCWD, req->path, reply->data, size);
            mattx_as_deputy_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);
    }
    mattx_dbg("[WORMHOLE] readlink('%s') for PID %u: %d\n", req->path, req->orig_pid, err);
    if (begin != 1) {
        if (reply) {
            reply->orig_pid = req->orig_pid;
            reply->req_id = req->req_id;
            reply->error = err;
            mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_READLINK_REPLY, reply, sizeof(*reply) + (err > 0 ? err : 0));
        } else {
            fail.error = err;
            mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_READLINK_REPLY, &fail, sizeof(fail));
        }
    }
    kfree(reply);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_readlink_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_readlink_req *req = payload;
    struct mattx_readlink_kworker_ctx *ctx = NULL;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (mattx_path_tail_ok(hdr->length, sizeof(*req), req->path, req->pathlen))
        ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_readlink_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_READLINK_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_readlink_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_readlink_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_readlink_reply *reply = payload;
    size_t len;

    if (!payload || hdr->length < sizeof(*reply)) return;
    len = reply->error > 0 ? reply->error : 0;
    if (len > hdr->length - sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, len ? reply->data : NULL, len);
}

// --- READLINKAT (0128) ---
struct mattx_readlinkat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_readlinkat_req req; };

static void mattx_readlinkat_kworker(struct work_struct *work)
{
    struct mattx_readlinkat_kworker_ctx *ctx = container_of(work, struct mattx_readlinkat_kworker_ctx, work);
    struct mattx_sys_readlinkat_req *req = &ctx->req;
    u32 size = min_t(u32, req->bufsiz, PATH_MAX);
    struct mattx_sys_readlinkat_reply *reply, fail = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    struct mattx_as_deputy as;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);
    int err = begin;

    reply = kzalloc(sizeof(*reply) + size, GFP_KERNEL);
    if (!begin) {
        err = -ENOMEM;
        if (reply)
            err = mattx_as_deputy_begin(&as, req->orig_pid);
        if (!err) {
            err = mattx_deputy_readlink(req->orig_pid, req->dfd, req->path, reply->data, size);
            mattx_as_deputy_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);
    }
    mattx_dbg("[WORMHOLE] readlinkat(%d, '%s') for PID %u: %d\n", req->dfd, req->path, req->orig_pid, err);
    if (begin != 1) {
        if (reply) {
            reply->orig_pid = req->orig_pid;
            reply->req_id = req->req_id;
            reply->error = err;
            mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_READLINKAT_REPLY, reply, sizeof(*reply) + (err > 0 ? err : 0));
        } else {
            fail.error = err;
            mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_READLINKAT_REPLY, &fail, sizeof(fail));
        }
    }
    kfree(reply);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_readlinkat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_readlinkat_req *req = payload;
    struct mattx_readlinkat_kworker_ctx *ctx = NULL;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (mattx_path_tail_ok(hdr->length, sizeof(*req), req->path, req->pathlen))
        ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_readlinkat_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_READLINKAT_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_readlinkat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_readlinkat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_readlinkat_reply *reply = payload;
    size_t len;

    if (!payload || hdr->length < sizeof(*reply)) return;
    len = reply->error > 0 ? reply->error : 0;
    if (len > hdr->length - sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, len ? reply->data : NULL, len);
}

// --- GETDENTS64 (0117) ---
// The directory is read with the kernel's iterate_dir() into a kernel buffer, with the Deputy's credentials: no syscall,
// and nothing of the Deputy's memory is used (the old way wrote up to 32 KB over the frozen Deputy's stack).
struct mattx_getdents64_kworker_ctx { struct work_struct work; struct mattx_sys_getdents64_req req; int target_node; };

struct mattx_dents_ctx {
    struct dir_context ctx;
    char *buf;
    u32 size;
    u32 used;
    struct linux_dirent64 *last;
    int error;
};

// the records and d_off exactly as the native filldir64() makes them
static bool mattx_dents_filldir(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino,
                                unsigned int d_type)
{
    struct mattx_dents_ctx *d = container_of(ctx, struct mattx_dents_ctx, ctx);
    u32 reclen = ALIGN(offsetof(struct linux_dirent64, d_name) + namlen + 1, sizeof(u64));
    struct linux_dirent64 *e;

    if (namlen <= 0 || memchr(name, '/', namlen)) {
        d->error = -EIO;
        return false;
    }
    d->error = -EINVAL;         // only used if nothing fits
    if (reclen > d->size - d->used)
        return false;
    if (d->last)
        d->last->d_off = offset;
    e = (struct linux_dirent64 *)(d->buf + d->used);
    e->d_ino = ino;
    e->d_reclen = reclen;
    e->d_type = d_type & 0x0f;
    memcpy(e->d_name, name, namlen);
    e->d_name[namlen] = 0;
    d->used += reclen;
    d->last = e;
    return true;
}

static void mattx_getdents64_kworker(struct work_struct *work) {
    struct mattx_getdents64_kworker_ctx *ctx = container_of(work, struct mattx_getdents64_kworker_ctx, work);
    u32 count = min_t(u32, ctx->req.count, 32768);
    struct mattx_sys_getdents64_reply *reply;
    struct mattx_dents_ctx d = { .ctx.actor = mattx_dents_filldir, .size = count };
    struct task_struct *deputy;
    struct file *file;
    int ret = -ESRCH;
    size_t len;

    reply = kvzalloc(sizeof(*reply) + count, GFP_KERNEL);       // zeroed: the padding of the records goes to the wire
    if (!reply) {
        struct mattx_sys_getdents64_reply nomem = { .orig_pid = ctx->req.orig_pid, .req_id = ctx->req.req_id, .error = -ENOMEM };

        if (cluster_map[ctx->target_node])
            mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_GETDENTS64_REPLY, &nomem, sizeof(nomem));
        kfree(ctx);
        return;
    }
    d.buf = reply->data;

    deputy = mattx_deputy_get(ctx->req.orig_pid);
    if (deputy && !(READ_ONCE(deputy->flags) & PF_EXITING)) {
        ret = -EBADF;
        file = mattx_get_remote_file(ctx->req.orig_pid, ctx->req.fd);
        if (file) {
            const struct cred *cred = get_task_cred(deputy);
            const struct cred *old = override_creds(cred);

            mutex_lock(&file->f_pos_lock);      // as fdget_pos(): threads share the position
            ret = iterate_dir(file, &d.ctx);
            if (ret >= 0)
                ret = d.error;
            if (d.last) {
                d.last->d_off = d.ctx.pos;
                ret = d.used;
            }
            mutex_unlock(&file->f_pos_lock);
            revert_creds(old);
            put_cred(cred);
            fput(file);
        }
    }
    if (deputy) put_task_struct(deputy);

    reply->orig_pid = ctx->req.orig_pid;
    reply->req_id = ctx->req.req_id;
    reply->error = ret;
    len = sizeof(*reply) + (ret > 0 ? ret : 0);
    mattx_dbg("[WORMHOLE] getdents64(fd %d, %u) for PID %u: %d\n", ctx->req.fd, count, ctx->req.orig_pid, ret);
    if (cluster_map[ctx->target_node]) mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_SYS_GETDENTS64_REPLY, reply, len);
    kvfree(reply);
    kfree(ctx);
}

static void handle_sys_getdents64_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_getdents64_req *req = payload;
    struct mattx_getdents64_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) return;
    INIT_WORK(&ctx->work, mattx_getdents64_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    schedule_work(&ctx->work);
}

static void handle_sys_getdents64_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_getdents64_reply *reply = payload;
    size_t len;

    if (!payload || hdr->length < sizeof(*reply)) return;
    len = hdr->length - sizeof(*reply);
    if (reply->error > 0 && len != reply->error)
        mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, -EIO, NULL, 0);
    else
        mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                              reply->error > 0 ? reply->data : NULL, reply->error > 0 ? len : 0);
}


// ============================================================================
// THE INOTIFY WORMHOLE (VM1 side: Identity Theft, and the ticket replies on VM2)
// inotify_init / inotify_init1 / inotify_add_watch / inotify_rm_watch
//
// The real inotify instance lives in the Deputy's fd table. The Kworker steals
// the Deputy's mm/cred/fs/files and runs the native syscall on that instance,
// without ever waking the Deputy up. inotify_rm_watch() on the real instance
// generates IN_IGNORED, which wakes whoever is blocked in read() on it.
// (See mattx_inotify.h. The hooks and task_works live in mattx_hooks.c.)
// ============================================================================

// --- INOTIFY_RM_WATCH ---
struct mattx_inotify_rm_watch_kworker_ctx { struct work_struct work; struct mattx_sys_inotify_rm_watch_req req; int target_node; };

static void mattx_inotify_rm_watch_kworker(struct work_struct *work) {
    struct mattx_inotify_rm_watch_kworker_ctx *ctx = container_of(work, struct mattx_inotify_rm_watch_kworker_ctx, work);
    struct mattx_sys_inotify_rm_watch_reply reply;
    struct pt_regs regs; memset(&regs, 0, sizeof(regs));
    struct task_struct *deputy = NULL;
    struct mattx_link *link;
    int ret = -ENOSYS;

    regs.di = ctx->req.fd;
    regs.si = ctx->req.wd;
    rcu_read_lock(); deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();

    mattx_dbg("[KWORKER] inotify_rm_watch(fd %d, wd %d) as Deputy %u (req %u)...\n", ctx->req.fd, ctx->req.wd, ctx->req.orig_pid, ctx->req.req_id);
    if (real_sys_inotify_rm_watch) {
        ret = mattx_execute_as_deputy(deputy, real_sys_inotify_rm_watch, &regs, NULL, 0, NULL, 0, 0, ctx->req.fd, 1);
    }
    if (deputy) put_task_struct(deputy);
    mattx_dbg("[KWORKER] inotify_rm_watch returned %d\n", ret);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;
    reply.error = ret;
    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) mattx_comm_send(link, MATTX_MSG_SYS_INOTIFY_RM_WATCH_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_inotify_rm_watch_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_inotify_rm_watch_req *req = payload;
    struct mattx_inotify_rm_watch_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] INOTIFY_RM_WATCH_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_inotify_rm_watch_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;

    mattx_dbg("[RPC] Dispatching INOTIFY_RM_WATCH_REQ to Kworker...\n");
    schedule_work(&ctx->work);
}

static void handle_sys_inotify_rm_watch_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_inotify_rm_watch_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply) || !reply->req_id) return;

    mattx_dbg("[RPC] Received INOTIFY_RM_WATCH_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] INOTIFY_RM_WATCH_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- INOTIFY_ADD_WATCH ---
struct mattx_inotify_add_watch_kworker_ctx { struct work_struct work; struct mattx_sys_inotify_add_watch_req req; int target_node; };

static void mattx_inotify_add_watch_kworker(struct work_struct *work) {
    struct mattx_inotify_add_watch_kworker_ctx *ctx = container_of(work, struct mattx_inotify_add_watch_kworker_ctx, work);
    struct mattx_sys_inotify_add_watch_reply reply;
    struct pt_regs regs; memset(&regs, 0, sizeof(regs));
    struct task_struct *deputy = NULL;
    struct mattx_link *link;
    int ret = -ENOSYS;

    ctx->req.path[sizeof(ctx->req.path) - 1] = '\0';
    regs.di = ctx->req.fd;
    regs.dx = ctx->req.mask;
    rcu_read_lock(); deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();

    mattx_dbg("[KWORKER] inotify_add_watch(fd %d, '%s', mask 0x%x) as Deputy %u (req %u)...\n", ctx->req.fd, ctx->req.path, ctx->req.mask, ctx->req.orig_pid, ctx->req.req_id);
    if (real_sys_inotify_add_watch) {
        ret = mattx_execute_as_deputy(deputy, real_sys_inotify_add_watch, &regs, ctx->req.path, 2, NULL, 0, 0, ctx->req.fd, 1);
    }
    if (deputy) put_task_struct(deputy);
    mattx_dbg("[KWORKER] inotify_add_watch returned %d\n", ret);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;
    reply.error = ret;
    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) mattx_comm_send(link, MATTX_MSG_SYS_INOTIFY_ADD_WATCH_REPLY, &reply, sizeof(reply));
    kfree(ctx);
}

static void handle_sys_inotify_add_watch_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_inotify_add_watch_req *req = payload;
    struct mattx_inotify_add_watch_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] INOTIFY_ADD_WATCH_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_inotify_add_watch_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;

    mattx_dbg("[RPC] Dispatching INOTIFY_ADD_WATCH_REQ to Kworker...\n");
    schedule_work(&ctx->work);
}

static void handle_sys_inotify_add_watch_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_inotify_add_watch_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply) || !reply->req_id) return;

    mattx_dbg("[RPC] Received INOTIFY_ADD_WATCH_REPLY for Orig PID %u req %u. wd/error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] INOTIFY_ADD_WATCH_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- INOTIFY_INIT (serves inotify_init and inotify_init1) ---
struct mattx_inotify_init_kworker_ctx { struct work_struct work; struct mattx_sys_inotify_init_req req; int target_node; };

static void mattx_inotify_init_kworker(struct work_struct *work) {
    struct mattx_inotify_init_kworker_ctx *ctx = container_of(work, struct mattx_inotify_init_kworker_ctx, work);
    struct mattx_sys_inotify_init_reply reply;
    struct pt_regs regs; memset(&regs, 0, sizeof(regs));
    struct task_struct *deputy = NULL;
    struct mattx_link *link;
    int ret = -ENOSYS;

    regs.di = ctx->req.flags;
    rcu_read_lock(); deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();

    mattx_dbg("[KWORKER] inotify_init1(flags 0x%x) as Deputy %u (req %u)...\n", ctx->req.flags, ctx->req.orig_pid, ctx->req.req_id);
    if (real_sys_inotify_init1) {
        // The new instance lands in the Deputy's own fd table (current->files is the Deputy's)
        ret = mattx_execute_as_deputy(deputy, real_sys_inotify_init1, &regs, NULL, 0, NULL, 0, 0, -1, 0);
    }
    if (deputy) put_task_struct(deputy);
    mattx_dbg("[KWORKER] inotify_init1 created Deputy FD %d\n", ret);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = ctx->req.orig_pid;
    reply.req_id = ctx->req.req_id;
    reply.remote_fd = (ret >= 0) ? ret : -1;
    reply.error = (ret < 0) ? ret : 0;
    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) {
        mattx_comm_send(link, MATTX_MSG_SYS_INOTIFY_INIT_REPLY, &reply, sizeof(reply));
    } else if (ret >= 0) {
        // Nobody can ever claim the instance (dead link): it dies with the Deputy
        mattx_dbg("[KWORKER] inotify_init: link to Node %d is gone, the new FD %d is orphaned\n", ctx->target_node, ret);
    }
    kfree(ctx);
}

static void handle_sys_inotify_init_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_inotify_init_req *req = payload;
    struct mattx_inotify_init_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[WORMHOLE] INOTIFY_INIT_REQ dropped: out of memory\n");
        return;
    }
    INIT_WORK(&ctx->work, mattx_inotify_init_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;

    mattx_dbg("[RPC] Dispatching INOTIFY_INIT_REQ to Kworker...\n");
    schedule_work(&ctx->work);
}

static void handle_sys_inotify_init_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_inotify_init_reply *reply = payload;
    long retval;

    if (!payload || hdr->length < sizeof(*reply) || !reply->req_id) return;

    // The ticket's result is the new remote FD, or -errno
    retval = reply->error ? reply->error : reply->remote_fd;
    mattx_dbg("[RPC] Received INOTIFY_INIT_REPLY for Orig PID %u req %u. New Remote FD: %d, error %d\n", reply->orig_pid, reply->req_id, reply->remote_fd, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, retval, NULL, 0)) {
        mattx_dbg("[RPC] INOTIFY_INIT_REPLY req %u: nobody waits for it any more\n", reply->req_id);
        // The thread gave up for good and nobody will ever claim the instance the home node created
        // for it: close the orphaned FD there instead of leaking it.
        if (reply->error == 0 && reply->remote_fd >= 0) {
            struct mattx_sys_close_req close_req = { .orig_pid = reply->orig_pid, .remote_fd = reply->remote_fd };

            mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
        }
    }
}


// --- PIPE2 ---
struct mattx_pipe2_kworker_ctx { struct work_struct work; struct mattx_sys_pipe2_req req; int target_node; };
static void mattx_pipe2_kworker(struct work_struct *work) {
    struct mattx_pipe2_kworker_ctx *ctx = container_of(work, struct mattx_pipe2_kworker_ctx, work);
    struct pt_regs regs; memset(&regs, 0, sizeof(regs));
    int ret = -ENOSYS; void *out_buf = kmalloc(8, GFP_KERNEL); // 2 integers = 8 bytes
    struct task_struct *deputy = NULL;
    struct mattx_link *link;

    regs.si = ctx->req.flags;
    rcu_read_lock(); deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();

    mattx_dbg("[KWORKER] pipe2(flags 0x%x) as Deputy %u (req %u)...\n", ctx->req.flags, ctx->req.orig_pid, ctx->req.req_id);
    if (!out_buf)
        ret = -ENOMEM;
    else if (real_sys_pipe2) ret = mattx_execute_as_deputy(deputy, real_sys_pipe2, &regs, NULL, 0, out_buf, 8, 1, -1, 0);
    if (deputy) put_task_struct(deputy);

    struct mattx_sys_pipe2_reply reply = { .orig_pid = ctx->req.orig_pid, .error = ret, .fd0 = -1, .fd1 = -1, .req_id = ctx->req.req_id };
    if (ret == 0 && out_buf) {
        int *fds = (int *)out_buf;
        reply.fd0 = fds[0]; reply.fd1 = fds[1];
    }
    mattx_dbg("[KWORKER] pipe2 (req %u) done: error %d, Deputy FDs %d / %d\n", reply.req_id, reply.error, reply.fd0, reply.fd1);
    link = READ_ONCE(cluster_map[ctx->target_node]);
    if (link) {
        mattx_comm_send(link, MATTX_MSG_SYS_PIPE2_REPLY, &reply, sizeof(reply));
    } else if (ret == 0) {
        // Nobody can ever claim the pipe (dead link): it dies with the Deputy
        mattx_dbg("[KWORKER] pipe2: link to Node %d is gone, the new FDs %d / %d are orphaned\n", ctx->target_node, reply.fd0, reply.fd1);
    }
    if (out_buf) kfree(out_buf); 
    kfree(ctx);
}

static void handle_sys_pipe2_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_pipe2_req *req = payload; struct mattx_pipe2_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) { INIT_WORK(&ctx->work, mattx_pipe2_kworker); memcpy(&ctx->req, req, sizeof(*req)); ctx->target_node = hdr->sender_id; schedule_work(&ctx->work); }
}

static void handle_sys_pipe2_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_sys_pipe2_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    // 0066: a request with a ticket id: only its own thread is woken. Result: 0 or -errno, the data are the two Deputy FDs.
    if (reply->req_id) {
        int fds[2] = { reply->fd0, reply->fd1 };

        mattx_dbg("[RPC] Received PIPE2_REPLY for Orig PID %u req %u. error %d, Remote FDs %d / %d\n", reply->orig_pid, reply->req_id, reply->error, reply->fd0, reply->fd1);
        if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, reply->error ? NULL : fds, reply->error ? 0 : sizeof(fds))) {
            mattx_dbg("[RPC] PIPE2_REPLY req %u: nobody waits for it any more\n", reply->req_id);
            // The thread gave up for good and nobody will ever claim the pipe the home node created for it:
            // close both ends there instead of leaking them in the Deputy's table.
            if (reply->error == 0) {
                struct mattx_sys_close_req close_req;

                close_req.orig_pid = reply->orig_pid;
                close_req.remote_fd = reply->fd0;
                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
                close_req.remote_fd = reply->fd1;
                mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            }
        }
        return;
    }

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
            guest_registry[i].rpc_fsync_res = reply->error;
            if (reply->error == 0) {
                guest_registry[i].rpc_read_buf = kmalloc(8, GFP_ATOMIC); // 2 ints
                if (guest_registry[i].rpc_read_buf) {
                    int *fds = (int *)guest_registry[i].rpc_read_buf;
                    fds[0] = reply->fd0; fds[1] = reply->fd1;
                }
            }
            guest_registry[i].rpc_done = true; if (guest_registry[i].rpc_wq) wake_up_interruptible(guest_registry[i].rpc_wq); break;
        }
    }
    spin_unlock(&guest_lock);
}






// ============================================================================
// THE DSM TRIPWIRE (VM2 PAGE FAULT HANDLER)
// ============================================================================

// VM2: is this offset inside the tables of its mapping (one entry per page of the segment)?
static inline bool mattx_dsm_page_ok(u32 shmid, unsigned long offset, unsigned long npages)
{
    if (likely(offset / PAGE_SIZE < npages))
        return true;
    pr_err_ratelimited("MattX:[DSM] SHMID %u: offset %lu is beyond the end of the mapping (%lu pages): access refused\n",
                       shmid, offset, npages);
    return false;
}

/*
 * THE MESI TRANSIENT STATES (VM2), issue #66
 *
 * Messages of one page overtake each other on this node: the replies wake a task that is scheduled again only
 * milliseconds later (3-5 ms on a busy VM), while the INVALIDATE and FLUSH kworkers run at once. Two windows
 * followed from that, and both are closed with a transient state in page_states[]:
 *
 * UPGRADING (SHARED, EXCLUSIVE requested, grant not yet processed here): VM1 turns the directory EXCLUSIVE when it
 * handles the WRITE_ACQUIRE, but this node flips its local state only after the faulting task has run again. A
 * native VM1 reader that polls the page sends its FLUSH inside that window: the FLUSH kworker found no EXCLUSIVE
 * page, answered -ENOENT, VM1 downgraded the directory to SHARED with an empty mask, and this node then wrote
 * into a page the directory no longer knew about. The FLUSH kworker waits for the grant instead (bounded).
 *
 * FETCHING (INVALID, page requested, reply not yet injected) and FETCHING_STALE (an INVALIDATE arrived meanwhile):
 * the INVALIDATE of a VM1 write overtook the reply of an older fetch, which was injected afterwards: VM2 kept a
 * stale copy that VM1 no longer knew about (dsmreadwritetest store / atomic: 5 and 9 microseconds between the zap
 * and the injection). The INVALIDATE kworker marks a FETCHING page stale, and the fault handler drops the reply
 * of a stale fetch: it takes the PTE out again and the access faults anew.
 *
 * The values only ever live in page_states[] of this node, and every other reader of that array compares against
 * MATTX_PAGE_EXCLUSIVE (the Funeral Flush) or falls back to INVALID (/proc/mattx/dsm), so they need no mattx.h
 * change. Move them into enum mattx_dsm_page_state when mattx.h is touched anyway.
 *
 * MESI_MODE=0 (lazy) never enters them. Set MESI_MODE identically on all nodes.
 */
#define MATTX_PAGE_UPGRADING        (MATTX_PAGE_EXCLUSIVE + 1)
#define MATTX_PAGE_FETCHING         (MATTX_PAGE_EXCLUSIVE + 2)
#define MATTX_PAGE_FETCHING_STALE   (MATTX_PAGE_EXCLUSIVE + 3)
#define MATTX_UPGRADE_WAIT_MS       1000    // a grant that has not arrived within a second is not coming

// Moves one page of the calling Surrogate from @from to @to. false: the page was not in @from
static bool mattx_dsm_vm2_page_cas(unsigned long fault_addr, unsigned long offset, u8 from, u8 to)
{
    unsigned long page_idx = offset / PAGE_SIZE;
    bool done = false;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                if (guest_registry[i].dsm_map[d].base_addr == (fault_addr - offset) && page_idx < guest_registry[i].dsm_map[d].npages) {
                    if (guest_registry[i].dsm_map[d].page_states[page_idx] == from) {
                        guest_registry[i].dsm_map[d].page_states[page_idx] = to;
                        done = true;
                    }
                    break;
                }
            }
            break;
        }
    }
    spin_unlock(&guest_lock);
    return done;
}

// A fetch that ends without an injection gives the page back to INVALID, stale or not
static void mattx_dsm_vm2_fetch_abort(unsigned long fault_addr, unsigned long offset)
{
    if (!mattx_dsm_vm2_page_cas(fault_addr, offset, MATTX_PAGE_FETCHING, MATTX_PAGE_INVALID))
        mattx_dsm_vm2_page_cas(fault_addr, offset, MATTX_PAGE_FETCHING_STALE, MATTX_PAGE_INVALID);
}

static vm_fault_t mattx_dsm_fault(struct vm_fault *vmf) {
    struct vm_area_struct *vma = vmf->vma;
    unsigned long fault_addr = vmf->address & PAGE_MASK; // Align to 4KB boundary
    int shmid = -1;
    unsigned long offset = 0;
    int home_node = -1;
    u32 orig_pid = 0;
    u32 ipc_ns = 0;
    bool found = false;
    unsigned long npages = 0;

    // 1. TRANSLATION: Find the mapping in the registry
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                unsigned long base = guest_registry[i].dsm_map[d].base_addr;
                unsigned long size = guest_registry[i].dsm_map[d].size;
                
                if (fault_addr >= base && fault_addr < base + size) {
                    shmid = guest_registry[i].dsm_map[d].shmid;
                    offset = fault_addr - base;
                    home_node = guest_registry[i].home_node;
                    orig_pid = guest_registry[i].orig_pid;
                    ipc_ns = guest_registry[i].ipc_ns;
                    npages = guest_registry[i].dsm_map[d].npages;
                    found = true;
                    break;
                }
            }
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (!found || home_node == -1 || !cluster_map[home_node]) {
        mattx_dbg("[DSM] SIGSEGV: Unmapped or disconnected DSM access at 0x%lx\n", fault_addr);
        return VM_FAULT_SIGSEGV;
    }


    // 2. CONCURRENCY: Allocate a sterile RPC slot
    // The tables of a mapping hold one entry per page of the segment: never index beyond them
    if (!mattx_dsm_page_ok(shmid, offset, npages))
        return VM_FAULT_SIGBUS;

    unsigned long page_idx = offset / PAGE_SIZE;
    int slot = -1;
    u64 req_id = 0;
    void *page_buf = kmalloc(4096, GFP_KERNEL);
    if (!page_buf) return VM_FAULT_OOM;

    spin_lock(&vfs_rpc_lock);
    for (int i = 0; i < MAX_VFS_RPC; i++) {
        if (!vfs_rpc_registry[i].in_use) {
            slot = i;
            vfs_rpc_registry[i].in_use = true;
            req_id = next_req_id++;
            vfs_rpc_registry[i].req_id = req_id;
            vfs_rpc_registry[i].done = false;
            vfs_rpc_registry[i].data_buf = page_buf;
            init_waitqueue_head(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);

    if (slot == -1) {
        kfree(page_buf);
        return VM_FAULT_SIGSEGV; 
    }

    // MESI_MODE=1: the page is FETCHING until the reply is injected; an INVALIDATE that overtakes the reply
    // marks it stale (MATTX_PAGE_FETCHING_STALE) and the reply is dropped below
    bool fetching = mattx_mesi_atomic() &&
                    mattx_dsm_vm2_page_cas(fault_addr, offset, MATTX_PAGE_INVALID, MATTX_PAGE_FETCHING);

    // 3. THE REQUEST: Ask VM1 for the page
    struct mattx_dsm_page_fault_req req = {
        .req_id = req_id,
        .orig_pid = orig_pid,
        .shmid = shmid,
        .offset = offset,
        .ipc_ns = ipc_ns
    };
    
    mattx_dbg("[DSM] Page Fault at 0x%lx (SHMID: %d, Offset: %lu). Fetching from Node %d...\n", fault_addr, shmid, offset, home_node);
    mattx_comm_send(cluster_map[home_node], MATTX_MSG_DSM_PAGE_FAULT_REQ, &req, sizeof(req));

    // 4. THE FREEZE: Sleep until the page arrives!
    wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);

    int err = vfs_rpc_registry[slot].error;

    spin_lock(&vfs_rpc_lock);
    vfs_rpc_registry[slot].in_use = false;
    spin_unlock(&vfs_rpc_lock);

    if (err != 0) {
        if (fetching) mattx_dsm_vm2_fetch_abort(fault_addr, offset);
        kfree(page_buf);
        return VM_FAULT_SIGSEGV;
    }


    // 5. THE INJECTION: Wire the PFN into the Surrogate's brain!
    // disabled since defined before: unsigned long page_idx = offset / PAGE_SIZE;
    void *kaddr = NULL;
    void *newpage = NULL;   // allocated outside the spinlock: __get_free_page(GFP_KERNEL) may sleep
    struct mattx_dsm_mapping held;  // a reference on the tables: a concurrent shmdt must not free the page under us

    memset(&held, 0, sizeof(held));

    for (;;) {
        bool need_page = false;

        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                    if (guest_registry[i].dsm_map[d].base_addr == (fault_addr - offset) && page_idx < guest_registry[i].dsm_map[d].npages) {
                        // Allocate the physical page if we haven't yet!
                        if (!guest_registry[i].dsm_map[d].pages[page_idx] && newpage) {
                            guest_registry[i].dsm_map[d].pages[page_idx] = newpage;
                            newpage = NULL;
                        }
                        kaddr = guest_registry[i].dsm_map[d].pages[page_idx];
                        need_page = !kaddr;
                        if (kaddr) {
                            // Held until the page is in the page tables: the pages are only freed with the last reference
                            held = guest_registry[i].dsm_map[d];
                            mattx_dsm_map_get(&held);
                        }
                        break;
                    }
                }
                break;
            }
        }
        spin_unlock(&guest_lock);

        if (!need_page)
            break;
        newpage = (void *)__get_free_page(GFP_KERNEL | __GFP_ZERO);
        if (!newpage)
            break;          // kaddr stays NULL: VM_FAULT_OOM below
    }
    if (newpage)
        free_page((unsigned long)newpage);  // somebody else filled the slot meanwhile

    if (!kaddr) {
        if (fetching) mattx_dsm_vm2_fetch_abort(fault_addr, offset);
        kfree(page_buf);
        return VM_FAULT_OOM;
    }

    // Copy the payload into our persistent physical page
    memcpy(kaddr, page_buf, 4096);


    // Surgically insert the Page Frame Number (PFN) into the application's page tables!
    unsigned long pfn = __pa(kaddr) >> PAGE_SHIFT;
    vm_fault_t ret;
    bool stale = false;     // an INVALIDATE overtook the reply of this fetch (MESI_MODE=1)

    if (config_dsm_mode == 2 && real_vmf_insert_pfn_prot) {
        // --- MODE 2: THE READ-ONLY TRAPDOOR ---
        // We use vm_get_page_prot(VM_READ) to generate a strict Read-Only protection mask.
        // Even if the VMA is RW, the CPU will throw a Write-Protect fault if the app tries to write!
        pgprot_t ro_prot = vm_get_page_prot(VM_READ);
        ret = real_vmf_insert_pfn_prot(vma, fault_addr, pfn, ro_prot);
        
        if (ret == VM_FAULT_NOPAGE) {
            spin_lock(&guest_lock);
            for (int i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                        if (guest_registry[i].dsm_map[d].base_addr == (fault_addr - offset) && page_idx < guest_registry[i].dsm_map[d].npages) {
                            u8 *pst = &guest_registry[i].dsm_map[d].page_states[page_idx];

                            if (fetching && *pst == MATTX_PAGE_FETCHING_STALE) {
                                // the INVALIDATE of a newer write overtook this reply: the copy just injected is older
                                *pst = MATTX_PAGE_INVALID;
                                stale = true;
                            } else {
                                *pst = MATTX_PAGE_SHARED;
                                mattx_dbg("[MESI_VM2] Injected Read-Only Trapdoor at 0x%lx. Local State: SHARED\n", fault_addr);
                            }
                            break;
                        }
                    }
                    break;
                }
            }
            spin_unlock(&guest_lock);

            if (stale) {
                // take the stale copy out again: nobody tracks it any more
                if (real_zap_vma_ptes)
                    real_zap_vma_ptes(vma, fault_addr, PAGE_SIZE);
                mattx_dbg("[MESI_VM2] INVALIDATE overtook the fetch of 0x%lx: stale copy dropped, fetching again\n", fault_addr);
            }
        }
    } else {
        // Mode 1 or Mode 3: Standard RW injection
        ret = vmf_insert_pfn(vma, fault_addr, pfn);
        // (MESI_MODE=1 without the trapdoor resolver: the page never becomes SHARED, so give it back)
        if (fetching) mattx_dsm_vm2_fetch_abort(fault_addr, offset);
    }



    // 6. THE LEASH: If we're in DSM_MODE3, set the Trap Flag so we can catch the next instruction!
    // ###################################################################################
    if (config_dsm_mode == 3) {
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                guest_registry[i].dsm_step_pending = true;
                // Check the kernel's fault flags to see if it was a WRITE!
                guest_registry[i].dsm_step_is_write = (vmf->flags & FAULT_FLAG_WRITE) ? true : false;
                guest_registry[i].dsm_step_addr = fault_addr;
                guest_registry[i].dsm_step_shmid = shmid;
                break;
            }
        }
        spin_unlock(&guest_lock);

        // THE LEASH: Set the Trap Flag!
        struct pt_regs *regs = task_pt_regs(current);
        if (regs) regs->flags |= X86_EFLAGS_TF;
        
        mattx_dbg("[DSM_MODE3] Page injected at 0x%lx. Trap Flag SET. Awaiting #DB.\n", fault_addr);
    }

    // ###################################################################################


    kfree(page_buf);

    if (ret != VM_FAULT_NOPAGE) {
        if (fetching) mattx_dsm_vm2_fetch_abort(fault_addr, offset);
        mattx_dsm_map_put(&held);
        return ret;
    }

    if (stale) {
        mattx_dsm_map_put(&held);
        return VM_FAULT_NOPAGE;     // no PTE left: the access faults again and fetches the page anew
    }


    // Mark the page as present so the Sweeper knows to clean it!
    if (page_idx < npages) {
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                    if (guest_registry[i].dsm_map[d].base_addr == (fault_addr - offset) && page_idx < guest_registry[i].dsm_map[d].npages) {
                        set_bit(page_idx, guest_registry[i].dsm_map[d].present_pages);
                        break;
                    }
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }

    mattx_dsm_map_put(&held);   // the page is wired in: a shmdt may free the tables now (it unmaps the VMA first)
    mattx_dbg("[DSM] Illusion Complete! Page successfully injected at 0x%lx!\n", fault_addr);
    return VM_FAULT_NOPAGE;
}



// ============================================================================
// THE MESI WRITE-PROTECT TRAPDOOR (VM2)
// ============================================================================
static vm_fault_t mattx_dsm_pfn_mkwrite(struct vm_fault *vmf) {
    unsigned long fault_addr = vmf->address & PAGE_MASK;
    int shmid = -1;
    unsigned long offset = 0;
    int home_node = -1;
    u32 orig_pid = 0;
    u32 ipc_ns = 0;
    bool found = false;
    unsigned long npages = 0;

    // 1. TRANSLATION: Find the mapping in the registry
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                unsigned long base = guest_registry[i].dsm_map[d].base_addr;
                unsigned long size = guest_registry[i].dsm_map[d].size;
                
                if (fault_addr >= base && fault_addr < base + size) {
                    shmid = guest_registry[i].dsm_map[d].shmid;
                    offset = fault_addr - base;
                    home_node = guest_registry[i].home_node;
                    orig_pid = guest_registry[i].orig_pid;
                    ipc_ns = guest_registry[i].ipc_ns;
                    npages = guest_registry[i].dsm_map[d].npages;
                    found = true;
                    break;
                }
            }
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (!found || home_node == -1 || !cluster_map[home_node]) {
        return VM_FAULT_SIGBUS;
    }

    if (!mattx_dsm_page_ok(shmid, offset, npages))
        return VM_FAULT_SIGBUS;

    if (config_dsm_mode == 2) {
        mattx_dbg("[MESI_VM2] Write-Protect Fault at 0x%lx. Requesting EXCLUSIVE lock...\n", fault_addr);
        
        // 2. CONCURRENCY: Allocate a sterile RPC slot
        int slot = -1; u64 req_id = 0;
        spin_lock(&vfs_rpc_lock);
        for (int j = 0; j < MAX_VFS_RPC; j++) {
            if (!vfs_rpc_registry[j].in_use) {
                slot = j; vfs_rpc_registry[j].in_use = true;
                req_id = next_req_id++; vfs_rpc_registry[j].req_id = req_id;
                vfs_rpc_registry[j].done = false; init_waitqueue_head(&vfs_rpc_registry[j].wq);
                break;
            }
        }
        spin_unlock(&vfs_rpc_lock);
        
        if (slot == -1) return VM_FAULT_SIGBUS;

        // MESI_MODE=1: the page is UPGRADING until the grant has been processed here (MATTX_PAGE_UPGRADING)
        bool upgrading = mattx_mesi_atomic() &&
                         mattx_dsm_vm2_page_cas(fault_addr, offset, MATTX_PAGE_SHARED, MATTX_PAGE_UPGRADING);
        if (upgrading)
            mattx_dbg("[MESI_VM2] Page at 0x%lx is UPGRADING (EXCLUSIVE grant requested)\n", fault_addr);

        // 3. THE REQUEST: Ask VM1 for the EXCLUSIVE lock!
        struct mattx_dsm_write_acquire_req acq_req = { 
            .req_id = req_id, .orig_pid = orig_pid, .shmid = shmid, .offset = offset, .ipc_ns = ipc_ns
        };
        mattx_comm_send(cluster_map[home_node], MATTX_MSG_DSM_WRITE_ACQUIRE_REQ, &acq_req, sizeof(acq_req));
        
        // 4. THE FREEZE: Sleep until VM1 invalidates the other nodes!
        int wait_ret = wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);
        
        int err = vfs_rpc_registry[slot].error;
        spin_lock(&vfs_rpc_lock); vfs_rpc_registry[slot].in_use = false; spin_unlock(&vfs_rpc_lock);

        // If we were interrupted by a signal (like migration SIGSTOP/SIGKILL), abort!
        if (wait_ret == -ERESTARTSYS) {
            if (upgrading) mattx_dsm_vm2_page_cas(fault_addr, offset, MATTX_PAGE_UPGRADING, MATTX_PAGE_SHARED);
            mattx_dbg("[MESI_VM2] Write-Acquire interrupted by signal! Aborting upgrade.\n");
            return VM_FAULT_RETRY; // Tell the kernel to retry the fault later!
        }

        if (err != 0) {
            if (upgrading) mattx_dsm_vm2_page_cas(fault_addr, offset, MATTX_PAGE_UPGRADING, MATTX_PAGE_SHARED);
            return VM_FAULT_SIGBUS;
        }

        // 5. THE UPGRADE: Mark local state as EXCLUSIVE
        unsigned long page_idx = offset / PAGE_SIZE;
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                    if (guest_registry[i].dsm_map[d].base_addr == (fault_addr - offset) && page_idx < guest_registry[i].dsm_map[d].npages) {
                        guest_registry[i].dsm_map[d].page_states[page_idx] = MATTX_PAGE_EXCLUSIVE;
                        break;
                    }
                }
                break;
            }
        }
        spin_unlock(&guest_lock);

        mattx_dbg("[MESI_VM2] Lock acquired! Kernel will now upgrade page at 0x%lx to EXCLUSIVE (RW).\n", fault_addr);
    }

    // Return 0 (Success) to tell the Linux kernel: "I handled the lock, you may now make the PTE writable!"
    return 0; 
}



const struct vm_operations_struct mattx_dsm_vm_ops = {
    .fault = mattx_dsm_fault,
    .pfn_mkwrite = mattx_dsm_pfn_mkwrite, // <-- THE WRITE TRAPDOOR!
};
EXPORT_SYMBOL(mattx_dsm_vm_ops);





// ============================================================================
// DSM CONTROL PLANE (VM1 NATIVE EXECUTION)
// ============================================================================

// --- THE SysV CALLS (0130 - 0133): what their kworkers share ---
/*
 * The kworker becomes the Deputy for one SysV call: its IPC namespace and its credentials. The call itself is the real
 * system call, so whatever hangs on it (the garbage collector of IPC_RMID) still sees it.
 */
struct mattx_shm_as {
    struct task_struct *deputy;
    struct nsproxy *old_ns;
    const struct cred *cred;
    const struct cred *old_cred;
};

static int mattx_shm_as_begin(struct mattx_shm_as *as, u32 orig_pid)
{
    as->deputy = mattx_deputy_get(orig_pid);
    if (!as->deputy)
        return -ESRCH;
    if (READ_ONCE(as->deputy->flags) & PF_EXITING) {
        put_task_struct(as->deputy);
        return -ESRCH;
    }
    as->old_ns = current->nsproxy;
    current->nsproxy = as->deputy->nsproxy;
    as->cred = get_task_cred(as->deputy);
    as->old_cred = override_creds(as->cred);
    return 0;
}

static void mattx_shm_as_end(struct mattx_shm_as *as)
{
    revert_creds(as->old_cred);
    put_cred(as->cred);
    current->nsproxy = as->old_ns;
    put_task_struct(as->deputy);
}

// --- SHMGET (0130) ---
struct mattx_shmget_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_shmget_req req; };

static void mattx_shmget_kworker(struct work_struct *work)
{
    struct mattx_shmget_kworker_ctx *ctx = container_of(work, struct mattx_shmget_kworker_ctx, work);
    struct mattx_sys_shmget_req *req = &ctx->req;
    struct mattx_sys_shmget_reply reply = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    struct mattx_shm_as as;
    struct pt_regs regs;
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    reply.error = begin;
    if (!begin) {
        reply.error = real_sys_shmget ? mattx_shm_as_begin(&as, req->orig_pid) : -ENOSYS;
        if (!reply.error) {
            memset(&regs, 0, sizeof(regs));
            regs.di = req->key;
            regs.si = req->size;
            regs.dx = req->shmflg;
            reply.error = real_sys_shmget(&regs);
            mattx_shm_as_end(&as);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // done: the real result goes back
    }
    mattx_dbg("[WORMHOLE] shmget(0x%x, %llu, 0%o) for PID %u: %d\n", req->key, req->size, req->shmflg, req->orig_pid,
              reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_SHMGET_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_shmget_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmget_req *req = payload;
    struct mattx_shmget_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_shmget_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_SHMGET_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_shmget_kworker);
    ctx->req = *req;
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_shmget_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmget_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0);
}

// --- SHMCTL (0131) ---
struct mattx_shmctl_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_shmctl_req req; };

/*
 * The real shmctl(), as the Deputy. Its buffer is a page mapped into the Deputy for the length of the call: nothing of the
 * Deputy's own memory is written.
 */
static int mattx_deputy_shmctl(const struct mattx_sys_shmctl_req *req, char *out)
{
    struct mattx_shm_as as;
    struct mm_struct *mm;
    struct pt_regs regs;
    unsigned long buf;
    int ret;

    if (!real_sys_shmctl)
        return -ENOSYS;
    if (req->cmd == IPC_SET && req->data_len != sizeof(struct shmid64_ds))
        return -EFAULT;
    ret = mattx_shm_as_begin(&as, req->orig_pid);
    if (ret)
        return ret;
    mm = get_task_mm(as.deputy);
    if (!mm) {
        ret = -ESRCH;
        goto out;
    }
    kthread_use_mm(mm);
    buf = vm_mmap(NULL, 0, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, 0);
    if (IS_ERR_VALUE(buf)) {
        ret = (int)buf;
    } else {
        if (req->cmd == IPC_SET && copy_to_user((void __user *)buf, req->data, sizeof(struct shmid64_ds))) {
            ret = -EFAULT;
        } else {
            memset(&regs, 0, sizeof(regs));
            regs.di = req->shmid;
            regs.si = req->cmd;
            regs.dx = buf;
            ret = real_sys_shmctl(&regs);
        }
        if (ret >= 0 && copy_from_user(out, (void __user *)buf, MATTX_SHMCTL_DATA)) {
            mattx_dbg("[KWORKER] Warning: Failed to read shmid_ds from scratchpad!\n");
            ret = -EFAULT;
        }
        vm_munmap(buf, PAGE_SIZE);
    }
    kthread_unuse_mm(mm);
    mmput(mm);
out:
    mattx_shm_as_end(&as);
    return ret;
}

static void mattx_shmctl_kworker(struct work_struct *work)
{
    struct mattx_shmctl_kworker_ctx *ctx = container_of(work, struct mattx_shmctl_kworker_ctx, work);
    struct mattx_sys_shmctl_req *req = &ctx->req;
    struct mattx_sys_shmctl_reply reply = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    reply.error = begin;
    if (!begin) {
        reply.error = mattx_deputy_shmctl(req, reply.data);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // done: the real result goes back
    }
    mattx_dbg("[WORMHOLE] shmctl(%d, %d) for PID %u: %d\n", req->shmid, req->cmd, req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_SHMCTL_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_shmctl_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmctl_req *req = payload;
    struct mattx_shmctl_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_shmctl_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_SHMCTL_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_shmctl_kworker);
    ctx->req = *req;
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_shmctl_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmctl_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                          reply->error >= 0 ? reply->data : NULL, reply->error >= 0 ? MATTX_SHMCTL_DATA : 0);
}

// --- SHMDT (0132) ---
struct mattx_shmdt_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_shmdt_req req; };

static int mattx_deputy_shmdt(u32 orig_pid, unsigned long addr)
{
    struct mattx_shm_as as;
    struct mm_struct *mm;
    struct pt_regs regs;
    int ret;

    if (!real_sys_shmdt)
        return -ENOSYS;
    ret = mattx_shm_as_begin(&as, orig_pid);
    if (ret)
        return ret;
    mm = get_task_mm(as.deputy);
    if (!mm) {
        ret = -ESRCH;
    } else {
        // 0091: an attach from before the migration carries the write-notify ops; shmdt() does not find it like that
        mattx_shm_disarm_attach(mm, addr, orig_pid);
        kthread_use_mm(mm);
        memset(&regs, 0, sizeof(regs));
        regs.di = addr;
        ret = real_sys_shmdt(&regs);
        kthread_unuse_mm(mm);
        mmput(mm);
    }
    mattx_shm_as_end(&as);
    return ret;
}

static void mattx_shmdt_kworker(struct work_struct *work)
{
    struct mattx_shmdt_kworker_ctx *ctx = container_of(work, struct mattx_shmdt_kworker_ctx, work);
    struct mattx_sys_shmdt_req *req = &ctx->req;
    struct mattx_sys_shmdt_reply reply = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    reply.error = begin;
    if (!begin) {
        reply.error = mattx_deputy_shmdt(req->orig_pid, req->shmaddr);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // done: the real result goes back
    }
    mattx_dbg("[WORMHOLE] shmdt(0x%llx) for PID %u: %d\n", req->shmaddr, req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_SHMDT_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_shmdt_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmdt_req *req = payload;
    struct mattx_shmdt_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_shmdt_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_SHMDT_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_shmdt_kworker);
    ctx->req = *req;
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_sys_shmdt_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmdt_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0);
}

// --- SHMAT (0133, VM1) ---
struct mattx_shmat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_shmat_req req; };

static int mattx_deputy_shmat(const struct mattx_sys_shmat_req *req, struct mattx_sys_shmat_reply *reply)
{
    struct mattx_shm_as as;
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    struct pt_regs regs;
    long addr;
    int ret;

    if (!real_sys_shmat)
        return -ENOSYS;
    ret = mattx_shm_as_begin(&as, req->orig_pid);
    if (ret)
        return ret;
    mm = get_task_mm(as.deputy);
    if (!mm) {
        ret = -ESRCH;
        goto out;
    }
    kthread_use_mm(mm);
    memset(&regs, 0, sizeof(regs));
    regs.di = req->shmid;
    regs.si = req->shmaddr;
    regs.dx = req->shmflg;
    addr = real_sys_shmat(&regs);
    if (IS_ERR_VALUE((unsigned long)addr)) {
        ret = (int)addr;
    } else {
        // Intelligence Gathering: Find the size of the newly attached segment!
        reply->addr = addr;
        mmap_read_lock(mm);
        vma = find_vma(mm, addr);
        if (vma && vma->vm_start == addr) {
            reply->size = vma->vm_end - vma->vm_start;
            mattx_dbg("[KWORKER] Native shmat successful on VM1. Addr: 0x%lx, Size: %llu\n", addr, reply->size);
        }
        mmap_read_unlock(mm);
    }
    kthread_unuse_mm(mm);
    mmput(mm);
out:
    mattx_shm_as_end(&as);
    return ret;
}

static void mattx_shmat_kworker(struct work_struct *work)
{
    struct mattx_shmat_kworker_ctx *ctx = container_of(work, struct mattx_shmat_kworker_ctx, work);
    struct mattx_sys_shmat_req *req = &ctx->req;
    struct mattx_sys_shmat_reply reply = { .orig_pid = req->orig_pid, .req_id = req->req_id };
    int begin = mattx_path_work_begin(ctx->target_node, req->orig_pid, req->req_id);

    reply.error = begin;
    if (!begin) {
        reply.error = mattx_deputy_shmat(req, &reply);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // done: the real result goes back
    }
    mattx_dbg("[WORMHOLE] shmat(%d, 0x%llx) for PID %u: %d\n", req->shmid, req->shmaddr, req->orig_pid, reply.error);
    if (begin != 1)
        mattx_path_reply(ctx->target_node, MATTX_MSG_SYS_SHMAT_REPLY, &reply, sizeof(reply));
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_shmat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmat_req *req = payload;
    struct mattx_shmat_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        struct mattx_sys_shmat_reply bad = { .orig_pid = req->orig_pid, .req_id = req->req_id, .error = -ENOMEM };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_SHMAT_REPLY, &bad, sizeof(bad));
        return;
    }
    INIT_WORK(&ctx->work, mattx_shmat_kworker);
    ctx->req = *req;
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// --- VM2 REPLY HANDLER ---
static void handle_sys_shmat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_shmat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error,
                               reply->error ? NULL : &reply->addr, reply->error ? 0 : 2 * sizeof(u64)) && !reply->error) {
        // nobody waits for this attach any more: undo it, or the segment stays attached to the Deputy
        struct mattx_sys_shmdt_req dt = { .orig_pid = reply->orig_pid, .shmaddr = reply->addr };

        mattx_path_reply(hdr->sender_id, MATTX_MSG_SYS_SHMDT_REQ, &dt, sizeof(dt));
    }
}



// --- DSM PAGE FAULT KWORKER (VM1) ---
struct mattx_dsm_fault_kworker_ctx { struct work_struct work; struct mattx_dsm_page_fault_req req; int target_node; unsigned long queued_at; };

static void mattx_dsm_fault_kworker(struct work_struct *work) {
    struct mattx_dsm_fault_kworker_ctx *ctx = container_of(work, struct mattx_dsm_fault_kworker_ctx, work);
    struct mattx_dsm_page_fault_reply *reply;
    struct task_struct *deputy = NULL;
    int ret = -EFAULT;
    unsigned long target_addr = 0;
    unsigned long seg_npages = 0;       // size of the segment in pages: the directory of the segment is sized by it
    struct file *seg_file = NULL;       // the SYSV file of the segment (referenced): pinned for the Data Bombs

    reply = kzalloc(sizeof(*reply), GFP_KERNEL);
    if (!reply) { kfree(ctx); return; }

    reply->req_id = ctx->req.req_id;

    // MESI_MODE=1: the whole fetch is one transaction of this page, from the first look at the directory to the reply
    struct mutex *txn = mattx_dsm_txn_begin(ctx->req.shmid, ctx->req.offset / PAGE_SIZE, "Fetch");

    // STEP A (debug only): a fetch that sat in the queue or behind another transaction. Silent below 20 ms
    if (mattx_mesi_atomic()) {
        unsigned int stall_ms = jiffies_to_msecs(jiffies - ctx->queued_at);

        if (stall_ms >= 20)
            mattx_dbg("[MESI_VM1] Atomic: fetch of Page %lu of SHMID %u from Node %d started %u ms after its request arrived\n",
                      ctx->req.offset / PAGE_SIZE, ctx->req.shmid, ctx->target_node, stall_ms);
    }

    rcu_read_lock();
    deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID);
    if (deputy) get_task_struct(deputy);
    rcu_read_unlock();

    if (deputy && deputy->mm) {
        // 1. THE HUNT: Grab the lock just long enough to find the address!
        mmap_read_lock(deputy->mm);
        struct vm_area_struct *vma;
        VMA_ITERATOR(vmi, deputy->mm, 0);
        for_each_vma(vmi, vma) {
            if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                    if (vma->vm_file->f_inode->i_ino == ctx->req.shmid) {
                        seg_npages = DIV_ROUND_UP(i_size_read(vma->vm_file->f_inode), PAGE_SIZE);
                        if (config_dsm_mode == 2)
                            seg_file = get_file(vma->vm_file);      // for the pin below
                        if (vma->vm_start + ctx->req.offset < vma->vm_end) {
                            target_addr = vma->vm_start + ctx->req.offset;
                        }
                        break;
                    }
                }
            }
        }
        mmap_read_unlock(deputy->mm); // DROP THE LOCK IMMEDIATELY!

        // THE PIN: the Data Bombs of the Funeral Flush must not depend on the mapping of the Deputy (see above)
        if (seg_file)
            mattx_dsm_pin_file(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.orig_pid, seg_file);

        // 2. THE MESI SYNC & PUMP (Completely Lock-Free!)
        if (target_addr != 0) {
            unsigned long page_idx = ctx->req.offset / PAGE_SIZE;

            // --- MESI FLUSH PIPELINE (MODE 2) ---
            if (config_dsm_mode == 2) {
                u32 owner_pid = 0;
                int owner_node = -1;
                struct mattx_dsm_master_dir *dir;

                spin_lock(&mattx_dsm_lock);
                dir = mattx_dsm_dir_lookup(ctx->req.ipc_ns, ctx->req.shmid, page_idx);
                if (dir && dir->page_state[page_idx] == MATTX_PAGE_EXCLUSIVE)
                    owner_pid = dir->page_owner_pid[page_idx];
                spin_unlock(&mattx_dsm_lock);
                
                if (owner_pid != 0 && owner_pid != ctx->req.orig_pid) {
                    spin_lock(&export_lock);
                    for (int e = 0; e < export_count; e++) {
                        if (export_registry[e].orig_pid == owner_pid) {
                            owner_node = export_registry[e].target_node;
                            break;
                        }
                    }
                    spin_unlock(&export_lock);
                }

                // If someone else owns it exclusively, we must FLUSH them first!
                if (owner_pid != 0 && owner_pid != ctx->req.orig_pid && owner_node != -1 && cluster_map[owner_node]) {
                    mattx_dbg("[MESI_VM1] Page %lu is EXCLUSIVE to PID %u (Node %d). Pausing fault to request FLUSH...\n", page_idx, owner_pid, owner_node);
                    
                    int slot = -1; u64 req_id = 0;
                    void *flush_buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
                    
                    if (flush_buf) {
                        spin_lock(&vfs_rpc_lock);
                        for (int j = 0; j < MAX_VFS_RPC; j++) {
                            if (!vfs_rpc_registry[j].in_use) {
                                slot = j; vfs_rpc_registry[j].in_use = true;
                                req_id = next_req_id++; vfs_rpc_registry[j].req_id = req_id;
                                vfs_rpc_registry[j].done = false; vfs_rpc_registry[j].data_buf = flush_buf;
                                init_waitqueue_head(&vfs_rpc_registry[j].wq);
                                break;
                            }
                        }
                        spin_unlock(&vfs_rpc_lock);

                        if (slot != -1) {
                            struct mattx_dsm_flush_req flush_req = {
                                .req_id = req_id, .orig_pid = owner_pid, .shmid = ctx->req.shmid, .offset = ctx->req.offset
                            };
                            
                            mattx_comm_send(cluster_map[owner_node], MATTX_MSG_DSM_FLUSH_REQ, &flush_req, sizeof(flush_req));
                            int flush_err = mattx_flush_wait(slot, ctx->req.shmid, ctx->req.offset);

                            if (flush_err == 0) {
                                // Write directly to physical RAM bypassing the frozen process's page tables!
                                mmap_read_lock(deputy->mm);
                                VMA_ITERATOR(vmi2, deputy->mm, 0);
                                struct vm_area_struct *vma2;
                                for_each_vma(vmi2, vma2) {
                                    if (vma2->vm_file && vma2->vm_file->f_path.dentry->d_name.name && strncmp(vma2->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                                        if (vma2->vm_file->f_inode->i_ino == ctx->req.shmid) {
                                            struct page *page = read_mapping_page(vma2->vm_file->f_mapping, ctx->req.offset / PAGE_SIZE, NULL);
                                            if (!IS_ERR(page)) {
                                                void *kaddr = kmap_local_page(page);
                                                memcpy(kaddr, flush_buf, PAGE_SIZE);
                                                kunmap_local(kaddr);
                                                set_page_dirty(page); 
                                                put_page(page);
                                            }
                                            break;
                                        }
                                    }
                                }
                                mmap_read_unlock(deputy->mm);
                                mattx_dbg("[MESI_VM1] Successfully flushed dirty data from PID %u to physical RAM.\n", owner_pid);
                            } else {
                                mattx_dbg("[MESI_VM1] Flush failed (PID %u detached). Assuming RAM was updated via Funeral Flush.\n", owner_pid);
                            }

                            // Update Directory: Downgrade to SHARED
                            spin_lock(&mattx_dsm_lock);
                            dir = mattx_dsm_dir_lookup(ctx->req.ipc_ns, ctx->req.shmid, page_idx);
                            if (dir) {
                                dir->page_state[page_idx] = MATTX_PAGE_SHARED;
                                dir->page_owner_pid[page_idx] = 0;
                                mattx_dsm_mask_clear(dir, page_idx);
                            }
                            spin_unlock(&mattx_dsm_lock);
                        }
                        kfree(flush_buf);
                    }
                }
            }
            // ---------------------------------------

            mattx_dbg("[DSM_PUMP] Found SYSV segment! Sucking 4096 bytes from physical addr 0x%lx...\n", target_addr); 
            
            // --- ATOMIC MESI (MESI_MODE=1): directory first, then shootdown, then copy (issue #66) ---
            // The requester becomes a sharer BEFORE the data leaves, so a native writer that faults from now
            // on already finds it in the mask. The native PTEs are gone before the copy, so nobody writes
            // through them while the page is copied, and the copy does not create one again.
            bool mesi_atomic = mattx_mesi_atomic();
            bool atomic_nomask = false;
            struct mattx_dsm_fence fence = { NULL, NULL };  // folio fence: directory change + shootdown + copy

            if (mesi_atomic)
                mattx_dsm_vm1_fence_begin(&fence, ctx->req.ipc_ns, ctx->req.shmid, ctx->req.offset);

            if (mesi_atomic) {
                struct mattx_dsm_master_dir *adir;
                u64 *amask = NULL;

                if (mattx_dsm_dir_register(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.orig_pid, seg_npages, seg_file) != 0)
                    mattx_dbg("[MESI_VM1] Could not register SHMID %u in the Global Directory\n", ctx->req.shmid);

                spin_lock(&mattx_dsm_lock);
                adir = mattx_dsm_dir_lookup(ctx->req.ipc_ns, ctx->req.shmid, page_idx);
                if (adir) {
                    amask = mattx_dsm_mask_get(adir, page_idx);
                    if (amask) {
                        u8 old_state = adir->page_state[page_idx];

                        // INVALID and the VM1-owned EXCLUSIVE (owner 0) both become SHARED: from now on VM1 is
                        // a sharer like the others (the old EXCLUSIVE(0) + sharer bit hybrid is what let the
                        // Sweeper and the native fault intercept ignore the page)
                        if (old_state == MATTX_PAGE_INVALID ||
                            (old_state == MATTX_PAGE_EXCLUSIVE && adir->page_owner_pid[page_idx] == 0)) {
                            adir->page_state[page_idx] = MATTX_PAGE_SHARED;
                            adir->page_owner_pid[page_idx] = 0;
                        }
                        amask[ctx->target_node / 64] |= (1ULL << (ctx->target_node % 64));
                        mattx_dbg("[MESI_VM1] Atomic: Page %lu of SHMID %u state %u -> %u, Node %d is a sharer now\n",
                                  page_idx, ctx->req.shmid, old_state, adir->page_state[page_idx], ctx->target_node);
                    }
                }
                spin_unlock(&mattx_dsm_lock);

                if (adir && !amask) {
                    // A sharer that cannot be recorded would never be invalidated: it must not get the page
                    atomic_nomask = true;
                    ret = -ENOMEM;
                } else {
                    mattx_dsm_vm1_shootdown(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.offset, "fetch");
                }
            }

            int bytes = -ENOMEM;    // stays so only when the atomic directory could not record the sharer
            if (!atomic_nomask) {
                bytes = -ENOENT;
                if (mesi_atomic)
                    bytes = mattx_dsm_vm1_copy_page(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.offset, reply->data);
            }
            // The fence ends here: the pump below faults the page itself and would lock the folio again
            mattx_dsm_vm1_fence_end(&fence);
            if (!atomic_nomask) {
                if (bytes != 4096) {
                    // THE PUMP: Safely extract the data because we dropped the mmap_read_lock!
                    bytes = access_process_vm(deputy, target_addr, reply->data, 4096, FOLL_FORCE);
                    // the pump faults the page into the Deputy's mm writable again: take it out once more
                    if (mesi_atomic && bytes == 4096)
                        mattx_dsm_vm1_shootdown(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.offset, "fetch/pump");
                }
            }
            if (bytes == 4096) {
                ret = 0;
                mattx_dbg("[DSM_PUMP] Successfully extracted 4KB page. Sending to Node %d...\n", ctx->target_node); 

                // --- MODE 2 MASTER DIRECTORY UPDATE (MESI_MODE=1 did it above, before the copy) ---
                if (config_dsm_mode == 2 && !mesi_atomic) {
                    struct mattx_dsm_master_dir *dir;
                    u64 *mask = NULL;

                    // The directory of a segment is sized by the segment: registered once, outside the spinlock
                    if (mattx_dsm_dir_register(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.orig_pid, seg_npages, seg_file) != 0)
                        mattx_dbg("[MESI_VM1] Could not register SHMID %u in the Global Directory\n", ctx->req.shmid);

                    spin_lock(&mattx_dsm_lock);
                    dir = mattx_dsm_dir_lookup(ctx->req.ipc_ns, ctx->req.shmid, page_idx);
                    if (dir) {
                        mask = mattx_dsm_mask_get(dir, page_idx);
                        if (mask) {
                            if (dir->page_state[page_idx] == MATTX_PAGE_INVALID)
                                dir->page_state[page_idx] = MATTX_PAGE_SHARED;
                            mask[ctx->target_node / 64] |= (1ULL << (ctx->target_node % 64));

                            mattx_dbg("[MESI_VM1] Page %lu of SHMID %u is now SHARED with Node %d\n", page_idx, ctx->req.shmid, ctx->target_node);
                        }
                    }
                    spin_unlock(&mattx_dsm_lock);

                    // A sharer that cannot be recorded would never be invalidated: fail the fault instead of
                    // handing out a page the directory does not know about
                    if (dir && !mask)
                        ret = -ENOMEM;
                }
            } else {
                mattx_dbg("[DSM_PUMP] ERROR: Failed to extract page! (Read %d bytes)\n", bytes); 
            }
        }
        put_task_struct(deputy);
    }
    if (seg_file)
        fput(seg_file);

    reply->error = ret;
    mattx_dsm_chaos_delay(dsm_chaos_fetch_ms);
    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_DSM_PAGE_FAULT_REPLY, reply, sizeof(*reply));
    }
    mattx_dsm_txn_end(txn);
    kfree(reply);
    kfree(ctx);
}


static void handle_dsm_page_fault_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_page_fault_req *req = payload;

    mattx_dbg("[DSM_PUMP] Received PAGE_FAULT_REQ from Node %u for SHMID %u at Offset %lu\n", 
              hdr->sender_id, req->shmid, req->offset);

    struct mattx_dsm_fault_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) {
        INIT_WORK(&ctx->work, mattx_dsm_fault_kworker);
        ctx->queued_at = jiffies;
        memcpy(&ctx->req, req, sizeof(*req));
        ctx->target_node = hdr->sender_id;
        schedule_work(&ctx->work);
    }
}


// --- DSM PAGE FAULT REPLY HANDLER (VM2) ---
static void handle_dsm_page_fault_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_page_fault_reply *reply = payload;
    
    spin_lock(&vfs_rpc_lock);
    for (int i = 0; i < MAX_VFS_RPC; i++) {
        if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
            vfs_rpc_registry[i].error = reply->error;
            
            // Copy the 4KB payload into the waiting buffer!
            if (reply->error == 0 && vfs_rpc_registry[i].data_buf) {
                memcpy(vfs_rpc_registry[i].data_buf, reply->data, 4096);
            }
            
            vfs_rpc_registry[i].done = true;
            wake_up_interruptible(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);
}


// ============================================================================
// THE 1-WAY DATA BOMB (VM1 RECEIVER)
// ============================================================================
struct mattx_dsm_update_kworker_ctx { struct work_struct work; struct mattx_dsm_page_update_req req; };

static void mattx_dsm_update_kworker(struct work_struct *work) {
    struct mattx_dsm_update_kworker_ctx *ctx = container_of(work, struct mattx_dsm_update_kworker_ctx, work);
    struct task_struct *deputy = NULL;
    struct file *shm_file = NULL;

    // 1. THE PIN (MODE 2): the segment is found without the Deputy. Its shmdt() has most likely run already
    //    (it is executed natively before the Funeral Flush is sent) and took the VMA with it.
    if (config_dsm_mode == 2)
        shm_file = mattx_dsm_pin_get(ctx->req.ipc_ns, ctx->req.shmid);

    // 2. THE FALLBACK (modes 0/1, or no pin): the SYSV file of the VMA of the Deputy
    if (!shm_file) {
        rcu_read_lock();
        deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy && deputy->mm) {
            // QUICK GRAB: Find the SYSV file and pin it!
            mmap_read_lock(deputy->mm);
            struct vm_area_struct *vma;
            VMA_ITERATOR(vmi, deputy->mm, 0);
            for_each_vma(vmi, vma) {
                if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                    if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                        if (vma->vm_file->f_inode->i_ino == ctx->req.shmid) {
                            unsigned long target_addr = vma->vm_start + ctx->req.offset;
                            if (target_addr < vma->vm_end) {
                                shm_file = vma->vm_file;
                                get_file(shm_file); // Safely pin the file so it doesn't vanish!
                            }
                            break;
                        }
                    }
                }
            }
            mmap_read_unlock(deputy->mm); // DROP THE LOCK IMMEDIATELY!
        }
        if (deputy)
            put_task_struct(deputy);
    }

    // 3. HEAVY LIFTING: Write directly to physical RAM lock-free!
    if (shm_file && ctx->req.offset >= i_size_read(file_inode(shm_file))) {
        mattx_dbg("[DSM_SYNC] Offset %lu is beyond the end of SHMID %u. Dropping Data Bomb.\n", ctx->req.offset, ctx->req.shmid);
        fput(shm_file);
        shm_file = NULL;
    } else if (shm_file) {
        // --- THE SAFE BOMB TRICK ---
        // Use filemap_get_folio instead of read_mapping_page!
        // read_mapping_page blocks if the page is locked (e.g., during IPC_RMID destruction).
        // filemap_get_folio is a non-blocking lookup. If the memory is being destroyed,
        // it just returns an error and we safely drop the bomb!
        struct folio *folio = filemap_get_folio(shm_file->f_mapping, ctx->req.offset / PAGE_SIZE);

        if (!IS_ERR(folio)) {
            struct page *page = folio_page(folio, 0);
            void *kaddr = kmap_local_page(page);
            memcpy(kaddr, ctx->req.data, PAGE_SIZE);
            kunmap_local(kaddr);

            folio_mark_dirty(folio); // Tell the kernel we modified it!
            folio_put(folio);        // Release our reference

            mattx_dbg("[DSM_SYNC] VM1 updated physical RAM for SHMID %u at offset %lu\n", ctx->req.shmid, ctx->req.offset);
        } else {
            mattx_dbg("[DSM_SYNC] SHM segment is gone or locked. Dropping Data Bomb safely.\n");
        }
        // ---------------------------------------

        fput(shm_file); // Release the file
    } else {
        // Never drop a bomb silently again: this is the line the missing [DSM_SYNC] lines were hiding
        mattx_dbg("[DSM_SYNC] No SYSV file for SHMID %u (no pin, Deputy PID %u gone or detached). Dropping Data Bomb for offset %lu.\n",
                  ctx->req.shmid, ctx->req.orig_pid, ctx->req.offset);
    }

    // --- THE FUNERAL DIRECTORY CLEANUP ---
    // Whatever became of the data, the owner is gone for good: it must not stay EXCLUSIVE (a FLUSH
    // to a dead owner would never be answered)
    if (config_dsm_mode == 2) {
        unsigned long page_idx = ctx->req.offset / PAGE_SIZE;
        struct mattx_dsm_master_dir *dir;

        spin_lock(&mattx_dsm_lock);
        dir = mattx_dsm_dir_lookup(ctx->req.ipc_ns, ctx->req.shmid, page_idx);
        if (dir) {
            // If the incoming data bomb is from the EXCLUSIVE owner, downgrade it to SHARED!
            if (dir->page_state[page_idx] == MATTX_PAGE_EXCLUSIVE &&
                dir->page_owner_pid[page_idx] == ctx->req.orig_pid) {

                dir->page_state[page_idx] = MATTX_PAGE_SHARED;
                dir->page_owner_pid[page_idx] = 0;
                mattx_dsm_mask_clear(dir, page_idx);
                mattx_dbg("[MESI_VM1] Directory cleaned up! SHMID %u Offset %lu is now SHARED.\n", ctx->req.shmid, ctx->req.offset);
            }
        }
        spin_unlock(&mattx_dsm_lock);
    }
    // ------------------------------------------

    kfree(ctx);
}


static void handle_dsm_page_update(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_page_update_req *req = payload;
    // The receiver thread may sleep: GFP_KERNEL, not GFP_ATOMIC (a failed atomic allocation lost the bomb)
    struct mattx_dsm_update_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_KERNEL);

    if (!ctx) {
        printk_ratelimited(KERN_ERR "MattX:[DSM_SYNC] OUT OF MEMORY: Data Bomb for SHMID %u offset %lu from PID %u is LOST\n",
                           req->shmid, req->offset, req->orig_pid);
        return;
    }
    INIT_WORK(&ctx->work, mattx_dsm_update_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    queue_work(mattx_dsm_wq ? mattx_dsm_wq : system_wq, &ctx->work);
}


// ============================================================================
// THE DIRTY SWEEPER THREAD (VM2 & VM1)
// ============================================================================
int mattx_dsm_sweeper_loop(void *data) {
    mattx_dbg(" [DSM] Dirty Sweeper thread started\n");

    while (!kthread_should_stop()) {
        
        if (config_dsm_mode == 1) {
            // --- PHASE 1: THE GUEST SWEEPER (VM2 - MODE 1 ONLY) ---
            for (int i = 0; i < MAX_GUESTS; i++) {
                for (int d = 0; ; d++) {
                    struct mattx_dsm_mapping m;
                    pid_t local_pid = -1; u32 orig_pid = 0; int home_node = -1;
                    struct task_struct *surrogate = NULL;

                    // One mapping at a time: the reference keeps its tables alive while guest_lock is dropped
                    spin_lock(&guest_lock);
                    if (i < guest_count && d < guest_registry[i].dsm_count) {
                        local_pid = guest_registry[i].local_pid; orig_pid = guest_registry[i].orig_pid;
                        home_node = guest_registry[i].home_node;
                        m = guest_registry[i].dsm_map[d];
                        mattx_dsm_map_get(&m);
                    }
                    spin_unlock(&guest_lock);

                    if (local_pid == -1)
                        break;

                    rcu_read_lock(); surrogate = pid_task(find_vpid(local_pid), PIDTYPE_PID); if (surrogate) get_task_struct(surrogate); rcu_read_unlock();

                    if (surrogate && surrogate->mm) {
                        unsigned long base = m.base_addr;
                        unsigned long size = m.size;
                        u32 shmid = m.shmid;

                        // 1. Sync present pages (The Data Bomb)
                        for (unsigned long bit = 0; bit < m.npages; bit++) {
                            if (test_and_clear_bit(bit, m.present_pages)) {
                                unsigned long offset = bit * PAGE_SIZE;
                                if (offset >= size) continue;

                                void *kaddr = m.pages[bit];
                                if (kaddr) {
                                    size_t req_size = sizeof(struct mattx_dsm_page_update_req);
                                    struct mattx_dsm_page_update_req *req = kmalloc(req_size, GFP_KERNEL);
                                    if (req) {
                                        req->orig_pid = orig_pid; req->shmid = shmid; req->offset = offset;
                                        req->ipc_ns = m.ipc_ns; req->pad = 0;
                                        memcpy(req->data, kaddr, PAGE_SIZE);
                                        if (cluster_map[home_node]) mattx_comm_send(cluster_map[home_node], MATTX_MSG_DSM_PAGE_UPDATE, req, req_size);
                                        kfree(req);
                                    }
                                }
                            }
                        }

                        // 2. The Zap! (Burn it all down SAFELY)
                        if (real_zap_vma_ptes) {
                            mmap_read_lock(surrogate->mm);
                            struct vm_area_struct *vma = find_vma(surrogate->mm, base);
                            if (vma && vma->vm_start <= base) {
                                real_zap_vma_ptes(vma, base, size);
                                mattx_dbg("[DSM_SWEEPER] Zapped Hollow VMA at 0x%lx. Ready for next fault!\n", base);
                            }
                            mmap_read_unlock(surrogate->mm);
                        }
                        if (surrogate) put_task_struct(surrogate);
                    }
                    if (surrogate)
                        put_task_struct(surrogate);
                    mattx_dsm_map_put(&m);
                }
            }
            
        } else if (config_dsm_mode == 2 && !mattx_mesi_atomic()) {
            // --- PHASE 2: THE NATIVE SWEEPER (VM1 - MODE 2, MESI_MODE=0 ONLY) ---
            // (MESI_MODE=1 shoots the native PTEs down synchronously at every transition instead)
            struct { u32 shmid; u32 home_pid; unsigned long offset; } to_shoot[16];
            int shoot_count = 0;

            spin_lock(&mattx_dsm_lock);
            for (int d = 0; d < mattx_dsm_dir_cap && shoot_count < 16; d++) {
                struct mattx_dsm_master_dir *dir = &mattx_global_dsm_dir[d];
                unsigned long scanned;

                if (!dir->in_use || !dir->npages)
                    continue;

                // Only 16 shootdowns per round: continue where the last round stopped, or the first 16 shared
                // pages would be shot down again and again and the rest never
                for (scanned = 0; scanned < dir->npages && shoot_count < 16; scanned++) {
                    unsigned long p = (dir->sweep_pos + scanned) % dir->npages;

                    // If it's SHARED, remote nodes have copies. We must shoot down native PTEs
                    // to force a fault and catch potential silent native writes!
                    if (dir->page_state[p] == MATTX_PAGE_SHARED) {
                        to_shoot[shoot_count].shmid = dir->shmid;
                        to_shoot[shoot_count].home_pid = dir->home_pid;
                        to_shoot[shoot_count].offset = p * PAGE_SIZE;
                        shoot_count++;
                    }
                }
                dir->sweep_pos = (dir->sweep_pos + scanned) % dir->npages;
            }
            spin_unlock(&mattx_dsm_lock);

            for (int s = 0; s < shoot_count; s++) {
                if (real_unmap_mapping_range) {
                    struct task_struct *deputy = NULL;
                    rcu_read_lock();
                    deputy = pid_task(find_vpid(to_shoot[s].home_pid), PIDTYPE_PID);
                    if (deputy) get_task_struct(deputy);
                    rcu_read_unlock();

                    if (deputy) {
                        // --- THE ZOMBIE SHIELD ---
                        // Never touch a dying process! It is already tearing down its mm_struct
                        // and holding the mmap_write_lock. If we try to read_lock it, we deadlock!
                        // Pin the mm once and use that pointer for lock, walk and unlock: re-reading
                        // deputy->mm after the lock is taken races with exit_mm() (which sets it to NULL)
                        // and ends in up_read(&NULL->mmap_lock), an oops in this kthread.
                        struct mm_struct *mm = (deputy->flags & PF_EXITING) ? NULL : get_task_mm(deputy);
                        if (mm) {
                            mmap_read_lock(mm);
                            struct vm_area_struct *vma;
                            VMA_ITERATOR(vmi, mm, 0);
                            for_each_vma(vmi, vma) {
                                if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                                    if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                                        if (vma->vm_file->f_inode->i_ino == to_shoot[s].shmid) {
                                            real_unmap_mapping_range(vma->vm_file->f_mapping, to_shoot[s].offset, PAGE_SIZE, 1);
                                            mattx_dbg("[MESI_VM1] Native Sweeper: Shot down PTE for SHMID %u Offset %lu to catch writes.\n", to_shoot[s].shmid, to_shoot[s].offset);
                                            break;
                                        }
                                    }
                                }
                            }
                            mmap_read_unlock(mm);
                            mmput(mm);
                        }
                        put_task_struct(deputy);
                    }
                }
            }

        }
        
        // Free the directory entries of the segments nobody maps any more
        mattx_dsm_dir_reap();

        // Let go of the segment pins whose owner came home or died
        mattx_dsm_pin_reap();

        // Sleep for 50ms regardless of mode to prevent 100% CPU spin!
        // An IDLE sleep (TASK_IDLE): msleep() is uninterruptible, so the Sweeper showed up as a D-state task in
        // "echo w > /proc/sysrq-trigger" and added a permanent 1.0 to the load average. kthread_stop() also
        // wakes an idle sleeper at once, so the thread leaves immediately at module unload.
        schedule_timeout_idle(msecs_to_jiffies(50));
    }
    return 0;
}



// ============================================================================
// MODE 3: THE CLEANUP CALLBACK (SYNC & ZAP)
// ============================================================================
struct mattx_dsm_cleanup_ctx {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    u32 shmid;
    unsigned long fault_addr;
    bool is_write;
};

static void mattx_dsm_cleanup_cb(struct callback_head *cb) {
    struct mattx_dsm_cleanup_ctx *ctx = container_of(cb, struct mattx_dsm_cleanup_ctx, cb);
    
    // 1. THE SYNC (If it was a WRITE)
    if (ctx->is_write) {
        void *kaddr = NULL;
        unsigned long offset = 0;
        struct mattx_dsm_mapping held;  // keeps the page alive while we copy it outside the spinlock

        memset(&held, 0, sizeof(held));
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                    unsigned long base = guest_registry[i].dsm_map[d].base_addr;
                    unsigned long size = guest_registry[i].dsm_map[d].size;
                    if (ctx->fault_addr >= base && ctx->fault_addr < base + size) {
                        offset = ctx->fault_addr - base;
                        unsigned long page_idx = offset / PAGE_SIZE;
                        kaddr = (page_idx < guest_registry[i].dsm_map[d].npages) ? guest_registry[i].dsm_map[d].pages[page_idx] : NULL;
                        if (kaddr) {
                            held = guest_registry[i].dsm_map[d];
                            mattx_dsm_map_get(&held);
                        }
                        break;
                    }
                }
                break;
            }
        }
        spin_unlock(&guest_lock);

        if (kaddr) {
            size_t req_size = sizeof(struct mattx_dsm_page_update_req);
            struct mattx_dsm_page_update_req *req = kmalloc(req_size, GFP_KERNEL);
            if (req) {
                req->orig_pid = ctx->orig_pid;
                req->shmid = ctx->shmid;
                req->ipc_ns = held.ipc_ns;
                req->pad = 0;
                req->offset = offset;
                // Read the updated data directly from our physical page pool!
                memcpy(req->data, kaddr, PAGE_SIZE);
                
                if (cluster_map[ctx->home_node]) {
                    mattx_comm_send(cluster_map[ctx->home_node], MATTX_MSG_DSM_PAGE_UPDATE, req, req_size);
                }
                kfree(req);
                mattx_dbg("[DSM_MODE3] Synced dirty page at 0x%lx to VM1.\n", ctx->fault_addr);
            }
        }
        mattx_dsm_map_put(&held);
    }

    // 2. THE ZAP (Burn it down!)
    if (real_zap_vma_ptes && current->mm) {
        mmap_read_lock(current->mm);
        struct vm_area_struct *vma = find_vma(current->mm, ctx->fault_addr);
        if (vma && vma->vm_start <= ctx->fault_addr) {
            real_zap_vma_ptes(vma, ctx->fault_addr, PAGE_SIZE);
            mattx_dbg("[DSM_MODE3] Zapped page at 0x%lx. Ready for next fault.\n", ctx->fault_addr);
        }
        mmap_read_unlock(current->mm);
    }
    kfree(ctx);
}

void mattx_inject_dsm_cleanup(u32 orig_pid, int home_node, u32 shmid, unsigned long fault_addr, bool is_write) {
    struct mattx_dsm_cleanup_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) {
        ctx->orig_pid = orig_pid;
        ctx->home_node = home_node;
        ctx->shmid = shmid;
        ctx->fault_addr = fault_addr;
        ctx->is_write = is_write;
        init_task_work(&ctx->cb, mattx_dsm_cleanup_cb);
        
        if (real_task_work_add) {
            real_task_work_add(current, &ctx->cb, TWA_RESUME);
        } else {
            kfree(ctx);
        }
    }
}
EXPORT_SYMBOL(mattx_inject_dsm_cleanup);




// ============================================================================
// MESI PROTOCOL: WRITE ACQUIRE & INVALIDATE (MODE 2)
// ============================================================================

// --- INVALIDATE ACKS (issue #66, P3) ---
// An INVALIDATE used to be fire-and-forget: VM1 sent it and granted the write (or resumed the native writer) at once,
// so a sharer could still read its old copy AFTER the writer had written (message passing across two pages breaks).
// Now every INVALIDATE carries a req_id, the VM2 kworker answers with an INVALIDATE_REPLY once the copy is invalid
// and zapped, and VM1 grants / resumes only when all sharers have answered (or after MATTX_INV_ACK_TIMEOUT_MS:
// then it proceeds exactly like before and logs INV-ACK-TIMEOUT). Only with MESI_MODE=2: in mode 1 the INVALIDATEs
// stay fire-and-forget (req_id 0, the VM2 kworker does not answer).
#define MATTX_INV_ACK_SLOTS      64     // >= the 64 transaction stripes: at most one waiting transaction per stripe
#define MATTX_INV_ACK_TIMEOUT_MS 1000

struct mattx_inv_ack_slot {
    bool in_use;
    u64 req_id;
    int pending;                // sharers that did not answer yet
    int error;                  // the first error a sharer reported
    wait_queue_head_t wq;
};
static struct mattx_inv_ack_slot mattx_inv_acks[MATTX_INV_ACK_SLOTS];
static DEFINE_SPINLOCK(mattx_inv_ack_lock);
static u64 mattx_inv_ack_next_id = 1;   // never 0: 0 means "no ack wanted"

// What a transaction holds between mattx_inv_send() and mattx_inv_wait()
struct mattx_inv_ack { int slot; u64 req_id; int sent; ktime_t t0; };   // slot -1: nobody to wait for

// One sharer answered (or could not be asked): under the lock, by slot and id
static void mattx_inv_ack_dec(int slot, u64 req_id, int err) {
    spin_lock(&mattx_inv_ack_lock);
    if (mattx_inv_acks[slot].in_use && mattx_inv_acks[slot].req_id == req_id) {
        if (err && !mattx_inv_acks[slot].error) mattx_inv_acks[slot].error = err;
        if (--mattx_inv_acks[slot].pending <= 0) wake_up(&mattx_inv_acks[slot].wq);
    }
    spin_unlock(&mattx_inv_ack_lock);
}

// VM1: send the INVALIDATE to every node of the sharer mask. Registers an ack slot first (the answer may be quicker than
// the loop). Call it with the directory already changed; no spinlock held (mattx_comm_send() sleeps).
static void mattx_inv_send(const u64 *mask, u32 ipc_ns, u32 orig_pid, u32 shmid, unsigned long offset, struct mattx_inv_ack *ack, const char *tag) {
    int nodes = 0;

    ack->slot = -1; ack->req_id = 0; ack->sent = 0; ack->t0 = ktime_get();

    for (int node = 0; node < MAX_NODES; node++)
        if ((mask[node / 64] & (1ULL << (node % 64))) && cluster_map[node]) nodes++;
    if (!nodes) return;

    if (mattx_mesi_p3()) {
        spin_lock(&mattx_inv_ack_lock);
        for (int i = 0; i < MATTX_INV_ACK_SLOTS; i++) {
            if (!mattx_inv_acks[i].in_use) {
                mattx_inv_acks[i].in_use = true;
                mattx_inv_acks[i].req_id = mattx_inv_ack_next_id++;
                mattx_inv_acks[i].pending = nodes;
                mattx_inv_acks[i].error = 0;
                init_waitqueue_head(&mattx_inv_acks[i].wq);
                ack->slot = i;
                ack->req_id = mattx_inv_acks[i].req_id;
                break;
            }
        }
        spin_unlock(&mattx_inv_ack_lock);
        if (ack->slot < 0)
            mattx_dbg("[MESI_VM1] %sno free INVALIDATE ack slot: SHMID %u Offset %lu is invalidated without an ack\n", tag, shmid, offset);
    }

    for (int node = 0; node < MAX_NODES; node++) {
        struct mattx_link *l;

        if (!(mask[node / 64] & (1ULL << (node % 64)))) continue;
        l = cluster_map[node];
        if (l) {
            struct mattx_dsm_invalidate_req inv_req = {
                .req_id = ack->req_id, .orig_pid = orig_pid, .shmid = shmid, .offset = offset, .ipc_ns = ipc_ns
            };
            if (mattx_comm_send(l, MATTX_MSG_DSM_INVALIDATE_REQ, &inv_req, sizeof(inv_req)) >= 0) {
                ack->sent++;
                mattx_dbg("[MESI_VM1] %sSent INVALIDATE to Node %d for SHMID %u Offset %lu\n", tag, node, shmid, offset);
                continue;
            }
        }
        // not sent (link gone / send failed): nobody will answer for this node
        if (ack->slot >= 0) mattx_inv_ack_dec(ack->slot, ack->req_id, 0);
    }
}

// VM1: wait until every sharer has answered. Call it AFTER the folio fence is gone (the answer needs a VM2 kworker, never
// a VM1 lock), still inside the transaction of the page, and BEFORE the grant / the SIGCONT.
static void mattx_inv_wait(struct mattx_inv_ack *ack, u32 shmid, unsigned long offset) {
    struct mattx_inv_ack_slot *sl;
    int pending, error;

    if (ack->slot < 0) return;
    sl = &mattx_inv_acks[ack->slot];

    wait_event_timeout(sl->wq, READ_ONCE(sl->pending) <= 0, msecs_to_jiffies(MATTX_INV_ACK_TIMEOUT_MS));

    spin_lock(&mattx_inv_ack_lock);
    pending = sl->pending;
    error = sl->error;
    sl->in_use = false;                 // a late answer finds no matching req_id and is ignored
    spin_unlock(&mattx_inv_ack_lock);

    // only the slow ones are logged: the normal case is a few hundred microseconds
    if (pending <= 0 && ktime_to_ms(ktime_sub(ktime_get(), ack->t0)) > 10)
        mattx_dbg("[MESI_VM1] INV-ACK-SLOW: %d sharers took %lld ms to acknowledge the INVALIDATE for SHMID %u Offset %lu\n",
                  ack->sent, ktime_to_ms(ktime_sub(ktime_get(), ack->t0)), shmid, offset);
    if (pending > 0)
        printk(KERN_WARNING "MattX:[MESI_VM1] INV-ACK-TIMEOUT: %d of %d sharers did not acknowledge the INVALIDATE for SHMID %u Offset %lu within %d ms, going on\n",
               pending, ack->sent, shmid, offset, MATTX_INV_ACK_TIMEOUT_MS);
    else if (error)
        mattx_dbg("[MESI_VM1] INVALIDATE for SHMID %u Offset %lu acknowledged with error %d\n", shmid, offset, error);
}

// VM1 receiver thread: a sharer says that its copy is gone
static void handle_dsm_invalidate_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_invalidate_reply *rep = payload;
    int slot = -1;

    spin_lock(&mattx_inv_ack_lock);
    for (int i = 0; i < MATTX_INV_ACK_SLOTS; i++) {
        if (mattx_inv_acks[i].in_use && mattx_inv_acks[i].req_id == rep->req_id) { slot = i; break; }
    }
    spin_unlock(&mattx_inv_ack_lock);
    if (slot >= 0) mattx_inv_ack_dec(slot, rep->req_id, rep->error);
}

// --- VM1: WRITE ACQUIRE KWORKER ---
struct mattx_dsm_write_acquire_kworker_ctx { struct work_struct work; struct mattx_dsm_write_acquire_req req; int target_node; };

static void mattx_dsm_write_acquire_kworker(struct work_struct *work) {
    struct mattx_dsm_write_acquire_kworker_ctx *ctx = container_of(work, struct mattx_dsm_write_acquire_kworker_ctx, work);
    struct mattx_dsm_write_acquire_reply reply = { .req_id = ctx->req.req_id, .error = 0 };
    struct mattx_inv_ack ack = { .slot = -1 };
    
    u64 local_shared_mask[MAX_NODES / 64];
    memset(local_shared_mask, 0, sizeof(local_shared_mask));
    bool found = false;
    unsigned long page_idx = ctx->req.offset / PAGE_SIZE;
    struct mattx_dsm_master_dir *dir;

    // MESI_MODE=1: grant, INVALIDATEs, shootdown and reply are one transaction of this page
    struct mutex *txn = mattx_dsm_txn_begin(ctx->req.shmid, page_idx, "Write-acquire");
    // MESI_MODE=1: the directory change and the shootdown are also fenced against an in-flight native fault
    struct mattx_dsm_fence fence;

    mattx_dsm_vm1_fence_begin(&fence, ctx->req.ipc_ns, ctx->req.shmid, ctx->req.offset);

    // --- MODE 2 GLOBAL DIRECTORY LOOKUP (QUICK GRAB) ---
    spin_lock(&mattx_dsm_lock);
    dir = mattx_dsm_dir_lookup(ctx->req.ipc_ns, ctx->req.shmid, page_idx);
    if (dir) {
        u64 *mask = mattx_dsm_mask(dir, page_idx);

        // 1. Copy the mask locally!
        if (mask)
            memcpy(local_shared_mask, mask, sizeof(local_shared_mask));

        // 2. Update Directory to EXCLUSIVE immediately
        dir->page_state[page_idx] = MATTX_PAGE_EXCLUSIVE;
        dir->page_owner_pid[page_idx] = ctx->req.orig_pid;

        // Clear the global mask
        mattx_dsm_mask_clear(dir, page_idx);

        found = true;
    }
    spin_unlock(&mattx_dsm_lock); // DROP THE LOCK!
    
    // --- THE HEAVY LIFTING (LOCK-FREE) ---
    if (found) {
        mattx_dbg("[MESI_VM1] PID %u granted EXCLUSIVE lock for SHMID %u Offset %lu\n", ctx->req.orig_pid, ctx->req.shmid, ctx->req.offset);

        // 1. Send Invalidates to EVERYONE in the local mask! The answers are collected after the fence (P3)
        mattx_inv_send(local_shared_mask, ctx->req.ipc_ns, ctx->req.orig_pid, ctx->req.shmid, ctx->req.offset, &ack, "");
        
        // 2. THE PTE SHOOTDOWN (VM1)
        // MESI_MODE=1: through the pinned file, so every process of this node is hit and no Deputy is needed.
        // Without a pin (or in lazy mode) the VMA of the Deputy is used, as before.
        if (real_unmap_mapping_range &&
            !(mattx_mesi_atomic() && mattx_dsm_vm1_shootdown(ctx->req.ipc_ns, ctx->req.shmid, ctx->req.offset, "write-acquire"))) {
            struct task_struct *deputy = NULL;
            rcu_read_lock();
            deputy = pid_task(find_vpid(ctx->req.orig_pid), PIDTYPE_PID);
            if (deputy) get_task_struct(deputy);
            rcu_read_unlock();
            
            if (deputy && deputy->mm) {
                mmap_read_lock(deputy->mm); // Safe to sleep here now!
                struct vm_area_struct *vma;
                VMA_ITERATOR(vmi, deputy->mm, 0);
                for_each_vma(vmi, vma) {
                    if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                        if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                            if (vma->vm_file->f_inode->i_ino == ctx->req.shmid) {
                                real_unmap_mapping_range(vma->vm_file->f_mapping, ctx->req.offset, PAGE_SIZE, 1);
                                mattx_dbg("[MESI_VM1] Shot down native PTEs for SHMID %u Offset %lu\n", ctx->req.shmid, ctx->req.offset);
                                break;
                            }
                        }
                    }
                }
                mmap_read_unlock(deputy->mm);
                put_task_struct(deputy);
            }
        }
    }
    
    mattx_dsm_vm1_fence_end(&fence);

    // P3: the write is granted only when no sharer can read its old copy any more
    mattx_inv_wait(&ack, ctx->req.shmid, ctx->req.offset);

    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_DSM_WRITE_ACQUIRE_REPLY, &reply, sizeof(reply));
    }
    mattx_dsm_txn_end(txn);
    kfree(ctx);
}


static void handle_dsm_write_acquire_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_write_acquire_req *req = payload;
    struct mattx_dsm_write_acquire_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) {
        INIT_WORK(&ctx->work, mattx_dsm_write_acquire_kworker);
        memcpy(&ctx->req, req, sizeof(*req));
        ctx->target_node = hdr->sender_id;
        schedule_work(&ctx->work);
    }
}

// --- VM3: INVALIDATE KWORKER ---
struct mattx_dsm_invalidate_kworker_ctx { struct work_struct work; struct mattx_dsm_invalidate_req req; int target_node; };

// A page of a Surrogate to zap: collected under guest_lock, zapped after it is dropped (mmap_read_lock() sleeps)
struct mattx_zap_target {
    struct task_struct *task;
    unsigned long base;
    unsigned long fault_addr;
};

// VM2: tell VM1 that the copy is gone (req_id 0: the INVALIDATE was fire-and-forget, nobody waits)
static void mattx_dsm_inv_ack_send(struct mattx_dsm_invalidate_kworker_ctx *ctx, int err) {
    struct mattx_dsm_invalidate_reply rep = { .req_id = ctx->req.req_id, .error = err };

    if (!ctx->req.req_id) return;
    if (cluster_map[ctx->target_node])
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_DSM_INVALIDATE_REPLY, &rep, sizeof(rep));
}

static void mattx_dsm_invalidate_kworker(struct work_struct *work) {
    struct mattx_dsm_invalidate_kworker_ctx *ctx = container_of(work, struct mattx_dsm_invalidate_kworker_ctx, work);
    struct mattx_zap_target *tg = kvmalloc_array(MAX_GUESTS, sizeof(*tg), GFP_KERNEL);
    int n = 0;

    mattx_dsm_chaos_delay(dsm_chaos_inv_ms);
    if (!tg) {
        printk(KERN_ERR "MattX:[MESI_VM2] INVALIDATE dropped: out of memory\n");
        mattx_dsm_inv_ack_send(ctx, -ENOMEM);
        kfree(ctx);
        return;
    }

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        // 0137: only guests of the node that sent this, in the namespace of the segment: the shmid alone is not unique
        if (guest_registry[i].home_node != ctx->target_node || guest_registry[i].ipc_ns != ctx->req.ipc_ns)
            continue;
        // THE FIX: Skip the process that is currently acquiring the EXCLUSIVE lock!
        if (guest_registry[i].orig_pid == ctx->req.orig_pid) {
            continue; 
        }

        // We must check ALL OTHER guests on this node for the SHMID!
        for (int d = 0; d < guest_registry[i].dsm_count; d++) {
            if (guest_registry[i].dsm_map[d].shmid == ctx->req.shmid && ctx->req.offset / PAGE_SIZE < guest_registry[i].dsm_map[d].npages) {
                unsigned long base = guest_registry[i].dsm_map[d].base_addr;
                unsigned long fault_addr = base + ctx->req.offset;
                unsigned long page_idx = ctx->req.offset / PAGE_SIZE;
                
                // 1. Update local state to INVALID. A FETCHING page has no copy yet, but the reply of its fetch may be
                //    older than this INVALIDATE: it is marked stale and the fault handler drops it (issue #66)
                u8 *pst = &guest_registry[i].dsm_map[d].page_states[page_idx];

                if (*pst == MATTX_PAGE_FETCHING || *pst == MATTX_PAGE_FETCHING_STALE) {
                    *pst = MATTX_PAGE_FETCHING_STALE;
                    mattx_dbg("[MESI_VM2] INVALIDATE for 0x%lx arrived while its fetch is in flight: the reply will be dropped\n", fault_addr);
                } else {
                    *pst = MATTX_PAGE_INVALID;
                }
                
                // 2. Zap the PTE! Only the task is looked up here, the zapping is done below
                if (n < MAX_GUESTS) {
                    struct task_struct *surrogate = NULL;
                    rcu_read_lock();
                    surrogate = pid_task(find_vpid(guest_registry[i].local_pid), PIDTYPE_PID);
                    if (surrogate) get_task_struct(surrogate);
                    rcu_read_unlock();

                    if (surrogate) {
                        tg[n].task = surrogate;
                        tg[n].base = base;
                        tg[n].fault_addr = fault_addr;
                        n++;
                    }
                }
            }
        }
    }
    spin_unlock(&guest_lock);

    for (int k = 0; k < n; k++) {
        struct task_struct *surrogate = tg[k].task;

        if (surrogate->mm && real_zap_vma_ptes) {
            mmap_read_lock(surrogate->mm);
            struct vm_area_struct *vma = find_vma(surrogate->mm, tg[k].base);
            if (vma && vma->vm_start <= tg[k].base) {
                real_zap_vma_ptes(vma, tg[k].fault_addr, PAGE_SIZE);
                mattx_dbg("[MESI_VM2] Zapped invalidated page at 0x%lx for PID %d\n", tg[k].fault_addr, surrogate->pid);
            }
            mmap_read_unlock(surrogate->mm);
        }
        put_task_struct(surrogate);
    }
    mattx_dsm_inv_ack_send(ctx, 0);     // the page is INVALID and zapped: VM1 may let the writer go
    kvfree(tg);
    kfree(ctx);
}

static void handle_dsm_invalidate_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_invalidate_req *req = payload;
    struct mattx_dsm_invalidate_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) {
        INIT_WORK(&ctx->work, mattx_dsm_invalidate_kworker);
        memcpy(&ctx->req, req, sizeof(*req));
        ctx->target_node = hdr->sender_id;
        schedule_work(&ctx->work);
    }
}


// --- VM2: WRITE ACQUIRE REPLY HANDLER ---
static void handle_dsm_write_acquire_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_write_acquire_reply *reply = payload;
    
    spin_lock(&vfs_rpc_lock);
    for (int i = 0; i < MAX_VFS_RPC; i++) {
        if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
            vfs_rpc_registry[i].error = reply->error;
            vfs_rpc_registry[i].done = true;
            wake_up_interruptible(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);
}


// MESI --- VM2: FLUSH KWORKER ---
struct mattx_dsm_flush_kworker_ctx { struct work_struct work; struct mattx_dsm_flush_req req; int target_node; };

/*
 * MESI_MODE=1 (issue #66, dsmreadwritetest 'atomic'): THE FLUSH OF AN EXCLUSIVE PAGE.
 *
 * Two races of the old order (copy the page, then zap the PTE), seen as "VM1 never gets the ack":
 *
 *  1. The grant is announced too early. mattx_dsm_pfn_mkwrite() sets EXCLUSIVE and returns; only then does
 *     the kernel turn the PTE writable and only then can the faulting store retire. A FLUSH in that gap (27 and
 *     32 microseconds after "Lock acquired" in the failing run) copied a page without the store.
 *  2. The page stays writable between the copy and the zap. A store that retires in that gap (the woken
 *     worker on a 1-vCPU node) is zapped away together with the PTE: a lost update, never repeated.
 *
 * The fix is "revoke first, then read": the state goes to INVALID, the PTE is zapped (the TLB flush is part
 * of it) and ONLY THEN the page is copied. After the zap nobody can write the page any more, so the copy is
 * final, and a store that is still on its way simply faults again and fetches the page anew from VM1.
 *
 * Before that the FLUSH holds back while the grant has not become a writable PTE yet, so a fresh grant is not
 * taken away before the faulting store had a chance to run (progress, no ping-pong livelock). The PTE is only
 * looked at (page table walk under mmap_read_lock, no exported symbol). A writable PTE proves that the
 * kernel finished the upgrade, NOT that the store retired (the kernel marks the PTE dirty itself when it
 * makes it writable): the short yield after it gives the faulting task the CPU, and the order above is what
 * keeps the data right even if it does not run.
 *
 * MESI_MODE=0 (lazy) keeps the old function below, untouched.
 */
#define MATTX_STORE_HOLD_US     20000   // longest wait for the faulting task to get its writable PTE
#define MATTX_STORE_YIELD_MIN   100     // microseconds the faulting task gets after that (usleep_range)
#define MATTX_STORE_YIELD_MAX   300

// 1: the PTE of @addr is present and writable, 0: present but read-only, -1: not present (or not a 4K PTE).
// The caller holds mmap_read_lock(): the page tables of the VMA cannot go away under the walk.
static int mattx_dsm_pte_writable(struct mm_struct *mm, unsigned long addr)
{
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep, pte;

    pgd = pgd_offset(mm, addr);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return -1;
    p4d = p4d_offset(pgd, addr);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return -1;
    pud = pud_offset(p4d, addr);
    if (pud_none(*pud) || pud_leaf(*pud) || pud_bad(*pud))
        return -1;
    pmd = pmd_offset(pud, addr);
    if (pmd_none(*pmd) || pmd_leaf(*pmd) || pmd_bad(*pmd))
        return -1;
    ptep = pte_offset_kernel(pmd, addr);
    pte = ptep_get_lockless(ptep);
    if (!pte_present(pte))
        return -1;
    return pte_write(pte) ? 1 : 0;
}

// Takes @ctx over (frees it) and answers the FLUSH request
static void mattx_dsm_flush_atomic(struct mattx_dsm_flush_kworker_ctx *ctx)
{
    struct mattx_dsm_flush_reply *reply = kzalloc(sizeof(*reply), GFP_KERNEL);
    struct task_struct *zap_task = NULL;    // looked up under guest_lock, used after it is dropped
    struct mattx_dsm_mapping held;          // a reference on the tables: the page is read outside guest_lock
    unsigned long zap_base = 0, zap_addr = 0;
    void *kaddr_held = NULL;
    bool upgrading, excl, revoked = false, hold_done = false;
    int waited = 0;

    if (!reply) { kfree(ctx); return; }
    reply->req_id = ctx->req.req_id;
    reply->error = -ENOENT;
    memset(&held, 0, sizeof(held));

again:
    upgrading = false;
    excl = false;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        // 0137: a PID is only unique on its home node
        if (guest_registry[i].home_node == ctx->target_node && guest_registry[i].orig_pid == ctx->req.orig_pid) {
            for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                if (guest_registry[i].dsm_map[d].shmid == ctx->req.shmid && ctx->req.offset / PAGE_SIZE < guest_registry[i].dsm_map[d].npages) {
                    unsigned long page_idx = ctx->req.offset / PAGE_SIZE;
                    unsigned long base = guest_registry[i].dsm_map[d].base_addr;
                    void *kaddr = guest_registry[i].dsm_map[d].pages[page_idx];
                    u8 st = guest_registry[i].dsm_map[d].page_states[page_idx];

                    if (kaddr && st == MATTX_PAGE_EXCLUSIVE) {
                        excl = true;
                        zap_base = base;
                        zap_addr = base + ctx->req.offset;
                        if (!zap_task) {
                            rcu_read_lock();
                            zap_task = pid_task(find_vpid(guest_registry[i].local_pid), PIDTYPE_PID);
                            if (zap_task) get_task_struct(zap_task);
                            rcu_read_unlock();
                        }
                        if (hold_done) {
                            // REVOKE: from here on this node does not own the page. The tables stay alive
                            // (reference) until the page has been read, whatever happens to the Surrogate.
                            guest_registry[i].dsm_map[d].page_states[page_idx] = MATTX_PAGE_INVALID;
                            held = guest_registry[i].dsm_map[d];
                            mattx_dsm_map_get(&held);
                            kaddr_held = kaddr;
                            revoked = true;
                        }
                    } else if (st == MATTX_PAGE_UPGRADING) {
                        upgrading = true;
                    }
                    break;
                }
            }
            break;
        }
    }
    spin_unlock(&guest_lock);

    // The EXCLUSIVE grant of this page is still on its way to the faulting task: wait for it (unchanged)
    if (upgrading) {
        if (waited == 0)
            mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu arrived while the EXCLUSIVE grant is in flight. Waiting for it...\n",
                      ctx->req.shmid, ctx->req.offset);
        if (waited < MATTX_UPGRADE_WAIT_MS) {
            waited++;
            msleep(1);
            goto again;
        }
        mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: the grant did not arrive within %d ms, answering -ENOENT\n",
                  ctx->req.shmid, ctx->req.offset, MATTX_UPGRADE_WAIT_MS);
    } else if (waited) {
        mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: the grant arrived after %d ms, flushing now\n",
                  ctx->req.shmid, ctx->req.offset, waited);
        waited = 0;
    }

    // The grant is in, but has the kernel made the PTE writable yet? Give the faulting task its chance (once)
    if (excl && !hold_done) {
        struct mm_struct *mm = zap_task ? get_task_mm(zap_task) : NULL;
        ktime_t t0 = ktime_get();
        bool announced = false;

        while (mm) {
            int pw;

            mmap_read_lock(mm);
            pw = mattx_dsm_pte_writable(mm, zap_addr);
            mmap_read_unlock(mm);
            if (pw != 0)                    // writable (1), or nothing mapped (-1): nothing to wait for
                break;
            if (ktime_to_us(ktime_sub(ktime_get(), t0)) >= MATTX_STORE_HOLD_US) {
                mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: the PTE did not become writable within %d us, flushing anyway\n",
                          ctx->req.shmid, ctx->req.offset, MATTX_STORE_HOLD_US);
                break;
            }
            if (!announced) {
                mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: EXCLUSIVE, but the PTE is not writable yet (the store has not run). Waiting for it...\n",
                          ctx->req.shmid, ctx->req.offset);
                announced = true;
            }
            usleep_range(50, 150);
        }
        if (mm) mmput(mm);
        if (announced)
            mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: the PTE became writable after %lld us, flushing now\n",
                      ctx->req.shmid, ctx->req.offset, ktime_to_us(ktime_sub(ktime_get(), t0)));
        usleep_range(MATTX_STORE_YIELD_MIN, MATTX_STORE_YIELD_MAX);   // the faulting task gets the CPU (1 vCPU)
        hold_done = true;
        goto again;                         // the page may have changed meanwhile: look again, then revoke
    }

    if (revoked) {
        bool zapped = false;

        // 1. REVOKE: zap the PTE (includes the TLB flush). Nobody can write the page after this.
        if (zap_task) {
            struct mm_struct *mm = get_task_mm(zap_task);
            const char *why = NULL;

            if (!mm) {
                why = "the Surrogate has no mm (it is exiting)";
            } else if (!real_zap_vma_ptes) {
                why = "zap_vma_ptes is not resolved";
            } else {
                mmap_read_lock(mm);
                struct vm_area_struct *vma = find_vma(mm, zap_base);
                if (vma && vma->vm_start <= zap_base) {
                    real_zap_vma_ptes(vma, zap_addr, PAGE_SIZE);
                    zapped = true;
                    mattx_dbg("[MESI_VM2] Flushed dirty data and zapped page at 0x%lx\n", zap_addr);
                } else {
                    why = "the segment is not mapped any more";
                }
                mmap_read_unlock(mm);
            }
            if (mm) mmput(mm);
            if (!zapped) {
                // Without an mm or a VMA nobody can store to the page any more: the copy is final, harmless.
                // Only a missing resolver is a real failure.
                if (!mm || real_zap_vma_ptes)
                    mattx_dbg("[MESI_VM2] FLUSH: nothing to zap at 0x%lx (%s), the copy is final\n", zap_addr, why);
                else
                    mattx_dbg("[MESI_VM2] FLUSH-REVOKE-FAILED: could not zap page at 0x%lx (%s), the copy may miss a store\n", zap_addr, why);
            }
        }

        // 2. READ: the page is final now
        memcpy(reply->data, kaddr_held, PAGE_SIZE);
        reply->error = 0;

        // 3. Safety net (issue #66): after the zap the page must not change any more. Silent unless it did.
        if (zapped && memcmp(reply->data, kaddr_held, PAGE_SIZE)) {
            mattx_dbg("[MESI_VM2] FLUSH-LOST-STORE: page at 0x%lx changed after it was zapped, copying again\n", zap_addr);
            memcpy(reply->data, kaddr_held, PAGE_SIZE);
        }
        mattx_dsm_map_put(&held);
    }
    if (zap_task) put_task_struct(zap_task);

    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_DSM_FLUSH_REPLY, reply, sizeof(*reply));
    }
    kfree(reply);
    kfree(ctx);
}

static void mattx_dsm_flush_kworker(struct work_struct *work) {
    struct mattx_dsm_flush_kworker_ctx *ctx = container_of(work, struct mattx_dsm_flush_kworker_ctx, work);

    // MESI_MODE=1: revoke first, then read (see mattx_dsm_flush_atomic())
    if (mattx_mesi_atomic()) {
        mattx_dsm_flush_atomic(ctx);
        return;
    }

    struct mattx_dsm_flush_reply *reply = kzalloc(sizeof(*reply), GFP_KERNEL);
    
    if (!reply) { kfree(ctx); return; }
    reply->req_id = ctx->req.req_id;
    reply->error = -ENOENT;

    struct task_struct *zap_task = NULL;    // looked up under guest_lock, zapped after it is dropped
    unsigned long zap_base = 0, zap_addr = 0;
    bool upgrading;                         // the page is UPGRADING: its EXCLUSIVE grant is still in flight
    int waited = 0;

again:
    upgrading = false;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        // 0137: a PID is only unique on its home node
        if (guest_registry[i].home_node == ctx->target_node && guest_registry[i].orig_pid == ctx->req.orig_pid) {
            for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                if (guest_registry[i].dsm_map[d].shmid == ctx->req.shmid && ctx->req.offset / PAGE_SIZE < guest_registry[i].dsm_map[d].npages) {
                    unsigned long page_idx = ctx->req.offset / PAGE_SIZE;
                    unsigned long base = guest_registry[i].dsm_map[d].base_addr;
                    unsigned long fault_addr = base + ctx->req.offset;
                    void *kaddr = guest_registry[i].dsm_map[d].pages[page_idx];

                    if (kaddr && guest_registry[i].dsm_map[d].page_states[page_idx] == MATTX_PAGE_EXCLUSIVE) {
                        // 1. Copy the dirty data into the reply!
                        memcpy(reply->data, kaddr, PAGE_SIZE);
                        reply->error = 0;

                        // 2. Downgrade local state to INVALID
                        guest_registry[i].dsm_map[d].page_states[page_idx] = MATTX_PAGE_INVALID;

                        // 3. Zap the PTE! Only the task is looked up here, the zapping is done below
                        rcu_read_lock();
                        zap_task = pid_task(find_vpid(guest_registry[i].local_pid), PIDTYPE_PID);
                        if (zap_task) get_task_struct(zap_task);
                        rcu_read_unlock();
                        zap_base = base;
                        zap_addr = fault_addr;
                    } else if (guest_registry[i].dsm_map[d].page_states[page_idx] == MATTX_PAGE_UPGRADING) {
                        upgrading = true;
                    }
                    break;
                }
            }
            break;
        }
    }
    spin_unlock(&guest_lock);

    // MESI_MODE=1: the EXCLUSIVE grant of this page is still on its way to the faulting task (issue #66).
    // Answering -ENOENT now would make VM1 downgrade the directory while this node is about to write: wait for it.
    if (upgrading && reply->error == -ENOENT) {
        if (waited == 0)
            mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu arrived while the EXCLUSIVE grant is in flight. Waiting for it...\n",
                      ctx->req.shmid, ctx->req.offset);
        if (waited < MATTX_UPGRADE_WAIT_MS) {
            waited++;
            msleep(1);
            goto again;
        }
        mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: the grant did not arrive within %d ms, answering -ENOENT\n",
                  ctx->req.shmid, ctx->req.offset, MATTX_UPGRADE_WAIT_MS);
    } else if (waited) {
        mattx_dbg("[MESI_VM2] FLUSH for SHMID %u Offset %lu: the grant arrived after %d ms, flushing now\n",
                  ctx->req.shmid, ctx->req.offset, waited);
    }

    if (zap_task) {
        if (zap_task->mm && real_zap_vma_ptes) {
            mmap_read_lock(zap_task->mm);
            struct vm_area_struct *vma = find_vma(zap_task->mm, zap_base);
            if (vma && vma->vm_start <= zap_base) {
                real_zap_vma_ptes(vma, zap_addr, PAGE_SIZE);
                mattx_dbg("[MESI_VM2] Flushed dirty data and zapped page at 0x%lx\n", zap_addr);
            }
            mmap_read_unlock(zap_task->mm);
        }
        put_task_struct(zap_task);
    }

    if (cluster_map[ctx->target_node]) {
        mattx_comm_send(cluster_map[ctx->target_node], MATTX_MSG_DSM_FLUSH_REPLY, reply, sizeof(*reply));
    }
    kfree(reply);
    kfree(ctx);
}

static void handle_dsm_flush_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_flush_req *req = payload;
    struct mattx_dsm_flush_kworker_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (ctx) {
        INIT_WORK(&ctx->work, mattx_dsm_flush_kworker);
        memcpy(&ctx->req, req, sizeof(*req));
        ctx->target_node = hdr->sender_id;
        schedule_work(&ctx->work);
    }
}


// MESI --- VM1: FLUSH REPLY HANDLER ---
static void handle_dsm_flush_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_dsm_flush_reply *reply = payload;
    
    spin_lock(&vfs_rpc_lock);
    for (int i = 0; i < MAX_VFS_RPC; i++) {
        if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
            vfs_rpc_registry[i].error = reply->error;
            if (reply->error == 0 && vfs_rpc_registry[i].data_buf) {
                memcpy(vfs_rpc_registry[i].data_buf, reply->data, PAGE_SIZE);
            }
            vfs_rpc_registry[i].done = true;
            // wake_up(), not wake_up_interruptible(): mattx_flush_wait() (MESI_MODE=2) sleeps in wait_event_timeout(),
            // which is TASK_UNINTERRUPTIBLE. An interruptible wake-up does not wake it: the waiter would only look at
            // 'done' when its 5 s timeout expires (every native fault stalled for ~5 s)
            wake_up(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);
}



// ============================================================================
// THE NATIVE HOME NODE SYNC KWORKER (VM1)
// ============================================================================
struct mattx_vm1_sync_work {
    struct work_struct work;
    pid_t local_pid;
    u32 ipc_ns;
    u32 shmid;
    unsigned long offset;
    bool is_write;
};

static void mattx_vm1_shm_sync_kworker(struct work_struct *work) {
    struct mattx_vm1_sync_work *rpc = container_of(work, struct mattx_vm1_sync_work, work);
    u32 shmid = rpc->shmid;
    u32 ipc_ns = rpc->ipc_ns;
    unsigned long offset = rpc->offset;
    bool is_write = rpc->is_write;
    unsigned long page_idx = offset / PAGE_SIZE;

    // MESI_MODE=1: FLUSH, downgrade and INVALIDATEs are one transaction of this page. The directory is read only
    // after the mutex is held: what the fault intercept saw may be out of date by now (issue #66)
    struct mutex *txn = mattx_dsm_txn_begin(shmid, page_idx, "Native fault");

    u32 owner_pid = 0;
    int owner_node = -1;
    bool dir_found = false;
    struct mattx_inv_ack ack = { .slot = -1 };
    struct mattx_dsm_master_dir *dir;
    
    spin_lock(&mattx_dsm_lock);
    dir = mattx_dsm_dir_lookup(ipc_ns, shmid, page_idx);
    if (dir) {
        dir_found = true;
        if (dir->page_state[page_idx] == MATTX_PAGE_EXCLUSIVE)
            owner_pid = dir->page_owner_pid[page_idx];
    }
    spin_unlock(&mattx_dsm_lock);

    // 1. FLUSH IF EXCLUSIVE
    if (owner_pid != 0) {
        spin_lock(&export_lock);
        for (int e = 0; e < export_count; e++) {
            if (export_registry[e].orig_pid == owner_pid) {
                owner_node = export_registry[e].target_node;
                break;
            }
        }
        spin_unlock(&export_lock);

        if (owner_node != -1 && cluster_map[owner_node]) {
            mattx_dbg("[MESI_VM1] Native Fault: Page %lu is EXCLUSIVE to PID %u. Requesting FLUSH...\n", page_idx, owner_pid);
            
            int slot = -1; u64 req_id = 0;
            void *flush_buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
            if (flush_buf) {
                spin_lock(&vfs_rpc_lock);
                for (int j = 0; j < MAX_VFS_RPC; j++) {
                    if (!vfs_rpc_registry[j].in_use) {
                        slot = j; vfs_rpc_registry[j].in_use = true;
                        req_id = next_req_id++; vfs_rpc_registry[j].req_id = req_id;
                        vfs_rpc_registry[j].done = false; vfs_rpc_registry[j].data_buf = flush_buf;
                        init_waitqueue_head(&vfs_rpc_registry[j].wq);
                        break;
                    }
                }
                spin_unlock(&vfs_rpc_lock);

                if (slot != -1) {
                    struct mattx_dsm_flush_req flush_req = {
                        .req_id = req_id, .orig_pid = owner_pid, .shmid = shmid, .offset = offset
                    };
                    mattx_comm_send(cluster_map[owner_node], MATTX_MSG_DSM_FLUSH_REQ, &flush_req, sizeof(flush_req));
                    int flush_err = mattx_flush_wait(slot, shmid, offset);

                    if (flush_err == 0) {
                        // Write directly to physical RAM bypassing the frozen process's page tables!
                        struct task_struct *deputy = NULL;
                        rcu_read_lock(); deputy = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (deputy) get_task_struct(deputy); rcu_read_unlock();
                        if (deputy) {
                            mmap_read_lock(deputy->mm);
                            struct vm_area_struct *vma; VMA_ITERATOR(vmi, deputy->mm, 0);
                            for_each_vma(vmi, vma) {
                                if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name && strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                                    if (vma->vm_file->f_inode->i_ino == shmid) {
                                        
                                        // --- THE DIRECT PHYSICAL WRITE TRICK ---
                                        // Grab the physical page directly from the kernel's page cache!
                                        struct page *page = read_mapping_page(vma->vm_file->f_mapping, offset / PAGE_SIZE, NULL);
                                        if (!IS_ERR(page)) {
                                            void *kaddr = kmap_local_page(page);
                                            memcpy(kaddr, flush_buf, PAGE_SIZE);
                                            kunmap_local(kaddr);
                                            set_page_dirty(page); // Tell the kernel we modified it!
                                            put_page(page);
                                        } else {
                                            mattx_dbg("[MESI_VM1] ERROR: Failed to read shmem physical page!\n");
                                        }
                                        // ---------------------------------------
                                        
                                        break;
                                    }
                                }
                            }
                            mmap_read_unlock(deputy->mm);
                            put_task_struct(deputy);
                        }
                        mattx_dbg("[MESI_VM1] Native Fault: Successfully flushed dirty data from PID %u.\n", owner_pid);
                    } else {
                        // VM2 answers an error when it holds nothing dirty (RAM is current) - or when this races with
                        // its own write-acquire: the directory is downgraded below either way. Never silent again.
                        mattx_dbg("[MESI_VM1] Native Fault: FLUSH from PID %u failed (err %d). Page %lu is downgraded anyway\n",
                                  owner_pid, flush_err, page_idx);
                    }

                    spin_lock(&mattx_dsm_lock);
                    dir = mattx_dsm_dir_lookup(ipc_ns, shmid, page_idx);
                    if (dir) {
                        dir->page_state[page_idx] = MATTX_PAGE_SHARED;
                        dir->page_owner_pid[page_idx] = 0;
                        mattx_dsm_mask_clear(dir, page_idx);
                    }
                    spin_unlock(&mattx_dsm_lock);
                }
                kfree(flush_buf);
            }
        }
    }

    // 2. INVALIDATE IF WRITE
    if (is_write && dir_found) {
        u64 local_shared_mask[MAX_NODES / 64];

        memset(local_shared_mask, 0, sizeof(local_shared_mask));
        spin_lock(&mattx_dsm_lock);
        dir = mattx_dsm_dir_lookup(ipc_ns, shmid, page_idx);
        if (dir) {
            u64 *mask = mattx_dsm_mask(dir, page_idx);

            if (mask)
                memcpy(local_shared_mask, mask, sizeof(local_shared_mask));
            dir->page_state[page_idx] = MATTX_PAGE_EXCLUSIVE;
            dir->page_owner_pid[page_idx] = 0; // 0 means VM1 owns it!
            mattx_dsm_mask_clear(dir, page_idx);
        }
        spin_unlock(&mattx_dsm_lock);
        if (mattx_mesi_atomic())
            mattx_dbg("[MESI_VM1] Atomic: Native write on Page %lu of SHMID %u -> EXCLUSIVE(VM1), invalidating the sharers\n",
                      page_idx, shmid);

        // The Invalidates go out WITHOUT the spinlock: mattx_comm_send() sleeps on its mutex
        mattx_inv_send(local_shared_mask, ipc_ns, 0, shmid, offset, &ack, "Native Fault: ");
    }

    // P3: the native writer is resumed only when no sharer can read its old copy any more
    mattx_inv_wait(&ack, shmid, offset);

    mattx_dsm_txn_end(txn);

    // Wake up the native process to retry the fault!
    struct task_struct *native_task = NULL;
    rcu_read_lock(); native_task = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (native_task) get_task_struct(native_task); rcu_read_unlock();
    if (native_task) {
        mattx_dbg("[MESI_VM1] Native Fault resolved. Waking PID %d to retry.\n", rpc->local_pid);
        mattx_wake(native_task);
        put_task_struct(native_task);
    }
    
    kfree(rpc);
}

void mattx_schedule_vm1_sync(pid_t pid, u32 ipc_ns, u32 shmid, unsigned long offset, bool is_write) {
    struct mattx_vm1_sync_work *rpc = kmalloc(sizeof(*rpc), GFP_ATOMIC);
    if (rpc) {
        INIT_WORK(&rpc->work, mattx_vm1_shm_sync_kworker);
        rpc->local_pid = pid;
        rpc->ipc_ns = ipc_ns;
        rpc->shmid = shmid;
        rpc->offset = offset;
        rpc->is_write = is_write;
        schedule_work(&rpc->work);
    }
}











// ###############################################################################
// MattxFS VFS RPC (VM2)
// ###############################################################################


// This context helps us catch the filenames as the kernel reads the local disk
struct mattx_readdir_ctx {
    struct dir_context ctx;
    struct mattx_vfs_readdir_reply *reply;
};

// The kernel calls this for every file it finds on the hard drive!
// 1. Update the filldir actor to save the offset:
static bool mattx_filldir(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type) {
    struct mattx_readdir_ctx *mctx = container_of(ctx, struct mattx_readdir_ctx, ctx);
    struct mattx_vfs_readdir_reply *reply = mctx->reply;

    if (reply->entry_count >= 20) return false; 

    if (namlen > NAME_MAX) namlen = NAME_MAX;       // name[] holds NAME_MAX + NUL: a name is never cut (it would not exist any more)
    
    reply->entries[reply->entry_count].ino = ino;
    reply->entries[reply->entry_count].offset = offset; // FIXED: Save the offset!
    reply->entries[reply->entry_count].type = d_type;
    memcpy(reply->entries[reply->entry_count].name, name, namlen);
    reply->entries[reply->entry_count].name[namlen] = '\0';
    
    reply->entry_count++;
    return true;
}


// --- API FOR MATTXFS.KO ---
int mattx_rpc_vfs_getattr_flags(int node_id, const char *path, struct kstat *stat_out, u32 flags) {
    int i, slot = -1;
    u64 req_id;
    struct mattx_vfs_getattr_req req;

    bool is_local_hpc = (config_hpc_local_libs && is_hpc_local_lib(path));

    // The Local Fast-Path (With Chroot Escape!) ---
    if (node_id == my_node_id || is_local_hpc) {
        struct fs_struct *old_fs = NULL;
        
        if (is_local_hpc && node_id != my_node_id && balancer_thread) {
            old_fs = current->fs;
            task_lock(balancer_thread);
            current->fs = balancer_thread->fs;
            task_unlock(balancer_thread);
        }

        struct path local_path;
        int err = kern_path(path, (flags & MATTX_GETATTR_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &local_path);
        if (!err) {
            err = vfs_getattr(&local_path, stat_out, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
            path_put(&local_path);
        }
        
        if (old_fs) {
            current->fs = old_fs;
        }
        return err;
    }

    // If it's not local, it must be a connected remote node!
    if (!cluster_map[node_id]) return -ENOTCONN;

    // 1. Find an empty slot and generate a Request ID
    spin_lock(&vfs_rpc_lock);
    for (i = 0; i < MAX_VFS_RPC; i++) {
        if (!vfs_rpc_registry[i].in_use) {
            slot = i;
            vfs_rpc_registry[i].in_use = true;
            req_id = next_req_id++;
            vfs_rpc_registry[i].req_id = req_id;
            vfs_rpc_registry[i].done = false;
            init_waitqueue_head(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);

    if (slot == -1) return -EBUSY;

    // 2. Send the request
    memset(&req, 0, sizeof(req));
    req.req_id = req_id;
    req.flags = flags;
    strscpy_pad(req.path, path, sizeof(req.path));
    mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_GETATTR_REQ, &req, sizeof(req));

    // 3. Sleep until the reply arrives!
    int waited = wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);

    // 4. Collect the results. A signal is not a result: the slot still holds whatever an earlier request left in it
    int err = waited ? -ERESTARTSYS : vfs_rpc_registry[slot].error;
    if (err == 0 && stat_out) {
        *stat_out = vfs_rpc_registry[slot].stat;
    }

    // 5. Free the slot
    spin_lock(&vfs_rpc_lock);
    vfs_rpc_registry[slot].in_use = false;
    spin_unlock(&vfs_rpc_lock);

    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_getattr_flags);

// stat(): a symlink is followed
int mattx_rpc_vfs_getattr(int node_id, const char *path, struct kstat *stat_out) {
    return mattx_rpc_vfs_getattr_flags(node_id, path, stat_out, 0);
}
EXPORT_SYMBOL(mattx_rpc_vfs_getattr);

// --- API FOR MATTXFS.KO ---
int mattx_rpc_vfs_readdir(int node_id, const char *path, u64 *offset, struct mattx_dirent *entries, u32 *out_count) {
    int i, slot = -1;
    u64 req_id;
    struct mattx_vfs_readdir_req req;

    // --- The Local Fast-Path! ---
    if (node_id == my_node_id) {
        struct file *f = filp_open(path, O_RDONLY | O_DIRECTORY, 0);
        if (IS_ERR(f)) return PTR_ERR(f);
        
        // Allocate on the Heap!
        struct mattx_vfs_readdir_reply *local_reply = kzalloc(sizeof(*local_reply), GFP_KERNEL);
        if (!local_reply) { fput(f); return -ENOMEM; }
        
        f->f_pos = *offset; // Fast-forward the kernel's file pointer!
        
        struct mattx_readdir_ctx mctx = {
            .ctx.actor = mattx_filldir,
            .ctx.pos = f->f_pos,
            .reply = local_reply,
        };
        
        iterate_dir(f, &mctx.ctx);
        
        *offset = mctx.ctx.pos; 
        *out_count = local_reply->entry_count;
        memcpy(entries, local_reply->entries, local_reply->entry_count * sizeof(struct mattx_dirent));
        
        kfree(local_reply);
        fput(f);
        return 0;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;

    spin_lock(&vfs_rpc_lock);
    for (i = 0; i < MAX_VFS_RPC; i++) {
        if (!vfs_rpc_registry[i].in_use) {
            slot = i;
            vfs_rpc_registry[i].in_use = true;
            req_id = next_req_id++;
            vfs_rpc_registry[i].req_id = req_id;
            vfs_rpc_registry[i].done = false;
            vfs_rpc_registry[i].dirents = entries; // Point to MattXFS's buffer
            init_waitqueue_head(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);

    if (slot == -1) return -EBUSY;

    req.req_id = req_id;
    req.offset = *offset;
    strscpy_pad(req.path, path, sizeof(req.path));
    mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_READDIR_REQ, &req, sizeof(req));

    wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);

    int err = vfs_rpc_registry[slot].error;
    if (err == 0) {
        *offset = vfs_rpc_registry[slot].new_offset;
        *out_count = vfs_rpc_registry[slot].dirent_count;
    }

    spin_lock(&vfs_rpc_lock);
    vfs_rpc_registry[slot].in_use = false;
    spin_unlock(&vfs_rpc_lock);

    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_readdir);


// --- API FOR MATTXFS.KO (OPEN, READ, WRITE, CLOSE, LSEEK, FSYNC) ---

int mattx_rpc_vfs_open(int node_id, const char *path, int flags, int mode, int *remote_fd) {
    int i, slot = -1;
    int err;
    struct mattx_ticket *t;
    struct mattx_vfs_open_req req;

    bool is_local_hpc = (mattx_vfs_open_node(node_id, path) != node_id);     // 0050a: one decision point

    // The Local Fast-Path (With Chroot Escape!) ---
    if (node_id == my_node_id || is_local_hpc) {
        struct fs_struct *old_fs = NULL;
        
        // If we are on VM2 (chrooted) and using the HPC fast-path, borrow the host's root!
        if (is_local_hpc && node_id != my_node_id && balancer_thread) {
            old_fs = current->fs;
            task_lock(balancer_thread);
            current->fs = balancer_thread->fs;
            task_unlock(balancer_thread);
        }

        struct file *f = filp_open(path, flags, mode);
        
        // Restore the chroot!
        if (old_fs) {
            current->fs = old_fs;
        }

        if (IS_ERR(f)) return PTR_ERR(f);
        
        spin_lock(&mfs_file_lock);
        for (i = 0; i < MAX_EXPORT_FILES; i++) {
            if (mfs_open_files[i] == NULL) {
                mfs_open_files[i] = f;
                mfs_open_owner[i] = my_node_id;
                *remote_fd = i;
                slot = i;
                break;
            }
        }
        spin_unlock(&mfs_file_lock);
        
        if (slot == -1) {
            fput(f);
            return -ENFILE;
        }
        return 0;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;
    if (strlen(path) >= sizeof(req.path)) return -ENAMETOOLONG;     // never open a silently truncated name

    // The thread that opens waits on its own ticket (issue #67, P2): an open that blocks at the home node (a FIFO
    // without partner) can be interrupted, the home node is told to give up (generic CANCEL), and the slot
    // registry is no longer involved. The ticket id travels in req_id. orig_pid 0: the caller of an open on a
    // MattXFS mount is not necessarily a guest process, and the ticket is identified by its id and home node.
    t = mattx_ticket_add(0, node_id, 0);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.req_id = t->req_id;
    req.flags = flags;
    req.mode = mode;
    // Grab the identity of the user typing the command! ---
    req.uid = from_kuid(&init_user_ns, current_fsuid());
    req.gid = from_kgid(&init_user_ns, current_fsgid());
    strscpy_pad(req.path, path, sizeof(req.path));

    mattx_dbg("[VFS] OPEN '%s' on Node %d as req %u. Sleeping...\n", req.path, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_OPEN_REQ, &req, sizeof(req)) < 0) {
        err = -EIO;
        goto out;
    }

    // Interrupted (signal, freeze of a migration or recall): the wait cancels the request and still hands back the
    // file if the home node had already opened it; otherwise nothing was opened and the syscall is restarted
    // (-ERESTARTSYS, like a FIFO open and the MattXFS read: a migration or recall must not show the app an EINTR).
    // The slot of the old code answered the stale error of its previous user in that case.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        err = (int)mattx_ticket_errno(-EINTR);          // 0040a: -ERESTARTSYS only if a signal / task_work is pending
    } else if (t->retval >= 0) {
        *remote_fd = (int)t->retval;
        err = 0;
    } else {
        err = (int)mattx_ticket_errno(t->retval);       // 0040a: the final answer of a cancelled open is -EINTR: restart
    }

out:
    mattx_ticket_del(t);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_open);

ssize_t mattx_rpc_vfs_read(int node_id, int remote_fd, void *buf, size_t count, loff_t *pos) {
    struct mattx_ticket *t;
    struct mattx_vfs_read_req req;
    ssize_t bytes_read = -EIO;

    // --- NEW: The Local Fast-Path! ---
    if (node_id == my_node_id) {
        struct file *f = NULL;
        f = mattx_mfs_slot_get(remote_fd, my_node_id, "READ");
        
        if (!f) return -EBADF;
        bytes_read = kernel_read(f, buf, count, pos);
        fput(f);
        return bytes_read;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;
    if (!count) return 0;
    if (count > MATTX_VFS_READ_MAX) count = MATTX_VFS_READ_MAX;     // a short read is fine

    // The thread that reads waits on its own ticket (issue #67, P3): a read that blocks at the home node (a FIFO
    // without data) can be interrupted, the home node is told to give up (generic CANCEL), and the receiver kthread
    // of the home node never blocks in it. The ticket id travels in req_id, orig_pid is 0 (see mattx_rpc_vfs_open()).
    t = mattx_ticket_add(0, node_id, count);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.req_id = t->req_id;
    req.remote_fd = remote_fd;
    req.count = count;
    req.pos = *pos;

    mattx_dbg("[VFS] READ %zu bytes at %lld of fd %d on Node %d as req %u. Sleeping...\n", count, (long long)*pos, remote_fd, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_READ_REQ, &req, sizeof(req)) < 0) {
        bytes_read = -EIO;
        goto out;
    }

    // Interrupted (signal, freeze of a migration or recall): the wait cancels the request and still hands back the
    // bytes the home node had already consumed; otherwise nothing was read and the syscall is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        bytes_read = mattx_ticket_errno(-EINTR);        // 0040a: -ERESTARTSYS only if a signal / task_work is pending
        goto out;
    }

    bytes_read = mattx_ticket_errno(t->retval);         // 0040a: the final answer of a cancelled read is -EINTR: restart
    if (bytes_read > 0) {
        if (!t->data || (size_t)bytes_read > t->data_len || (size_t)bytes_read > count) {
            bytes_read = -EIO;      // never copy more than was asked for
        } else {
            memcpy(buf, t->data, bytes_read);
            *pos += bytes_read;
        }
    }

out:
    mattx_ticket_del(t);
    return bytes_read;
}
EXPORT_SYMBOL(mattx_rpc_vfs_read);

// read() for the page cache of a mmap (0032a): the same request, but a signal does not abort it (see mattx_ticket_wait_killable)
ssize_t mattx_rpc_vfs_read_mmap(int node_id, int remote_fd, void *buf, size_t count, loff_t *pos) {
    struct mattx_ticket *t;
    struct mattx_vfs_read_req req;
    ssize_t bytes_read = -EIO;

    if (node_id == my_node_id)
        return mattx_rpc_vfs_read(node_id, remote_fd, buf, count, pos);       // the local fast path: kernel_read(), no wait

    if (node_id < 0 || node_id >= MAX_NODES || !cluster_map[node_id]) return -ENOTCONN;
    if (!count) return 0;
    if (count > MATTX_VFS_READ_MAX) count = MATTX_VFS_READ_MAX;

    t = mattx_ticket_add(0, node_id, count);
    if (!t) return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.req_id = t->req_id;
    req.remote_fd = remote_fd;
    req.count = count;
    req.pos = *pos;

    mattx_dbg("[VFS] READ(mmap) %zu bytes at %lld of fd %d on Node %d as req %u. Sleeping...\n", count, (long long)*pos, remote_fd, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_READ_REQ, &req, sizeof(req)) < 0) {
        bytes_read = -EIO;
        goto out;
    }
    if (mattx_ticket_wait_killable(t)) {
        bytes_read = -EINTR;                    // the process is being killed
        goto out;
    }

    bytes_read = t->retval;
    if (bytes_read > 0) {
        if (!t->data || (size_t)bytes_read > t->data_len || (size_t)bytes_read > count) {
            bytes_read = -EIO;
        } else {
            memcpy(buf, t->data, bytes_read);
            *pos += bytes_read;
        }
    }
out:
    mattx_ticket_del(t);
    return bytes_read;
}
EXPORT_SYMBOL(mattx_rpc_vfs_read_mmap);

ssize_t mattx_rpc_vfs_write(int node_id, int remote_fd, const void *buf, size_t count, loff_t *pos) {
    struct mattx_ticket *t;
    struct mattx_vfs_write_req *req;
    size_t payload_size;
    ssize_t bytes_written = -EIO;

    // --- NEW: The Local Fast-Path! ---
    if (node_id == my_node_id) {
        struct file *f = NULL;
        f = mattx_mfs_slot_get(remote_fd, my_node_id, "WRITE");
        
        if (!f) return -EBADF;
        bytes_written = kernel_write(f, buf, count, pos);
        fput(f);
        return bytes_written;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;
    if (!count) return 0;
    if (count > MATTX_VFS_WRITE_MAX) count = MATTX_VFS_WRITE_MAX;   // the write fop asks chunk by chunk

    payload_size = sizeof(*req) + count;
    req = kvmalloc(payload_size, GFP_KERNEL);
    if (!req) return -ENOMEM;

    // The thread that writes waits on its own ticket (issue #67, P3): a write that blocks at the home node (a full
    // pipe) can be interrupted, the home node is told to give up (generic CANCEL), and the receiver kthread of the
    // home node never blocks in it. The ticket id travels in req_id, orig_pid is 0 (see mattx_rpc_vfs_open()).
    t = mattx_ticket_add(0, node_id, 0);
    if (!t) {
        kvfree(req);
        return -ENOMEM;
    }

    memset(req, 0, sizeof(*req));
    req->req_id = t->req_id;
    req->remote_fd = remote_fd;
    req->count = count;
    req->pos = *pos;
    memcpy(req->data, buf, count);

    mattx_dbg("[VFS] WRITE %zu bytes at %lld of fd %d on Node %d as req %u. Sleeping...\n", count, (long long)*pos, remote_fd, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_WRITE_REQ, req, payload_size) < 0) {
        kvfree(req);
        bytes_written = -EIO;
        goto out;
    }
    kvfree(req);

    // Interrupted (signal, freeze of a migration or recall): the wait cancels the request and still hands back the
    // bytes the home node had already written; otherwise nothing was written and the syscall is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        bytes_written = mattx_ticket_errno(-EINTR);     // 0040a: -ERESTARTSYS only if a signal / task_work is pending
        goto out;
    }

    bytes_written = mattx_ticket_errno(t->retval);      // 0040a: the final answer of a cancelled write is -EINTR: restart
    if (bytes_written > 0) {
        if ((size_t)bytes_written > count)
            bytes_written = -EIO;       // more than was sent: protocol error
        else
            *pos += bytes_written;
    }

out:
    mattx_ticket_del(t);
    return bytes_written;
}
EXPORT_SYMBOL(mattx_rpc_vfs_write);

loff_t mattx_rpc_vfs_llseek(int node_id, int remote_fd, loff_t offset, int whence) {
    int i, slot = -1;
    u64 req_id;
    struct mattx_vfs_lseek_req req;
    loff_t ret_offset = -EIO;

    // --- NEW: The Local Fast-Path! ---
    if (node_id == my_node_id) {
        struct file *f = NULL;
        f = mattx_mfs_slot_get(remote_fd, my_node_id, "LSEEK");
        
        if (!f) return -EBADF;
        ret_offset = vfs_llseek(f, offset, whence);
        fput(f);
        return ret_offset;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;

    spin_lock(&vfs_rpc_lock);
    for (i = 0; i < MAX_VFS_RPC; i++) {
        if (!vfs_rpc_registry[i].in_use) {
            slot = i;
            vfs_rpc_registry[i].in_use = true;
            req_id = next_req_id++;
            vfs_rpc_registry[i].req_id = req_id;
            vfs_rpc_registry[i].done = false;
            init_waitqueue_head(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);

    if (slot == -1) return -EBUSY;

    req.req_id = req_id;
    req.remote_fd = remote_fd;
    req.offset = offset;
    req.whence = whence;
    mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_LSEEK_REQ, &req, sizeof(req));

    wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);

    if (vfs_rpc_registry[slot].error == 0) {
        ret_offset = vfs_rpc_registry[slot].ret_offset;
    } else {
        ret_offset = vfs_rpc_registry[slot].error;
    }

    spin_lock(&vfs_rpc_lock);
    vfs_rpc_registry[slot].in_use = false;
    spin_unlock(&vfs_rpc_lock);

    return ret_offset;
}
EXPORT_SYMBOL(mattx_rpc_vfs_llseek);

int mattx_rpc_vfs_fsync(int node_id, int remote_fd, loff_t start, loff_t end, int datasync) {
    int i, slot = -1;
    u64 req_id;
    struct mattx_vfs_fsync_req req;
    int err = -EIO;

    // --- NEW: The Local Fast-Path! ---
    if (node_id == my_node_id) {
        struct file *f = NULL;
        f = mattx_mfs_slot_get(remote_fd, my_node_id, "FSYNC");
        
        if (!f) return -EBADF;
        err = vfs_fsync_range(f, start, end, datasync);
        fput(f);
        return err;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;

    spin_lock(&vfs_rpc_lock);
    for (i = 0; i < MAX_VFS_RPC; i++) {
        if (!vfs_rpc_registry[i].in_use) {
            slot = i;
            vfs_rpc_registry[i].in_use = true;
            req_id = next_req_id++;
            vfs_rpc_registry[i].req_id = req_id;
            vfs_rpc_registry[i].done = false;
            init_waitqueue_head(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);

    if (slot == -1) return -EBUSY;

    req.req_id = req_id;
    req.remote_fd = remote_fd;
    req.start = start;
    req.end = end;
    req.datasync = datasync;
    mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_FSYNC_REQ, &req, sizeof(req));

    wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);

    // Woken by a signal (or the freeze of a migration) and not by the reply: the slot holds no result yet, the
    // syscall is restarted (-ERESTARTSYS, so a migration or recall does not show the app an EINTR; a late reply
    // finds no slot with its req_id any more and is dropped).
    spin_lock(&vfs_rpc_lock);
    err = vfs_rpc_registry[slot].done ? vfs_rpc_registry[slot].error : -ERESTARTSYS;
    vfs_rpc_registry[slot].in_use = false;
    spin_unlock(&vfs_rpc_lock);

    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_fsync);

int mattx_rpc_vfs_unlink(int node_id, const char *path) {
    int i, slot = -1;
    u64 req_id;
    struct mattx_sys_unlink_req req;
    int err = -EIO;

    if (node_id == my_node_id) {
        // The Perfect VFS Dance (Local) ---
        // The Reverse Lookup (Local) ---
        struct path victim_path;
        err = kern_path(path, 0, &victim_path);
        if (!err) {
            struct dentry *parent = dget_parent(victim_path.dentry);
            struct inode *dir = parent->d_inode;
            
            err = mnt_want_write(victim_path.mnt);
            if (!err) {
                inode_lock_nested(dir, I_MUTEX_PARENT);
                
                // Double check the file wasn't moved while we were locking!
                if (victim_path.dentry->d_parent == parent && d_is_positive(victim_path.dentry)) {
                    err = vfs_unlink(mnt_idmap(victim_path.mnt), dir, victim_path.dentry, NULL);
                    if (err) printk(KERN_ERR "MattXFS:[LOCAL] vfs_unlink failed: %d\n", err);
                } else {
                    err = -ENOENT;
                }
                
                inode_unlock(dir);
                mnt_drop_write(victim_path.mnt);
            } else {
                printk(KERN_ERR "MattXFS:[LOCAL] mnt_want_write failed: %d\n", err);
            }
            dput(parent);
            path_put(&victim_path);
        }
        return err;
    }

    if (!cluster_map[node_id]) return -ENOTCONN;

    spin_lock(&vfs_rpc_lock);
    for (i = 0; i < MAX_VFS_RPC; i++) {
        if (!vfs_rpc_registry[i].in_use) {
            slot = i;
            vfs_rpc_registry[i].in_use = true;
            req_id = next_req_id++;
            vfs_rpc_registry[i].req_id = req_id;
            vfs_rpc_registry[i].done = false;
            init_waitqueue_head(&vfs_rpc_registry[i].wq);
            break;
        }
    }
    spin_unlock(&vfs_rpc_lock);

    if (slot == -1) return -EBUSY;

    memset(&req, 0, sizeof(req));
    req.req_id = req_id;
    // Grab the identity! ---
    req.uid = from_kuid(&init_user_ns, current_fsuid());
    req.gid = from_kgid(&init_user_ns, current_fsgid());
    strscpy_pad(req.path, path, sizeof(req.path));
    mattx_comm_send(cluster_map[node_id], MATTX_MSG_SYS_UNLINK_REQ, &req, sizeof(req));

    wait_event_interruptible(vfs_rpc_registry[slot].wq, vfs_rpc_registry[slot].done);

    err = vfs_rpc_registry[slot].error;

    spin_lock(&vfs_rpc_lock);
    vfs_rpc_registry[slot].in_use = false;
    spin_unlock(&vfs_rpc_lock);

    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_unlink);


void mattx_rpc_vfs_close(int node_id, int remote_fd) {
    // The Local Fast-Path! ---
    if (node_id == my_node_id) {
        struct file *f_to_close = NULL;
        
        f_to_close = mattx_mfs_slot_take(remote_fd, my_node_id, "CLOSE (local)");
        
        // Call fput safely OUTSIDE the spinlock!
        if (f_to_close) {
            fput(f_to_close);
        }
        return;
    }

    struct mattx_vfs_close_req req;
    if (cluster_map[node_id]) {
        req.remote_fd = remote_fd;
        mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_CLOSE_REQ, &req, sizeof(req));
    }
}
EXPORT_SYMBOL(mattx_rpc_vfs_close);


// --- NETWORK HANDLERS ---

// Node 2 receives the request, reads its local hard drive, and replies!
static void handle_vfs_getattr_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_getattr_req *req = payload;
        struct mattx_vfs_getattr_reply reply;
        struct path path;
        struct kstat stat;
        int err;

        memset(&reply, 0, sizeof(reply));
        reply.req_id = req->req_id;

        // Safely look up the file on the local Ext4 disk
        err = kern_path(req->path, (req->flags & MATTX_GETATTR_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &path);
        if (!err) {
            err = vfs_getattr(&path, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
            if (!err) {
                reply.mode = stat.mode;
                reply.size = stat.size;
                reply.blocks = stat.blocks;
                reply.blksize = stat.blksize;
                reply.uid = from_kuid_munged(current_user_ns(), stat.uid);
                reply.gid = from_kgid_munged(current_user_ns(), stat.gid);
                reply.nlink = stat.nlink;
                reply.ino = stat.ino;
                reply.atime_sec = stat.atime.tv_sec;
                reply.atime_nsec = stat.atime.tv_nsec;
                reply.mtime_sec = stat.mtime.tv_sec;
                reply.mtime_nsec = stat.mtime.tv_nsec;
                reply.ctime_sec = stat.ctime.tv_sec;
                reply.ctime_nsec = stat.ctime.tv_nsec;
            }
            path_put(&path);
        }
        reply.error = err;

        if (cluster_map[hdr->sender_id]) {
            mattx_comm_send(cluster_map[hdr->sender_id], MATTX_MSG_VFS_GETATTR_REPLY, &reply, sizeof(reply));
        }
    }
}

// Node 1 receives the reply and wakes up the sleeping MattXFS thread!
static void handle_vfs_getattr_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload && hdr->length >= sizeof(struct mattx_vfs_getattr_reply)) {
        struct mattx_vfs_getattr_reply *reply = payload;
        int i;

        spin_lock(&vfs_rpc_lock);
        for (i = 0; i < MAX_VFS_RPC; i++) {
            if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
                vfs_rpc_registry[i].error = reply->error;
                if (reply->error == 0) {
                    vfs_rpc_registry[i].stat.mode = reply->mode;
                    vfs_rpc_registry[i].stat.size = reply->size;
                    vfs_rpc_registry[i].stat.blocks = reply->blocks;
                    vfs_rpc_registry[i].stat.blksize = reply->blksize;
                    vfs_rpc_registry[i].stat.uid = make_kuid(current_user_ns(), reply->uid);
                    vfs_rpc_registry[i].stat.gid = make_kgid(current_user_ns(), reply->gid);
                    vfs_rpc_registry[i].stat.nlink = reply->nlink;
                    vfs_rpc_registry[i].stat.ino = reply->ino;
                    vfs_rpc_registry[i].stat.atime.tv_sec = reply->atime_sec;
                    vfs_rpc_registry[i].stat.atime.tv_nsec = reply->atime_nsec;
                    vfs_rpc_registry[i].stat.mtime.tv_sec = reply->mtime_sec;
                    vfs_rpc_registry[i].stat.mtime.tv_nsec = reply->mtime_nsec;
                    vfs_rpc_registry[i].stat.ctime.tv_sec = reply->ctime_sec;
                    vfs_rpc_registry[i].stat.ctime.tv_nsec = reply->ctime_nsec;
                }
                vfs_rpc_registry[i].done = true;
                wake_up_interruptible(&vfs_rpc_registry[i].wq);
                break;
            }
        }
        spin_unlock(&vfs_rpc_lock);
    }
}

static void handle_vfs_readdir_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_readdir_req *req = payload;
        // FIXED: Allocate on the Heap!
        struct mattx_vfs_readdir_reply *reply = kzalloc(sizeof(*reply), GFP_KERNEL);
        struct file *f;

        if (!reply) return;
        reply->req_id = req->req_id;

        f = filp_open(req->path, O_RDONLY | O_DIRECTORY, 0);
        if (!IS_ERR(f)) {
            f->f_pos = req->offset; // FIXED: Fast-forward the kernel's file pointer!
            
            struct mattx_readdir_ctx mctx = {
                .ctx.actor = mattx_filldir,
                .ctx.pos = f->f_pos,
                .reply = reply,
            };
            
            iterate_dir(f, &mctx.ctx);
            reply->new_offset = mctx.ctx.pos;
            fput(f);
            reply->error = 0;
        } else {
            reply->error = PTR_ERR(f);
        }

        if (cluster_map[hdr->sender_id]) {
            mattx_comm_send(cluster_map[hdr->sender_id], MATTX_MSG_VFS_READDIR_REPLY, reply, sizeof(*reply));
        }
        kfree(reply);
    }
}

static void handle_vfs_readdir_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_readdir_reply *reply = payload;
        // The block holds 20 entries: never trust the count of the wire, and a short message (another build) is an error
        bool short_msg = hdr->length < sizeof(*reply);
        u32 count = short_msg ? 0 : min_t(u32, reply->entry_count, ARRAY_SIZE(reply->entries));
        int i;

        spin_lock(&vfs_rpc_lock);
        for (i = 0; i < MAX_VFS_RPC; i++) {
            if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
                vfs_rpc_registry[i].error = short_msg ? -EIO : reply->error;
                if (!short_msg && reply->error == 0) {
                    vfs_rpc_registry[i].new_offset = reply->new_offset;
                    vfs_rpc_registry[i].dirent_count = count;
                    if (vfs_rpc_registry[i].dirents && count > 0) {
                        memcpy(vfs_rpc_registry[i].dirents, reply->entries, count * sizeof(struct mattx_dirent));
                    }
                }
                vfs_rpc_registry[i].done = true;
                wake_up_interruptible(&vfs_rpc_registry[i].wq);
                break;
            }
        }
        spin_unlock(&vfs_rpc_lock);
    }
}

// --- VFS NETWORK HANDLERS ---

/*
 * VFS_OPEN_REQ (open() on a MattXFS file): the open runs in its own kworker on mattx_wait_wq and is
 * CANCELLABLE (issue #67, P2). It used to run right here, in the receiver kthread of the link: the open of a
 * FIFO that has no partner yet (or any slow open) stalled every message from that node. The request id is the
 * ticket id of the Surrogate thread; it is also what the generic CANCEL names (orig_pid 0). One reply.
 */
struct mattx_vfs_open_kworker_ctx { struct work_struct work; struct mattx_vfs_open_req req; int target_node; };

static void mattx_vfs_open_reply_send(int node, u64 req_id, int remote_fd, int error)
{
    struct mattx_vfs_open_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.remote_fd = remote_fd;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_OPEN_REPLY, &reply, sizeof(reply));
}

static void mattx_vfs_open_kworker(struct work_struct *work) {
    struct mattx_vfs_open_kworker_ctx *ctx = container_of(work, struct mattx_vfs_open_kworker_ctx, work);
    struct mattx_vfs_open_req *req = &ctx->req;
    struct cred *cred;
    struct file *f;
    bool abandoned = false;
    int i, fd_slot = -1;
    int error;

    req->path[sizeof(req->path) - 1] = '\0';

    // Put on the mask of the remote user! ---
    cred = prepare_creds();
    if (!cred) {
        error = -ENOMEM;
        f = ERR_PTR(error);
    } else {
        cred->uid = make_kuid(&init_user_ns, req->uid);
        cred->euid = cred->uid;
        cred->fsuid = cred->uid;
        cred->gid = make_kgid(&init_user_ns, req->gid);
        cred->egid = cred->gid;
        cred->fsgid = cred->gid;

        mattx_dbg("[VFS] OPEN '%s' (req %llu) from Node %d. Opening (kworker)...\n", req->path, req->req_id, ctx->target_node);
        f = mattx_open_cancellable(req->path, req->flags, req->mode, cred,
                                   ctx->target_node, 0, (u32)req->req_id, &abandoned);
        put_cred(cred);
    }

    if (IS_ERR(f)) {
        error = PTR_ERR(f);
    } else if (abandoned) {
        fput(f);
        error = -EINTR;
    } else {
        spin_lock(&mfs_file_lock);
        for (i = 0; i < MAX_EXPORT_FILES; i++) {
            if (mfs_open_files[i] == NULL) {
                mfs_open_files[i] = f;
                mfs_open_owner[i] = ctx->target_node;
                fd_slot = i;
                break;
            }
        }
        spin_unlock(&mfs_file_lock);

        if (fd_slot != -1) {
            error = 0;
        } else {
            fput(f);
            error = -ENFILE;
        }
    }

    if (abandoned) {
        mattx_dbg("[VFS] OPEN '%s' (req %llu): nobody left to answer, reply dropped\n", req->path, req->req_id);
    } else {
        mattx_dbg("[VFS] OPEN '%s' (req %llu) done: slot %d, error %d\n", req->path, req->req_id, fd_slot, error);
        mattx_vfs_open_reply_send(ctx->target_node, req->req_id, fd_slot, error);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_open_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_open_req *req = payload;
    struct mattx_vfs_open_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] OPEN_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_open_reply_send(hdr->sender_id, req->req_id, -1, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_open_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the request id is the ticket id of the thread that waits (see mattx_rpc_vfs_open()).
static void handle_vfs_open_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_open_reply *reply = payload;
    long retval;

    if (!payload || hdr->length < sizeof(*reply)) return;

    retval = reply->error ? reply->error : reply->remote_fd;
    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, retval, NULL, 0)) {
        mattx_dbg("[VFS] OPEN_REPLY req %llu: nobody waits for it any more\n", reply->req_id);
        // The thread gave up for good and nobody will claim the file the home node opened for it:
        // close it there instead of leaking the slot.
        if (reply->error == 0 && reply->remote_fd >= 0) {
            struct mattx_vfs_close_req close_req = { .remote_fd = reply->remote_fd };

            mattx_comm_send(link, MATTX_MSG_VFS_CLOSE_REQ, &close_req, sizeof(close_req));
        }
    }
}

struct mattx_vfs_read_kworker_ctx { struct work_struct work; struct mattx_vfs_read_req req; int target_node; };

// Sends the one reply of a MattXFS read: the bytes (ret > 0, data) or the error. Never blocks the caller for long.
static void mattx_vfs_read_reply_send(int node, u64 req_id, const void *data, ssize_t ret)
{
    struct mattx_link *link = READ_ONCE(cluster_map[node]);
    struct mattx_vfs_read_reply head;
    struct mattx_vfs_read_reply *reply;
    size_t n = (ret > 0 && data) ? (size_t)ret : 0;

    if (!link)
        return;

    if (!n) {
        memset(&head, 0, sizeof(head));
        head.req_id = req_id;
        head.bytes_read = ret < 0 ? 0 : ret;
        head.error = ret < 0 ? (int)ret : 0;
        mattx_comm_send(link, MATTX_MSG_VFS_READ_REPLY, &head, sizeof(head));
        return;
    }

    reply = kvzalloc(sizeof(*reply) + n, GFP_KERNEL);
    if (!reply) {
        memset(&head, 0, sizeof(head));
        head.req_id = req_id;
        head.error = -ENOMEM;
        mattx_comm_send(link, MATTX_MSG_VFS_READ_REPLY, &head, sizeof(head));
        return;
    }
    reply->req_id = req_id;
    reply->bytes_read = ret;
    reply->error = 0;
    memcpy(reply->data, data, n);
    mattx_comm_send(link, MATTX_MSG_VFS_READ_REPLY, reply, sizeof(*reply) + n);
    kvfree(reply);
}

struct mattx_vfs_read_blk_arg { struct file *f; void *buf; size_t count; loff_t pos; };

// Runs in the Engine 2 helper: the read of a FIFO / pipe / tty sleeps interruptibly until data or a signal arrives.
static long mattx_vfs_read_blk_fn(void *p)
{
    struct mattx_vfs_read_blk_arg *a = p;
    loff_t pos = a->pos;
    ssize_t r = kernel_read(a->f, a->buf, a->count, &pos);

    if (r == -ERESTARTSYS || r == -ERESTARTNOINTR || r == -ERESTARTNOHAND || r == -ERESTART_RESTARTBLOCK)
        r = -EINTR;
    return (long)r;
}

/*
 * MattXFS read at the home node (issue #67, P3). It used to run kernel_read() in the receiver kthread: a read of a
 * FIFO or pipe without data stopped every message of that node, and a bad fd or an out-of-memory was never answered.
 * Now a kworker answers exactly once:
 *  - regular file, directory, block device, or O_NONBLOCK: one plain kernel_read (bounded, cannot park);
 *  - FIFO, pipe, char device, socket (it may sleep): kernel_read in an interruptible Engine 2 helper, watched
 *    every 10 ms for a CANCEL of the Surrogate, an unloading module and a lost link, so the wait is race-free
 *    (no poll-then-read) and bytes that were consumed are never thrown away.
 */
static void mattx_vfs_read_kworker(struct work_struct *work) {
    struct mattx_vfs_read_kworker_ctx *ctx = container_of(work, struct mattx_vfs_read_kworker_ctx, work);
    struct mattx_vfs_read_req *req = &ctx->req;
    u32 id = (u32)req->req_id;
    size_t count = req->count;
    struct file *f = NULL;
    void *buf = NULL;
    ssize_t ret;
    bool abandoned = false;

    if (count > MATTX_VFS_READ_MAX)
        count = MATTX_VFS_READ_MAX;

    f = mattx_mfs_slot_get(req->remote_fd, ctx->target_node, "READ");

    if (!f) {
        ret = -EBADF;
    } else if (!count) {
        ret = 0;
    } else if (mattx_req_take_cancelled(ctx->target_node, 0, id)) {
        mattx_dbg("[VFS] READ (req %u) cancelled by the Surrogate before it started\n", id);
        ret = -EINTR;
    } else {
        buf = kvmalloc(count, GFP_KERNEL);
        if (!buf) {
            ret = -ENOMEM;
        } else {
            umode_t mode = file_inode(f)->i_mode;
            bool may_block = (S_ISFIFO(mode) || S_ISCHR(mode) || S_ISSOCK(mode)) && !(f->f_flags & O_NONBLOCK);

            if (!may_block) {
                loff_t pos = req->pos;

                mattx_dbg("[VFS] READ fd %d count %zu pos %lld (req %u) from Node %d: plain read (kworker)\n",
                          req->remote_fd, count, (long long)req->pos, id, ctx->target_node);
                ret = kernel_read(f, buf, count, &pos);
            } else {
                struct mattx_vfs_read_blk_arg arg = { .f = f, .buf = buf, .count = count, .pos = req->pos };
                struct mattx_blocker *b;
                bool cancelled = false;

                mattx_dbg("[VFS] READ fd %d count %zu (req %u) from Node %d may block (FIFO/pipe/tty): interruptible helper\n",
                          req->remote_fd, count, id, ctx->target_node);
                b = mattx_blocker_start("vfs_read", mattx_vfs_read_blk_fn, &arg);
                if (IS_ERR(b)) {
                    ret = PTR_ERR(b);
                } else {
                    while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
                        if (!cancelled && mattx_req_take_cancelled(ctx->target_node, 0, id)) {
                            mattx_dbg("[VFS] READ (req %u) cancelled by the Surrogate, kicking the helper\n", id);
                            cancelled = true;
                        }
                        if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
                            abandoned = true;
                            cancelled = true;
                        }
                        if (cancelled)
                            mattx_blocker_kick(b);      // every round: a signal that came too early is lost
                    }
                    // A cancel that met a finished read still answers with the bytes: they were consumed
                    ret = (ssize_t)mattx_blocker_finish(b);
                }
            }
        }
    }

    if (abandoned) {
        mattx_dbg("[VFS] READ (req %u): nobody left to answer, reply dropped\n", id);
    } else {
        mattx_dbg("[VFS] READ (req %u) done: %zd\n", id, ret);
        mattx_vfs_read_reply_send(ctx->target_node, req->req_id, buf, ret);
    }

    if (f)
        fput(f);
    kvfree(buf);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_read_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_read_req *req = payload;
    struct mattx_vfs_read_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] READ_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_read_reply_send(hdr->sender_id, req->req_id, NULL, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_read_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the request id is the ticket id of the thread that waits (see mattx_rpc_vfs_read()).
static void handle_vfs_read_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_read_reply *reply = payload;
    size_t n = 0;
    long retval;

    if (!payload || hdr->length < sizeof(*reply)) return;

    if (reply->error) {
        retval = reply->error;
    } else if (reply->bytes_read > 0) {
        // never trust the length of the reply beyond what the message really holds
        if ((size_t)reply->bytes_read > hdr->length - offsetof(struct mattx_vfs_read_reply, data)) {
            retval = -EIO;
        } else {
            retval = reply->bytes_read;
            n = reply->bytes_read;
        }
    } else {
        retval = reply->bytes_read;
    }

    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, retval, n ? reply->data : NULL, n))
        mattx_dbg("[VFS] READ_REPLY req %llu: nobody waits for it any more\n", reply->req_id);
}

struct mattx_vfs_write_kworker_ctx {
    struct work_struct work;
    int target_node;
    struct mattx_vfs_write_req req;     // req.data[] is a flexible array: must stay the LAST member
};

// The one reply of a MattXFS write: the bytes written, or the error
static void mattx_vfs_write_reply_send(int node, u64 req_id, ssize_t ret)
{
    struct mattx_vfs_write_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.bytes_written = ret;
    reply.error = ret < 0 ? (int)ret : 0;
    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_WRITE_REPLY, &reply, sizeof(reply));
}

struct mattx_vfs_write_blk_arg { struct file *f; const void *buf; size_t count; loff_t pos; };

// Runs in the Engine 2 helper: the write to a full FIFO / pipe sleeps interruptibly until room or a signal arrives.
static long mattx_vfs_write_blk_fn(void *p)
{
    struct mattx_vfs_write_blk_arg *a = p;
    loff_t pos = a->pos;
    ssize_t r = kernel_write(a->f, a->buf, a->count, &pos);

    if (r == -ERESTARTSYS || r == -ERESTARTNOINTR || r == -ERESTARTNOHAND || r == -ERESTART_RESTARTBLOCK)
        r = -EINTR;
    return (long)r;
}

/*
 * MattXFS write at the home node (issue #67, P3). It used to run kernel_write() in the receiver kthread: a write to a
 * full FIFO or pipe stopped every message of that node, including the read that would have drained it, and nothing
 * was answered for a bad fd. Now a kworker answers exactly once:
 *  - regular file, directory, block device, or O_NONBLOCK: one plain kernel_write (bounded, cannot park);
 *  - FIFO, pipe, char device, socket (it may sleep): kernel_write in an interruptible Engine 2 helper, watched
 *    every 10 ms for a CANCEL of the Surrogate, an unloading module and a lost link. A write that was interrupted
 *    after it had written some bytes answers with those bytes (the real result), never with an error.
 * The SIGPIPE of a pipe without reader goes to the helper, which ignores it; the Surrogate raises it for the writer.
 */
static void mattx_vfs_write_kworker(struct work_struct *work) {
    struct mattx_vfs_write_kworker_ctx *ctx = container_of(work, struct mattx_vfs_write_kworker_ctx, work);
    struct mattx_vfs_write_req *req = &ctx->req;
    u32 id = (u32)req->req_id;
    size_t count = req->count;
    struct file *f = NULL;
    ssize_t ret;
    bool abandoned = false;

    f = mattx_mfs_slot_get(req->remote_fd, ctx->target_node, "WRITE");

    if (!f) {
        ret = -EBADF;
    } else if (!count) {
        ret = 0;
    } else if (mattx_req_take_cancelled(ctx->target_node, 0, id)) {
        mattx_dbg("[VFS] WRITE (req %u) cancelled by the Surrogate before it started, nothing written\n", id);
        ret = -EINTR;
    } else {
        umode_t mode = file_inode(f)->i_mode;
        bool may_block = (S_ISFIFO(mode) || S_ISCHR(mode) || S_ISSOCK(mode)) && !(f->f_flags & O_NONBLOCK);

        if (!may_block) {
            loff_t pos = req->pos;

            mattx_dbg("[VFS] WRITE fd %d count %zu pos %lld (req %u) from Node %d: plain write (kworker)\n",
                      req->remote_fd, count, (long long)req->pos, id, ctx->target_node);
            ret = kernel_write(f, req->data, count, &pos);
        } else {
            struct mattx_vfs_write_blk_arg arg = { .f = f, .buf = req->data, .count = count, .pos = req->pos };
            struct mattx_blocker *b;
            bool cancelled = false;

            mattx_dbg("[VFS] WRITE fd %d count %zu (req %u) from Node %d may block (FIFO/pipe/tty): interruptible helper\n",
                      req->remote_fd, count, id, ctx->target_node);
            b = mattx_blocker_start("vfs_write", mattx_vfs_write_blk_fn, &arg);
            if (IS_ERR(b)) {
                ret = PTR_ERR(b);
            } else {
                while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
                    if (!cancelled && mattx_req_take_cancelled(ctx->target_node, 0, id)) {
                        mattx_dbg("[VFS] WRITE (req %u) cancelled by the Surrogate, kicking the helper\n", id);
                        cancelled = true;
                    }
                    if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
                        abandoned = true;
                        cancelled = true;
                    }
                    if (cancelled)
                        mattx_blocker_kick(b);      // every round: a signal that came too early is lost
                }
                // A cancel that met a finished (or partly finished) write still answers with the bytes written
                ret = (ssize_t)mattx_blocker_finish(b);
            }
        }
    }

    if (abandoned) {
        mattx_dbg("[VFS] WRITE (req %u): nobody left to answer, reply dropped\n", id);
    } else {
        mattx_dbg("[VFS] WRITE (req %u) done: %zd\n", id, ret);
        mattx_vfs_write_reply_send(ctx->target_node, req->req_id, ret);
    }

    if (f)
        fput(f);
    kvfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_write_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_write_req *req = payload;
    struct mattx_vfs_write_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (req->count > MATTX_VFS_WRITE_MAX || req->count > hdr->length - sizeof(*req)) {
        printk(KERN_ERR "MattX:[VFS] WRITE_REQ %llu malformed (count %zu, message %u bytes)\n",
               req->req_id, req->count, hdr->length);
        mattx_vfs_write_reply_send(hdr->sender_id, req->req_id, -EINVAL);
        return;
    }

    // The receiver kthread runs in process context: a big request may sleep for memory here, it is not atomic
    ctx = kvmalloc(sizeof(*ctx) + req->count, GFP_KERNEL);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] WRITE_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_write_reply_send(hdr->sender_id, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_write_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->count);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the request id is the ticket id of the thread that waits (see mattx_rpc_vfs_write()).
static void handle_vfs_write_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_write_reply *reply = payload;
    long retval;

    if (!payload || hdr->length < sizeof(*reply)) return;

    retval = reply->error ? reply->error : reply->bytes_written;
    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, retval, NULL, 0))
        mattx_dbg("[VFS] WRITE_REPLY req %llu: nobody waits for it any more\n", reply->req_id);
}

static void handle_vfs_lseek_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_lseek_req *req = payload;
        struct mattx_vfs_lseek_reply reply;
        struct file *f = NULL;

        memset(&reply, 0, sizeof(reply));
        reply.req_id = req->req_id;
        reply.error = -EBADF;

        f = mattx_mfs_slot_get(req->remote_fd, (int)hdr->sender_id, "LSEEK");

        if (f) {
            loff_t res = vfs_llseek(f, req->offset, req->whence);
            if (res < 0) {
                reply.error = res;
            } else {
                reply.error = 0;
                reply.offset = res;
            }
            fput(f);
        }

        if (cluster_map[hdr->sender_id]) {
            mattx_comm_send(cluster_map[hdr->sender_id], MATTX_MSG_VFS_LSEEK_REPLY, &reply, sizeof(reply));
        }
    }
}

static void handle_vfs_lseek_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_lseek_reply *reply = payload;
        int i;
        spin_lock(&vfs_rpc_lock);
        for (i = 0; i < MAX_VFS_RPC; i++) {
            if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
                vfs_rpc_registry[i].error = reply->error;
                vfs_rpc_registry[i].ret_offset = reply->offset;
                vfs_rpc_registry[i].done = true;
                wake_up_interruptible(&vfs_rpc_registry[i].wq);
                break;
            }
        }
        spin_unlock(&vfs_rpc_lock);
    }
}

/*
 * VFS_FSYNC_REQ (fsync() on a MattXFS file): the flush can take seconds. It used to run right here, in the
 * receiver kthread of the link, so every message from that node (page faults, replies, ...) waited for the
 * disk. Now a kworker on mattx_wait_wq flushes and sends the one reply (issue #67, P2).
 */
struct mattx_vfs_fsync_kworker_ctx { struct work_struct work; struct mattx_vfs_fsync_req req; int target_node; };

static void mattx_vfs_fsync_reply_send(int node, u64 req_id, int error)
{
    struct mattx_vfs_fsync_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_FSYNC_REPLY, &reply, sizeof(reply));
}

static void mattx_vfs_fsync_kworker(struct work_struct *work) {
    struct mattx_vfs_fsync_kworker_ctx *ctx = container_of(work, struct mattx_vfs_fsync_kworker_ctx, work);
    struct mattx_vfs_fsync_req *req = &ctx->req;
    struct file *f = NULL;
    int error = -EBADF;

    f = mattx_mfs_slot_get(req->remote_fd, ctx->target_node, "FSYNC");

    if (f) {
        mattx_dbg("[VFS] FSYNC for MattXFS FD %d (req %llu) from Node %d. Flushing (kworker)...\n",
                  req->remote_fd, req->req_id, ctx->target_node);
        error = vfs_fsync_range(f, req->start, req->end, req->datasync);
        fput(f);
    }

    mattx_dbg("[VFS] FSYNC for MattXFS FD %d (req %llu) done: %d\n", req->remote_fd, req->req_id, error);
    if (!READ_ONCE(mattx_cancellable_stopping))
        mattx_vfs_fsync_reply_send(ctx->target_node, req->req_id, error);

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_fsync_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_vfs_fsync_req *req = payload;
    struct mattx_vfs_fsync_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] FSYNC_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_fsync_reply_send(hdr->sender_id, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_fsync_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_fsync_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_fsync_reply *reply = payload;
        int i;
        spin_lock(&vfs_rpc_lock);
        for (i = 0; i < MAX_VFS_RPC; i++) {
            if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
                vfs_rpc_registry[i].error = reply->error;
                vfs_rpc_registry[i].done = true;
                wake_up_interruptible(&vfs_rpc_registry[i].wq);
                break;
            }
        }
        spin_unlock(&vfs_rpc_lock);
    }
}

static void handle_sys_unlink_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_unlink_req *req = payload;
        struct mattx_sys_unlink_reply reply;
        struct task_struct *deputy = NULL;
        int err = -ENOENT;
        const struct cred *old_cred = NULL;
        struct cred *new_cred = NULL;

        memset(&reply, 0, sizeof(reply));
        reply.req_id = req->req_id;
        reply.orig_pid = req->orig_pid;

        mattx_dbg("[RPC] Received UNLINK request from Node %u for file: '%s'\n", hdr->sender_id, req->path);

        if (req->orig_pid != 0) {
            rcu_read_lock();
            deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
            if (deputy) get_task_struct(deputy);
            rcu_read_unlock();
            
            if (deputy) {
                if (deputy->mm) kthread_use_mm(deputy->mm);
                old_cred = override_creds(deputy->cred);
            }
        } else {
            // It's a MattXFS request! Use the network credentials! ---
            old_cred = mattx_override_creds(req->uid, req->gid, &new_cred);
        }

        // The Perfect VFS Dance (Remote) ---
        // The Reverse Lookup (Remote) ---
        struct path victim_path;
        err = kern_path(req->path, 0, &victim_path);
        if (!err) {
            struct dentry *parent = dget_parent(victim_path.dentry);
            struct inode *dir = parent->d_inode;
            
            err = mnt_want_write(victim_path.mnt);
            if (!err) {
                inode_lock_nested(dir, I_MUTEX_PARENT);
                
                if (victim_path.dentry->d_parent == parent && d_is_positive(victim_path.dentry)) {
                    err = vfs_unlink(mnt_idmap(victim_path.mnt), dir, victim_path.dentry, NULL);
                    if (err) printk(KERN_ERR "MattX:[RPC] vfs_unlink failed: %d\n", err);
                } else {
                    err = -ENOENT;
                }
                
                inode_unlock(dir);
                mnt_drop_write(victim_path.mnt);
            } else {
                printk(KERN_ERR "MattX:[RPC] mnt_want_write failed: %d\n", err);
            }
            dput(parent);
            path_put(&victim_path);
        } else {
            // Only print if it's a weird error, ignore standard "File not found" (-ENOENT)
            if (err != -ENOENT) printk(KERN_ERR "MattX:[RPC] kern_path failed: %d\n", err);
        }
        reply.error = err;

        if (deputy) {
            revert_creds(old_cred);
            if (deputy->mm) kthread_unuse_mm(deputy->mm);
            put_task_struct(deputy);
        } else {
            // Revert MattXFS credentials
            mattx_revert_creds(old_cred, new_cred);
        }

        if (cluster_map[hdr->sender_id]) {
            mattx_comm_send(cluster_map[hdr->sender_id], MATTX_MSG_SYS_UNLINK_REPLY, &reply, sizeof(reply));
        }
    }
}

static void handle_sys_unlink_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_sys_unlink_reply *reply = payload;
        int i;

        mattx_dbg("[RPC] Received UNLINK_REPLY. Error: %d\n", reply->error);

        // 1. Wake up MattXFS (if req_id is set)
        if (reply->req_id != 0) {
            spin_lock(&vfs_rpc_lock);
            for (i = 0; i < MAX_VFS_RPC; i++) {
                if (vfs_rpc_registry[i].in_use && vfs_rpc_registry[i].req_id == reply->req_id) {
                    vfs_rpc_registry[i].error = reply->error;
                    vfs_rpc_registry[i].done = true;
                    wake_up_interruptible(&vfs_rpc_registry[i].wq);
                    break;
                }
            }
            spin_unlock(&vfs_rpc_lock);
        }

        // 2. Wake up Kprobe (if orig_pid is set)
        if (reply->orig_pid != 0) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].orig_pid == reply->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                    guest_registry[i].rpc_fsync_res = reply->error;
                    guest_registry[i].rpc_done = true;
                    if (guest_registry[i].rpc_wq) {
                        wake_up_interruptible(guest_registry[i].rpc_wq);
                    }
                    break;
                }
            }
            spin_unlock(&guest_lock);
        }
    }
}

static void handle_vfs_close_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_vfs_close_req *req = payload;
        struct file *f_to_close = NULL;
        
        // 0051a/b: out of range, empty and foreign slots are reported by the lookup
        f_to_close = mattx_mfs_slot_take(req->remote_fd, (int)hdr->sender_id, "CLOSE");
        
        // Call fput safely OUTSIDE the spinlock!
        if (f_to_close) {
            fput(f_to_close);
        }
    }
}

/*
 * MATTXFS FILE LOCKS (issue #67, P3)
 *
 * mattxfs_remote_file_fops had no .lock and no .flock: the kernel of the Surrogate recorded fcntl / flock locks in
 * its own inode, so Surrogates on different nodes (and the native processes of the home node) never excluded each
 * other. Now both fops forward the request to the home node, where the lock is taken on the struct file of the
 * MattXFS slot: that open file is the owner (OFD style). The kernel of the home node then does everything else:
 * conflicts with native processes, fairness, wake-ups, and the release of all locks of a file when its last
 * reference goes (VFS_CLOSE_REQ, or mattx_vfs_node_gone() if the node died).
 *
 * The thread that locks waits on its own ticket. A request that cannot be granted at once (F_SETLKW, flock without
 * LOCK_NB) runs in an interruptible Engine 2 helper, watched every 10 ms for the CANCEL of the Surrogate, an
 * unloading module and a lost link; a lock that is granted at the moment of the cancel is reported as granted.
 * Everything else cannot sleep and runs in the kworker. Flat: one handler, kworker and reply per syscall; only the
 * building of the struct file_lock and the apply step (F_SETLK / F_SETLKW / F_GETLK) are shared, and they are also
 * the local path of the home node's own MattXFS mount.
 *
 * Owner = the open file: threads of one process share it, files shared by fork share the lock, and closing one fd
 * does not drop locks taken through another. The kernel does no deadlock detection for OFD owners: an ABBA pair
 * across nodes waits until it is interrupted. A conflicting lock is reported to F_GETLK with l_pid -1.
 */
// (0051b: the slot lookup of the lock, fallocate and setattr code is mattx_mfs_slot_get(), at the top of the file)

// The lock of a home file for a request of a Surrogate: owner = that open file, never a task
static struct file_lock *mattx_vfs_lock_build(struct file *f, bool posix, int type, loff_t start, loff_t end, bool sleep)
{
    struct file_lock *fl = locks_alloc_lock();

    if (!fl)
        return NULL;
    fl->c.flc_file = f;
    fl->c.flc_owner = (fl_owner_t)f;
    fl->c.flc_pid = current->tgid;
    fl->c.flc_type = type;
    fl->c.flc_flags = (posix ? (FL_POSIX | FL_OFDLCK) : FL_FLOCK) | (sleep ? FL_SLEEP : 0);
    fl->fl_start = start;
    fl->fl_end = end;
    return fl;
}

static bool mattx_vfs_lock_type_ok(int type)
{
    return type == F_RDLCK || type == F_WRLCK || type == F_UNLCK;
}

// F_GETLK / F_SETLK / F_SETLKW on a home file, the way fcntl_getlk() and fcntl_setlk() do it. F_SETLKW sleeps
// (interruptibly) until the lock is granted; res is filled for F_GETLK.
static int mattx_vfs_lock_apply(struct file *f, int cmd, int type, s64 start, s64 end, struct mattx_vfs_lock_reply *res)
{
    struct file_lock *fl;
    int err;

    if (!mattx_vfs_lock_type_ok(type) || start < 0 || end < start)
        return -EINVAL;

    fl = mattx_vfs_lock_build(f, true, type, start, end, cmd == F_SETLKW);
    if (!fl)
        return -ENOMEM;

    switch (cmd) {
    case F_GETLK:
        err = vfs_test_lock(f, fl);
        if (!err) {
            res->type = fl->c.flc_type;
            if (fl->c.flc_type != F_UNLCK) {
                res->start = fl->fl_start;
                res->end = fl->fl_end;
            }
        }
        break;
    case F_SETLK:
    case F_SETLKW:
        if (f->f_op->lock)                  // the file system locks itself (NFS, FUSE, ...) and sleeps itself
            err = vfs_lock_file(f, cmd, fl, NULL);
        else
            err = locks_lock_file_wait(f, fl);
        break;
    default:
        err = -EINVAL;
    }
    locks_free_lock(fl);
    return err;
}

// flock() on a home file, the way the flock system call does it
static int mattx_vfs_flock_apply(struct file *f, int cmd, int type)
{
    struct file_lock *fl;
    int err;

    if (!mattx_vfs_lock_type_ok(type) || (cmd != F_SETLK && cmd != F_SETLKW))
        return -EINVAL;

    fl = mattx_vfs_lock_build(f, false, type, 0, OFFSET_MAX, cmd == F_SETLKW);
    if (!fl)
        return -ENOMEM;
    if (f->f_op->flock)
        err = f->f_op->flock(f, cmd, fl);
    else
        err = locks_lock_file_wait(f, fl);
    locks_free_lock(fl);
    return err;
}

// A lock request that can wait: it only sleeps for F_SETLKW (and flock without LOCK_NB) that is not an unlock
static bool mattx_vfs_lock_may_block(int cmd, int type)
{
    return cmd == F_SETLKW && type != F_UNLCK;
}

// --- Surrogate side: fcntl locks ---
int mattx_rpc_vfs_lock(int node_id, int remote_fd, int cmd, struct file_lock *fl)
{
    struct mattx_vfs_lock_reply local_res, *res = &local_res;
    struct mattx_ticket *t;
    struct mattx_vfs_lock_req req;
    int type = fl->c.flc_type;
    int err;

    memset(&local_res, 0, sizeof(local_res));
    local_res.type = F_UNLCK;

    // The home node's own mount: the same kernel calls in the caller's thread, no RPC (interruptible natively)
    if (node_id == my_node_id) {
        struct file *f = mattx_mfs_slot_get(remote_fd, my_node_id, "LOCK");

        if (!f)
            return -EBADF;
        err = mattx_vfs_lock_apply(f, cmd, type, fl->fl_start, fl->fl_end, &local_res);
        fput(f);
        goto done;
    }

    if (node_id < 0 || node_id >= MAX_NODES || !cluster_map[node_id])
        return -ENOTCONN;

    t = mattx_ticket_add(0, node_id, sizeof(*res));
    if (!t)
        return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.req_id = t->req_id;
    req.remote_fd = remote_fd;
    req.cmd = cmd;
    req.type = type;
    req.start = fl->fl_start;
    req.end = fl->fl_end;

    mattx_dbg("[VFS] LOCK cmd %d type %d [%lld..%lld] on fd %d of Node %d as req %u. Sleeping...\n",
              cmd, type, (long long)req.start, (long long)req.end, remote_fd, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_LOCK_REQ, &req, sizeof(req)) < 0) {
        err = -EIO;
    } else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        // Interrupted (signal, freeze of a migration or recall) and no final answer: the lock was not granted,
        // the syscall is restarted (a lock that was granted at the moment of the cancel is the real result below)
        err = (int)mattx_ticket_errno(-EINTR);          // 0040b: -ERESTARTSYS only if a signal / task_work is pending
    } else {
        err = (int)mattx_ticket_errno(t->retval);       // 0040b: the final answer of a cancelled lock is -EINTR: restart
        if (!err && cmd == F_GETLK) {
            if (!t->data || t->data_len < sizeof(*res))
                err = -EIO;
            else
                res = t->data;
        }
    }
    if (!err && cmd == F_GETLK) {
        fl->c.flc_type = res->type;
        if (res->type != F_UNLCK) {
            fl->fl_start = res->start;
            fl->fl_end = res->end;
            fl->c.flc_pid = -1;             // a lock of another node or open file: no pid that means anything here
        }
    }
    mattx_ticket_del(t);
    return err;

done:
    if (!err && cmd == F_GETLK) {
        fl->c.flc_type = local_res.type;
        if (local_res.type != F_UNLCK) {
            fl->fl_start = local_res.start;
            fl->fl_end = local_res.end;
            fl->c.flc_pid = -1;
        }
    }
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_lock);

// --- Surrogate side: flock ---
int mattx_rpc_vfs_flock(int node_id, int remote_fd, int cmd, struct file_lock *fl)
{
    struct mattx_ticket *t;
    struct mattx_vfs_flock_req req;
    int type = fl->c.flc_type;
    int err;

    if (node_id == my_node_id) {
        struct file *f = mattx_mfs_slot_get(remote_fd, my_node_id, "FLOCK");

        if (!f)
            return -EBADF;
        err = mattx_vfs_flock_apply(f, cmd, type);
        fput(f);
        return err;
    }

    if (node_id < 0 || node_id >= MAX_NODES || !cluster_map[node_id])
        return -ENOTCONN;

    t = mattx_ticket_add(0, node_id, 0);
    if (!t)
        return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.req_id = t->req_id;
    req.remote_fd = remote_fd;
    req.cmd = cmd;
    req.type = type;

    mattx_dbg("[VFS] FLOCK cmd %d type %d on fd %d of Node %d as req %u. Sleeping...\n", cmd, type, remote_fd, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_FLOCK_REQ, &req, sizeof(req)) < 0)
        err = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        err = (int)mattx_ticket_errno(-EINTR);          // not granted, restart (see mattx_rpc_vfs_lock()); 0040b
    else
        err = (int)mattx_ticket_errno(t->retval);       // 0040b: the final answer of a cancelled flock is -EINTR: restart
    mattx_ticket_del(t);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_flock);

// --- Home side: fcntl locks ---
struct mattx_vfs_lock_kworker_ctx { struct work_struct work; struct mattx_vfs_lock_req req; int target_node; };

static void mattx_vfs_lock_reply_send(int node, u64 req_id, int error, const struct mattx_vfs_lock_reply *res)
{
    struct mattx_vfs_lock_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.error = error;
    reply.type = F_UNLCK;
    if (!error && res) {
        reply.type = res->type;
        reply.start = res->start;
        reply.end = res->end;
    }
    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_LOCK_REPLY, &reply, sizeof(reply));
}

struct mattx_vfs_lock_blk_arg { struct file *f; int cmd; int type; s64 start; s64 end; struct mattx_vfs_lock_reply res; };

// Runs in the Engine 2 helper: F_SETLKW sleeps interruptibly until the lock is granted or a signal arrives
static long mattx_vfs_lock_blk_fn(void *p)
{
    struct mattx_vfs_lock_blk_arg *a = p;
    int err = mattx_vfs_lock_apply(a->f, a->cmd, a->type, a->start, a->end, &a->res);

    if (err == -ERESTARTSYS || err == -ERESTARTNOINTR || err == -ERESTARTNOHAND || err == -ERESTART_RESTARTBLOCK)
        err = -EINTR;
    return err;
}

static void mattx_vfs_lock_kworker(struct work_struct *work)
{
    struct mattx_vfs_lock_kworker_ctx *ctx = container_of(work, struct mattx_vfs_lock_kworker_ctx, work);
    struct mattx_vfs_lock_req *req = &ctx->req;
    u32 id = (u32)req->req_id;
    struct mattx_vfs_lock_reply res;
    struct file *f;
    bool abandoned = false;
    int err;

    memset(&res, 0, sizeof(res));
    res.type = F_UNLCK;
    f = mattx_mfs_slot_get(req->remote_fd, ctx->target_node, "LOCK");

    if (!f) {
        err = -EBADF;
    } else if (mattx_req_take_cancelled(ctx->target_node, 0, id)) {
        mattx_dbg("[VFS] LOCK (req %u) cancelled by the Surrogate before it started\n", id);
        err = -EINTR;
    } else if (!mattx_vfs_lock_may_block(req->cmd, req->type)) {
        mattx_dbg("[VFS] LOCK cmd %d type %d [%lld..%lld] fd %d (req %u) from Node %d: no wait (kworker)\n",
                  req->cmd, req->type, (long long)req->start, (long long)req->end, req->remote_fd, id, ctx->target_node);
        err = mattx_vfs_lock_apply(f, req->cmd, req->type, req->start, req->end, &res);
    } else {
        struct mattx_vfs_lock_blk_arg arg = { .f = f, .cmd = req->cmd, .type = req->type, .start = req->start, .end = req->end };
        struct mattx_blocker *b;
        bool cancelled = false;

        arg.res.type = F_UNLCK;
        mattx_dbg("[VFS] LOCK cmd %d type %d [%lld..%lld] fd %d (req %u) from Node %d may wait: interruptible helper\n",
                  req->cmd, req->type, (long long)req->start, (long long)req->end, req->remote_fd, id, ctx->target_node);
        b = mattx_blocker_start("vfs_lock", mattx_vfs_lock_blk_fn, &arg);
        if (IS_ERR(b)) {
            err = PTR_ERR(b);
        } else {
            while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
                if (!cancelled && mattx_req_take_cancelled(ctx->target_node, 0, id)) {
                    mattx_dbg("[VFS] LOCK (req %u) cancelled by the Surrogate, kicking the helper\n", id);
                    cancelled = true;
                }
                if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
                    abandoned = true;
                    cancelled = true;
                }
                if (cancelled)
                    mattx_blocker_kick(b);      // every round: a signal that came too early is lost
            }
            // A lock that was granted at the moment of the cancel is reported as granted
            err = (int)mattx_blocker_finish(b);
        }
    }

    if (abandoned) {
        mattx_dbg("[VFS] LOCK (req %u): nobody left to answer, reply dropped\n", id);
    } else {
        mattx_dbg("[VFS] LOCK (req %u) done: %d\n", id, err);
        mattx_vfs_lock_reply_send(ctx->target_node, req->req_id, err, &res);
    }

    if (f)
        fput(f);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_lock_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_lock_req *req = payload;
    struct mattx_vfs_lock_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] LOCK_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_lock_reply_send(hdr->sender_id, req->req_id, -ENOMEM, NULL);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_lock_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the request id is the ticket id of the thread that waits. The whole reply travels as ticket data
// (F_GETLK needs the conflicting lock). A lock that was granted for a thread that gave up stays with the home file
// until the file is closed (VFS_CLOSE_REQ) or the node is gone (mattx_vfs_node_gone()).
static void handle_vfs_lock_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_lock_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, reply->error, reply, sizeof(*reply)))
        mattx_dbg("[VFS] LOCK_REPLY req %llu: nobody waits for it any more\n", reply->req_id);
}

// --- Home side: flock ---
struct mattx_vfs_flock_kworker_ctx { struct work_struct work; struct mattx_vfs_flock_req req; int target_node; };

static void mattx_vfs_flock_reply_send(int node, u64 req_id, int error)
{
    struct mattx_vfs_flock_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_FLOCK_REPLY, &reply, sizeof(reply));
}

struct mattx_vfs_flock_blk_arg { struct file *f; int cmd; int type; };

// Runs in the Engine 2 helper: flock() without LOCK_NB sleeps interruptibly until the lock is granted or a signal arrives
static long mattx_vfs_flock_blk_fn(void *p)
{
    struct mattx_vfs_flock_blk_arg *a = p;
    int err = mattx_vfs_flock_apply(a->f, a->cmd, a->type);

    if (err == -ERESTARTSYS || err == -ERESTARTNOINTR || err == -ERESTARTNOHAND || err == -ERESTART_RESTARTBLOCK)
        err = -EINTR;
    return err;
}

static void mattx_vfs_flock_kworker(struct work_struct *work)
{
    struct mattx_vfs_flock_kworker_ctx *ctx = container_of(work, struct mattx_vfs_flock_kworker_ctx, work);
    struct mattx_vfs_flock_req *req = &ctx->req;
    u32 id = (u32)req->req_id;
    struct file *f;
    bool abandoned = false;
    int err;

    f = mattx_mfs_slot_get(req->remote_fd, ctx->target_node, "FLOCK");

    if (!f) {
        err = -EBADF;
    } else if (mattx_req_take_cancelled(ctx->target_node, 0, id)) {
        mattx_dbg("[VFS] FLOCK (req %u) cancelled by the Surrogate before it started\n", id);
        err = -EINTR;
    } else if (!mattx_vfs_lock_may_block(req->cmd, req->type)) {
        mattx_dbg("[VFS] FLOCK cmd %d type %d fd %d (req %u) from Node %d: no wait (kworker)\n",
                  req->cmd, req->type, req->remote_fd, id, ctx->target_node);
        err = mattx_vfs_flock_apply(f, req->cmd, req->type);
    } else {
        struct mattx_vfs_flock_blk_arg arg = { .f = f, .cmd = req->cmd, .type = req->type };
        struct mattx_blocker *b;
        bool cancelled = false;

        mattx_dbg("[VFS] FLOCK cmd %d type %d fd %d (req %u) from Node %d may wait: interruptible helper\n",
                  req->cmd, req->type, req->remote_fd, id, ctx->target_node);
        b = mattx_blocker_start("vfs_flock", mattx_vfs_flock_blk_fn, &arg);
        if (IS_ERR(b)) {
            err = PTR_ERR(b);
        } else {
            while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
                if (!cancelled && mattx_req_take_cancelled(ctx->target_node, 0, id)) {
                    mattx_dbg("[VFS] FLOCK (req %u) cancelled by the Surrogate, kicking the helper\n", id);
                    cancelled = true;
                }
                if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
                    abandoned = true;
                    cancelled = true;
                }
                if (cancelled)
                    mattx_blocker_kick(b);      // every round: a signal that came too early is lost
            }
            err = (int)mattx_blocker_finish(b);
        }
    }

    if (abandoned) {
        mattx_dbg("[VFS] FLOCK (req %u): nobody left to answer, reply dropped\n", id);
    } else {
        mattx_dbg("[VFS] FLOCK (req %u) done: %d\n", id, err);
        mattx_vfs_flock_reply_send(ctx->target_node, req->req_id, err);
    }

    if (f)
        fput(f);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_flock_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_flock_req *req = payload;
    struct mattx_vfs_flock_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] FLOCK_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_flock_reply_send(hdr->sender_id, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_flock_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the request id is the ticket id of the thread that waits (see mattx_rpc_vfs_flock())
static void handle_vfs_flock_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_flock_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[VFS] FLOCK_REPLY req %llu: nobody waits for it any more\n", reply->req_id);
}

// --- Home side: flock() of a Surrogate on a file of the Deputy (Ghost file) ---
struct mattx_sys_flock_kworker_ctx { struct work_struct work; struct mattx_sys_flock_req req; int target_node; };

static void mattx_sys_flock_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_flock_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FLOCK_REPLY, &reply, sizeof(reply));
}

/*
 * The lock is taken on the Deputy's file itself (mattx_vfs_flock_apply: the same kernel calls as the flock system
 * call), so the owner is that open file, exactly as for a native process; the Deputy is NOT woken up. A request that
 * may wait (flock without LOCK_NB, not an unlock) runs in an Engine 2 helper that is watched every 10 ms (cancel /
 * unload / link gone), everything else cannot sleep and runs here. Exactly one reply.
 */
static void mattx_sys_flock_kworker(struct work_struct *work)
{
    struct mattx_sys_flock_kworker_ctx *ctx = container_of(work, struct mattx_sys_flock_kworker_ctx, work);
    struct mattx_sys_flock_req *req = &ctx->req;
    struct file *f;
    bool abandoned = false;
    int err;

    f = mattx_get_remote_file(req->orig_pid, req->fd);

    if (!f) {
        err = -EBADF;
    } else if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FLOCK for FD %u (req %u) cancelled by the Surrogate before it started\n", req->fd, req->req_id);
        err = -EINTR;
    } else if (!mattx_vfs_lock_may_block(req->cmd, req->type)) {
        mattx_dbg("[WORMHOLE] FLOCK cmd %d type %d FD %u (req %u) from Node %d: no wait (kworker)\n",
                  req->cmd, req->type, req->fd, req->req_id, ctx->target_node);
        err = mattx_vfs_flock_apply(f, req->cmd, req->type);
    } else {
        struct mattx_vfs_flock_blk_arg arg = { .f = f, .cmd = req->cmd, .type = req->type };
        struct mattx_blocker *b;
        bool cancelled = false;

        mattx_dbg("[WORMHOLE] FLOCK cmd %d type %d FD %u (req %u) from Node %d may wait: interruptible helper\n",
                  req->cmd, req->type, req->fd, req->req_id, ctx->target_node);
        b = mattx_blocker_start("sys_flock", mattx_vfs_flock_blk_fn, &arg);
        if (IS_ERR(b)) {
            err = PTR_ERR(b);
        } else {
            while (!mattx_blocker_wait(b, msecs_to_jiffies(10))) {
                if (!cancelled && mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
                    mattx_dbg("[WORMHOLE] FLOCK (req %u) cancelled by the Surrogate, kicking the helper\n", req->req_id);
                    cancelled = true;
                }
                if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
                    abandoned = true;
                    cancelled = true;
                }
                if (cancelled)
                    mattx_blocker_kick(b);      // every round: a signal that came too early is lost
            }
            err = (int)mattx_blocker_finish(b);
        }
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FLOCK (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FLOCK for FD %u (req %u) done: %d\n", req->fd, req->req_id, err);
        mattx_sys_flock_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    if (f)
        fput(f);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_flock_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_flock_req *req = payload;
    struct mattx_sys_flock_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] FLOCK_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_sys_flock_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_sys_flock_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_flock_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_flock_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FLOCK_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] FLOCK_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

/*
 * truncate() / ftruncate() of a MattXFS file (issue #67, P3). Without a .setattr the kernel's simple_setattr() only
 * resized the Surrogate's local inode: ftruncate() returned 0 and the file at the home node stayed as it was.
 * Home node: the file is the open file of the slot registry (ftruncate) or the path (truncate), cut with
 * vfs_truncate() (permission check, write access, lease break, security hook) while wearing the identity of the
 * caller; a non-root caller does not keep the capabilities of the kworker.
 */
static struct cred *mattx_vfs_user_cred(u32 uid, u32 gid)
{
    struct cred *cred = prepare_creds();

    if (!cred)
        return NULL;
    cred->uid = make_kuid(&init_user_ns, uid);
    cred->euid = cred->uid;
    cred->fsuid = cred->uid;
    cred->gid = make_kgid(&init_user_ns, gid);
    cred->egid = cred->gid;
    cred->fsgid = cred->gid;
    if (uid) {                              // the kworker is root: only a root caller keeps its capabilities
        cap_clear(cred->cap_effective);
        cap_clear(cred->cap_permitted);
    }
    return cred;
}

/*
 * chmod / chown / utimes at the home node: the same kernel calls as chmod_common(), chown_common() and
 * do_utimes_path(): mnt_want_write, inode lock, notify_change() (permission checks of the caller's identity,
 * security hook, ctime). Times that were not given explicitly are "now" of THIS node. No delegation handling (a
 * delegation break would show as -EWOULDBLOCK).
 */
static int mattx_vfs_notify_apply(const struct path *p, const struct mattx_setattr_attrs *a)
{
    struct dentry *dentry = p->dentry;
    struct inode *inode = d_inode(dentry);
    struct iattr newattrs = {};
    u32 v = a->valid;
    int err;

    if (v & MATTX_SETATTR_UID) {
        newattrs.ia_uid = make_kuid(&init_user_ns, a->new_uid);
        if (!uid_valid(newattrs.ia_uid))
            return -EINVAL;
        newattrs.ia_valid |= ATTR_UID;
    }
    if (v & MATTX_SETATTR_GID) {
        newattrs.ia_gid = make_kgid(&init_user_ns, a->new_gid);
        if (!gid_valid(newattrs.ia_gid))
            return -EINVAL;
        newattrs.ia_valid |= ATTR_GID;
    }
    if (v & MATTX_SETATTR_ATIME) {
        newattrs.ia_valid |= ATTR_ATIME;
        if (v & MATTX_SETATTR_ATIME_SET) {
            if (a->atime_nsec < 0 || a->atime_nsec >= NSEC_PER_SEC)
                return -EINVAL;
            newattrs.ia_atime.tv_sec = a->atime_sec;
            newattrs.ia_atime.tv_nsec = a->atime_nsec;
            newattrs.ia_valid |= ATTR_ATIME_SET;
        }
    }
    if (v & MATTX_SETATTR_MTIME) {
        newattrs.ia_valid |= ATTR_MTIME;
        if (v & MATTX_SETATTR_MTIME_SET) {
            if (a->mtime_nsec < 0 || a->mtime_nsec >= NSEC_PER_SEC)
                return -EINVAL;
            newattrs.ia_mtime.tv_sec = a->mtime_sec;
            newattrs.ia_mtime.tv_nsec = a->mtime_nsec;
            newattrs.ia_valid |= ATTR_MTIME_SET;
        }
    }
    if (v & MATTX_SETATTR_TIMES_SET)
        newattrs.ia_valid |= ATTR_TIMES_SET;
    if (v & MATTX_SETATTR_KILL_SUID)
        newattrs.ia_valid |= ATTR_KILL_SUID;
    if (v & MATTX_SETATTR_KILL_SGID)
        newattrs.ia_valid |= ATTR_KILL_SGID;
    if (v & MATTX_SETATTR_KILL_PRIV)
        newattrs.ia_valid |= ATTR_KILL_PRIV;
    newattrs.ia_valid |= ATTR_CTIME;

    err = mnt_want_write(p->mnt);
    if (err)
        return err;
    inode_lock(inode);
    if (v & MATTX_SETATTR_MODE) {
        newattrs.ia_mode = (a->new_mode & S_IALLUGO) | (inode->i_mode & ~S_IALLUGO);
        newattrs.ia_valid |= ATTR_MODE;
    }
    mattx_dbg("[VFS] NOTIFY_CHANGE valid 0x%x (mode 0%o, uid %u, gid %u) on inode %lu\n", v, a->new_mode & S_IALLUGO,
              a->new_uid, a->new_gid, inode->i_ino);
    err = notify_change(mnt_idmap(p->mnt), dentry, &newattrs, NULL);
    inode_unlock(inode);
    mnt_drop_write(p->mnt);
    return err;
}

static int mattx_vfs_setattr_apply(const struct mattx_vfs_setattr_req *req, bool wear_creds, int sender)
{
    const struct cred *old_cred = NULL;
    struct cred *cred = NULL;
    struct file *f = NULL;
    struct path p;
    int err;

    if (req->a.valid & ~MATTX_SETATTR_ALL)
        return -EINVAL;
    if ((req->a.valid & MATTX_SETATTR_SIZE) && req->a.size < 0)
        return -EINVAL;
    if (!req->a.valid)
        return 0;

    if (wear_creds) {
        cred = mattx_vfs_user_cred(req->uid, req->gid);
        if (!cred)
            return -ENOMEM;
        old_cred = override_creds(cred);
    }

    if (req->remote_fd >= 0) {
        f = mattx_mfs_slot_get(req->remote_fd, sender, "SETATTR");
        if (!f) {
            err = -EBADF;
        } else {
            p = f->f_path;
            path_get(&p);
            err = 0;
        }
    } else {
        err = kern_path(req->path, LOOKUP_FOLLOW, &p);
    }
    if (!err) {
        if (req->a.valid & MATTX_SETATTR_SIZE) {
            mattx_dbg("[VFS] TRUNCATE %s%.*s%s to %lld bytes\n", f ? "fd " : "'", f ? 0 : 255, f ? "" : req->path,
                      f ? "" : "'", (long long)req->a.size);
            err = vfs_truncate(&p, req->a.size);
        }
        if (!err && (req->a.valid & ~MATTX_SETATTR_SIZE))
            err = mattx_vfs_notify_apply(&p, &req->a);
        path_put(&p);
    }
    if (f)
        fput(f);

    if (wear_creds) {
        revert_creds(old_cred);
        put_cred(cred);
    }
    return err;
}

// --- Surrogate side ---
// The struct iattr of the VFS becomes the valid mask of the message (see MATTX_SETATTR_*)
u32 mattx_setattr_valid_from_iattr(const struct iattr *attr, struct mattx_setattr_attrs *a)
{
    unsigned int ia = attr->ia_valid;
    u32 v = 0;

    if (ia & ATTR_SIZE) {
        v |= MATTX_SETATTR_SIZE;
        a->size = attr->ia_size;
    }
    if (ia & ATTR_MODE) {
        v |= MATTX_SETATTR_MODE;
        a->new_mode = attr->ia_mode;
    }
    if (ia & ATTR_UID) {
        v |= MATTX_SETATTR_UID;
        a->new_uid = from_kuid(&init_user_ns, attr->ia_uid);
    }
    if (ia & ATTR_GID) {
        v |= MATTX_SETATTR_GID;
        a->new_gid = from_kgid(&init_user_ns, attr->ia_gid);
    }
    // ftruncate() carries "mtime = now" with the size: the truncate at the home node sets it, do not send it twice
    if ((ia & ATTR_ATIME) && ((ia & ATTR_ATIME_SET) || !(ia & ATTR_SIZE))) {
        v |= MATTX_SETATTR_ATIME;
        if (ia & ATTR_ATIME_SET) {
            v |= MATTX_SETATTR_ATIME_SET;
            a->atime_sec = attr->ia_atime.tv_sec;
            a->atime_nsec = attr->ia_atime.tv_nsec;
        }
    }
    if ((ia & ATTR_MTIME) && ((ia & ATTR_MTIME_SET) || !(ia & ATTR_SIZE))) {
        v |= MATTX_SETATTR_MTIME;
        if (ia & ATTR_MTIME_SET) {
            v |= MATTX_SETATTR_MTIME_SET;
            a->mtime_sec = attr->ia_mtime.tv_sec;
            a->mtime_nsec = attr->ia_mtime.tv_nsec;
        }
    }
    if ((v & (MATTX_SETATTR_ATIME | MATTX_SETATTR_MTIME)) && (ia & ATTR_TIMES_SET))
        v |= MATTX_SETATTR_TIMES_SET;
    if (ia & ATTR_KILL_SUID)
        v |= MATTX_SETATTR_KILL_SUID;
    if (ia & ATTR_KILL_SGID)
        v |= MATTX_SETATTR_KILL_SGID;
    if (ia & ATTR_KILL_PRIV)
        v |= MATTX_SETATTR_KILL_PRIV;
    // KILL_* alone (nothing to change) is not worth a request
    if (!(v & (MATTX_SETATTR_SIZE | MATTX_SETATTR_MODE | MATTX_SETATTR_UID | MATTX_SETATTR_GID |
               MATTX_SETATTR_ATIME | MATTX_SETATTR_MTIME)))
        v = 0;
    return v;
}
EXPORT_SYMBOL(mattx_setattr_valid_from_iattr);

int mattx_rpc_vfs_setattr(int node_id, int remote_fd, const char *path, const struct iattr *attr)
{
    struct mattx_vfs_setattr_req *req;
    struct mattx_ticket *t;
    int err;

    if ((attr->ia_valid & ATTR_SIZE) && attr->ia_size < 0)
        return -EINVAL;
    if (remote_fd < 0 && strlen(path) >= sizeof(req->path))
        return -ENAMETOOLONG;

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->remote_fd = remote_fd;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    req->a.valid = mattx_setattr_valid_from_iattr(attr, &req->a);
    if (!req->a.valid) {                      // nothing for the home node (only times of "now" with a size, ctime ...)
        kfree(req);
        return 0;
    }
    if (remote_fd < 0)
        strscpy(req->path, path, sizeof(req->path));

    // The home node's own MattXFS mount: the same kernel calls in the caller's thread, with the caller's own identity
    if (node_id == my_node_id) {
        err = mattx_vfs_setattr_apply(req, false, my_node_id);
        kfree(req);
        return err;
    }

    if (node_id < 0 || node_id >= MAX_NODES || !cluster_map[node_id]) {
        kfree(req);
        return -ENOTCONN;
    }

    t = mattx_ticket_add(0, node_id, 0);
    if (!t) {
        kfree(req);
        return -ENOMEM;
    }
    req->req_id = t->req_id;

    mattx_dbg("[VFS] SETATTR valid 0x%x (%s %d) on Node %d as req %u. Sleeping...\n", req->a.valid,
              remote_fd >= 0 ? "fd" : "path", remote_fd, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_SETATTR_REQ, req, sizeof(*req)) < 0)
        err = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        err = (int)mattx_ticket_errno(-EINTR);          // no final answer: restart the system call (all of these changes are idempotent); 0040b
    else
        err = (int)mattx_ticket_errno(t->retval);       // 0040b: the final answer of a cancelled setattr is -EINTR: restart
    mattx_ticket_del(t);
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_setattr);

// --- Home side: a flat kworker, never the receiver kthread ---
struct mattx_vfs_setattr_kworker_ctx { struct work_struct work; struct mattx_vfs_setattr_req req; int target_node; };

static void mattx_vfs_setattr_reply_send(int node, u64 req_id, int error)
{
    struct mattx_vfs_setattr_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_SETATTR_REPLY, &reply, sizeof(reply));
}

/*
 * A truncate that is under way cannot be aborted (like fsync): a CANCEL that arrives before it starts skips it
 * (-EINTR), one that arrives later is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_vfs_setattr_kworker(struct work_struct *work)
{
    struct mattx_vfs_setattr_kworker_ctx *ctx = container_of(work, struct mattx_vfs_setattr_kworker_ctx, work);
    struct mattx_vfs_setattr_req *req = &ctx->req;
    u32 id = (u32)req->req_id;
    bool abandoned = false;
    int err;

    req->path[sizeof(req->path) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, id)) {
        mattx_dbg("[VFS] SETATTR (req %u) cancelled by the Surrogate before it started, skipped\n", id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[VFS] SETATTR valid 0x%x (req %u) from Node %d (kworker)\n", req->a.valid, id, ctx->target_node);
        err = mattx_vfs_setattr_apply(req, true, ctx->target_node);
        mattx_req_take_cancelled(ctx->target_node, 0, id);      // a CANCEL during the truncate is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] SETATTR (req %u): nobody left to answer, reply dropped\n", id);
    } else {
        mattx_dbg("[VFS] SETATTR (req %u) done: %d\n", id, err);
        mattx_vfs_setattr_reply_send(ctx->target_node, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_setattr_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_setattr_req *req = payload;
    struct mattx_vfs_setattr_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] SETATTR_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_setattr_reply_send(hdr->sender_id, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_setattr_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the request id is the ticket id of the thread that waits (see mattx_rpc_vfs_setattr())
static void handle_vfs_setattr_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_setattr_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[VFS] SETATTR_REPLY req %llu: nobody waits for it any more\n", reply->req_id);
}

// --- Home side: ftruncate / fchmod / fchown / futimens of a Surrogate on a file of the Deputy (Ghost file) ---
struct mattx_sys_fsetattr_kworker_ctx { struct work_struct work; struct mattx_sys_fsetattr_req req; int target_node; };

static void mattx_sys_fsetattr_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_fsetattr_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FSETATTR_REPLY, &reply, sizeof(reply));
}

/*
 * The Deputy's own file is changed, the Deputy is NOT woken up. The size is cut with vfs_truncate() as the kworker
 * (like for the real ftruncate() the OPEN FILE decides: it must be a regular file that is open for writing, the
 * Surrogate's kernel has checked the mode of the Ghost file already, which carries the access mode of the open).
 * Mode, owner and times go through notify_change() (mattx_vfs_notify_apply, like chmod_common / chown_common /
 * do_utimes) wearing the DEPUTY's credentials: it is the Deputy's identity that must be allowed to do it (a chown
 * of a non-owner fails with EPERM, as it would for the Deputy itself). Times that were not given explicitly are "now"
 * of this node. A change under way cannot be aborted (like fsync): a CANCEL that arrives before it starts skips
 * it (-EINTR), a later one is of no use. Exactly one reply.
 */
static void mattx_sys_fsetattr_kworker(struct work_struct *work)
{
    struct mattx_sys_fsetattr_kworker_ctx *ctx = container_of(work, struct mattx_sys_fsetattr_kworker_ctx, work);
    struct mattx_sys_fsetattr_req *req = &ctx->req;
    struct file *f;
    bool abandoned = false;
    int err = 0;

    f = mattx_get_remote_file(req->orig_pid, req->fd);

    if (!f) {
        err = -EBADF;
    } else if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FSETATTR for FD %u (req %u) cancelled by the Surrogate before it started\n", req->fd, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else if ((req->a.valid & ~MATTX_SETATTR_ALL) || ((req->a.valid & MATTX_SETATTR_SIZE) && req->a.size < 0)) {
        err = -EINVAL;
    } else {
        mattx_dbg("[WORMHOLE] FSETATTR FD %u valid 0x%x (size %lld) (req %u) from Node %d (kworker)\n", req->fd, req->a.valid,
                  (long long)req->a.size, req->req_id, ctx->target_node);

        if (req->a.valid & MATTX_SETATTR_SIZE) {
            // 0123: ftruncate() as the Deputy. vfs_truncate() as root kept the set-uid / set-gid bits of a file that an
            // unprivileged process shortened, and do_ftruncate() is what knows the rules of an open descriptor
            // (regular file, open for writing, no permission check of the path).
            const struct cred *cred = NULL, *old = NULL;
            struct task_struct *deputy = mattx_deputy_get(req->orig_pid);

            if (!deputy) {
                err = -ESRCH;
            } else if (!real_do_ftruncate) {
                mattx_dbg("[WORMHOLE] FSETATTR: do_ftruncate not resolved\n");
                err = -EOPNOTSUPP;
            } else {
                cred = get_task_cred(deputy);
                old = override_creds(cred);
                err = real_do_ftruncate(f, req->a.size, 0);
                revert_creds(old);
                put_cred(cred);
            }
            if (deputy)
                put_task_struct(deputy);
        }
        if (!err && (req->a.valid & ~MATTX_SETATTR_SIZE)) {
            const struct cred *deputy_cred = NULL, *old_cred;
            struct task_struct *deputy;

            rcu_read_lock();
            deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
            if (deputy)
                deputy_cred = get_cred(__task_cred(deputy));
            rcu_read_unlock();

            if (!deputy_cred) {
                err = -ESRCH;           // no Deputy, no identity to act as
            } else {
                old_cred = override_creds(deputy_cred);
                err = mattx_vfs_notify_apply(&f->f_path, &req->a);
                revert_creds(old_cred);
                put_cred(deputy_cred);
            }
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the change is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FSETATTR (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FSETATTR for FD %u (req %u) done: %d\n", req->fd, req->req_id, err);
        mattx_sys_fsetattr_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    if (f)
        fput(f);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_fsetattr_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fsetattr_req *req = payload;
    struct mattx_sys_fsetattr_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] FSETATTR_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_sys_fsetattr_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_sys_fsetattr_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_fsetattr_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fsetattr_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FSETATTR_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] FSETATTR_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: fallocate of a Surrogate on a file of the Deputy (Ghost file) ---
struct mattx_sys_fallocate_kworker_ctx { struct work_struct work; struct mattx_sys_fallocate_req req; int target_node; };

static void mattx_sys_fallocate_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_fallocate_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FALLOCATE_REPLY, &reply, sizeof(reply));
}

/*
 * The Deputy's own file gets the space, the Deputy is NOT woken up. vfs_fallocate() checks the open file itself (writable,
 * regular, the mode, immutable / append only) and is run wearing the DEPUTY's credentials (security hooks). A fallocate
 * under way cannot be aborted: a CANCEL that arrives before it starts skips it (-EINTR), a later one is of no use. Exactly one reply.
 */
static void mattx_sys_fallocate_kworker(struct work_struct *work)
{
    struct mattx_sys_fallocate_kworker_ctx *ctx = container_of(work, struct mattx_sys_fallocate_kworker_ctx, work);
    struct mattx_sys_fallocate_req *req = &ctx->req;
    struct file *f;
    bool abandoned = false;
    int err = 0;

    f = mattx_get_remote_file(req->orig_pid, req->fd);

    if (!f) {
        err = -EBADF;
    } else if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FALLOCATE for FD %u (req %u) cancelled by the Surrogate before it started\n", req->fd, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        const struct cred *deputy_cred = NULL, *old_cred;
        struct task_struct *deputy;

        mattx_dbg("[WORMHOLE] FALLOCATE FD %u mode 0x%x off %lld len %lld (req %u) from Node %d (kworker)\n", req->fd, req->mode,
                  (long long)req->offset, (long long)req->len, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            deputy_cred = get_cred(__task_cred(deputy));
        rcu_read_unlock();

        if (!deputy_cred) {
            err = -ESRCH;           // no Deputy, no identity to act as
        } else {
            old_cred = override_creds(deputy_cred);
            err = vfs_fallocate(f, req->mode, req->offset, req->len);
            revert_creds(old_cred);
            put_cred(deputy_cred);
        }
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the fallocate is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FALLOCATE (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FALLOCATE for FD %u (req %u) done: %d\n", req->fd, req->req_id, err);
        mattx_sys_fallocate_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    if (f)
        fput(f);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_fallocate_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fallocate_req *req = payload;
    struct mattx_sys_fallocate_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[WORMHOLE] FALLOCATE_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_sys_fallocate_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_sys_fallocate_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_fallocate_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fallocate_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FALLOCATE_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] FALLOCATE_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: unlink / unlinkat / rmdir of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_unlinkat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_unlinkat_req req; };

static void mattx_unlinkat_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_unlinkat_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_UNLINKAT_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL unlinkat() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials, the Deputy is NOT woken
 * up). A call under way cannot be aborted (short, like fsync): a CANCEL that arrives before it starts skips it (-EINTR), a
 * later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_unlinkat_kworker(struct work_struct *work)
{
    struct mattx_unlinkat_kworker_ctx *ctx = container_of(work, struct mattx_unlinkat_kworker_ctx, work);
    struct mattx_sys_unlinkat_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] UNLINKAT '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] UNLINKAT dirfd %d '%s' flags 0x%x (req %u) from Node %d (kworker)\n", req->dirfd, req->path,
                  req->flags, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_unlinkat) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            regs.di = (unsigned long)(long)req->dirfd;      // an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.dx = req->flags;
            err = mattx_execute_as_deputy(deputy, real_sys_unlinkat, &regs, req->path, 2, NULL, 0, 0, req->dirfd, 1);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the unlink is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] UNLINKAT (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] UNLINKAT '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_unlinkat_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_unlinkat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_unlinkat_req *req = payload;
    struct mattx_unlinkat_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] UNLINKAT_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_unlinkat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] UNLINKAT_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_unlinkat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_unlinkat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_unlinkat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_unlinkat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received UNLINKAT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] UNLINKAT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: mkdir / mkdirat of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_mkdirat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_mkdirat_req req; };

static void mattx_mkdirat_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_mkdirat_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_MKDIRAT_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL mkdirat() runs as the Deputy (mattx_execute_as_deputy: its fs (cwd, UMASK), files and credentials, the Deputy
 * is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR),
 * a later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_mkdirat_kworker(struct work_struct *work)
{
    struct mattx_mkdirat_kworker_ctx *ctx = container_of(work, struct mattx_mkdirat_kworker_ctx, work);
    struct mattx_sys_mkdirat_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] MKDIRAT '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] MKDIRAT dirfd %d '%s' mode 0%o (req %u) from Node %d (kworker)\n", req->dirfd, req->path,
                  req->mode, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_mkdirat) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            regs.di = (unsigned long)(long)req->dirfd;      // an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.dx = req->mode;
            err = mattx_execute_as_deputy(deputy, real_sys_mkdirat, &regs, req->path, 2, NULL, 0, 0, req->dirfd, 1);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the mkdir is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] MKDIRAT (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] MKDIRAT '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_mkdirat_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_mkdirat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_mkdirat_req *req = payload;
    struct mattx_mkdirat_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] MKDIRAT_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_mkdirat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] MKDIRAT_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_mkdirat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_mkdirat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_mkdirat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_mkdirat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received MKDIRAT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] MKDIRAT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: rename / renameat / renameat2 of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible paths): it must stay the LAST member
struct mattx_renameat2_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_renameat2_req req; };

static void mattx_renameat2_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_renameat2_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_RENAMEAT2_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL renameat2() runs as the Deputy (mattx_execute_as_deputy_ex: its fs, files and credentials, two paths and two
 * directory FDs patched in; the Deputy is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives
 * before it starts skips it (-EINTR), a later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_renameat2_kworker(struct work_struct *work)
{
    struct mattx_renameat2_kworker_ctx *ctx = container_of(work, struct mattx_renameat2_kworker_ctx, work);
    struct mattx_sys_renameat2_req *req = &ctx->req;
    const char *oldpath = req->paths;
    const char *newpath = req->paths + req->oldlen;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] RENAMEAT2 '%s' -> '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", oldpath, newpath, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] RENAMEAT2 dirfd %d '%s' -> dirfd %d '%s' flags 0x%x (req %u) from Node %d (kworker)\n", req->olddirfd,
                  oldpath, req->newdirfd, newpath, req->flags, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_renameat2) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            regs.di = (unsigned long)(long)req->olddirfd;   // an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.dx = (unsigned long)(long)req->newdirfd;
            regs.r8 = req->flags;
            // renameat2(olddirfd = di, oldpath = si, newdirfd = dx, newpath = r10, flags = r8)
            err = mattx_execute_as_deputy_ex(deputy, real_sys_renameat2, &regs, oldpath, 2, newpath, 4, NULL, 0, 0,
                                             req->olddirfd, 1, req->newdirfd, 3);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the rename is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] RENAMEAT2 (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] RENAMEAT2 '%s' -> '%s' (req %u) done: %d\n", oldpath, newpath, req->req_id, err);
        mattx_renameat2_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_renameat2_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_renameat2_req *req = payload;
    struct mattx_renameat2_kworker_ctx *ctx;
    size_t tail;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The paths are the tail of the request: two names of 1 .. PATH_MAX bytes, each NUL terminated, all of it inside the message
    if (req->oldlen < 1 || req->oldlen > PATH_MAX || req->newlen < 1 || req->newlen > PATH_MAX ||
        hdr->length < sizeof(*req) + (size_t)req->oldlen + req->newlen ||
        req->paths[req->oldlen - 1] != '\0' || req->paths[req->oldlen + req->newlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] RENAMEAT2_REQ %u of PID %u malformed (oldlen %u, newlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->oldlen, req->newlen, hdr->length);
        mattx_renameat2_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }
    tail = (size_t)req->oldlen + req->newlen;

    ctx = kmalloc(sizeof(*ctx) + tail, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] RENAMEAT2_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_renameat2_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_renameat2_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + tail);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_renameat2_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_renameat2_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received RENAMEAT2_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] RENAMEAT2_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: link / linkat of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible paths): it must stay the LAST member
struct mattx_linkat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_linkat_req req; };

static void mattx_linkat_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_linkat_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_LINKAT_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL linkat() runs as the Deputy (mattx_execute_as_deputy_ex: its fs, files and credentials, two paths and two
 * directory FDs patched in; the Deputy is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives
 * before it starts skips it (-EINTR), a later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_linkat_kworker(struct work_struct *work)
{
    struct mattx_linkat_kworker_ctx *ctx = container_of(work, struct mattx_linkat_kworker_ctx, work);
    struct mattx_sys_linkat_req *req = &ctx->req;
    const char *oldpath = req->paths;
    const char *newpath = req->paths + req->oldlen;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] LINKAT '%s' -> '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", oldpath, newpath, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] LINKAT dirfd %d '%s' -> dirfd %d '%s' flags 0x%x (req %u) from Node %d (kworker)\n", req->olddirfd,
                  oldpath, req->newdirfd, newpath, req->flags, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_linkat) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            regs.di = (unsigned long)(long)req->olddirfd;   // an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.dx = (unsigned long)(long)req->newdirfd;
            regs.r8 = req->flags;
            // linkat(olddirfd = di, oldpath = si, newdirfd = dx, newpath = r10, flags = r8)
            err = mattx_execute_as_deputy_ex(deputy, real_sys_linkat, &regs, oldpath, 2, newpath, 4, NULL, 0, 0,
                                             req->olddirfd, 1, req->newdirfd, 3);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the link is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] LINKAT (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] LINKAT '%s' -> '%s' (req %u) done: %d\n", oldpath, newpath, req->req_id, err);
        mattx_linkat_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_linkat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_linkat_req *req = payload;
    struct mattx_linkat_kworker_ctx *ctx;
    size_t tail;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The paths are the tail of the request: two names of 1 .. PATH_MAX bytes, each NUL terminated, all of it inside the message
    if (req->oldlen < 1 || req->oldlen > PATH_MAX || req->newlen < 1 || req->newlen > PATH_MAX ||
        hdr->length < sizeof(*req) + (size_t)req->oldlen + req->newlen ||
        req->paths[req->oldlen - 1] != '\0' || req->paths[req->oldlen + req->newlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] LINKAT_REQ %u of PID %u malformed (oldlen %u, newlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->oldlen, req->newlen, hdr->length);
        mattx_linkat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }
    tail = (size_t)req->oldlen + req->newlen;

    ctx = kmalloc(sizeof(*ctx) + tail, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] LINKAT_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_linkat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_linkat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + tail);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_linkat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_linkat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received LINKAT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] LINKAT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: symlink / symlinkat of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible paths): it must stay the LAST member
struct mattx_symlinkat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_symlinkat_req req; };

static void mattx_symlinkat_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_symlinkat_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_SYMLINKAT_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL symlinkat() runs as the Deputy (mattx_execute_as_deputy_ex: its fs, files and credentials, the target and the
 * link name patched in; the Deputy is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives
 * before it starts skips it (-EINTR), a later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_symlinkat_kworker(struct work_struct *work)
{
    struct mattx_symlinkat_kworker_ctx *ctx = container_of(work, struct mattx_symlinkat_kworker_ctx, work);
    struct mattx_sys_symlinkat_req *req = &ctx->req;
    const char *target = req->paths;
    const char *linkpath = req->paths + req->targetlen;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] SYMLINKAT '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", linkpath, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] SYMLINKAT '%s' -> target '%s' (dirfd %d, req %u) from Node %d (kworker)\n", linkpath, target,
                  req->newdirfd, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_symlinkat) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            regs.si = (unsigned long)(long)req->newdirfd;   // an FD >= 1000 is replaced by the helper (MattXFS export registry)
            // symlinkat(target = di, newdirfd = si, linkpath = dx): the target is a plain string, only the link name has a dirfd
            err = mattx_execute_as_deputy_ex(deputy, real_sys_symlinkat, &regs, target, 1, linkpath, 3, NULL, 0, 0,
                                             req->newdirfd, 2, 0, 0);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the symlink is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] SYMLINKAT (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] SYMLINKAT '%s' -> '%s' (req %u) done: %d\n", linkpath, target, req->req_id, err);
        mattx_symlinkat_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_symlinkat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_symlinkat_req *req = payload;
    struct mattx_symlinkat_kworker_ctx *ctx;
    size_t tail;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The strings are the tail of the request: target and link name of 1 .. PATH_MAX bytes each, NUL terminated, all of it inside the message
    if (req->targetlen < 1 || req->targetlen > PATH_MAX || req->linklen < 1 || req->linklen > PATH_MAX ||
        hdr->length < sizeof(*req) + (size_t)req->targetlen + req->linklen ||
        req->paths[req->targetlen - 1] != '\0' || req->paths[req->targetlen + req->linklen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] SYMLINKAT_REQ %u of PID %u malformed (targetlen %u, linklen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->targetlen, req->linklen, hdr->length);
        mattx_symlinkat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }
    tail = (size_t)req->targetlen + req->linklen;

    ctx = kmalloc(sizeof(*ctx) + tail, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] SYMLINKAT_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_symlinkat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_symlinkat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + tail);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_symlinkat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_symlinkat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received SYMLINKAT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] SYMLINKAT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: chmod / fchmodat / fchmodat2 of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_fchmodat2_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_fchmodat2_req req; };

static void mattx_fchmodat2_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_fchmodat2_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FCHMODAT2_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL fchmodat2() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials, the path patched in; the Deputy
 * is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR), a
 * later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_fchmodat2_kworker(struct work_struct *work)
{
    struct mattx_fchmodat2_kworker_ctx *ctx = container_of(work, struct mattx_fchmodat2_kworker_ctx, work);
    struct mattx_sys_fchmodat2_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FCHMODAT2 '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] FCHMODAT2 dirfd %d '%s' mode 0%o flags 0x%x (req %u) from Node %d (kworker)\n", req->dirfd, req->path, req->mode, req->flags, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!(real_sys_fchmodat2 || (req->flags == 0 && real_sys_fchmodat))) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            // fchmodat2(dirfd = di, path = si, mode = dx, flags = r10); an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.di = (unsigned long)(long)req->dirfd;
            regs.dx = req->mode;
            regs.r10 = req->flags;
            err = mattx_execute_as_deputy(deputy, real_sys_fchmodat2 ? real_sys_fchmodat2 : real_sys_fchmodat, &regs,
                                          req->path, 2, NULL, 0, 0, req->dirfd, 1);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FCHMODAT2 (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FCHMODAT2 '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_fchmodat2_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_fchmodat2_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fchmodat2_req *req = payload;
    struct mattx_fchmodat2_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + (size_t)req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] FCHMODAT2_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_fchmodat2_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] FCHMODAT2_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_fchmodat2_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_fchmodat2_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_fchmodat2_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fchmodat2_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FCHMODAT2_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] FCHMODAT2_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: chown / lchown / fchownat of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_fchownat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_fchownat_req req; };

static void mattx_fchownat_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_fchownat_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FCHOWNAT_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL fchownat() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials, the path patched in; the Deputy
 * is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR), a
 * later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_fchownat_kworker(struct work_struct *work)
{
    struct mattx_fchownat_kworker_ctx *ctx = container_of(work, struct mattx_fchownat_kworker_ctx, work);
    struct mattx_sys_fchownat_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FCHOWNAT '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] FCHOWNAT dirfd %d '%s' uid %u gid %u flags 0x%x (req %u) from Node %d (kworker)\n", req->dirfd, req->path, req->uid, req->gid, req->flags, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_fchownat) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            // fchownat(dirfd = di, path = si, uid = dx, gid = r10, flags = r8); an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.di = (unsigned long)(long)req->dirfd;
            regs.dx = req->uid;
            regs.r10 = req->gid;
            regs.r8 = req->flags;
            err = mattx_execute_as_deputy(deputy, real_sys_fchownat, &regs, req->path, 2, NULL, 0, 0, req->dirfd, 1);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FCHOWNAT (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FCHOWNAT '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_fchownat_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_fchownat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fchownat_req *req = payload;
    struct mattx_fchownat_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + (size_t)req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] FCHOWNAT_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_fchownat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] FCHOWNAT_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_fchownat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_fchownat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_fchownat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fchownat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FCHOWNAT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] FCHOWNAT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: truncate of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_truncate_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_truncate_req req; };

static void mattx_truncate_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_truncate_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_TRUNCATE_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL truncate() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials, the path patched in; the Deputy
 * is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR), a
 * later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_truncate_kworker(struct work_struct *work)
{
    struct mattx_truncate_kworker_ctx *ctx = container_of(work, struct mattx_truncate_kworker_ctx, work);
    struct mattx_sys_truncate_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] TRUNCATE '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] TRUNCATE '%s' length %lld (req %u) from Node %d (kworker)\n", req->path, (long long)req->length, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_truncate) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            // truncate(path = di, length = si)
            regs.si = (unsigned long)req->length;
            err = mattx_execute_as_deputy(deputy, real_sys_truncate, &regs, req->path, 1, NULL, 0, 0, -1, 0);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] TRUNCATE (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] TRUNCATE '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_truncate_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_truncate_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_truncate_req *req = payload;
    struct mattx_truncate_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + (size_t)req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] TRUNCATE_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_truncate_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] TRUNCATE_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_truncate_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_truncate_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_truncate_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_truncate_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received TRUNCATE_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] TRUNCATE_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: utimensat of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_utimensat_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_utimensat_req req; };

static void mattx_utimensat_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_utimensat_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_UTIMENSAT_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL utimensat() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials, the path patched in; the Deputy
 * is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR), a
 * later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_utimensat_kworker(struct work_struct *work)
{
    struct mattx_utimensat_kworker_ctx *ctx = container_of(work, struct mattx_utimensat_kworker_ctx, work);
    struct mattx_sys_utimensat_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] UTIMENSAT '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] UTIMENSAT dirfd %d '%s' times %s flags 0x%x (req %u) from Node %d (kworker)\n", req->dirfd, req->path, req->has_times ? "given" : "now", req->flags, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_utimensat) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            // utimensat(dirfd = di, path = si, times = dx, flags = r10): the timespecs are put on the scratchpad by the helper
            regs.di = (unsigned long)(long)req->dirfd;
            regs.r10 = req->flags;
            err = mattx_execute_as_deputy_full(deputy, real_sys_utimensat, &regs, req->path, 2, NULL, 0, NULL, 0, 0,
                                               req->dirfd, 1, -1, 0,
                                               req->has_times ? (const void *)req->times : NULL,
                                               req->has_times ? sizeof(req->times) : 0, 3);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] UTIMENSAT (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] UTIMENSAT '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_utimensat_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_utimensat_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_utimensat_req *req = payload;
    struct mattx_utimensat_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + (size_t)req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] UTIMENSAT_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_utimensat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] UTIMENSAT_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_utimensat_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_utimensat_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_utimensat_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_utimensat_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received UTIMENSAT_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] UTIMENSAT_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: chdir of a Surrogate (kprobe mode), by Identity Theft ---
// The request is the tail of the context (flexible path): it must stay the LAST member
struct mattx_chdir_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_chdir_req req; };

static void mattx_chdir_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_chdir_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_CHDIR_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL chdir() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials, the path patched in; the Deputy
 * is NOT woken up). A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR), a
 * later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_chdir_kworker(struct work_struct *work)
{
    struct mattx_chdir_kworker_ctx *ctx = container_of(work, struct mattx_chdir_kworker_ctx, work);
    struct mattx_sys_chdir_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] CHDIR '%s' (req %u) cancelled by the Surrogate before it started, skipped\n", req->path, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] CHDIR '%s' (req %u) from Node %d (kworker)\n", req->path, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_chdir) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            // chdir(path = di): current->fs is the Deputy's during the call, so its cwd is what changes
            err = mattx_execute_as_deputy(deputy, real_sys_chdir, &regs, req->path, 1, NULL, 0, 0, -1, 0);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] CHDIR (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] CHDIR '%s' (req %u) done: %d\n", req->path, req->req_id, err);
        mattx_chdir_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_chdir_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_chdir_req *req = payload;
    struct mattx_chdir_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    // The path is the tail of the request: 1 .. PATH_MAX bytes, NUL terminated, all of it inside the message
    if (req->pathlen < 1 || req->pathlen > PATH_MAX || hdr->length < sizeof(*req) + (size_t)req->pathlen ||
        req->path[req->pathlen - 1] != '\0') {
        printk(KERN_ERR "MattX:[RPC] CHDIR_REQ %u of PID %u malformed (pathlen %u, message %u bytes)\n",
               req->req_id, req->orig_pid, req->pathlen, hdr->length);
        mattx_chdir_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx) + req->pathlen, GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] CHDIR_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_chdir_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_chdir_kworker);
    memcpy(&ctx->req, req, sizeof(*req) + req->pathlen);
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_chdir_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_chdir_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received CHDIR_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] CHDIR_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: fchdir of a Surrogate (kprobe mode), by Identity Theft ---
struct mattx_fchdir_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_fchdir_req req; };

static void mattx_fchdir_reply_send(int node, u32 orig_pid, u32 req_id, int error)
{
    struct mattx_sys_fchdir_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.orig_pid = orig_pid;
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_FCHDIR_REPLY, &reply, sizeof(reply));
}

/*
 * The REAL fchdir() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials; the Deputy is NOT woken up), so
 * the Deputy's cwd changes. A call under way cannot be aborted (short): a CANCEL that arrives before it starts skips it (-EINTR),
 * a later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_fchdir_kworker(struct work_struct *work)
{
    struct mattx_fchdir_kworker_ctx *ctx = container_of(work, struct mattx_fchdir_kworker_ctx, work);
    struct mattx_sys_fchdir_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] FCHDIR fd %d (req %u) cancelled by the Surrogate before it started, skipped\n", req->fd, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] FCHDIR fd %d (req %u) from Node %d (kworker)\n", req->fd, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_fchdir) {
            err = -ENOSYS;
        } else {
            memset(&regs, 0, sizeof(regs));
            // fchdir(fd = di): an FD >= 1000 is replaced by the helper (MattXFS export registry)
            regs.di = (unsigned long)(long)req->fd;
            err = mattx_execute_as_deputy(deputy, real_sys_fchdir, &regs, NULL, 0, NULL, 0, 0, req->fd, 1);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] FCHDIR (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] FCHDIR fd %d (req %u) done: %d\n", req->fd, req->req_id, err);
        mattx_fchdir_reply_send(ctx->target_node, req->orig_pid, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_fchdir_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fchdir_req *req = payload;
    struct mattx_fchdir_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] FCHDIR_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_fchdir_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_fchdir_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void handle_sys_fchdir_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_fchdir_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received FCHDIR_REPLY for Orig PID %u req %u. Error: %d\n", reply->orig_pid, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] FCHDIR_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

// --- Home side: getcwd of a Surrogate (kprobe mode), by Identity Theft ---
struct mattx_getcwd_kworker_ctx { struct work_struct work; int target_node; struct mattx_sys_getcwd_req req; };

// error > 0: that many bytes of data (the cwd incl. the NUL) follow the header. Only the kworker sends data (it may sleep);
// the error answers of the request handler (which may run in atomic context) never allocate.
static void mattx_getcwd_reply_send(int node, u32 orig_pid, u32 req_id, int error, const char *data)
{
    struct mattx_sys_getcwd_reply small;
    struct mattx_sys_getcwd_reply *reply = NULL;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);
    size_t len = (error > 0 && data) ? (size_t)error : 0;

    if (!link)
        return;
    if (len)
        reply = kzalloc(sizeof(*reply) + len, GFP_KERNEL);
    if (!reply) {
        // No data to carry (or no memory for it): the small form. Still answer: the Surrogate thread sleeps on this ticket
        memset(&small, 0, sizeof(small));
        small.orig_pid = orig_pid;
        small.req_id = req_id;
        small.error = len ? -ENOMEM : (error > 0 ? -EIO : error);
        mattx_comm_send(link, MATTX_MSG_SYS_GETCWD_REPLY, &small, sizeof(small));
        return;
    }
    reply->orig_pid = orig_pid;
    reply->req_id = req_id;
    reply->error = error;
    memcpy(reply->data, data, len);
    mattx_comm_send(link, MATTX_MSG_SYS_GETCWD_REPLY, reply, sizeof(*reply) + len);
    kfree(reply);
}

/*
 * The REAL getcwd() runs as the Deputy (mattx_execute_as_deputy: its fs, files and credentials; the Deputy is NOT woken up); the
 * string lands on the Deputy's scratchpad and is copied back by the helper. A call under way cannot be aborted (short): a CANCEL
 * that arrives before it starts skips it (-EINTR), a later one is of no use and consumed; the real result is sent. Exactly one reply.
 */
static void mattx_getcwd_kworker(struct work_struct *work)
{
    struct mattx_getcwd_kworker_ctx *ctx = container_of(work, struct mattx_getcwd_kworker_ctx, work);
    struct mattx_sys_getcwd_req *req = &ctx->req;
    struct task_struct *deputy = NULL;
    struct pt_regs regs;
    char *out = NULL;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id)) {
        mattx_dbg("[WORMHOLE] GETCWD size %u (req %u) cancelled by the Surrogate before it started, skipped\n", req->size, req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[WORMHOLE] GETCWD size %u (req %u) from Node %d (kworker)\n", req->size, req->req_id, ctx->target_node);

        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy)
            get_task_struct(deputy);
        rcu_read_unlock();

        out = kzalloc(PATH_MAX, GFP_KERNEL);
        if (!deputy) {
            err = -ESRCH;                       // no Deputy, no identity to act as
        } else if (!real_sys_getcwd) {
            err = -ENOSYS;
        } else if (!out) {
            err = -ENOMEM;
        } else {
            memset(&regs, 0, sizeof(regs));
            // getcwd(buf = di, size = si): the helper puts the buffer on the scratchpad and copies it back
            regs.si = req->size;
            err = mattx_execute_as_deputy(deputy, real_sys_getcwd, &regs, NULL, 0, out, req->size, 1, -1, 0);
        }
        if (deputy)
            put_task_struct(deputy);
        mattx_req_take_cancelled(ctx->target_node, req->orig_pid, req->req_id);     // a CANCEL during the call is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[WORMHOLE] GETCWD (req %u): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[WORMHOLE] GETCWD (req %u) done: %d '%s'\n", req->req_id, err, (err > 0 && out) ? out : "");
        mattx_getcwd_reply_send(ctx->target_node, req->orig_pid, req->req_id, err, out);
    }

    kfree(out);
    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_sys_getcwd_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getcwd_req *req = payload;
    struct mattx_getcwd_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    if (req->size < 1 || req->size > PATH_MAX) {
        printk(KERN_ERR "MattX:[RPC] GETCWD_REQ %u of PID %u malformed (size %u)\n", req->req_id, req->orig_pid, req->size);
        mattx_getcwd_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -EINVAL, NULL);
        return;
    }

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this ticket
        printk(KERN_ERR "MattX:[RPC] GETCWD_REQ %u of PID %u: out of memory\n", req->req_id, req->orig_pid);
        mattx_getcwd_reply_send(hdr->sender_id, req->orig_pid, req->req_id, -ENOMEM, NULL);
        return;
    }
    INIT_WORK(&ctx->work, mattx_getcwd_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket); the cwd is the ticket's payload
static void handle_sys_getcwd_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_sys_getcwd_reply *reply = payload;
    long err;
    size_t len = 0;

    if (!payload || hdr->length < sizeof(*reply)) return;

    err = reply->error;
    if (err > 0) {
        len = err;
        if (len > PATH_MAX || hdr->length < sizeof(*reply) + len) {
            err = -EIO;                         // a malformed reply: never read past the message
            len = 0;
        }
    }

    mattx_dbg("[RPC] Received GETCWD_REPLY for Orig PID %u req %u. Result: %ld\n", reply->orig_pid, reply->req_id, err);
    if (!mattx_ticket_complete(hdr->sender_id, reply->orig_pid, reply->req_id, err, len ? reply->data : NULL, len))
        mattx_dbg("[RPC] GETCWD_REPLY req %u: nobody waits for it any more, dropped\n", reply->req_id);
}

/*
 * DIRECTORY OPERATIONS of MattXFS (issue #67, P3, Track M). The directory inode of MattXFS only had .lookup, .create
 * and .unlink: mkdir and rmdir were refused by the VFS. The operation is run at the home node through the VFS (the
 * same sequence as the kernel's own do_mkdirat() / do_rmdir()) while wearing the identity of the caller; a non-root
 * caller does not keep the capabilities of the kworker. The LSM path hooks (security_path_mkdir ...) are not called,
 * like for the unlink of MattXFS.
 */

// Surrogate side: one request, one ticket (the ticket id is the first member of every one of these requests)
static int mattx_vfs_rpc_sync(int node_id, u32 msg, void *req, size_t len, const char *what)
{
    struct mattx_ticket *t;
    int err;

    if (node_id < 0 || node_id >= MAX_NODES || !READ_ONCE(cluster_map[node_id]))
        return -ENOTCONN;

    t = mattx_ticket_add(0, node_id, 0);
    if (!t)
        return -ENOMEM;
    *(u64 *)req = t->req_id;

    mattx_dbg("[VFS] %s on Node %d as req %u. Sleeping...\n", what, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], msg, req, len) < 0)
        err = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        err = (int)mattx_ticket_errno(-EINTR);          // a signal: the operation may be done at the home node already (the restart then sees EEXIST / ENOENT); 0040c
    else
        err = (int)mattx_ticket_errno(t->retval);       // 0040c: the final answer of a cancelled request is -EINTR: restart
    mattx_dbg("[VFS] %s on Node %d (req %u) woke up: %d\n", what, node_id, t->req_id, err);
    mattx_ticket_del(t);
    return err;
}

// Surrogate side: the reply belongs to exactly one waiting thread (its ticket)
static void mattx_vfs_status_reply_common(struct mattx_header *hdr, void *payload, const char *what)
{
    struct mattx_vfs_status_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received %s_REPLY req %llu. Error: %d\n", what, reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, reply->error, NULL, 0))
        mattx_dbg("[RPC] %s_REPLY req %llu: nobody waits for it any more, dropped\n", what, reply->req_id);
}

// Home side: the answer
static void mattx_vfs_status_reply_send(int node, u32 msg, u64 req_id, int error)
{
    struct mattx_vfs_status_reply reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req_id;
    reply.error = error;
    if (link)
        mattx_comm_send(link, msg, &reply, sizeof(reply));
}

// ---- mkdir ----
/*
 * mkdir at this node. The creation sequence of the kernel changed twice: 6.15 vfs_mkdir() returns the dentry
 * (the one the filesystem used, which may differ from the one passed in), 6.19 start_creating_path() /
 * end_creating_path() replace kern_path_create() / done_path_create() (directory locking centralised). The 6.19 branch
 * follows the kernel's own do_mkdirat(); it was written from the commit series, not compiled against 6.19 / 7.0 here.
 */
/*
 * Linux 7.x (since 6.19: directory delegations) vfs_mkdir(), vfs_rmdir() and vfs_symlink() take one more argument, the
 * delegated_inode (NULL = do not wait for a delegation break, like nfsd does for its own use). The 6.19 boundary is from the
 * kernel history, the targets that matter are 6.12 and 7.0.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define MATTX_VFS_DELEG_ARG , NULL
#else
#define MATTX_VFS_DELEG_ARG
#endif

// The start / end of every creation at the home node (mkdir, symlink, link): the parent is locked and the write access taken
static struct dentry *mattx_vfs_creat_start(const char *path, struct path *parent, unsigned int lookup_flags)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
    return start_creating_path(AT_FDCWD, path, parent, lookup_flags);
#else
    return kern_path_create(AT_FDCWD, path, parent, lookup_flags);
#endif
}

static void mattx_vfs_creat_end(struct path *parent, struct dentry *dentry)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
    end_creating_path(parent, dentry);
#else
    done_path_create(parent, dentry);
#endif
}

static int mattx_vfs_mkdir_apply(const char *path, umode_t mode)
{
    struct path parent;
    struct dentry *dentry;
    int err;

    dentry = mattx_vfs_creat_start(path, &parent, LOOKUP_DIRECTORY);
    if (IS_ERR(dentry))
        return PTR_ERR(dentry);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
    dentry = vfs_mkdir(mnt_idmap(parent.mnt), d_inode(parent.dentry), dentry, mode MATTX_VFS_DELEG_ARG);
    err = PTR_ERR_OR_ZERO(dentry);
#else
    err = vfs_mkdir(mnt_idmap(parent.mnt), d_inode(parent.dentry), dentry, mode MATTX_VFS_DELEG_ARG);
#endif

    mattx_vfs_creat_end(&parent, dentry);
    return err;
}

int mattx_rpc_vfs_mkdir(int node_id, const char *path, umode_t mode)
{
    struct mattx_vfs_mkdir_req *req;
    int err;

    if (strlen(path) >= sizeof(req->path))
        return -ENAMETOOLONG;

    // The home node's own MattXFS mount: the same kernel calls in the caller's thread, with the caller's own identity
    if (node_id == my_node_id) {
        mattx_dbg("[VFS] MKDIR '%s' mode 0%o (local)\n", path, mode);
        return mattx_vfs_mkdir_apply(path, mode);
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    req->mode = mode;
    strscpy(req->path, path, sizeof(req->path));

    err = mattx_vfs_rpc_sync(node_id, MATTX_MSG_VFS_MKDIR_REQ, req, sizeof(*req), "MKDIR");
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_mkdir);

struct mattx_vfs_mkdir_kworker_ctx { struct work_struct work; struct mattx_vfs_mkdir_req req; int target_node; };

static void mattx_vfs_mkdir_kworker(struct work_struct *work)
{
    struct mattx_vfs_mkdir_kworker_ctx *ctx = container_of(work, struct mattx_vfs_mkdir_kworker_ctx, work);
    struct mattx_vfs_mkdir_req *req = &ctx->req;
    bool abandoned = false;
    int err;

    req->path[sizeof(req->path) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] MKDIR (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        struct cred *cred = mattx_vfs_user_cred(req->uid, req->gid);

        if (!cred) {
            err = -ENOMEM;
        } else {
            const struct cred *old_cred = override_creds(cred);

            mattx_dbg("[VFS] MKDIR '%s' mode 0%o (req %llu) from Node %d (kworker)\n", req->path, req->mode, req->req_id, ctx->target_node);
            err = mattx_vfs_mkdir_apply(req->path, req->mode);
            revert_creds(old_cred);
            put_cred(cred);
        }
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);       // a CANCEL during the mkdir is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] MKDIR (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] MKDIR (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_status_reply_send(ctx->target_node, MATTX_MSG_VFS_MKDIR_REPLY, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_mkdir_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_mkdir_req *req = payload;
    struct mattx_vfs_mkdir_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        // Still answer: the Surrogate thread sleeps on this request
        printk(KERN_ERR "MattX:[VFS] MKDIR_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_status_reply_send(hdr->sender_id, MATTX_MSG_VFS_MKDIR_REPLY, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_mkdir_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_mkdir_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    mattx_vfs_status_reply_common(hdr, payload, "VFS_MKDIR");
}

// ---- rmdir ----
// The same sequence as the unlink of MattXFS and the kernel's do_rmdir(): lookup of the victim, parent locked, vfs_rmdir()
static int mattx_vfs_rmdir_apply(const char *path)
{
    struct path victim;
    struct dentry *parent;
    struct inode *dir;
    int err;

    err = kern_path(path, 0, &victim);
    if (err)
        return err;

    parent = dget_parent(victim.dentry);
    dir = d_inode(parent);

    err = mnt_want_write(victim.mnt);
    if (!err) {
        inode_lock_nested(dir, I_MUTEX_PARENT);
        // Double check that the directory was not moved while we were locking
        if (victim.dentry->d_parent == parent && d_is_positive(victim.dentry))
            err = vfs_rmdir(mnt_idmap(victim.mnt), dir, victim.dentry MATTX_VFS_DELEG_ARG);
        else
            err = -ENOENT;
        inode_unlock(dir);
        mnt_drop_write(victim.mnt);
    }
    dput(parent);
    path_put(&victim);
    return err;
}

int mattx_rpc_vfs_rmdir(int node_id, const char *path)
{
    struct mattx_vfs_rmdir_req *req;
    int err;

    if (strlen(path) >= sizeof(req->path))
        return -ENAMETOOLONG;

    if (node_id == my_node_id) {
        mattx_dbg("[VFS] RMDIR '%s' (local)\n", path);
        return mattx_vfs_rmdir_apply(path);
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    strscpy(req->path, path, sizeof(req->path));

    err = mattx_vfs_rpc_sync(node_id, MATTX_MSG_VFS_RMDIR_REQ, req, sizeof(*req), "RMDIR");
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_rmdir);

struct mattx_vfs_rmdir_kworker_ctx { struct work_struct work; struct mattx_vfs_rmdir_req req; int target_node; };

static void mattx_vfs_rmdir_kworker(struct work_struct *work)
{
    struct mattx_vfs_rmdir_kworker_ctx *ctx = container_of(work, struct mattx_vfs_rmdir_kworker_ctx, work);
    struct mattx_vfs_rmdir_req *req = &ctx->req;
    bool abandoned = false;
    int err;

    req->path[sizeof(req->path) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] RMDIR (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        struct cred *cred = mattx_vfs_user_cred(req->uid, req->gid);

        if (!cred) {
            err = -ENOMEM;
        } else {
            const struct cred *old_cred = override_creds(cred);

            mattx_dbg("[VFS] RMDIR '%s' (req %llu) from Node %d (kworker)\n", req->path, req->req_id, ctx->target_node);
            err = mattx_vfs_rmdir_apply(req->path);
            revert_creds(old_cred);
            put_cred(cred);
        }
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);       // a CANCEL during the rmdir is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] RMDIR (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] RMDIR (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_status_reply_send(ctx->target_node, MATTX_MSG_VFS_RMDIR_REPLY, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_rmdir_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_rmdir_req *req = payload;
    struct mattx_vfs_rmdir_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[VFS] RMDIR_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_status_reply_send(hdr->sender_id, MATTX_MSG_VFS_RMDIR_REPLY, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_rmdir_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_rmdir_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    mattx_vfs_status_reply_common(hdr, payload, "VFS_RMDIR");
}

// ---- rename ----
/*
 * rename at this node: the sequence of the kernel's own do_renameat2() on two paths we already know are clean (they come
 * from the dentries of MattXFS): the two parent directories, lock_rename(), the two names looked up below their parent,
 * vfs_rename() with a struct renamedata. Two kernel generations (the targets are 6.12 and 7.0): until 7.0 lookup_one_len()
 * and renamedata {old_mnt_idmap, old_dir, new_mnt_idmap, new_dir}; 7.0 lookup_one(idmap, qstr, base) and renamedata
 * {mnt_idmap, old_parent, new_parent} (dentries). The kernel is moving on to start_renaming() (lock_rename() is no
 * longer exported after 7.0): that is the next step when the compile on 7.1 says so.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)

// commented out for now until the new rename architecture gets active on 7.1
// otherwise it produces a compile error on 7.0 - no prob since it is not used for 7.0

// static struct dentry *mattx_vfs_lookup_one(struct path *dir, const char *name)
// {
//     struct qstr this = QSTR_INIT(name, strlen(name));
// 
//     return lookup_one(mnt_idmap(dir->mnt), &this, dir->dentry);
// }

#else

static struct dentry *mattx_vfs_lookup_one(struct path *dir, const char *name)
{
    return lookup_one_len(name, dir->dentry, strlen(name));
}
#endif

static int mattx_vfs_rename_apply(const char *oldpath, const char *newpath, unsigned int flags)
{
    char odir[256], ndir[256];
    const char *oname, *nname;
    struct path op, np;
    int err;

    oname = strrchr(oldpath, '/');
    nname = strrchr(newpath, '/');
    if (!oname || !nname || !oname[1] || !nname[1])
        return -EINVAL;

    // The directory part ("/" stays "/")
    strscpy(odir, oldpath, min_t(size_t, sizeof(odir), (size_t)(oname - oldpath) + 1));
    strscpy(ndir, newpath, min_t(size_t, sizeof(ndir), (size_t)(nname - newpath) + 1));
    if (!odir[0]) strscpy(odir, "/", sizeof(odir));
    if (!ndir[0]) strscpy(ndir, "/", sizeof(ndir));
    oname++;
    nname++;

    if (!strcmp(oname, ".") || !strcmp(oname, "..") || !strcmp(nname, ".") || !strcmp(nname, ".."))
        return -EBUSY;

    err = kern_path(odir, LOOKUP_DIRECTORY, &op);
    if (err)
        return err;
    err = kern_path(ndir, LOOKUP_DIRECTORY, &np);
    if (err)
        goto put_old;

    err = -EXDEV;
    if (op.mnt != np.mnt)
        goto put_new;

    err = mnt_want_write(op.mnt);
    if (err)
        goto put_new;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
    /*
     * start_renaming() (7.0 on; lock_rename() is no longer declared from 7.1) locks the two parents, looks up both names
     * (a missing source is -ENOENT, a missing target is fine unless RENAME_EXCHANGE) and refuses the "ancestor" cases with
     * the errnos of do_renameat2(); end_renaming() unlocks and drops the dentries.
     */
    {
        struct renamedata rd = {
            .mnt_idmap = mnt_idmap(op.mnt),
            .old_parent = op.dentry,
            .new_parent = np.dentry,
            .flags = flags,
        };
        struct qstr old_q = QSTR_INIT(oname, strlen(oname));
        struct qstr new_q = QSTR_INIT(nname, strlen(nname));

        err = start_renaming(&rd, 0, &old_q, &new_q);
        if (!err) {
            err = vfs_rename(&rd);
            end_renaming(&rd);
        }
    }
    goto drop_write;
#else
    {
    struct dentry *old_d, *new_d, *trap;
    struct renamedata rd;

    trap = lock_rename(np.dentry, op.dentry);
    if (IS_ERR(trap)) {
        err = PTR_ERR(trap);
        goto drop_write;
    }

    old_d = mattx_vfs_lookup_one(&op, oname);
    err = PTR_ERR_OR_ZERO(old_d);
    if (err)
        goto unlock;
    new_d = mattx_vfs_lookup_one(&np, nname);
    err = PTR_ERR_OR_ZERO(new_d);
    if (err)
        goto put_old_d;

    err = -ENOENT;
    if (d_is_negative(old_d))
        goto put_new_d;
    err = -EINVAL;                                 // moving a directory into itself
    if (old_d == trap)
        goto put_new_d;
    if (new_d == trap)                             // the target is an ancestor of the source
        goto trap_err;
    if (d_is_negative(new_d) && (flags & RENAME_EXCHANGE)) {
        err = -ENOENT;
        goto put_new_d;
    }

    memset(&rd, 0, sizeof(rd));
    rd.old_dentry = old_d;
    rd.new_dentry = new_d;
    rd.flags = flags;
    rd.old_dir = d_inode(op.dentry);
    rd.new_dir = d_inode(np.dentry);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    rd.old_mnt_idmap = mnt_idmap(op.mnt);
    rd.new_mnt_idmap = mnt_idmap(op.mnt);
#else
    rd.old_mnt_userns = mnt_user_ns(op.mnt);
    rd.new_mnt_userns = mnt_user_ns(op.mnt);
#endif
    err = vfs_rename(&rd);
    goto put_new_d;

trap_err:
    err = (flags & RENAME_EXCHANGE) ? -EINVAL : -ENOTEMPTY;
put_new_d:
    dput(new_d);
put_old_d:
    dput(old_d);
unlock:
    unlock_rename(np.dentry, op.dentry);
    }
#endif
drop_write:
    mnt_drop_write(op.mnt);
put_new:
    path_put(&np);
put_old:
    path_put(&op);
    return err;
}

int mattx_rpc_vfs_rename(int node_id, const char *oldpath, const char *newpath, unsigned int flags)
{
    struct mattx_vfs_rename_req *req;
    int err;

    if (strlen(oldpath) >= sizeof(req->oldpath) || strlen(newpath) >= sizeof(req->newpath))
        return -ENAMETOOLONG;

    if (node_id == my_node_id) {
        mattx_dbg("[VFS] RENAME '%s' -> '%s' flags 0x%x (local)\n", oldpath, newpath, flags);
        return mattx_vfs_rename_apply(oldpath, newpath, flags);
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    req->flags = flags;
    strscpy(req->oldpath, oldpath, sizeof(req->oldpath));
    strscpy(req->newpath, newpath, sizeof(req->newpath));

    err = mattx_vfs_rpc_sync(node_id, MATTX_MSG_VFS_RENAME_REQ, req, sizeof(*req), "RENAME");
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_rename);

struct mattx_vfs_rename_kworker_ctx { struct work_struct work; struct mattx_vfs_rename_req req; int target_node; };

static void mattx_vfs_rename_kworker(struct work_struct *work)
{
    struct mattx_vfs_rename_kworker_ctx *ctx = container_of(work, struct mattx_vfs_rename_kworker_ctx, work);
    struct mattx_vfs_rename_req *req = &ctx->req;
    bool abandoned = false;
    int err;

    req->oldpath[sizeof(req->oldpath) - 1] = '\0';
    req->newpath[sizeof(req->newpath) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] RENAME (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        struct cred *cred = mattx_vfs_user_cred(req->uid, req->gid);

        if (!cred) {
            err = -ENOMEM;
        } else {
            const struct cred *old_cred = override_creds(cred);

            mattx_dbg("[VFS] RENAME '%s' -> '%s' flags 0x%x (req %llu) from Node %d (kworker)\n",
                      req->oldpath, req->newpath, req->flags, req->req_id, ctx->target_node);
            err = mattx_vfs_rename_apply(req->oldpath, req->newpath, req->flags & (RENAME_NOREPLACE | RENAME_EXCHANGE));
            revert_creds(old_cred);
            put_cred(cred);
        }
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);       // a CANCEL during the rename is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] RENAME (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] RENAME (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_status_reply_send(ctx->target_node, MATTX_MSG_VFS_RENAME_REPLY, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_rename_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_rename_req *req = payload;
    struct mattx_vfs_rename_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[VFS] RENAME_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_status_reply_send(hdr->sender_id, MATTX_MSG_VFS_RENAME_REPLY, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_rename_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_rename_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    mattx_vfs_status_reply_common(hdr, payload, "VFS_RENAME");
}

// ---- symlink ----
// The home node does not look at the target: it is a string (it may even point to nothing)
static int mattx_vfs_symlink_apply(const char *target, const char *linkpath)
{
    struct path parent;
    struct dentry *dentry;
    int err;

    dentry = mattx_vfs_creat_start(linkpath, &parent, 0);
    if (IS_ERR(dentry))
        return PTR_ERR(dentry);

    err = vfs_symlink(mnt_idmap(parent.mnt), d_inode(parent.dentry), dentry, target MATTX_VFS_DELEG_ARG);

    mattx_vfs_creat_end(&parent, dentry);
    return err;
}

int mattx_rpc_vfs_symlink(int node_id, const char *target, const char *linkpath)
{
    struct mattx_vfs_symlink_req *req;
    int err;

    if (strlen(target) >= sizeof(req->target) || strlen(linkpath) >= sizeof(req->linkpath))
        return -ENAMETOOLONG;

    if (node_id == my_node_id) {
        mattx_dbg("[VFS] SYMLINK '%s' -> '%s' (local)\n", linkpath, target);
        return mattx_vfs_symlink_apply(target, linkpath);
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    strscpy(req->target, target, sizeof(req->target));
    strscpy(req->linkpath, linkpath, sizeof(req->linkpath));

    err = mattx_vfs_rpc_sync(node_id, MATTX_MSG_VFS_SYMLINK_REQ, req, sizeof(*req), "SYMLINK");
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_symlink);

struct mattx_vfs_symlink_kworker_ctx { struct work_struct work; struct mattx_vfs_symlink_req req; int target_node; };

static void mattx_vfs_symlink_kworker(struct work_struct *work)
{
    struct mattx_vfs_symlink_kworker_ctx *ctx = container_of(work, struct mattx_vfs_symlink_kworker_ctx, work);
    struct mattx_vfs_symlink_req *req = &ctx->req;
    bool abandoned = false;
    int err;

    req->target[sizeof(req->target) - 1] = '\0';
    req->linkpath[sizeof(req->linkpath) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] SYMLINK (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        struct cred *cred = mattx_vfs_user_cred(req->uid, req->gid);

        if (!cred) {
            err = -ENOMEM;
        } else {
            const struct cred *old_cred = override_creds(cred);

            mattx_dbg("[VFS] SYMLINK '%s' -> '%s' (req %llu) from Node %d (kworker)\n", req->linkpath, req->target, req->req_id, ctx->target_node);
            err = mattx_vfs_symlink_apply(req->target, req->linkpath);
            revert_creds(old_cred);
            put_cred(cred);
        }
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);       // a CANCEL during the operation is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] SYMLINK (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] SYMLINK (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_status_reply_send(ctx->target_node, MATTX_MSG_VFS_SYMLINK_REPLY, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_symlink_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_symlink_req *req = payload;
    struct mattx_vfs_symlink_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[VFS] SYMLINK_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_status_reply_send(hdr->sender_id, MATTX_MSG_VFS_SYMLINK_REPLY, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_symlink_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_symlink_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    mattx_vfs_status_reply_common(hdr, payload, "VFS_SYMLINK");
}

// ---- link ----
static int mattx_vfs_link_apply(const char *oldpath, const char *newpath)
{
    struct path old, parent;
    struct dentry *dentry;
    int err;

    err = kern_path(oldpath, 0, &old);              // like link(2): a symlink is linked itself
    if (err)
        return err;

    dentry = mattx_vfs_creat_start(newpath, &parent, 0);
    if (IS_ERR(dentry)) {
        err = PTR_ERR(dentry);
        goto out_old;
    }

    err = -EXDEV;
    if (old.mnt == parent.mnt)
        err = vfs_link(old.dentry, mnt_idmap(parent.mnt), d_inode(parent.dentry), dentry, NULL);

    mattx_vfs_creat_end(&parent, dentry);
out_old:
    path_put(&old);
    return err;
}

int mattx_rpc_vfs_link(int node_id, const char *oldpath, const char *newpath)
{
    struct mattx_vfs_link_req *req;
    int err;

    if (strlen(oldpath) >= sizeof(req->oldpath) || strlen(newpath) >= sizeof(req->newpath))
        return -ENAMETOOLONG;

    if (node_id == my_node_id) {
        mattx_dbg("[VFS] LINK '%s' -> '%s' (local)\n", newpath, oldpath);
        return mattx_vfs_link_apply(oldpath, newpath);
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    strscpy(req->oldpath, oldpath, sizeof(req->oldpath));
    strscpy(req->newpath, newpath, sizeof(req->newpath));

    err = mattx_vfs_rpc_sync(node_id, MATTX_MSG_VFS_LINK_REQ, req, sizeof(*req), "LINK");
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_link);

struct mattx_vfs_link_kworker_ctx { struct work_struct work; struct mattx_vfs_link_req req; int target_node; };

static void mattx_vfs_link_kworker(struct work_struct *work)
{
    struct mattx_vfs_link_kworker_ctx *ctx = container_of(work, struct mattx_vfs_link_kworker_ctx, work);
    struct mattx_vfs_link_req *req = &ctx->req;
    bool abandoned = false;
    int err;

    req->oldpath[sizeof(req->oldpath) - 1] = '\0';
    req->newpath[sizeof(req->newpath) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] LINK (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        struct cred *cred = mattx_vfs_user_cred(req->uid, req->gid);

        if (!cred) {
            err = -ENOMEM;
        } else {
            const struct cred *old_cred = override_creds(cred);

            mattx_dbg("[VFS] LINK '%s' -> '%s' (req %llu) from Node %d (kworker)\n", req->newpath, req->oldpath, req->req_id, ctx->target_node);
            err = mattx_vfs_link_apply(req->oldpath, req->newpath);
            revert_creds(old_cred);
            put_cred(cred);
        }
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);       // a CANCEL during the operation is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] LINK (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] LINK (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_status_reply_send(ctx->target_node, MATTX_MSG_VFS_LINK_REPLY, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_link_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_link_req *req = payload;
    struct mattx_vfs_link_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[VFS] LINK_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_status_reply_send(hdr->sender_id, MATTX_MSG_VFS_LINK_REPLY, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_link_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_link_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    mattx_vfs_status_reply_common(hdr, payload, "VFS_LINK");
}

// ---- readlink: the target of a symlink; the only one of the three that answers with data ----
static int mattx_vfs_readlink_apply(const char *path, char *buf, size_t size)
{
    struct path p;
    DEFINE_DELAYED_CALL(done);
    const char *link;
    size_t len;
    int err;

    err = kern_path(path, 0, &p);                   // the link itself
    if (err)
        return err;

    if (!d_is_symlink(p.dentry)) {
        err = -EINVAL;
        goto out;
    }
    link = vfs_get_link(p.dentry, &done);
    if (IS_ERR(link)) {
        err = PTR_ERR(link);
        goto out;
    }
    len = strlen(link);
    if (len >= size) {
        err = -ENAMETOOLONG;
    } else {
        memcpy(buf, link, len);
        err = (int)len;
    }
    do_delayed_call(&done);
out:
    path_put(&p);
    return err;
}

// Returns the length of the target (no NUL) or -errno; buf is at least 256 bytes
int mattx_rpc_vfs_readlink(int node_id, const char *path, char *buf, size_t size)
{
    struct mattx_vfs_readlink_req *req;
    struct mattx_ticket *t;
    int err;

    if (strlen(path) >= sizeof(req->path))
        return -ENAMETOOLONG;

    if (node_id == my_node_id) {
        mattx_dbg("[VFS] READLINK '%s' (local)\n", path);
        return mattx_vfs_readlink_apply(path, buf, size);
    }

    if (node_id < 0 || node_id >= MAX_NODES || !READ_ONCE(cluster_map[node_id]))
        return -ENOTCONN;

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    strscpy(req->path, path, sizeof(req->path));

    t = mattx_ticket_add(0, node_id, sizeof(((struct mattx_vfs_readlink_reply *)0)->target));
    if (!t) {
        kfree(req);
        return -ENOMEM;
    }
    req->req_id = t->req_id;

    mattx_dbg("[VFS] READLINK '%s' on Node %d as req %u. Sleeping...\n", path, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_READLINK_REQ, req, sizeof(*req)) < 0)
        err = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        err = (int)mattx_ticket_errno(-EINTR);          // readlink changes nothing: the restart simply asks again; 0040c
    else
        err = (int)mattx_ticket_errno(t->retval);       // 0040c: the final answer of a cancelled readlink is -EINTR: restart

    if (err >= 0) {             // retval is the length, the target is the payload
        if (!t->data || (size_t)err > t->data_len || (size_t)err >= size) {
            err = -EIO;
        } else {
            memcpy(buf, t->data, err);
        }
    }
    mattx_dbg("[VFS] READLINK '%s' on Node %d (req %u) woke up: %d\n", path, node_id, t->req_id, err);
    mattx_ticket_del(t);
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_readlink);

struct mattx_vfs_readlink_kworker_ctx { struct work_struct work; struct mattx_vfs_readlink_req req; int target_node; };

static void mattx_vfs_readlink_send(int node, u64 req_id, int error, const char *target, int len)
{
    struct mattx_vfs_readlink_reply *reply;
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (!link)
        return;
    reply = kzalloc(sizeof(*reply), GFP_KERNEL);
    if (!reply)
        return;
    reply->req_id = req_id;
    reply->error = error < 0 ? error : len;
    if (error >= 0 && len > 0) {
        reply->len = len;
        memcpy(reply->target, target, len);
    }
    mattx_comm_send(link, MATTX_MSG_VFS_READLINK_REPLY, reply, sizeof(*reply));
    kfree(reply);
}

static void mattx_vfs_readlink_kworker(struct work_struct *work)
{
    struct mattx_vfs_readlink_kworker_ctx *ctx = container_of(work, struct mattx_vfs_readlink_kworker_ctx, work);
    struct mattx_vfs_readlink_req *req = &ctx->req;
    char target[sizeof(((struct mattx_vfs_readlink_reply *)0)->target)];
    bool abandoned = false;
    int err;

    req->path[sizeof(req->path) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] READLINK (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[VFS] READLINK '%s' (req %llu) from Node %d (kworker)\n", req->path, req->req_id, ctx->target_node);
        err = mattx_vfs_readlink_apply(req->path, target, sizeof(target));
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);
    }

    if (abandoned) {
        mattx_dbg("[VFS] READLINK (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] READLINK (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_readlink_send(ctx->target_node, req->req_id, err, target, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_readlink_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_readlink_req *req = payload;
    struct mattx_vfs_readlink_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[VFS] READLINK_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_readlink_send(hdr->sender_id, req->req_id, -ENOMEM, NULL, 0);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_readlink_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_readlink_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_readlink_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received VFS_READLINK_REPLY req %llu. Result: %d\n", reply->req_id, reply->error);
    if (reply->error >= 0 && reply->len > sizeof(reply->target)) {
        mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, -EIO, NULL, 0);
        return;
    }
    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, reply->error,
                               reply->error >= 0 ? reply->target : NULL, reply->error >= 0 ? reply->len : 0))
        mattx_dbg("[RPC] VFS_READLINK_REPLY req %llu: nobody waits for it any more, dropped\n", reply->req_id);
}

// ---- statfs: df / statfs() of a MattXFS path, the numbers of the home filesystem ----
static int mattx_vfs_statfs_apply(const char *path, struct mattx_vfs_statfs_reply *r)
{
    struct kstatfs ks;
    struct path p;
    int err;

    memset(&ks, 0, sizeof(ks));
    err = kern_path(path, LOOKUP_FOLLOW, &p);
    if (err)
        return err;
    err = vfs_statfs(&p, &ks);
    if (!err) {
        r->bsize = ks.f_bsize;
        r->frsize = ks.f_frsize;
        r->namelen = ks.f_namelen;
        r->flags = ks.f_flags;
        r->blocks = ks.f_blocks;
        r->bfree = ks.f_bfree;
        r->bavail = ks.f_bavail;
        r->files = ks.f_files;
        r->ffree = ks.f_ffree;
    }
    path_put(&p);
    return err;
}

// f_type and f_fsid stay the MattXFS ones (the caller's kstatfs comes pre-filled by simple_statfs)
static void mattx_vfs_statfs_fill(struct kstatfs *out, const struct mattx_vfs_statfs_reply *r)
{
    out->f_bsize = r->bsize;
    out->f_frsize = r->frsize;
    out->f_namelen = r->namelen;
    out->f_flags = r->flags;
    out->f_blocks = r->blocks;
    out->f_bfree = r->bfree;
    out->f_bavail = r->bavail;
    out->f_files = r->files;
    out->f_ffree = r->ffree;
}

int mattx_rpc_vfs_statfs(int node_id, const char *path, struct kstatfs *out)
{
    struct mattx_vfs_statfs_req *req;
    struct mattx_vfs_statfs_reply local;
    struct mattx_ticket *t;
    int err;

    if (strlen(path) >= sizeof(req->path))
        return -ENAMETOOLONG;

    if (node_id == my_node_id) {
        memset(&local, 0, sizeof(local));
        mattx_dbg("[VFS] STATFS '%s' (local)\n", path);
        err = mattx_vfs_statfs_apply(path, &local);
        if (!err)
            mattx_vfs_statfs_fill(out, &local);
        return err;
    }

    if (node_id < 0 || node_id >= MAX_NODES || !READ_ONCE(cluster_map[node_id]))
        return -ENOTCONN;

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    strscpy(req->path, path, sizeof(req->path));

    t = mattx_ticket_add(0, node_id, sizeof(struct mattx_vfs_statfs_reply));
    if (!t) {
        kfree(req);
        return -ENOMEM;
    }
    req->req_id = t->req_id;

    mattx_dbg("[VFS] STATFS '%s' on Node %d as req %u. Sleeping...\n", path, node_id, t->req_id);
    if (mattx_comm_send(cluster_map[node_id], MATTX_MSG_VFS_STATFS_REQ, req, sizeof(*req)) < 0)
        err = -EIO;
    else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        err = (int)mattx_ticket_errno(-EINTR);          // statfs changes nothing: the restart simply asks again; 0040c
    else
        err = (int)mattx_ticket_errno(t->retval);       // 0040c: the final answer of a cancelled statfs is -EINTR: restart

    if (err == 0) {
        if (!t->data || t->data_len < sizeof(local)) {
            err = -EIO;
        } else {
            memcpy(&local, t->data, sizeof(local));
            mattx_vfs_statfs_fill(out, &local);
        }
    }
    mattx_dbg("[VFS] STATFS '%s' on Node %d (req %u) woke up: %d\n", path, node_id, t->req_id, err);
    mattx_ticket_del(t);
    kfree(req);
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_statfs);

struct mattx_vfs_statfs_kworker_ctx { struct work_struct work; struct mattx_vfs_statfs_req req; int target_node; };

static void mattx_vfs_statfs_send(int node, struct mattx_vfs_statfs_reply *reply)
{
    struct mattx_link *link = READ_ONCE(cluster_map[node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_VFS_STATFS_REPLY, reply, sizeof(*reply));
}

static void mattx_vfs_statfs_kworker(struct work_struct *work)
{
    struct mattx_vfs_statfs_kworker_ctx *ctx = container_of(work, struct mattx_vfs_statfs_kworker_ctx, work);
    struct mattx_vfs_statfs_req *req = &ctx->req;
    struct mattx_vfs_statfs_reply reply;
    bool abandoned = false;
    int err;

    memset(&reply, 0, sizeof(reply));
    reply.req_id = req->req_id;
    req->path[sizeof(req->path) - 1] = '\0';

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] STATFS (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        mattx_dbg("[VFS] STATFS '%s' (req %llu) from Node %d (kworker)\n", req->path, req->req_id, ctx->target_node);
        err = mattx_vfs_statfs_apply(req->path, &reply);
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);
    }
    reply.error = err;

    if (abandoned) {
        mattx_dbg("[VFS] STATFS (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] STATFS (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_statfs_send(ctx->target_node, &reply);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_statfs_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_statfs_req *req = payload;
    struct mattx_vfs_statfs_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        struct mattx_vfs_statfs_reply reply;

        printk(KERN_ERR "MattX:[VFS] STATFS_REQ %llu: out of memory\n", req->req_id);
        memset(&reply, 0, sizeof(reply));
        reply.req_id = req->req_id;
        reply.error = -ENOMEM;
        mattx_vfs_statfs_send(hdr->sender_id, &reply);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_statfs_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_statfs_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_statfs_reply *reply = payload;

    if (!payload || hdr->length < sizeof(*reply)) return;

    mattx_dbg("[RPC] Received VFS_STATFS_REPLY req %llu. Result: %d\n", reply->req_id, reply->error);
    if (!mattx_ticket_complete(hdr->sender_id, 0, (u32)reply->req_id, reply->error,
                               reply->error == 0 ? reply : NULL, reply->error == 0 ? sizeof(*reply) : 0))
        mattx_dbg("[RPC] VFS_STATFS_REPLY req %llu: nobody waits for it any more, dropped\n", reply->req_id);
}

// ---- fallocate of an open MattXFS file ----
/*
 * COLLAPSE_RANGE / INSERT_RANGE are not idempotent: an interrupted wait cannot restart them (the home node may have done
 * it already), the application gets EINTR and must look. The other modes (allocate, keep size, punch, zero, unshare)
 * can be done twice with the same result, so the system call is simply restarted.
 */
static bool mattx_falloc_restartable(int mode)
{
    return !(mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE));
}

int mattx_rpc_vfs_fallocate(int node_id, int remote_fd, int mode, loff_t offset, loff_t len)
{
    struct mattx_vfs_fallocate_req *req;
    int err;

    // The home node's own MattXFS mount: the same kernel call in the caller's thread
    if (node_id == my_node_id) {
        struct file *f = mattx_mfs_slot_get(remote_fd, my_node_id, "FALLOCATE");

        if (!f)
            return -EBADF;
        mattx_dbg("[VFS] FALLOCATE fd %d mode 0x%x off %lld len %lld (local)\n", remote_fd, mode, (long long)offset, (long long)len);
        err = vfs_fallocate(f, mode, offset, len);
        fput(f);
        return err;
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    req->remote_fd = remote_fd;
    req->uid = from_kuid(&init_user_ns, current_fsuid());
    req->gid = from_kgid(&init_user_ns, current_fsgid());
    req->mode = mode;
    req->offset = offset;
    req->len = len;

    err = mattx_vfs_rpc_sync(node_id, MATTX_MSG_VFS_FALLOCATE_REQ, req, sizeof(*req), "FALLOCATE");
    kfree(req);
    if (err == -ERESTARTSYS && !mattx_falloc_restartable(mode))
        err = -EINTR;
    return err;
}
EXPORT_SYMBOL(mattx_rpc_vfs_fallocate);

struct mattx_vfs_fallocate_kworker_ctx { struct work_struct work; struct mattx_vfs_fallocate_req req; int target_node; };

static void mattx_vfs_fallocate_kworker(struct work_struct *work)
{
    struct mattx_vfs_fallocate_kworker_ctx *ctx = container_of(work, struct mattx_vfs_fallocate_kworker_ctx, work);
    struct mattx_vfs_fallocate_req *req = &ctx->req;
    bool abandoned = false;
    int err;

    if (mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id)) {
        mattx_dbg("[VFS] FALLOCATE (req %llu) cancelled by the Surrogate before it started, skipped\n", req->req_id);
        err = -EINTR;
    } else if (READ_ONCE(mattx_cancellable_stopping) || !READ_ONCE(cluster_map[ctx->target_node])) {
        abandoned = true;
        err = -EINTR;
    } else {
        struct cred *cred = mattx_vfs_user_cred(req->uid, req->gid);

        if (!cred) {
            err = -ENOMEM;
        } else {
            const struct cred *old_cred = override_creds(cred);
            struct file *f = mattx_mfs_slot_get(req->remote_fd, ctx->target_node, "FALLOCATE");

            if (!f) {
                err = -EBADF;
            } else {
                mattx_dbg("[VFS] FALLOCATE fd %d mode 0x%x off %lld len %lld (req %llu) from Node %d (kworker)\n", req->remote_fd,
                          req->mode, (long long)req->offset, (long long)req->len, req->req_id, ctx->target_node);
                err = vfs_fallocate(f, req->mode, req->offset, req->len);
                fput(f);
            }
            revert_creds(old_cred);
            put_cred(cred);
        }
        mattx_req_take_cancelled(ctx->target_node, 0, (u32)req->req_id);       // a CANCEL during the fallocate is of no use any more
    }

    if (abandoned) {
        mattx_dbg("[VFS] FALLOCATE (req %llu): nobody left to answer, reply dropped\n", req->req_id);
    } else {
        mattx_dbg("[VFS] FALLOCATE (req %llu) done: %d\n", req->req_id, err);
        mattx_vfs_status_reply_send(ctx->target_node, MATTX_MSG_VFS_FALLOCATE_REPLY, req->req_id, err);
    }

    kfree(ctx);
    atomic_dec(&mattx_cancellable_inflight);
}

static void handle_vfs_fallocate_req(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_vfs_fallocate_req *req = payload;
    struct mattx_vfs_fallocate_kworker_ctx *ctx;

    if (!payload || hdr->length < sizeof(*req)) return;
    if (hdr->sender_id >= MAX_NODES || READ_ONCE(mattx_cancellable_stopping)) return;

    ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
    if (!ctx) {
        printk(KERN_ERR "MattX:[VFS] FALLOCATE_REQ %llu: out of memory\n", req->req_id);
        mattx_vfs_status_reply_send(hdr->sender_id, MATTX_MSG_VFS_FALLOCATE_REPLY, req->req_id, -ENOMEM);
        return;
    }
    INIT_WORK(&ctx->work, mattx_vfs_fallocate_kworker);
    memcpy(&ctx->req, req, sizeof(*req));
    ctx->target_node = hdr->sender_id;
    atomic_inc(&mattx_cancellable_inflight);
    mattx_queue_wait_work(&ctx->work);
}

static void handle_vfs_fallocate_reply(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    mattx_vfs_status_reply_common(hdr, payload, "VFS_FALLOCATE");
}

/*
 * A node is gone (its socket died, or it is disconnected / replaced / unloaded): every file it had open here goes
 * with it. Without this the slots of a crashed Surrogate stayed forever, and with them whatever the files hold:
 * the file locks of issue #67 (P3) would wedge every other node. Dropping the slot reference is all it takes: the
 * file is released (and its locks with it) as soon as the last request that still works on it has finished.
 * Idempotent: called when the receiver sees the socket die and again from mattx_comm_disconnect(), because a
 * request that was still in a kworker may install a slot for the dead node in between. Files that were opened on
 * this node itself (the local fast path) are never touched.
 */
void mattx_vfs_node_gone(int node_id)
{
    mattx_gpoll_node_gone(node_id);    // 0078
    int i, n = 0;

    if (node_id < 0 || node_id >= MAX_NODES || node_id == my_node_id)
        return;

    for (i = 0; i < MAX_EXPORT_FILES; i++) {
        struct file *f = NULL;

        spin_lock(&mfs_file_lock);
        if (mfs_open_files[i] && mfs_open_owner[i] == node_id) {
            f = mfs_open_files[i];
            mfs_open_files[i] = NULL;
        }
        spin_unlock(&mfs_file_lock);

        if (f) {                // fput safely OUTSIDE the spinlock
            fput(f);
            n++;
        }
    }
    if (n)
        mattx_dbg("[VFS] Node %d is gone: closed the %d MattXFS files it had open here\n", node_id, n);
}

void mattx_fileio_init_handlers(void) {
    int lk;

    for (lk = 0; lk < MATTX_DEPUTY_LOCKS; lk++)
        mutex_init(&mattx_deputy_scratch_lock[lk]);

    mattx_unloading = false;
    mattx_dsm_txn_init();
    mattx_dsm_wq = alloc_ordered_workqueue("mattx_dsm", WQ_MEM_RECLAIM);
    if (!mattx_dsm_wq)
        printk(KERN_WARNING "MattX: no ordered workqueue for the DSM Data Bombs, using the system one (no ordering)\n");
    mattx_wait_wq = alloc_workqueue("mattx_wait", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
    if (!mattx_wait_wq)
        printk(KERN_WARNING "MattX: no private workqueue for poll/epoll waiters, using the system one\n");
    mattx_register_handler(MATTX_MSG_SYSCALL_FWD, handle_syscall_fwd);
    mattx_register_handler(MATTX_MSG_SYS_OPEN_REQ, handle_sys_open_req);
    mattx_register_handler(MATTX_MSG_SYS_OPEN_REPLY, handle_sys_open_reply);
    mattx_register_handler(MATTX_MSG_SYS_CLOSE_REQ, handle_sys_close_req);
    mattx_register_handler(MATTX_MSG_SYS_READ_REQ, handle_sys_read_req);
    mattx_register_handler(MATTX_MSG_SYS_READ_REPLY, handle_sys_read_reply);
    mattx_register_handler(MATTX_MSG_SYS_WRITE_REQ, handle_sys_write_req);
    mattx_register_handler(MATTX_MSG_SYS_WRITE_REPLY, handle_sys_write_reply);
    mattx_register_handler(MATTX_MSG_SYS_SETLKW_REQ, handle_sys_setlkw_req);
    mattx_register_handler(MATTX_MSG_SYS_SETLKW_REPLY, handle_sys_setlkw_reply);
    mattx_register_handler(MATTX_MSG_SYS_LSEEK_REQ, handle_sys_lseek_req);
    mattx_register_handler(MATTX_MSG_SYS_LSEEK_REPLY, handle_sys_lseek_reply);
    mattx_register_handler(MATTX_MSG_SYS_STATX_REQ, handle_sys_statx_req);
    mattx_register_handler(MATTX_MSG_SYS_STATX_REPLY, handle_sys_statx_reply);
    mattx_register_handler(MATTX_MSG_SYS_DUP_REQ, handle_sys_dup_req);
    mattx_register_handler(MATTX_MSG_SYS_DUP_REPLY, handle_sys_dup_reply);
    mattx_register_handler(MATTX_MSG_SYS_FSYNC_REQ, handle_sys_fsync_req);
    mattx_register_handler(MATTX_MSG_SYS_FSYNC_REPLY, handle_sys_fsync_reply);
    mattx_register_handler(MATTX_MSG_SYS_UNLINK_REQ, handle_sys_unlink_req);
    mattx_register_handler(MATTX_MSG_SYS_UNLINK_REPLY, handle_sys_unlink_reply);
    mattx_register_handler(MATTX_MSG_SYS_SOCKET_REQ, handle_sys_socket_req);
    mattx_register_handler(MATTX_MSG_SYS_SOCKET_REPLY, handle_sys_socket_reply);
    mattx_register_handler(MATTX_MSG_SYS_CONNECT_REQ, handle_sys_connect_req);
    mattx_register_handler(MATTX_MSG_SYS_CONNECT_REPLY, handle_sys_connect_reply);
    mattx_register_handler(MATTX_MSG_SYS_BIND_REQ, handle_sys_bind_req);
    mattx_register_handler(MATTX_MSG_SYS_BIND_REPLY, handle_sys_bind_reply);
    mattx_register_handler(MATTX_MSG_SYS_LISTEN_REQ, handle_sys_listen_req);
    mattx_register_handler(MATTX_MSG_SYS_LISTEN_REPLY, handle_sys_listen_reply);
    mattx_register_handler(MATTX_MSG_SYS_SEND_REQ, handle_sys_send_req);
    mattx_register_handler(MATTX_MSG_SYS_SEND_REPLY, handle_sys_send_reply);
    mattx_register_handler(MATTX_MSG_SYS_RECV_REQ, handle_sys_recv_req);
    mattx_register_handler(MATTX_MSG_SYS_RECV_REPLY, handle_sys_recv_reply);
    mattx_register_handler(MATTX_MSG_SYS_ACCEPT_REQ, handle_sys_accept_req);
    mattx_register_handler(MATTX_MSG_SYS_ACCEPT_REPLY, handle_sys_accept_reply);
    mattx_register_handler(MATTX_MSG_SYS_POLL_REQ, handle_sys_poll_req);
    mattx_register_handler(MATTX_MSG_SYS_POLL_REPLY, handle_sys_poll_reply);
    mattx_register_handler(MATTX_MSG_VFS_GETATTR_REQ, handle_vfs_getattr_req);
    mattx_register_handler(MATTX_MSG_VFS_GETATTR_REPLY, handle_vfs_getattr_reply);
    mattx_register_handler(MATTX_MSG_VFS_READDIR_REQ, handle_vfs_readdir_req);
    mattx_register_handler(MATTX_MSG_VFS_READDIR_REPLY, handle_vfs_readdir_reply);
    mattx_register_handler(MATTX_MSG_VFS_OPEN_REQ, handle_vfs_open_req);
    mattx_register_handler(MATTX_MSG_VFS_OPEN_REPLY, handle_vfs_open_reply);
    mattx_register_handler(MATTX_MSG_VFS_READ_REQ, handle_vfs_read_req);
    mattx_register_handler(MATTX_MSG_VFS_READ_REPLY, handle_vfs_read_reply);
    mattx_register_handler(MATTX_MSG_VFS_WRITE_REQ, handle_vfs_write_req);
    mattx_register_handler(MATTX_MSG_VFS_WRITE_REPLY, handle_vfs_write_reply);
    mattx_register_handler(MATTX_MSG_VFS_CLOSE_REQ, handle_vfs_close_req);
    mattx_register_handler(MATTX_MSG_VFS_LSEEK_REQ, handle_vfs_lseek_req);
    mattx_register_handler(MATTX_MSG_VFS_LSEEK_REPLY, handle_vfs_lseek_reply);
    mattx_register_handler(MATTX_MSG_VFS_FSYNC_REQ, handle_vfs_fsync_req);
    mattx_register_handler(MATTX_MSG_VFS_FSYNC_REPLY, handle_vfs_fsync_reply);
    mattx_register_handler(MATTX_MSG_VFS_LOCK_REQ, handle_vfs_lock_req);
    mattx_register_handler(MATTX_MSG_VFS_LOCK_REPLY, handle_vfs_lock_reply);
    mattx_register_handler(MATTX_MSG_VFS_FLOCK_REQ, handle_vfs_flock_req);
    mattx_register_handler(MATTX_MSG_VFS_FLOCK_REPLY, handle_vfs_flock_reply);
    mattx_register_handler(MATTX_MSG_SYS_FLOCK_REQ, handle_sys_flock_req);
    mattx_register_handler(MATTX_MSG_SYS_FLOCK_REPLY, handle_sys_flock_reply);
    mattx_register_handler(MATTX_MSG_VFS_SETATTR_REQ, handle_vfs_setattr_req);
    mattx_register_handler(MATTX_MSG_VFS_SETATTR_REPLY, handle_vfs_setattr_reply);
    mattx_register_handler(MATTX_MSG_SYS_FSETATTR_REQ, handle_sys_fsetattr_req);
    mattx_register_handler(MATTX_MSG_SYS_FSETATTR_REPLY, handle_sys_fsetattr_reply);
    mattx_register_handler(MATTX_MSG_SYS_FALLOCATE_REQ, handle_sys_fallocate_req);
    mattx_register_handler(MATTX_MSG_SYS_FALLOCATE_REPLY, handle_sys_fallocate_reply);
    mattx_register_handler(MATTX_MSG_SYS_UNLINKAT_REQ, handle_sys_unlinkat_req);
    mattx_register_handler(MATTX_MSG_SYS_UNLINKAT_REPLY, handle_sys_unlinkat_reply);
    mattx_register_handler(MATTX_MSG_SYS_MKDIRAT_REQ, handle_sys_mkdirat_req);
    mattx_register_handler(MATTX_MSG_SYS_MKDIRAT_REPLY, handle_sys_mkdirat_reply);
    mattx_register_handler(MATTX_MSG_SYS_RENAMEAT2_REQ, handle_sys_renameat2_req);
    mattx_register_handler(MATTX_MSG_SYS_RENAMEAT2_REPLY, handle_sys_renameat2_reply);
    mattx_register_handler(MATTX_MSG_SYS_LINKAT_REQ, handle_sys_linkat_req);
    mattx_register_handler(MATTX_MSG_SYS_LINKAT_REPLY, handle_sys_linkat_reply);
    mattx_register_handler(MATTX_MSG_SYS_SYMLINKAT_REQ, handle_sys_symlinkat_req);
    mattx_register_handler(MATTX_MSG_SYS_SYMLINKAT_REPLY, handle_sys_symlinkat_reply);
    mattx_register_handler(MATTX_MSG_SYS_FCHMODAT2_REQ, handle_sys_fchmodat2_req);
    mattx_register_handler(MATTX_MSG_SYS_FCHMODAT2_REPLY, handle_sys_fchmodat2_reply);
    mattx_register_handler(MATTX_MSG_SYS_FCHOWNAT_REQ, handle_sys_fchownat_req);
    mattx_register_handler(MATTX_MSG_SYS_FCHOWNAT_REPLY, handle_sys_fchownat_reply);
    mattx_register_handler(MATTX_MSG_SYS_TRUNCATE_REQ, handle_sys_truncate_req);
    mattx_register_handler(MATTX_MSG_SYS_TRUNCATE_REPLY, handle_sys_truncate_reply);
    mattx_register_handler(MATTX_MSG_SYS_UTIMENSAT_REQ, handle_sys_utimensat_req);
    mattx_register_handler(MATTX_MSG_SYS_UTIMENSAT_REPLY, handle_sys_utimensat_reply);
    mattx_register_handler(MATTX_MSG_SYS_CHDIR_REQ, handle_sys_chdir_req);
    mattx_register_handler(MATTX_MSG_SYS_CHDIR_REPLY, handle_sys_chdir_reply);
    mattx_register_handler(MATTX_MSG_SYS_FCHDIR_REQ, handle_sys_fchdir_req);
    mattx_register_handler(MATTX_MSG_SYS_FCHDIR_REPLY, handle_sys_fchdir_reply);
    mattx_register_handler(MATTX_MSG_SYS_GETCWD_REQ, handle_sys_getcwd_req);
    mattx_register_handler(MATTX_MSG_SYS_GETCWD_REPLY, handle_sys_getcwd_reply);
    mattx_register_handler(MATTX_MSG_VFS_MKDIR_REQ, handle_vfs_mkdir_req);
    mattx_register_handler(MATTX_MSG_VFS_MKDIR_REPLY, handle_vfs_mkdir_reply);
    mattx_register_handler(MATTX_MSG_VFS_RMDIR_REQ, handle_vfs_rmdir_req);
    mattx_register_handler(MATTX_MSG_VFS_RMDIR_REPLY, handle_vfs_rmdir_reply);
    mattx_register_handler(MATTX_MSG_VFS_RENAME_REQ, handle_vfs_rename_req);
    mattx_register_handler(MATTX_MSG_VFS_RENAME_REPLY, handle_vfs_rename_reply);
    mattx_register_handler(MATTX_MSG_VFS_SYMLINK_REQ, handle_vfs_symlink_req);
    mattx_register_handler(MATTX_MSG_VFS_SYMLINK_REPLY, handle_vfs_symlink_reply);
    mattx_register_handler(MATTX_MSG_VFS_LINK_REQ, handle_vfs_link_req);
    mattx_register_handler(MATTX_MSG_VFS_LINK_REPLY, handle_vfs_link_reply);
    mattx_register_handler(MATTX_MSG_VFS_READLINK_REQ, handle_vfs_readlink_req);
    mattx_register_handler(MATTX_MSG_VFS_READLINK_REPLY, handle_vfs_readlink_reply);
    mattx_register_handler(MATTX_MSG_VFS_STATFS_REQ, handle_vfs_statfs_req);
    mattx_register_handler(MATTX_MSG_VFS_STATFS_REPLY, handle_vfs_statfs_reply);
    mattx_register_handler(MATTX_MSG_VFS_FALLOCATE_REQ, handle_vfs_fallocate_req);
    mattx_register_handler(MATTX_MSG_VFS_FALLOCATE_REPLY, handle_vfs_fallocate_reply);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_CREATE_REQ, handle_sys_epoll_create_req);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_CREATE_REPLY, handle_sys_epoll_create_reply);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_CTL_REQ, handle_sys_epoll_ctl_req);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_CTL_REPLY, handle_sys_epoll_ctl_reply);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_WAIT_REQ, handle_sys_epoll_wait_req);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_WAIT_REPLY, handle_sys_epoll_wait_reply);
    mattx_register_handler(MATTX_MSG_SYS_EPOLL_WAIT_CANCEL, handle_sys_epoll_wait_cancel);
    mattx_register_handler(MATTX_MSG_SYS_REQ_CANCEL, handle_sys_req_cancel);
    mattx_register_handler(MATTX_MSG_SYS_GETSOCKNAME_REQ, handle_sys_getsockname_req);
    mattx_register_handler(MATTX_MSG_SYS_GETSOCKNAME_REPLY, handle_sys_getsockname_reply);
    mattx_register_handler(MATTX_MSG_SYS_GETPEERNAME_REQ, handle_sys_getpeername_req);
    mattx_register_handler(MATTX_MSG_SYS_GETPEERNAME_REPLY, handle_sys_getpeername_reply);
    mattx_register_handler(MATTX_MSG_SYS_SETSOCKOPT_REQ, handle_sys_setsockopt_req);
    mattx_register_handler(MATTX_MSG_SYS_SETSOCKOPT_REPLY, handle_sys_setsockopt_reply);
    mattx_register_handler(MATTX_MSG_SYS_GETSOCKOPT_REQ, handle_sys_getsockopt_req);
    mattx_register_handler(MATTX_MSG_SYS_GETSOCKOPT_REPLY, handle_sys_getsockopt_reply);
    mattx_register_handler(MATTX_MSG_SYS_SENDMSG_REQ, handle_sys_sendmsg_req);
    mattx_register_handler(MATTX_MSG_SYS_SENDMSG_REPLY, handle_sys_sendmsg_reply);
    mattx_register_handler(MATTX_MSG_SYS_RECVMSG_REQ, handle_sys_recvmsg_req);
    mattx_register_handler(MATTX_MSG_SYS_RECVMSG_REPLY, handle_sys_recvmsg_reply);
    mattx_register_handler(MATTX_MSG_SYS_UNAME_REQ, handle_sys_uname_req);
    mattx_register_handler(MATTX_MSG_SYS_UNAME_REPLY, handle_sys_uname_reply);
    mattx_register_handler(MATTX_MSG_SYS_PRLIMIT64_REQ, handle_sys_prlimit64_req);
    mattx_register_handler(MATTX_MSG_SYS_PRLIMIT64_REPLY, handle_sys_prlimit64_reply);
    mattx_register_handler(MATTX_MSG_SYS_PRCTL_REQ, handle_sys_prctl_req);
    mattx_register_handler(MATTX_MSG_SYS_PRCTL_REPLY, handle_sys_prctl_reply);
    mattx_register_handler(MATTX_MSG_SYS_FCNTL_REPLY, handle_sys_fcntl_reply);
    mattx_register_handler(MATTX_MSG_SYS_FCNTL_REQ, handle_sys_fcntl_req);
    mattx_register_handler(MATTX_MSG_SYS_IOCTL_REPLY, handle_sys_ioctl_reply);
    mattx_register_handler(MATTX_MSG_SYS_IOCTL_REQ, handle_sys_ioctl_req);
    mattx_register_handler(MATTX_MSG_SYS_STATFS_REQ, handle_sys_statfs_req);
    mattx_register_handler(MATTX_MSG_SYS_STATFS_REPLY, handle_sys_statfs_reply);
    mattx_register_handler(MATTX_MSG_SYS_FSTATFS_REQ, handle_sys_fstatfs_req);
    mattx_register_handler(MATTX_MSG_SYS_FSTATFS_REPLY, handle_sys_fstatfs_reply);
    mattx_register_handler(MATTX_MSG_SYS_NEWFSTATAT_REQ, handle_sys_newfstatat_req);
    mattx_register_handler(MATTX_MSG_SYS_NEWFSTATAT_REPLY, handle_sys_newfstatat_reply);
    mattx_register_handler(MATTX_MSG_SYS_STATXAT_REQ, handle_sys_statxat_req);
    mattx_register_handler(MATTX_MSG_SYS_STATXAT_REPLY, handle_sys_statxat_reply);
    mattx_register_handler(MATTX_MSG_SYS_FACCESSAT2_REQ, handle_sys_faccessat2_req);
    mattx_register_handler(MATTX_MSG_SYS_FACCESSAT2_REPLY, handle_sys_faccessat2_reply);
    mattx_register_handler(MATTX_MSG_SYS_READLINK_REQ, handle_sys_readlink_req);
    mattx_register_handler(MATTX_MSG_SYS_READLINK_REPLY, handle_sys_readlink_reply);
    mattx_register_handler(MATTX_MSG_SYS_READLINKAT_REQ, handle_sys_readlinkat_req);
    mattx_register_handler(MATTX_MSG_SYS_READLINKAT_REPLY, handle_sys_readlinkat_reply);
    mattx_register_handler(MATTX_MSG_SYS_GETDENTS64_REQ, handle_sys_getdents64_req);
    mattx_register_handler(MATTX_MSG_SYS_GETDENTS64_REPLY, handle_sys_getdents64_reply);
    mattx_register_handler(MATTX_MSG_SYS_PIPE2_REQ, handle_sys_pipe2_req);
    mattx_register_handler(MATTX_MSG_SYS_PIPE2_REPLY, handle_sys_pipe2_reply);

    // --- THE INOTIFY WORMHOLE (VM1 requests, VM2 ticket replies) ---
    mattx_register_handler(MATTX_MSG_SYS_INOTIFY_INIT_REQ, handle_sys_inotify_init_req);
    mattx_register_handler(MATTX_MSG_SYS_INOTIFY_INIT_REPLY, handle_sys_inotify_init_reply);
    mattx_register_handler(MATTX_MSG_SYS_INOTIFY_ADD_WATCH_REQ, handle_sys_inotify_add_watch_req);
    mattx_register_handler(MATTX_MSG_SYS_INOTIFY_ADD_WATCH_REPLY, handle_sys_inotify_add_watch_reply);
    mattx_register_handler(MATTX_MSG_SYS_INOTIFY_RM_WATCH_REQ, handle_sys_inotify_rm_watch_req);
    mattx_register_handler(MATTX_MSG_SYS_INOTIFY_RM_WATCH_REPLY, handle_sys_inotify_rm_watch_reply);
    mattx_register_handler(MATTX_MSG_SYS_SHMGET_REQ, handle_sys_shmget_req);
    mattx_register_handler(MATTX_MSG_SYS_SHMGET_REPLY, handle_sys_shmget_reply);
    mattx_register_handler(MATTX_MSG_SYS_SHMCTL_REQ, handle_sys_shmctl_req);
    mattx_register_handler(MATTX_MSG_SYS_SHMCTL_REPLY, handle_sys_shmctl_reply);
    mattx_register_handler(MATTX_MSG_SYS_SHMDT_REQ, handle_sys_shmdt_req);
    mattx_register_handler(MATTX_MSG_SYS_SHMDT_REPLY, handle_sys_shmdt_reply);
    mattx_register_handler(MATTX_MSG_SYS_SHMAT_REQ, handle_sys_shmat_req);
    mattx_register_handler(MATTX_MSG_SYS_SHMAT_REPLY, handle_sys_shmat_reply);
    mattx_register_handler(MATTX_MSG_DSM_PAGE_FAULT_REQ, handle_dsm_page_fault_req);
    mattx_register_handler(MATTX_MSG_DSM_PAGE_FAULT_REPLY, handle_dsm_page_fault_reply);
    mattx_register_handler(MATTX_MSG_DSM_PAGE_UPDATE, handle_dsm_page_update);
    mattx_register_handler(MATTX_MSG_DSM_WRITE_ACQUIRE_REQ, handle_dsm_write_acquire_req);
    mattx_register_handler(MATTX_MSG_DSM_WRITE_ACQUIRE_REPLY, handle_dsm_write_acquire_reply);
    mattx_register_handler(MATTX_MSG_DSM_INVALIDATE_REQ, handle_dsm_invalidate_req);
    mattx_register_handler(MATTX_MSG_DSM_INVALIDATE_REPLY, handle_dsm_invalidate_reply);
    mattx_register_handler(MATTX_MSG_DSM_FLUSH_REQ, handle_dsm_flush_req);
    mattx_register_handler(MATTX_MSG_DSM_FLUSH_REPLY, handle_dsm_flush_reply);

    mattx_dbg(" [FILEIO] Network handlers registered.\n");
}


// Cleanup all open files to prevent shutdown hangs! ---
// -> Safe cleanup without sleeping inside spinlocks! ---
void mattx_fileio_exit(void) {
    int i, j;
    struct file *f;

    mattx_dbg(" [FILEIO] Purging all open files...\n");

    // 0. Forwarded writes: accept no more, let the drain work item finish, free what is left over
    {
        struct mattx_fwd_write *w, *tmp;

        spin_lock(&mattx_fwd_write_lock);
        mattx_fwd_write_stopping = true;
        spin_unlock(&mattx_fwd_write_lock);

        flush_work(&mattx_fwd_write_work);

        spin_lock(&mattx_fwd_write_lock);
        list_for_each_entry_safe(w, tmp, &mattx_fwd_write_list, node) {
            list_del(&w->node);
            kfree(w);
        }
        spin_unlock(&mattx_fwd_write_lock);
    }

    // 0b. Cancellable kworkers (read, recvfrom, ...): tell them to stop and wait (bounded) until the last one is gone
    {
        int waited;

        WRITE_ONCE(mattx_cancellable_stopping, true);
        for (waited = 0; atomic_read(&mattx_cancellable_inflight) > 0 && waited < 500; waited++)
            msleep(10);
        if (atomic_read(&mattx_cancellable_inflight) > 0)
            printk(KERN_WARNING "MattX:[FILEIO] %d cancellable kworker(s) still running at unload\n", atomic_read(&mattx_cancellable_inflight));
    }

    // 1. Clean up MFS open files
    spin_lock(&mfs_file_lock);
    for (i = 0; i < MAX_EXPORT_FILES; i++) {
        if (mfs_open_files[i]) {
            f = mfs_open_files[i];
            mfs_open_files[i] = NULL;
            spin_unlock(&mfs_file_lock);
            fput(f); // Safe to sleep here!
            spin_lock(&mfs_file_lock);
        }
    }
    spin_unlock(&mfs_file_lock);

    // 2. Clean up Export Registry files
    spin_lock(&export_lock);
    for (i = 0; i < export_count; i++) {
        for (j = 0; j < MAX_EXPORT_FILES; j++) {
            if (export_registry[i].remote_files[j]) {
                f = export_registry[i].remote_files[j];
                export_registry[i].remote_files[j] = NULL;
                spin_unlock(&export_lock);
                fput(f); // Safe to sleep here!
                spin_lock(&export_lock);
            }
        }
    }
    export_count = 0;
    spin_unlock(&export_lock);

    // 2b. The shared anonymous inode gets the kernel's own inode_operations back (ours leave with the module)
    mattx_ghost_uninstall_iops();

    // 3. The master directory of the DSM and the pins of its segments
    mattx_dsm_pin_exit();
    mattx_dsm_dir_exit();
    
    mattx_dbg(" [FILEIO] File purge complete.\n");
}


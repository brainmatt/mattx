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

#include "mattx.h"
#include <linux/mman.h>
#include <linux/sched/coredump.h>
#include <linux/fdtable.h>
#include <linux/timekeeping.h> // For ktime_get_ns()

#include <linux/version.h>
#include <linux/sched.h>

/*
 * 0047: after a recall the Deputy's threads must not hold a kernel rseq cache that disagrees with the restored memory.
 *
 * Since 6.19 the kernel keeps, per thread, the cpu/node/mm CID it last wrote into the thread's struct rseq
 * (t->rseq.ids) and, for a task registered for the optimized ABI (glibc 2.43 does) or on a debug kernel, VALIDATES the
 * four read-only fields of the user area against that cache on the next update (rseq_set_ids_get_csaddr(): "goto die"
 * -> force_sig(SIGSEGV), si_code SI_KERNEL; ftrace: rseq_slowpath_update_usr -> rseq_set_ids_get_csaddr() = false ->
 * force_sig()). The Deputy keeps its kernel state at home while its Surrogate works, so its cache can say another
 * CPU than the image the return pipeline writes back into its memory: the first update after the wake-up (it can be
 * seconds later, for a thread that sleeps) finds cache != memory and the thread is killed (about 1 recall in 8-15 with
 * epoll_threads on Fedora 44, kernel 7.2.11, glibc 2.43; not on AlmaLinux, whose glibc 2.39 registers the old ABI).
 * Fix: make the cache say what the restored memory says; the kernel rewrites the values on the next resume anyway.
 * Needs process context (reads the target's memory); the thread is stopped and nobody else touches its cache.
 */
#if defined(CONFIG_RSEQ) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
struct mattx_rseq_words {           /* the first 32 bytes of the uapi struct rseq */
    u32 cpu_id_start;
    u32 cpu_id;
    u64 rseq_cs;
    u32 flags;
    u32 node_id;
    u32 mm_cid;
    u32 pad;
};

static void mattx_rseq_resync(struct task_struct *t, const char *why)
{
    struct mattx_rseq_words ru;
    unsigned long addr = (unsigned long)t->rseq.usrptr;

    BUILD_BUG_ON(sizeof(ru) != 32);
    if (!addr || !t->mm)
        return;
    if (access_process_vm(t, addr, &ru, sizeof(ru), FOLL_FORCE) != sizeof(ru)) {
        mattx_dbg("[%s] rseq TID %d: user area 0x%lx not readable, cache left alone\n", why, t->pid, addr);
        return;
    }
    if (t->rseq.ids.cpu_id == ru.cpu_id_start && t->rseq.ids.mm_cid == ru.mm_cid && t->rseq.ids.node_id == ru.node_id)
        return;
    mattx_dbg("[%s] rseq TID %d: kernel cache cpu %u cid %u node %u -> memory's cpu %u cid %u node %u\n", why, t->pid,
              (unsigned int)t->rseq.ids.cpu_id, (unsigned int)t->rseq.ids.mm_cid, (unsigned int)t->rseq.ids.node_id,
              ru.cpu_id_start, ru.mm_cid, ru.node_id);
    t->rseq.ids.cpu_id  = ru.cpu_id_start;
    t->rseq.ids.mm_cid  = ru.mm_cid;
    t->rseq.ids.node_id = ru.node_id;
}
#else
static inline void mattx_rseq_resync(struct task_struct *t, const char *why) { }
#endif

// Local state for the import pipeline
static int injected_pages_count = 0;
static int skipped_prot_none_pages = 0;
// 0113: the guard regions of the migration that is coming in, put in place once all pages and protections are there
#define MATTX_MAX_GUARDS 1024
static struct { unsigned long start, len; } incoming_guards[MATTX_MAX_GUARDS];
static int incoming_guard_count = 0;
#ifndef MATTX_STUB_PATH
#define MATTX_STUB_PATH "/usr/local/bin/mattx-stub"     // "make install"; the packages set their own (Makefile)
#endif
static char *stub_argv[] = { MATTX_STUB_PATH, NULL };
static char *stub_envp[] = { "HOME=/", "PATH=/sbin:/bin:/usr/sbin:/usr/bin", NULL };

// Incoming migrations are handled one at a time. pending_migration, hijacked_stub_task and
// pending_source_node are one slot: a second blueprint used to replace the first, and the stub
// spawned for the first then fetched the second one's blueprint (mattx#58). The blueprint
// handlers only queue; the worker runs one, then waits until its DONE handler has cleaned up the
// slot (or a timeout) before it takes the next. The source does not send data before it has seen
// READY, which is only sent from a started item, so a waiting migration just waits for READY.
// 0153: the timeout counts the time with NOTHING arriving, not the time of the whole migration: every page starts it
// again. A big process needs many minutes; the old limit on the total dropped it half way through.
#define MATTX_IN_IDLE_TIMEOUT_MS 120000
static unsigned long mig_in_last;       // 0153: jiffies of the last page (or of the start)
static bool mig_in_finishing;           // 0153: DONE arrived, the slot is being completed: never time it out
static bool mig_in_is_return;           // 0153: pending_migration is a recall, not a forward migration
static DEFINE_MUTEX(mig_in_lock);       // 0153: one abort at a time
static struct workqueue_struct *mig_in_wq;
static DECLARE_COMPLETION(mig_in_done);
static bool mig_in_stopping;

typedef void (*mig_in_fn_t)(struct mattx_link *, struct mattx_header *, void *);

struct mig_in_item {
    struct work_struct work;
    mig_in_fn_t fn;
    struct mattx_link *link;
    struct mattx_header hdr;
    void *payload;
};

static void mig_in_work(struct work_struct *work) {
    struct mig_in_item *it = container_of(work, struct mig_in_item, work);

    if (!READ_ONCE(mig_in_stopping)) {
        reinit_completion(&mig_in_done);
        WRITE_ONCE(mig_in_finishing, false);
        WRITE_ONCE(mig_in_last, jiffies);
        it->fn(it->link, &it->hdr, it->payload);
        while (pending_migration && !READ_ONCE(mig_in_stopping)) {
            unsigned long limit = msecs_to_jiffies(MATTX_IN_IDLE_TIMEOUT_MS);
            unsigned long idle = jiffies - READ_ONCE(mig_in_last);

            if (wait_for_completion_timeout(&mig_in_done, idle < limit ? limit - idle : limit))
                break;
            if (READ_ONCE(mig_in_finishing) || time_before(jiffies, READ_ONCE(mig_in_last) + limit))
                continue;
            printk(KERN_ERR "MattX:[IMPORT] Nothing arrived from Node %d for %d s, dropping the incoming migration.\n",
                   pending_source_node, MATTX_IN_IDLE_TIMEOUT_MS / 1000);
            if (!mig_in_is_return) {
                mattx_import_abort("the target got no data for 120 s");
            } else {
                if (hijacked_stub_task) { put_task_struct(hijacked_stub_task); hijacked_stub_task = NULL; }
                if (pending_migration) { kvfree(pending_migration); pending_migration = NULL; }
                pending_source_node = -1;
            }
        }
    }
    kvfree(it->payload);
    kfree(it);
}

static void mig_in_enqueue(mig_in_fn_t fn, struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mig_in_item *it = mig_in_wq ? kzalloc(sizeof(*it), GFP_KERNEL) : NULL;

    if (it && payload && hdr->length) {
        it->payload = kvmalloc(hdr->length, GFP_KERNEL);
        if (!it->payload) { kfree(it); it = NULL; }
        else memcpy(it->payload, payload, hdr->length);
    }
    if (!it) {  // no queue (or no memory): the old, unserialised behaviour
        fn(link, hdr, payload);
        return;
    }
    it->fn = fn;
    it->link = link;
    it->hdr = *hdr;
    INIT_WORK(&it->work, mig_in_work);
    queue_work(mig_in_wq, &it->work);
}

void mattx_import_queue_stop(void) {
    WRITE_ONCE(mig_in_stopping, true);
    complete_all(&mig_in_done);
}

void mattx_import_queue_destroy(void) {
    if (mig_in_wq) {
        destroy_workqueue(mig_in_wq);
        mig_in_wq = NULL;
    }
}

// 0153
static void mattx_send_migrate_abort(int node, u32 orig_pid, const char *why)
{
    struct mattx_migrate_abort msg = { .orig_pid = orig_pid };

    strscpy(msg.why, why, sizeof(msg.why));
    if (node >= 0 && cluster_map[node])
        mattx_comm_send(cluster_map[node], MATTX_MSG_MIGRATE_ABORT, &msg, sizeof(msg));
}

/*
 * 0153: a forward migration cannot be completed here. The home node is told (it still holds the process, frozen), the
 * stub is removed and the slot is freed for the next migration. MUST NOT be called once the Surrogate runs: the home
 * node wakes the original, and there would be two of them.
 */
void mattx_import_abort(const char *why)
{
    mutex_lock(&mig_in_lock);
    if (pending_migration && !mig_in_is_return) {
        printk(KERN_ERR "MattX:[IMPORT] Migration of PID %u from Node %d ABORTED: %s.\n",
               pending_migration->orig_pid, pending_source_node, why);
        mattx_send_migrate_abort(pending_source_node, pending_migration->orig_pid, why);
        if (hijacked_stub_task) {
            send_sig(SIGKILL, hijacked_stub_task, 0);
            put_task_struct(hijacked_stub_task);
            hijacked_stub_task = NULL;
        }
        kvfree(pending_migration);
        pending_migration = NULL;
        pending_source_node = -1;
        complete(&mig_in_done);
    }
    mutex_unlock(&mig_in_lock);
}

static void do_handle_migrate_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_migration_req *req = (struct mattx_migration_req *)payload;
        
        pending_source_node = hdr->sender_id;
        mig_in_is_return = false;       // 0153
        injected_pages_count = 0;
        skipped_prot_none_pages = 0;
        incoming_guard_count = 0;

        mattx_dbg("[IMPORT] Received Blueprint for PID %u. Saving to pending...\n", req->orig_pid);
        if (pending_migration) kvfree(pending_migration);
        
        // FIX: Use kvmalloc to prevent fragmentation failures!
        pending_migration = kvmalloc(hdr->length, GFP_KERNEL);
        pending_migration_len = pending_migration ? hdr->length : 0;    // 0041c
        if (pending_migration) {
            size_t need;

            memcpy(pending_migration, req, hdr->length);
            if (pending_migration->fd_count > MAX_CARRY_FDS) {  // 0048a: it indexes open_fds[]; a sender with another MAX_CARRY_FDS (stub/module out of sync)
                printk(KERN_ERR "MattX:[IMPORT] blueprint claims %u open fds, more than MAX_CARRY_FDS (%d): no fd is injected (module and stub out of sync?)\n",
                       pending_migration->fd_count, MAX_CARRY_FDS);
                pending_migration->fd_count = 0;
            }
            // 0035: the fd table sits behind vmas[] and the file table; never trust a count that does not fit the message
            need = sizeof(struct mattx_migration_req) + ((size_t)pending_migration->vma_count * sizeof(struct mattx_vma_info))
                   + ((size_t)pending_migration->file_count * sizeof(struct mattx_vma_file))
                   + ((size_t)pending_migration->fdfile_count * sizeof(struct mattx_fd_file));
            if (pending_migration->fdfile_count > MAX_CARRY_FDS || need > hdr->length) {
                printk(KERN_WARNING "MattX:[IMPORT] fd table of the blueprint does not fit (%u entries, need %zu of %u bytes): all fds stay proxies\n",
                       pending_migration->fdfile_count, need, hdr->length);
                pending_migration->fdfile_count = 0;
            }
        } else {
            printk(KERN_ERR "MattX:[IMPORT] FATAL: Failed to allocate memory for blueprint!\n");
            mattx_send_migrate_abort(hdr->sender_id, req->orig_pid, "no memory for the blueprint on the target");  // 0153
            return;
        }

        // 0153: wait for the exec (not for the stub to end), so that a missing or broken mattx-stub is seen
        if (call_usermodehelper(stub_argv[0], stub_argv, stub_envp, UMH_WAIT_EXEC) != 0) {
            printk(KERN_ERR "MattX:[IMPORT] Failed to spawn surrogate!\n");
            mattx_import_abort("the target cannot start mattx-stub");
        }
    }
}

static void handle_migrate_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    mig_in_enqueue(do_handle_migrate_req, link, hdr, payload);
}

/*
 * 0112: true if an all-zero page arrives where zeros are already. It is then not written: a write would turn every
 * untouched page of a large reservation (malloc arenas) into real memory. Reading maps the shared zero page only.
 */
static bool mattx_zero_already(struct task_struct *task, unsigned long addr, const void *data, u32 len)
{
    void *cur;
    bool same;

    if (!len || len > PAGE_SIZE || memchr_inv(data, 0, len))
        return false;
    cur = kmalloc(len, GFP_KERNEL);
    if (!cur)
        return false;
    same = access_process_vm(task, addr, cur, len, FOLL_FORCE) == len && !memchr_inv(cur, 0, len);
    kfree(cur);
    return same;
}

static void handle_page_transfer(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    WRITE_ONCE(mig_in_last, jiffies);   // 0153
    if (payload && pending_migration && hijacked_stub_task) {
        struct mattx_page_header *ph = (struct mattx_page_header *)payload;
        void *data = (char *)payload + sizeof(struct mattx_page_header);
        
        // --- NEW: Use the absolute address directly! No more VMA index math! ---
        unsigned long target_addr = ph->absolute_addr;
        
        int res;
        struct mm_struct *mm = hijacked_stub_task->mm;
        bool unprotect = false;

        // --- THE W^X SECURITY BYPASS ---
        // Kernel 7.0 refuses to write to Read-Only/Executable memory.
        // We must temporarily force the VMA to be writable!
        if (mm) {
            mmap_write_lock(mm);
            struct vm_area_struct *vma = find_vma(mm, target_addr);
            if (vma && target_addr >= vma->vm_start) {

                if (!(vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC))) {
                    // A PROT_NONE page (a stack guard page) on this side. The sender may have it
                    // as ordinary memory, but nothing can ever access it here, so there is nothing
                    // to inject -- and forcing VM_WRITE onto a PROT_NONE VMA is what made the
                    // access_process_vm() below spin forever: the page stays PAGE_NONE, and
                    // vma_is_accessible() sends every write fault into the NUMA-hinting path,
                    // which re-installs the same PAGE_NONE pte. That stalled every recall of a
                    // process with a thread stack (mattx#14).
                    // Guard pages are all zeroes. Anything else means we are about to lose real data.
                    bool has_data = memchr_inv(data, 0, ph->length) != NULL;

                    mmap_write_unlock(mm);
                    skipped_prot_none_pages++;
                    if (has_data)
                        printk_ratelimited(KERN_WARNING "MattX:[IMPORT] WARNING: dropping NON-ZERO data (%u bytes) at 0x%lx: target VMA is PROT_NONE (mprotect() we never saw?)\n",
                                           ph->length, target_addr);
                    else
                        mattx_dbg("[IMPORT] Skipped all-zero page at 0x%lx (PROT_NONE VMA, %u bytes)\n",
                                  target_addr, ph->length);
                    injected_pages_count++;
                    return;
                }

                if (!(vma->vm_flags & VM_WRITE)) {
                    vm_flags_set(vma, vma->vm_flags | VM_WRITE);
                    unprotect = true;
                }
            }
            mmap_write_unlock(mm);
        }

        // Inject the memory!
        res = mattx_zero_already(hijacked_stub_task, target_addr, data, ph->length) ? (int)ph->length :
              access_process_vm(hijacked_stub_task, target_addr, data, ph->length, FOLL_WRITE | FOLL_FORCE);
        
        // Lock the memory back up!
        if (unprotect && mm) {
            mmap_write_lock(mm);
            struct vm_area_struct *vma = find_vma(mm, target_addr);
            if (vma && target_addr >= vma->vm_start) {
                vm_flags_clear(vma, VM_WRITE);
            }
            mmap_write_unlock(mm);
        }

        if (res != ph->length) {
            // Use ratelimited printing to prevent dmesg from freezing the TCP receiver!
            printk_ratelimited(KERN_WARNING "MattX:[IMPORT] ERROR: Failed to inject %u bytes at 0x%lx (res: %d)\n", 
                               ph->length, target_addr, res);
        } else {
            injected_pages_count++;
        }
    }
}


// ==============================================================================
// 🛸 THE vDSO TRANSPLANT (Memory Remapper)
// ==============================================================================
struct mattx_vdso_transplant_ctx {
    struct callback_head cb;
    struct completion done;
    unsigned long old_vdso;
    unsigned long new_vdso;
    unsigned long vdso_size;
};

/*
 * 0108: the name and no_new_privs of thread idx of the blueprint. A blueprint without them keeps the old behaviour (every
 * thread gets the name of the process). no_new_privs can only be set, never cleared.
 */
static void mattx_apply_task_state(struct task_struct *t, const struct mattx_migration_req *req, int idx)
{
    char comm[TASK_COMM_LEN];

    if (idx >= req->state_count || idx >= MAX_GANG_THREADS) {
        strscpy(t->comm, req->comm, sizeof(t->comm));
        return;
    }
    memcpy(comm, req->task_state[idx].comm, sizeof(comm));
    comm[sizeof(comm) - 1] = 0;
    strscpy(t->comm, comm, sizeof(t->comm));
    if (req->task_state[idx].flags & MATTX_TS_NO_NEW_PRIVS)
        task_set_no_new_privs(t);
}

static void mattx_apply_dumpable(struct task_struct *task, const struct mattx_migration_req *req)
{
    if (req->state_count && req->dumpable <= 2 && real_set_dumpable && task->mm)
        real_set_dumpable(task->mm, req->dumpable);
}

/*
 * 0111: mattx-stub creates the anonymous mappings read + write + execute so that the pages can be written into them.
 * Once all pages are in, and before a thread runs, every mapping gets the protection it had at home. File mappings are
 * created with their protection by the stub; shared memory segments are left to the DSM code.
 */
static void mattx_mprotect_mm(struct mm_struct *mm, unsigned long start, unsigned long len, unsigned long vm_flags)
{
    struct pt_regs regs = {};
    long ret;

    if (!real_sys_mprotect) {
        printk_once(KERN_WARNING "MattX:[IMPORT] mprotect() cannot be resolved: memory protections are NOT restored\n");
        return;
    }
    regs.di = start;
    regs.si = len;
    regs.dx = ((vm_flags & VM_READ) ? PROT_READ : 0) | ((vm_flags & VM_WRITE) ? PROT_WRITE : 0) |
              ((vm_flags & VM_EXEC) ? PROT_EXEC : 0);
    kthread_use_mm(mm);
    ret = real_sys_mprotect(&regs);
    kthread_unuse_mm(mm);
    if (ret)
        printk_ratelimited(KERN_WARNING "MattX:[IMPORT] mprotect(0x%lx, %lu, %lu) failed: %ld\n", start, len, regs.dx, ret);
}

static void mattx_apply_protections(struct task_struct *task, const struct mattx_migration_req *req)
{
    int i;

    if (!task->mm)
        return;
    for (i = 0; i < req->vma_count; i++) {
        const struct mattx_vma_info *v = &req->vmas[i];

        // 0136: SHM areas too, the stub carves them RWX (an SHM_RDONLY attach stayed writable)
        if (v->is_file || (v->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) == (VM_READ | VM_WRITE | VM_EXEC))
            continue;
        mattx_mprotect_mm(task->mm, v->vm_start, v->vm_end - v->vm_start, v->vm_flags);
        cond_resched();
    }
    mattx_dbg("[IMPORT] Memory protections of PID %d restored\n", task->pid);
}

static long mattx_madvise_mm(struct mm_struct *mm, unsigned long start, unsigned long len, int advice)
{
    struct pt_regs regs = {};
    long ret;

    if (!real_sys_madvise)
        return -ENOSYS;
    regs.di = start;
    regs.si = len;
    regs.dx = advice;
    kthread_use_mm(mm);
    ret = real_sys_madvise(&regs);
    kthread_unuse_mm(mm);
    return ret;
}

/* after the protections: a kernel without guard regions gets PROT_NONE, which faults the same way */
static void mattx_apply_guards(struct task_struct *task)
{
    int i;

    for (i = 0; task->mm && i < incoming_guard_count; i++) {
        long ret = mattx_madvise_mm(task->mm, incoming_guards[i].start, incoming_guards[i].len, MADV_GUARD_INSTALL);

        if (ret) {
            mattx_dbg("[IMPORT] madvise(GUARD_INSTALL) at 0x%lx: %ld, using PROT_NONE\n", incoming_guards[i].start, ret);
            mattx_mprotect_mm(task->mm, incoming_guards[i].start, incoming_guards[i].len, 0);
        }
    }
    if (incoming_guard_count)
        mattx_dbg("[IMPORT] %d guard regions restored for PID %d\n", incoming_guard_count, task->pid);
    incoming_guard_count = 0;
}

/*
 * 0112: the recall. The Deputy still has the protections it had when it left. Before the pages come back (final = false)
 * its private mappings are opened for writing, so nothing is dropped on a PROT_NONE area; afterwards (final = true) they
 * get the protections the Surrogate had. Shared and special mappings ([vdso], [vvar]) are not touched.
 */
static void mattx_deputy_protect(struct task_struct *deputy, const struct mattx_migration_req *req, bool final)
{
    struct mm_struct *mm = deputy->mm;
    const unsigned long rwx = VM_READ | VM_WRITE | VM_EXEC;
    int i;

    if (!mm)
        return;
    for (i = 0; i < req->vma_count; i++) {
        const struct mattx_vma_info *v = &req->vmas[i];
        unsigned long addr = v->vm_start;

        if (v->is_shm)
            continue;
        while (addr < v->vm_end) {
            unsigned long start, end, flags, want;
            struct vm_area_struct *vma;
            bool anon;

            mmap_read_lock(mm);
            vma = find_vma(mm, addr);
            if (!vma || vma->vm_start >= v->vm_end) {
                mmap_read_unlock(mm);
                break;
            }
            start = max(addr, vma->vm_start);
            end = min_t(unsigned long, v->vm_end, vma->vm_end);
            flags = vma->vm_flags;
            anon = !vma->vm_file;
            mmap_read_unlock(mm);

            // 0114: the Deputy's guard regions are from before it left: drop them, the Surrogate reports the current ones
            if (!final && anon && !(flags & (VM_SHARED | VM_SPECIAL)))
                mattx_madvise_mm(mm, start, end - start, MADV_GUARD_REMOVE);    // -EINVAL: no guard regions here

            want = final ? (v->vm_flags & rwx) : ((flags & rwx) | VM_READ | VM_WRITE);
            if (!(flags & (VM_SHARED | VM_SPECIAL)) && (flags & rwx) != want)
                mattx_mprotect_mm(mm, start, end - start, want);
            addr = end;
        }
        cond_resched();
    }
}

static void handle_guard_page(struct mattx_link *link, struct mattx_header *hdr, void *payload)
{
    struct mattx_page_header *ph = payload;

    WRITE_ONCE(mig_in_last, jiffies);   // 0153
    if (!payload || hdr->length < sizeof(*ph) || !pending_migration || !hijacked_stub_task)
        return;
    if (incoming_guard_count &&
        incoming_guards[incoming_guard_count - 1].start + incoming_guards[incoming_guard_count - 1].len == ph->absolute_addr) {
        incoming_guards[incoming_guard_count - 1].len += ph->length;
    } else if (incoming_guard_count < MATTX_MAX_GUARDS) {
        incoming_guards[incoming_guard_count].start = ph->absolute_addr;
        incoming_guards[incoming_guard_count].len = ph->length;
        incoming_guard_count++;
    } else {
        printk_ratelimited(KERN_WARNING "MattX:[IMPORT] WARNING: more than %d guard regions, 0x%lx is NOT guarded\n",
                           MATTX_MAX_GUARDS, (unsigned long)ph->absolute_addr);
    }
}

static void mattx_vdso_transplant_cb(struct callback_head *cb) {
    struct mattx_vdso_transplant_ctx *ctx = container_of(cb, struct mattx_vdso_transplant_ctx, cb);
    struct pt_regs regs;
    
    mattx_dbg("[TRANSPLANT] Moving vDSO from 0x%lx to 0x%lx (Size: %lu)...\n", ctx->old_vdso, ctx->new_vdso, ctx->vdso_size);
    
    memset(&regs, 0, sizeof(regs));
    // sys_mremap(old_addr, old_size, new_size, flags, new_addr)
    regs.di = ctx->old_vdso;
    regs.si = ctx->vdso_size;
    regs.dx = ctx->vdso_size;
    regs.r10 = MREMAP_MAYMOVE | MREMAP_FIXED; // Force it to the exact address!
    regs.r8 = ctx->new_vdso;
    
    if (real_sys_mremap) {
        long ret = real_sys_mremap(&regs);
        if (ret == ctx->new_vdso) {
            current->mm->context.vdso = (void *)ctx->new_vdso;
            mattx_dbg("[TRANSPLANT] vDSO successfully moved!\n");
        } else {
            printk(KERN_ERR "MattX:[TRANSPLANT] Failed to move vDSO! (ret: %ld)\n", ret);
        }
    }
    
    complete(&ctx->done);
}
// ==============================================================================


/*
 * 0035 (issue #74 follow-up): open an inherited fd of the home node natively here. The blueprint says: this file below
 * DFSA_DIR, these flags, this offset, this size and mtime. It is the very same file at the very same path on the shared
 * tree, so the Surrogate reads it at native speed instead of through the home node, and mmap() / fstat() / lseek() on it
 * are the kernel's own. The file must be the file of the home node (size and mtime are compared): if it is not, or it cannot
 * be opened, the fd stays a proxy and everything works as before. The open runs in the context of this kernel thread
 * (init namespace): the DFSA tree is there at the same path; the process held the file open at the home node already, so
 * no access is granted that it did not have.
 */
static struct file *mattx_rebind_open(const struct mattx_fd_file *e)
{
    char path[sizeof(e->path) + 1];
    struct kstat st = {};
    struct file *f;
    int oflags;
    int err;

    memcpy(path, e->path, sizeof(e->path));
    path[sizeof(e->path)] = '\0';
    oflags = O_RDONLY | O_LARGEFILE | (e->flags & (O_NONBLOCK | O_NOATIME | O_DIRECT));

    f = filp_open(path, oflags, 0);
    if (IS_ERR(f) && (oflags & O_DIRECT)) {
        mattx_dbg("[IMPORT] fd %u: '%s' cannot be opened O_DIRECT here (%ld), buffered\n", e->fd, path, PTR_ERR(f));
        f = filp_open(path, oflags & ~O_DIRECT, 0);
    }
    if (IS_ERR(f)) {
        mattx_dbg("[IMPORT] fd %u: cannot open '%s' here: %ld -> proxy\n", e->fd, path, PTR_ERR(f));
        return f;
    }
    err = S_ISREG(file_inode(f)->i_mode) ? vfs_getattr(&f->f_path, &st, STATX_SIZE | STATX_MTIME, AT_STATX_SYNC_AS_STAT) : -EINVAL;
    if (err || (u64)st.size != e->size || (s64)st.mtime.tv_sec != e->mtime_sec || (s64)st.mtime.tv_nsec != e->mtime_nsec) {
        printk(KERN_WARNING "MattX:[IMPORT] fd %u: '%s' here is not the file of the home node (size %llu/%llu, mtime %lld.%09ld/%lld.%09lld, err %d): proxy\n",
               e->fd, path, err ? 0ULL : (unsigned long long)st.size, (unsigned long long)e->size,
               err ? 0LL : (long long)st.mtime.tv_sec, err ? 0L : (long)st.mtime.tv_nsec,
               (long long)e->mtime_sec, (long long)e->mtime_nsec, err);
        fput(f);
        return ERR_PTR(-ESTALE);
    }
    f->f_pos = (loff_t)e->pos;
    return f;
}

/*
 * 0118: a directory the process had open is a stand-in like every other file of the home node, but no path can be looked
 * up below an anonymous file (openat() said ENOTDIR). Turn it into a stand-in that IS that directory: the same file
 * operations (getdents64, fsync, flock, close still go to the Deputy's descriptor), on the directory's path here.
 * Runs as a task_work of the Surrogate: its root and credentials, and not in the receive thread, which has to deliver
 * the replies of the MattXFS lookup.
 */
#define MATTX_MATTXFS_MAGIC 0x4D415454  // MATTXFS_MAGIC of mattxfs/
struct mattx_dirfd_tw {
    struct callback_head cb;
    u32 n;
    struct mattx_fd_file e[];
};

static void mattx_dirfd_upgrade(const struct mattx_fd_file *e)
{
    struct mattx_fake_fd_info *old_info, *info;
    struct file *old, *base, *nf = NULL;
    char path[sizeof(e->path) + 1];
    struct fdtable *fdt;
    bool placed = false;

    memcpy(path, e->path, sizeof(e->path));
    path[sizeof(e->path)] = '\0';

    old = fget_raw(e->fd);
    if (!old)
        return;
    old_info = old->f_op == &mattx_fops ? old->private_data : NULL;
    if (!old_info || old_info->remote_fd != e->fd)
        goto out;

    base = filp_open(path, O_PATH | O_DIRECTORY, 0);
    if (IS_ERR(base)) {
        mattx_dbg("[IMPORT] 0118: fd %u: directory '%s' cannot be opened here (%ld): it stays a plain stand-in\n",
                  e->fd, path, PTR_ERR(base));
        goto out;
    }
    // the right one? (a failed chroot of the stub would find this node's directory of the same name)
    if (!(file_inode(base)->i_sb->s_magic == MATTX_MATTXFS_MAGIC && file_inode(base)->i_ino == e->pos) &&
        !mattx_path_in_dfsa(path)) {
        mattx_dbg("[IMPORT] 0118: fd %u: '%s' here is not the directory of the home node: plain stand-in\n", e->fd, path);
        goto out_base;
    }
    info = kmemdup(old_info, sizeof(*old_info), GFP_KERNEL);
    if (!info)
        goto out_base;
    if (try_module_get(THIS_MODULE)) {          // __fput() drops it (fops_put)
        nf = real_alloc_file_clone(base, O_RDONLY | O_LARGEFILE, &mattx_fops);
        if (IS_ERR(nf)) {
            module_put(THIS_MODULE);
            nf = NULL;
        }
    }
    if (!nf) {
        kfree(info);
        goto out_base;
    }
    nf->private_data = info;

    spin_lock(&current->files->file_lock);
    fdt = files_fdtable(current->files);
    if (e->fd < fdt->max_fds && rcu_dereference_raw(fdt->fd[e->fd]) == old) {
        old_info->orig_pid = 0;                 // the release of the old stand-in must not close the Deputy's fd
        rcu_assign_pointer(fdt->fd[e->fd], nf); // close-on-exec belongs to the number: unchanged
        placed = true;
    }
    spin_unlock(&current->files->file_lock);

    if (placed) {
        mattx_dbg("[IMPORT] 0118: fd %u is the directory '%s'\n", e->fd, path);
        fput(old);                              // the reference of the fd table
    } else {
        info->orig_pid = 0;
        fput(nf);
    }
out_base:
    fput(base);
out:
    fput(old);
}

static void mattx_dirfd_tw_fn(struct callback_head *cb)
{
    struct mattx_dirfd_tw *tw = container_of(cb, struct mattx_dirfd_tw, cb);
    u32 k;

    if (!(current->flags & PF_EXITING) && current->files)
        for (k = 0; k < tw->n; k++)
            mattx_dirfd_upgrade(&tw->e[k]);
    kvfree(tw);
}

// the stub is still stopped: the work runs before its first instruction of the application
static void mattx_queue_dirfds(struct task_struct *task, const struct mattx_fd_file *tab, u32 count)
{
    struct mattx_dirfd_tw *tw;
    u32 k, n = 0;

    for (k = 0; k < count; k++)
        n += tab[k].size == MATTX_FD_FILE_DIR;
    if (!n || !real_task_work_add || !real_alloc_file_clone)
        return;
    tw = kvmalloc(struct_size(tw, e, n), GFP_KERNEL);
    if (!tw)
        return;
    tw->n = 0;
    for (k = 0; k < count; k++)
        if (tab[k].size == MATTX_FD_FILE_DIR)
            tw->e[tw->n++] = tab[k];
    init_task_work(&tw->cb, mattx_dirfd_tw_fn);
    if (real_task_work_add(task, &tw->cb, TWA_RESUME))
        kvfree(tw);
}

static void handle_migrate_done(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    mattx_dbg("[IMPORT] All memory transferred! Total pages injected: %d\n", injected_pages_count);

    if (skipped_prot_none_pages)
        mattx_dbg("[IMPORT] %d pages skipped because the target VMA is PROT_NONE\n", skipped_prot_none_pages);
    
    if (hijacked_stub_task && pending_migration && !(READ_ONCE(hijacked_stub_task->flags) & PF_EXITING)) {
        WRITE_ONCE(mig_in_finishing, true);     // 0153
        int retries = 50;
        unsigned char rip_buf[8] = {0}; 
        struct file **fake_files; 
        int i;
        int current_threads = 0;
        struct task_struct *t;

        mattx_dbg("[IMPORT] Commencing full brain transplant on PID %d...\n", hijacked_stub_task->pid);

        // Wait for the Mother to stop
        while (!(READ_ONCE(hijacked_stub_task->__state) & __TASK_STOPPED) && retries > 0) {
            msleep(10);
            retries--;
        }

        // --- WAIT FOR STUB TO SPAWN THREADS ---
        retries = 50;
        while (retries > 0) {
            current_threads = 0;
            rcu_read_lock();
            for_each_thread(hijacked_stub_task, t) { current_threads++; }
            rcu_read_unlock();
            
            if (current_threads >= pending_migration->thread_count) break;
            msleep(10);
            retries--;
        }

        // --- THE vDSO TRANSPLANT ---
        // disabled vDSO transplant for testing
        if (false) {
        // if (hijacked_stub_task->mm && hijacked_stub_task->mm->context.vdso != (void *)pending_migration->vdso_addr) {
            unsigned long old_vdso = (unsigned long)hijacked_stub_task->mm->context.vdso;
            unsigned long new_vdso = pending_migration->vdso_addr;
            unsigned long vdso_size = PAGE_SIZE; // Fallback
            
            mmap_read_lock(hijacked_stub_task->mm);
            struct vm_area_struct *vma = find_vma(hijacked_stub_task->mm, old_vdso);
            if (vma && vma->vm_start <= old_vdso && vma->vm_end > old_vdso) {
                vdso_size = vma->vm_end - vma->vm_start;
            }
            mmap_read_unlock(hijacked_stub_task->mm);
            
            struct mattx_vdso_transplant_ctx *vdso_ctx = kmalloc(sizeof(*vdso_ctx), GFP_KERNEL);
            if (vdso_ctx) {
                vdso_ctx->old_vdso = old_vdso;
                vdso_ctx->new_vdso = new_vdso;
                vdso_ctx->vdso_size = vdso_size;
                init_completion(&vdso_ctx->done);
                init_task_work(&vdso_ctx->cb, mattx_vdso_transplant_cb);
                
                if (real_task_work_add) {
                    real_task_work_add(hijacked_stub_task, &vdso_ctx->cb, TWA_SIGNAL);
                    mattx_wake(hijacked_stub_task);
                    wait_for_completion(&vdso_ctx->done);
                    
                    // --- THE TRUE FREEZE ---
                    send_sig(SIGSTOP, hijacked_stub_task, 0);
                    mattx_dbg("[TRANSPLANT] vDSO Transplant finished. Surrogate is freezing...\n");
                    
                    // Ironclad Verification: Wait until the CPU confirms the task is unconscious!
                    int retries = 500; // 5 seconds max
                    while (!(READ_ONCE(hijacked_stub_task->__state) & __TASK_STOPPED) && retries > 0) {
                        msleep(10);
                        retries--;
                    }
                }

                kfree(vdso_ctx);
            }
        }        

        // 0044: the signal dispositions of the source process (handlers installed there, e.g. glibc's SIGCANCEL at the first
        // pthread_cancel) -- kernel state that the pages do not carry
        mattx_sig_restore_actions(hijacked_stub_task, pending_migration, pending_migration_len, "IMPORT");
        mattx_apply_dumpable(hijacked_stub_task, pending_migration);      // 0108

        // --- GANG INJECTION ---
        int t_idx = 0;
        pid_t fixup_tids[MAX_GANG_THREADS]; // local tids, for the clock-offset fixup registered below
        rcu_read_lock();
        for_each_thread(hijacked_stub_task, t) {
            if (t_idx < pending_migration->thread_count) {
                if (t_idx < MAX_GANG_THREADS) fixup_tids[t_idx] = t->pid;
                struct pt_regs *t_regs = task_pt_regs(t);
                if (t_regs) {
                    memcpy(t_regs, &pending_migration->threads[t_idx].regs, sizeof(struct pt_regs));
                    t->thread.fsbase = pending_migration->threads[t_idx].fsbase;
                    t->thread.gsbase = pending_migration->threads[t_idx].gsbase;
                    
                    // TLS Hardware Sync! ---
                    if (real_x86_fsbase_write_task) real_x86_fsbase_write_task(t, t->thread.fsbase);
                    if (real_x86_gsbase_write_task) real_x86_gsbase_write_task(t, t->thread.gsbase);

                    t->clear_child_tid = (int __user *)pending_migration->threads[t_idx].clear_child_tid;
                    t->set_child_tid   = (int __user *)pending_migration->threads[t_idx].set_child_tid;

                    // Restore FPU/SSE/AVX state! See the matching capture
                    // side in mattx_migr.c for why this is needed. t is
                    // guaranteed frozen here (stopped, about to be
                    // SIGCONT'd below), so its FPU context is safely
                    // resident in memory, not live in hardware registers.
                    mattx_fpu_restore(t, pending_migration, pending_migration_len, t_idx, "IMPORT");
                    mattx_sig_restore_thread(t, pending_migration, pending_migration_len, t_idx, "IMPORT");   // 0044
                }

                mattx_apply_task_state(t, pending_migration, t_idx);    // 0108

                t_idx++;
            }
        }
        rcu_read_unlock();

        if (hijacked_stub_task->mm) {
            hijacked_stub_task->mm->arg_start = pending_migration->arg_start;
            hijacked_stub_task->mm->arg_end = pending_migration->arg_end;
            hijacked_stub_task->mm->start_brk = pending_migration->start_brk;
            hijacked_stub_task->mm->brk = pending_migration->brk;
        }
        mattx_apply_protections(hijacked_stub_task, pending_migration);   // 0111: all pages are in, no thread runs yet
        mattx_apply_guards(hijacked_stub_task);                           // 0113
        
        // 0151: the stub has the identity of the original (checked in mattx_nl_cmd_hijack_me), nothing is pasted here

        fake_files = kmalloc_array(pending_migration->fd_count, sizeof(struct file *), GFP_KERNEL);
        if (fake_files) {
            // 0035: the files the target opens itself (struct mattx_fd_file table behind the file table)
            struct mattx_fd_file *rb_tab = (struct mattx_fd_file *)((char *)&pending_migration->vmas[pending_migration->vma_count] +
                                           (size_t)pending_migration->file_count * sizeof(struct mattx_vma_file));
            u32 rb_n = pending_migration->fdfile_count;
            struct file **rb = rb_n ? kcalloc(rb_n, sizeof(*rb), GFP_KERNEL) : NULL;
            u8 *rb_cx = kcalloc(pending_migration->fd_count, sizeof(u8), GFP_KERNEL);
            u32 j;
            int rb_done = 0;

            memset(fake_files, 0, pending_migration->fd_count * sizeof(struct file *));

            // entry by entry: the first entry of a group opens the file, the others get the same struct file again
            // (dup / fork: they keep sharing one file offset)
            for (j = 0; rb && j < rb_n; j++) {
                u32 g = rb_tab[j].group;

                if (g > j) {
                    printk(KERN_WARNING "MattX:[IMPORT] fd table entry %u has group %u: ignored\n", j, g);
                } else if (rb_tab[j].size == MATTX_FD_FILE_DIR) {
                    continue;                   // 0118: a stand-in first, see mattx_queue_dirfds()
                } else if (g == j) {
                    struct file *rf = mattx_rebind_open(&rb_tab[j]);

                    if (!IS_ERR(rf))
                        rb[j] = rf;
                } else if (rb[g]) {
                    rb[j] = get_file(rb[g]);
                }
            }

            for (i = 0; i < pending_migration->fd_count; i++) {
                u32 fd_num = pending_migration->open_fds[i] & ~MATTX_FD_CLOEXEC;
                struct mattx_fake_fd_info *fd_info;

                for (j = 0; rb && j < rb_n; j++) {
                    if (rb[j] && rb_tab[j].fd == fd_num) {
                        fake_files[i] = rb[j];          // the reference moves to the fd table below
                        if (rb_cx)
                            rb_cx[i] = rb_tab[j].cloexec ? 1 : 0;
                        rb[j] = NULL;
                        rb_done++;
                        mattx_dbg("[IMPORT] fd %u is the file '%s' opened natively here (pos %llu): no proxy\n", fd_num,
                                  rb_tab[j].path, (unsigned long long)rb_tab[j].pos);
                        break;
                    }
                }
                if (fake_files[i])
                    continue;

                fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
                if (fd_info) {
                    fd_info->home_node = pending_source_node;
                    fd_info->orig_pid = pending_migration->orig_pid;
                    fd_info->remote_fd = fd_num;
                    // O_RDWR, not O_WRONLY: the blueprint does not say how the fd was opened at home, and a
                    // write-only proxy makes the VFS reject every read() on an inherited fd with EBADF
                    // before mattx_fops->read ever runs ("Error reading from eventfd: Bad file descriptor",
                    // mattx#14). The home node does the real access and returns its own error if the fd
                    // cannot be read.
                    fake_files[i] = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, O_RDWR);
                    mattx_proxy_allow_positional(fake_files[i]);
                    // 0120: without our getattr / setattr, fstat() and fchmod() of an inherited file answered from the
                    // kernel's anonymous inode (unless a later open() on this node had happened to install them)
                    if (!IS_ERR(fake_files[i]))
                        mattx_ghost_install_iops(fake_files[i]);
                }
            }

            if (hijacked_stub_task->files) {
                spin_lock(&hijacked_stub_task->files->file_lock);
                struct fdtable *fdt = files_fdtable(hijacked_stub_task->files);
                u32 fd_skipped = 0;             // 0048a: fds that did not fit the fd table of the stub
                u32 fd_slots = fdt->max_fds;    // (the table is looked at again after the unlock only for the message)
                
                for (i = 0; i < pending_migration->fd_count; i++) {
                    u32 fd_num = pending_migration->open_fds[i] & ~MATTX_FD_CLOEXEC;
                    bool cloexec = pending_migration->open_fds[i] & MATTX_FD_CLOEXEC;   // 0087
                    if (fd_num < fdt->max_fds && fake_files[i] && !IS_ERR(fake_files[i])) {
                        rcu_assign_pointer(fdt->fd[fd_num], fake_files[i]);
                        __set_bit(fd_num, fdt->open_fds);                        
                        if (cloexec || (rb_cx && rb_cx[i]))
                            __set_bit(fd_num, fdt->close_on_exec);
                        else
                            __clear_bit(fd_num, fdt->close_on_exec);
                    } else if (fake_files[i] && !IS_ERR(fake_files[i])) {
                        fd_skipped++;           // (the file is not put: a proxy would close the fd at home when it dies)
                    }
                }
                spin_unlock(&hijacked_stub_task->files->file_lock);
                if (fd_skipped)
                    printk(KERN_ERR "MattX:[IMPORT] %u of %u fds do not fit the fd table of the stub (%u slots): they are NOT injected, the process will see EBADF on them\n",
                           fd_skipped, pending_migration->fd_count, fd_slots);
                mattx_dbg("[IMPORT] Successfully injected %u Fake FDs (%d of them opened natively, the rest proxies)!\n",
                          pending_migration->fd_count, rb_done);
                mattx_queue_dirfds(hijacked_stub_task, rb_tab, rb_n);     // 0118
            }
            // 0082: swap the Ghosts of the movable epoll instances for native ones (the stub is still stopped)
            mattx_ep_restore(hijacked_stub_task, pending_migration, pending_migration_len);

            for (j = 0; rb && j < rb_n; j++) {
                if (rb[j])
                    fput(rb[j]);                        // an entry whose fd is not in open_fds[]: never installed
            }
            kfree(rb);
            kfree(rb_cx);
            kfree(fake_files); 
        }

        // --- FIXED: Use the Mother's registers from the Blueprint! ---
        if (pending_migration->thread_count > 0) {
            unsigned long mother_rip = pending_migration->threads[0].regs.rip;
            if (access_process_vm(hijacked_stub_task, mother_rip, rip_buf, 8, FOLL_FORCE) == 8) {
                mattx_dbg("[DEBUG] Target RIP (0x%lx) contains: %8ph\n", mother_rip, rip_buf);
            }
        }

        // 0105: the limits of the process. Set here, without a permission check: they are what it had at home
        if (pending_migration->rlim_count == RLIM_NLIMITS) {
            struct task_struct *leader = hijacked_stub_task->group_leader;
            unsigned long cpu;
            int r;

            task_lock(leader);
            for (r = 0; r < RLIM_NLIMITS; r++) {
                leader->signal->rlim[r].rlim_cur = pending_migration->rlim[r].cur;
                leader->signal->rlim[r].rlim_max = pending_migration->rlim[r].max;
            }
            cpu = leader->signal->rlim[RLIMIT_CPU].rlim_cur;
            task_unlock(leader);
            if (cpu != RLIM_INFINITY && real_update_rlimit_cpu)
                real_update_rlimit_cpu(leader, cpu);        // arms the CPU time timer
            mattx_dbg("[IMPORT] 0105: stub PID %d got the resource limits of the process\n", leader->pid);
        }

        // --- Register the clock-offset fixup BEFORE the SIGCONT below! ---
        // A woken thread can re-enter its interrupted clock_nanosleep()
        // essentially immediately, so this must be visible to the kretprobe
        // before we let any thread run, not after.
        {
            s64 clock_offset_ns = (s64)ktime_get_ns() - (s64)pending_migration->monotonic_at_freeze;
            mattx_clock_fixup_register(hijacked_stub_task->pid, clock_offset_ns, t_idx, fixup_tids);
            mattx_dbg("[IMPORT] Registered clock-offset fixup for PID %d: %lld ns (%d threads)\n",
                       hijacked_stub_task->pid, clock_offset_ns, t_idx);
        }

        add_guest_process(hijacked_stub_task->pid, pending_migration->orig_pid, pending_source_node);
        mattx_guest_record_file_maps(hijacked_stub_task, pending_migration);    // 0115

        // --- 0046b (issue #85): THE STUB OWNS ITS MAPPINGS ---
        // Everything mapped in the stub that the blueprint did not carve (its libc, ld.so, libnl, heap, stack, dummy
        // thread stacks) is NOT the app's memory: remember it so the return blueprint does not ship it home.
        {
            struct mattx_own_range *own = kmalloc_array(MAX_OWN_RANGES, sizeof(*own), GFP_KERNEL);

            if (own) {
                int own_n = mattx_own_ranges_collect(hijacked_stub_task, pending_migration, own, MAX_OWN_RANGES);
                unsigned long own_kb = 0;

                for (int k = 0; k < own_n; k++)
                    own_kb += (own[k].end - own[k].start) >> 10;
                mattx_dbg("[IMPORT] 0046b: %d stub-own ranges (%lu KB) recorded for PID %d: they stay on this node\n",
                          own_n, own_kb, hijacked_stub_task->pid);
                mattx_guest_set_own_ranges(hijacked_stub_task->pid, own, own_n);   // the guest entry owns it now
            } else {
                printk(KERN_WARNING "MattX:[IMPORT] Out of memory: the stub-own mappings of PID %d are not recorded\n",
                       hijacked_stub_task->pid);
            }
        }

        // Populate the TID Translation Map ---
        // (the DSM mappings of the Surrogate are prepared first, see below)
        // --- Prepare the DSM mappings of the Surrogate ---
        // The tables are sized by the segments and allocated here: not under the spinlock (may sleep)
        struct mattx_dsm_mapping *dsm_prep = NULL;
        int dsm_prep_n = 0;
        bool dsm_adopted = false;
        {
            int shm_vmas = 0;

            for (int v = 0; v < pending_migration->vma_count; v++)
                if (pending_migration->vmas[v].is_shm) shm_vmas++;
            if (shm_vmas) {
                dsm_prep = kcalloc(shm_vmas, sizeof(*dsm_prep), GFP_KERNEL);
                for (int v = 0; dsm_prep && v < pending_migration->vma_count; v++) {
                    unsigned long base = pending_migration->vmas[v].vm_start;

                    if (!pending_migration->vmas[v].is_shm) continue;
                    if (mattx_dsm_map_init(&dsm_prep[dsm_prep_n], base, pending_migration->vmas[v].shmid,
                                           pending_migration->vmas[v].vm_end - base) != 0) {
                        printk(KERN_ERR "MattX:[IMPORT] Out of memory for the DSM tables of SHMID %u: no DSM for this Surrogate\n", pending_migration->vmas[v].shmid);
                        while (dsm_prep_n > 0) mattx_dsm_map_put(&dsm_prep[--dsm_prep_n]);
                        break;
                    }
                    dsm_prep[dsm_prep_n].ipc_ns = pending_migration->ipc_ns;
                    dsm_prep_n++;
                }
            }
        }
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == hijacked_stub_task->pid) {
                guest_registry[i].thread_count = pending_migration->thread_count;
                guest_registry[i].ipc_ns = pending_migration->ipc_ns;   // 0137
                // The prepared mappings belong to the registry from here on
                guest_registry[i].dsm_map = dsm_prep;
                guest_registry[i].dsm_cap = dsm_prep_n;
                dsm_adopted = true;
                int map_idx = 0;
                struct task_struct *t_map;
                rcu_read_lock();
                for_each_thread(hijacked_stub_task, t_map) {
                    if (map_idx < pending_migration->thread_count) {
                        guest_registry[i].orig_tids[map_idx] = pending_migration->threads[map_idx].tid;
                        guest_registry[i].local_tids[map_idx] = t_map->pid;
                        map_idx++;
                    }
                }
                rcu_read_unlock();

                // --- Publish the DSM Translation Map (the tripwires are armed below, outside the spinlock) ---
                guest_registry[i].dsm_count = dsm_prep_n;
                break;
            }
        }
        if (!dsm_adopted) {
            // The guest is gone (or never registered): give the prepared tables back (safe under the spinlock)
            while (dsm_prep_n > 0) mattx_dsm_map_put(&dsm_prep[--dsm_prep_n]);
            kfree(dsm_prep);
        }
        spin_unlock(&guest_lock);

        // --- Arm the DSM Tripwires ---
        // Outside the spinlock: mmap_write_lock() sleeps. Nothing of the registry is needed for it.
        if (dsm_prep_n > 0 && hijacked_stub_task->mm) {
            // We need the write lock to modify the VMA flags and ops!
            mmap_write_lock(hijacked_stub_task->mm);

            for (int v = 0; v < pending_migration->vma_count; v++) {
                if (pending_migration->vmas[v].is_shm) {
                    unsigned long base = pending_migration->vmas[v].vm_start;

                    // --- ARM THE TRIPWIRE ---
                    struct vm_area_struct *vma = find_vma(hijacked_stub_task->mm, base);
                    if (vma && vma->vm_start == base) {
                        vma->vm_ops = &mattx_dsm_vm_ops; // Lay the trap!
                        // Add VM_PFNMAP so the kernel doesn't touch our pages!
                        vm_flags_set(vma, vma->vm_flags | VM_PFNMAP); // Pure hardware PFN mapping!
                        if (!(pending_migration->vmas[v].vm_flags & VM_MAYWRITE))
                            mattx_vma_deny_write(vma);      // 0136: mprotect() says EACCES, as at home

                        mattx_dbg("[IMPORT] Armed DSM Tripwire at 0x%lx (ID: %u, Size: %lu)\n",
                                  base, pending_migration->vmas[v].shmid, pending_migration->vmas[v].vm_end - base);
                    }
                }
            }
            mmap_write_unlock(hijacked_stub_task->mm);
        }

        // The guest is registered and the tripwires are armed: NOW the threads may run. (Before, they were
        // woken first and could touch a shared segment through the native, unarmed mapping.)
        mattx_dbg("[IMPORT] IT'S ALIVE! Waking %d threads in Gang PID %d\n", current_threads, hijacked_stub_task->pid);
        rcu_read_lock();
        for_each_thread(hijacked_stub_task, t) {
            mattx_wake(t);
        }
        rcu_read_unlock();

        // --- CLEANUP ---
        put_task_struct(hijacked_stub_task);
        hijacked_stub_task = NULL;
        kvfree(pending_migration);
        pending_migration = NULL;
        pending_source_node = -1;
        complete(&mig_in_done);     // the worker may take the next queued migration
    } else {
        mattx_import_abort("the stub on the target is gone");      // 0153: nothing has run here yet
    }
}


// ==============================================================================
// 🌱 THE GANG GROWER (Native Thread Spawner)
// ==============================================================================
struct mattx_gang_grower_ctx {
    struct callback_head cb;
    struct completion done;
    int missing_threads;
};

static void mattx_gang_grower_cb(struct callback_head *cb) {
    struct mattx_gang_grower_ctx *ctx = container_of(cb, struct mattx_gang_grower_ctx, cb);
    struct pt_regs regs;
    int i;

    mattx_dbg("[GROWER] Mother %d waking up to spawn %d missing threads...\n", current->pid, ctx->missing_threads);

    for (i = 0; i < ctx->missing_threads; i++) {
        // Carve a tiny 4KB dummy stack in user-space for the new thread
        unsigned long dummy_stack = vm_mmap(NULL, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, 0);
        if (!IS_ERR_VALUE(dummy_stack)) {
            memset(&regs, 0, sizeof(regs));
            // The exact flags pthread_create uses!
            regs.di = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
            regs.si = dummy_stack + 4096;
            
            if (real_sys_clone) {
                real_sys_clone(&regs); // Birth the thread!
            }
        } else {
            printk(KERN_ERR "MattX:[GROWER] Failed to allocate dummy stack!\n");
        }
    }

    // Clear the growing flag so the Cradle Interceptor stands down
    spin_lock(&export_lock);
    for (i = 0; i < export_count; i++) {
        if (export_registry[i].orig_pid == current->tgid) {
            export_registry[i].is_growing_gang = false;
            break;
        }
    }
    spin_unlock(&export_lock);

    complete(&ctx->done);
    
    // Return normally! Do NOT sleep here, to avoid the SIGCONT ricochet.
}
// ==============================================================================


static void do_handle_return_blueprint(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_migration_req *req = (struct mattx_migration_req *)payload;
        struct task_struct *deputy = NULL;

        mattx_dbg("[IMPORT] Received RETURN Blueprint for Deputy PID %u. Saving to pending...\n", req->orig_pid);
        
        pending_source_node = hdr->sender_id;
        mig_in_is_return = true;        // 0153
        injected_pages_count = 0;
        skipped_prot_none_pages = 0;        
        incoming_guard_count = 0;

        if (pending_migration) kvfree(pending_migration);
        
        pending_migration = kvmalloc(hdr->length, GFP_KERNEL);
        pending_migration_len = pending_migration ? hdr->length : 0;    // 0041c
        if (pending_migration) {
            size_t need;

            memcpy(pending_migration, req, hdr->length);
            // 0035: native file offsets behind vmas[]: never trust a count that does not fit the message
            need = sizeof(struct mattx_migration_req) + ((size_t)pending_migration->vma_count * sizeof(struct mattx_vma_info))
                   + ((size_t)pending_migration->fdfile_count * sizeof(struct mattx_fd_file));
            if (pending_migration->file_count || pending_migration->fdfile_count > MAX_CARRY_FDS || need > hdr->length) {
                if (pending_migration->fdfile_count)
                    printk(KERN_WARNING "MattX:[RECALL] file offset table of the return blueprint does not fit (%u entries): ignored\n",
                           pending_migration->fdfile_count);
                pending_migration->fdfile_count = 0;
            }
        } else {
            printk(KERN_ERR "MattX: [RECALL] FATAL: Failed to allocate memory for return blueprint!\n");
            return;
        }
        
        rcu_read_lock();
        deputy = pid_task(find_vpid(req->orig_pid), PIDTYPE_PID);
        if (deputy) get_task_struct(deputy);
        rcu_read_unlock();

        if (deputy) {
            mattx_dbg("[RECALL] Found frozen Deputy PID %d. Preparing for injection...\n", deputy->pid);
            
            // --- THE KWORKER KILL-SWITCH ---
            spin_lock(&export_lock);
            for (int i = 0; i < export_count; i++) {
                if (export_registry[i].orig_pid == req->orig_pid) {
                    export_registry[i].abort_rpc = true;
                    break;
                }
            }
            spin_unlock(&export_lock);

            
            // --- THE GANG GROWER ---
            int local_thread_count = 0;
            struct task_struct *t;
            rcu_read_lock();
            for_each_thread(deputy, t) { local_thread_count++; }
            rcu_read_unlock();

            if (req->thread_count > local_thread_count) {
                int missing = req->thread_count - local_thread_count;
                mattx_dbg("[RECALL] Gang Grower: VM1 has %d threads, Blueprint has %d. Spawning %d dummies...\n", 
                          local_thread_count, req->thread_count, missing);
                
                spin_lock(&export_lock);
                for (int i = 0; i < export_count; i++) {
                    if (export_registry[i].orig_pid == req->orig_pid) {
                        export_registry[i].is_growing_gang = true;
                        break;
                    }
                }
                spin_unlock(&export_lock);

                struct mattx_gang_grower_ctx *grow_ctx = kmalloc(sizeof(*grow_ctx), GFP_KERNEL);
                if (grow_ctx) {
                    grow_ctx->missing_threads = missing;
                    init_completion(&grow_ctx->done);
                    init_task_work(&grow_ctx->cb, mattx_gang_grower_cb);

                    if (real_task_work_add) {
                        real_task_work_add(deputy, &grow_ctx->cb, TWA_SIGNAL);
                        mattx_wake(deputy);
                        wait_for_completion(&grow_ctx->done);
                        
                        // --- THE TRUE FREEZE ---
                        send_sig(SIGSTOP, deputy, 0);
                        mattx_dbg("[RECALL] Gang Grower finished. Mother is freezing...\n");
                        
                        // Wait for all newborn threads AND the Mother to reach TASK_STOPPED
                        int retries = 500;
                        while (retries > 0) {
                            bool all_stopped = true;
                            rcu_read_lock();
                            for_each_thread(deputy, t) {
                                if (!(READ_ONCE(t->__state) & __TASK_STOPPED)) {
                                    all_stopped = false;
                                    break;
                                }
                            }
                            rcu_read_unlock();
                            if (all_stopped) break;
                            msleep(10);
                            retries--;
                        }
                    }
                    kfree(grow_ctx);
                }
            }


            // --- THE DYNAMIC BRAIN CARVER (Deadlock-Free Edition) ---
            // The Surrogate may have allocated NEW memory while running on VM2!
            // We must ensure the Deputy has these VMAs mapped before we inject data.
            if (deputy->mm) {
                for (int i = 0; i < req->vma_count; i++) {
                    unsigned long start = req->vmas[i].vm_start;
                    unsigned long size = req->vmas[i].vm_end - start;
                    unsigned long flags = req->vmas[i].vm_flags;
                    


                    // --- THE DYNAMIC BRAIN CARVER (The Hole Carver Edition) ---
                    // 0116: one VMA of the Surrogate can span several of the Deputy (e.g. [vvar] + [vvar_vclock], one
                    // anonymous area there). Map the gaps between them, never over one of them.
                    unsigned long at = start, end = start + size;

                    while (at < end) {
                        unsigned long carve_start, carve_end;

                        mmap_read_lock(deputy->mm);
                        struct vm_area_struct *vma = find_vma(deputy->mm, at);
                        if (vma && vma->vm_start <= at) {       // the Deputy has this part
                            at = vma->vm_end;
                            mmap_read_unlock(deputy->mm);
                            continue;
                        }
                        carve_start = at;
                        carve_end = vma ? min(vma->vm_start, end) : end;
                        mmap_read_unlock(deputy->mm);
                        at = carve_end;

                        mattx_dbg("[RECALL] Carving missing memory hole: 0x%lx (Size: %lu)\n", carve_start, carve_end - carve_start);

                        kthread_use_mm(deputy->mm);

                        // Dynamically translate VM_FLAGS to PROT_FLAGS to allow VMA merging!
                        unsigned long prot = 0;
                        if (flags & 0x00000001) prot |= PROT_READ;  // VM_READ
                        if (flags & 0x00000002) prot |= PROT_WRITE; // VM_WRITE
                        if (flags & 0x00000004) prot |= PROT_EXEC;  // VM_EXEC

                        unsigned long map_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
                        if (flags & 0x0100) map_flags |= MAP_GROWSDOWN; // Stack protector

                        unsigned long ret = vm_mmap(NULL, carve_start, carve_end - carve_start, prot, map_flags, 0);
                        if (IS_ERR_VALUE(ret)) {
                            printk(KERN_ERR "MattX:[RECALL] FATAL: Failed to carve memory at 0x%lx (err: %ld)\n", carve_start, ret);
                        }

                        kthread_unuse_mm(deputy->mm);
                    }
                }
            }

            mattx_deputy_protect(deputy, req, false);       // 0112: before any page arrives

            if (hijacked_stub_task) put_task_struct(hijacked_stub_task);
            hijacked_stub_task = deputy;

            mattx_dbg(" [RECALL] Sending READY_FOR_DATA signal to Node %d...\n", pending_source_node);
            mattx_comm_send(cluster_map[pending_source_node], MATTX_MSG_READY_FOR_DATA, NULL, 0);
        } else {
            printk(KERN_ERR "MattX: [RECALL] ERROR: Deputy PID %u not found!\n", req->orig_pid);
        }
    }
}


// ==============================================================================
// 👻 THE GHOST EXORCIST (Silent Thread Assassin)
// ==============================================================================
struct mattx_exorcist_ctx {
    struct callback_head cb;
};

static void mattx_exorcist_cb(struct callback_head *cb) {
    struct mattx_exorcist_ctx *ctx = container_of(cb, struct mattx_exorcist_ctx, cb);
    struct pt_regs regs;
    
    mattx_dbg("[EXORCIST] Executing clean thread exit for Ghost Thread %d...\n", current->pid);
    kfree(ctx);
    
    // --- THE SILENT ASSASSIN ---
    // Prevent the kernel from writing to clear_child_tid, because this thread 
    // already died on VM2 and the user-space memory might have been reused!
    current->clear_child_tid = NULL;
    current->set_child_tid = NULL;
    
    memset(&regs, 0, sizeof(regs));
    regs.di = 0; // Exit code 0
    
    if (real_sys_exit) {
        real_sys_exit(&regs); // Pull the trigger! (This function never returns)
    }
    
    // Fallback just in case
    set_current_state(TASK_INTERRUPTIBLE);
    schedule();
}
// ==============================================================================


static void handle_return_blueprint(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    mig_in_enqueue(do_handle_return_blueprint, link, hdr, payload);
}

/*
 * 0035: file offsets of the return blueprint. While the Surrogate ran, a read-only DFSA file that 0035b had opened natively
 * advanced its OWN file offset; the Deputy's file (frozen at the home node) still has the offset of the forward migration.
 * Each entry is applied to the Deputy's fd of the same number only if that is the very same file (regular, read-only, the
 * same path): then a plain read() after the return continues where the Surrogate stopped. Anything else is left alone.
 */
static void mattx_apply_return_fd_offsets(struct task_struct *deputy, struct mattx_migration_req *req)
{
    struct mattx_fd_file *tab = (struct mattx_fd_file *)&req->vmas[req->vma_count];
    u32 n = req->fdfile_count, k;
    char *pathbuf;
    int applied = 0;

    if (!n || !deputy->files)
        return;
    pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!pathbuf)
        return;

    for (k = 0; k < n; k++) {
        struct file *f = NULL;
        const char *p;
        char want[sizeof(tab[k].path) + 1];
        u32 fd = tab[k].fd;

        spin_lock(&deputy->files->file_lock);
        {
            struct fdtable *fdt = files_fdtable(deputy->files);

            if (fd < fdt->max_fds && fd < MAX_CARRY_FDS) {
                f = rcu_dereference_raw(fdt->fd[fd]);
                if (f)
                    get_file(f);
            }
        }
        spin_unlock(&deputy->files->file_lock);
        if (!f)
            continue;

        memcpy(want, tab[k].path, sizeof(tab[k].path));
        want[sizeof(tab[k].path)] = '\0';
        p = d_path(&f->f_path, pathbuf, PATH_MAX);
        if (!IS_ERR(p) && f->f_op != &mattx_fops && !(f->f_mode & FMODE_WRITE) && S_ISREG(file_inode(f)->i_mode) &&
            !strcmp(p, want)) {
            mattx_dbg("[RECALL] Deputy fd %u '%s': file offset %lld -> %llu (where the Surrogate stopped)\n", fd, want,
                      (long long)f->f_pos, (unsigned long long)tab[k].pos);
            f->f_pos = (loff_t)tab[k].pos;
            applied++;
        } else {
            mattx_dbg("[RECALL] Deputy fd %u is not the file '%s' of the Surrogate: offset not applied\n", fd, want);
        }
        fput(f);
    }
    kfree(pathbuf);
    mattx_dbg("[RECALL] %d of %u native file offsets applied to the Deputy\n", applied, n);
}

static void handle_return_done(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    mattx_dbg("[IMPORT] Return memory transferred successfully! Pages: %d\n", injected_pages_count);
    
    if (skipped_prot_none_pages)
        mattx_dbg("[IMPORT] %d pages skipped because the target VMA is PROT_NONE\n", skipped_prot_none_pages);

    if (hijacked_stub_task && pending_migration) {
        WRITE_ONCE(mig_in_finishing, true);     // 0153

    // The Deputy has been frozen since the forward migration; its registers are overwritten below, which is only
    // safe while EVERY thread is really stopped (the forward path waits for this as well). Never write pt_regs of
    // a running task: wait a bounded time, and shout if it is not stopped (mattx#63).
    {
        int stop_retries = 100; // 1 s
        struct task_struct *st;

        while (stop_retries > 0) {
            bool all_stopped = true;

            rcu_read_lock();
            for_each_thread(hijacked_stub_task, st) {
                if (!(READ_ONCE(st->__state) & __TASK_STOPPED)) {
                    all_stopped = false;
                    break;
                }
            }
            rcu_read_unlock();
            if (all_stopped)
                break;
            msleep(10);
            stop_retries--;
        }
        if (stop_retries == 0)
            printk(KERN_WARNING "MattX:[RECALL] WARNING: Deputy PID %d is NOT fully stopped, injecting its registers anyway!\n",
                   hijacked_stub_task->pid);
        else
            mattx_dbg("[RECALL] Deputy PID %d is stopped (waited %d ms), injecting its registers\n",
                      hijacked_stub_task->pid, (100 - stop_retries) * 10);
    }

    mattx_deputy_protect(hijacked_stub_task, pending_migration, true);   // 0112: all pages are back
    mattx_apply_guards(hijacked_stub_task);                              // 0114

    // 0062: the Deputy's files go to the fd numbers the application uses (before anything looks at an fd number)
    // 0084: the epoll instances that moved away are rebuilt with the lists that came back, at the restored numbers
    {
        struct mattx_ep_sync *eps = mattx_ep_sync_prepare(hijacked_stub_task, pending_migration, pending_migration_len);
        bool fds_ok = mattx_fd_restore_table(hijacked_stub_task, pending_migration, pending_migration_len, "RECALL");

        mattx_efd_restore(hijacked_stub_task, pending_migration, pending_migration_len, fds_ok);   // 0089: before the epoll items
        mattx_sk_restore(hijacked_stub_task, pending_migration, pending_migration_len, fds_ok);    // 0090: before the epoll items
        mattx_ep_sync_apply(eps, hijacked_stub_task, pending_migration, pending_migration_len, fds_ok);
    }

    // 0035: the file offsets of the files the Surrogate read natively
    mattx_apply_return_fd_offsets(hijacked_stub_task, pending_migration);
        struct task_struct *t;
        int t_idx = 0;
        int i;
        pid_t fixup_tids[MAX_GANG_THREADS]; // local tids, for the clock-offset fixup registered below
        int fixup_count = 0;
        struct task_struct *rseq_tasks[MAX_GANG_THREADS];   // 0047: threads whose rseq cache is re-synced after the loop
        int rseq_count = 0;
        // Per thread: where its TID word lives in user memory (clear_child_tid == &pthread->tid),
        // the TID it holds from the remote node, and the TID the thread has here.
        unsigned long tidword_addr[MAX_GANG_THREADS] = {0};
        pid_t tidword_remote[MAX_GANG_THREADS] = {0};
        pid_t tidword_local[MAX_GANG_THREADS] = {0};
        int tidword_count = 0;

        // --- THE vDSO TRANSPLANT ---
        // disabled vDSO transplant for testing
        if (false) {
        // if (hijacked_stub_task->mm && hijacked_stub_task->mm->context.vdso != (void *)pending_migration->vdso_addr) {
            unsigned long old_vdso = (unsigned long)hijacked_stub_task->mm->context.vdso;
            unsigned long new_vdso = pending_migration->vdso_addr;
            unsigned long vdso_size = PAGE_SIZE; // Fallback
            
            mmap_read_lock(hijacked_stub_task->mm);
            struct vm_area_struct *vma = find_vma(hijacked_stub_task->mm, old_vdso);
            if (vma && vma->vm_start <= old_vdso && vma->vm_end > old_vdso) {
                vdso_size = vma->vm_end - vma->vm_start;
            }
            mmap_read_unlock(hijacked_stub_task->mm);
            
            struct mattx_vdso_transplant_ctx *vdso_ctx = kmalloc(sizeof(*vdso_ctx), GFP_KERNEL);
            if (vdso_ctx) {
                vdso_ctx->old_vdso = old_vdso;
                vdso_ctx->new_vdso = new_vdso;
                vdso_ctx->vdso_size = vdso_size;
                init_completion(&vdso_ctx->done);
                init_task_work(&vdso_ctx->cb, mattx_vdso_transplant_cb);
                
                if (real_task_work_add) {
                    real_task_work_add(hijacked_stub_task, &vdso_ctx->cb, TWA_SIGNAL);
                    mattx_wake(hijacked_stub_task);
                    wait_for_completion(&vdso_ctx->done);
                    
                    // --- THE TRUE FREEZE ---
                    send_sig(SIGSTOP, hijacked_stub_task, 0);
                    mattx_dbg("[TRANSPLANT] vDSO Transplant finished. Surrogate is freezing...\n");
                    
                    // Ironclad Verification: Wait until the CPU confirms the task is unconscious!
                    int retries = 500; // 5 seconds max
                    while (!(READ_ONCE(hijacked_stub_task->__state) & __TASK_STOPPED) && retries > 0) {
                        msleep(10);
                        retries--;
                    }
                }

                kfree(vdso_ctx);
            }
        }


        // 0044: same on the way home: the Deputy gets the dispositions the process has now (see the forward path)
        mattx_sig_restore_actions(hijacked_stub_task, pending_migration, pending_migration_len, "RECALL");
        mattx_apply_dumpable(hijacked_stub_task, pending_migration);      // 0108

        // --- GANG RETURN INJECTION ---
        rcu_read_lock();
        for_each_thread(hijacked_stub_task, t) {
            if (t_idx < pending_migration->thread_count) {
                if (fixup_count < MAX_GANG_THREADS) fixup_tids[fixup_count++] = t->pid;
                struct pt_regs *t_regs = task_pt_regs(t);
                if (t_regs) {
                    memcpy(t_regs, &pending_migration->threads[t_idx].regs, sizeof(struct pt_regs));
                    mattx_dbg("[RECALL] Inject TID %d <- remote TID %u: RIP 0x%lx RSP 0x%lx RAX 0x%lx ORIG_AX 0x%lx FLAGS 0x%lx\n",
                              t->pid, (unsigned int)pending_migration->threads[t_idx].tid,
                              t_regs->ip, t_regs->sp, t_regs->ax, t_regs->orig_ax, t_regs->flags);

                    // TLS Hardware Sync on Return! ---
                    t->thread.fsbase = pending_migration->threads[t_idx].fsbase;
                    t->thread.gsbase = pending_migration->threads[t_idx].gsbase;
                    if (real_x86_fsbase_write_task) real_x86_fsbase_write_task(t, t->thread.fsbase);
                    if (real_x86_gsbase_write_task) real_x86_gsbase_write_task(t, t->thread.gsbase);

                    t->clear_child_tid = (int __user *)pending_migration->threads[t_idx].clear_child_tid;
                    t->set_child_tid   = (int __user *)pending_migration->threads[t_idx].set_child_tid;
                    if (pending_migration->threads[t_idx].clear_child_tid && tidword_count < MAX_GANG_THREADS) {
                        tidword_addr[tidword_count]   = pending_migration->threads[t_idx].clear_child_tid;
                        tidword_remote[tidword_count] = pending_migration->threads[t_idx].tid;
                        tidword_local[tidword_count]  = t->pid;
                        tidword_count++;
                    }

                    // Restore FPU/SSE/AVX state on return! See the matching
                    // capture side in mattx_migr.c for why this is needed.
                    mattx_fpu_restore(t, pending_migration, pending_migration_len, t_idx, "RECALL");
                    mattx_sig_restore_thread(t, pending_migration, pending_migration_len, t_idx, "RECALL");   // 0044
                    if (rseq_count < MAX_GANG_THREADS) { get_task_struct(t); rseq_tasks[rseq_count++] = t; }
                }

                mattx_apply_task_state(t, pending_migration, t_idx);    // 0108
            } else {
                // --- DEPLOY THE GHOST EXORCIST ---
                // This thread exists on VM1 but died on VM2! We must assassinate it cleanly.
                struct mattx_exorcist_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
                if (ctx) {
                    init_task_work(&ctx->cb, mattx_exorcist_cb);
                    if (real_task_work_add) {
                        real_task_work_add(t, &ctx->cb, TWA_SIGNAL);
                    }
                }
            }
            t_idx++;
        }
        rcu_read_unlock();

        // 0047: the memory is back; make the kernel's rseq cache of every thread agree with it (see mattx_rseq_resync)
        for (int k = 0; k < rseq_count; k++) {
            mattx_rseq_resync(rseq_tasks[k], "RECALL");
            put_task_struct(rseq_tasks[k]);
        }

        // Threads that were created on the remote node come back as fresh "dummy" threads
        // (Gang Grower) with new local TIDs, but the memory image still holds the TID the
        // clone() gave them on the remote node (glibc keeps it in pthread->tid, at
        // clear_child_tid). pthread_cancel()/pthread_kill() then tgkill() a TID that does not
        // exist here and the thread is never signalled (mattx#9). Overwrite the stale TID with
        // the real local one -- only where the word still holds exactly the remote TID, so a
        // runtime that keeps something else at clear_child_tid is left alone.
        for (int k = 0; k < tidword_count; k++) {
            int cur = 0;
            if (tidword_remote[k] == tidword_local[k])
                continue;
            if (access_process_vm(hijacked_stub_task, tidword_addr[k], &cur, sizeof(cur), FOLL_FORCE) != sizeof(cur))
                continue;
            if (cur != tidword_remote[k])
                continue;
            if (access_process_vm(hijacked_stub_task, tidword_addr[k], &tidword_local[k], sizeof(int), FOLL_FORCE | FOLL_WRITE) == sizeof(int))
                mattx_dbg("[RECALL] TID word 0x%lx: remote TID %d -> local TID %d\n", tidword_addr[k], tidword_remote[k], tidword_local[k]);
        }

        // --- Use the Mother's registers from the Blueprint! ---
        if (pending_migration->thread_count > 0) {
            mattx_dbg("[IMPORT] Deputy Brain Restored. New Mother RIP: 0x%lx\n", (unsigned long)pending_migration->threads[0].regs.rip);
        }

        // Restore the Heap boundaries on the Deputy! ---
        if (hijacked_stub_task->mm) {
            hijacked_stub_task->mm->start_brk = pending_migration->start_brk;
            hijacked_stub_task->mm->brk = pending_migration->brk;
        }

        spin_lock(&export_lock);
        for (i = 0; i < export_count; i++) {
            if (export_registry[i].orig_pid == hijacked_stub_task->pid) {
                remove_export_process(i);
                atomic64_inc(&mattx_stat_return);
                mattx_hist_bump(hijacked_stub_task->pid);
                break;
            }
        }
        spin_unlock(&export_lock);

        // --- Register the clock-offset fixup BEFORE the SIGCONT below! ---
        // The Deputy is no longer a "guest" at this point (it's home), but
        // it can still be carrying a stale absolute clock_nanosleep()
        // deadline computed on the Remote node's clock. See the comment on
        // mattx_clock_fixup_register() in mattx.h for why this is tracked
        // separately from guest_registry.
        {
            s64 clock_offset_ns = (s64)ktime_get_ns() - (s64)pending_migration->monotonic_at_freeze;
            mattx_clock_fixup_register(hijacked_stub_task->pid, clock_offset_ns, fixup_count, fixup_tids);
            mattx_dbg("[IMPORT] Registered RETURN clock-offset fixup for PID %d: %lld ns (%d threads)\n",
                       hijacked_stub_task->pid, clock_offset_ns, fixup_count);
        }

        mattx_homecomer_register(hijacked_stub_task->tgid);     // 0041b: Black Box -- its death at home is recorded
        mattx_dbg("[IMPORT] Welcome home! Waking Gang Deputy PID %d\n", hijacked_stub_task->pid);
        rcu_read_lock();
        for_each_thread(hijacked_stub_task, t) {
            mattx_wake(t);
        }
        rcu_read_unlock();
        
        put_task_struct(hijacked_stub_task);
        hijacked_stub_task = NULL;
        kvfree(pending_migration);
        pending_migration = NULL;
        pending_source_node = -1;
        complete(&mig_in_done);     // the worker may take the next queued migration
    } else {
        printk(KERN_ERR "MattX: [RECALL] FATAL: Missing stub task or blueprint in return_done!\n");
    }
}


void mattx_import_init_handlers(void) {
    mig_in_stopping = false;
    mig_in_wq = alloc_ordered_workqueue("mattx_mig_in", WQ_MEM_RECLAIM);
    if (!mig_in_wq)
        printk(KERN_WARNING "MattX: no workqueue for incoming migrations, they will not be serialised\n");
    mattx_register_handler(MATTX_MSG_MIGRATE_REQ, handle_migrate_req);
    mattx_register_handler(MATTX_MSG_PAGE_TRANSFER, handle_page_transfer);
    mattx_register_handler(MATTX_MSG_GUARD_PAGE, handle_guard_page);
    mattx_register_handler(MATTX_MSG_MIGRATE_DONE, handle_migrate_done);
    mattx_register_handler(MATTX_MSG_RETURN_BLUEPRINT, handle_return_blueprint);
    mattx_register_handler(MATTX_MSG_RETURN_DONE, handle_return_done);
    mattx_dbg(" [IMPORT] Network handlers registered.\n");
}


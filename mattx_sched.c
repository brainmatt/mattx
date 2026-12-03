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

 /*
 * MattX - The Modern Single System Image (SSI) Cluster
 * 
 * Copyright (c) 2026 by Matthias Rechenburg
 * All rights reserved.
 */

#include "mattx.h"
#include <linux/cpumask.h> // For num_online_cpus()
#include <linux/timekeeping.h>

// --- Load Balancer Configuration ---
char config_migration_excludes[512] = "cat,watch,cron,top,bash,make,pvmd,sshd,sshd-session,mattx-discd,mattx-stub,systemd,systemd-journald,systemd-journal";
char config_migration_includes[512] = ""; // Default empty (Whitelist disabled)
u32 config_node_affinity = 0; // 0 means auto-calculate based on CPU cores
bool config_accept_guests = true; // <-- NEW: Default to accepting guests!
static pid_t last_migrated_pid = 0; // Prevents picking the same task twice in a burst
static unsigned long last_migration_jiffies = 0; // Tracks the 5-second cooldown

// --- THE BOUNCER: Check if task is on the VIP Exclude List ---
static bool is_task_excluded(const char *comm) {
    char excludes[512];
    char *token, *rest;
    
    strscpy(excludes, config_migration_excludes, sizeof(excludes));
    rest = excludes;
    
    while ((token = strsep(&rest, ",")) != NULL) {
        while (*token == ' ') token++; // Trim leading spaces
        if (strcmp(comm, token) == 0) return true;
    }
    return false;
}

// --- THE VIP LIST: Check if task is explicitly allowed ---
static bool is_task_included(const char *comm) {
    char includes[512];
    char *token, *rest;
    
    strscpy(includes, config_migration_includes, sizeof(includes));
    rest = includes;
    
    while ((token = strsep(&rest, ",")) != NULL) {
        while (*token == ' ') token++; // Trim leading spaces
        if (strcmp(comm, token) == 0) return true;
    }
    return false;
}

// --- TRUE LOAD: Count runnable tasks (Scaled by 1000) ---
u32 mattx_calc_local_load(void) {
    struct task_struct *p;
    u32 count = 0;
    
    rcu_read_lock();
    for_each_process(p) {
        if (p->pid != p->tgid) continue; // Only count/migrate Mother tasks!
        if ((p->flags & PF_KTHREAD) || !p->mm) continue;
        if (p->pid <= 1 || (p->flags & PF_EXITING)) continue;
        
        // We MUST count guests so the node reflects its true CPU usage!
        // REMOVED: if (is_guest_process(p->pid)) continue;
        
        // Don't count included/excluded tasks, otherwise they artificially inflate our load!
        // --- THE SMART FILTER ---
        // The exclude list always wins, then the whitelist (if any) narrows what is left.
        if (is_task_excluded(p->comm)) continue;
        if (config_migration_includes[0] != '\0' && !is_task_included(p->comm)) continue;

        // --- DESIGN A: The Observer Blindspot ---
        // Never count the process that is currently asking for the load!
        if (p == current) continue;

        // --- DESIGN B: The Minimum Age Filter ---
        // Only count tasks that have consumed at least 50ms of CPU time (50,000,000 ns).
        // This filters out tiny, transient scripts and commands like 'cat' or 'ls'.
        if (p->se.sum_exec_runtime < 50000000ULL) continue;
                
        if (READ_ONCE(p->__state) == TASK_RUNNING) {
            count++;
        }
    }
    rcu_read_unlock();
    
    return count * 1000; // 1 Task = 1000 Load
}

static struct task_struct* mattx_find_candidate_task(void) {
    struct task_struct *p;
    struct task_struct *best_candidate = NULL;
    u64 max_runtime = 0;

    rcu_read_lock();
    for_each_process(p) {
        if (p->pid != p->tgid) continue; // Only count/migrate Mother tasks!
        if ((p->flags & PF_KTHREAD) || !p->mm) continue;
        if (p->pid <= 1 || (p->flags & PF_EXITING)) continue;
        if (is_guest_process(p->pid)) continue;
        
        // --- THE SMART FILTER ---
        if (is_task_excluded(p->comm)) continue;
        if (config_migration_includes[0] != '\0' && !is_task_included(p->comm)) continue;
        
        if (p->pid == last_migrated_pid) continue;

        if (READ_ONCE(p->__state) != TASK_RUNNING) continue;

        if (p->se.sum_exec_runtime > max_runtime) {
            max_runtime = p->se.sum_exec_runtime;
            best_candidate = p;
        }
    }
    if (best_candidate) get_task_struct(best_candidate);
    rcu_read_unlock();
    return best_candidate;
}

// --- THE TRUE OPENMOSIX NORMALIZED LOAD ALGORITHM ---
static void mattx_evaluate_and_balance(u32 local_load, u32 local_affinity) {
    int i;
    int best_node = -1;
    u32 lowest_remote_norm_load = 0xFFFFFFFF;
    u32 local_norm_load;

    if (!balancer_enabled || local_affinity == 0 || local_load == 0) return;

    // --- THE COOLDOWN TIMER ---
    // Prevent network storms by waiting 1 second after a migration burst!
    if (last_migration_jiffies && time_before(jiffies, last_migration_jiffies + msecs_to_jiffies(1000))) {
        return; 
    }
        
    // Normalized Load = (Load * 1000) / Affinity
    local_norm_load = (local_load * 1000) / local_affinity;

    for (i = 0; i < MAX_NODES; i++) {
        if (cluster_map[i] && cluster_map[i]->node_id != -1) {
            
            // --- THE CORDON CHECK ---
            // If the remote node has closed its doors, skip it entirely!
            if (!cluster_load_table[i].accept_guests) {
                continue;
            }

            u32 remote_load = cluster_load_table[i].cpu_load;
            u32 remote_affinity = cluster_load_table[i].affinity;
            if (remote_affinity == 0) remote_affinity = 1000; // Failsafe
            
            u32 remote_norm_load = (remote_load * 1000) / remote_affinity;
            
            if (remote_norm_load < lowest_remote_norm_load) {
                lowest_remote_norm_load = remote_norm_load;
                best_node = i;
            }
        }
    }

    if (best_node != -1) {
        // Threshold: 250 means a 25% imbalance of a single CPU core.
        if (local_norm_load > lowest_remote_norm_load && (local_norm_load - lowest_remote_norm_load) >= 250) {
            
            mattx_dbg("[BALANCER] Local Norm: %u, Node %d Norm: %u. Imbalance detected!\n", 
                   local_norm_load, best_node, lowest_remote_norm_load);

            struct task_struct *task = mattx_find_candidate_task();
            if (task) {
                mattx_dbg("[MIGRATE] Selected PID %d (%s) for migration to Node %d!\n", 
                       task->pid, task->comm, best_node);
                
                last_migrated_pid = task->pid;
                mattx_capture_and_send_state(task, best_node);
                put_task_struct(task); 
                
                // --- THE STRICT COOLDOWN ---
                // Start the 5-second cooldown clock immediately after ONE migration!
                last_migration_jiffies = jiffies;
                mattx_dbg("[BALANCER] Migration complete. Entering 5-second cooldown.\n");
            } else {
                mattx_dbg("[BALANCER] Imbalance detected, but no suitable candidate tasks found!\n");
            }
        }
    }
}

// --- THE FUNERAL BELL ---
// The do_group_exit kprobe (mattx_hooks.c) rings it when a Surrogate starts to die: the Guest Watcher then looks at
// the guests every MATTX_FUNERAL_FAST_MS for MATTX_FUNERAL_FAST_POLLS rounds, instead of sleeping the full
// BALANCER_INTERVAL_MS, so the funeral (and the waitpid() of the parent of the Deputy, e.g. mpirun) does not lag
// by up to 2 seconds. The funeral itself is still done by the Guest Watcher: Funeral Flush first, PROCESS_EXIT second.
#define MATTX_FUNERAL_FAST_MS 10
#define MATTX_FUNERAL_FAST_POLLS 50
// A leader that is a zombie while other threads of its group are still inside do_exit() gets this long (in ms)
// before its funeral is held anyway: a thread that is stuck for good must not stall the Deputy forever.
#define MATTX_FUNERAL_GRACE_MS 10000

static DECLARE_WAIT_QUEUE_HEAD(mattx_watcher_wq);
static atomic_t mattx_funeral_kick = ATOMIC_INIT(0);

// Safe in atomic context (it is called from a kprobe handler)
void mattx_watcher_kick(void) {
    atomic_set(&mattx_funeral_kick, 1);
    wake_up(&mattx_watcher_wq);
}

int mattx_balancer_loop(void *data) {
    struct mattx_load_info local_load;
    int i;
    int fast_polls = 0;
    bool funeral_waiting = false;

    mattx_dbg(" Balancer thread started\n");

    while (!kthread_should_stop()) {
        
        u32 current_affinity = config_node_affinity ? config_node_affinity : num_online_cpus() * 1000;

        // 1. Calculate the TRUE local load
        local_load.cpu_load = mattx_calc_local_load(); 
        local_load.affinity = current_affinity;
        local_load.mem_free_mb = (u32)(((u64)si_mem_available() * PAGE_SIZE) / (1024 * 1024));
        
        // 2. Explicitly state our Cordon status!
        local_load.accept_guests = config_accept_guests ? 1 : 0;

        // 3. Broadcast to the cluster
        for (i = 0; i < MAX_NODES; i++) {
            if (cluster_map[i] && cluster_map[i]->node_id != -1) {
                mattx_comm_send_ctrl(cluster_map[i], MATTX_MSG_LOAD_UPDATE, &local_load, sizeof(local_load));
            }
        }
        
        // 4. Evaluate our own TRUE load
        mattx_evaluate_and_balance(local_load.cpu_load, local_load.affinity);

        // --- THE SAFE GUEST WATCHER (Node 2) ---
restart_guest_loop:
        funeral_waiting = false;
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            struct task_struct *task = NULL;
            bool is_dead = false;
            
            rcu_read_lock();
            task = pid_task(find_vpid(guest_registry[i].local_pid), PIDTYPE_PID);
            if (task) get_task_struct(task);
            rcu_read_unlock();
            
            if (!task || task->exit_state != 0) is_dead = true;

            // --- THE LAST THREAD OUT ---
            // The leader is a zombie as soon as IT has passed exit_notify(), but with exit_group() the other threads
            // of the Surrogate may still be inside do_exit(): sending their last RPCs (write, close, ...) and dropping
            // their files. thread_group_empty() is true only when the last of them is completely gone, so the exit
            // notice can never overtake the late RPCs of a sibling thread (they would hit a Deputy that is already
            // dead and an export entry that is already gone: stdout never closes, the parent never returns).
            // A thread that is stuck for good must not stall the funeral forever: after MATTX_FUNERAL_GRACE_MS go on.
            if (task && is_dead && !thread_group_empty(task)) {
                if (!guest_registry[i].zombie_since) {
                    guest_registry[i].zombie_since = jiffies ? jiffies : 1;
                    mattx_dbg(" [WATCHER] Leader of Guest PID %d is a zombie, other threads are still exiting: waiting for the last thread out\n", guest_registry[i].local_pid);
                }
                if (time_before(jiffies, guest_registry[i].zombie_since + msecs_to_jiffies(MATTX_FUNERAL_GRACE_MS))) {
                    is_dead = false;
                    funeral_waiting = true;
                } else {
                    printk(KERN_WARNING "MattX: [WATCHER] Guest PID %d: threads still exiting after %d ms, not waiting for them any longer\n",
                           guest_registry[i].local_pid, MATTX_FUNERAL_GRACE_MS);
                }
            }

            // The real wait status, straight from the zombie if it is still around: it is authoritative once the
            // group exit has started (the do_group_exit kprobe may have seen an argument that lost a race)
            int zombie_status = -1;
            if (task && is_dead && (READ_ONCE(task->signal->flags) & SIGNAL_GROUP_EXIT))
                zombie_status = READ_ONCE(task->signal->group_exit_code);
            if (task) put_task_struct(task);


            // DSM MESI FUNERAL
            if (is_dead) {
                u32 dead_orig_pid = guest_registry[i].orig_pid;
                int dead_home_node = guest_registry[i].home_node;
                // -1: unknown (the kprobe saw nothing and the zombie is gone): the Deputy then gets SIGKILL
                int dead_status = guest_registry[i].exit_status_valid ? guest_registry[i].exit_status : -1;
                if (zombie_status != -1) dead_status = zombie_status;
                void *buf1 = guest_registry[i].rpc_read_buf;
                void *buf2 = guest_registry[i].rpc_statx_buf;
                bool is_migrating = guest_registry[i].is_migrating; 
                bool recall_committed = guest_registry[i].recall_committed;     // 0036c
                
                // --- THE FUNERAL FLUSH (MODE 2) ---
                // The mappings leave the registry with the guest and are ours now: flushed and freed outside the
                // spinlock, one page at a time (no big GFP_ATOMIC array that can fail and silently lose the data).
                struct mattx_dsm_mapping *dead_maps = guest_registry[i].dsm_map;
                int dead_count = guest_registry[i].dsm_count;
                guest_registry[i].dsm_map = NULL;
                guest_registry[i].dsm_count = 0;
                guest_registry[i].dsm_cap = 0;
                
                remove_guest_process(i);
                spin_unlock(&guest_lock); // DROP LOCK BEFORE CLEANUP!
                
                // 3. Fire the Data Bombs safely outside the spinlock, then free the pages and the tables!
                for (int d = 0; d < dead_count; d++) {
                    if (config_dsm_mode == 2)
                        mattx_dsm_map_flush(&dead_maps[d], dead_orig_pid, dead_home_node, "Exit");
                    mattx_dsm_map_put(&dead_maps[d]);
                }
                kfree(dead_maps);

                if (buf1) kfree(buf1);
                if (buf2) kfree(buf2);
                
                // --- THE RECALL SHIELD ---
                // 0036c: a Surrogate that died in the middle of a recall BEFORE its blueprint was on its way home did not
                // return anything: the Deputy is still stopped and needs its funeral, like after any other death.
                if (!is_migrating || !recall_committed) {
                    struct mattx_process_exit exit_msg;
                    exit_msg.orig_pid = dead_orig_pid;
                    exit_msg.exit_code = dead_status;   // the raw wait status: the Deputy dies the same way
                    if (is_migrating)
                        mattx_dbg(" [WATCHER] Guest of Deputy PID %u died while it was being recalled, before its blueprint was sent\n", dead_orig_pid);
                    mattx_dbg(" [WATCHER] Guest of Deputy PID %u is gone (wait status 0x%x), sending the exit notice\n", dead_orig_pid, dead_status);
                    if (cluster_map[dead_home_node]) {
                        mattx_comm_send(cluster_map[dead_home_node], MATTX_MSG_PROCESS_EXIT, &exit_msg, sizeof(exit_msg));
                    }
                } else {
                    mattx_dbg(" [WATCHER] Guest PID died due to Recall. Skipping exit notice.\n");
                }
                
                goto restart_guest_loop; // Restart safely!
            }
        }
        spin_unlock(&guest_lock);

        // --- THE SAFE HOME WATCHER (Node 1) ---
restart_export_loop:
        spin_lock(&export_lock);
        for (i = 0; i < export_count; i++) {
            struct task_struct *task = NULL;
            bool is_dead = false;

            rcu_read_lock();
            task = pid_task(find_vpid(export_registry[i].orig_pid), PIDTYPE_PID);
            if (task) get_task_struct(task);
            rcu_read_unlock();

            if (!task || task->exit_state != 0) is_dead = true;
            if (task) put_task_struct(task);

            if (is_dead) {
                struct file **files_to_close = kmalloc_array(MAX_EXPORT_FILES, sizeof(struct file *), GFP_ATOMIC);
                u32 dead_pid = export_registry[i].orig_pid;
                int dead_node = export_registry[i].target_node;
                
                // Copy file pointers to heap array
                if (files_to_close) {
                    memcpy(files_to_close, export_registry[i].remote_files, MAX_EXPORT_FILES * sizeof(struct file *));
                }
                
                remove_export_process(i);
                atomic64_inc(&mattx_stat_reaped);
                spin_unlock(&export_lock); // DROP LOCK BEFORE FPUT!

                // Safely close all leaked files outside the spinlock!
                if (files_to_close) {
                    for (int j = 0; j < MAX_EXPORT_FILES; j++) {
                        if (files_to_close[j]) fput(files_to_close[j]);
                    }
                    kfree(files_to_close);
                }

                struct mattx_process_exit kill_msg;
                kill_msg.orig_pid = dead_pid;
                kill_msg.exit_code = 0; 
                if (cluster_map[dead_node]) {
                    mattx_comm_send(cluster_map[dead_node], MATTX_MSG_KILL_SURROGATE, &kill_msg, sizeof(kill_msg));
                }
                goto restart_export_loop; // Restart safely!
            }
        }
        spin_unlock(&export_lock);

        // --- THE FUNERAL BELL ---
        // A guest announced its death, or its funeral waits for the last thread out: (re)arm a short fast-polling
        // window. Otherwise sleep the normal interval, but wake up at once when the bell rings. All sleeps are idle
        // sleeps: the Watcher is not a D-state task and does not show up in the load average.
        if (atomic_xchg(&mattx_funeral_kick, 0) || funeral_waiting)
            fast_polls = MATTX_FUNERAL_FAST_POLLS;
        if (fast_polls > 0) {
            fast_polls--;
            schedule_timeout_idle(msecs_to_jiffies(MATTX_FUNERAL_FAST_MS));
        } else {
            wait_event_idle_timeout(mattx_watcher_wq,
                                    kthread_should_stop() || atomic_read(&mattx_funeral_kick),
                                    msecs_to_jiffies(BALANCER_INTERVAL_MS));
        }
    }
    return 0;
}

// --- Network Handlers for the Scheduler ---
static void handle_heartbeat(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (link->node_id == -1 && hdr->sender_id < MAX_NODES) {
        // mattx#17: if a stale connection from a previous crash/reconnect
        // cycle is still sitting in cluster_map for this node, tear it
        // down first -- otherwise its socket and receiver kthread (parked
        // forever in the "Zombie Halt" loop in mattx_receiver_loop(),
        // mattx_comm.c) leak permanently every time a peer reconnects.
        // This is what silently exhausted MATTX_PORT across repeated
        // restarts: each leaked accepted-connection socket lingers in
        // CLOSE_WAIT, still holding the port even after the listening
        // socket itself is properly released -- which is why the
        // listener's own retry-on-EADDRINUSE fix (this same PR) could
        // still spin forever binding against a port that a *different*,
        // leaked socket was still squatting on.
        if (cluster_map[hdr->sender_id] && cluster_map[hdr->sender_id] != link) {
            mattx_dbg("[SCHED] Replacing stale connection for Node %u -- disconnecting old link first\n", hdr->sender_id);
            mattx_comm_disconnect(hdr->sender_id);
        }
        link->node_id = hdr->sender_id;
        cluster_map[link->node_id] = link;
        mattx_dbg(" [SCHED] Registered new connection from Node %u\n", hdr->sender_id);
    }
}

static void handle_load_update(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (hdr->sender_id < MAX_NODES && payload) {
        struct mattx_load_info *load = (struct mattx_load_info *)payload;
        cluster_load_table[hdr->sender_id] = *load;
    }
}

void mattx_sched_init_handlers(void) {
    mattx_register_handler(MATTX_MSG_HEARTBEAT, handle_heartbeat);
    mattx_register_handler(MATTX_MSG_LOAD_UPDATE, handle_load_update);
    mattx_dbg(" [SCHED] Network handlers registered.\n");
}

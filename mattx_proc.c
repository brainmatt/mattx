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
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>

extern int config_mesi_mode; // MESI engine of DSM mode 2: 0 = Lazy, 1 = Atomic (mattx_main.c)

static struct proc_dir_entry *mattx_proc_dir;

static int nodes_show(struct seq_file *m, void *v) {
    int i;
    
    u32 local_cpu = mattx_calc_local_load(); 
    u32 local_mem = (u32)(((u64)si_mem_available() * PAGE_SIZE) / (1024 * 1024));
    u32 local_affinity = config_node_affinity ? config_node_affinity : num_online_cpus() * 1000;

    seq_printf(m, "MattX Cluster Nodes:\n");
    seq_printf(m, "------------------------------------------------------------------------\n");
    seq_printf(m, "Node ID\t\tIP Address\tCPU Load\tAffinity\tMem Free (MB)\n");
    seq_printf(m, "------------------------------------------------------------------------\n");

    seq_printf(m, "%d (Local)\t%pI4\t%u\t\t%u\t\t%u\n", 
               my_node_id, &my_ip_addr, local_cpu, local_affinity, local_mem);

    for (i = 0; i < MAX_NODES; i++) {
        if (cluster_map[i] && cluster_map[i]->node_id != -1) {
            u32 remote_aff = cluster_load_table[i].affinity;
            if (remote_aff == 0) remote_aff = 1000; // Failsafe for older packets

            seq_printf(m, "%d\t\t%pI4\t%u\t\t%u\t\t%u\n", 
                       cluster_map[i]->node_id, 
                       &cluster_map[i]->ip_addr, 
                       cluster_load_table[i].cpu_load, 
                       remote_aff,
                       cluster_load_table[i].mem_free_mb);
        }
    }
    
    seq_printf(m, "\nBalancer Enabled: %s\n", balancer_enabled ? "YES" : "NO");
    seq_printf(m, "MattXFS Enabled: %s\n", config_mattxfs_enabled ? "YES" : "NO");
    seq_printf(m, "Accept Guests: %s\n", config_accept_guests ? "YES" : "NO");
    seq_printf(m, "HPC Local Libs: %s\n", config_hpc_local_libs ? "ON" : "OFF");
    seq_printf(m, "DSM Mode: %d\n", config_dsm_mode);
    seq_printf(m, "MESI Mode: %d (%s)\n", config_mesi_mode,
               config_mesi_mode >= 2 ? "ATOMIC+P3" : config_mesi_mode ? "ATOMIC" : "LAZY");
    seq_printf(m, "Debug Mode: %s\n", config_debug_mode ? "ON" : "OFF");
    seq_printf(m, "Node Affinity: %u (0 = Auto)\n", config_node_affinity);
    seq_printf(m, "Migration Excludes: %s\n", config_migration_excludes);
    seq_printf(m, "Migration Includes: %s\n", config_migration_includes);
    return 0;
}


static int nodes_open(struct inode *inode, struct file *file) {
    return single_open(file, nodes_show, NULL);
}

static const struct proc_ops nodes_proc_ops = {
    .proc_open = nodes_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static int remote_show(struct seq_file *m, void *v) {
    int i;
    
    spin_lock(&export_lock);
    for (i = 0; i < export_count; i++) {
        seq_printf(m, "%d:%d\n", export_registry[i].orig_pid, export_registry[i].target_node);
    }
    spin_unlock(&export_lock);
    
    return 0;
}

static int remote_open(struct inode *inode, struct file *file) {
    return single_open(file, remote_show, NULL);
}

static const struct proc_ops remote_proc_ops = {
    .proc_open = remote_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static int guests_show(struct seq_file *m, void *v) {
    int i;
    
    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        seq_printf(m, "%d:%d\n", guest_registry[i].local_pid, guest_registry[i].home_node);
    }
    spin_unlock(&guest_lock);
    
    return 0;
}

static int guests_open(struct inode *inode, struct file *file) {
    return single_open(file, guests_show, NULL);
}

static const struct proc_ops guests_proc_ops = {
    .proc_open = guests_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static int stats_show(struct seq_file *m, void *v) {
    seq_printf(m, "migrations_out %lld\n", atomic64_read(&mattx_stat_out));
    seq_printf(m, "migrations_in %lld\n", atomic64_read(&mattx_stat_in));
    seq_printf(m, "migrations_return %lld\n", atomic64_read(&mattx_stat_return));
    seq_printf(m, "guests_departed %lld\n", atomic64_read(&mattx_stat_departed));
    seq_printf(m, "remote_exited %lld\n", atomic64_read(&mattx_stat_remote_exit));
    seq_printf(m, "exports_reaped %lld\n", atomic64_read(&mattx_stat_reaped));
    return 0;
}

static int stats_open(struct inode *inode, struct file *file) {
    return single_open(file, stats_show, NULL);
}

static const struct proc_ops stats_proc_ops = {
    .proc_open = stats_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

// pid:count for every recently migrated own process (how often it changed place, forward and back)
static int migrations_show(struct seq_file *m, void *v) {
    int slot, r;
    pid_t pid;
    u32 count;

    for (slot = 0; (r = mattx_hist_get(slot, &pid, &count)) != -2; slot++) {
        if (r == 0) seq_printf(m, "%d:%u\n", pid, count);
    }
    return 0;
}

static int migrations_open(struct inode *inode, struct file *file) {
    return single_open(file, migrations_show, NULL);
}

static const struct proc_ops migrations_proc_ops = {
    .proc_open = migrations_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static int version_show(struct seq_file *m, void *v) {
    seq_printf(m, "MattX Version: " MATTX_VERSION "\n");
    seq_printf(m, "MattX License: GPLv2\n");
    seq_printf(m, "Copyright (c) 2026 by Matthias Rechenburg\n");
    return 0;
}

static int version_open(struct inode *inode, struct file *file) {
    return single_open(file, version_show, NULL);
}

static const struct proc_ops version_proc_ops = {
    .proc_open = version_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};


// ============================================================================
// THE DSM MATRIX MONITOR
// ============================================================================

// ============================================================================
// THE DSM MATRIX MONITOR
// ============================================================================

static int dsm_show(struct seq_file *m, void *v) {
    int i;
    unsigned char hex_buf[16];
    int bytes_read;

    seq_printf(m, "MattX Distributed Shared Memory (DSM) Matrix:\n");
    seq_printf(m, "---------------------------------------------------------------------------------------------------\n");
    seq_printf(m, "TYPE     PID    NODE  SHMID       ADDRESS             SIZE        STATE (P0)  HEX DUMP (16B)\n");
    seq_printf(m, "---------------------------------------------------------------------------------------------------\n");

    // --- 1. IMPORTER VIEW (VM2 - The Hollow VMAs) ---
    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        struct task_struct *surrogate = NULL;
        
        rcu_read_lock();
        surrogate = pid_task(find_vpid(guest_registry[i].local_pid), PIDTYPE_PID);
        if (surrogate) get_task_struct(surrogate);
        rcu_read_unlock();

        for (int d = 0; d < guest_registry[i].dsm_count; d++) {
            unsigned long base = guest_registry[i].dsm_map[d].base_addr;
            unsigned long size = guest_registry[i].dsm_map[d].size;
            u32 shmid = guest_registry[i].dsm_map[d].shmid;
            
            // Extract the local MESI state for Page 0!
            u8 p_state = guest_registry[i].dsm_map[d].npages ? guest_registry[i].dsm_map[d].page_states[0] : MATTX_PAGE_INVALID;
            char *state_str = (p_state == MATTX_PAGE_EXCLUSIVE) ? "EXCLUSIVE" : 
                              (p_state == MATTX_PAGE_SHARED) ? "SHARED" : "INVALID";

            memset(hex_buf, 0, sizeof(hex_buf));
            bytes_read = 0;
            
            // Read directly from our physical page pool!
            if (guest_registry[i].dsm_map[d].npages && guest_registry[i].dsm_map[d].pages[0]) {
                memcpy(hex_buf, guest_registry[i].dsm_map[d].pages[0], 16);
                bytes_read = 16;
            }

            seq_printf(m, "[IMPORT] %-6d %-4d  %-10u  0x%-16lx  %-10lu  %-10s  ", 
                       guest_registry[i].local_pid, guest_registry[i].home_node, 
                       shmid, base, size, state_str);
            
            if (bytes_read > 0) {
                for (int b = 0; b < bytes_read; b++) seq_printf(m, "%02x ", hex_buf[b]);
            } else {
                seq_printf(m, "<NOT LOADED YET>");
            }
            seq_printf(m, "\n");

        }
        if (surrogate) put_task_struct(surrogate);
    }
    spin_unlock(&guest_lock);


    // --- 2. EXPORTER VIEW (VM1 - The Physical RAM & Global Directory) ---
    
    // Take a copy of what we show of the global directory to avoid holding the spinlock!
    struct dsm_dir_sum { bool in_use; u32 shmid; u32 home_pid; u8 p_state; u32 p_owner; } *local_dir;
    int dir_cap, local_n = 0;

    spin_lock(&mattx_dsm_lock);
    dir_cap = mattx_dsm_dir_cap;
    spin_unlock(&mattx_dsm_lock);
    local_dir = kmalloc_array(dir_cap ? dir_cap : 1, sizeof(*local_dir), GFP_KERNEL);
    
    if (local_dir) {
        spin_lock(&mattx_dsm_lock);
        for (int d = 0; d < mattx_dsm_dir_cap && d < dir_cap; d++) {
            struct mattx_dsm_master_dir *dir = &mattx_global_dsm_dir[d];

            local_dir[d].in_use = dir->in_use;
            local_dir[d].shmid = dir->shmid;
            local_dir[d].home_pid = dir->home_pid;
            local_dir[d].p_state = (dir->in_use && dir->npages) ? dir->page_state[0] : MATTX_PAGE_INVALID;
            local_dir[d].p_owner = (dir->in_use && dir->npages) ? dir->page_owner_pid[0] : 0;
            local_n = d + 1;
        }
        spin_unlock(&mattx_dsm_lock);

        for (int d = 0; d < local_n; d++) {
            if (!local_dir[d].in_use) continue;

            u32 shmid = local_dir[d].shmid;
            u32 home_pid = local_dir[d].home_pid;
            
            char state_str[32] = "UNTRACKED";
            u8 p_state = local_dir[d].p_state;
            if (p_state == MATTX_PAGE_EXCLUSIVE) {
                snprintf(state_str, sizeof(state_str), "EXCL(P:%u)", local_dir[d].p_owner);
            } else if (p_state == MATTX_PAGE_SHARED) {
                snprintf(state_str, sizeof(state_str), "SHARED");
            } else {
                snprintf(state_str, sizeof(state_str), "INVALID");
            }

            memset(hex_buf, 0, sizeof(hex_buf));
            bytes_read = 0;
            unsigned long base = 0;
            unsigned long size = 0;

            struct task_struct *deputy = NULL;
            rcu_read_lock();
            deputy = pid_task(find_vpid(home_pid), PIDTYPE_PID);
            if (deputy) get_task_struct(deputy);
            rcu_read_unlock();

            if (deputy && deputy->mm) {
                mmap_read_lock(deputy->mm);
                struct vm_area_struct *vma;
                VMA_ITERATOR(vmi, deputy->mm, 0);
                for_each_vma(vmi, vma) {
                    if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                        if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                            if (vma->vm_file->f_inode->i_ino == shmid) {
                                base = vma->vm_start;
                                size = vma->vm_end - vma->vm_start;
                                break;
                            }
                        }
                    }
                }
                mmap_read_unlock(deputy->mm);

                if (base != 0) {
                    // Lock-free read from physical RAM!
                    bytes_read = access_process_vm(deputy, base, hex_buf, 16, FOLL_FORCE);
                }
                put_task_struct(deputy);
            }

            seq_printf(m, "[EXPORT] %-6d %-4s  %-10u  0x%-16lx  %-10lu  %-10s  ", 
                       home_pid, "HOME", shmid, base, size, state_str);
            
            if (bytes_read > 0) {
                for (int b = 0; b < bytes_read; b++) seq_printf(m, "%02x ", hex_buf[b]);
            } else {
                seq_printf(m, "<FAULT/UNREADABLE>");
            }
            seq_printf(m, "\n");
        }
        kfree(local_dir);
    }

    return 0;
}


static int dsm_open(struct inode *inode, struct file *file) {
    return single_open(file, dsm_show, NULL);
}

static const struct proc_ops dsm_proc_ops = {
    .proc_open = dsm_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};



static ssize_t admin_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
    char buf[256]; // Increased size to handle long exclude lists!
    char cmd[32];
    char arg2_str[32] = {0}; 
    int arg1 = -1;
    size_t len = min(count, sizeof(buf) - 1);

    if (copy_from_user(buf, ubuf, len)) return -EFAULT;
    buf[len] = '\0';

    // Strip trailing newline for cleaner parsing
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';

    // --- NEW: Handle string-based commands first! ---
    if (strncmp(buf, "exclude ", 8) == 0) {
        strscpy(config_migration_excludes, buf + 8, sizeof(config_migration_excludes));
        mattx_dbg(" [ADMIN] Migration excludes set to '%s'\n", config_migration_excludes);
        return count;
    } else if (strncmp(buf, "include ", 8) == 0) {
        strscpy(config_migration_includes, buf + 8, sizeof(config_migration_includes));
        mattx_dbg(" [ADMIN] Migration includes set to '%s'\n", config_migration_includes);
        return count;
    } else if (strncmp(buf, "affinity ", 9) == 0) {
        u32 val;
        if (sscanf(buf + 9, "%u", &val) == 1) {
            config_node_affinity = val;
            mattx_dbg(" [ADMIN] Node affinity set to %u\n", val);
        }
        return count;
    } else if (strncmp(buf, "expel ", 6) == 0) {
        pid_t pid;
        if (sscanf(buf + 6, "%d", &pid) == 1) {
            mattx_dbg(" [ADMIN] Expel requested for local Surrogate PID %d\n", pid);
            mattx_expel_guest(pid); // This will block until finished!
        }
        return count;
    }
    
    // --- Legacy integer-based commands ---
    if (sscanf(buf, "%31s %d %31s", cmd, &arg1, arg2_str) >= 2) {
        
        if (strcmp(cmd, "balancer") == 0 && arg1 != -1) {
            balancer_enabled = (arg1 != 0);
            mattx_dbg(" [ADMIN] Automatic Load Balancer set to: %d\n", balancer_enabled);
        }
        else if (strcmp(cmd, "debug") == 0 && arg1 != -1) {
            config_debug_mode = (arg1 != 0);
            mattx_dbg(" [ADMIN] Debug Mode set to: %s\n", config_debug_mode ? "ON" : "OFF");
        }        
        else if (strcmp(cmd, "mattxfs") == 0 && arg1 != -1) {
            config_mattxfs_enabled = (arg1 != 0);
            mattx_dbg(" [ADMIN] MattXFS Mode set to: %s\n", config_mattxfs_enabled ? "ON" : "OFF");
        }        
        else if (strcmp(cmd, "accept") == 0 && arg1 != -1) {
            config_accept_guests = (arg1 != 0);
            mattx_dbg(" [ADMIN] Accept Guests set to: %s\n", config_accept_guests ? "YES" : "NO");
        }
        else if (strcmp(cmd, "locallibs") == 0 && arg1 != -1) {
            config_hpc_local_libs = (arg1 != 0);
            mattx_dbg(" [ADMIN] HPC Local Libs Fast-Path set to: %s\n", config_hpc_local_libs ? "ON" : "OFF");
        }

        else if (strncmp(buf, "dsm_mode ", 9) == 0) {
            int val;
            if (sscanf(buf + 9, "%d", &val) == 1) {
                config_dsm_mode = val;
                mattx_dbg(" [ADMIN] DSM Mode set to %d\n", val);
            }
        }

        else if (strcmp(cmd, "mesi_mode") == 0 && arg1 != -1) {
            config_mesi_mode = clamp(arg1, 0, 2);
            mattx_dbg(" [ADMIN] MESI Mode set to %d (%s)\n", config_mesi_mode,
                      config_mesi_mode >= 2 ? "ATOMIC+P3" : config_mesi_mode ? "ATOMIC" : "LAZY");
        }

        else if (strcmp(cmd, "migrate") == 0 && arg1 != -1 && arg2_str[0] != '\0') {
            
            if (strcmp(arg2_str, "home") == 0) {
                mattx_dbg("[ADMIN] Manual recall requested: PID %d to HOME\n", arg1);
                mattx_trigger_recall(arg1);
            } 
            else {
                int arg2;
                if (kstrtoint(arg2_str, 10, &arg2) == 0) {
                    struct task_struct *task;
                    mattx_dbg(" [ADMIN] Manual migration requested: PID %d to Node %d\n", arg1, arg2);
                    
                    if (arg2 < 0 || arg2 >= MAX_NODES || !cluster_map[arg2]) {
                        printk(KERN_ERR "MattX:[ADMIN] Target Node %d is not connected!\n", arg2);
                        return count;
                    }

                    // pid_task() is NULL for a PID that does not exist, and the reference must be
                    // taken on the task we actually keep (the Mother), not on the thread we looked up.
                    rcu_read_lock();
                    task = pid_task(find_vpid(arg1), PIDTYPE_PID);
                    if (task) {
                        task = task->group_leader; // Grab the Mother!
                        get_task_struct(task);
                    }
                    rcu_read_unlock();

                    if (task) {
                        mattx_capture_and_send_state(task, arg2);
                        put_task_struct(task);
                    } else {
                        printk(KERN_ERR "MattX:[ADMIN] PID %d not found!\n", arg1);
                    }
                }
            }
        } else {
            printk(KERN_WARNING "MattX: [ADMIN] Unknown command or missing arguments.\n");
        }
    }
    return count;
}

static const struct proc_ops admin_proc_ops = {
    .proc_write = admin_write,
};

int mattx_proc_init(void) {
    mattx_proc_dir = proc_mkdir("mattx", NULL);
    if (!mattx_proc_dir) return -ENOMEM;

    proc_create("version", 0444, mattx_proc_dir, &version_proc_ops);    
    proc_create("nodes", 0444, mattx_proc_dir, &nodes_proc_ops);
    proc_create("remote", 0444, mattx_proc_dir, &remote_proc_ops); 
    proc_create("guests", 0444, mattx_proc_dir, &guests_proc_ops); 
    proc_create("admin", 0666, mattx_proc_dir, &admin_proc_ops); 
    proc_create("dsm", 0444, mattx_proc_dir, &dsm_proc_ops);
    proc_create("stats", 0444, mattx_proc_dir, &stats_proc_ops);
    proc_create("migrations", 0444, mattx_proc_dir, &migrations_proc_ops);
    
    mattx_dbg(" /proc/mattx interface created successfully.\n");
    return 0;
}

void mattx_proc_exit(void) {
    if (mattx_proc_dir) {
        remove_proc_entry("version", mattx_proc_dir);        
        remove_proc_entry("nodes", mattx_proc_dir);
        remove_proc_entry("remote", mattx_proc_dir); 
        remove_proc_entry("guests", mattx_proc_dir); 
        remove_proc_entry("admin", mattx_proc_dir);
        remove_proc_entry("dsm", mattx_proc_dir);
        remove_proc_entry("stats", mattx_proc_dir);
        remove_proc_entry("migrations", mattx_proc_dir);
        remove_proc_entry("mattx", NULL);
    }
}


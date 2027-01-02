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
 

#include <linux/timekeeping.h>
#include <linux/time.h>
#include "mattx.h"

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("Matthias Rechenburg");
MODULE_DESCRIPTION("MattX SSI - Core Module");

struct mattx_load_info cluster_load_table[MAX_NODES];
struct mattx_link *cluster_map[MAX_NODES];
struct mattx_migration_req *pending_migration = NULL;
size_t pending_migration_len = 0;      // 0041c: length of the whole message behind pending_migration

int pending_source_node = -1;
struct task_struct *hijacked_stub_task = NULL;

struct task_struct *balancer_thread; // expose the balancer_thread so we can borrow its root filesystem pointer later
static struct task_struct *listener_thread;

bool balancer_enabled = true;
u32 my_node_id = 0; 
u32 my_ip_addr = 0;

bool config_migrate_file_io = true;
bool config_migrate_network_io = true;
bool config_mattxfs_enabled = true; // Default to true
EXPORT_SYMBOL(config_mattxfs_enabled);
char config_dfsa_dir[256] = {0}; // Default empty
EXPORT_SYMBOL(config_dfsa_dir);
bool config_debug_mode = true; // Default to ON so we see everything!
EXPORT_SYMBOL(config_debug_mode);
bool config_hpc_local_libs = true; // Default to ON for maximum performance!
EXPORT_SYMBOL(config_hpc_local_libs);

// DSM Sweeper
int config_dsm_mode = 1; // 0 = Lazy, 1 = Dirty Sweeper
EXPORT_SYMBOL(config_dsm_mode);
int config_mesi_mode = 0; // MESI engine of DSM mode 2: 0 = Lazy (Sweeper), 1 = Atomic (synchronous shootdowns), 2 = Atomic + P3 (acknowledged INVALIDATEs)
EXPORT_SYMBOL(config_mesi_mode);
static struct task_struct *dsm_sweeper_thread;




enum { MATTX_ATTR_UNSPEC, MATTX_ATTR_NODE_ID, MATTX_ATTR_IPV4_ADDR, MATTX_ATTR_STUB_PID, MATTX_ATTR_BLUEPRINT, MATTX_ATTR_MY_NODE_ID, MATTX_ATTR_LOCAL_IP, MATTX_ATTR_CONFIG_FILE_IO, MATTX_ATTR_CONFIG_NET_IO, MATTX_ATTR_MATTXFS_ENABLED, MATTX_ATTR_DFSA_DIR, MATTX_ATTR_ACCEPT_GUESTS, MATTX_ATTR_CONFIG_LOCAL_LIBS, MATTX_ATTR_DSM_MODE, MATTX_ATTR_MESI_MODE, MATTX_ATTR_BP_OFFSET, MATTX_ATTR_BP_TOTAL, __MATTX_ATTR_MAX };
#define MATTX_ATTR_MAX (__MATTX_ATTR_MAX - 1)

enum { MATTX_CMD_UNSPEC, MATTX_CMD_NODE_JOIN, MATTX_CMD_NODE_LEAVE, MATTX_CMD_HIJACK_ME, MATTX_CMD_GET_BLUEPRINT, MATTX_CMD_SET_LOCAL_IP, MATTX_CMD_SET_CONFIG, __MATTX_CMD_MAX };
#define MATTX_CMD_MAX (__MATTX_CMD_MAX - 1)


static const struct nla_policy mattx_genl_policy[MATTX_ATTR_MAX + 1] = {[MATTX_ATTR_NODE_ID] = { .type = NLA_U32 },[MATTX_ATTR_IPV4_ADDR] = { .type = NLA_U32 },
    [MATTX_ATTR_STUB_PID] = { .type = NLA_U32 },
    [MATTX_ATTR_BLUEPRINT] = { .type = NLA_BINARY },[MATTX_ATTR_MY_NODE_ID] = { .type = NLA_U32 },
    [MATTX_ATTR_LOCAL_IP] = { .type = NLA_U32 }, 
    [MATTX_ATTR_CONFIG_FILE_IO] = { .type = NLA_U8 },
    [MATTX_ATTR_CONFIG_NET_IO] = { .type = NLA_U8 },
    [MATTX_ATTR_MATTXFS_ENABLED] = { .type = NLA_U8 },
    [MATTX_ATTR_DFSA_DIR] = { .type = NLA_STRING, .len = 255 },
    [MATTX_ATTR_ACCEPT_GUESTS] = { .type = NLA_U8 },
    [MATTX_ATTR_CONFIG_LOCAL_LIBS] = { .type = NLA_U8 },
    [MATTX_ATTR_DSM_MODE] = { .type = NLA_U8 },        
    [MATTX_ATTR_MESI_MODE] = { .type = NLA_U8 },
    [MATTX_ATTR_BP_OFFSET] = { .type = NLA_U32 },      // 0033: chunked blueprint transfer (a netlink attribute is limited to 65535 bytes)
    [MATTX_ATTR_BP_TOTAL] = { .type = NLA_U32 },
};

static int mattx_nl_cmd_node_join(struct sk_buff *skb, struct genl_info *info) {
    u32 node_id = nla_get_u32(info->attrs[MATTX_ATTR_NODE_ID]);
    u32 ip_addr = nla_get_u32(info->attrs[MATTX_ATTR_IPV4_ADDR]);
    struct mattx_link *link = NULL;

    if (info->attrs[MATTX_ATTR_MY_NODE_ID]) {
        my_node_id = nla_get_u32(info->attrs[MATTX_ATTR_MY_NODE_ID]);
    }

    if (node_id >= MAX_NODES) return -EINVAL;
    if (cluster_map[node_id]) mattx_comm_disconnect(node_id);
    
    link = mattx_comm_connect(ip_addr, node_id);
    if (link) {
        cluster_map[node_id] = link;
        mattx_comm_send(link, MATTX_MSG_HEARTBEAT, NULL, 0);
        return 0;
    }
    return -ECONNREFUSED;
}

static int mattx_nl_cmd_node_leave(struct sk_buff *skb, struct genl_info *info) {
    mattx_comm_disconnect(nla_get_u32(info->attrs[MATTX_ATTR_NODE_ID]));
    return 0;
}

// 0033: a netlink attribute carries at most 65535 bytes (nla_len is a u16). The blueprint
// (header + vmas[] + file table) can be bigger, so the stub fetches it in chunks:
// every request may carry MATTX_ATTR_BP_OFFSET, every reply carries one chunk of
// MATTX_ATTR_BLUEPRINT plus its offset and the total length (MATTX_ATTR_BP_TOTAL).
#define MATTX_BP_CHUNK 60000

static int mattx_nl_cmd_get_blueprint(struct sk_buff *skb, struct genl_info *info) {
    struct sk_buff *reply_skb;
    void *msg_head;
    int len, chunk;
    u32 off = 0;

    if (!pending_migration) {
        printk(KERN_ERR "MattX: [NL] Stub requested blueprint, but pending_migration is NULL!\n");
        return -ENOENT;
    }

    len = sizeof(struct mattx_migration_req) + (pending_migration->vma_count * sizeof(struct mattx_vma_info))
          + (pending_migration->file_count * sizeof(struct mattx_vma_file))      // 0032: the file table is behind vmas[]
          + (pending_migration->fdfile_count * sizeof(struct mattx_fd_file));     // 0035: the fd table is behind the file table

    if (info->attrs[MATTX_ATTR_BP_OFFSET])
        off = nla_get_u32(info->attrs[MATTX_ATTR_BP_OFFSET]);
    if (off >= (u32)len) {
        printk(KERN_ERR "MattX: [NL] Stub asked for blueprint offset %u, but the blueprint has only %d bytes!\n", off, len);
        return -EINVAL;
    }
    chunk = min_t(int, len - (int)off, MATTX_BP_CHUNK);

    reply_skb = genlmsg_new(nla_total_size(chunk) + 2 * nla_total_size(sizeof(u32)), GFP_KERNEL);
    if (!reply_skb) return -ENOMEM;

    msg_head = genlmsg_put_reply(reply_skb, info, &mattx_genl_family, 0, MATTX_CMD_GET_BLUEPRINT);
    if (!msg_head) {
        nlmsg_free(reply_skb);
        return -ENOMEM;
    }

    if (nla_put(reply_skb, MATTX_ATTR_BLUEPRINT, chunk, (char *)pending_migration + off) ||
        nla_put_u32(reply_skb, MATTX_ATTR_BP_OFFSET, off) ||
        nla_put_u32(reply_skb, MATTX_ATTR_BP_TOTAL, (u32)len)) {
        genlmsg_cancel(reply_skb, msg_head);
        nlmsg_free(reply_skb);
        return -EMSGSIZE;
    }

    genlmsg_end(reply_skb, msg_head);
    mattx_dbg(" [NL] Sending Blueprint chunk (offset %u, %d of %d bytes) back to Stub PID %u\n", off, chunk, len, info->snd_portid);
    return genlmsg_reply(reply_skb, info);
}


// THE HIJACK KWORKER ---
struct mattx_hijack_work {
    struct work_struct work;
    u32 stub_pid;
};

static void mattx_hijack_kworker(struct work_struct *work) {
    struct mattx_hijack_work *hw = container_of(work, struct mattx_hijack_work, work);
    
    if (hijacked_stub_task) {
        mattx_dbg(" [HIJACK] Freezing Stub PID %u safely...\n", hw->stub_pid);
        mattx_freeze_task_safely(hijacked_stub_task);
        mattx_dbg(" [HIJACK] SUCCESS! Stub PID %u is carved and ready.\n", hw->stub_pid);
    }

    if (pending_source_node != -1 && cluster_map[pending_source_node]) {
        mattx_dbg(" [HIJACK] Sending READY_FOR_DATA signal to Node %d...\n", pending_source_node);
        mattx_comm_send(cluster_map[pending_source_node], MATTX_MSG_READY_FOR_DATA, NULL, 0);
    }
    kfree(hw);
}

// 0151: does the stub run with exactly the identity of the blueprint?
static bool mattx_stub_has_identity(struct task_struct *stub, const struct mattx_identity *id)
{
    const struct cred *c = get_task_cred(stub);
    bool ok;
    u32 i;

    ok = from_kuid(&init_user_ns, c->uid) == id->ruid && from_kuid(&init_user_ns, c->euid) == id->euid &&
         from_kuid(&init_user_ns, c->suid) == id->suid && from_kuid(&init_user_ns, c->fsuid) == id->fsuid &&
         from_kgid(&init_user_ns, c->gid) == id->rgid && from_kgid(&init_user_ns, c->egid) == id->egid &&
         from_kgid(&init_user_ns, c->sgid) == id->sgid && from_kgid(&init_user_ns, c->fsgid) == id->fsgid &&
         c->cap_inheritable.val == id->cap_inh && c->cap_permitted.val == id->cap_prm &&
         c->cap_effective.val == id->cap_eff && c->cap_bset.val == id->cap_bset &&
         c->cap_ambient.val == id->cap_amb && c->securebits == id->securebits &&
         (u32)c->group_info->ngroups == id->ngroups;
    for (i = 0; ok && i < id->ngroups; i++)
        ok = from_kgid(&init_user_ns, c->group_info->gid[i]) == id->groups[i];   // both lists are sorted by the kernel
    put_cred(c);
    return ok;
}

static int mattx_nl_cmd_hijack_me(struct sk_buff *skb, struct genl_info *info) {
    u32 stub_pid = nla_get_u32(info->attrs[MATTX_ATTR_STUB_PID]);
    struct task_struct *stub_task = NULL;

    if (!pending_migration) return -ENOENT;

    rcu_read_lock();
    stub_task = pid_task(find_vpid(stub_pid), PIDTYPE_PID);
    if (stub_task) get_task_struct(stub_task);
    rcu_read_unlock();

    if (!stub_task) return -ESRCH;

    // 0151: a Surrogate must never have more (or other) rights than the original. Nothing is taken over yet, nothing to undo
    if (pending_migration->identity.valid && !mattx_stub_has_identity(stub_task, &pending_migration->identity)) {
        printk(KERN_ERR "MattX:[IMPORT] Stub PID %u does not have the identity of the original (UID %u): NOT taken over.\n",
               stub_pid, pending_migration->uid);
        mattx_dbg("[IMPORT] 0065: stub PID %u is not UID %u GID %u yet (stale mattx-stub or setresuid failed)\n",
                  stub_pid, pending_migration->uid, pending_migration->gid);
        // 0153: only when the stub itself says so: any other process must not be able to cancel the migration
        if (task_tgid(current) == task_tgid(stub_task))
            mattx_import_abort("the stub could not take on the identity of the process");
        put_task_struct(stub_task);
        return -EPERM;
    }
    mattx_dbg("[IMPORT] 0065: stub PID %u already runs as UID %u GID %u (native setresuid)\n",
              stub_pid, pending_migration->uid, pending_migration->gid);

    if (hijacked_stub_task) put_task_struct(hijacked_stub_task);
    hijacked_stub_task = stub_task;

    // --- THE SYMMETRICAL FREEZE ---
    // Spawn a Kworker to freeze the stub safely, allowing the Netlink handler to return instantly!
    struct mattx_hijack_work *hw = kmalloc(sizeof(*hw), GFP_KERNEL);
    if (hw) {
        hw->stub_pid = stub_pid;
        INIT_WORK(&hw->work, mattx_hijack_kworker);
        schedule_work(&hw->work);
    }

    return 0;
}


static int mattx_nl_cmd_set_local_ip(struct sk_buff *skb, struct genl_info *info) {
    if (info->attrs[MATTX_ATTR_LOCAL_IP]) {
        my_ip_addr = nla_get_u32(info->attrs[MATTX_ATTR_LOCAL_IP]);
        mattx_dbg(" [NL] Daemon registered local IP: %pI4\n", &my_ip_addr);
    }
    
    // Read the Node ID during initial registration! ---
    if (info->attrs[MATTX_ATTR_MY_NODE_ID]) {
        my_node_id = nla_get_u32(info->attrs[MATTX_ATTR_MY_NODE_ID]);
        mattx_dbg(" [NL] Daemon registered local Node ID: %u\n", my_node_id);
    }
    
    return 0;
}

static int mattx_nl_cmd_set_config(struct sk_buff *skb, struct genl_info *info) {
    if (info->attrs[MATTX_ATTR_CONFIG_FILE_IO]) {
        config_migrate_file_io = nla_get_u8(info->attrs[MATTX_ATTR_CONFIG_FILE_IO]) ? true : false;
    }
    if (info->attrs[MATTX_ATTR_CONFIG_NET_IO]) {
        config_migrate_network_io = nla_get_u8(info->attrs[MATTX_ATTR_CONFIG_NET_IO]) ? true : false;
    }
    if (info->attrs[MATTX_ATTR_MATTXFS_ENABLED]) {
        config_mattxfs_enabled = nla_get_u8(info->attrs[MATTX_ATTR_MATTXFS_ENABLED]) ? true : false;
        mattx_dbg("[NL] MattXFS Overlay Mode Enabled: %s\n", config_mattxfs_enabled ? "TRUE" : "FALSE");
    }
    if (info->attrs[MATTX_ATTR_DFSA_DIR]) {
        nla_strscpy(config_dfsa_dir, info->attrs[MATTX_ATTR_DFSA_DIR], sizeof(config_dfsa_dir));
        mattx_dbg("[NL] DFSA Directory set to: '%s'\n", config_dfsa_dir);
    }
    if (info->attrs[MATTX_ATTR_ACCEPT_GUESTS]) {
        config_accept_guests = nla_get_u8(info->attrs[MATTX_ATTR_ACCEPT_GUESTS]) ? true : false;
        mattx_dbg("[NL] Accept Guests Enabled: %s\n", config_accept_guests ? "TRUE" : "FALSE");
    }
    if (info->attrs[MATTX_ATTR_CONFIG_LOCAL_LIBS]) {
        config_hpc_local_libs = nla_get_u8(info->attrs[MATTX_ATTR_CONFIG_LOCAL_LIBS]) ? true : false;
        mattx_dbg("[NL] HPC Local Libs Fast-Path: %s\n", config_hpc_local_libs ? "ON" : "OFF");
    }
    if (info->attrs[MATTX_ATTR_DSM_MODE]) {
        config_dsm_mode = nla_get_u8(info->attrs[MATTX_ATTR_DSM_MODE]);
        mattx_dbg("[NL] DSM Mode set to: %d\n", config_dsm_mode);
    }
    if (info->attrs[MATTX_ATTR_MESI_MODE]) {
        config_mesi_mode = min_t(int, nla_get_u8(info->attrs[MATTX_ATTR_MESI_MODE]), 2);
        mattx_dbg("[NL] MESI Mode set to: %d (%s)\n", config_mesi_mode,
                  config_mesi_mode >= 2 ? "ATOMIC+P3" : config_mesi_mode ? "ATOMIC" : "LAZY");
    }

    mattx_dbg(" Configuration Updated - FileIO: %s, NetworkIO: %s, MattXFS: %s, Accept: %s, HPC Local Libs: %s, DSM Mode: %d, MESI Mode: %d\n",
           config_migrate_file_io ? "TRUE" : "FALSE",
           config_migrate_network_io ? "TRUE" : "FALSE",
           config_mattxfs_enabled ? "TRUE" : "FALSE",
           config_accept_guests ? "TRUE" : "FALSE",
           config_hpc_local_libs ? "TRUE" : "FALSE",
           config_dsm_mode, config_mesi_mode);
    return 0;
}

static const struct genl_ops mattx_genl_ops[] = {
    { .cmd = MATTX_CMD_NODE_JOIN, .policy = mattx_genl_policy, .doit = mattx_nl_cmd_node_join },
    { .cmd = MATTX_CMD_NODE_LEAVE, .policy = mattx_genl_policy, .doit = mattx_nl_cmd_node_leave },
    { .cmd = MATTX_CMD_HIJACK_ME, .policy = mattx_genl_policy, .doit = mattx_nl_cmd_hijack_me },
    { .cmd = MATTX_CMD_GET_BLUEPRINT, .policy = mattx_genl_policy, .doit = mattx_nl_cmd_get_blueprint },
    { .cmd = MATTX_CMD_SET_LOCAL_IP, .policy = mattx_genl_policy, .doit = mattx_nl_cmd_set_local_ip }, 
    { .cmd = MATTX_CMD_SET_CONFIG, .policy = mattx_genl_policy, .doit = mattx_nl_cmd_set_config },
};

struct genl_family mattx_genl_family = {
    .name = "MATTX", .version = 1, .maxattr = MATTX_ATTR_MAX, .ops = mattx_genl_ops, .n_ops = ARRAY_SIZE(mattx_genl_ops),
};

// API for MattXFS ---
int mattx_get_active_nodes(int *node_array, int max_nodes) {
    int count = 0;
    int i;
    
    for (i = 0; i < MAX_NODES && count < max_nodes; i++) {
        if (cluster_map[i] && cluster_map[i]->node_id != -1) {
            node_array[count++] = cluster_map[i]->node_id;
        }
    }
    
    if (count < max_nodes && my_node_id != 0) {
        node_array[count++] = my_node_id;
    }
    
    return count;
}
EXPORT_SYMBOL(mattx_get_active_nodes); 


static int __init mattx_init(void) { 
    int rc;

    // 0158
    rc = mattx_resolve_task_work_add();
    if (rc) return rc;

    // 3. Proceed with normal initialization
    rc = genl_register_family(&mattx_genl_family);
    if (rc) return rc;
        
    if (mattx_proc_init() < 0) {
        printk(KERN_ERR "MattX: Failed to create /proc/mattx interface\n");
    }
    
    if (mattx_hooks_init() < 0) {
        printk(KERN_ERR "MattX: Failed to register Kprobes! Syscall routing disabled.\n");
    }

    mattx_sched_init_handlers();
    mattx_import_init_handlers();
    mattx_migr_init_handlers();
    mattx_guest_init_handlers();
    mattx_fileio_init_handlers();
    mattx_gpoll_init();

    balancer_thread = kthread_run(mattx_balancer_loop, NULL, "mattx_balancer");
    listener_thread = kthread_run(mattx_listener_loop, NULL, "mattx_listener");
    dsm_sweeper_thread = kthread_run(mattx_dsm_sweeper_loop, NULL, "mattx_sweeper");
    if (IS_ERR(balancer_thread) || IS_ERR(listener_thread) || IS_ERR(dsm_sweeper_thread)) {
        mattx_hooks_exit(); 
        mattx_gpoll_exit();
        genl_unregister_family(&mattx_genl_family);
        return -ENOMEM;
    }
    return 0; 
}

static void __exit mattx_exit(void) {
    int i;
    mattx_fileio_waiters_stop();    // the poll/epoll waiter kworkers start leaving now
    mattx_migr_queue_stop();        // the migration workers stop waiting for READY / DONE
    mattx_import_queue_stop();
    if (balancer_thread) kthread_stop(balancer_thread);
    if (listener_thread) kthread_stop(listener_thread);
    if (dsm_sweeper_thread) kthread_stop(dsm_sweeper_thread);
    
    mattx_proc_exit();
    mattx_hooks_exit();
    mattx_migr_exit();      // a recall in flight needs the receivers: they are still alive here
    mattx_guest_exit();     // gives the DSM tables of all guests back and waits for the garbage collector
    mattx_fileio_exit();
    
    for (i = 0; i < MAX_NODES; i++) mattx_comm_disconnect(i);
    mattx_fileio_waiters_destroy(); // no receiver can queue a waiter any more; wait for the running ones
    mattx_migr_queue_destroy();     // nothing can queue a migration any more; wait for the running one
    mattx_import_queue_destroy();
    mattx_epoll_cancelled_purge();   // all receiver threads are dead, nobody can queue a cancel anymore
    if (pending_migration) kvfree(pending_migration);
    if (hijacked_stub_task) put_task_struct(hijacked_stub_task);
    genl_unregister_family(&mattx_genl_family);
}

module_init(mattx_init);
module_exit(mattx_exit);


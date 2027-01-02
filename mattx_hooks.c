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

#include <linux/prctl.h>
#include <asm/ioctls.h>          // 0087: FIOCLEX, FIONCLEX
#include <linux/termios.h>
#include <linux/sockios.h>
#include <linux/if.h>
#include "mattx.h"
#include "mattx_inotify.h"
#include <linux/fs_struct.h>    // 0094: get_fs_pwd
#include <linux/wait.h> 
#include <linux/poll.h>
#include <linux/eventpoll.h>
#include <linux/kdebug.h>
#include <linux/pagemap.h> // Required for unlock_page and put_page
#include <linux/task_work.h> // P2: arm the write-notify ops from process context
#include <linux/module.h>
#include <linux/if_packet.h>    // 0100: PACKET_FANOUT_DATA

// Helper for modern x86_64 syscall wrappers (__x64_sys_*)
// The first argument (regs->di) is a pointer to the real pt_regs!
#define SYSCALL_REGS(regs) ((struct pt_regs *)(regs)->di)

extern char config_migration_excludes[512];
extern char config_migration_includes[512];


static struct kretprobe openat_kprobe;



static void mattx_rpc_worker(struct work_struct *work) {
    struct mattx_rpc_work *rpc = container_of(work, struct mattx_rpc_work, work);
    int i;
    int remote_fd = -1;
    
    if (rpc->is_unlink) {
        struct mattx_sys_unlink_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.req_id = 0; // 0 means this is a Kprobe request, not a VFS request!
        strscpy_pad(req.path, rpc->filename, sizeof(req.path));

        mattx_dbg("[RPC] Worker started for PID %d. Sending UNLINK_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_UNLINK_REQ, &req, sizeof(req));
        }        
    } else if (rpc->is_socket) {
        struct mattx_sys_socket_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.domain = rpc->domain;
        req.type = rpc->type;
        req.protocol = rpc->protocol;

        mattx_dbg("[RPC] Worker started for PID %d. Sending SOCKET_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SOCKET_REQ, &req, sizeof(req));
        }


    // EPOLL_CTL WORKER ---
    } else if (rpc->is_epoll_ctl) {
        struct mattx_sys_epoll_ctl_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.epfd = rpc->remote_fd;
        req.op = rpc->epoll_op;
        req.fd = rpc->new_local_fd;

        if (rpc->epoll_op == EPOLL_CTL_ADD || rpc->epoll_op == EPOLL_CTL_MOD) {
            struct task_struct *s = NULL;
            rcu_read_lock();
            s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID);
            if (s) get_task_struct(s);
            rcu_read_unlock();

            if (s) {
                if (access_process_vm(s, (unsigned long)rpc->epoll_events_ptr, &req.event, sizeof(struct epoll_event), FOLL_FORCE) != sizeof(struct epoll_event)) {
                    mattx_dbg("[RPC] Warning: Failed to read epoll_event from Surrogate!\n");
                }
                put_task_struct(s);
            }
        }

        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_EPOLL_CTL_REQ, &req, sizeof(req));
        }

    // EPOLL_WAIT WORKER ---
    } else if (rpc->is_epoll_wait) {
        struct mattx_sys_epoll_wait_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.epfd = rpc->remote_fd;
        req.maxevents = rpc->epoll_maxevents;
        req.timeout = rpc->timeout_ms;

        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_EPOLL_WAIT_REQ, &req, sizeof(req));
        }

    } else if (rpc->is_connect) {
        struct mattx_sys_connect_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        req.addrlen = rpc->addrlen;
        memcpy(&req.addr, &rpc->addr, rpc->addrlen);

        mattx_dbg("[RPC] Worker started for PID %d. Sending CONNECT_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_CONNECT_REQ, &req, sizeof(req));
        }
    } else if (rpc->is_bind) {
        struct mattx_sys_bind_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        req.addrlen = rpc->addrlen;
        memcpy(&req.addr, &rpc->addr, rpc->addrlen);

        mattx_dbg("[RPC] Worker started for PID %d. Sending BIND_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_BIND_REQ, &req, sizeof(req));
        }
    } else if (rpc->is_listen) {
        struct mattx_sys_listen_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        req.backlog = rpc->backlog;

        mattx_dbg("[RPC] Worker started for PID %d. Sending LISTEN_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_LISTEN_REQ, &req, sizeof(req));
        }

    // SENDTO WORKER ---
    } else if (rpc->is_sendto) {
        size_t to_send = min_t(size_t, rpc->len, 4096);
        size_t payload_size = sizeof(struct mattx_sys_send_req) + to_send;
        void *payload_buf = kzalloc(payload_size, GFP_KERNEL);   // zeroed: req_id 0 = legacy request
        
        if (payload_buf) {
            struct mattx_sys_send_req *req = (struct mattx_sys_send_req *)payload_buf;
            req->orig_pid = rpc->orig_pid;
            req->fd = rpc->remote_fd;
            req->flags = rpc->flags;
            req->len = to_send;
            
            // FIX: Use access_process_vm to read Surrogate memory from the Kworker!
            struct task_struct *s = NULL;
            rcu_read_lock();
            s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID);
            if (s) get_task_struct(s);
            rcu_read_unlock();
            
            if (s) {
                if (access_process_vm(s, (unsigned long)rpc->buff, req->data, to_send, FOLL_FORCE) == to_send) {
                    mattx_dbg("[RPC] Worker sending SEND_REQ to Node %d...\n", rpc->home_node);
                    if (cluster_map[rpc->home_node]) {
                        mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SEND_REQ, payload_buf, payload_size);
                    }
                }
                put_task_struct(s);
            }
            kfree(payload_buf);
        }
    // RECVFROM WORKER ---
    } else if (rpc->is_recvfrom) {
        struct mattx_sys_recv_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        req.flags = rpc->flags;
        req.size = min_t(size_t, rpc->size, 4096);
        
        mattx_dbg("[RPC] Worker sending RECV_REQ to Node %d...\n", rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_RECV_REQ, &req, sizeof(req));
        }

    } else if (rpc->is_accept) {
        struct mattx_sys_accept_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        req.flags = rpc->flags;

        mattx_dbg("[RPC] Worker started for PID %d. Sending ACCEPT_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_ACCEPT_REQ, &req, sizeof(req));
        }


    // SENDMSG WORKER ---
    } else if (rpc->is_sendmsg) {
        struct user_msghdr msg; 
        struct task_struct *s = NULL; rcu_read_lock(); s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (s) get_task_struct(s); rcu_read_unlock();
        
        mattx_dbg("[MSG_DEBUG] Starting SENDMSG flattening for PID %d\n", rpc->local_pid);
        
        if (s) {
            if (access_process_vm(s, (unsigned long)rpc->msg_ptr, &msg, sizeof(msg), FOLL_FORCE) == sizeof(msg)) {
                mattx_dbg("[MSG_DEBUG] Successfully read user_msghdr. iovlen: %zu\n", (size_t)msg.msg_iovlen);
                
                struct iovec *iovs = kmalloc_array(msg.msg_iovlen, sizeof(struct iovec), GFP_KERNEL);
                if (iovs) {
                    if (access_process_vm(s, (unsigned long)msg.msg_iov, iovs, msg.msg_iovlen * sizeof(struct iovec), FOLL_FORCE) > 0) {
                        mattx_dbg("[MSG_DEBUG] Successfully read iovec array.\n");
                        
                        size_t total_len = 0;
                        for (int i = 0; i < msg.msg_iovlen; i++) total_len += iovs[i].iov_len;
                        size_t to_send = min_t(size_t, total_len, 4096);
                        mattx_dbg("[MSG_DEBUG] Total data length to send: %zu (capped at %zu)\n", total_len, to_send);
                        
                        size_t req_size = sizeof(struct mattx_sys_sendmsg_req) + to_send;
                        struct mattx_sys_sendmsg_req *req = kzalloc(req_size, GFP_KERNEL);
                        if (req) {
                            req->orig_pid = rpc->orig_pid; req->fd = rpc->remote_fd; req->flags = rpc->flags;
                            
                            if (msg.msg_name && msg.msg_namelen > 0) {
                                if (access_process_vm(s, (unsigned long)msg.msg_name, &req->addr, msg.msg_namelen, FOLL_FORCE) == msg.msg_namelen) {
                                    req->addrlen = msg.msg_namelen;
                                    mattx_dbg("[MSG_DEBUG] Successfully read msg_name (addrlen: %d)\n", req->addrlen);
                                } else {
                                    mattx_dbg("[MSG_DEBUG] ERROR: Failed to read msg_name!\n");
                                }
                            }
                            
                            size_t copied = 0;
                            for (int i = 0; i < msg.msg_iovlen && copied < to_send; i++) {
                                size_t chunk = min_t(size_t, iovs[i].iov_len, to_send - copied);
                                if (access_process_vm(s, (unsigned long)iovs[i].iov_base, req->data + copied, chunk, FOLL_FORCE) != chunk) {
                                    mattx_dbg("[MSG_DEBUG] ERROR: Failed to read iov_base at index %d!\n", i);
                                }
                                copied += chunk;
                            }
                            req->datalen = copied;
                            mattx_dbg("[MSG_DEBUG] Flattened %zu bytes of data. Sending RPC...\n", copied);
                            
                            if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SENDMSG_REQ, req, req_size);
                            kfree(req);
                        } else { mattx_dbg("[MSG_DEBUG] ERROR: Failed to allocate SENDMSG_REQ!\n"); }
                    } else { mattx_dbg("[MSG_DEBUG] ERROR: Failed to read iovec array from 0x%lx!\n", (unsigned long)msg.msg_iov); }
                    kfree(iovs);
                } else { mattx_dbg("[MSG_DEBUG] ERROR: Failed to allocate iovs array!\n"); }
            } else { mattx_dbg("[MSG_DEBUG] ERROR: Failed to read user_msghdr from 0x%lx!\n", (unsigned long)rpc->msg_ptr); }
            put_task_struct(s);
        } else { mattx_dbg("[MSG_DEBUG] ERROR: Surrogate task not found!\n"); }

    // RECVMSG WORKER ---
    } else if (rpc->is_recvmsg) {
        struct user_msghdr msg; 
        struct task_struct *s = NULL; rcu_read_lock(); s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (s) get_task_struct(s); rcu_read_unlock();
        
        mattx_dbg("[MSG_DEBUG] Starting RECVMSG flattening for PID %d\n", rpc->local_pid);

        if (s) {
            if (access_process_vm(s, (unsigned long)rpc->msg_ptr, &msg, sizeof(msg), FOLL_FORCE) == sizeof(msg)) {
                struct iovec *iovs = kmalloc_array(msg.msg_iovlen, sizeof(struct iovec), GFP_KERNEL);
                if (iovs) {
                    if (access_process_vm(s, (unsigned long)msg.msg_iov, iovs, msg.msg_iovlen * sizeof(struct iovec), FOLL_FORCE) > 0) {
                        size_t total_len = 0;
                        for (int i = 0; i < msg.msg_iovlen; i++) total_len += iovs[i].iov_len;
                        
                        mattx_dbg("[MSG_DEBUG] RECVMSG expects up to %zu bytes across %zu iovecs.\n", total_len, (size_t)msg.msg_iovlen);

                        struct mattx_sys_recvmsg_req req;
                        memset(&req, 0, sizeof(req));
                        req.orig_pid = rpc->orig_pid; req.fd = rpc->remote_fd; req.flags = rpc->flags;
                        req.addrlen = msg.msg_namelen;
                        req.datalen = min_t(size_t, total_len, 4096);
                        
                        mattx_dbg("[MSG_DEBUG] Sending RECVMSG_REQ to Node %d...\n", rpc->home_node);
                        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_RECVMSG_REQ, &req, sizeof(req));
                    } else { mattx_dbg("[MSG_DEBUG] ERROR: Failed to read RECVMSG iovec array!\n"); }
                    kfree(iovs);
                }
            } else { mattx_dbg("[MSG_DEBUG] ERROR: Failed to read RECVMSG user_msghdr!\n"); }
            put_task_struct(s);
        }


    } else if (rpc->is_pipe2) {
        struct mattx_sys_pipe2_req req = { .orig_pid = rpc->orig_pid, .flags = rpc->pipe2_flags, .req_id = 0 };   // 0066: req_id 0 = legacy
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_PIPE2_REQ, &req, sizeof(req));

    // --- DSM WORKERS ---



    // OPEN WORKER (DEFAULT FALLBACK)
    } else {
        size_t plen = strnlen(rpc->filename, sizeof(rpc->filename) - 1) + 1;     // incl. the NUL (255 bytes at most here)
        struct mattx_sys_open_req *req = kzalloc(sizeof(*req) + plen, GFP_KERNEL);

        if (!req) {
            printk(KERN_ERR "MattX:[RPC] OPEN_REQ (legacy) of PID %u: out of memory\n", rpc->orig_pid);
        } else {
            req->orig_pid = rpc->orig_pid;
            req->dirfd = AT_FDCWD;
            req->pathlen = plen;
            memcpy(req->filename, rpc->filename, plen - 1);
            req->flags = rpc->flags;
            req->mode = rpc->mode;

            mattx_dbg("[RPC] Worker started for PID %d. Sending OPEN_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
            if (cluster_map[rpc->home_node]) {
                mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_OPEN_REQ, req, sizeof(*req) + plen);
            }
            kfree(req);
        }
    }


    // The Ghost Exorcist
    bool done = false;
    bool is_alive = true; // Track if our Surrogate still exists!
    bool aborted = false; // Track if we were interrupted by a Migration!

    while (!done && is_alive) {
        msleep(100);
        
        bool found = false;
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                found = true;
                done = guest_registry[i].rpc_done;
                if (done) remote_fd = guest_registry[i].rpc_remote_fd;
                
                // --- THE TIME MACHINE FIX ---
                // If a Return Migration was triggered, we MUST abort the RPC!
                if (guest_registry[i].is_migrating) {
                    aborted = true;
                    done = true;
                    guest_registry[i].rpc_done = true; // Clear the pending flag!
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
        
        // If we looped through the whole registry and didn't find our PID,
        // it means the Assassin killed it during a migration!
        if (!found) {
            is_alive = false;
        }
    }

    // If the Surrogate was assassinated, we just quietly exit and free our memory!
    if (!is_alive) {
        mattx_dbg("[RPC] Surrogate %d disappeared! Kworker aborting cleanly.\n", rpc->local_pid);
        kfree(rpc);
        return; 
    }

    struct task_struct *surrogate = NULL;
    rcu_read_lock();
    surrogate = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID);
    if (surrogate) get_task_struct(surrogate);
    rcu_read_unlock();

    if (surrogate) {
        // --- THE QUANTUM RACE CONDITION FIX (V2: With Dead-Task Protection) ---
        int wait_loops = 0;
        bool is_stopped = false;
        
        while (1) {
            if (task_is_stopped_or_traced(surrogate)) {
                is_stopped = true;
                break;
            }
            // If the task is exiting, or its stack was already freed, ABORT!
            if ((surrogate->flags & PF_EXITING) || !surrogate->stack) {
                mattx_dbg("[RPC] Surrogate %d is exiting or dead. Aborting illusion.\n", rpc->local_pid);
                break;
            }
            msleep(1); // Sleep 1 millisecond
            wait_loops++;
            if (wait_loops > 2000) {
                mattx_dbg("[RPC] WARNING: Surrogate %d took too long to stop!\n", rpc->local_pid);
                break; // 2 second timeout
            }
        }
        
        // ONLY apply the illusion if the task is safely stopped and has a stack!
        if (is_stopped && surrogate->stack) {
            
            // If we aborted due to migration, inject -EINTR and skip the rest!
            if (aborted) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                if (regs) regs->ax = -EINTR; // Interrupted System Call
                mattx_dbg("[RPC] Migration initiated! Aborted RPC for Surrogate %d\n", rpc->local_pid);

            // NOW it is safe to apply the Illusion!
            // --- Group ALL FD-Operating Syscalls together! ---
            } else if (rpc->is_unlink || rpc->is_connect || rpc->is_bind || rpc->is_listen || rpc->is_sendto) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -1;
                bool success = false;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        // We reused rpc_fsync_res to store the generic integer reply from VM1
                        error = guest_registry[i].rpc_fsync_res; 
                        success = true;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (success) {
                    // Shove the return code (e.g., 0) directly into RAX! No Fake FDs allocated!
                    regs->ax = error;
                    mattx_dbg("[RPC] Illusion Complete! Networking syscall returned %d to Surrogate %d\n", error, rpc->local_pid);
                } else {
                    regs->ax = -EBADF;
                }

            // RECVFROM AWAKENING ---
            } else if (rpc->is_recvfrom) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                ssize_t ret_bytes = -1;
                void *read_buf = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        ret_bytes = guest_registry[i].rpc_read_bytes;
                        read_buf = guest_registry[i].rpc_read_buf;
                        guest_registry[i].rpc_read_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (ret_bytes > 0 && read_buf) {
                    // FIX: Use access_process_vm!
                    if (access_process_vm(surrogate, (unsigned long)rpc->buff, read_buf, ret_bytes, FOLL_WRITE | FOLL_FORCE) != ret_bytes) {
                        ret_bytes = -EFAULT;
                    }
                }
                
                if (read_buf) kfree(read_buf);
                
                if (regs) {
                    regs->ax = ret_bytes;
                    mattx_dbg("[RPC] Illusion Complete! recvfrom returned %zd\n", ret_bytes);
                }

            // ACCEPT AWAKENING
            } else if (rpc->is_accept) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int local_fd = -1;
                
                // If remote_fd is >= 0, VM1 successfully accepted a connection!
                if (remote_fd >= 0) {
                    struct mattx_fake_fd_info *fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
                    if (fd_info) {
                        fd_info->home_node = rpc->home_node;
                        fd_info->orig_pid = rpc->orig_pid;
                        fd_info->remote_fd = remote_fd;
                        
                        struct file *fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, O_RDWR);
                        mattx_proxy_allow_positional(fake_file);
                        
                        if (!IS_ERR(fake_file) && surrogate->files) {
                            spin_lock(&surrogate->files->file_lock);
                            struct fdtable *fdt = files_fdtable(surrogate->files);
                            for (int j = 3; j < fdt->max_fds; j++) {
                                if (!rcu_dereference_raw(fdt->fd[j])) {
                                    rcu_assign_pointer(fdt->fd[j], fake_file);
                                    __set_bit(j, fdt->open_fds);
                                    if (rpc->flags & O_CLOEXEC) __set_bit(j, fdt->close_on_exec);   // 0055: legacy accept4(SOCK_CLOEXEC)
                                    else __clear_bit(j, fdt->close_on_exec);
                                    local_fd = j;
                                    break;
                                }
                            }
                            spin_unlock(&surrogate->files->file_lock);
                            
                            if (local_fd >= 0) {
                                regs->ax = local_fd; // Return the new Local FD!

                                // Copy the client's IP address back to user-space if requested
                                if (rpc->buff && rpc->size) {
                                    int __user *ulen = (int __user *)rpc->size;
                                    int len, g_idx;
                                    void *addr_buf = NULL;
                                    int addr_len = 0;

                                    spin_lock(&guest_lock);
                                    for (g_idx = 0; g_idx < guest_count; g_idx++) {
                                        if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[g_idx].local_pid)) {
                                            addr_len = guest_registry[g_idx].rpc_fsync_res;
                                            addr_buf = guest_registry[g_idx].rpc_read_buf;
                                            guest_registry[g_idx].rpc_read_buf = NULL; 
                                            break;
                                        }
                                    }
                                    spin_unlock(&guest_lock);

                                    // Ensure addr_len is > 0 before copying!
                                    if (addr_buf && addr_len > 0 && get_user(len, ulen) == 0) {
                                        len = min_t(int, len, addr_len);
                                        if (copy_to_user(rpc->buff, addr_buf, len)) {
                                            printk(KERN_WARNING "MattX:[RPC] Failed to copy sockaddr to user!\n");
                                        } else {
                                            put_user(len, ulen); 
                                        }
                                    }
                                    if (addr_buf) kfree(addr_buf);
                                }

                                mattx_dbg("[RPC] Illusion Complete! Mapped New Remote FD %d to Local FD %d\n", remote_fd, local_fd);
                            } else {
                                fput(fake_file);
                                regs->ax = -EMFILE;
                            }
                        } else {
                            kfree(fd_info);
                            regs->ax = -ENFILE;
                        }
                    }
                } else {
                    // VM1 returned an error (e.g., -EAGAIN for non-blocking sockets)
                    regs->ax = remote_fd; 
                }            




            // --- EPOLL_CTL AWAKENING ---
            } else if (rpc->is_epoll_ctl) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR; // Default to clean interruption!

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            error = guest_registry[i].rpc_fsync_res; 
                        }
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                // Inject the result back into the Surrogate's Brain!
                if (regs) regs->ax = error;

            // --- EPOLL_WAIT AWAKENING ---
            } else if (rpc->is_epoll_wait) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int retval = -EINTR; // Default to clean interruption!
                void *read_buf = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            retval = guest_registry[i].rpc_fsync_res; 
                            read_buf = guest_registry[i].rpc_read_buf; 
                        }
                        guest_registry[i].rpc_read_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (retval > 0 && read_buf) {
                    size_t copy_size = retval * sizeof(struct epoll_event);
                    // Safely inject the events into user-space memory!
                    if (access_process_vm(surrogate, (unsigned long)rpc->epoll_events_ptr, read_buf, copy_size, FOLL_WRITE | FOLL_FORCE) != copy_size) {
                        retval = -EFAULT;
                    }
                }
                
                if (read_buf) kfree(read_buf);
                
                // Inject the result back into the Surrogate's Brain!
                if (regs) regs->ax = retval;

            // --- SENDMSG AWAKENING ---
            } else if (rpc->is_sendmsg) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) error = guest_registry[i].rpc_fsync_res; 
                        break;
                    }
                }
                spin_unlock(&guest_lock);
                if (regs) regs->ax = error;

            // --- RECVMSG AWAKENING ---
            } else if (rpc->is_recvmsg) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int retval = -EINTR;
                void *read_buf = NULL;
                struct sockaddr_storage addr;
                int addrlen = 0;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            retval = guest_registry[i].rpc_fsync_res; 
                            read_buf = guest_registry[i].rpc_read_buf; 
                            if (read_buf && retval > 0) {
                                // Extract the sockaddr from the end of the buffer!
                                memcpy(&addr, (char *)read_buf + retval, sizeof(struct sockaddr_storage));
                                memcpy(&addrlen, (char *)read_buf + retval + sizeof(struct sockaddr_storage), sizeof(int));
                            }
                        }
                        guest_registry[i].rpc_read_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (retval > 0 && read_buf) {
                    // --- FIXED: Use user_msghdr to match the user-space layout! ---
                    struct user_msghdr msg; 
                    if (access_process_vm(surrogate, (unsigned long)rpc->msg_ptr, &msg, sizeof(msg), FOLL_FORCE) == sizeof(msg)) {
                        
                        // Un-flatten the data back into the iovecs!
                        struct iovec *iovs = kmalloc_array(msg.msg_iovlen, sizeof(struct iovec), GFP_KERNEL);
                        if (iovs && access_process_vm(surrogate, (unsigned long)msg.msg_iov, iovs, msg.msg_iovlen * sizeof(struct iovec), FOLL_FORCE) > 0) {
                            size_t copied = 0;
                            for (int j = 0; j < msg.msg_iovlen && copied < retval; j++) {
                                size_t chunk = min_t(size_t, iovs[j].iov_len, retval - copied);
                                access_process_vm(surrogate, (unsigned long)iovs[j].iov_base, (char *)read_buf + copied, chunk, FOLL_WRITE | FOLL_FORCE);
                                copied += chunk;
                            }
                        }
                        if (iovs) kfree(iovs);

                        // Inject the sockaddr back!
                        if (msg.msg_name && addrlen > 0) {
                            access_process_vm(surrogate, (unsigned long)msg.msg_name, &addr, addrlen, FOLL_WRITE | FOLL_FORCE);
                            msg.msg_namelen = addrlen;
                            access_process_vm(surrogate, (unsigned long)rpc->msg_ptr, &msg, sizeof(msg), FOLL_WRITE | FOLL_FORCE);
                        }
                    }
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = retval;
                

            // --- META AWAKENING ---
            // --- PIPE2 AWAKENING (THE TWIN INJECTOR) ---
            } else if (rpc->is_pipe2) {
                struct pt_regs *regs = task_pt_regs(surrogate); int error = -EINTR; void *read_buf = NULL;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { error = guest_registry[i].rpc_fsync_res; read_buf = guest_registry[i].rpc_read_buf; }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);

                if (error == 0 && read_buf) {
                    int *remote_fds = (int *)read_buf;
                    int local_fds[2] = {-1, -1};
                    
                    // Inject BOTH FDs into the Surrogate's table!
                    if (surrogate->files) {
                        spin_lock(&surrogate->files->file_lock);
                        struct fdtable *fdt = files_fdtable(surrogate->files);
                        int injected = 0;
                        for (int j = 3; j < fdt->max_fds && injected < 2; j++) {
                            if (!rcu_dereference_raw(fdt->fd[j])) {
                                struct mattx_fake_fd_info *fd_info = kmalloc(sizeof(*fd_info), GFP_ATOMIC);
                                if (fd_info) {
                                    fd_info->home_node = rpc->home_node; fd_info->orig_pid = rpc->orig_pid; fd_info->remote_fd = remote_fds[injected];
                                    struct file *fake_file = anon_inode_getfile("mattx_pipe_proxy", &mattx_fops, fd_info, O_RDWR);
                                    if (!IS_ERR(fake_file)) {
                                        rcu_assign_pointer(fdt->fd[j], fake_file);
                                        __set_bit(j, fdt->open_fds);
                                        if (rpc->pipe2_flags & O_CLOEXEC) __set_bit(j, fdt->close_on_exec);
                                        else __clear_bit(j, fdt->close_on_exec);
                                        local_fds[injected] = j;
                                        injected++;
                                    } else { kfree(fd_info); }
                                }
                            }
                        }
                        spin_unlock(&surrogate->files->file_lock);
                        
                        if (injected == 2) {
                            // Write the two local FDs into the user's pipefd[2] array!
                            if (access_process_vm(surrogate, (unsigned long)rpc->pipe2_pipefd, local_fds, sizeof(local_fds), FOLL_WRITE | FOLL_FORCE) == sizeof(local_fds)) {
                                error = 0;
                                mattx_dbg("[RPC] Twin Injector Complete! Mapped Remote FDs [%d, %d] to Local FDs [%d, %d]\n", remote_fds[0], remote_fds[1], local_fds[0], local_fds[1]);
                            } else { error = -EFAULT; }
                        } else { error = -EMFILE; }
                    } else { error = -EBADF; }
                }
                if (read_buf) {
                    kfree(read_buf);
                }
                if (regs) {
                    regs->ax = error;
                }

            // --- DSM AWAKENING ---
            // --- FD-Creating Syscalls (open, socket) fall through here! ---
            } else if (remote_fd >= 0) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int local_fd = regs ? regs->ax : -1; 

                mattx_dbg("[DEBUG] Remote FD from VM1: %d. Local regs->ax: %d\n", remote_fd, local_fd);

                if (local_fd < 0) {
                    mattx_dbg("[DEBUG] Local syscall failed (expected)! Searching for a free FD slot...\n");
                    
                    if (surrogate->files) {
                        spin_lock(&surrogate->files->file_lock);
                        struct fdtable *fdt = files_fdtable(surrogate->files);
                        int fd;
                        for (fd = 3; fd < fdt->max_fds; fd++) {
                            if (!rcu_dereference_raw(fdt->fd[fd])) {
                                local_fd = fd;
                                __set_bit(fd, fdt->open_fds);
                                // 0055: the sabotaged local syscall left no slot behind; carry O_CLOEXEC / SOCK_CLOEXEC over
                                if (rpc->is_socket ? (rpc->type & SOCK_CLOEXEC) : (rpc->flags & O_CLOEXEC))
                                    __set_bit(fd, fdt->close_on_exec);
                                else
                                    __clear_bit(fd, fdt->close_on_exec);
                                break;
                            }
                        }
                        spin_unlock(&surrogate->files->file_lock);
                    }
                }

                if (local_fd >= 0) {
                    struct mattx_fake_fd_info *fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
                    if (fd_info) {
                        fd_info->home_node = rpc->home_node;
                        fd_info->orig_pid = rpc->orig_pid;
                        fd_info->remote_fd = remote_fd;
                        
                        // Use the original flags (filtered to file access modes) to create the fake file
                        struct file *fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, rpc->flags & O_ACCMODE);
                        mattx_proxy_allow_positional(fake_file);
                        struct file *old_file = NULL;

                        if (!IS_ERR(fake_file) && surrogate->files) {
                            // Inject our custom inode_operations so we can catch fstat/getattr!
                            mattx_ghost_install_iops(fake_file);

                            spin_lock(&surrogate->files->file_lock);
                            struct fdtable *fdt = files_fdtable(surrogate->files);
                            
                            if (local_fd < fdt->max_fds) {
                                old_file = rcu_dereference_raw(fdt->fd[local_fd]);
                                rcu_assign_pointer(fdt->fd[local_fd], fake_file);
                            }
                            spin_unlock(&surrogate->files->file_lock);
                            
                            if (old_file) fput(old_file); 
                            
                            // --- RESTORED: Hijack the return value! ---
                            regs->ax = local_fd; 
                            
                            mattx_dbg("[RPC] Illusion Complete! Mapped Remote FD %d to Local FD %d\n", remote_fd, local_fd);
                        } else {
                            if (!IS_ERR(fake_file)) fput(fake_file);
                            kfree(fd_info);
                        }
                    }
                }
            }

            // The Migration Lock Check ---
            bool safe_to_wake = true;
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                    if (guest_registry[i].is_migrating) {
                        safe_to_wake = false;
                    }
                    break;
                }
            }
            spin_unlock(&guest_lock);

            if (safe_to_wake) {
                mattx_dbg("[RPC] Worker finished for PID %d. Waking Surrogate...\n", rpc->local_pid);
                mattx_wake(surrogate);
            } else {
                mattx_dbg("[RPC] Worker finished, but Surrogate %d is migrating! Leaving it frozen.\n", rpc->local_pid);
            }
        }
        put_task_struct(surrogate);
    }

    kfree(rpc);
}

// --- UNIVERSAL GHOST FD DETECTOR ---
// Only a Ghost file stands for something at home. Every other fd (a socketpair(), a pipe(), a closed number, the
// native epoll instance a migration brought along) belongs to this kernel: 0083.
static bool is_wormhole_fd(int fd, int *remote_fd_out) {
    bool wormhole = false;
    if (fd >= 0) {
        struct file *f = fget(fd);
        if (f) {
            if (f->f_op == &mattx_fops) {
                struct mattx_fake_fd_info *fd_info = f->private_data;
                if (fd_info && remote_fd_out) *remote_fd_out = fd_info->remote_fd;
                wormhole = true;
            }
            fput(f);
        }
    }
    return wormhole;
}


struct kretprobe_data {
    const char __user *filename_ptr;
    int flags;
    int mode;
    int dfd;
    bool is_hpc_fastpath; // <-- NEW
};

static int entry_handler_openat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct kretprobe_data *data = (struct kretprobe_data *)ri->data;

    data->filename_ptr = NULL;
    data->is_hpc_fastpath = false;
    if (!is_guest_process(current->tgid)) return 0;    // 0157: by process, any of its threads
    if (config_mattxfs_enabled) return 0; 
    // 0157: Local Breakout: the return handler leaves such a call alone, so the path must not be sabotaged here
    if (!config_migrate_file_io) return 0;

    data->filename_ptr = (const char __user *)regs->si;
    data->dfd = (int)regs->di;
    
    struct open_how *how = (struct open_how *)regs->dx;
    if (how) {
        data->flags = how->flags;
        data->mode = how->mode;
        if (how->resolve)   // RESOLVE_BENEATH, IN_ROOT, NO_SYMLINKS ... are not carried to the home node
            mattx_dbg("[HOOK] openat2: resolve flags 0x%llx are not carried to the home node (ignored)\n", (unsigned long long)how->resolve);
    } else {
        data->flags = O_RDONLY;
        data->mode = 0;
    }

    // --- THE HPC FAST-PATH EVALUATION ---
    data->is_hpc_fastpath = false;
    if (config_hpc_local_libs && data->filename_ptr) {
        char tmp_path[256] = {0};
        if (strncpy_from_user(tmp_path, data->filename_ptr, sizeof(tmp_path) - 1) > 0) {
            if (is_hpc_local_lib(tmp_path)) {
                data->is_hpc_fastpath = true;
                mattx_dbg("[HOOK] HPC Fast-Path: Allowing native openat('%s')\n", tmp_path);
            }
        }
    }

    // Only sabotage if it's NOT a local library!
    if (!data->is_hpc_fastpath) {
        regs->si = 0; // Sabotage the syscall!
    }

    return 0;
}

/*
 * open()/openat() (kprobe fallback, issue #67, P2): the sabotaged call ends in a task_work that runs when the
 * syscall returns to user mode, in the thread's own process context. Same pattern as read() and accept():
 * only this thread sleeps (on its own ticket), the other threads of the process keep running, the reply is
 * matched by req_id. The errno of a failed open (ENOENT, EACCES, ...) now reaches the application: it used to
 * see what the sabotage left behind. The new FD is allocated natively (get_unused_fd_flags + fd_install: fd
 * table expansion, RLIMIT_NOFILE and O_CLOEXEC are handled by the kernel).
 */
struct mattx_open_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *filename;    // read by the task_work: it runs in the thread's own process context
    int flags;
    int mode;
    int dfd;
};

// Tells the home node to close an FD it opened for us but that we cannot hand to the application
static void mattx_open_tw_close_remote(struct mattx_open_tw *tw, int remote_fd)
{
    struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
    struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
}

static void mattx_open_tw_fn(struct callback_head *cb) {
    struct mattx_open_tw *tw = container_of(cb, struct mattx_open_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_open_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->filename, tw->filename, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: open() path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL
    req->dirfd = AT_FDCWD;
    if (req->filename[0] != '/' && tw->dfd != AT_FDCWD) {
        // openat(dirfd, relative): the home node needs the Deputy's FD behind our Ghost directory FD
        struct mattx_fake_fd_info *dir_info = NULL;
        struct file *dirf = tw->dfd >= 0 ? fget(tw->dfd) : NULL;

        if (!dirf) {
            ret = -EBADF;
            goto out;
        }
        if (dirf->f_op == &mattx_fops)
            dir_info = dirf->private_data;
        if (!dir_info) {
            // A native FD of the Surrogate cannot be named at the home node
            mattx_dbg("[RPC] Thread %d: openat(dirfd=%d, '%s'): the directory is not a Ghost FD: -EOPNOTSUPP\n", current->pid, tw->dfd, req->filename);
            fput(dirf);
            ret = -EOPNOTSUPP;
            goto out;
        }
        if (dir_info->home_node != tw->home_node || dir_info->orig_pid != tw->orig_pid) {
            fput(dirf);
            ret = -EBADF;
            goto out;
        }
        req->dirfd = dir_info->remote_fd;
        mattx_dbg("[RPC] Thread %d: openat(dirfd=%d -> Deputy FD %d, '%s')\n", current->pid, tw->dfd, req->dirfd, req->filename);
        fput(dirf);
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->flags = tw->flags;
    req->mode = tw->mode;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: open('%s') as req %u, sleeping on its own ticket...\n", current->pid, req->filename, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_OPEN_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: OPEN_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back
    // the file if the home node had already opened it; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;

        if (ret >= 0) {
            // The home node opened the file and injected it as FD 'remote_fd': build the proxy FD
            int remote_fd = ret;
            struct mattx_fake_fd_info *fd_info;
            struct file *fake_file;
            int local_fd;

            fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
            if (!fd_info) {
                mattx_open_tw_close_remote(tw, remote_fd);
                ret = -ENOMEM;
                goto done;
            }
            fd_info->home_node = tw->home_node;
            fd_info->orig_pid = tw->orig_pid;
            fd_info->remote_fd = remote_fd;

            // Use the original flags (filtered to file access modes) to create the fake file
            fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, tw->flags & O_ACCMODE);
            mattx_proxy_allow_positional(fake_file);
            if (IS_ERR(fake_file)) {
                kfree(fd_info);
                mattx_open_tw_close_remote(tw, remote_fd);
                ret = -ENFILE;
                goto done;
            }
            // Inject our custom inode_operations so we can catch fstat/getattr!
            mattx_ghost_install_iops(fake_file);

            local_fd = get_unused_fd_flags((tw->flags & O_CLOEXEC) ? O_CLOEXEC : 0);
            if (local_fd < 0) {
                fput(fake_file);                // its release closes the remote FD at the home node
                ret = local_fd;
                goto done;
            }

            fd_install(local_fd, fake_file);
            ret = local_fd;
            mattx_dbg("[RPC] Illusion Complete! Mapped Remote FD %d to Local FD %d (thread %d)\n", remote_fd, local_fd, current->pid);
        }
    }

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // 0037b: a cancelled open restarts (an open that finished is handed back)
    kfree(req);
    kfree(tw);
}

static int ret_handler_openat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct kretprobe_data *data = (struct kretprobe_data *)ri->data;
    char filename[256] = {0};
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(current->tgid)) return 0;    // 0157
    if (config_mattxfs_enabled) return 0;

    // --- THE HPC FAST-PATH BYPASS ---
    if (data->is_hpc_fastpath) return 0; // Let the native result flow back to the app!

    if (real_task_work_add) {
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                home_node = guest_registry[i].home_node;
                orig_pid = guest_registry[i].orig_pid;
                break;                          // the per-guest slot is not touched: this open has its own ticket
            }
        }
        spin_unlock(&guest_lock);

        if (home_node != -1 && data->filename_ptr) {
            struct mattx_open_tw *tw;

            // --- THE ATOMIC SHIELD ---
            // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
            if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
                mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
                return 0;
            }
            if (!config_migrate_file_io) return 0;      // Local Breakout, as below

            tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_open_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->filename = data->filename_ptr;
                tw->flags = data->flags;
                tw->mode = data->mode;
                tw->dfd = data->dfd;

                mattx_dbg("[HOOK] Intercepted open(). Thread %d waits on its own ticket...\n", my_pid);
                // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
        }
        return 0;
    }

    // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the rpc worker
    // polls the per-guest slot). The home node answers with req_id 0 then.

    if (strncpy_from_user(filename, data->filename_ptr, sizeof(filename) - 1) > 0) {
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                home_node = guest_registry[i].home_node;
                orig_pid = guest_registry[i].orig_pid;
                guest_registry[i].rpc_done = false; 
                break;
            }
        }
        spin_unlock(&guest_lock);

        if (home_node != -1) {
            if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

            if (!config_migrate_file_io) {
                // Local Breakout! 🏎️
                // User disabled File I/O Wormhole routing. Let the Surrogate execute
                // openat locally on the remote node's native filesystem!
                return 0;
            }

            // --- THE ATOMIC SHIELD ---
            // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
            // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
            if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
                mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
                return 0;
            }

            struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
            if (rpc) {
                INIT_WORK(&rpc->work, mattx_rpc_worker);
                rpc->local_pid = my_pid;
                rpc->orig_pid = orig_pid;
                rpc->home_node = home_node;
                rpc->flags = data->flags;
                rpc->mode = data->mode;
                strscpy_pad(rpc->filename, filename, sizeof(rpc->filename));

                mattx_dbg("[HOOK] Intercepted open('%s'). Freezing Surrogate %d...\n", filename, my_pid);
                send_sig(SIGSTOP, current, 0);
                schedule_work(&rpc->work);
            }
        }
    }
    return 0;
}


// Removed statx hooks

// --- DUP HOOK ---
/*
 * 0087: dup(), dup2(), dup3() and fcntl(F_DUPFD*) of a Ghost FD are NOT hooked. The proxy is an ordinary file: this
 * kernel duplicates it, the home node hears CLOSE when the last number is closed, and the recall puts every number
 * in place (0062). Nothing at home is touched while the process is away.
 */
// --- UNLINK HOOKS: unlink / unlinkat / rmdir (kprobe fallback, issue #67, P3, Track K) ---
/*
 * The three system calls are ONE operation in the kernel: unlink(p) is unlinkat(AT_FDCWD, p, 0) and rmdir(p) is
 * unlinkat(AT_FDCWD, p, AT_REMOVEDIR). The three entry handlers save what the application passed and sabotage the
 * inner path; the shared return handler queues a task_work (the open() pattern: only this thread sleeps, on its own
 * ticket, and the result goes into the saved registers) that sends ONE request, SYS_UNLINKAT, to the home node, where
 * the real unlinkat() runs as the Deputy. The old way (freeze the group, per-guest slot) stays only as the fallback of
 * unlinkat when the task_work resolver is missing; unlink and rmdir are then left native.
 */
struct unlink_kretprobe_data {
    const char __user *pathname;
    int dfd;
    int flags;
    bool armed;                     // the entry handler took the call (the inner path was sabotaged)
    bool legacy_unlinkat;           // the call was unlinkat()
    unsigned long di;               // 0147: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe unlinkat_kprobe;
static struct kretprobe unlink_kprobe;
static struct kretprobe rmdir_kprobe;

// Common start: is this one ours? (a Surrogate, kprobe mode, file I/O routed to the home node)
static bool mattx_unlink_entry_wanted(struct unlink_kretprobe_data *data)
{
    data->armed = false;
    data->legacy_unlinkat = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    return true;
}

static int entry_handler_unlinkat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct unlink_kretprobe_data *data = (struct unlink_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_unlink_entry_wanted(data)) return 0;

    data->dfd = (int)sys_regs->di;
    data->pathname = (const char __user *)sys_regs->si;
    data->flags = (int)sys_regs->dx;
    data->legacy_unlinkat = true;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner pathname!

    return 0;
}

static int entry_handler_unlink(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct unlink_kretprobe_data *data = (struct unlink_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_unlink_entry_wanted(data)) return 0;
    if (!real_task_work_add) return 0;              // no legacy way for this one: native

    data->dfd = AT_FDCWD;
    data->pathname = (const char __user *)sys_regs->di;
    data->flags = 0;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0;

    return 0;
}

static int entry_handler_rmdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct unlink_kretprobe_data *data = (struct unlink_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_unlink_entry_wanted(data)) return 0;
    if (!real_task_work_add) return 0;

    data->dfd = AT_FDCWD;
    data->pathname = (const char __user *)sys_regs->di;
    data->flags = AT_REMOVEDIR;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0;

    return 0;
}

/*
 * The directory FD of a relative name (unlinkat, mkdirat, ... of a Surrogate, kprobe mode): the home node needs the Deputy's
 * FD behind our Ghost directory FD (same rules as openat, 0015b). A native FD of the Surrogate cannot be named at the home
 * node (-EOPNOTSUPP), a Ghost of another node / process is -EBADF. 0 and *remote_fd set on success.
 */
static int mattx_ghost_dirfd_remote(int dfd, int home_node, u32 orig_pid, const char *name, const char *what, int *remote_fd)
{
    struct mattx_fake_fd_info *dir_info = NULL;
    struct file *dirf = dfd >= 0 ? fget(dfd) : NULL;

    if (!dirf)
        return -EBADF;
    if (dirf->f_op == &mattx_fops)
        dir_info = dirf->private_data;
    if (!dir_info) {
        mattx_dbg("[RPC] Thread %d: %s(dirfd=%d, '%s'): the directory is not a Ghost FD: -EOPNOTSUPP\n", current->pid, what, dfd, name);
        fput(dirf);
        return -EOPNOTSUPP;
    }
    if (dir_info->home_node != home_node || dir_info->orig_pid != orig_pid) {
        fput(dirf);
        return -EBADF;
    }
    *remote_fd = dir_info->remote_fd;
    mattx_dbg("[RPC] Thread %d: %s(dirfd=%d -> Deputy FD %d, '%s')\n", current->pid, what, dfd, *remote_fd, name);
    fput(dirf);
    return 0;
}

struct mattx_unlinkat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context
    int dfd;
    int flags;
};

static void mattx_unlinkat_tw_fn(struct callback_head *cb) {
    struct mattx_unlinkat_tw *tw = container_of(cb, struct mattx_unlinkat_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_unlinkat_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: unlink path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL
    req->dirfd = AT_FDCWD;
    if (req->path[0] != '/' && tw->dfd != AT_FDCWD) {
        // unlinkat(dirfd, relative): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->dfd, tw->home_node, tw->orig_pid, req->path, "unlinkat", &req->dirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->flags = tw->flags;

    mattx_dbg("[RPC] Thread %d: unlinkat(dirfd %d, '%s', flags 0x%x) as req %u, sleeping on its own ticket...\n", current->pid,
              req->dirfd, req->path, req->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_UNLINKAT_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: UNLINKAT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: unlinkat('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int mattx_unlinkat_legacy_ret(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct unlink_kretprobe_data *data = (struct unlink_kretprobe_data *)ri->data;
    char filename[256] = {0};
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(current->tgid)) return 0;    // 0156
    if (config_mattxfs_enabled) return 0; // Bypass!

    if (strncpy_from_user(filename, data->pathname, sizeof(filename) - 1) > 0) {
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                home_node = guest_registry[i].home_node;
                orig_pid = guest_registry[i].orig_pid;
                guest_registry[i].rpc_done = false; 
                break;
            }
        }
        spin_unlock(&guest_lock);

        if (home_node != -1) {
            // --- THE ATOMIC SHIELD ---
            // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
            // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
            if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
                mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
                return 0;
            }

            struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
            if (rpc) {
                INIT_WORK(&rpc->work, mattx_rpc_worker);
                rpc->local_pid = my_pid;
                rpc->orig_pid = orig_pid;
                rpc->home_node = home_node;
                rpc->is_unlink = true;
                strscpy_pad(rpc->filename, filename, sizeof(rpc->filename));

                mattx_dbg("[HOOK] Intercepted unlinkat('%s'). Freezing Surrogate %d...\n", filename, my_pid);
                send_sig(SIGSTOP, current, 0);
                schedule_work(&rpc->work);
            }
        }
    }
    return 0;
}

static int ret_handler_unlink(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct unlink_kretprobe_data *data = (struct unlink_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0147: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    if (real_task_work_add) {
        struct mattx_unlinkat_tw *tw;

        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                home_node = guest_registry[i].home_node;
                orig_pid = guest_registry[i].orig_pid;
                break;                          // the per-guest slot is not touched: this call has its own ticket
            }
        }
        spin_unlock(&guest_lock);

        if (home_node == -1 || !data->pathname) return 0;

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw) {
            regs->ax = -ENOMEM;
            return 0;
        }
        init_task_work(&tw->cb, mattx_unlinkat_tw_fn);
        tw->orig_pid = orig_pid;
        tw->home_node = home_node;
        tw->path = data->pathname;
        tw->dfd = data->dfd;
        tw->flags = data->flags;

        mattx_dbg("[HOOK] Intercepted unlink / unlinkat / rmdir (flags 0x%x). Thread %d waits on its own ticket...\n", data->flags, current->pid);
        // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
        regs->ax = -EINTR;

        if (real_task_work_add(current, &tw->cb, TWA_RESUME))
            kfree(tw);
        return 0;
    }

    // No task_work resolver: unlinkat() keeps the old way (freeze the group, the rpc worker polls the per-guest slot)
    if (data->legacy_unlinkat)
        return mattx_unlinkat_legacy_ret(ri, regs);
    return 0;
}

// --- MKDIR HOOKS: mkdir / mkdirat (kprobe fallback, issue #67, P3, Track K) ---
/*
 * mkdir(p, m) is mkdirat(AT_FDCWD, p, m) in the kernel. Same recipe as unlink (0023b): the entry handlers save what the
 * application passed and sabotage the inner path, the shared return handler queues a task_work (own ticket, only this thread
 * sleeps) that sends ONE request, SYS_MKDIRAT; the real mkdirat() runs as the Deputy at the home node (its umask, cwd,
 * credentials). Both calls were not hooked before (they ran on the Surrogate's hollow filesystem). Without the task_work
 * resolver they stay native.
 */
struct mkdir_kretprobe_data {
    const char __user *pathname;
    int dfd;
    umode_t mode;
    bool armed;                     // the entry handler took the call (the inner path was sabotaged)
    unsigned long di;               // 0147: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe mkdirat_kprobe;
static struct kretprobe mkdir_kprobe;

static bool mattx_mkdir_entry_wanted(struct mkdir_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_mkdirat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct mkdir_kretprobe_data *data = (struct mkdir_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_mkdir_entry_wanted(data)) return 0;

    data->dfd = (int)sys_regs->di;
    data->pathname = (const char __user *)sys_regs->si;
    data->mode = (umode_t)sys_regs->dx;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner pathname!

    return 0;
}

static int entry_handler_mkdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct mkdir_kretprobe_data *data = (struct mkdir_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_mkdir_entry_wanted(data)) return 0;

    data->dfd = AT_FDCWD;
    data->pathname = (const char __user *)sys_regs->di;
    data->mode = (umode_t)sys_regs->si;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0;

    return 0;
}

struct mattx_mkdirat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context
    int dfd;
    umode_t mode;
};

static void mattx_mkdirat_tw_fn(struct callback_head *cb) {
    struct mattx_mkdirat_tw *tw = container_of(cb, struct mattx_mkdirat_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_mkdirat_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: mkdir path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL
    req->dirfd = AT_FDCWD;
    if (req->path[0] != '/' && tw->dfd != AT_FDCWD) {
        // mkdirat(dirfd, relative): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->dfd, tw->home_node, tw->orig_pid, req->path, "mkdirat", &req->dirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->mode = tw->mode;

    mattx_dbg("[RPC] Thread %d: mkdirat(dirfd %d, '%s', mode 0%o) as req %u, sleeping on its own ticket...\n", current->pid,
              req->dirfd, req->path, req->mode, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_MKDIRAT_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: MKDIRAT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: mkdirat('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_mkdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct mkdir_kretprobe_data *data = (struct mkdir_kretprobe_data *)ri->data;
    struct mattx_mkdirat_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0147: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->pathname) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_mkdirat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = data->pathname;
    tw->dfd = data->dfd;
    tw->mode = data->mode;

    mattx_dbg("[HOOK] Intercepted mkdir / mkdirat (mode 0%o). Thread %d waits on its own ticket...\n", data->mode, current->pid);
    // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- RENAME HOOKS: rename / renameat / renameat2 (kprobe fallback, issue #67, P3, Track K) ---
/*
 * rename(a, b) is renameat2(AT_FDCWD, a, AT_FDCWD, b, 0) and renameat() is renameat2() with flags 0 in the kernel. Recipe of
 * unlink / mkdir (0023b, 0024): three entry handlers save what the application passed and sabotage the OLD name, the shared
 * return handler queues a task_work (own ticket, only this thread sleeps) that sends ONE request, SYS_RENAMEAT2 (both names,
 * both directory FDs, the flags); the real renameat2() runs as the Deputy at the home node. None of the three was hooked before.
 * Without the task_work resolver they stay native.
 */
struct rename_kretprobe_data {
    const char __user *oldpath;
    const char __user *newpath;
    int olddfd;
    int newdfd;
    unsigned int flags;
    bool armed;                     // the entry handler took the call (the old name was sabotaged)
    unsigned long di;               // 0147: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe renameat2_kprobe;
static struct kretprobe renameat_kprobe;
static struct kretprobe rename_kprobe;

static bool mattx_rename_entry_wanted(struct rename_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_renameat2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct rename_kretprobe_data *data = (struct rename_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_rename_entry_wanted(data)) return 0;

    data->olddfd = (int)sys_regs->di;
    data->oldpath = (const char __user *)sys_regs->si;
    data->newdfd = (int)sys_regs->dx;
    data->newpath = (const char __user *)sys_regs->r10;
    data->flags = (unsigned int)sys_regs->r8;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner old name!

    return 0;
}

static int entry_handler_renameat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct rename_kretprobe_data *data = (struct rename_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_rename_entry_wanted(data)) return 0;

    data->olddfd = (int)sys_regs->di;
    data->oldpath = (const char __user *)sys_regs->si;
    data->newdfd = (int)sys_regs->dx;
    data->newpath = (const char __user *)sys_regs->r10;
    data->flags = 0;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0;

    return 0;
}

static int entry_handler_rename(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct rename_kretprobe_data *data = (struct rename_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_rename_entry_wanted(data)) return 0;

    data->olddfd = AT_FDCWD;
    data->oldpath = (const char __user *)sys_regs->di;
    data->newdfd = AT_FDCWD;
    data->newpath = (const char __user *)sys_regs->si;
    data->flags = 0;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0;

    return 0;
}

struct mattx_renameat2_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *oldpath;     // read by the task_work: it runs in the thread's own process context
    const char __user *newpath;
    int olddfd;
    int newdfd;
    unsigned int flags;
};

static void mattx_renameat2_tw_fn(struct callback_head *cb) {
    struct mattx_renameat2_tw *tw = container_of(cb, struct mattx_renameat2_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_renameat2_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    char *oldp, *newp;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + 2 * PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    oldp = req->paths;

    // The old name first, then the new one: the errors come in the order of the kernel (getname() of both)
    n = strncpy_from_user(oldp, tw->oldpath, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: rename old path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->oldlen = n + 1;                            // with the NUL

    newp = req->paths + req->oldlen;
    n = strncpy_from_user(newp, tw->newpath, PATH_MAX);
    if (n < 0) {
        ret = n;
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {
        mattx_dbg("[RPC] Thread %d: rename new path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->newlen = n + 1;

    req->olddirfd = AT_FDCWD;
    req->newdirfd = AT_FDCWD;
    if (oldp[0] != '/' && tw->olddfd != AT_FDCWD) {
        // renameat(olddirfd, relative, ..): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->olddfd, tw->home_node, tw->orig_pid, oldp, "renameat(old)", &req->olddirfd);
        if (ret)
            goto out;
    }
    if (newp[0] != '/' && tw->newdfd != AT_FDCWD) {
        ret = mattx_ghost_dirfd_remote(tw->newdfd, tw->home_node, tw->orig_pid, newp, "renameat(new)", &req->newdirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->flags = tw->flags;

    mattx_dbg("[RPC] Thread %d: renameat2(dirfd %d '%s' -> dirfd %d '%s', flags 0x%x) as req %u, sleeping on its own ticket...\n",
              current->pid, req->olddirfd, oldp, req->newdirfd, newp, req->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_RENAMEAT2_REQ, req, sizeof(*req) + req->oldlen + req->newlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: RENAMEAT2_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: renameat2('%s' -> '%s') woke up: %ld (req %u)\n", current->pid, oldp, newp, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_rename(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct rename_kretprobe_data *data = (struct rename_kretprobe_data *)ri->data;
    struct mattx_renameat2_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0147: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->oldpath || !data->newpath) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_renameat2_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->oldpath = data->oldpath;
    tw->newpath = data->newpath;
    tw->olddfd = data->olddfd;
    tw->newdfd = data->newdfd;
    tw->flags = data->flags;

    mattx_dbg("[HOOK] Intercepted rename / renameat / renameat2 (flags 0x%x). Thread %d waits on its own ticket...\n", data->flags, current->pid);
    // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- LINK HOOKS: link / linkat (kprobe fallback, issue #67, P3, Track K) ---
/*
 * link(a, b) is linkat(AT_FDCWD, a, AT_FDCWD, b, 0) in the kernel. Recipe of unlink / mkdir / rename (0023b .. 0025b): two entry
 * handlers save what the application passed and sabotage the OLD name, the shared return handler queues a task_work (own
 * ticket, only this thread sleeps) that sends ONE request, SYS_LINKAT (both names, both directory FDs, the flags); the real
 * linkat() runs as the Deputy at the home node. Neither call was hooked before.
 * Without the task_work resolver they stay native.
 */
struct link_kretprobe_data {
    const char __user *oldpath;
    const char __user *newpath;
    int olddfd;
    int newdfd;
    unsigned int flags;
    bool armed;                     // the entry handler took the call (the old name was sabotaged)
    unsigned long di;               // 0147: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe linkat_kprobe;
static struct kretprobe link_kprobe;

static bool mattx_link_entry_wanted(struct link_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_linkat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct link_kretprobe_data *data = (struct link_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_link_entry_wanted(data)) return 0;

    data->olddfd = (int)sys_regs->di;
    data->oldpath = (const char __user *)sys_regs->si;
    data->newdfd = (int)sys_regs->dx;
    data->newpath = (const char __user *)sys_regs->r10;
    data->flags = (unsigned int)sys_regs->r8;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner old name!

    return 0;
}

static int entry_handler_link(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct link_kretprobe_data *data = (struct link_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_link_entry_wanted(data)) return 0;

    data->olddfd = AT_FDCWD;
    data->oldpath = (const char __user *)sys_regs->di;
    data->newdfd = AT_FDCWD;
    data->newpath = (const char __user *)sys_regs->si;
    data->flags = 0;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0;

    return 0;
}

struct mattx_linkat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *oldpath;     // read by the task_work: it runs in the thread's own process context
    const char __user *newpath;
    int olddfd;
    int newdfd;
    unsigned int flags;
};

static void mattx_linkat_tw_fn(struct callback_head *cb) {
    struct mattx_linkat_tw *tw = container_of(cb, struct mattx_linkat_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_linkat_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    char *oldp, *newp;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + 2 * PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    oldp = req->paths;

    // The old name first, then the new one: the errors come in the order of the kernel (getname() of both)
    n = strncpy_from_user(oldp, tw->oldpath, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0 && !(tw->flags & AT_EMPTY_PATH)) {     // linkat(AT_EMPTY_PATH): an empty OLD name names the dirfd itself
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: link old path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->oldlen = n + 1;                            // with the NUL

    newp = req->paths + req->oldlen;
    n = strncpy_from_user(newp, tw->newpath, PATH_MAX);
    if (n < 0) {
        ret = n;
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {
        mattx_dbg("[RPC] Thread %d: link new path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->newlen = n + 1;

    req->olddirfd = AT_FDCWD;
    req->newdirfd = AT_FDCWD;
    if (oldp[0] != '/' && tw->olddfd != AT_FDCWD) {
        // linkat(olddirfd, relative, ..): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->olddfd, tw->home_node, tw->orig_pid, oldp, "linkat(old)", &req->olddirfd);
        if (ret)
            goto out;
    }
    if (newp[0] != '/' && tw->newdfd != AT_FDCWD) {
        ret = mattx_ghost_dirfd_remote(tw->newdfd, tw->home_node, tw->orig_pid, newp, "linkat(new)", &req->newdirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->flags = tw->flags;

    mattx_dbg("[RPC] Thread %d: linkat(dirfd %d '%s' -> dirfd %d '%s', flags 0x%x) as req %u, sleeping on its own ticket...\n",
              current->pid, req->olddirfd, oldp, req->newdirfd, newp, req->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_LINKAT_REQ, req, sizeof(*req) + req->oldlen + req->newlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: LINKAT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: linkat('%s' -> '%s') woke up: %ld (req %u)\n", current->pid, oldp, newp, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_link(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct link_kretprobe_data *data = (struct link_kretprobe_data *)ri->data;
    struct mattx_linkat_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0147: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->oldpath || !data->newpath) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_linkat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->oldpath = data->oldpath;
    tw->newpath = data->newpath;
    tw->olddfd = data->olddfd;
    tw->newdfd = data->newdfd;
    tw->flags = data->flags;

    mattx_dbg("[HOOK] Intercepted link / linkat (flags 0x%x). Thread %d waits on its own ticket...\n", data->flags, current->pid);
    // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- SYMLINK HOOKS: symlink / symlinkat (kprobe fallback, issue #67, P3, Track K) ---
/*
 * symlink(t, l) is symlinkat(t, AT_FDCWD, l) in the kernel. Recipe of unlink / mkdir / rename / link: two entry handlers save
 * what the application passed and sabotage the first user pointer (the TARGET: di = 0), the shared return handler queues a
 * task_work (own ticket, only this thread sleeps) that sends ONE request, SYS_SYMLINKAT (target, link name, directory FD of
 * the link name); the real symlinkat() runs as the Deputy at the home node. The target is never mapped nor resolved: it is
 * the application's string. Only the link name has a directory FD. Without the task_work resolver they stay native.
 */
struct symlink_kretprobe_data {
    const char __user *target;
    const char __user *linkpath;
    int newdfd;
    bool armed;                     // the entry handler took the call (the target was sabotaged)
    unsigned long di;               // 0147: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe symlinkat_kprobe;
static struct kretprobe symlink_kprobe;

static bool mattx_symlink_entry_wanted(struct symlink_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_symlinkat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct symlink_kretprobe_data *data = (struct symlink_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_symlink_entry_wanted(data)) return 0;

    data->target = (const char __user *)sys_regs->di;
    data->newdfd = (int)sys_regs->si;
    data->linkpath = (const char __user *)sys_regs->dx;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0; // Sabotage inner target!

    return 0;
}

static int entry_handler_symlink(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct symlink_kretprobe_data *data = (struct symlink_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    if (!mattx_symlink_entry_wanted(data)) return 0;

    data->target = (const char __user *)sys_regs->di;
    data->newdfd = AT_FDCWD;
    data->linkpath = (const char __user *)sys_regs->si;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0;

    return 0;
}

struct mattx_symlinkat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *target;      // read by the task_work: it runs in the thread's own process context
    const char __user *linkpath;
    int newdfd;
};

static void mattx_symlinkat_tw_fn(struct callback_head *cb) {
    struct mattx_symlinkat_tw *tw = container_of(cb, struct mattx_symlinkat_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_symlinkat_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    char *targetp, *linkp;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + 2 * PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    targetp = req->paths;

    // The target first, then the link name: the errors come in the order of the kernel (getname() of both)
    n = strncpy_from_user(targetp, tw->target, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;                              // symlink("", ..) is refused by the kernel
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: symlink target is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->targetlen = n + 1;                         // with the NUL

    linkp = req->paths + req->targetlen;
    n = strncpy_from_user(linkp, tw->linkpath, PATH_MAX);
    if (n < 0) {
        ret = n;
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {
        mattx_dbg("[RPC] Thread %d: symlink name is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->linklen = n + 1;

    req->newdirfd = AT_FDCWD;
    if (linkp[0] != '/' && tw->newdfd != AT_FDCWD) {
        // symlinkat(target, newdirfd, relative): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->newdfd, tw->home_node, tw->orig_pid, linkp, "symlinkat", &req->newdirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: symlinkat('%s' in dirfd %d -> target '%s') as req %u, sleeping on its own ticket...\n",
              current->pid, linkp, req->newdirfd, targetp, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_SYMLINKAT_REQ, req, sizeof(*req) + req->targetlen + req->linklen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: SYMLINKAT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: symlinkat('%s' -> '%s') woke up: %ld (req %u)\n", current->pid, linkp, targetp, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_symlink(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct symlink_kretprobe_data *data = (struct symlink_kretprobe_data *)ri->data;
    struct mattx_symlinkat_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0147: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->target || !data->linkpath) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_symlinkat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->target = data->target;
    tw->linkpath = data->linkpath;
    tw->newdfd = data->newdfd;

    mattx_dbg("[HOOK] Intercepted symlink / symlinkat. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- CHMOD HOOKS: chmod / fchmodat / fchmodat2 (kprobe fallback, issue #67, P3, Track K) ---
/*
 * chmod(p, m) is fchmodat2(AT_FDCWD, p, m, 0) and fchmodat(d, p, m) is fchmodat2(d, p, m, 0) in the kernel. Recipe of unlink / mkdir /
 * rename / link: three entry handlers save what the application passed and sabotage the path (si / di = 0), the shared return
 * handler queues a task_work (own ticket, only this thread sleeps) that sends ONE request, SYS_FCHMODAT2 (path, dirfd, mode,
 * flags); the real fchmodat2() runs as the Deputy at the home node. Neither call was hooked before. Without the task_work
 * resolver they stay native.
 */
struct chmod_kretprobe_data {
    const char __user *path;
    int dfd;
    unsigned int mode;
    unsigned int flags;
    bool armed;                     // the entry handler took the call (the path was sabotaged)
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe fchmodat2_kprobe;
static struct kretprobe fchmodat_kprobe;
static struct kretprobe chmod_kprobe;

static bool mattx_chmod_entry_wanted(struct chmod_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_fchmodat2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chmod_kretprobe_data *data = (struct chmod_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chmod_entry_wanted(data)) return 0;

    data->dfd = (int)sys_regs->di;
    data->path = (const char __user *)sys_regs->si;
    data->mode = (unsigned int)sys_regs->dx;
    data->flags = (unsigned int)sys_regs->r10;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner path!
    if (data->flags & AT_EMPTY_PATH)
        sys_regs->di = (unsigned long)(long)-1;     // never let a kernel read "no path" as "the dirfd itself"

    return 0;
}

static int entry_handler_fchmodat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chmod_kretprobe_data *data = (struct chmod_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chmod_entry_wanted(data)) return 0;

    data->dfd = (int)sys_regs->di;
    data->path = (const char __user *)sys_regs->si;
    data->mode = (unsigned int)sys_regs->dx;
    data->flags = 0;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner path!

    return 0;
}

static int entry_handler_chmod(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chmod_kretprobe_data *data = (struct chmod_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chmod_entry_wanted(data)) return 0;

    data->dfd = AT_FDCWD;
    data->path = (const char __user *)sys_regs->di;
    data->mode = (unsigned int)sys_regs->si;
    data->flags = 0;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0; // Sabotage inner path!

    return 0;
}


struct mattx_chmod_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context
    int dfd;
    unsigned int mode;
    unsigned int flags;
};

static void mattx_chmod_tw_fn(struct callback_head *cb) {
    struct mattx_chmod_tw *tw = container_of(cb, struct mattx_chmod_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_fchmodat2_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0 && !(tw->flags & AT_EMPTY_PATH)) {     // an empty name is only valid with AT_EMPTY_PATH: it names the dirfd itself
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: chmod path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL

    req->dirfd = AT_FDCWD;
    if (req->path[0] != '/' && tw->dfd != AT_FDCWD) {
        // fchmodat2(dirfd, relative, ..): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->dfd, tw->home_node, tw->orig_pid, req->path, "fchmodat2", &req->dirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->mode = tw->mode;
    req->flags = tw->flags;

    mattx_dbg("[RPC] Thread %d: fchmodat2(dirfd %d '%s', mode 0%o, flags 0x%x) as req %u, sleeping on its own ticket...\n",
              current->pid, req->dirfd, req->path, req->mode, req->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FCHMODAT2_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: FCHMODAT2_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: fchmodat2('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_chmod(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chmod_kretprobe_data *data = (struct chmod_kretprobe_data *)ri->data;
    struct mattx_chmod_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->path) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_chmod_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = data->path;
    tw->dfd = data->dfd;
    tw->mode = data->mode;
    tw->flags = data->flags;

    mattx_dbg("[HOOK] Intercepted chmod / fchmodat / fchmodat2. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns an error; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- CHOWN HOOKS: chown / lchown / fchownat (kprobe fallback, issue #67, P3, Track K) ---
/*
 * chown(p, u, g) is fchownat(AT_FDCWD, p, u, g, 0) and lchown() is the same with AT_SYMLINK_NOFOLLOW in the kernel. Recipe of unlink /
 * mkdir / rename / link / chmod: three entry handlers save what the application passed and sabotage the path (si / di = 0), the
 * shared return handler queues a task_work (own ticket, only this thread sleeps) that sends ONE request, SYS_FCHOWNAT (path,
 * dirfd, uid, gid, flags); the real fchownat() runs as the Deputy at the home node. Neither call was hooked before. Without the
 * task_work resolver they stay native.
 */
struct chown_kretprobe_data {
    const char __user *path;
    int dfd;
    unsigned int uid;
    unsigned int gid;
    unsigned int flags;
    bool armed;                     // the entry handler took the call (the path was sabotaged)
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe fchownat_kprobe;
static struct kretprobe chown_kprobe;
static struct kretprobe lchown_kprobe;

static bool mattx_chown_entry_wanted(struct chown_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_fchownat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chown_kretprobe_data *data = (struct chown_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chown_entry_wanted(data)) return 0;

    data->dfd = (int)sys_regs->di;
    data->path = (const char __user *)sys_regs->si;
    data->uid = (unsigned int)sys_regs->dx;
    data->gid = (unsigned int)sys_regs->r10;
    data->flags = (unsigned int)sys_regs->r8;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner path!
    if (data->flags & AT_EMPTY_PATH)
        sys_regs->di = (unsigned long)(long)-1;     // never let a kernel read "no path" as "the dirfd itself"

    return 0;
}

static int entry_handler_chown(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chown_kretprobe_data *data = (struct chown_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chown_entry_wanted(data)) return 0;

    data->dfd = AT_FDCWD;
    data->path = (const char __user *)sys_regs->di;
    data->uid = (unsigned int)sys_regs->si;
    data->gid = (unsigned int)sys_regs->dx;
    data->flags = 0;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0; // Sabotage inner path!

    return 0;
}

static int entry_handler_lchown(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chown_kretprobe_data *data = (struct chown_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chown_entry_wanted(data)) return 0;

    data->dfd = AT_FDCWD;
    data->path = (const char __user *)sys_regs->di;
    data->uid = (unsigned int)sys_regs->si;
    data->gid = (unsigned int)sys_regs->dx;
    data->flags = AT_SYMLINK_NOFOLLOW;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0; // Sabotage inner path!

    return 0;
}


struct mattx_chown_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context
    int dfd;
    unsigned int uid;
    unsigned int gid;
    unsigned int flags;
};

static void mattx_chown_tw_fn(struct callback_head *cb) {
    struct mattx_chown_tw *tw = container_of(cb, struct mattx_chown_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_fchownat_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0 && !(tw->flags & AT_EMPTY_PATH)) {     // an empty name is only valid with AT_EMPTY_PATH: it names the dirfd itself
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: chown path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL

    req->dirfd = AT_FDCWD;
    if (req->path[0] != '/' && tw->dfd != AT_FDCWD) {
        // fchownat(dirfd, relative, ..): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->dfd, tw->home_node, tw->orig_pid, req->path, "fchownat", &req->dirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->uid = tw->uid;
    req->gid = tw->gid;
    req->flags = tw->flags;

    mattx_dbg("[RPC] Thread %d: fchownat(dirfd %d '%s', uid %u, gid %u, flags 0x%x) as req %u, sleeping on its own ticket...\n",
              current->pid, req->dirfd, req->path, req->uid, req->gid, req->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FCHOWNAT_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: FCHOWNAT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: fchownat('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_chown(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chown_kretprobe_data *data = (struct chown_kretprobe_data *)ri->data;
    struct mattx_chown_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->path) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_chown_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = data->path;
    tw->dfd = data->dfd;
    tw->uid = data->uid;
    tw->gid = data->gid;
    tw->flags = data->flags;

    mattx_dbg("[HOOK] Intercepted chown / lchown / fchownat. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns an error; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- TRUNCATE HOOKS: truncate (kprobe fallback, issue #67, P3, Track K) ---
/*
 * Recipe of unlink / mkdir / rename / link / chmod / chown: one entry handler saves the path and the length and sabotages the path
 * (di = 0), the return handler queues a task_work (own ticket, only this thread sleeps) that sends ONE request, SYS_TRUNCATE
 * (path, length); the real truncate() runs as the Deputy at the home node. ftruncate() of a Ghost FD is not this: it has its own
 * hook (0122, below) and goes home as SYS_FSETATTR. Not hooked before. Without the task_work resolver it stays native.
 */
struct truncate_kretprobe_data {
    const char __user *path;
    long length;
    bool armed;                     // the entry handler took the call (the path was sabotaged)
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe truncate_kprobe;

static bool mattx_truncate_entry_wanted(struct truncate_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_truncate(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct truncate_kretprobe_data *data = (struct truncate_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_truncate_entry_wanted(data)) return 0;

    data->path = (const char __user *)sys_regs->di;
    data->length = (long)sys_regs->si;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0; // Sabotage inner path!

    return 0;
}


struct mattx_truncate_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context
    long length;
};

static void mattx_truncate_tw_fn(struct callback_head *cb) {
    struct mattx_truncate_tw *tw = container_of(cb, struct mattx_truncate_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_truncate_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: truncate path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->length = tw->length;

    mattx_dbg("[RPC] Thread %d: truncate('%s', length %lld) as req %u, sleeping on its own ticket...\n",
              current->pid, req->path, (long long)req->length, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_TRUNCATE_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: TRUNCATE_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: truncate('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_truncate(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct truncate_kretprobe_data *data = (struct truncate_kretprobe_data *)ri->data;
    struct mattx_truncate_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->path) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_truncate_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = data->path;
    tw->length = data->length;

    mattx_dbg("[HOOK] Intercepted truncate. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns an error; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- UTIMENSAT HOOKS: utimensat (kprobe fallback, issue #67, P3, Track K) ---
/*
 * Recipe of unlink / mkdir / rename / link / chmod / chown / truncate: one entry handler saves the arguments and sabotages the call
 * (path = 0 AND dirfd = -1: with a NULL path the kernel would take the call for futimens() of the dirfd), the return handler
 * queues a task_work (own ticket, only this thread sleeps) that reads the path AND the two timespecs from the application's
 * memory and sends ONE request, SYS_UTIMENSAT; the real utimensat() runs as the Deputy at the home node, the timespecs are put
 * on its scratchpad by the helper. A NULL path (futimens) stays native. Without the task_work resolver it stays native.
 * Not covered yet: the legacy utimes() / utime() / futimesat() (glibc uses utimensat() for them on current systems).
 */
struct utimensat_kretprobe_data {
    const char __user *path;
    int dfd;
    const void __user *times;
    unsigned int flags;
    bool armed;                     // the entry handler took the call (the path was sabotaged)
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe utimensat_kprobe;

static bool mattx_utimensat_entry_wanted(struct utimensat_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_utimensat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct utimensat_kretprobe_data *data = (struct utimensat_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_utimensat_entry_wanted(data)) return 0;

    data->dfd = (int)sys_regs->di;
    data->path = (const char __user *)sys_regs->si;
    data->times = (const void __user *)sys_regs->dx;
    data->flags = (unsigned int)sys_regs->r10;
    // utimensat(fd, NULL, ..) is futimens(): the FD itself, not ours (a Ghost FD goes through SYS_FSETATTR); and NULL is
    // the kernel's own -EFAULT for the rest
    if (!data->path) return 0;
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    // A NULL path would turn the sabotaged call into futimens() of the dirfd: so the dirfd goes bad too (-EBADF, harmless)
    sys_regs->si = 0;
    sys_regs->di = (unsigned long)(long)-1;

    return 0;
}


struct mattx_utimensat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context
    int dfd;
    const void __user *times;      // read by the task_work too
    unsigned int flags;
};

static void mattx_utimensat_tw_fn(struct callback_head *cb) {
    struct mattx_utimensat_tw *tw = container_of(cb, struct mattx_utimensat_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_utimensat_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    // The times first: the kernel copies them before it looks at the path (-EFAULT)
    if (tw->times) {
        if (copy_from_user(req->times, tw->times, sizeof(req->times))) {
            ret = -EFAULT;
            goto out;
        }
        req->has_times = 1;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0 && !(tw->flags & AT_EMPTY_PATH)) {     // an empty name is only valid with AT_EMPTY_PATH: it names the dirfd itself
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: utimensat path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL

    req->dirfd = AT_FDCWD;
    if (req->path[0] != '/' && tw->dfd != AT_FDCWD) {
        // utimensat(dirfd, relative, ..): the home node needs the Deputy's FD behind our Ghost directory FD
        ret = mattx_ghost_dirfd_remote(tw->dfd, tw->home_node, tw->orig_pid, req->path, "utimensat", &req->dirfd);
        if (ret)
            goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->flags = tw->flags;

    mattx_dbg("[RPC] Thread %d: utimensat(dirfd %d '%s', times %s, flags 0x%x) as req %u, sleeping on its own ticket...\n",
              current->pid, req->dirfd, req->path, req->has_times ? "given" : "now", req->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_UTIMENSAT_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: UTIMENSAT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: utimensat('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_utimensat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct utimensat_kretprobe_data *data = (struct utimensat_kretprobe_data *)ri->data;
    struct mattx_utimensat_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->path) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_utimensat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = data->path;
    tw->dfd = data->dfd;
    tw->times = data->times;
    tw->flags = data->flags;

    mattx_dbg("[HOOK] Intercepted utimensat. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns an error; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- CHDIR HOOKS: chdir (kprobe fallback, issue #67, P3, Track K) ---
/*
 * Every relative path call of a Surrogate is resolved at the home node against the DEPUTY's cwd (0015 .. 0027), so chdir() must
 * change that one: it runs as the Deputy and the Surrogate keeps no cwd of its own. Recipe of unlink / mkdir / ..: the entry handler
 * saves the path and sabotages it (di = 0), the return handler queues a task_work (own ticket, only this thread sleeps) that
 * sends ONE request, SYS_CHDIR; the real chdir() runs as the Deputy at the home node. Not hooked before. Without the task_work
 * resolver it stays native.
 */
struct chdir_kretprobe_data {
    const char __user *path;

    bool armed;                     // the entry handler took the call (the path was sabotaged)
    bool mirror;                    // 0094, MattXFS mode: native chdir(), then the Deputy follows
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe chdir_kprobe;

/*
 * 0094: MattXFS mode. chdir() / fchdir() of a Surrogate run natively (its cwd is inside the MattXFS tree of the home
 * node); the Deputy has to follow, because relative paths that are resolved at home (UNIX sockets, ..) use ITS cwd and
 * it is the cwd the process has after the recall. The task_work sends the RESULTING directory (absolute, so a repeated
 * request cannot walk further) as SYS_CHDIR. It is queued with TWA_SIGNAL (it runs before a stop of a recall is taken)
 * and waits killable (a freeze does not cancel it).
 */
struct mattx_cwd_mirror_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
};

static void mattx_cwd_mirror_tw_fn(struct callback_head *cb) {
    struct mattx_cwd_mirror_tw *tw = container_of(cb, struct mattx_cwd_mirror_tw, cb);
    struct mattx_sys_chdir_req *req = NULL;
    struct mattx_ticket *t = NULL;
    struct mattx_link *link;
    struct path pwd;
    char *buf = NULL, *p;
    long ret = -EIO;
    size_t len;

    if ((current->flags & PF_EXITING) || fatal_signal_pending(current) || !current->fs ||
        tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!buf || !req) {
        ret = -ENOMEM;
        goto fail;
    }

    get_fs_pwd(current->fs, &pwd);
    p = d_path(&pwd, buf, PATH_MAX);        // relative to the chroot: the path at the home node
    path_put(&pwd);
    if (IS_ERR(p) || p[0] != '/') {
        ret = IS_ERR(p) ? PTR_ERR(p) : -ENOENT;
        goto fail;
    }
    len = strlen(p) + 1;
    memcpy(req->path, p, len);
    req->pathlen = len;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        goto fail;
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto fail;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: the Deputy follows to '%s' (req %u)...\n", current->pid, req->path, t->req_id);
    if (mattx_comm_send(link, MATTX_MSG_SYS_CHDIR_REQ, req, sizeof(*req) + len) >= 0 && mattx_ticket_wait_killable(t) == 0)
        ret = t->retval;
    mattx_ticket_del(t);
    if (ret == 0)
        goto out;
fail:
    printk_ratelimited(KERN_WARNING "MattX:[RPC] PID %d: the Deputy %u did not follow the chdir (%ld), it keeps its old cwd\n",
                       current->pid, tw->orig_pid, ret);
out:
    kfree(req);
    kfree(buf);
    kfree(tw);
}

// Called by the return handlers of chdir / fchdir after the native call succeeded
static void mattx_cwd_mirror_queue(void) {
    struct mattx_cwd_mirror_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1 || (current->flags & PF_EXITING))
        return;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        printk_ratelimited(KERN_WARNING "MattX:[RPC] PID %d: no memory, the Deputy keeps its old cwd\n", current->pid);
        return;
    }
    init_task_work(&tw->cb, mattx_cwd_mirror_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    if (real_task_work_add(current, &tw->cb, TWA_SIGNAL))
        kfree(tw);
}

static bool mattx_chdir_entry_wanted(struct chdir_kretprobe_data *data)
{
    data->armed = false;
    data->mirror = false;
    // 0094: by TGID, a chdir() of any thread moves the cwd of the process
    if (config_mattxfs_enabled) {
        data->mirror = real_task_work_add && is_guest_process(current->tgid);
        return data->mirror;            // true: the return handler must run; nothing is sabotaged
    }
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_chdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chdir_kretprobe_data *data = (struct chdir_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chdir_entry_wanted(data) || data->mirror) return 0;

    data->path = (const char __user *)sys_regs->di;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = 0; // Sabotage inner path!

    return 0;
}


struct mattx_chdir_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;        // read by the task_work: it runs in the thread's own process context

};

static void mattx_chdir_tw_fn(struct callback_head *cb) {
    struct mattx_chdir_tw *tw = container_of(cb, struct mattx_chdir_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_chdir_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    n = strncpy_from_user(req->path, tw->path, PATH_MAX);
    if (n < 0) {
        ret = n;                                    // -EFAULT
        goto out;
    }
    if (n == 0) {
        ret = -ENOENT;
        goto out;
    }
    if (n >= PATH_MAX) {                            // no NUL within PATH_MAX bytes: the kernel refuses it too
        mattx_dbg("[RPC] Thread %d: chdir path is longer than %d bytes: -ENAMETOOLONG\n", current->pid, PATH_MAX - 1);
        ret = -ENAMETOOLONG;
        goto out;
    }
    req->pathlen = n + 1;                           // with the NUL

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: chdir('%s') as req %u, sleeping on its own ticket...\n",
              current->pid, req->path, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_CHDIR_REQ, req, sizeof(*req) + req->pathlen) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: CHDIR_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: chdir('%s') woke up: %ld (req %u)\n", current->pid, req->path, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_chdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chdir_kretprobe_data *data = (struct chdir_kretprobe_data *)ri->data;
    struct mattx_chdir_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (data->mirror && regs_return_value(regs) == 0)
        mattx_cwd_mirror_queue();
    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !data->path) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_chdir_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = data->path;

    mattx_dbg("[HOOK] Intercepted chdir. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns an error; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- FCHDIR HOOK (kprobe fallback, issue #67, P3, Track K, step 0028) ---
/*
 * fchdir(fd): the Deputy's cwd is the one every relative path RPC resolves against, so fchdir() runs as the Deputy. The entry
 * handler saves the FD and sabotages it (fd = -1: the native call returns a harmless -EBADF), the return handler queues a
 * task_work (own ticket, only this thread sleeps) that maps the Ghost FD to the Deputy's FD and sends ONE request, SYS_FCHDIR.
 * A native (non-Ghost) FD is -EOPNOTSUPP: a native chdir() would bring the two cwds apart again. Without the task_work
 * resolver it stays native.
 */
struct fchdir_kretprobe_data {
    int fd;
    bool armed;                     // the entry handler took the call (the FD was sabotaged)
    bool mirror;                    // 0094, MattXFS mode: native fchdir(), then the Deputy follows
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe fchdir_kprobe;

static bool mattx_fchdir_entry_wanted(struct fchdir_kretprobe_data *data)
{
    data->armed = false;
    data->mirror = false;
    if (config_mattxfs_enabled) {       // 0094: see mattx_chdir_entry_wanted()
        data->mirror = real_task_work_add && is_guest_process(current->tgid);
        return data->mirror;
    }
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_fchdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fchdir_kretprobe_data *data = (struct fchdir_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_fchdir_entry_wanted(data) || data->mirror) return 0;

    data->fd = (int)sys_regs->di;
    if (data->fd < 0) return 0;     // the native call returns the kernel's own -EBADF
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->di = (unsigned long)(long)-1; // Sabotage inner FD!

    return 0;
}

struct mattx_fchdir_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int fd;
};

static void mattx_fchdir_tw_fn(struct callback_head *cb) {
    struct mattx_fchdir_tw *tw = container_of(cb, struct mattx_fchdir_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_fchdir_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    // The home node needs the Deputy's FD behind our Ghost FD (a native FD is -EOPNOTSUPP)
    ret = mattx_ghost_dirfd_remote(tw->fd, tw->home_node, tw->orig_pid, "", "fchdir", &req->fd);
    if (ret)
        goto out;

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: fchdir(fd %d -> Deputy FD %d) as req %u, sleeping on its own ticket...\n",
              current->pid, tw->fd, req->fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FCHDIR_REQ, req, sizeof(*req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: FCHDIR_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = mattx_ticket_errno(t->retval);    // 0038: the final answer of a cancelled request is -EINTR: restart
    else
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)

    mattx_dbg("[RPC] Thread %d: fchdir(fd %d) woke up: %ld (req %u)\n", current->pid, tw->fd, ret, t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_fchdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fchdir_kretprobe_data *data = (struct fchdir_kretprobe_data *)ri->data;
    struct mattx_fchdir_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (data->mirror && regs_return_value(regs) == 0)
        mattx_cwd_mirror_queue();
    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_fchdir_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->fd = data->fd;

    mattx_dbg("[HOOK] Intercepted fchdir. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- GETCWD HOOK (kprobe fallback, issue #67, P3, Track K, step 0028) ---
/*
 * getcwd(buf, size): the Deputy's cwd is the one every relative path RPC resolves against (and chdir() / fchdir() change), so
 * getcwd() asks the Deputy. The entry handler saves buf and size and sabotages the size (size = 0: the native call returns a
 * harmless -ERANGE and can never write to the user buffer), the return handler queues a task_work (own ticket, only this thread
 * sleeps) that sends ONE request, SYS_GETCWD, and copies the answer into the application's buffer (in process context).
 * A NULL buffer or size 0 stays native (-EFAULT / -ERANGE). Without the task_work resolver it stays native.
 */
struct getcwd_kretprobe_data {
    char __user *buf;
    unsigned long size;
    bool armed;                     // the entry handler took the call (the size was sabotaged)
    unsigned long di;               // 0148: the two registers as the application passed them (F1)
    unsigned long si;
};

static struct kretprobe getcwd_kprobe;

static bool mattx_getcwd_entry_wanted(struct getcwd_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->tgid)) return false;    // 0156: by process, any of its threads
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_getcwd(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct getcwd_kretprobe_data *data = (struct getcwd_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_getcwd_entry_wanted(data)) return 0;

    data->buf = (char __user *)sys_regs->di;
    data->size = sys_regs->si;
    if (!data->buf || !data->size) return 0;    // the native call returns the kernel's own -EFAULT / -ERANGE
    data->di = sys_regs->di;
    data->si = sys_regs->si;
    data->armed = true;
    sys_regs->si = 0; // Sabotage inner size!

    return 0;
}

struct mattx_getcwd_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    char __user *buf;               // written by the task_work: it runs in the thread's own process context
    unsigned long size;
};

static void mattx_getcwd_tw_fn(struct callback_head *cb) {
    struct mattx_getcwd_tw *tw = container_of(cb, struct mattx_getcwd_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_getcwd_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }

    // The ticket takes at most PATH_MAX bytes of payload: the cwd
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, PATH_MAX);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->size = min_t(unsigned long, tw->size, PATH_MAX);   // the real call answers -ERANGE if the cwd does not fit

    mattx_dbg("[RPC] Thread %d: getcwd(size %lu -> %u) as req %u, sleeping on its own ticket...\n",
              current->pid, tw->size, req->size, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_GETCWD_REQ, req, sizeof(*req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: GETCWD_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands back the
    // real result if the home node had already done it; otherwise the system call is restarted.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT)) {
        ret = mattx_ticket_errno(-EINTR);       // 0038: -ERESTARTSYS only if something restarts it (else errno 512)
        goto done;
    }

    ret = mattx_ticket_errno(t->retval);        // 0038: the final answer of a cancelled request is -EINTR: restart
    if (ret > 0) {
        if (!t->data || (size_t)ret > t->data_len || (unsigned long)ret > tw->size)
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, ret))
            ret = -EFAULT;
    }

    mattx_dbg("[RPC] Thread %d: getcwd() woke up: %ld '%s' (req %u)\n", current->pid, ret,
              (ret > 0 && t->data) ? (char *)t->data : "", t->req_id);
done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(req);
    kfree(tw);
}

static int ret_handler_getcwd(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct getcwd_kretprobe_data *data = (struct getcwd_kretprobe_data *)ri->data;
    struct mattx_getcwd_tw *tw;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->armed) return 0;                 // not ours: the native result flows back
    // 0148: put them back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;
    task_pt_regs(current)->si = data->si;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;                              // the per-guest slot is not touched: this call has its own ticket
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1) return 0;

    // --- THE ATOMIC SHIELD ---
    // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
        return 0;
    }

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_getcwd_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->buf = data->buf;
    tw->size = data->size;

    mattx_dbg("[HOOK] Intercepted getcwd. Thread %d waits on its own ticket...\n", current->pid);
    // The sabotaged call returns -ERANGE; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- SOCKET HOOK ---
struct socket_kretprobe_data {
    int domain;
    int type;
    int protocol;
};

static struct kretprobe socket_kprobe;

static int entry_handler_socket(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct socket_kretprobe_data *data = (struct socket_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup of the ret handler: a socket() from a non-leader thread of the Surrogate
    // must be proxied too (it used to create a plain local socket on this node, outside of the single system image).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->domain = (int)regs->di;
    data->type = (int)regs->si;
    data->protocol = (int)regs->dx;

    regs->di = -1; // Sabotage!
    return 0;
}

/*
 * socket() whose socket must live on the home node: the thread that called it waits for the reply on its
 * own ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode. Same pattern as
 * accept(), which also returns a new FD: only this thread sleeps, the reply is matched by req_id (the old
 * path froze the whole process and answered through ONE slot per process: two threads creating a socket at
 * the same time got each other's FD).
 *
 * The thread allocates the FD natively in its OWN fd table (get_unused_fd_flags + fd_install: the lowest free
 * FD, fd table expansion, RLIMIT_NOFILE and O_CLOEXEC are handled by the kernel) and installs the proxy file
 * the home node's socket is behind. If the thread gives up (a freeze or a signal) the wait still hands back
 * the socket when the home node had already created it; the reply of a thread that is gone for good makes the
 * reply handler close the orphaned socket at the home node.
 */
struct mattx_socket_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int domain;
    int type;
    int protocol;
};

// Tells the home node to close a socket it created for us but that we cannot hand to the application
static void mattx_socket_tw_close_remote(struct mattx_socket_tw *tw, int remote_fd)
{
    struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
    struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
}

static void mattx_socket_tw_fn(struct callback_head *cb) {
    struct mattx_socket_tw *tw = container_of(cb, struct mattx_socket_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_socket_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    // The reply carries no data: the new remote FD or the error is the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.domain = tw->domain;
    req.type = tw->type;
    req.protocol = tw->protocol;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: socket(domain=%d, type=0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->domain, tw->type, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_SOCKET_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: SOCKET_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the socket if the home node had already created it; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;

        if (ret >= 0) {
            // The home node created the socket and injected it as FD 'remote_fd': build the proxy FD
            int remote_fd = ret;
            struct mattx_fake_fd_info *fd_info;
            struct file *fake_file;
            int local_fd;

            fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
            if (!fd_info) {
                mattx_socket_tw_close_remote(tw, remote_fd);
                ret = -ENOMEM;
                goto done;
            }
            fd_info->home_node = tw->home_node;
            fd_info->orig_pid = tw->orig_pid;
            fd_info->remote_fd = remote_fd;

            // The same ghost file the old path installed (O_RDWR, positional flags, ghost inode_operations)
            fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, O_RDWR);
            mattx_proxy_allow_positional(fake_file);
            if (IS_ERR(fake_file)) {
                ret = PTR_ERR(fake_file);
                kfree(fd_info);
                mattx_socket_tw_close_remote(tw, remote_fd);
                goto done;
            }
            mattx_ghost_install_iops(fake_file);

            local_fd = get_unused_fd_flags((tw->type & SOCK_CLOEXEC) ? O_CLOEXEC : 0);
            if (local_fd < 0) {
                fput(fake_file);                // its release closes the remote FD at the home node
                ret = local_fd;
                goto done;
            }

            fd_install(local_fd, fake_file);
            ret = local_fd;
            mattx_dbg("[RPC] Illusion Complete! Mapped New Remote FD %d to Local FD %d (socket, thread %d)\n", remote_fd, local_fd, current->pid);
        }
    }

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // nothing created and interrupted: restart
    kfree(tw);
}

static int ret_handler_socket(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct socket_kretprobe_data *data = (struct socket_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the entry hook and the registry lookup below
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_socket_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_socket_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->domain = data->domain;
                tw->type = data->type;
                tw->protocol = data->protocol;

                mattx_dbg("[HOOK] Intercepted socket(domain=%d). Thread %d waits on its own ticket...\n", data->domain, my_pid);
                // The sabotaged call returns an error; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged error / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged error
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the rpc
        // worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_socket = true;
            rpc->domain = data->domain;
            rpc->type = data->type;
            rpc->protocol = data->protocol;

            // Fake an O_RDWR open so mattx_vfs_proxy is fully featured
            rpc->flags = O_RDWR;

            mattx_dbg("[HOOK] Intercepted socket(domain=%d). Freezing Surrogate %d and escaping to Workqueue (fallback)...\n", data->domain, my_pid);
            
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// --- CONNECT HOOK ---
struct connect_kretprobe_data {
    int fd;
    struct sockaddr_storage addr;
    int addrlen;
    bool is_wormhole_fd;
    int remote_fd;
};

static struct kretprobe connect_kprobe;

static int entry_handler_connect(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct connect_kretprobe_data *data = (struct connect_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->fd = (int)regs->di;
    data->addrlen = (int)regs->dx;
    data->remote_fd = -1;

    if (data->addrlen > 0 && data->addrlen <= sizeof(struct sockaddr_storage)) {
        if (copy_from_user(&data->addr, (void __user *)regs->si, data->addrlen)) data->addrlen = 0;
    } else {
        data->addrlen = 0;
    }

    data->is_wormhole_fd = is_wormhole_fd(data->fd, &data->remote_fd);
    if (data->is_wormhole_fd) regs->di = -1; // Sabotage!
    return 0;
}

/*
 * connect() on a socket that lives on the home node: the thread that called it waits for the reply on
 * its own ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode. Same
 * pattern as read(), recvfrom() and accept(): only this thread sleeps (the other threads of the
 * process keep running), the reply is matched by req_id.
 *
 * The result is what the kernel's own connect() would return: 0, -EINPROGRESS (non-blocking socket, or
 * SO_SNDTIMEO expired), the handshake error, or -EINTR when we were interrupted (signal, freeze of a
 * migration or recall). Like the native -EINTR, that does NOT abort the handshake: it keeps running on
 * the home node and a repeated connect() answers -EALREADY / 0 / -EISCONN, natively.
 */
struct mattx_connect_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int addrlen;
    struct sockaddr_storage addr;
};

static void mattx_connect_tw_fn(struct callback_head *cb) {
    struct mattx_connect_tw *tw = container_of(cb, struct mattx_connect_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_connect_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.addrlen = min_t(int, tw->addrlen, sizeof(req.addr));
    memcpy(&req.addr, &tw->addr, req.addrlen);
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: connect(fd=%d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_CONNECT_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: CONNECT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the result if the home node had already finished it; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

    mattx_dbg("[RPC] Illusion Complete! connect() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_ALL_BITS);    // 0079
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // 0037a: a cancelled connect restarts (the handshake keeps running)
    kfree(tw);
}

static int ret_handler_connect(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct connect_kretprobe_data *data = (struct connect_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io || !data->is_wormhole_fd) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_connect_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_connect_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->addrlen = data->addrlen;
                memcpy(&tw->addr, &data->addr, data->addrlen);

                mattx_dbg("[HOOK] Intercepted connect(fd=%d). Thread %d waits on its own ticket...\n", data->fd, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged -EBADF / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged -EBADF
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the
        // rpc worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC);
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;

            rpc->is_connect = true;
            rpc->remote_fd = data->remote_fd;
            rpc->addrlen = data->addrlen;
            memcpy(&rpc->addr, &data->addr, data->addrlen);

            mattx_dbg("[HOOK] Intercepted connect(fd=%d). Freezing Surrogate %d and escaping to Workqueue (fallback)...\n", data->fd, my_pid);

            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// --- BIND HOOK ---
static struct kretprobe bind_kprobe;

static int entry_handler_bind(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct connect_kretprobe_data *data = (struct connect_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup of the ret handler: a bind() from a non-leader thread of the Surrogate
    // must be proxied too
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->fd = (int)regs->di;
    data->addrlen = (int)regs->dx;
    data->remote_fd = -1;

    if (data->addrlen > 0 && data->addrlen <= sizeof(struct sockaddr_storage)) {
        if (copy_from_user(&data->addr, (void __user *)regs->si, data->addrlen)) data->addrlen = 0;
    } else {
        data->addrlen = 0;
    }

    data->is_wormhole_fd = is_wormhole_fd(data->fd, &data->remote_fd);
    if (data->is_wormhole_fd) regs->di = -1; // Sabotage!
    return 0;
}

/*
 * bind() on a socket that lives on the home node: the thread that called it waits for the reply on its own
 * ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode. Same pattern as
 * connect(): only this thread sleeps, the reply is matched by req_id (the old path froze the whole process
 * and answered through ONE slot per process).
 *
 * The home node binds in its kworker and answers at once. If the wait is interrupted (a freeze, a signal) the
 * CANCEL still hands back the real result of a bind the home node had already done, so the restart of the
 * call never binds twice (that would answer EINVAL for a bind that worked).
 */
struct mattx_bind_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int addrlen;
    struct sockaddr_storage addr;
};

static void mattx_bind_tw_fn(struct callback_head *cb) {
    struct mattx_bind_tw *tw = container_of(cb, struct mattx_bind_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_bind_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.addrlen = min_t(int, tw->addrlen, sizeof(req.addr));
    memcpy(&req.addr, &tw->addr, req.addrlen);
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: bind(fd=%d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_BIND_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: BIND_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

    mattx_dbg("[RPC] Illusion Complete! bind() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // nothing was bound and the wait was interrupted: restart
    kfree(tw);
}

static int ret_handler_bind(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct connect_kretprobe_data *data = (struct connect_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the entry hook and the registry lookup below
    if (!is_guest_process(current->tgid) || !config_migrate_network_io || !data->is_wormhole_fd) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_bind_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_bind_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->addrlen = data->addrlen;
                memcpy(&tw->addr, &data->addr, data->addrlen);

                mattx_dbg("[HOOK] Intercepted bind(fd=%d). Thread %d waits on its own ticket...\n", data->fd, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged -EBADF / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged -EBADF
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the rpc
        // worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_bind = true;
            rpc->remote_fd = data->remote_fd;
            rpc->addrlen = data->addrlen;
            memcpy(&rpc->addr, &data->addr, data->addrlen);

            mattx_dbg("[HOOK] Intercepted bind(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// --- LISTEN HOOK ---
struct listen_kretprobe_data {
    int fd;
    int backlog;
    bool is_wormhole_fd;
    int remote_fd;
};

static struct kretprobe listen_kprobe;

static int entry_handler_listen(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct listen_kretprobe_data *data = (struct listen_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup of the ret handler: a listen() from a non-leader thread of the Surrogate
    // must be proxied too
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->fd = (int)regs->di;
    data->backlog = (int)regs->si;
    data->remote_fd = -1;

    data->is_wormhole_fd = is_wormhole_fd(data->fd, &data->remote_fd);
    if (data->is_wormhole_fd) regs->di = -1; // Sabotage!
    return 0;
}

/*
 * listen() on a socket that lives on the home node: the thread that called it waits for the reply on its own
 * ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode. Same pattern as bind()
 * and connect(): only this thread sleeps, the reply is matched by req_id.
 *
 * A repeated listen() is harmless (it only changes the backlog), and an interrupted wait still gets the real
 * result of a listen the home node had already done from the CANCEL.
 */
struct mattx_listen_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int backlog;
};

static void mattx_listen_tw_fn(struct callback_head *cb) {
    struct mattx_listen_tw *tw = container_of(cb, struct mattx_listen_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_listen_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.backlog = tw->backlog;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: listen(fd=%d, backlog %d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->backlog, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_LISTEN_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: LISTEN_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

    mattx_dbg("[RPC] Illusion Complete! listen() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_ALL_BITS);    // 0079
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // nothing was done and the wait was interrupted: restart
    kfree(tw);
}

static int ret_handler_listen(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct listen_kretprobe_data *data = (struct listen_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the entry hook and the registry lookup below
    if (!is_guest_process(current->tgid) || !config_migrate_network_io || !data->is_wormhole_fd) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_listen_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_listen_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->backlog = data->backlog;

                mattx_dbg("[HOOK] Intercepted listen(fd=%d). Thread %d waits on its own ticket...\n", data->fd, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged -EBADF / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged -EBADF
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the rpc
        // worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_listen = true;
            rpc->remote_fd = data->remote_fd;
            rpc->backlog = data->backlog;

            mattx_dbg("[HOOK] Intercepted listen(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// SENDTO HOOK ---
struct sendto_kretprobe_data {
    int fd;
    void __user *buff;
    size_t len;
    unsigned int flags;
    struct sockaddr __user *addr;   // dest_addr (r8) and addr_len (r9) of sendto()
    int addrlen;
    bool is_wormhole_fd;
    int remote_fd;
};

static struct kretprobe sendto_kprobe;

static int entry_handler_sendto(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct sendto_kretprobe_data *data = (struct sendto_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->fd = (int)regs->di;
    data->buff = (void __user *)regs->si;
    data->len = (size_t)regs->dx;
    data->flags = (unsigned int)regs->cx;       // 0049: __sys_sendto() is a C function, not the syscall wrapper: its 4th argument is in RCX, not R10
    data->addr = (struct sockaddr __user *)regs->r8;
    data->addrlen = (int)regs->r9;
    data->remote_fd = -1;
    
    data->is_wormhole_fd = is_wormhole_fd(data->fd, &data->remote_fd);
    if (data->is_wormhole_fd) regs->di = -1; // Sabotage!
    return 0;
}

/*
 * send()/sendto() on a socket that lives on the home node (issue #67, P2): the thread that called it waits
 * for the real result on its own ticket, in a task_work that runs when the (sabotaged) syscall returns to
 * user mode. Same pattern as recvfrom(): only this thread sleeps, the other threads of the process keep
 * running, the reply is matched by req_id, not through a slot shared by the process.
 *
 * The result is what the kernel's own sendto() would return: the bytes sent (a blocking send of a stream
 * sends everything, chunk by chunk, unless interrupted), -EAGAIN for a full non-blocking socket, -EPIPE
 * with a SIGPIPE (unless MSG_NOSIGNAL), -EMSGSIZE for a datagram that does not fit in one request.
 * The destination address is copied here, in process context: it is resolved on the home node.
 */
struct mattx_sendto_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    const void __user *buff;    // read by the task_work: it runs in the thread's own process context
    size_t len;
    unsigned int flags;
    struct sockaddr __user *addr;
    int addrlen;
};

// One request of at most MATTX_SEND_CHUNK bytes: the bytes the home node sent (0 .. chunk) or -errno.
// -EINTR when interrupted before anything was sent.
static long mattx_sendto_one(struct mattx_sendto_tw *tw, struct sockaddr_storage *addr, int addrlen,
                             size_t total_len, size_t chunk, size_t off)
{
    struct mattx_sys_send_req *req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        return -EIO;

    req = kvmalloc(sizeof(*req) + chunk, GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    memset(req, 0, sizeof(*req));

    if (chunk && copy_from_user(req->data, (const char __user *)tw->buff + off, chunk)) {
        kvfree(req);
        return -EFAULT;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        kvfree(req);
        return -ENOMEM;
    }

    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->flags = tw->flags & MATTX_SEND_FLAGS;
    req->len = chunk;
    req->req_id = t->req_id;
    req->total_len = total_len;
    if (addrlen > 0) {
        req->addrlen = addrlen;
        memcpy(&req->addr, addr, addrlen);
    }

    mattx_dbg("[RPC] Thread %d: sendto(fd=%d, %zu of %zu bytes, flags 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, chunk, total_len, tw->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_SEND_REQ, req, sizeof(*req) + chunk) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: SEND_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands
    // back the bytes if the home node had already sent them; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret > (long)chunk)
            ret = -EIO;         // more than we sent: protocol error
    }

done:
    mattx_ticket_del(t);
    kvfree(req);
    return ret;
}

static void mattx_sendto_tw_fn(struct callback_head *cb) {
    struct mattx_sendto_tw *tw = container_of(cb, struct mattx_sendto_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct sockaddr_storage addr;
    size_t len = min_t(size_t, tw->len, INT_MAX);   // like __sys_sendto()
    int addrlen = 0;
    size_t total = 0;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    if (tw->addr) {
        if (tw->addrlen < 0 || tw->addrlen > (int)sizeof(addr)) {
            ret = -EINVAL;
            goto out;
        }
        if (tw->addrlen > 0) {
            if (copy_from_user(&addr, tw->addr, tw->addrlen)) {
                ret = -EFAULT;
                goto out;
            }
            addrlen = tw->addrlen;
        }
    }

    do {
        size_t chunk = min_t(size_t, len - total, MATTX_SEND_CHUNK);
        long r = mattx_sendto_one(tw, &addr, addrlen, len, chunk, total);

        if (r < 0) {
            if (r == -EPIPE && !(tw->flags & MSG_NOSIGNAL))
                send_sig(SIGPIPE, current, 0);  // the SIGPIPE of the real send goes to the sending thread
            ret = total ? (long)total : r;      // bytes already sent win over the error
            goto out;
        }
        total += r;
        if ((size_t)r < chunk)
            break;                              // short: non-blocking socket, full buffer, nothing more fits
    } while (total < len);

    ret = total;
    mattx_dbg("[RPC] Illusion Complete! sendto on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_OUT_BITS);    // 0079
    regs->ax = mattx_ticket_errno(ret);       // 0037a: nothing sent and interrupted: restart
    kfree(tw);
}

static int ret_handler_sendto(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct sendto_kretprobe_data *data = (struct sendto_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io || !data->is_wormhole_fd) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_sendto_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_sendto_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->buff = data->buff;
                tw->len = data->len;
                tw->flags = data->flags;
                tw->addr = data->addr;
                tw->addrlen = data->addrlen;

                mattx_dbg("[HOOK] Intercepted sendto(fd=%d, flags 0x%x). Thread %d waits on its own ticket...\n", data->fd, data->flags, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged -EBADF / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged -EBADF
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the rpc
        // worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC);
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_sendto = true;
            rpc->remote_fd = data->remote_fd;
            rpc->buff = data->buff;
            rpc->len = data->len;
            rpc->flags = data->flags;

            mattx_dbg("[HOOK] Intercepted sendto(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// RECVFROM HOOK ---
struct recvfrom_kretprobe_data {
    int fd;
    void __user *ubuf;
    size_t size;
    unsigned int flags;
    struct sockaddr __user *uaddr;      // 0054b: recvfrom()'s src_addr / addr_len (5th / 6th argument: R8 / R9 in both ABIs)
    int __user *uaddrlen;
    bool is_wormhole_fd;
    int remote_fd;
};

static struct kretprobe recvfrom_kprobe;

static int entry_handler_recvfrom(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct recvfrom_kretprobe_data *data = (struct recvfrom_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->fd = (int)regs->di;
    data->ubuf = (void __user *)regs->si;
    data->size = (size_t)regs->dx;
    data->flags = (unsigned int)regs->cx;       // 0049: __sys_recvfrom() is a C function, not the syscall wrapper: its 4th argument is in RCX, not R10
    data->uaddr = (struct sockaddr __user *)regs->r8;       // 0054b: the 5th and 6th argument are R8 / R9 in the C ABI as well
    data->uaddrlen = (int __user *)regs->r9;
    data->remote_fd = -1;

    data->is_wormhole_fd = is_wormhole_fd(data->fd, &data->remote_fd);
    if (data->is_wormhole_fd) regs->di = -1; // Sabotage!
    return 0;
}

/*
 * recv()/recvfrom() on a socket that lives on the home node: the thread that called it waits for the
 * reply on its own ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode.
 * Same pattern as the wormhole read(): only this thread sleeps, the reply is matched by req_id.
 */
struct mattx_recvfrom_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    void __user *ubuf;
    size_t size;
    unsigned int flags;
    struct sockaddr __user *uaddr;      // 0054b: the caller wants the source address
    int __user *uaddrlen;
};

/*
 * 0054b: the tail of the kernel's own __sys_recvfrom(): move_addr_to_user(). The address is cut to the room the caller
 * gave (*ulen), *ulen gets the real length (klen). A failure replaces the result, like in the kernel.
 */
static int mattx_recvfrom_addr_to_user(const struct sockaddr_storage *kaddr, int klen, struct sockaddr __user *uaddr, int __user *ulen)
{
    int len;

    if (!ulen || get_user(len, ulen))
        return -EFAULT;
    if (len > klen)
        len = klen;
    if (len < 0)
        return -EINVAL;
    if (len && copy_to_user(uaddr, kaddr, len))
        return -EFAULT;
    return put_user(klen, ulen) ? -EFAULT : 0;
}

// One request of at most 4096 bytes: the bytes (or -errno) the home node received, already copied to
// user space at ubuf + off. -EINTR when interrupted before anything arrived.
static long mattx_recvfrom_one(struct mattx_recvfrom_tw *tw, size_t chunk, size_t off, struct mattx_recvfrom_blob *meta)
{
    struct mattx_sys_recv_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    bool want_addr = tw->uaddr != NULL;
    long ret = -EINTR;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        return -EIO;

    // 0054b: with the source address the ticket carries [addrlen][addr][data] (struct mattx_recvfrom_blob)
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, chunk + (want_addr ? offsetof(struct mattx_recvfrom_blob, data) : 0));
    if (!t)
        return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.size = chunk;
    req.flags = tw->flags;
    req.req_id = t->req_id;
    req.want_addr = want_addr;

    mattx_dbg("[RPC] Thread %d: recvfrom(fd=%d, %zu, flags 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, chunk, tw->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_RECV_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: RECV_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the bytes if the home node had already received them; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        const char *payload = t->data;
        size_t plen = t->data_len;

        ret = t->retval;
        if (ret >= 0 && want_addr) {
            const struct mattx_recvfrom_blob *b = t->data;

            if (!b || plen < offsetof(struct mattx_recvfrom_blob, data) || b->addrlen < 0 || b->addrlen > (int)sizeof(b->addr)) {
                ret = -EIO;
            } else {
                meta->addrlen = b->addrlen;
                memcpy(&meta->addr, &b->addr, b->addrlen);
                payload = b->data;
                plen -= offsetof(struct mattx_recvfrom_blob, data);
            }
        }
        if (ret > 0) {
            size_t n = min_t(size_t, ret, plen);            // MSG_TRUNC: ret can be the real datagram length

            if (!payload || copy_to_user(tw->ubuf + off, payload, n))
                ret = -EFAULT;
        }
    }

done:
    mattx_ticket_del(t);
    return ret;
}

static void mattx_recvfrom_tw_fn(struct callback_head *cb) {
    struct mattx_recvfrom_tw *tw = container_of(cb, struct mattx_recvfrom_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    // MSG_WAITALL may ask for more than one request carries (4096 bytes): ask chunk by chunk
    bool waitall = (tw->flags & MSG_WAITALL) && !(tw->flags & MSG_PEEK);
    struct mattx_recvfrom_blob *meta = NULL;    // 0054b: the source address of the last chunk
    size_t total = 0;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    if (tw->uaddr) {
        meta = kzalloc(sizeof(*meta), GFP_KERNEL);
        if (!meta) {
            ret = -ENOMEM;
            goto out;
        }
    }
    // 0054a: a peek is ONE request, never chunked (a second chunk would peek the same bytes again; peeking at an offset needs
    // MSG_PEEK_OFF). PEEK|MSG_WAITALL waits at the home node until the chunk is visible, so a peek of more than 4096 bytes stays short.
    if ((tw->flags & MSG_PEEK) && tw->size > 4096)
        mattx_dbg("[RPC] Thread %d: recvfrom(MSG_PEEK) of %zu bytes is limited to 4096 (one request)\n", current->pid, tw->size);

    do {
        size_t chunk = min_t(size_t, tw->size - total, 4096);
        long r = mattx_recvfrom_one(tw, chunk, total, meta);

        if (r < 0) {
            ret = total ? (long)total : r;      // bytes already in the user buffer win over the error
            goto out;
        }
        total += r;
        if ((size_t)r < chunk)
            break;                              // EOF, a datagram, a non-blocking socket: short is final
    } while (waitall && total < tw->size);

    ret = total;
    if (meta) {
        // 0054b: like __sys_recvfrom(): only after a successful receive; a stream socket has no address (klen 0)
        int err = mattx_recvfrom_addr_to_user(&meta->addr, meta->addrlen, tw->uaddr, tw->uaddrlen);

        mattx_dbg("[RPC] Thread %d: recvfrom source address: %d bytes, family %d, copy-out %d\n", current->pid, meta->addrlen,
                  meta->addrlen > 0 ? (int)meta->addr.ss_family : 0, err);
        if (err)
            ret = err;
    }
    mattx_dbg("[RPC] Illusion Complete! recvfrom on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_IN_BITS);    // 0079
    kfree(meta);
    regs->ax = mattx_ticket_errno(ret);       // 0037a: nothing received and interrupted: restart
    kfree(tw);
}

static int ret_handler_recvfrom(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct recvfrom_kretprobe_data *data = (struct recvfrom_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io || !data->is_wormhole_fd) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_recvfrom_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_recvfrom_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->ubuf = data->ubuf;
                tw->size = data->size;
                tw->flags = data->flags;
                tw->uaddr = data->uaddr;
                tw->uaddrlen = data->uaddrlen;

                mattx_dbg("[HOOK] Intercepted recvfrom(fd=%d, flags 0x%x). Thread %d waits on its own ticket...\n", data->fd, data->flags, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged -EBADF / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged -EBADF
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the
        // rpc worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC);
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;

            rpc->is_recvfrom = true;
            rpc->remote_fd = data->remote_fd;
            rpc->buff = data->ubuf;
            rpc->size = data->size;
            rpc->flags = data->flags;
            if (data->uaddr)
                mattx_dbg("[HOOK] recvfrom(src_addr) on the SIGSTOP fallback path: the source address is not delivered (0054b covers the task_work path)\n");

            mattx_dbg("[HOOK] Intercepted recvfrom(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// --- ACCEPT HOOK ---
struct accept_kretprobe_data {
    int fd;
    struct sockaddr __user *upeer_sockaddr;
    int __user *upeer_addrlen;
    int flags;
    bool is_wormhole_fd;
    int remote_fd;
};

static struct kretprobe accept_kprobe;

static int entry_handler_accept(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct accept_kretprobe_data *data = (struct accept_kretprobe_data *)ri->data;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io) return 0;

    data->fd = (int)regs->di;
    data->upeer_sockaddr = (struct sockaddr __user *)regs->si;
    data->upeer_addrlen = (int __user *)regs->dx;
    data->flags = (int)regs->cx;                // 0049: __sys_accept4() is a C function, not the syscall wrapper: its 4th argument is in RCX, not R10
    data->remote_fd = -1;

    data->is_wormhole_fd = is_wormhole_fd(data->fd, &data->remote_fd);
    if (data->is_wormhole_fd) regs->di = -1; // Sabotage!
    return 0;
}

/*
 * accept()/accept4() on a listening socket that lives on the home node: the thread that called it
 * waits for the reply on its own ticket, in a task_work that runs when the (sabotaged) syscall returns
 * to user mode. Same pattern as read() and recvfrom(): only this thread sleeps (the other threads of
 * the server keep serving the connections they already have), the reply is matched by req_id.
 *
 * What is new: accept() returns a new FD. The thread now allocates it natively in its OWN fd table
 * (get_unused_fd_flags + fd_install: fd table expansion, RLIMIT_NOFILE and O_CLOEXEC are handled by
 * the kernel) instead of a foreign kworker scanning the table of a stopped task.
 */
struct mattx_accept_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int flags;
    struct sockaddr __user *usockaddr;
    int __user *uaddrlen;
};

// Tells the home node to close an FD it accepted for us but that we cannot hand to the application
static void mattx_accept_tw_close_remote(struct mattx_accept_tw *tw, int remote_fd)
{
    struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
    struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
}

static void mattx_accept_tw_fn(struct callback_head *cb) {
    struct mattx_accept_tw *tw = container_of(cb, struct mattx_accept_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_accept_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct sockaddr_storage));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.flags = tw->flags;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: accept(fd=%d, flags 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_ACCEPT_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: ACCEPT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the connection if the home node had already accepted it; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;

        if (ret >= 0) {
            // The home node accepted a connection and injected it as FD 'remote_fd': build the proxy FD
            int remote_fd = ret;
            struct mattx_fake_fd_info *fd_info;
            struct file *fake_file;
            int local_fd;

            fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
            if (!fd_info) {
                mattx_accept_tw_close_remote(tw, remote_fd);
                ret = -ENOMEM;
                goto done;
            }
            fd_info->home_node = tw->home_node;
            fd_info->orig_pid = tw->orig_pid;
            fd_info->remote_fd = remote_fd;

            fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, O_RDWR);
            mattx_proxy_allow_positional(fake_file);
            if (IS_ERR(fake_file)) {
                kfree(fd_info);
                mattx_accept_tw_close_remote(tw, remote_fd);
                ret = -ENFILE;
                goto done;
            }

            local_fd = get_unused_fd_flags((tw->flags & O_CLOEXEC) ? O_CLOEXEC : 0);
            if (local_fd < 0) {
                fput(fake_file);                // its release closes the remote FD at the home node
                ret = local_fd;
                goto done;
            }

            // Like the kernel's move_addr_to_user(): copy the peer address out BEFORE the new FD becomes
            // visible, truncated to the length the application offered; *addrlen gets the real size.
            if (tw->usockaddr) {
                size_t klen = t->data ? t->data_len : 0;
                int len;
                int uerr = 0;

                if (get_user(len, tw->uaddrlen))
                    uerr = -EFAULT;
                else if (len < 0)
                    uerr = -EINVAL;
                else {
                    if ((size_t)len > klen)
                        len = klen;
                    if ((len && copy_to_user(tw->usockaddr, t->data, len)) || put_user((int)klen, tw->uaddrlen))
                        uerr = -EFAULT;
                }
                if (uerr) {
                    put_unused_fd(local_fd);
                    fput(fake_file);        // its release closes the remote FD at the home node
                    ret = uerr;
                    goto done;
                }
            }

            fd_install(local_fd, fake_file);
            ret = local_fd;
            mattx_dbg("[RPC] Illusion Complete! Mapped New Remote FD %d to Local FD %d (thread %d)\n", remote_fd, local_fd, current->pid);
        }
    }

done:
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_IN_BITS);    // 0078
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // 0037a: nothing accepted and interrupted: restart
    kfree(tw);
}

static int ret_handler_accept(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct accept_kretprobe_data *data = (struct accept_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the registry lookup below: a call from a non-leader thread of the Surrogate must be proxied too
    // (a thread pool serves its connections from many threads; the ticket of this call belongs to this one thread).
    if (!is_guest_process(current->tgid) || !config_migrate_network_io || !data->is_wormhole_fd) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {

        // --- THE ATOMIC SHIELD ---
        // If the process is dying (SIGKILL) or exiting, DO NOT freeze it!
        // Freezing a dying process inside a Kretprobe causes a "scheduling while atomic" BUG!
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        if (real_task_work_add) {
            struct mattx_accept_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_accept_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->flags = data->flags;
                tw->usockaddr = data->upeer_sockaddr;
                tw->uaddrlen = data->upeer_addrlen;

                mattx_dbg("[HOOK] Intercepted accept(fd=%d, flags 0x%x). Thread %d waits on its own ticket...\n", data->fd, data->flags, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;     // not the sabotaged -EBADF / the -EINTR placeholder: the application may retry
                }
            } else {
                regs->ax = -ENOMEM;         // not the sabotaged -EBADF
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the
        // rpc worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC);
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;

            rpc->is_accept = true;
            rpc->remote_fd = data->remote_fd;
            rpc->flags = data->flags;

            // We save the user-space pointers so we can copy the client IP later!
            rpc->buff = data->upeer_sockaddr;
            rpc->size = (size_t)data->upeer_addrlen;

            mattx_dbg("[HOOK] Intercepted accept(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// --- FILE I/O KPROBES: LSEEK, FSYNC, STATX ---
static struct kretprobe lseek_kprobe;
static struct kretprobe fsync_kprobe;
static struct kretprobe statx_kprobe;


/*
 * fsync() (issue #67, P2): the sabotaged call ends in a task_work that runs when the syscall returns to user
 * mode, in the thread's own process context. Same pattern as read() and write(): only this thread sleeps (on
 * its own ticket), the other threads of the process keep running, the reply is matched by req_id.
 * mattx_wormhole_fsync() (mattx_fileio.c) also serves mattx_fake_fsync(), the fop of the Ghost files.
 */
struct mattx_fsync_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int fd;
    int datasync;
};

static void mattx_fsync_tw_fn(struct callback_head *cb) {
    struct mattx_fsync_tw *tw = container_of(cb, struct mattx_fsync_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    mattx_dbg("[RPC] Thread %d: fsync(fd=%d) goes to Node %d...\n", current->pid, tw->fd, tw->home_node);
    ret = mattx_wormhole_fsync(tw->orig_pid, tw->home_node, tw->fd, 0, LLONG_MAX, tw->datasync);
    mattx_dbg("[RPC] Illusion Complete! fsync() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    regs->ax = ret;
    kfree(tw);
}

// --- LSEEK / FSYNC HOOKS (0124) ---
/*
 * lseek() and fsync() of a Ghost fd in kprobe mode. The file operations of the Ghost file already send both to the home node
 * on the thread's own ticket, so these hooks only have to get the call there: the entry handler takes it (di = -1), the
 * return handler restores the fd and queues a task_work that calls the operation on the file. No SIGSTOP, no per-guest
 * slot. The remote fd comes from the file (the local number of a dup() is not the home node's number).
 */
struct lseek_kretprobe_data {
    unsigned long di;
    loff_t offset;
    unsigned int whence;
    bool armed;
};

struct fsync_kretprobe_data {
    unsigned long di;
    struct mattx_fake_fd_info fi;
    bool armed;
};

struct mattx_lseek_tw {
    struct callback_head cb;
    int fd;
    loff_t offset;
    unsigned int whence;
};

// Is fd a Ghost file whose calls this mode forwards? *fi gets a copy of what it stands for
static bool mattx_fileio_hook_wanted(int fd, struct mattx_fake_fd_info *fi)
{
    struct file *f;
    bool wanted = false;

    if (config_mattxfs_enabled || !real_task_work_add || fd < 0 || !is_guest_process(current->tgid))
        return false;
    f = fget(fd);
    if (!f)
        return false;               // 0083: closed numbers are this kernel's business
    if (f->f_op == &mattx_fops && f->private_data) {
        if (fi)
            *fi = *(struct mattx_fake_fd_info *)f->private_data;
        wanted = true;
    }
    fput(f);
    return wanted;
}

static void mattx_lseek_tw_fn(struct callback_head *cb)
{
    struct mattx_lseek_tw *tw = container_of(cb, struct mattx_lseek_tw, cb);
    long ret = -EINTR;

    if (!fatal_signal_pending(current)) {
        struct file *f = fget(tw->fd);

        ret = -EBADF;
        if (f) {
            ret = tw->whence > SEEK_MAX ? -EINVAL : vfs_llseek(f, tw->offset, tw->whence);
            fput(f);
        }
    }
    mattx_dbg("[RPC] Thread %d: lseek(fd=%d) returned %ld\n", current->pid, tw->fd, ret);
    task_pt_regs(current)->ax = ret;
    kfree(tw);
}

static int entry_handler_lseek(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct lseek_kretprobe_data *data = (struct lseek_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->armed = false;
    if (!mattx_fileio_hook_wanted((int)sys_regs->di, NULL))
        return 0;
    data->di = sys_regs->di;
    data->offset = (loff_t)sys_regs->si;
    data->whence = (unsigned int)sys_regs->dx;
    data->armed = true;
    sys_regs->di = -1;                  // Sabotage
    return 0;
}

static int ret_handler_lseek(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct lseek_kretprobe_data *data = (struct lseek_kretprobe_data *)ri->data;
    struct mattx_lseek_tw *tw;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_lseek_tw_fn);
    tw->fd = (int)data->di;
    tw->offset = data->offset;
    tw->whence = data->whence;
    regs->ax = -EINTR;                  // the task_work overwrites it with the real result
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

static int entry_handler_fsync(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct fsync_kretprobe_data *data = (struct fsync_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->armed = mattx_fileio_hook_wanted((int)sys_regs->di, &data->fi);
    if (!data->armed)
        return 0;
    data->di = sys_regs->di;
    sys_regs->di = -1;                  // Sabotage
    return 0;
}

static int ret_handler_fsync(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct fsync_kretprobe_data *data = (struct fsync_kretprobe_data *)ri->data;
    struct mattx_fsync_tw *tw;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_fsync_tw_fn);
    tw->orig_pid = data->fi.orig_pid;
    tw->home_node = data->fi.home_node;
    tw->fd = data->fi.remote_fd;
    tw->datasync = 0;                   // fsync(fd) has ONE argument

    mattx_dbg("[HOOK] Intercepted fsync(fd=%d). Thread %d waits on its own ticket...\n", (int)data->di, current->pid);
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

static struct kretprobe epoll_ctl_kprobe;
static struct kretprobe epoll_wait_kprobe;
static struct kretprobe epoll_pwait_kprobe;
static struct kretprobe epoll_pwait2_kprobe;


// --- THE EPOLL HIJACKER: Ctl ---
struct epoll_ctl_kretprobe_data {
    int epfd;
    int op;
    int fd;
    struct epoll_event __user *event_ptr;
    bool is_ghost;
    unsigned long orig_di;      // the sabotaged user argument (epfd), restored before a restart
};

static int entry_handler_epoll_ctl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_ctl_kretprobe_data *data = (struct epoll_ctl_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;

    if (is_guest_process(current->tgid)) {
        int epfd = (int)sys_regs->di;
        if (is_wormhole_fd(epfd, NULL)) {
            data->is_ghost = true;
            data->epfd = epfd;
            data->op = (int)sys_regs->si;
            data->fd = (int)sys_regs->dx;
            data->orig_di = sys_regs->di;
            // The home epoll watches the home FD: a ghost FD opened after the migration (a new connection, say)
            // can have another number here than at home. Other FDs cannot be added (EBADF).
            {
                int remote_fd;

                // 0083: a local fd cannot be watched at home, and its number there is another file
                data->fd = is_wormhole_fd(data->fd, &remote_fd) ? remote_fd : -1;
            }
            data->event_ptr = (struct epoll_event __user *)sys_regs->r10; // 4th arg is R10
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

/*
 * epoll_ctl() on an epoll instance that lives on the home node: the calling thread waits on a ticket of its own
 * in a task_work. The old path froze the whole process for at least 100 ms per call and read the event from
 * outside; here the thread copies its own event.
 *
 * ADD is not idempotent: an interrupted wait sends CANCEL and still gets the real result of a call the home
 * node had already done, so the restart does not answer EEXIST.
 */
struct mattx_epoll_ctl_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int epfd;
    int op;
    int fd;             // as the home node knows it
    struct epoll_event __user *event_ptr;
};

static void mattx_epoll_ctl_tw_fn(struct callback_head *cb) {
    struct mattx_epoll_ctl_tw *tw = container_of(cb, struct mattx_epoll_ctl_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_epoll_ctl_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    if ((tw->op == EPOLL_CTL_ADD || tw->op == EPOLL_CTL_MOD) &&
        copy_from_user(&req.event, tw->event_ptr, sizeof(req.event))) {
        ret = -EFAULT;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req.orig_pid = tw->orig_pid;
    req.epfd = tw->epfd;
    req.op = tw->op;
    req.fd = tw->fd;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: epoll_ctl(epfd=%d, op=%d, fd=%d) as req %u, sleeping on its own ticket...\n",
              current->pid, tw->epfd, tw->op, tw->fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_EPOLL_CTL_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: EPOLL_CTL_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);
    kfree(tw);
}

static int ret_handler_epoll_ctl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_ctl_kretprobe_data *data = (struct epoll_ctl_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_ghost) return 0;

    // --- THE ATOMIC SHIELD ---
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        return 0;
    }

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        if (real_task_work_add) {
            struct mattx_epoll_ctl_tw *tw;

            // Put the sabotaged argument back first: a restarted call must run with the application's epfd
            task_pt_regs(current)->di = data->orig_di;

            tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_epoll_ctl_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->epfd = data->epfd;
                tw->op = data->op;
                tw->fd = data->fd;
                tw->event_ptr = data->event_ptr;

                regs->ax = -EINTR;
                if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
                    kfree(tw);
                    regs->ax = -EAGAIN;
                }
            } else {
                regs->ax = -ENOMEM;
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old SIGSTOP + rpc worker way
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_epoll_ctl = true;
            rpc->remote_fd = data->epfd;
            rpc->epoll_op = data->op;
            rpc->new_local_fd = data->fd; 
            rpc->epoll_events_ptr = data->event_ptr; 

            // --- THE RIP DRIFT FIX ---
            // Use standard EINTR so the kernel doesn't rewind the Instruction Pointer!
            regs->ax = -EINTR;

            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- THE EPOLL HIJACKER: Wait ---
struct epoll_wait_kretprobe_data {
    int epfd;
    struct epoll_event __user *event_ptr;
    int maxevents;
    int timeout;
    bool is_ghost;
};

static int entry_handler_epoll_wait(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_wait_kretprobe_data *data = (struct epoll_wait_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;

    if (is_guest_process(current->tgid)) {
        int epfd = (int)sys_regs->di;
        if (is_wormhole_fd(epfd, NULL)) {
            data->is_ghost = true;
            data->epfd = epfd;
            data->event_ptr = (struct epoll_event __user *)sys_regs->si;
            data->maxevents = (int)sys_regs->dx;
            data->timeout = (int)sys_regs->r10; // 4th arg is R10
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}


/*
 * epoll_wait() of a Surrogate, proxied to the home node.
 *
 * The other proxied syscalls freeze the caller with SIGSTOP and wake it from the RPC reply.
 * SIGSTOP is a group stop: it freezes EVERY thread of the process. For a call that blocks
 * (epoll_wait with a long or infinite timeout) that deadlocks any program whose waiter is
 * woken by another of its own threads: the thread that would make the epoll ready is frozen
 * too (mattx#14: the process stops in state T and never makes progress again).
 *
 * So epoll_wait does not use SIGSTOP. The kretprobe handler cannot sleep, but it can queue a
 * task_work on the calling thread, which runs in process context on the way back to user
 * space: there the thread sends the request and sleeps on its own completion until the reply
 * for exactly this request arrives. All other threads keep running. The reply carries a
 * request id because several threads can be waiting at the same time (the shared per-guest
 * rpc_done slot the other hooks use cannot represent that).
 */
struct mattx_epoll_wait_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int epfd;
    int maxevents;
    int timeout;
    struct epoll_event __user *events_ptr;
    // 0088: epoll_pwait / epoll_pwait2 (both NULL for epoll_wait)
    const sigset_t __user *usigmask;
    const struct __kernel_timespec __user *uts;     // epoll_pwait2: replaces @timeout
};

static void mattx_epoll_wait_tw_fn(struct callback_head *cb) {
    struct mattx_epoll_wait_tw *tw = container_of(cb, struct mattx_epoll_wait_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_epoll_pending *p;
    long rc = 0;
    int ret = -EINTR;
    sigset_t mask, oldmask;
    bool masked = false;

    // Same guard as the other Surrogate task_works (connect, read, poll, ...): a thread that is on its way out
    // must not start a proxied wait. The call returns EINTR, nothing is sent and nothing is left pending.
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[GUARD] Surrogate TID %d is exiting: the epoll_wait of PID %u is not sent\n", current->pid, tw->orig_pid);
        goto out;
    }

    // 0088: the kernel has already checked both arguments of the sabotaged call
    if (tw->uts) {
        struct timespec64 ts;

        if (get_timespec64(&ts, tw->uts)) {
            ret = -EFAULT;
            goto out;
        }
        // the wire carries milliseconds: round up, never wait shorter than asked
        tw->timeout = ts.tv_sec >= INT_MAX / MSEC_PER_SEC ? INT_MAX
                      : (int)(ts.tv_sec * MSEC_PER_SEC + DIV_ROUND_UP(ts.tv_nsec, NSEC_PER_MSEC));
    }
    if (tw->usigmask) {
        if (copy_from_user(&mask, tw->usigmask, sizeof(mask))) {
            ret = -EFAULT;
            goto out;
        }
        sigdelsetmask(&mask, sigmask(SIGKILL) | sigmask(SIGSTOP));
        sigprocmask(SIG_SETMASK, &mask, &oldmask);
        masked = true;
    }

    p = mattx_epoll_pending_add(tw->orig_pid, tw->home_node);
    if (!p)
        goto out;

    if (tw->home_node >= 0 && tw->home_node < MAX_NODES && cluster_map[tw->home_node]) {
        struct mattx_sys_epoll_wait_req req = {
            .orig_pid = tw->orig_pid,
            .epfd = tw->epfd,
            .maxevents = tw->maxevents,
            .timeout = tw->timeout,
            .req_id = p->req_id,
        };

        struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);
        int sret = link ? mattx_comm_send(link, MATTX_MSG_SYS_EPOLL_WAIT_REQ, &req, sizeof(req)) : -ENOTCONN;

        if (sret < 0) {
            // Never sleep for a reply to a request that was never sent
            mattx_dbg("[EPOLL] PID %u req %u: send to home node %d failed (%d), giving up\n",
                      tw->orig_pid, p->req_id, tw->home_node, sret);
            ret = -EIO;
            goto done;
        }        

        
        // A signal ends the wait, with EINTR like a native epoll_wait(). This matters beyond
        // signal handlers: the freeze that precedes a recall/migration is a task_work (TWA_SIGNAL)
        // plus a stop, and a thread asleep in here uninterruptibly could never be frozen (the
        // recall hung). A finite timeout gets some slack for the round trip.
        if (tw->timeout >= 0)
            rc = wait_for_completion_interruptible_timeout(&p->done, msecs_to_jiffies(tw->timeout) + 5 * HZ);
        else
            rc = wait_for_completion_interruptible(&p->done);

        if (rc > 0 || (tw->timeout < 0 && rc == 0)) {
            ret = p->retval;
            if (ret > 0 && p->events) {
                if (copy_to_user(tw->events_ptr, p->events, ret * sizeof(struct epoll_event)))
                    ret = -EFAULT;
            }
        } else if (rc == 0) {
            ret = 0; // finite timeout, and the home node never answered
        }

        if (rc < 0 || (tw->timeout >= 0 && rc == 0)) {
            // Give up on this request: tell the home node, or its waiter would eat the next
            // readiness event on behalf of a thread that no longer listens (lost wakeup).
            struct mattx_sys_epoll_wait_cancel cancel = { .orig_pid = tw->orig_pid, .req_id = p->req_id };

            // We may have slept for a very long time: look the link up again, it can be gone by now
            link = READ_ONCE(cluster_map[tw->home_node]);
            if (link) {
                if (mattx_comm_send(link, MATTX_MSG_SYS_EPOLL_WAIT_CANCEL, &cancel, sizeof(cancel)) < 0)
                    mattx_dbg("[EPOLL] PID %u req %u: CANCEL send failed\n", tw->orig_pid, p->req_id);
            } else {
                mattx_dbg("[EPOLL] PID %u req %u: link to node %d is gone, CANCEL not sent\n",
                          tw->orig_pid, p->req_id, tw->home_node);
            }
        }
    }
done:    
    mattx_epoll_pending_del(p);
out:
    if (masked) {
        if (ret == -EINTR && signal_pending(current)) {
            // like the kernel: the handler runs under the wait mask, the old one comes back afterwards
            current->saved_sigmask = oldmask;
            set_restore_sigmask();
        } else {
            sigprocmask(SIG_SETMASK, &oldmask, NULL);
        }
    }
    regs->ax = mattx_ticket_errno_nohand(ret, tw->timeout);    // 0037d: epoll_wait() without a timeout restarts
    kfree(tw);
}

static int ret_handler_epoll_wait(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_wait_kretprobe_data *data = (struct epoll_wait_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_ghost) return 0;

    // 0088: put the sabotaged argument back: a restarted call must run with the application's epfd
    task_pt_regs(current)->di = data->epfd;

    // --- THE ATOMIC SHIELD ---
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        return 0;
    }

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1 && real_task_work_add) {
        struct mattx_epoll_wait_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (tw) {
            init_task_work(&tw->cb, mattx_epoll_wait_tw_fn);
            tw->orig_pid = orig_pid;
            tw->home_node = home_node;
            tw->epfd = data->epfd;
            tw->maxevents = data->maxevents;
            tw->timeout = data->timeout;
            tw->events_ptr = data->event_ptr;

            // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
            regs->ax = -EINTR;

            if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                kfree(tw);
        }
    }
    return 0;
}


// --- THE EPOLL HIJACKER: epoll_pwait() (0088) ---
struct epoll_pwait_kretprobe_data {
    int epfd;
    struct epoll_event __user *event_ptr;
    int maxevents;
    int timeout;
    const sigset_t __user *usigmask;
    bool is_ghost;
};

static int entry_handler_epoll_pwait(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_pwait_kretprobe_data *data = (struct epoll_pwait_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;

    if (is_guest_process(current->tgid)) {
        int epfd = (int)sys_regs->di;
        if (is_wormhole_fd(epfd, NULL)) {
            data->is_ghost = true;
            data->epfd = epfd;
            data->event_ptr = (struct epoll_event __user *)sys_regs->si;
            data->maxevents = (int)sys_regs->dx;
            data->timeout = (int)sys_regs->r10; // 4th arg is R10
            data->usigmask = (const sigset_t __user *)sys_regs->r8;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

static int ret_handler_epoll_pwait(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_pwait_kretprobe_data *data = (struct epoll_pwait_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_ghost) return 0;

    task_pt_regs(current)->di = data->epfd;
    // EBADF: every other argument passed the kernel's checks. Anything else is the caller's answer.
    if ((long)regs_return_value(regs) != -EBADF) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1 && real_task_work_add) {
        struct mattx_epoll_wait_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (tw) {
            init_task_work(&tw->cb, mattx_epoll_wait_tw_fn);
            tw->orig_pid = orig_pid;
            tw->home_node = home_node;
            tw->epfd = data->epfd;
            tw->maxevents = data->maxevents;
            tw->timeout = data->timeout;
            tw->events_ptr = data->event_ptr;
            tw->usigmask = data->usigmask;

            mattx_dbg("[HOOK] Intercepted epoll_pwait(epfd=%d). Thread %d waits on its own ticket...\n", data->epfd, current->pid);
            regs->ax = -EINTR;
            if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                kfree(tw);
        } else {
            regs->ax = -ENOMEM;
        }
    }
    return 0;
}

// --- THE EPOLL HIJACKER: epoll_pwait2() (0088) ---
struct epoll_pwait2_kretprobe_data {
    int epfd;
    struct epoll_event __user *event_ptr;
    int maxevents;
    const struct __kernel_timespec __user *uts;
    const sigset_t __user *usigmask;
    bool is_ghost;
};

static int entry_handler_epoll_pwait2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_pwait2_kretprobe_data *data = (struct epoll_pwait2_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;

    if (is_guest_process(current->tgid)) {
        int epfd = (int)sys_regs->di;
        if (is_wormhole_fd(epfd, NULL)) {
            data->is_ghost = true;
            data->epfd = epfd;
            data->event_ptr = (struct epoll_event __user *)sys_regs->si;
            data->maxevents = (int)sys_regs->dx;
            data->uts = (const struct __kernel_timespec __user *)sys_regs->r10;
            data->usigmask = (const sigset_t __user *)sys_regs->r8;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

static int ret_handler_epoll_pwait2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_pwait2_kretprobe_data *data = (struct epoll_pwait2_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_ghost) return 0;

    task_pt_regs(current)->di = data->epfd;
    // EBADF: every other argument passed the kernel's checks. Anything else is the caller's answer.
    if ((long)regs_return_value(regs) != -EBADF) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1 && real_task_work_add) {
        struct mattx_epoll_wait_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (tw) {
            init_task_work(&tw->cb, mattx_epoll_wait_tw_fn);
            tw->orig_pid = orig_pid;
            tw->home_node = home_node;
            tw->epfd = data->epfd;
            tw->maxevents = data->maxevents;
            tw->uts = data->uts;
            tw->timeout = -1;                  // NULL; else the task_work reads @uts
            tw->events_ptr = data->event_ptr;
            tw->usigmask = data->usigmask;

            mattx_dbg("[HOOK] Intercepted epoll_pwait2(epfd=%d). Thread %d waits on its own ticket...\n", data->epfd, current->pid);
            regs->ax = -EINTR;
            if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                kfree(tw);
        } else {
            regs->ax = -ENOMEM;
        }
    }
    return 0;
}

// --- THE NETWORK HIJACKERS: Sockopts & Names ---
/*
 * getsockname() of a ghost socket (0098): ticket + task_work. The hook sabotages the fd only where the proxy can run,
 * puts it back on the way out, and the thread then waits on its own ticket for the address. The result is written
 * like the kernel's move_addr_to_user() writes it: at most *addrlen bytes, and the full length back to *addrlen.
 */
static long mattx_sockaddr_to_user(const void *kaddr, int klen, void __user *uaddr, int __user *ulen)
{
    int len;

    if (get_user(len, ulen))
        return -EFAULT;
    if (len > klen)
        len = klen;
    if (len < 0)
        return -EINVAL;
    if (len && copy_to_user(uaddr, kaddr, len))
        return -EFAULT;
    return put_user(klen, ulen) ? -EFAULT : 0;
}

struct getsockname_kretprobe_data { unsigned long di; void __user *addr; int __user *len; int remote_fd; bool sabotaged; };

struct mattx_getsockname_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    void __user *addr;
    int __user *len;
};

static void mattx_getsockname_tw_fn(struct callback_head *cb)
{
    struct mattx_getsockname_tw *tw = container_of(cb, struct mattx_getsockname_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_getsockname_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct sockaddr_storage));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: getsockname(fd=%d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_GETSOCKNAME_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: GETSOCKNAME_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (!ret)
            ret = mattx_sockaddr_to_user(t->data, t->data_len, tw->addr, tw->len);
    }

    mattx_dbg("[RPC] getsockname() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // it only reads: an interrupted call is restarted
    kfree(tw);
}

static struct kretprobe getsockname_kprobe;

static int entry_handler_getsockname(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getsockname_kretprobe_data *data = (struct getsockname_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->sabotaged = false;
    // Without task_work_add there is no proxy: the call runs natively on the ghost fd (ENOTSOCK)
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (!is_wormhole_fd((int)sys_regs->di, &data->remote_fd))
        return 0;
    data->di = sys_regs->di;
    data->addr = (void __user *)sys_regs->si;
    data->len = (int __user *)sys_regs->dx;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_getsockname(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getsockname_kretprobe_data *data = (struct getsockname_kretprobe_data *)ri->data;
    struct mattx_getsockname_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_getsockname_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->addr = data->addr;
    tw->len = data->len;

    mattx_dbg("[HOOK] Intercepted getsockname(fd=%d). Thread %d waits on its own ticket...\n", (int)data->di, current->pid);
    // The sabotaged call returned -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

/* getpeername() of a ghost socket (0099): the same steps as getsockname() above, in handlers of its own */
struct getpeername_kretprobe_data { unsigned long di; void __user *addr; int __user *len; int remote_fd; bool sabotaged; };

struct mattx_getpeername_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    void __user *addr;
    int __user *len;
};

static void mattx_getpeername_tw_fn(struct callback_head *cb)
{
    struct mattx_getpeername_tw *tw = container_of(cb, struct mattx_getpeername_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_getpeername_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct sockaddr_storage));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: getpeername(fd=%d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_GETPEERNAME_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: GETPEERNAME_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (!ret)
            ret = mattx_sockaddr_to_user(t->data, t->data_len, tw->addr, tw->len);
    }

    mattx_dbg("[RPC] getpeername() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // it only reads: an interrupted call is restarted
    kfree(tw);
}


static int entry_handler_getpeername(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getpeername_kretprobe_data *data = (struct getpeername_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->sabotaged = false;
    // Without task_work_add there is no proxy: the call runs natively on the ghost fd (ENOTSOCK)
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (!is_wormhole_fd((int)sys_regs->di, &data->remote_fd))
        return 0;
    data->di = sys_regs->di;
    data->addr = (void __user *)sys_regs->si;
    data->len = (int __user *)sys_regs->dx;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_getpeername(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getpeername_kretprobe_data *data = (struct getpeername_kretprobe_data *)ri->data;
    struct mattx_getpeername_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_getpeername_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->addr = data->addr;
    tw->len = data->len;

    mattx_dbg("[HOOK] Intercepted getpeername(fd=%d). Thread %d waits on its own ticket...\n", (int)data->di, current->pid);
    // The sabotaged call returned -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

static struct kretprobe getpeername_kprobe;

/*
 * setsockopt() of a ghost socket (0100): ticket + task_work. The length and the value are checked and read here, the
 * call itself runs at home with the Deputy's identity and its real result comes back.
 *
 * Some options hold pointers into the caller's memory, or a file descriptor of the caller. Carried as they are they
 * would mean the Deputy's stale memory or another file there, so they are refused.
 */
static bool mattx_setsockopt_refused(int level, int optname)
{
    if (level == SOL_SOCKET)
        return optname == SO_ATTACH_FILTER || optname == SO_ATTACH_BPF ||
               optname == SO_ATTACH_REUSEPORT_CBPF || optname == SO_ATTACH_REUSEPORT_EBPF;
    if (level == SOL_PACKET)
        return optname == PACKET_FANOUT_DATA;
    if (level == SOL_IP || level == SOL_IPV6)
        return optname == 64;                               // IPT_SO_SET_REPLACE, IP6T_SO_SET_REPLACE
    return false;
}

struct setsockopt_kretprobe_data { unsigned long di; void __user *optval; int level; int optname; int optlen; int remote_fd; bool sabotaged; };

struct mattx_setsockopt_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int level;
    int optname;
    int optlen;
    void __user *optval;
};

static void mattx_setsockopt_tw_fn(struct callback_head *cb)
{
    struct mattx_setsockopt_tw *tw = container_of(cb, struct mattx_setsockopt_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_setsockopt_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    size_t size;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    if (mattx_setsockopt_refused(tw->level, tw->optname)) {
        mattx_dbg("[RPC] setsockopt(level %d, option %d) is not supported for a migrated process (pointer or fd inside)\n", tw->level, tw->optname);
        ret = -EOPNOTSUPP;
        goto out;
    }
    if (tw->optlen < 0) {
        ret = -EINVAL;
        goto out;
    }
    if (tw->optlen > MATTX_SOCKOPT_MAX) {
        ret = -ENOBUFS;
        goto out;
    }

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    size = sizeof(*req) + tw->optlen;
    req = kzalloc(size, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    if (tw->optlen && copy_from_user(req->optval, tw->optval, tw->optlen)) {
        ret = -EFAULT;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->level = tw->level;
    req->optname = tw->optname;
    req->optlen = tw->optlen;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: setsockopt(fd=%d, level %d, option %d, %d bytes) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->level, tw->optname, tw->optlen, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_SETSOCKOPT_REQ, req, size) < 0) {
        mattx_dbg("[RPC] Thread %d: SETSOCKOPT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

    mattx_dbg("[RPC] setsockopt() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // nothing was done and the wait was interrupted: restart
    kfree(req);
    kfree(tw);
}

static int entry_handler_setsockopt(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct setsockopt_kretprobe_data *data = (struct setsockopt_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->sabotaged = false;
    // Without task_work_add there is no proxy: the call runs natively on the ghost fd (ENOTSOCK)
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (!is_wormhole_fd((int)sys_regs->di, &data->remote_fd))
        return 0;
    data->di = sys_regs->di;
    data->level = (int)sys_regs->si;
    data->optname = (int)sys_regs->dx;
    data->optval = (void __user *)sys_regs->r10;
    data->optlen = (int)sys_regs->r8;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_setsockopt(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct setsockopt_kretprobe_data *data = (struct setsockopt_kretprobe_data *)ri->data;
    struct mattx_setsockopt_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_setsockopt_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->level = data->level;
    tw->optname = data->optname;
    tw->optlen = data->optlen;
    tw->optval = data->optval;

    mattx_dbg("[HOOK] Intercepted setsockopt(fd=%d). Thread %d waits on its own ticket...\n", (int)data->di, current->pid);
    // The sabotaged call returned -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

static struct kretprobe setsockopt_kprobe;
/*
 * getsockopt() of a ghost socket (0101): ticket + task_work, as setsockopt() above. The buffer's content goes along,
 * some options read it. Back come the result, the length the kernel wrote to *optlen (on an error too: ERANGE tells
 * the size that is needed) and at most as many bytes as the buffer holds.
 */
static bool mattx_getsockopt_refused(int level, int optname)
{
    if (level == SOL_SOCKET)        // SO_GET_FILTER counts instructions, not bytes; SO_PEERPIDFD creates an fd
        return optname == SO_GET_FILTER || optname == SO_PEERPIDFD;
    if (level == SOL_TCP)
        return optname == TCP_ZEROCOPY_RECEIVE;             // addresses of the caller inside
    return false;
}

struct getsockopt_kretprobe_data { unsigned long di; void __user *optval; int __user *optlen; int level; int optname; int remote_fd; bool sabotaged; };

struct mattx_getsockopt_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int level;
    int optname;
    void __user *optval;
    int __user *optlen;
};

static void mattx_getsockopt_tw_fn(struct callback_head *cb)
{
    struct mattx_getsockopt_tw *tw = container_of(cb, struct mattx_getsockopt_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_getsockopt_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    int len, newlen;
    size_t size, bytes;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    if (mattx_getsockopt_refused(tw->level, tw->optname)) {
        mattx_dbg("[RPC] getsockopt(level %d, option %d) is not supported for a migrated process (pointer or fd inside)\n", tw->level, tw->optname);
        ret = -EOPNOTSUPP;
        goto out;
    }
    if (get_user(len, tw->optlen)) {
        ret = -EFAULT;
        goto out;
    }
    if (len < 0) {
        ret = -EINVAL;
        goto out;
    }
    len = min(len, MATTX_SOCKOPT_MAX);

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    size = sizeof(*req) + len;
    req = kzalloc(size, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    // Best effort: a bad buffer only matters if the kernel has something to write into it
    if (len && copy_from_user(req->optval, tw->optval, len))
        mattx_dbg("[RPC] getsockopt: the value buffer cannot be read\n");

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(int) + MATTX_SOCKOPT_MAX);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->level = tw->level;
    req->optname = tw->optname;
    req->optlen = len;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: getsockopt(fd=%d, level %d, option %d, %d bytes) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->level, tw->optname, len, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_GETSOCKOPT_REQ, req, size) < 0) {
        mattx_dbg("[RPC] Thread %d: GETSOCKOPT_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (t->data && t->data_len >= sizeof(int)) {
            memcpy(&newlen, t->data, sizeof(int));
            bytes = t->data_len - sizeof(int);
            if (bytes && copy_to_user(tw->optval, (char *)t->data + sizeof(int), bytes))
                ret = -EFAULT;
            else if ((!ret || newlen != len) && put_user(newlen, tw->optlen))
                ret = -EFAULT;
        }
    }

    mattx_dbg("[RPC] getsockopt() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

    if (tw->level == SOL_SOCKET && tw->optname == SO_ERROR)
        mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, EPOLLERR);     // 0079

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // nothing was done and the wait was interrupted: restart
    kfree(req);
    kfree(tw);
}

static int entry_handler_getsockopt(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getsockopt_kretprobe_data *data = (struct getsockopt_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->sabotaged = false;
    // Without task_work_add there is no proxy: the call runs natively on the ghost fd (ENOTSOCK)
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (!is_wormhole_fd((int)sys_regs->di, &data->remote_fd))
        return 0;
    data->di = sys_regs->di;
    data->level = (int)sys_regs->si;
    data->optname = (int)sys_regs->dx;
    data->optval = (void __user *)sys_regs->r10;
    data->optlen = (int __user *)sys_regs->r8;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_getsockopt(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getsockopt_kretprobe_data *data = (struct getsockopt_kretprobe_data *)ri->data;
    struct mattx_getsockopt_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_getsockopt_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->level = data->level;
    tw->optname = data->optname;
    tw->optval = data->optval;
    tw->optlen = data->optlen;

    mattx_dbg("[HOOK] Intercepted getsockopt(fd=%d). Thread %d waits on its own ticket...\n", (int)data->di, current->pid);
    // The sabotaged call returned -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

static struct kretprobe getsockopt_kprobe;



// --- THE NETWORK HIJACKERS: Sendmsg & Recvmsg ---
static struct kretprobe sendmsg_kprobe;

struct msg_kretprobe_data { int fd; struct msghdr __user *msg; int flags; bool is_ghost; int remote_fd; };

static int entry_handler_msg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct msg_kretprobe_data *data = (struct msg_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;
    if (is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (is_wormhole_fd(data->fd, &data->remote_fd)) {
            data->is_ghost = true;
            data->msg = (struct msghdr __user *)sys_regs->si;
            data->flags = (int)sys_regs->dx;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

/*
 * sendmsg() on a socket that lives on the home node (issue #67, P2): the thread that called it waits for the
 * real result on its own ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode.
 * Same pattern as sendto() and recvmsg(): only this thread sleeps, the reply is matched by req_id.
 *
 * msg_iov is flattened here, in process context (no access_process_vm from a kworker), and sent in requests
 * of at most MATTX_SEND_CHUNK bytes; msg_name (the destination) is copied and resolved on the home node.
 * NOT carried: ancillary data (msg_control, SCM_RIGHTS), it is ignored with a debug line.
 */
struct mattx_sendmsg_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    struct user_msghdr __user *msg;     // read by the task_work: it runs in the thread's own process context
    int flags;
};

// Copies chunk bytes of the (scattered) message, starting at offset off, to dst
static int mattx_sendmsg_gather(const struct iovec *iovs, size_t iovlen, size_t off, char *dst, size_t chunk)
{
    size_t copied = 0;
    size_t i;

    for (i = 0; i < iovlen && copied < chunk; i++) {
        size_t len = iovs[i].iov_len;

        if (off >= len) {
            off -= len;
            continue;
        }
        len = min_t(size_t, len - off, chunk - copied);
        if (copy_from_user(dst + copied, (const char __user *)iovs[i].iov_base + off, len))
            return -EFAULT;
        copied += len;
        off = 0;
    }
    return 0;
}

// One request of at most MATTX_SEND_CHUNK bytes: the bytes the home node sent (0 .. chunk) or -errno.
// -EINTR when interrupted before anything was sent.
static long mattx_sendmsg_one(struct mattx_sendmsg_tw *tw, const struct iovec *iovs, size_t iovlen,
                              struct sockaddr_storage *addr, int addrlen, size_t total_len, size_t chunk, size_t off)
{
    struct mattx_sys_sendmsg_req *req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        return -EIO;

    req = kvmalloc(sizeof(*req) + chunk, GFP_KERNEL);
    if (!req)
        return -ENOMEM;
    memset(req, 0, sizeof(*req));

    ret = mattx_sendmsg_gather(iovs, iovlen, off, req->data, chunk);
    if (ret) {
        kvfree(req);
        return ret;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        kvfree(req);
        return -ENOMEM;
    }

    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->flags = tw->flags & MATTX_SEND_FLAGS;
    req->datalen = chunk;
    req->req_id = t->req_id;
    req->total_len = total_len;
    if (addrlen > 0) {
        req->addrlen = addrlen;
        memcpy(&req->addr, addr, addrlen);
    }

    mattx_dbg("[RPC] Thread %d: sendmsg(fd=%d, %zu of %zu bytes) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, chunk, total_len, t->req_id);

    ret = -EINTR;
    if (mattx_comm_send(link, MATTX_MSG_SYS_SENDMSG_REQ, req, sizeof(*req) + chunk) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: SENDMSG_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands
    // back the bytes if the home node had already sent them; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret > (long)chunk)
            ret = -EIO;         // more than we sent: protocol error
    }

done:
    mattx_ticket_del(t);
    kvfree(req);
    return ret;
}

// ONE message (tw->msg): the bytes sent, or -errno. Shared by sendmsg() and, per datagram, by sendmmsg().
static long mattx_sendmsg_do(struct mattx_sendmsg_tw *tw) {
    struct sockaddr_storage addr;
    struct user_msghdr umsg;
    struct iovec *iovs = NULL;
    size_t total_len = 0;
    size_t total = 0;
    int addrlen = 0;
    long ret = -EINTR;
    size_t i;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    if (copy_from_user(&umsg, tw->msg, sizeof(umsg))) {
        ret = -EFAULT;
        goto out;
    }
    if (umsg.msg_iovlen > UIO_MAXIOV) {
        ret = -EMSGSIZE;
        goto out;
    }
    if (umsg.msg_iovlen) {
        iovs = kmalloc_array(umsg.msg_iovlen, sizeof(*iovs), GFP_KERNEL);
        if (!iovs) {
            ret = -ENOMEM;
            goto out;
        }
        if (copy_from_user(iovs, umsg.msg_iov, umsg.msg_iovlen * sizeof(*iovs))) {
            ret = -EFAULT;
            goto out;
        }
    }
    for (i = 0; i < umsg.msg_iovlen; i++) {
        if (check_add_overflow(total_len, iovs[i].iov_len, &total_len)) {
            ret = -EINVAL;
            goto out;
        }
    }
    total_len = min_t(size_t, total_len, MAX_RW_COUNT);

    if (umsg.msg_name) {
        if (umsg.msg_namelen < 0 || umsg.msg_namelen > (int)sizeof(addr)) {
            ret = -EINVAL;
            goto out;
        }
        if (umsg.msg_namelen > 0) {
            if (copy_from_user(&addr, umsg.msg_name, umsg.msg_namelen)) {
                ret = -EFAULT;
                goto out;
            }
            addrlen = umsg.msg_namelen;
        }
    }

    mattx_dbg("[RPC] Thread %d: sendmsg(fd=%d) of %zu bytes across %zu iovecs (name %d, control %zu)\n",
              current->pid, tw->remote_fd, total_len, (size_t)umsg.msg_iovlen, addrlen,
              umsg.msg_control ? (size_t)umsg.msg_controllen : 0);
    if (umsg.msg_control && umsg.msg_controllen)
        mattx_dbg("[RPC] Thread %d: sendmsg control data ignored (ancillary data / SCM_RIGHTS are not carried)\n", current->pid);

    do {
        size_t chunk = min_t(size_t, total_len - total, MATTX_SEND_CHUNK);
        long r = mattx_sendmsg_one(tw, iovs, umsg.msg_iovlen, &addr, addrlen, total_len, chunk, total);

        if (r < 0) {
            if (r == -EPIPE && !(tw->flags & MSG_NOSIGNAL))
                send_sig(SIGPIPE, current, 0);  // the SIGPIPE of the real sendmsg goes to the sending thread
            ret = total ? (long)total : r;      // bytes already sent win over the error
            goto out;
        }
        total += r;
        if ((size_t)r < chunk)
            break;                              // short: non-blocking socket, full buffer, nothing more fits
    } while (total < total_len);

    ret = total;
    mattx_dbg("[RPC] Illusion Complete! sendmsg on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    kfree(iovs);
    return ret;
}

static void mattx_sendmsg_tw_fn(struct callback_head *cb) {
    struct mattx_sendmsg_tw *tw = container_of(cb, struct mattx_sendmsg_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);

    regs->ax = mattx_ticket_errno(mattx_sendmsg_do(tw));    // 0037a
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_OUT_BITS);    // 0079
    kfree(tw);
}

static int ret_handler_msg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct msg_kretprobe_data *data = (struct msg_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;
    if (!data->is_ghost) return 0;
    // 0141: put the fd back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = (unsigned long)data->fd;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        // --- FIXED: Use strstr to safely identify the syscall! ---
        bool is_sendmsg = strstr(get_kretprobe(ri)->kp.symbol_name, "sendmsg") != NULL;

        if (is_sendmsg && real_task_work_add) {
            struct mattx_sendmsg_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_sendmsg_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->msg = (struct user_msghdr __user *)data->msg;
                tw->flags = data->flags;

                mattx_dbg("[HOOK] Intercepted sendmsg(fd=%d). Thread %d waits on its own ticket...\n", data->fd, current->pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the rpc
        // worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            spin_lock(&guest_lock);
            for (int i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            
            if (is_sendmsg) rpc->is_sendmsg = true;
            else rpc->is_recvmsg = true;

            rpc->remote_fd = data->remote_fd;
            rpc->msg_ptr = data->msg;
            rpc->flags = data->flags;

            // --- FIXED: The Silent Ninja speaks! ---
            mattx_dbg("[HOOK] Intercepted %s(fd=%d). Freezing Surrogate %d (fallback)...\n",
                   rpc->is_sendmsg ? "sendmsg" : "recvmsg", data->fd, current->pid);

            regs->ax = -EINTR;
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- SENDMMSG HOOK ---
/*
 * sendmmsg() on a socket that lives on the home node (issue #67, P3). glibc's resolver sends its DNS queries with it
 * (A and AAAA in one call), so a Surrogate resolving a name used to hit the Ghost FD with a real syscall. Same pattern
 * as sendmsg(): the sabotaged call returns to user mode, and the task_work of the calling thread sends every
 * datagram (mattx_sendmsg_do() -> SENDMSG_REQ on a ticket of its own), stores each msg_len in the user's mmsghdr and
 * returns the number of datagrams, like __sys_sendmmsg(): an error is only reported if nothing was sent. No new
 * message. Without the task_work resolver the call is not intercepted (nothing to fall back to).
 * NOT carried: ancillary data, like sendmsg().
 */
static struct kretprobe sendmmsg_kprobe;

struct mmsg_kretprobe_data { int fd; struct mmsghdr __user *mmsg; unsigned int vlen; int flags; bool is_ghost; int remote_fd; };

static int entry_handler_sendmmsg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct mmsg_kretprobe_data *data = (struct mmsg_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->is_ghost = false;
    if (real_task_work_add && is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (is_wormhole_fd(data->fd, &data->remote_fd)) {
            data->is_ghost = true;
            data->mmsg = (struct mmsghdr __user *)sys_regs->si;
            data->vlen = (unsigned int)sys_regs->dx;
            data->flags = (int)sys_regs->r10;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

struct mattx_sendmmsg_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    struct mmsghdr __user *mmsg;
    unsigned int vlen;
    int flags;
};

static void mattx_sendmmsg_tw_fn(struct callback_head *cb) {
    struct mattx_sendmmsg_tw *tw = container_of(cb, struct mattx_sendmmsg_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    // The per-message part of sendmsg(): everything but the message itself is the same for every datagram
    struct mattx_sendmsg_tw one = { .orig_pid = tw->orig_pid, .home_node = tw->home_node,
                                    .remote_fd = tw->remote_fd, .flags = tw->flags };
    unsigned int vlen = min_t(unsigned int, tw->vlen, UIO_MAXIOV);
    unsigned int done = 0;
    long err = 0;

    mattx_dbg("[RPC] Thread %d: sendmmsg(fd=%d) of %u datagrams\n", current->pid, tw->remote_fd, vlen);

    while (done < vlen) {
        struct mmsghdr __user *entry = tw->mmsg + done;
        long r;

        one.msg = (struct user_msghdr __user *)&entry->msg_hdr;
        r = mattx_sendmsg_do(&one);
        if (r < 0) {
            err = r;
            break;
        }
        if (put_user((unsigned int)r, &entry->msg_len)) {
            err = -EFAULT;
            break;
        }
        done++;
        cond_resched();
    }

    // Like __sys_sendmmsg(): the datagrams sent win over the error that stopped the loop
    regs->ax = done ? (long)done : mattx_ticket_errno(err);     // 0037a
    mattx_dbg("[RPC] Illusion Complete! sendmmsg on Ghost FD sent %u datagrams, returned %ld (thread %d)\n",
              done, (long)regs->ax, current->pid);
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_OUT_BITS);    // 0079
    kfree(tw);
}

static int ret_handler_sendmmsg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct mmsg_kretprobe_data *data = (struct mmsg_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;
    struct mattx_sendmmsg_tw *tw;

    if (!data->is_ghost) return 0;
    // 0141: put the fd back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = (unsigned long)data->fd;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !real_task_work_add) return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) return 0;
    init_task_work(&tw->cb, mattx_sendmmsg_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->mmsg = data->mmsg;
    tw->vlen = data->vlen;
    tw->flags = data->flags;

    mattx_dbg("[HOOK] Intercepted sendmmsg(fd=%d, vlen=%u). Thread %d waits on its own tickets...\n", data->fd, data->vlen, current->pid);
    // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}

// --- RECVMSG HOOK ---
/*
 * recvmsg() on a socket that lives on the home node: the thread that called it waits for the reply on
 * its own ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode. Same
 * pattern as the wormhole read() and recvfrom(): only this thread sleeps, the other threads of the
 * process keep running, and the reply is matched by req_id, not through a slot shared by the process.
 *
 * Carried: the data (msg_iov is flattened, scattered back into the iovecs here), the source address
 * (msg_name / msg_namelen) and msg_flags. NOT carried (yet): ancillary data (msg_control, SCM_RIGHTS):
 * msg_controllen is reset to 0 and the home node reports MSG_CTRUNC if a control message was queued.
 */
struct recvmsg_kretprobe_data {
    int fd;
    struct user_msghdr __user *msg;
    int flags;
    bool is_ghost;
    int remote_fd;
};

static struct kretprobe recvmsg_kprobe;

static int entry_handler_recvmsg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct recvmsg_kretprobe_data *data = (struct recvmsg_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->is_ghost = false;
    if (is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (is_wormhole_fd(data->fd, &data->remote_fd)) {
            data->is_ghost = true;
            data->msg = (struct user_msghdr __user *)sys_regs->si;
            data->flags = (int)sys_regs->dx;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

struct mattx_recvmsg_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    struct user_msghdr __user *msg;
    int flags;
};

// Scatters n bytes to the user iovecs, starting off bytes into them
static int mattx_recvmsg_scatter(const struct iovec *iovs, size_t iovlen, size_t off, const char *src, size_t n)
{
    size_t i;

    for (i = 0; i < iovlen && n; i++) {
        size_t len = iovs[i].iov_len;
        size_t c;

        if (off >= len) {
            off -= len;
            continue;
        }
        c = min_t(size_t, len - off, n);
        if (copy_to_user((char __user *)iovs[i].iov_base + off, src, c))
            return -EFAULT;
        src += c;
        n -= c;
        off = 0;
    }
    return 0;
}

// One request of at most 4096 bytes: the bytes (or -errno) the home node received, already scattered into
// the user iovecs at off. *meta gets the source address and msg_flags. -EINTR when interrupted before
// anything arrived.
static long mattx_recvmsg_one(struct mattx_recvmsg_tw *tw, const struct iovec *iovs, size_t iovlen,
                              size_t chunk, size_t off, int flags, bool want_addr, size_t namelen,
                              struct mattx_recvmsg_blob *meta)
{
    struct mattx_sys_recvmsg_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        return -EIO;

    // The ticket carries [addrlen][msg_flags][sockaddr][data]: a bigger reply is a protocol error
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(*meta) + chunk);
    if (!t)
        return -ENOMEM;

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.flags = flags;
    req.addrlen = want_addr ? (int)namelen : 0;
    req.datalen = chunk;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: recvmsg(fd=%d, %zu) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, chunk, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_RECVMSG_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: RECVMSG_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the bytes if the home node had already received them; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0) {
            if (!t->data || t->data_len < sizeof(*meta)) {
                ret = -EIO;
            } else {
                size_t n = ret > 0 ? min_t(size_t, ret, t->data_len - sizeof(*meta)) : 0;   // MSG_TRUNC: ret can be the real datagram length

                memcpy(meta, t->data, sizeof(*meta));
                if (n && mattx_recvmsg_scatter(iovs, iovlen, off, (const char *)t->data + sizeof(*meta), n))
                    ret = -EFAULT;
            }
        }
    }

done:
    mattx_ticket_del(t);
    return ret;
}

// ONE message (tw->msg, tw->flags): the bytes received, or -errno. Shared by recvmsg() and, per datagram, recvmmsg().
static long mattx_recvmsg_do(struct mattx_recvmsg_tw *tw) {
    struct mattx_recvmsg_blob meta;
    struct user_msghdr umsg;
    struct iovec *iovs = NULL;
    int flags = tw->flags & MATTX_RECVMSG_FLAGS;
    // MSG_WAITALL may ask for more than one request carries (4096 bytes): ask chunk by chunk
    bool waitall = (flags & MSG_WAITALL) && !(flags & MSG_PEEK);
    bool want_addr;
    size_t total_len = 0;
    size_t total = 0;
    long ret = -EINTR;
    size_t i;

    // The ticket data is [addrlen][msg_flags][sockaddr][data]: that is the reply from addrlen on
    BUILD_BUG_ON(offsetof(struct mattx_sys_recvmsg_reply, data) - offsetof(struct mattx_sys_recvmsg_reply, addrlen)
                 != offsetof(struct mattx_recvmsg_blob, data));
    BUILD_BUG_ON(offsetof(struct mattx_sys_recvmsg_reply, msg_flags) - offsetof(struct mattx_sys_recvmsg_reply, addrlen)
                 != offsetof(struct mattx_recvmsg_blob, msg_flags));
    BUILD_BUG_ON(offsetof(struct mattx_sys_recvmsg_reply, addr) - offsetof(struct mattx_sys_recvmsg_reply, addrlen)
                 != offsetof(struct mattx_recvmsg_blob, addr));

    memset(&meta, 0, sizeof(meta));

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    if (tw->flags & MSG_ERRQUEUE) {     // needs ancillary data: not carried
        mattx_dbg("[RPC] Thread %d: recvmsg(MSG_ERRQUEUE) is not supported on a Ghost FD\n", current->pid);
        ret = -EOPNOTSUPP;
        goto out;
    }

    if (copy_from_user(&umsg, tw->msg, sizeof(umsg))) {
        ret = -EFAULT;
        goto out;
    }
    if (umsg.msg_iovlen > UIO_MAXIOV) {
        ret = -EMSGSIZE;
        goto out;
    }
    if (umsg.msg_iovlen) {
        iovs = kmalloc_array(umsg.msg_iovlen, sizeof(*iovs), GFP_KERNEL);
        if (!iovs) {
            ret = -ENOMEM;
            goto out;
        }
        if (copy_from_user(iovs, umsg.msg_iov, umsg.msg_iovlen * sizeof(*iovs))) {
            ret = -EFAULT;
            goto out;
        }
    }
    for (i = 0; i < umsg.msg_iovlen; i++) {
        if (check_add_overflow(total_len, iovs[i].iov_len, &total_len)) {
            ret = -EINVAL;
            goto out;
        }
    }
    total_len = min_t(size_t, total_len, MAX_RW_COUNT);
    want_addr = umsg.msg_name && umsg.msg_namelen > 0;

    mattx_dbg("[RPC] Thread %d: recvmsg(fd=%d) wants up to %zu bytes across %zu iovecs (name %d, control %zu)\n",
              current->pid, tw->remote_fd, total_len, (size_t)umsg.msg_iovlen, want_addr ? umsg.msg_namelen : 0,
              umsg.msg_control ? (size_t)umsg.msg_controllen : 0);
    if (umsg.msg_control && umsg.msg_controllen)
        mattx_dbg("[RPC] Thread %d: recvmsg control buffer ignored (ancillary data / SCM_RIGHTS are not carried)\n", current->pid);

    // 0054a: a peek is ONE request (see mattx_recvfrom_tw_fn): a peek of more than 4096 bytes stays short
    if ((flags & MSG_PEEK) && total_len > 4096)
        mattx_dbg("[RPC] Thread %d: recvmsg(MSG_PEEK) of %zu bytes is limited to 4096 (one request)\n", current->pid, total_len);

    do {
        size_t chunk = min_t(size_t, total_len - total, 4096);
        long r = mattx_recvmsg_one(tw, iovs, umsg.msg_iovlen, chunk, total, flags, want_addr, umsg.msg_namelen, &meta);

        if (r < 0) {
            ret = total ? (long)total : r;      // bytes already in the user buffer win over the error
            break;
        }
        total += r;
        ret = total;
        if ((size_t)r < chunk)
            break;                              // EOF, a datagram, a non-blocking socket: short is final
    } while (waitall && total < total_len);

    // The rest of the msghdr, like the kernel's own recvmsg(): only after a successful receive
    if (ret >= 0) {
        if (want_addr) {
            int alen = min_t(int, max_t(int, meta.addrlen, 0), (int)sizeof(meta.addr));
            size_t clen = min_t(size_t, alen, umsg.msg_namelen);

            if ((clen && copy_to_user(umsg.msg_name, &meta.addr, clen)) ||
                put_user(alen, &tw->msg->msg_namelen))
                ret = -EFAULT;
        }
        if (ret >= 0 && umsg.msg_control && umsg.msg_controllen && put_user(0, &tw->msg->msg_controllen))
            ret = -EFAULT;
        if (ret >= 0 && put_user((unsigned int)meta.msg_flags, &tw->msg->msg_flags))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Illusion Complete! recvmsg on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    kfree(iovs);
    return ret;
}

static void mattx_recvmsg_tw_fn(struct callback_head *cb) {
    struct mattx_recvmsg_tw *tw = container_of(cb, struct mattx_recvmsg_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);

    regs->ax = mattx_ticket_errno(mattx_recvmsg_do(tw));    // 0037a
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_IN_BITS);    // 0079
    kfree(tw);
}

static int ret_handler_recvmsg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct recvmsg_kretprobe_data *data = (struct recvmsg_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_ghost) return 0;
    // 0141: put the fd back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = (unsigned long)data->fd;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        if (real_task_work_add) {
            struct mattx_recvmsg_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_recvmsg_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->msg = data->msg;
                tw->flags = data->flags;

                mattx_dbg("[HOOK] Intercepted recvmsg(fd=%d). Thread %d waits on its own ticket...\n", data->fd, current->pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, the
        // rpc worker polls the per-guest slot). The home node answers with req_id 0 then.
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC);
        if (rpc) {
            spin_lock(&guest_lock);
            for (i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == current->tgid) {
                    guest_registry[i].rpc_done = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);

            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;

            rpc->is_recvmsg = true;
            rpc->remote_fd = data->remote_fd;
            rpc->msg_ptr = (struct msghdr __user *)data->msg;
            rpc->flags = data->flags;

            mattx_dbg("[HOOK] Intercepted recvmsg(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, current->pid);
            regs->ax = -EINTR;
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- RECVMMSG HOOK ---
/*
 * recvmmsg() on a socket that lives on the home node (issue #67, P3). glibc's resolver reads its DNS answers with it,
 * after sending the queries with sendmmsg(). Same pattern as recvmsg(): the sabotaged call returns to user mode and
 * the task_work of the calling thread receives every datagram (mattx_recvmsg_do() -> RECVMSG_REQ on a ticket of its
 * own), stores each msg_len in the user's mmsghdr and returns the number of datagrams. No new message.
 * Semantics of __sys_recvmmsg(): vlen is capped at UIO_MAXIOV; MSG_WAITFORONE blocks for the first datagram only
 * (MSG_DONTWAIT is added after it); the timeout is checked only BETWEEN datagrams (it does not interrupt a blocked
 * receive, as documented in recvmmsg(2)); a datagram with MSG_OOB ends the loop; an error is only returned if nothing
 * was received. Not reproduced: the sk_err re-arm after a late error (the socket lives on the home node).
 * NOT carried: ancillary data (as for recvmsg), MSG_ERRQUEUE (-EOPNOTSUPP per message), recvmmsg_time32.
 * Without the task_work resolver the call is not intercepted.
 */
static struct kretprobe recvmmsg_kprobe;

struct recvmmsg_kretprobe_data {
    int fd;
    struct mmsghdr __user *mmsg;
    unsigned int vlen;
    int flags;
    struct __kernel_timespec __user *timeout;
    bool is_ghost;
    int remote_fd;
};

static int entry_handler_recvmmsg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct recvmmsg_kretprobe_data *data = (struct recvmmsg_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->is_ghost = false;
    if (real_task_work_add && is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (is_wormhole_fd(data->fd, &data->remote_fd)) {
            data->is_ghost = true;
            data->mmsg = (struct mmsghdr __user *)sys_regs->si;
            data->vlen = (unsigned int)sys_regs->dx;
            data->flags = (int)sys_regs->r10;
            data->timeout = (struct __kernel_timespec __user *)sys_regs->r8;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

struct mattx_recvmmsg_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    struct mmsghdr __user *mmsg;
    unsigned int vlen;
    int flags;
    struct __kernel_timespec __user *timeout;
};

static void mattx_recvmmsg_tw_fn(struct callback_head *cb) {
    struct mattx_recvmmsg_tw *tw = container_of(cb, struct mattx_recvmmsg_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    // The per-message part of recvmsg(): everything but the message and the flags is the same for every datagram
    struct mattx_recvmsg_tw one = { .orig_pid = tw->orig_pid, .home_node = tw->home_node, .remote_fd = tw->remote_fd };
    unsigned int vlen = min_t(unsigned int, tw->vlen, UIO_MAXIOV);
    int flags = tw->flags & ~MSG_WAITFORONE;
    bool waitforone = tw->flags & MSG_WAITFORONE;
    struct __kernel_timespec ts;
    u64 deadline_ns = 0;
    unsigned int done = 0;
    long err = 0;

    if (tw->timeout) {
        if (copy_from_user(&ts, tw->timeout, sizeof(ts))) {
            regs->ax = -EFAULT;
            goto out;
        }
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= NSEC_PER_SEC) {
            regs->ax = -EINVAL;
            goto out;
        }
        deadline_ns = ktime_get_ns() + (u64)ts.tv_sec * NSEC_PER_SEC + ts.tv_nsec;
    }

    mattx_dbg("[RPC] Thread %d: recvmmsg(fd=%d) of up to %u datagrams%s\n", current->pid, tw->remote_fd, vlen,
              tw->timeout ? " (with timeout)" : "");

    while (done < vlen) {
        struct mmsghdr __user *entry = tw->mmsg + done;
        unsigned int msg_flags = 0;
        long r;

        one.msg = (struct user_msghdr __user *)&entry->msg_hdr;
        one.flags = flags;
        r = mattx_recvmsg_do(&one);
        if (r < 0) {
            err = r;
            break;
        }
        if (put_user((unsigned int)r, &entry->msg_len)) {
            err = -EFAULT;
            break;
        }
        done++;
        if (waitforone)
            flags |= MSG_DONTWAIT;              // only the first datagram may block
        if (tw->timeout && ktime_get_ns() >= deadline_ns)
            break;                              // like the kernel: checked between datagrams only
        if (!get_user(msg_flags, &entry->msg_hdr.msg_flags) && (msg_flags & MSG_OOB))
            break;                              // out of band data: return right away
        cond_resched();
    }

    // Like __sys_recvmmsg(): the datagrams received win over the error that stopped the loop
    regs->ax = done ? (long)done : mattx_ticket_errno(err);     // 0037a
    mattx_dbg("[RPC] Illusion Complete! recvmmsg on Ghost FD received %u datagrams, returned %ld (thread %d)\n",
              done, (long)regs->ax, current->pid);
out:
    mattx_gpoll_consume(tw->orig_pid, tw->remote_fd, MATTX_POLL_IN_BITS);    // 0079
    kfree(tw);
}

static int ret_handler_recvmmsg(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct recvmmsg_kretprobe_data *data = (struct recvmmsg_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;
    struct mattx_recvmmsg_tw *tw;

    if (!data->is_ghost) return 0;
    // 0141: put the fd back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = (unsigned long)data->fd;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node == -1 || !real_task_work_add) return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) return 0;
    init_task_work(&tw->cb, mattx_recvmmsg_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->mmsg = data->mmsg;
    tw->vlen = data->vlen;
    tw->flags = data->flags;
    tw->timeout = data->timeout;

    mattx_dbg("[HOOK] Intercepted recvmmsg(fd=%d, vlen=%u). Thread %d waits on its own tickets...\n", data->fd, data->vlen, current->pid);
    // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME))
        kfree(tw);
    return 0;
}


// --- BATCH 1: LOCAL SPOOFERS (Zero Latency) ---
static struct kretprobe getpid_kprobe;
static struct kretprobe gettid_kprobe;

static int entry_handler_getpid(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }
static int ret_handler_getpid(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                regs->ax = guest_registry[i].orig_pid; // Spoof the PID instantly!
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
    return 0;
}

/*
 * gettid() of a Surrogate's thread.
 *
 * getpid() is spoofed to the original (home node) PID, which is right for the one number
 * every thread shares. gettid() used to reuse that handler, so EVERY thread reported the
 * original PID as its TID: threads created after the migration (all of them, in the
 * mattx#9 case) were indistinguishable from the main thread and from each other.
 * pthread_cancel()/pthread_kill() then did tgkill(pid, tid) with the main thread's TID and
 * signalled the main thread instead of the target, so pthread_cancel() never reached its
 * thread and pthread_join() waited on its futex forever.
 *
 * Threads that were part of the migrated Gang have a home-node TID in the translation map,
 * and that is what they get back. Threads created afterwards have no home TID, so they keep
 * their real local TID, which is unique; entry_handler_tgkill() passes it through.
 */
static int ret_handler_gettid(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                for (int j = 0; j < guest_registry[i].thread_count; j++) {
                    if (guest_registry[i].local_tids[j] == current->pid) {
                        regs->ax = guest_registry[i].orig_tids[j];
                        break;
                    }
                }
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
    return 0;
}

/*
 * 0097: MattX resumes what it froze with SIGCONT, and a program with a SIGCONT handler ran it at every migration and
 * recall (a thread that blocks SIGCONT kept it pending). prepare_signal() wakes the threads first and queues nothing
 * if the signal is ignored, which SIG_DFL is for SIGCONT. So for a send of mattx_wake() the handler and the blocked
 * bit of the target are cleared around __send_signal_locked(), which runs under siglock as a whole: the program never
 * sees it. A ptraced task still gets the signal, and a missed probe means the old behaviour.
 */
static DEFINE_PER_CPU(struct task_struct *, mattx_wake_target);

void mattx_wake(struct task_struct *t)
{
    preempt_disable();
    this_cpu_write(mattx_wake_target, t);
    send_sig(SIGCONT, t, 0);
    this_cpu_write(mattx_wake_target, NULL);
    preempt_enable();
}

struct mattx_wake_saved {
    struct task_struct *task;
    __sighandler_t handler;
    bool blocked;
    bool real_blocked;
};

static struct kretprobe send_signal_wake_kretprobe;

static int entry_handler_mattx_wake(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct mattx_wake_saved *saved = (struct mattx_wake_saved *)ri->data;
    struct task_struct *t = (struct task_struct *)regs->dx;

    if ((int)regs->di != SIGCONT || !t || this_cpu_read(mattx_wake_target) != t)
        return 1;                       // not ours: no return handler

    saved->task = t;
    saved->handler = t->sighand->action[SIGCONT - 1].sa.sa_handler;
    saved->blocked = sigismember(&t->blocked, SIGCONT);
    saved->real_blocked = sigismember(&t->real_blocked, SIGCONT);
    t->sighand->action[SIGCONT - 1].sa.sa_handler = SIG_DFL;
    sigdelset(&t->blocked, SIGCONT);
    sigdelset(&t->real_blocked, SIGCONT);
    mattx_dbg("[WAKE] Waking PID %d without a SIGCONT for the program\n", t->pid);
    return 0;
}

static int ret_handler_mattx_wake(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct mattx_wake_saved *saved = (struct mattx_wake_saved *)ri->data;
    struct task_struct *t = saved->task;

    t->sighand->action[SIGCONT - 1].sa.sa_handler = saved->handler;
    if (saved->blocked)
        sigaddset(&t->blocked, SIGCONT);
    if (saved->real_blocked)
        sigaddset(&t->real_blocked, SIGCONT);
    return 0;
}

/*
 * Signals a Surrogate sends to its own thread group (pthread_cancel/pthread_kill -> tgkill,
 * kill(getpid(), ...)) carry the REAL local PID in si_pid, but the Surrogate sees the
 * spoofed home-node PID from getpid(). glibc's SIGCANCEL handler (sigcancel_handler) only
 * acts when si_pid == getpid(): with the mismatch it silently ignores the cancellation, the
 * target thread keeps running, and pthread_join() on it waits on its futex forever
 * (mattx#9 -- seen with threadtest, which cancel()s and join()s its worker threads).
 * Rewrite si_pid to the spoofed PID right before the signal is queued, so the Surrogate
 * observes the same PID everywhere.
 *
 * __send_signal_locked() runs under sighand->siglock with interrupts off, so guest_lock is
 * only trylock'ed (it is also taken in paths that go on to send signals); on contention the
 * signal is left untouched.
 */
static struct kprobe send_signal_kprobe;

/*
 * 0095: a Deputy is frozen with SIGSTOP and must stay frozen while its process runs on another node. SIGCONT cannot be
 * blocked or ignored: the kernel wakes the stopped threads when the signal is SENT (prepare_signal(), the first thing
 * __send_signal_locked() does). So for a Deputy (and a process that is being moved) __send_signal_locked() is not
 * executed at all: the sender sees success, nothing is woken and nothing is queued. MattX itself wakes with
 * send_sig(SIGCONT, t, 0) = SEND_SIG_NOINFO, which passes; kill(), fg, sudo, systemd and the SIGHUP + SIGCONT of an
 * orphaned process group (SEND_SIG_PRIV) do not.
 */
static noinline int mattx_signal_dropped(void)
{
    return 0;                   // what __send_signal_locked() returns for a signal it has dealt with
}

// Called under siglock with interrupts off: no lock, a plain read of a small table
static bool mattx_process_is_frozen_by_us(pid_t tgid)
{
    int i, n = min_t(int, READ_ONCE(export_count), MAX_GUESTS);

    if (READ_ONCE(mattx_moving_tgid) == tgid)
        return true;
    for (i = 0; i < n; i++)
        if (READ_ONCE(export_registry[i].orig_pid) == tgid)
            return true;
    return false;
}

// Its presence keeps the probe from being jump-optimized: an optimized probe ignores a changed regs->ip
static void post_handler_send_signal(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
}

static int pre_handler_send_signal(struct kprobe *p, struct pt_regs *regs) {
    struct kernel_siginfo *info = (struct kernel_siginfo *)regs->si;
    struct task_struct *t = (struct task_struct *)regs->dx;
    int i;

    if ((int)regs->di == SIGCONT && info != SEND_SIG_NOINFO && t && mattx_process_is_frozen_by_us(t->tgid)) {
        mattx_dbg("[GUARD] SIGCONT from %s (PID %d) for PID %d dropped: it is frozen while it runs elsewhere\n",
                  current->comm, current->pid, t->tgid);
        regs->ip = (unsigned long)mattx_signal_dropped;     // return to the caller without sending
        return 1;
    }

    if ((unsigned long)info <= 2 || !t)            /* SEND_SIG_NOINFO / SEND_SIG_PRIV */
        return 0;
    if (info->si_code != SI_TKILL && info->si_code != SI_USER)
        return 0;
    if (t->tgid != current->tgid)                  /* only a thread signalling its own group */
        return 0;
    if (!spin_trylock(&guest_lock))
        return 0;
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            if (info->si_pid == task_tgid_nr(current))
                info->si_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    return 0;
}

/*
 * THE FUNERAL RECORDER (VM2): the real fate of a Surrogate.
 *
 * Every way a thread group dies ends in do_group_exit(): exit_group() calls it with the exit code already shifted
 * into the wait-status position ((code & 0xff) << 8), and get_signal() calls it with the number of the fatal signal
 * (the core-dump bit is already in group_exit_code when it dumped). Both are the raw wait status the parent would
 * see. It is recorded in the registry entry of the guest, so the Guest Watcher can send it home instead of a blind 0
 * (the Deputy then dies the same way: mattx_deputy_funeral() in mattx_guest.c).
 *
 * This runs in the dying thread in atomic context: it must not sleep, so it only records the status and rings the
 * bell (mattx_watcher_kick()). The funeral itself stays with the Guest Watcher: Funeral Flush first, PROCESS_EXIT
 * second, so the parent of the Deputy can never wake up before the dirty DSM pages are home.
 *
 * If another thread of the group already started the exit, do_group_exit() takes ITS status and ignores the
 * argument, and so do we. The first status that is recorded wins.
 */
static struct kprobe do_group_exit_kprobe;

/*
 * 0041b: THE BLACK BOX (VM1): the real fate of a process that was recalled home.
 *
 * The Funeral Recorder above only knows Surrogates (guest_registry on the remote node). Once a process is home again
 * it runs natively, and when it dies there -- killed by a signal that the kernel raised itself (a failed FPU restore,
 * a bad page) or by its own exit_group() -- not a single MattX line said so: the parent just saw it vanish
 * ("[Master] Worker finished" in threadtest). A recalled process is entered here by mattx_homecomer_register()
 * when it wakes up at home; do_group_exit() sees every way a thread group dies (exit_group() with (code & 0xff) << 8,
 * get_signal() with the number of the fatal signal), so the first death of a homecomer is logged with its wait
 * status and the user-space RIP/RSP it died at. The entry is dropped when it fires. A small ring is enough: it
 * only has to survive until the process dies, and a recycled slot just forgets the oldest homecomer.
 */
#define MATTX_HOMECOMERS 64
static pid_t mattx_homecomers[MATTX_HOMECOMERS];
static atomic_t mattx_homecomer_next = ATOMIC_INIT(0);

void mattx_homecomer_register(pid_t tgid) {
    unsigned int slot = (unsigned int)atomic_inc_return(&mattx_homecomer_next) % MATTX_HOMECOMERS;
    int i;

    // a process that is recalled again is already in the ring: do not enter it twice
    for (i = 0; i < MATTX_HOMECOMERS; i++)
        if (READ_ONCE(mattx_homecomers[i]) == tgid)
            return;
    WRITE_ONCE(mattx_homecomers[slot], tgid);
}

static bool mattx_homecomer_take(pid_t tgid) {
    int i;

    for (i = 0; i < MATTX_HOMECOMERS; i++)
        if (READ_ONCE(mattx_homecomers[i]) == tgid && cmpxchg(&mattx_homecomers[i], tgid, 0) == tgid)
            return true;
    return false;
}

/*
 * 0043: THE BLACK BOX STACK PEEK (VM1): who killed the recalled process?
 *
 * The Black Box line above is written by the FIRST thread of the group that reaches do_group_exit(). That is not
 * necessarily the thread that raised the signal: a core-dumping signal (SIGABRT, SIGSEGV, ...) makes the raising
 * thread kill all the others (zap_threads()) and a victim can get there first -- its RIP/RSP are those of a bystander.
 *
 * do_coredump() is called by the thread that dequeued the fatal signal, before anybody is killed. For a recalled
 * process (still in the Black Box ring: peek, do NOT take) we log, from the raising thread:
 *   - the signal, si_code, si_pid and the user RIP/RSP/RAX/ORIG_AX
 *   - every other thread of the gang with state, RIP/RSP/RAX/ORIG_AX (those of a thread that is running right now
 *     are only the values of its last kernel entry)
 *   - the top of the user stack and every word of the next 2 KB that points into an EXECUTABLE VMA: a poor man's
 *     backtrace (return addresses plus stale ones). After a recall the VMAs are anonymous, so the offset is
 *     relative to the VMA start; the library base follows from the VMA list of the return pipeline in the VM2 log.
 * It runs in a kprobe (atomic): trylock only, no sleeping, no faulting user copies.
 */
#define MATTX_PEEK_TOP      4
#define MATTX_PEEK_WORDS    256
#define MATTX_PEEK_HITS     24

static struct kprobe do_coredump_kprobe;
static bool do_coredump_kprobe_ok;

static bool mattx_homecomer_peek(pid_t tgid) {
    int i;

    for (i = 0; i < MATTX_HOMECOMERS; i++)
        if (READ_ONCE(mattx_homecomers[i]) == tgid)
            return true;
    return false;
}

/*
 * 0045: what does the kernel think of the rseq registration of the raising thread, and is its area reachable?
 * Since glibc 2.35 every thread registers a struct rseq (in its TLS) with the kernel. On each return to user
 * space the kernel writes the CPU id into it; when that fails (fault it cannot resolve, bad rseq_cs) the thread
 * gets a forced SIGSEGV with si_code SI_KERNEL (seen after a recall: ftrace stack force_sig <-
 * rseq_slowpath_update_usr). The registration is per-task kernel state that MattX does not touch.
 * Logging only: nofault reads, trylock'd mmap lock held by the caller, nothing is changed or faulted in.
 */
#ifdef CONFIG_RSEQ
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define MATTX_RSEQ_PTR(t)   ((t)->rseq.usrptr)
#define MATTX_RSEQ_LEN(t)   ((t)->rseq.len)
#define MATTX_RSEQ_SIG(t)   ((t)->rseq.sig)
#else
#define MATTX_RSEQ_PTR(t)   ((t)->rseq)
#define MATTX_RSEQ_LEN(t)   ((t)->rseq_len)
#define MATTX_RSEQ_SIG(t)   ((t)->rseq_sig)
#endif

/* first 32 bytes of the uapi struct rseq (the minimum registration size), not to depend on the header */
struct mattx_rseq_user {
    u32 cpu_id_start;
    u32 cpu_id;
    u64 rseq_cs;
    u32 flags;
    u32 node_id;
    u32 mm_cid;
    u32 pad;
};
#endif

/*
 * 0045b: what do the page tables say about one user address? Same lockless walk as mattx_dsm_pte_writable() (no
 * exported symbol: pte_offset_kernel + ptep_get_lockless). The caller holds mmap_read_lock, so the VMA cannot go away;
 * a racing thread of the same mm can still change an entry under the walk - the result only feeds a log line.
 * The rseq slow path has to WRITE the area; this tells what that write needs: nothing (present + writable), a CoW /
 * dirty-tracking fault (present, read-only), or a demand fault (none / swap entry / marker).
 */
static void mattx_pte_describe(struct mm_struct *mm, unsigned long addr, char *buf, size_t len)
{
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep, pte;

    pgd = pgd_offset(mm, addr);
    if (pgd_none(*pgd) || pgd_bad(*pgd)) {
        snprintf(buf, len, "no PGD entry (needs a demand fault)");
        return;
    }
    p4d = p4d_offset(pgd, addr);
    if (p4d_none(*p4d) || p4d_bad(*p4d)) {
        snprintf(buf, len, "no P4D entry (needs a demand fault)");
        return;
    }
    pud = pud_offset(p4d, addr);
    if (pud_none(*pud)) {
        snprintf(buf, len, "no PUD entry (needs a demand fault)");
        return;
    }
    if (pud_leaf(*pud)) {
        snprintf(buf, len, "PUD huge page, %s", pud_write(*pud) ? "writable" : "read-only");
        return;
    }
    if (pud_bad(*pud)) {
        snprintf(buf, len, "bad PUD entry");
        return;
    }
    pmd = pmd_offset(pud, addr);
    if (pmd_none(*pmd)) {
        snprintf(buf, len, "no PMD entry (needs a demand fault)");
        return;
    }
    if (pmd_leaf(*pmd)) {
        snprintf(buf, len, "PMD huge page, %s%s", pmd_present(*pmd) ? "present, " : "NOT present (migration / split in flight), ",
                 pmd_write(*pmd) ? "writable" : "read-only");
        return;
    }
    if (pmd_bad(*pmd)) {
        snprintf(buf, len, "bad PMD entry");
        return;
    }
    ptep = pte_offset_kernel(pmd, addr);
    pte = ptep_get_lockless(ptep);
    if (pte_none(pte)) {
        snprintf(buf, len, "PTE none (never faulted in, or zapped: needs a demand fault)");
        return;
    }
    if (!pte_present(pte)) {
        snprintf(buf, len, "PTE NOT present (swap, migration or marker entry: needs a fault) raw 0x%lx", (unsigned long)pte_val(pte));
        return;
    }
    snprintf(buf, len, "PTE present, %s, %s, %s%s raw 0x%lx",
             pte_write(pte) ? "writable (no fault needed)" : "read-only (a write needs a CoW / dirty fault)",
             pte_dirty(pte) ? "dirty" : "clean",
             pte_special(pte) ? "SPECIAL (no struct page)" : "normal page",
             mattx_pte_uffd(pte) ? ", uffd-wp" : "", (unsigned long)pte_val(pte));
}

static void mattx_peek_rseq(struct mm_struct *mm) {
    struct task_struct *t = current;
    struct signal_struct *sig = t->signal;

    mattx_dbg("[BLACKBOX] PEEK: signals of TID %d: pending 0x%lx shared pending 0x%lx, fatal pending %d, signal flags 0x%x, group exit code 0x%x\n",
              t->pid, t->pending.signal.sig[0], sig->shared_pending.signal.sig[0],
              fatal_signal_pending(t) ? 1 : 0, READ_ONCE(sig->flags), READ_ONCE(sig->group_exit_code));

#ifdef CONFIG_RSEQ
    {
        const void __user *up = (const void __user *)MATTX_RSEQ_PTR(t);
        unsigned long addr = (unsigned long)up;
        struct mattx_rseq_user ru;
        struct vm_area_struct *vma;

        BUILD_BUG_ON(sizeof(struct mattx_rseq_user) != 32);

        if (!up) {
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: no registration in the kernel\n", t->pid);
            return;
        }
        mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: registered area 0x%lx len %u sig 0x%x\n",
                  t->pid, addr, (unsigned int)MATTX_RSEQ_LEN(t), (unsigned int)MATTX_RSEQ_SIG(t));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
        mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: kernel cache cpu_id %u mm_cid %u, event state 0x%lx\n",
                  t->pid, (unsigned int)t->rseq.ids.cpu_id, (unsigned int)t->rseq.ids.mm_cid,
                  (unsigned long)t->rseq.event.all);
#endif
        vma = find_vma(mm, addr);
        if (!vma || vma->vm_start > addr)
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: NO VMA covers the registered area\n", t->pid);
        else
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: area in VMA 0x%lx-0x%lx flags 0x%lx (%s%s, %s)\n",
                      t->pid, vma->vm_start, vma->vm_end, vma->vm_flags,
                      (vma->vm_flags & VM_READ) ? "r" : "-", (vma->vm_flags & VM_WRITE) ? "w" : "-",
                      vma->vm_file ? "file" : "anon");

        if (copy_from_user_nofault(&ru, up, sizeof(ru)))
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: area NOT readable without faulting (page absent or no access)\n", t->pid);
        else
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: user area cpu_id_start %u cpu_id %u node_id %u mm_cid %u flags 0x%x rseq_cs 0x%llx\n",
                      t->pid, ru.cpu_id_start, ru.cpu_id, ru.node_id, ru.mm_cid, ru.flags,
                      (unsigned long long)ru.rseq_cs);

        // 0045b: the rseq slow path WRITES this area and resolves a fault itself; when it cannot, it forces the SIGSEGV.
        // What would that write need?
        if (vma && vma->vm_start <= addr)
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: VMA details: maywrite %d shared %d uffd 0x%lx locked %d anon_vma %s vm_ops %ps, mm map_count %d\n",
                      t->pid, (vma->vm_flags & VM_MAYWRITE) ? 1 : 0, (vma->vm_flags & VM_SHARED) ? 1 : 0,
                      (unsigned long)(vma->vm_flags & (VM_UFFD_MISSING | VM_UFFD_WP)),
                      (vma->vm_flags & VM_LOCKED) ? 1 : 0, vma->anon_vma ? "yes" : "NO",
                      vma->vm_ops, mm->map_count);
        {
            char pte_buf[160];

            mattx_pte_describe(mm, addr, pte_buf, sizeof(pte_buf));
            mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: page tables of 0x%lx: %s\n", t->pid, addr, pte_buf);
        }
        {
            // Write probe: the SAME 4 bytes are written back with page faults disabled. Nothing changes (identical
            // value, own thread is in the kernel so nobody updates it), and no fault is ever resolved by this.
            // OK = the store needs no fault at all; FAILED = it needs a fault (the table line above says which).
            u32 same;

            if (copy_from_user_nofault(&same, up, sizeof(same)))
                mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: write probe skipped (area not readable)\n", t->pid);
            else if (copy_to_user_nofault((void __user *)up, &same, sizeof(same)))
                mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: write probe FAILED: the store needs a page fault (CoW / demand fault / no access)\n", t->pid);
            else
                mattx_dbg("[BLACKBOX] PEEK: rseq TID %d: write probe OK: same value written back without a fault\n", t->pid);
        }
    }
#else
    mattx_dbg("[BLACKBOX] PEEK: kernel built without CONFIG_RSEQ\n");
#endif
}

static int pre_handler_do_coredump(struct kprobe *p, struct pt_regs *regs) {
    const kernel_siginfo_t *si = (const kernel_siginfo_t *)regs->di;
    struct pt_regs *ur;
    struct mm_struct *mm;
    struct task_struct *t;
    unsigned long w;
    int i, hits = 0;

    if (!si || !mattx_homecomer_peek(current->tgid))
        return 0;

    ur = task_pt_regs(current);
    if (!ur)
        return 0;

    mattx_dbg("[BLACKBOX] PEEK: signal %d (si_code %d, si_pid %d) raised in TID %d (%s) of recalled TGID %d: user RIP 0x%lx RSP 0x%lx RAX 0x%lx ORIG_AX 0x%lx\n",
              si->si_signo, si->si_code, si->si_pid, current->pid, current->comm, current->tgid,
              ur->ip, ur->sp, ur->ax, ur->orig_ax);

    rcu_read_lock();
    for_each_thread(current, t) {
        struct pt_regs *tr;

        if (t == current || !READ_ONCE(t->stack))
            continue;
        tr = task_pt_regs(t);
        if (!tr)
            continue;
        mattx_dbg("[BLACKBOX] PEEK: thread TID %d state 0x%x: RIP 0x%lx RSP 0x%lx RAX 0x%lx ORIG_AX 0x%lx\n",
                  t->pid, READ_ONCE(t->__state), tr->ip, tr->sp, tr->ax, tr->orig_ax);
    }
    rcu_read_unlock();

    mm = current->mm;
    if (!mm)
        return 0;
    if (!mmap_read_trylock(mm)) {
        mattx_dbg("[BLACKBOX] PEEK: mmap lock busy, no stack peek\n");
        return 0;
    }

    for (i = 0; i < MATTX_PEEK_WORDS && hits < MATTX_PEEK_HITS; i++) {
        unsigned long addr = ur->sp + (unsigned long)i * sizeof(w);
        struct vm_area_struct *vma;

        if (copy_from_user_nofault(&w, (const void __user *)addr, sizeof(w)))
            break;
        if (i < MATTX_PEEK_TOP)
            mattx_dbg("[BLACKBOX] PEEK: [RSP+0x%x] = 0x%lx\n", i * 8, w);

        vma = find_vma(mm, w);
        if (vma && vma->vm_start <= w && (vma->vm_flags & VM_EXEC)) {
            mattx_dbg("[BLACKBOX] PEEK: [RSP+0x%x] = 0x%lx in exec VMA 0x%lx-0x%lx (+0x%lx, flags 0x%lx, %s)\n",
                      i * 8, w, vma->vm_start, vma->vm_end, w - vma->vm_start, vma->vm_flags,
                      vma->vm_file ? "file" : "anon");
            hits++;
        }
    }
    mattx_peek_rseq(mm);
    mmap_read_unlock(mm);
    return 0;
}

static int pre_handler_do_group_exit(struct kprobe *p, struct pt_regs *regs) {
    struct signal_struct *sig = current->signal;
    int status = (int)regs->di;
    bool recorded = false;
    int i;

    if (mattx_homecomer_take(current->tgid)) {
        struct pt_regs *ur = task_pt_regs(current);
        int bb_status = status;

        if (READ_ONCE(sig->flags) & SIGNAL_GROUP_EXIT)
            bb_status = READ_ONCE(sig->group_exit_code);
        mattx_dbg("[BLACKBOX] Recalled process TGID %d (%s) dies: wait status 0x%x (%s %d), seen by TID %d, %d thread(s) alive, user RIP 0x%lx RSP 0x%lx\n",
                  current->tgid, current->comm, bb_status,
                  (bb_status & 0x7f) ? "killed by signal" : "exit code", (bb_status & 0x7f) ? (bb_status & 0x7f) : ((bb_status >> 8) & 0xff),
                  current->pid, get_nr_threads(current),
                  ur ? ur->ip : 0UL, ur ? ur->sp : 0UL);
    }

    if (!READ_ONCE(guest_count))                   /* a node without guests: nothing to record */
        return 0;
    if (READ_ONCE(sig->flags) & SIGNAL_GROUP_EXIT) /* somebody else was first: that is the status */
        status = READ_ONCE(sig->group_exit_code);

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            if (!guest_registry[i].exit_status_valid) {
                guest_registry[i].exit_status = status;
                guest_registry[i].exit_status_valid = true;
                recorded = true;
            }
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (recorded) {
        mattx_dbg("[FUNERAL] Surrogate TGID %d leaves with wait status 0x%x (recorded, ringing the bell)\n", current->tgid, status);
        mattx_watcher_kick();
    }
    return 0;
}

// --- BATCH 1: WORMHOLE TUNNELERS ---
struct uname_kretprobe_data { void __user *buf; bool sabotaged; };
static struct kretprobe uname_kprobe;
static int entry_handler_uname(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct uname_kretprobe_data *data = (struct uname_kretprobe_data *)ri->data;

    data->sabotaged = false;
    // Only where the proxy can run (task_work_add resolved): without it the native uname() answers, with this node's name,
    // which is better than an -EFAULT that nothing patches any more.
    if (real_task_work_add && is_guest_process(current->tgid)) {
        data->buf = (void __user *)SYSCALL_REGS(regs)->di;
        data->sabotaged = true;
        SYSCALL_REGS(regs)->di = 0; // Sabotage!
    }
    return 0;
}

/*
 * uname() on the ticket + task_work pattern (as pipe2 in 0066, inotify_init, open, accept). The sabotaged native call
 * returns -EFAULT (the buffer pointer was replaced by NULL); the task_work of the CALLING thread asks the home node for
 * its struct new_utsname, waits on its own ticket and writes the result into the thread's registers. Before, the legacy
 * path (SIGSTOP + a worker that polls every 100 ms) left the raw -EFAULT in the registers when a recall caught the call
 * in flight: the recalled process got "OSError: [Errno 14] Bad address" from os.uname() (brainmatt/mattx#88). Now an
 * interrupted call answers -ERESTARTSYS (restarted by the kernel with the arguments put back), no SIGSTOP, no worker,
 * nothing for the recall drain to wait for. Without task_work_add (not resolvable) uname() is not proxied at all: the
 * entry hook leaves the call alone and the application gets this node's own name.
 */
struct mattx_uname_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    void __user *buf;           // the application's struct new_utsname: written by the task_work (the thread's own context)
};

/* Coverage counters of the proxied uname(), read from /sys/module/mattx/parameters/uname_*: calls proxied, calls
 * turned into -ERESTARTSYS (interrupted by a freeze/recall and restarted by the kernel), interrupted but left -EINTR. */
static atomic_long_t mattx_uname_proxied = ATOMIC_LONG_INIT(0), mattx_uname_restarted = ATOMIC_LONG_INIT(0),
                     mattx_uname_eintr = ATOMIC_LONG_INIT(0);
MATTX_COUNTER_PARAM(uname_proxied, mattx_uname_proxied);
MATTX_COUNTER_PARAM(uname_restarted, mattx_uname_restarted);
MATTX_COUNTER_PARAM(uname_eintr, mattx_uname_eintr);

static void mattx_uname_tw_fn(struct callback_head *cb) {
    struct mattx_uname_tw *tw = container_of(cb, struct mattx_uname_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_uname_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct new_utsname));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: uname() as req %u, sleeping on its own ticket...\n", current->pid, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_UNAME_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: UNAME_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) != 0) {
        mattx_dbg("[RPC] Thread %d: uname req %u got no answer\n", current->pid, t->req_id);
        ret = -EINTR;
        goto done;
    }

    ret = t->retval;
    if (ret == 0) {
        if (!t->data || t->data_len != sizeof(struct new_utsname))
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, sizeof(struct new_utsname)))
            ret = -EFAULT;      // the application's own bad pointer
    }

    mattx_dbg("[RPC] Illusion Complete! uname() returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // a uname interrupted by the recall is restarted, not shown to the application
    atomic_long_inc(&mattx_uname_proxied);
    if (regs->ax == -ERESTARTSYS)
        atomic_long_inc(&mattx_uname_restarted);
    else if (ret == -EINTR)
        atomic_long_inc(&mattx_uname_eintr);
    kfree(tw);
}

// --- UNAME RET HANDLER ---
static int ret_handler_uname(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct uname_kretprobe_data *data = (struct uname_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0; int i;

    // The entry hook replaced the buffer pointer in the user registers (the sabotage). Put the application's argument
    // back on EVERY path out of here (legacy fallback, no home node, dying task): a restart of the call (-ERESTARTSYS)
    // or the application itself looking at rdi afterwards must see its own pointer, not NULL.
    if (data->sabotaged) task_pt_regs(current)->di = (unsigned long)data->buf;

    // The entry hook left the call alone (no real_task_work_add, or not a Guest): nothing to proxy, and
    // real_task_work_add may be NULL below.
    if (!data->sabotaged) return 0;

    // By TGID, like the entry hook and the registry: a uname() from a non-leader thread of the Surrogate is sabotaged too,
    // and with a TID lookup it was never proxied (the application got -EFAULT for ever).
    if (!is_guest_process(current->tgid)) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_uname_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

        if (!tw) {
            regs->ax = -ENOMEM;
            return 0;
        }
        init_task_work(&tw->cb, mattx_uname_tw_fn);
        tw->orig_pid = orig_pid;
        tw->home_node = home_node;
        tw->buf = data->buf;

        mattx_dbg("[HOOK] Intercepted uname() for %s. Thread %d waits on its own ticket...\n", current->comm, current->pid);
        // The sabotaged call returned -EFAULT; the task_work overwrites it with the real result.
        regs->ax = -EINTR;

        if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            regs->ax = -EAGAIN;
        }
        return 0;
    }

    return 0;
}



/*
 * Resource limits (0106). The limits of the process travel with it (0105), so the Surrogate's own are the truth: reading
 * and setting run natively. After a successful change of the own process the Deputy follows, on its own ticket, so the
 * limits are still there after a recall.
 */
static DEFINE_MUTEX(mattx_rlimit_mirror_lock);  // read and send as one step: the last change wins at home as well

struct mattx_rlimit_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    unsigned int resource;
};

static void mattx_rlimit_tw_fn(struct callback_head *cb)
{
    struct mattx_rlimit_tw *tw = container_of(cb, struct mattx_rlimit_tw, cb);
    struct mattx_sys_prlimit64_req req = {};
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EIO;

    if ((current->flags & PF_EXITING) || fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    if (mutex_lock_killable(&mattx_rlimit_mirror_lock))
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    t = link ? mattx_ticket_add(tw->orig_pid, tw->home_node, 0) : NULL;
    if (t) {
        req.orig_pid = tw->orig_pid;
        req.req_id = t->req_id;
        req.resource = tw->resource;
        task_lock(current->group_leader);
        req.cur = current->signal->rlim[tw->resource].rlim_cur;
        req.max = current->signal->rlim[tw->resource].rlim_max;
        task_unlock(current->group_leader);

        mattx_dbg("[RPC] Thread %d: the Deputy follows limit %u (req %u)...\n", current->pid, tw->resource, t->req_id);
        if (mattx_comm_send(link, MATTX_MSG_SYS_PRLIMIT64_REQ, &req, sizeof(req)) >= 0 && mattx_ticket_wait_killable(t) == 0)
            ret = t->retval;
        mattx_ticket_del(t);
    }
    mutex_unlock(&mattx_rlimit_mirror_lock);
out:
    if (ret)
        printk_ratelimited(KERN_WARNING "MattX:[RPC] PID %d: the Deputy %u did not follow limit %u (%ld)\n",
                           current->pid, tw->orig_pid, tw->resource, ret);
    kfree(tw);
}

// Called by the return handlers after the native call changed a limit of this process
static void mattx_rlimit_mirror_queue(unsigned int resource)
{
    struct mattx_rlimit_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1 || resource >= RLIM_NLIMITS || !real_task_work_add || (current->flags & PF_EXITING))
        return;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        printk_ratelimited(KERN_WARNING "MattX:[RPC] PID %d: no memory, the Deputy keeps its old limit\n", current->pid);
        return;
    }
    init_task_work(&tw->cb, mattx_rlimit_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->resource = resource;
    if (real_task_work_add(current, &tw->cb, TWA_SIGNAL))
        kfree(tw);
}

// Is this a home PID / TID of the calling process? getpid() and gettid() answer with those on the Surrogate.
static bool mattx_is_own_home_pid(pid_t pid)
{
    bool own = false;
    int i, j;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid != current->tgid)
            continue;
        own = pid == guest_registry[i].orig_pid;
        for (j = 0; !own && j < guest_registry[i].thread_count; j++)
            own = pid == guest_registry[i].orig_tids[j];
        break;
    }
    spin_unlock(&guest_lock);
    return own;
}

// A thread of this process (*self) or of one of its descendants on this node?
static bool mattx_is_own_local_pid(pid_t pid, bool *self)
{
    struct task_struct *t;
    bool own = false;

    rcu_read_lock();
    t = pid_task(find_vpid(pid), PIDTYPE_PID);
    *self = t && t->tgid == current->tgid;
    while (t && t->pid > 1 && !own) {
        own = t->tgid == current->tgid;
        t = rcu_dereference(t->real_parent);
    }
    rcu_read_unlock();
    return own;
}

struct prlimit_kretprobe_data { unsigned long di; unsigned int resource; bool active; bool mirror; };
static struct kretprobe prlimit64_kprobe;

static int entry_handler_prlimit64(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct prlimit_kretprobe_data *data = (struct prlimit_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    pid_t pid;
    bool self;

    data->active = false;
    if (!is_guest_process(current->tgid))
        return 0;
    data->active = true;
    data->di = sys_regs->di;
    data->resource = (unsigned int)sys_regs->si;
    pid = (pid_t)sys_regs->di;

    self = !pid || mattx_is_own_home_pid(pid);
    if (self) {
        sys_regs->di = 0;               // the home PID means nothing on this node
    } else if (!mattx_is_own_local_pid(pid, &self)) {
        mattx_dbg("[HOOK] prlimit64(PID %d) is not this process or a child of it: ESRCH\n", pid);
        sys_regs->di = -1;              // never touch an unrelated process of this node
    }
    data->mirror = self && sys_regs->dx;
    return 0;
}

static int ret_handler_prlimit64(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct prlimit_kretprobe_data *data = (struct prlimit_kretprobe_data *)ri->data;

    if (!data->active)
        return 0;
    task_pt_regs(current)->di = data->di;
    if (data->mirror && !regs_return_value(regs))
        mattx_rlimit_mirror_queue(data->resource);
    return 0;
}

// setrlimit(): the old system call, glibc uses prlimit64
struct setrlimit_kretprobe_data { unsigned int resource; bool active; };
static struct kretprobe setrlimit_kprobe;

static int entry_handler_setrlimit(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct setrlimit_kretprobe_data *data = (struct setrlimit_kretprobe_data *)ri->data;

    data->active = is_guest_process(current->tgid);
    data->resource = (unsigned int)SYSCALL_REGS(regs)->di;
    return 0;
}

static int ret_handler_setrlimit(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct setrlimit_kretprobe_data *data = (struct setrlimit_kretprobe_data *)ri->data;

    if (data->active && !regs_return_value(regs))
        mattx_rlimit_mirror_queue(data->resource);
    return 0;
}

/*
 * prctl() (0107) runs natively on the Surrogate: names, no_new_privs, seccomp and the rest belong to the thread that
 * runs here. The exception is the parent death signal: the parent lives at home, so PR_SET_PDEATHSIG / PR_GET_PDEATHSIG
 * go to the Deputy on their own ticket.
 */
struct prctl_kretprobe_data { unsigned long di; unsigned long arg2; bool sabotaged; };
static struct kretprobe prctl_kprobe;

struct mattx_prctl_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int option;
    unsigned long arg2;
};

static void mattx_prctl_tw_fn(struct callback_head *cb)
{
    struct mattx_prctl_tw *tw = container_of(cb, struct mattx_prctl_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_prctl_req req = {};
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    if (tw->option == PR_SET_PDEATHSIG && tw->arg2 > _NSIG) {     // valid_signal()
        ret = -EINVAL;
        goto out;
    }
    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(int));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req.orig_pid = tw->orig_pid;
    req.req_id = t->req_id;
    req.option = tw->option;
    req.sig = tw->option == PR_SET_PDEATHSIG ? (int)tw->arg2 : 0;

    mattx_dbg("[RPC] Thread %d: prctl(option %d) as req %u, sleeping on its own ticket...\n", current->pid, tw->option, t->req_id);
    if (mattx_comm_send(link, MATTX_MSG_SYS_PRCTL_REQ, &req, sizeof(req)) < 0) {
        ret = -EIO;
    } else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (!ret && tw->option == PR_GET_PDEATHSIG && t->data && t->data_len == sizeof(int) &&
            copy_to_user((void __user *)tw->arg2, t->data, sizeof(int)))
            ret = -EFAULT;
    }
    mattx_ticket_del(t);
    mattx_dbg("[RPC] prctl(option %d) returned %ld (thread %d)\n", tw->option, ret, current->pid);
out:
    regs->ax = mattx_ticket_errno(ret);
    kfree(tw);
}

static int entry_handler_prctl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct prctl_kretprobe_data *data = (struct prctl_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int option = (int)sys_regs->di;

    data->sabotaged = false;
    if ((option != PR_SET_PDEATHSIG && option != PR_GET_PDEATHSIG) || !real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    data->di = sys_regs->di;
    data->arg2 = sys_regs->si;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_prctl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct prctl_kretprobe_data *data = (struct prctl_kretprobe_data *)ri->data;
    struct mattx_prctl_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the option
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_prctl_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->option = (int)data->di;
    tw->arg2 = data->arg2;
    regs->ax = -EINTR;          // the task_work overwrites it with the real result
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- BATCH 2.1: FCNTL & IOCTL ---
static struct kretprobe fcntl_kprobe;
static struct kretprobe ioctl_kprobe;

/*
 * F_SETLKW / F_OFD_SETLKW (issue #67, P2): the sabotaged call ends in a task_work that runs when the syscall
 * returns to user mode, in the thread's own process context. Same pattern as read() and accept(): only this
 * thread sleeps (on its own ticket), the other threads keep running (one of them may be the one that has to
 * unlock), the reply is matched by req_id. The struct flock is read from user space by the task_work itself
 * (it used to be guessed from "arg > 4096"). The Deputy is not woken: the home node waits in an Engine 2 helper.
 */
struct mattx_setlkw_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int cmd;
    const struct flock __user *uflock;
};

static void mattx_setlkw_tw_fn(struct callback_head *cb) {
    struct mattx_setlkw_tw *tw = container_of(cb, struct mattx_setlkw_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_setlkw_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    req = kzalloc(sizeof(*req), GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    if (copy_from_user(&req->fl, tw->uflock, sizeof(req->fl))) {
        ret = -EFAULT;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->cmd = tw->cmd;
    req->req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: fcntl(fd=%d, %s) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd,
              tw->cmd == F_OFD_SETLKW ? "F_OFD_SETLKW" : "F_SETLKW", t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_SETLKW_REQ, req, sizeof(*req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: SETLKW_REQ send failed\n", current->pid);
        ret = -EIO;
    } else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still hands
        // back the lock if the home node had granted it meanwhile; otherwise we return -EINTR.
        ret = t->retval;
    }
    mattx_ticket_del(t);
    mattx_dbg("[RPC] Illusion Complete! F_SETLKW on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    regs->ax = mattx_ticket_errno(ret);       // 0037b: a cancelled F_SETLKW restarts, like the native one
    kfree(req);
    kfree(tw);
}

/*
 * fcntl() of a ghost fd (0103): ticket + task_work. Each command says what it takes: a plain value, or a struct with a
 * known size that goes in, comes out or both. Nothing is guessed from the value of the argument. Home, a kworker runs
 * the call with the Deputy's memory, files and credentials.
 */
#ifndef F_DUPFD_QUERY
#define F_DUPFD_QUERY (F_LINUX_SPECIFIC_BASE + 3)
#endif

// false: not forwarded (F_SETLEASE and F_NOTIFY would signal the kworker, others are unknown)
static bool mattx_fcntl_shape(int cmd, u32 *in, u32 *out)
{
    *in = 0;
    *out = 0;
    switch (cmd) {
    case F_GETFL: case F_SETFL: case F_GETOWN: case F_SETOWN: case F_GETSIG: case F_SETSIG:
    case F_GETLEASE: case F_GETPIPE_SZ: case F_SETPIPE_SZ: case F_ADD_SEALS: case F_GET_SEALS:
        return true;
    case F_GETLK: case F_OFD_GETLK:
        *in = sizeof(struct flock); *out = sizeof(struct flock);
        return true;
    case F_SETLK: case F_OFD_SETLK:
        *in = sizeof(struct flock);
        return true;
    case F_GETOWN_EX:
        *out = sizeof(struct f_owner_ex);
        return true;
    case F_SETOWN_EX:
        *in = sizeof(struct f_owner_ex);
        return true;
    case F_GETOWNER_UIDS:
        *out = 2 * sizeof(u32);
        return true;
    case F_GET_RW_HINT: case F_GET_FILE_RW_HINT:
        *out = sizeof(u64);
        return true;
    case F_SET_RW_HINT: case F_SET_FILE_RW_HINT:
        *in = sizeof(u64);
        return true;
    }
    return false;
}

struct fcntl_kretprobe_data { unsigned long di; unsigned long arg; int cmd; int remote_fd; bool sabotaged; };

struct mattx_fcntl_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int cmd;
    unsigned long arg;
};

static void mattx_fcntl_tw_fn(struct callback_head *cb)
{
    struct mattx_fcntl_tw *tw = container_of(cb, struct mattx_fcntl_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_fcntl_req *req = NULL;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    u32 in, out;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out_free;
    if (!mattx_fcntl_shape(tw->cmd, &in, &out)) {
        mattx_dbg("[RPC] fcntl(command %d) is not supported for a migrated process\n", tw->cmd);
        ret = -EINVAL;
        goto out_free;
    }
    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out_free;
    }
    req = kzalloc(sizeof(*req) + in, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_free;
    }
    if (in && copy_from_user(req->data, (void __user *)tw->arg, in)) {
        ret = -EFAULT;
        goto out_free;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, out);
    if (!t) {
        ret = -ENOMEM;
        goto out_free;
    }
    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->cmd = tw->cmd;
    req->req_id = t->req_id;
    req->in_len = in;
    req->out_len = out;
    req->arg = tw->arg;

    mattx_dbg("[RPC] Thread %d: fcntl(fd=%d, command %d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->cmd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_FCNTL_REQ, req, sizeof(*req) + in) < 0) {
        mattx_dbg("[RPC] Thread %d: FCNTL_REQ send failed\n", current->pid);
        ret = -EIO;
    } else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0 && out && t->data && t->data_len == out && copy_to_user((void __user *)tw->arg, t->data, out))
            ret = -EFAULT;
    }
    mattx_ticket_del(t);
    mattx_dbg("[RPC] fcntl() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out_free:
    regs->ax = mattx_ticket_errno(ret);
    kfree(req);
    kfree(tw);
}

static int entry_handler_fcntl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct fcntl_kretprobe_data *data = (struct fcntl_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->sabotaged = false;
    // Without task_work_add there is no proxy: the call runs natively on the ghost fd
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (!is_wormhole_fd((int)sys_regs->di, &data->remote_fd))
        return 0;
    data->cmd = (int)sys_regs->si;
    // 0087: what belongs to the fd NUMBER (duplicates, close-on-exec) is this kernel's business
    if (data->cmd == F_DUPFD || data->cmd == F_DUPFD_CLOEXEC || data->cmd == F_DUPFD_QUERY ||
        data->cmd == F_GETFD || data->cmd == F_SETFD)
        return 0;
    if ((data->cmd == F_SETLKW || data->cmd == F_OFD_SETLKW) && !real_put_files_struct)
        return 0;
    data->di = sys_regs->di;
    data->arg = sys_regs->dx;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_fcntl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct fcntl_kretprobe_data *data = (struct fcntl_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0; int i;
    struct callback_head *cb;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    if (data->cmd == F_SETLKW || data->cmd == F_OFD_SETLKW) {
        struct mattx_setlkw_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

        if (!tw) {
            regs->ax = -ENOMEM;
            return 0;
        }
        init_task_work(&tw->cb, mattx_setlkw_tw_fn);
        tw->orig_pid = orig_pid;
        tw->home_node = home_node;
        tw->remote_fd = data->remote_fd;
        tw->cmd = data->cmd;
        tw->uflock = (const struct flock __user *)data->arg;
        cb = &tw->cb;
        mattx_dbg("[HOOK] Intercepted fcntl(F_SETLKW). Thread %d waits on its own ticket...\n", current->pid);
    } else {
        struct mattx_fcntl_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

        if (!tw) {
            regs->ax = -ENOMEM;
            return 0;
        }
        init_task_work(&tw->cb, mattx_fcntl_tw_fn);
        tw->orig_pid = orig_pid;
        tw->home_node = home_node;
        tw->remote_fd = data->remote_fd;
        tw->cmd = data->cmd;
        tw->arg = data->arg;
        cb = &tw->cb;
        mattx_dbg("[HOOK] Intercepted fcntl(command %d). Thread %d waits on its own ticket...\n", data->cmd, current->pid);
    }

    // The sabotaged call returned -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;
    if (real_task_work_add(current, cb, TWA_RESUME)) {
        kfree(cb);              // cb is the first member of both
        regs->ax = -EAGAIN;
    }
    return 0;
}

/*
 * ioctl() of a ghost fd (0104): ticket + task_work. An ioctl number does not always say what its argument is, so the old
 * terminal, file and socket commands are listed with their sizes. Other commands use the size encoded in their number;
 * the rest is refused. Pointers inside a struct are not followed, except for SIOCGIFCONF.
 */
static bool mattx_ioctl_shape(unsigned int cmd, u32 *in, u32 *out)
{
    u32 i = 0, o = 0;

    switch (cmd) {
    case TCSBRK: case TCSBRKP: case TCXONC: case TCFLSH:
    case TIOCEXCL: case TIOCNXCL: case TIOCCONS: case TIOCSBRK: case TIOCCBRK:
        break;                                              // a value or nothing
    case TCGETS:                                            o = sizeof(struct termios); break;
    case TCSETS: case TCSETSW: case TCSETSF:                i = sizeof(struct termios); break;
    case TCGETA:                                            o = sizeof(struct termio); break;
    case TCSETA: case TCSETAW: case TCSETAF:                i = sizeof(struct termio); break;
    case TIOCGWINSZ:                                        o = sizeof(struct winsize); break;
    case TIOCSWINSZ:                                        i = sizeof(struct winsize); break;
    case TIOCSTI:                                           i = 1; break;
    case TIOCOUTQ: case FIONREAD: case TIOCMGET: case TIOCGSOFTCAR: case TIOCGETD: case TIOCGPGRP: case TIOCGSID:
    case SIOCATMARK: case SIOCGPGRP: case FIOGETOWN: case SIOCOUTQNSD:
        o = sizeof(int); break;
    case TIOCMSET: case TIOCMBIS: case TIOCMBIC: case TIOCSSOFTCAR: case TIOCSETD: case TIOCSPGRP:
    case FIONBIO: case FIOASYNC: case SIOCSPGRP: case FIOSETOWN:
        i = sizeof(int); break;
    case FIOQSIZE:                                          o = sizeof(loff_t); break;
    case SIOCGSTAMP_OLD: case SIOCGSTAMPNS_OLD:             o = 2 * sizeof(long); break;
    case SIOCGIFNAME: case SIOCGIFFLAGS: case SIOCGIFADDR: case SIOCGIFDSTADDR: case SIOCGIFBRDADDR:
    case SIOCGIFNETMASK: case SIOCGIFMETRIC: case SIOCGIFMTU: case SIOCGIFHWADDR: case SIOCGIFSLAVE:
    case SIOCGIFINDEX: case SIOCGIFPFLAGS: case SIOCGIFTXQLEN: case SIOCGIFMAP:
        i = sizeof(struct ifreq); o = sizeof(struct ifreq); break;
    case SIOCSIFFLAGS: case SIOCSIFADDR: case SIOCSIFDSTADDR: case SIOCSIFBRDADDR: case SIOCSIFNETMASK:
    case SIOCSIFMETRIC: case SIOCSIFMTU: case SIOCSIFHWADDR: case SIOCSIFNAME: case SIOCSIFTXQLEN:
        i = sizeof(struct ifreq); break;
    default:
        if (_IOC_DIR(cmd) == _IOC_NONE || !_IOC_SIZE(cmd) || _IOC_SIZE(cmd) > MATTX_CTL_MAX)
            return false;
        if (_IOC_DIR(cmd) & _IOC_WRITE)
            i = _IOC_SIZE(cmd);
        if (_IOC_DIR(cmd) & _IOC_READ)
            o = _IOC_SIZE(cmd);
    }
    *in = i;
    *out = o;
    return true;
}

struct ioctl_kretprobe_data { unsigned long di; unsigned long arg; unsigned int cmd; int remote_fd; bool sabotaged; };

struct mattx_ioctl_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    unsigned int cmd;
    unsigned long arg;
};

static void mattx_ioctl_tw_fn(struct callback_head *cb)
{
    struct mattx_ioctl_tw *tw = container_of(cb, struct mattx_ioctl_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_ioctl_req *req = NULL;
    void __user *uarg = (void __user *)tw->arg;
    bool ifconf = tw->cmd == SIOCGIFCONF;
    struct ifconf ifc = {};
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    u32 in = 0, out = 0;
    int ifc_len;
    size_t n;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out_free;
    if (ifconf) {
        if (copy_from_user(&ifc, uarg, sizeof(ifc))) {
            ret = -EFAULT;
            goto out_free;
        }
        if (ifc.ifc_len < 0) {
            ret = -EINVAL;
            goto out_free;
        }
        out = ifc.ifc_buf ? min(ifc.ifc_len, MATTX_CTL_MAX) : 0;
    } else if (!mattx_ioctl_shape(tw->cmd, &in, &out)) {
        mattx_dbg("[RPC] ioctl(0x%x) is not supported for a migrated process\n", tw->cmd);
        ret = -ENOTTY;
        goto out_free;
    }

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out_free;
    }
    req = kzalloc(sizeof(*req) + in, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_free;
    }
    if (in && copy_from_user(req->data, uarg, in)) {
        ret = -EFAULT;
        goto out_free;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(int) + out);
    if (!t) {
        ret = -ENOMEM;
        goto out_free;
    }
    req->orig_pid = tw->orig_pid;
    req->fd = tw->remote_fd;
    req->cmd = tw->cmd;
    req->req_id = t->req_id;
    req->in_len = in;
    req->out_len = out;
    req->arg = ifconf ? !!ifc.ifc_buf : tw->arg;

    mattx_dbg("[RPC] Thread %d: ioctl(fd=%d, 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->cmd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_IOCTL_REQ, req, sizeof(*req) + in) < 0) {
        mattx_dbg("[RPC] Thread %d: IOCTL_REQ send failed\n", current->pid);
        ret = -EIO;
    } else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0 && t->data && t->data_len >= sizeof(int)) {
            memcpy(&ifc_len, t->data, sizeof(int));
            n = t->data_len - sizeof(int);
            if (ifconf) {
                if (n && copy_to_user(ifc.ifc_buf, (char *)t->data + sizeof(int), n))
                    ret = -EFAULT;
                else if (put_user(ifc_len, &((struct ifconf __user *)uarg)->ifc_len))
                    ret = -EFAULT;
            } else if (n && copy_to_user(uarg, (char *)t->data + sizeof(int), n)) {
                ret = -EFAULT;
            }
        }
    }
    mattx_ticket_del(t);
    mattx_dbg("[RPC] ioctl() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out_free:
    regs->ax = mattx_ticket_errno(ret);
    kfree(req);
    kfree(tw);
}

static int entry_handler_ioctl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ioctl_kretprobe_data *data = (struct ioctl_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->sabotaged = false;
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (!is_wormhole_fd((int)sys_regs->di, &data->remote_fd))
        return 0;
    data->cmd = (unsigned int)sys_regs->si;
    // 0087: close-on-exec belongs to the fd NUMBER, this kernel's business
    if (data->cmd == FIOCLEX || data->cmd == FIONCLEX)
        return 0;
    data->di = sys_regs->di;
    data->arg = sys_regs->dx;
    data->sabotaged = true;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_ioctl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ioctl_kretprobe_data *data = (struct ioctl_kretprobe_data *)ri->data;
    struct mattx_ioctl_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->sabotaged)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_ioctl_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->cmd = data->cmd;
    tw->arg = data->arg;

    mattx_dbg("[HOOK] Intercepted ioctl(0x%x). Thread %d waits on its own ticket...\n", data->cmd, current->pid);
    // The sabotaged call returned -EBADF; the task_work overwrites it with the real result.
    regs->ax = -EINTR;

    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- BATCH 2.1: PREAD64 ---
// 0034: there is no pread64 kretprobe any more. An inherited or proxied fd is a mattx_vfs_proxy with FMODE_PREAD: pread64()
// reaches mattx_fake_read() in the thread that called it (positional READ_REQ on its own ticket, no group stop, no
// task_work). A MattXFS file is read by the VFS. The old hook froze the whole process (SIGSTOP + msleep(100) poll) for every
// 4096 bytes (#74, #79).

// --- BATCH 2.2: DEDICATED METADATA FETCHERS ---
static struct kretprobe access_kprobe, faccessat_kprobe;
static struct kretprobe statfs_kprobe, fstatfs_kprobe, newfstatat_kprobe, faccessat2_kprobe, readlink_kprobe, readlinkat_kprobe;


// --- THE PATH CALLS OF KPROBE MODE (0125 - 0128): what their hooks share ---
/*
 * Recipe: the entry handler decides and sabotages the path (1: no pointer any kernel accepts, so the native call ends in
 * EFAULT and touches nothing), the return handler restores the register and queues a task_work, which reads the path in
 * full (PATH_MAX), sends one request on the thread's own ticket and writes the result.
 */
#define MATTX_SABOTAGED_PATH 1UL

/*
 * Is this call the home node's? *dfd: in the caller's, out AT_FDCWD or the home number of a Ghost directory. A relative
 * path below a directory of this node stays here, as do the local libraries (LOCAL_LIBS) and, with AT_EMPTY_PATH, a call
 * on a descriptor itself (the file operations of a Ghost file answer it).
 */
// "/proc/self/cwd" itself or a path below it
static bool mattx_is_proc_self_cwd(const char *path)
{
    const char *rest;

    if (!str_has_prefix(path, "/proc/self/cwd"))
        return false;
    rest = path + strlen("/proc/self/cwd");
    return !*rest || *rest == '/';
}

static bool mattx_kpath_wanted(const char __user *upath, int *dfd, bool empty_ok, const char *call)
{
    char tmp[256] = {0};
    long n = 0;
    struct file *f;
    bool ghost = false;

    if (config_mattxfs_enabled || !real_task_work_add || !config_migrate_file_io || !is_guest_process(current->tgid))
        return false;
    if (!upath && !empty_ok)
        return false;
    if (upath) {
        pagefault_disable();
        n = strncpy_from_user(tmp, upath, sizeof(tmp) - 1);
        pagefault_enable();
        if (n < 0)
            mattx_dbg("[HOOK] Warning: Failed to read path for %s!\n", call);
    }
    // 0129: /proc is this node's, but the working directory of the process is at home (as for getcwd()): without MattXFS
    // the Surrogate stands in a directory of its own here
    if (n > 0 && config_hpc_local_libs && is_hpc_local_lib(tmp) && !mattx_is_proc_self_cwd(tmp)) {
        mattx_dbg("[HOOK] HPC Fast-Path: Executing %s('%s') locally.\n", call, tmp);
        return false;
    }
    if (n > 0 && tmp[0] == '/') {       // absolute: the directory does not matter
        *dfd = AT_FDCWD;
        return true;
    }
    if (n == 0 && !empty_ok)
        return false;                   // "": the kernel's ENOENT
    if (*dfd == AT_FDCWD)
        return true;
    if (n == 0 && upath)
        return false;                   // the descriptor itself
    if (!upath)
        return false;
    f = *dfd >= 0 ? fget(*dfd) : NULL;
    if (f) {
        if (f->f_op == &mattx_fops && f->private_data) {
            *dfd = ((struct mattx_fake_fd_info *)f->private_data)->remote_fd;
            ghost = true;
        }
        fput(f);
    }
    return ghost;
}

static bool mattx_kpath_guest(u32 *orig_pid, int *home_node)
{
    bool found = false;
    int i;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            *home_node = guest_registry[i].home_node;
            *orig_pid = guest_registry[i].orig_pid;
            found = true;
            break;
        }
    }
    spin_unlock(&guest_lock);
    return found;
}

// The path into the request (in the task_work). Returns its length with the NUL or -errno
static long mattx_kpath_copy(char *dst, const char __user *upath, bool empty_ok)
{
    long n;

    if (!upath) {
        dst[0] = '\0';
        return empty_ok ? 1 : -EFAULT;
    }
    n = strncpy_from_user(dst, upath, PATH_MAX);
    if (n < 0)
        return n;
    if (n == 0 && !empty_ok)
        return -ENOENT;
    if (n >= PATH_MAX)
        return -ENAMETOOLONG;
    return n + 1;
}

// Send the request and sleep on the ticket; returns what the system call returns
static long mattx_kpath_call(struct mattx_ticket *t, int home_node, u32 type, void *req, size_t len)
{
    struct mattx_link *link = home_node >= 0 && home_node < MAX_NODES ? READ_ONCE(cluster_map[home_node]) : NULL;

    if (!link || mattx_comm_send(link, type, req, len) < 0)
        return -EIO;
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT))
        return mattx_ticket_errno(-EINTR);
    return mattx_ticket_errno(t->retval);
}

// --- STATFS HOOKS (0125) ---
struct statfs_kretprobe_data { unsigned long di; void __user *buf; bool armed; };

struct mattx_statfs_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;
    void __user *buf;
};

static void mattx_statfs_tw_fn(struct callback_head *cb)
{
    struct mattx_statfs_tw *tw = container_of(cb, struct mattx_statfs_tw, cb);
    struct mattx_sys_statfs_req *req = NULL;
    struct mattx_ticket *t = NULL;
    long ret = -EINTR, n;

    if (fatal_signal_pending(current))
        goto out;
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    n = mattx_kpath_copy(req->path, tw->path, false);
    if (n < 0) {
        ret = n;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct statfs));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->pathlen = n;
    mattx_dbg("[RPC] Thread %d: statfs('%s') as req %u...\n", current->pid, req->path, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_STATFS_REQ, req, sizeof(*req) + n);
    if (!ret) {
        if (!t->data || t->data_len < sizeof(struct statfs))
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, sizeof(struct statfs)))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Thread %d: statfs('%s') returned %ld\n", current->pid, req->path, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(req);
    kfree(tw);
}

static int entry_handler_statfs(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct statfs_kretprobe_data *data = (struct statfs_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = AT_FDCWD;

    data->armed = mattx_kpath_wanted((const char __user *)sys_regs->di, &dfd, false, "statfs");
    if (!data->armed)
        return 0;
    data->di = sys_regs->di;
    data->buf = (void __user *)sys_regs->si;
    sys_regs->di = MATTX_SABOTAGED_PATH;
    return 0;
}

static int ret_handler_statfs(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct statfs_kretprobe_data *data = (struct statfs_kretprobe_data *)ri->data;
    struct mattx_statfs_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the path
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_statfs_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = (const char __user *)data->di;
    tw->buf = data->buf;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}




// --- FTRUNCATE HOOKS: ftruncate of a Ghost FD (0122) ---
/*
 * The kernel refuses ftruncate() of a Ghost file by itself (do_ftruncate() wants S_ISREG on the inode of the file, and the
 * shared anonymous inode is none), so our setattr() is never asked. The entry handler takes the call when the fd is one of
 * our proxies (di = -1), the return handler restores the fd and queues a task_work that sends the new size home as
 * SYS_FSETATTR; the home node checks the Deputy's file (regular and open for writing, else EINVAL). The home node and the
 * pid come from the file itself, so a forked child of the Surrogate is served too. A negative length stays native (EINVAL).
 */
struct ftruncate_kretprobe_data {
    struct mattx_fake_fd_info fi;   // a copy: the file may be closed by another thread before the task_work runs
    unsigned long di;
    long length;
    bool armed;
};

static struct kretprobe ftruncate_kprobe;

struct mattx_ftruncate_tw {
    struct callback_head cb;
    struct mattx_fake_fd_info fi;
    int fd;
    long length;
};

// 0123: the size limit of this process (ulimit -f, carried with the migration) is checked here: the home node's worker has
// none. Like the kernel, only a file that GROWS past it is refused, with SIGXFSZ and EFBIG.
static bool mattx_ftruncate_over_limit(int fd, long length)
{
    unsigned long limit = rlimit(RLIMIT_FSIZE);
    struct kstat st;
    struct file *f;
    bool over = false;

    if (limit == RLIM_INFINITY || (unsigned long)length <= limit)
        return false;
    f = fget(fd);
    if (!f)
        return false;
    if (f->f_op == &mattx_fops && !vfs_getattr(&f->f_path, &st, STATX_SIZE, AT_STATX_SYNC_AS_STAT))
        over = S_ISREG(st.mode) && (f->f_mode & FMODE_WRITE) && length > st.size;
    fput(f);
    return over;
}

static void mattx_ftruncate_tw_fn(struct callback_head *cb)
{
    struct mattx_ftruncate_tw *tw = container_of(cb, struct mattx_ftruncate_tw, cb);
    struct iattr attr = { .ia_valid = ATTR_SIZE | ATTR_MTIME | ATTR_CTIME, .ia_size = tw->length };
    long ret = -EINTR;

    if (!fatal_signal_pending(current)) {
        if (mattx_ftruncate_over_limit(tw->fd, tw->length)) {
            mattx_dbg("[RPC] Thread %d: ftruncate to %ld is over RLIMIT_FSIZE: SIGXFSZ\n", current->pid, tw->length);
            send_sig(SIGXFSZ, current, 0);
            ret = -EFBIG;
        } else {
            ret = mattx_wormhole_fsetattr(tw->fi.orig_pid, tw->fi.home_node, tw->fi.remote_fd, &attr);
        }
    }

    mattx_dbg("[RPC] Thread %d: ftruncate(remote fd %u, length %ld) woke up: %ld\n", current->pid, tw->fi.remote_fd,
              tw->length, ret);
    task_pt_regs(current)->ax = ret;
    kfree(tw);
}

static int entry_handler_ftruncate(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ftruncate_kretprobe_data *data = (struct ftruncate_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int fd = (int)sys_regs->di;
    long length = (long)sys_regs->si;
    struct file *f;

    data->armed = false;
    if (!real_task_work_add || fd < 0 || length < 0)
        return 0;
    f = fget(fd);
    if (!f)
        return 0;
    if (f->f_op == &mattx_fops && f->private_data) {
        data->fi = *(struct mattx_fake_fd_info *)f->private_data;
        data->armed = true;
    }
    fput(f);
    if (!data->armed)
        return 0;
    mattx_dbg("[HOOK] ftruncate: Intercepted Ghost FD %d (Remote: %u), length %ld. Tunneling to Node %d...\n", fd,
              data->fi.remote_fd, length, data->fi.home_node);
    data->di = sys_regs->di;
    data->length = length;
    sys_regs->di = -1;                  // Sabotage
    return 0;
}

static int ret_handler_ftruncate(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ftruncate_kretprobe_data *data = (struct ftruncate_kretprobe_data *)ri->data;
    struct mattx_ftruncate_tw *tw;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_ftruncate_tw_fn);
    tw->fi = data->fi;
    tw->fd = (int)data->di;
    tw->length = data->length;
    regs->ax = -EINTR;                  // the task_work overwrites it with the real result
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

/* fstatfs() (0110): a ghost fd is a file of the home node, so only the Deputy's file can answer */
struct fstatfs_kretprobe_data { unsigned long di; unsigned long buf; int remote_fd; bool is_ghost; };

struct mattx_fstatfs_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    void __user *buf;
};

static void mattx_fstatfs_tw_fn(struct callback_head *cb)
{
    struct mattx_fstatfs_tw *tw = container_of(cb, struct mattx_fstatfs_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_fstatfs_req req = {};
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct statfs));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req.orig_pid = tw->orig_pid;
    req.req_id = t->req_id;
    req.fd = tw->remote_fd;

    mattx_dbg("[RPC] Thread %d: fstatfs(remote fd %d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, t->req_id);
    if (mattx_comm_send(link, MATTX_MSG_SYS_FSTATFS_REQ, &req, sizeof(req)) < 0) {
        ret = -EIO;
    } else if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (!ret) {
            if (!t->data || t->data_len != sizeof(struct statfs))
                ret = -EIO;
            else if (copy_to_user(tw->buf, t->data, sizeof(struct statfs)))
                ret = -EFAULT;
        }
    }
    mattx_ticket_del(t);
    mattx_dbg("[RPC] fstatfs(remote fd %d) returned %ld (thread %d)\n", tw->remote_fd, ret, current->pid);
out:
    regs->ax = mattx_ticket_errno(ret);
    kfree(tw);
}

static int entry_handler_fstatfs(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fstatfs_kretprobe_data *data = (struct fstatfs_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int local_fd = (int)sys_regs->di;

    data->is_ghost = false;
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (local_fd >= 0) data->is_ghost = is_wormhole_fd(local_fd, &data->remote_fd);
    if (!data->is_ghost) {
        mattx_dbg("[HOOK] fstatfs: Local FD %d detected. Executing locally on VM2.\n", local_fd);
        return 0;
    }
    mattx_dbg("[HOOK] fstatfs: Intercepted Ghost FD %d (Remote: %d). Tunneling to VM1...\n", local_fd, data->remote_fd);
    data->di = sys_regs->di;
    data->buf = sys_regs->si;
    sys_regs->di = -1; // Sabotage
    return 0;
}

static int ret_handler_fstatfs(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fstatfs_kretprobe_data *data = (struct fstatfs_kretprobe_data *)ri->data;
    struct mattx_fstatfs_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->is_ghost)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the fd
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_fstatfs_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->buf = (void __user *)data->buf;
    regs->ax = -EINTR;          // the task_work overwrites it with the real result
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- NEWFSTATAT HOOKS (0126): stat(), lstat(), fstatat() ---
struct newfstatat_kretprobe_data { unsigned long si; void __user *buf; int dfd; int flags; bool armed; };

struct mattx_newfstatat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int dfd;
    int flags;
    const char __user *path;
    void __user *buf;
};

static void mattx_newfstatat_tw_fn(struct callback_head *cb)
{
    struct mattx_newfstatat_tw *tw = container_of(cb, struct mattx_newfstatat_tw, cb);
    struct mattx_sys_newfstatat_req *req = NULL;
    struct mattx_ticket *t = NULL;
    long ret = -EINTR, n;

    if (fatal_signal_pending(current))
        goto out;
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    n = mattx_kpath_copy(req->path, tw->path, tw->flags & AT_EMPTY_PATH);
    if (n < 0) {
        ret = n;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct stat));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->dfd = tw->dfd;
    req->flags = tw->flags;
    req->pathlen = n;
    mattx_dbg("[RPC] Thread %d: fstatat(%d, '%s') as req %u...\n", current->pid, req->dfd, req->path, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_NEWFSTATAT_REQ, req, sizeof(*req) + n);
    if (!ret) {
        if (!t->data || t->data_len < sizeof(struct stat))
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, sizeof(struct stat)))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Thread %d: fstatat('%s') returned %ld\n", current->pid, req->path, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(req);
    kfree(tw);
}

static int entry_handler_newfstatat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct newfstatat_kretprobe_data *data = (struct newfstatat_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = (int)sys_regs->di;
    int flags = (int)sys_regs->r10;

    data->armed = mattx_kpath_wanted((const char __user *)sys_regs->si, &dfd, flags & AT_EMPTY_PATH, "newfstatat");
    if (!data->armed)
        return 0;
    data->si = sys_regs->si;
    data->buf = (void __user *)sys_regs->dx;
    data->dfd = dfd;
    data->flags = flags;
    sys_regs->si = MATTX_SABOTAGED_PATH;
    return 0;
}

static int ret_handler_newfstatat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct newfstatat_kretprobe_data *data = (struct newfstatat_kretprobe_data *)ri->data;
    struct mattx_newfstatat_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->si = data->si;       // on every path: a restart needs the path
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_newfstatat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->dfd = data->dfd;
    tw->flags = data->flags;
    tw->path = (const char __user *)data->si;
    tw->buf = data->buf;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- STATX HOOKS (0126): statx() by path. statx() of a descriptor itself stays native (the Ghost file's getattr) ---
struct statx_kretprobe_data { unsigned long si; void __user *buf; int dfd; int flags; u32 mask; bool armed; };

struct mattx_statx_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int dfd;
    int flags;
    u32 mask;
    const char __user *path;
    void __user *buf;
};

static void mattx_statx_tw_fn(struct callback_head *cb)
{
    struct mattx_statx_tw *tw = container_of(cb, struct mattx_statx_tw, cb);
    struct mattx_sys_statxat_req *req = NULL;
    struct mattx_ticket *t = NULL;
    long ret = -EINTR, n;

    if (fatal_signal_pending(current))
        goto out;
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    n = mattx_kpath_copy(req->path, tw->path, tw->flags & AT_EMPTY_PATH);
    if (n < 0) {
        ret = n;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, sizeof(struct statx));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->dfd = tw->dfd;
    req->flags = tw->flags;
    req->mask = tw->mask;
    req->pathlen = n;
    mattx_dbg("[RPC] Thread %d: statx(%d, '%s') as req %u...\n", current->pid, req->dfd, req->path, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_STATXAT_REQ, req, sizeof(*req) + n);
    if (!ret) {
        if (!t->data || t->data_len < sizeof(struct statx))
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, sizeof(struct statx)))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Thread %d: statx('%s') returned %ld\n", current->pid, req->path, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(req);
    kfree(tw);
}

static int entry_handler_statx(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct statx_kretprobe_data *data = (struct statx_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = (int)sys_regs->di;
    int flags = (int)sys_regs->dx;

    data->armed = mattx_kpath_wanted((const char __user *)sys_regs->si, &dfd, flags & AT_EMPTY_PATH, "statx");
    if (!data->armed)
        return 0;
    data->si = sys_regs->si;
    data->buf = (void __user *)sys_regs->r8;
    data->mask = (u32)sys_regs->r10;
    data->dfd = dfd;
    data->flags = flags;
    sys_regs->si = MATTX_SABOTAGED_PATH;
    return 0;
}

static int ret_handler_statx(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct statx_kretprobe_data *data = (struct statx_kretprobe_data *)ri->data;
    struct mattx_statx_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->si = data->si;       // on every path: a restart needs the path
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_statx_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->dfd = data->dfd;
    tw->flags = data->flags;
    tw->mask = data->mask;
    tw->path = (const char __user *)data->si;
    tw->buf = data->buf;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- ACCESS HOOKS (0127): access(), faccessat(), faccessat2() ---
struct faccessat2_kretprobe_data { unsigned long path_value; int dfd; int mode; int flags; bool armed; bool path_in_di; };

struct mattx_faccessat2_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int dfd;
    int mode;
    int flags;
    const char __user *path;
};

static void mattx_faccessat2_tw_fn(struct callback_head *cb)
{
    struct mattx_faccessat2_tw *tw = container_of(cb, struct mattx_faccessat2_tw, cb);
    struct mattx_sys_faccessat2_req *req = NULL;
    struct mattx_ticket *t = NULL;
    long ret = -EINTR, n;

    if (fatal_signal_pending(current))
        goto out;
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    n = mattx_kpath_copy(req->path, tw->path, tw->flags & AT_EMPTY_PATH);
    if (n < 0) {
        ret = n;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->dfd = tw->dfd;
    req->mode = tw->mode;
    req->flags = tw->flags;
    req->pathlen = n;
    mattx_dbg("[RPC] Thread %d: faccessat(%d, '%s') as req %u...\n", current->pid, req->dfd, req->path, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_FACCESSAT2_REQ, req, sizeof(*req) + n);
    mattx_dbg("[RPC] Thread %d: faccessat('%s') returned %ld\n", current->pid, req->path, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(req);
    kfree(tw);
}

static int entry_handler_access(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct faccessat2_kretprobe_data *data = (struct faccessat2_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = AT_FDCWD;

    data->armed = mattx_kpath_wanted((const char __user *)sys_regs->di, &dfd, false, "access");
    if (!data->armed)
        return 0;
    data->path_value = sys_regs->di;
    data->path_in_di = true;
    data->dfd = dfd;
    data->mode = (int)sys_regs->si;
    data->flags = 0;
    sys_regs->di = MATTX_SABOTAGED_PATH;
    return 0;
}

static int entry_handler_faccessat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct faccessat2_kretprobe_data *data = (struct faccessat2_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = (int)sys_regs->di;

    data->armed = mattx_kpath_wanted((const char __user *)sys_regs->si, &dfd, false, "faccessat");
    if (!data->armed)
        return 0;
    data->path_value = sys_regs->si;
    data->path_in_di = false;
    data->dfd = dfd;
    data->mode = (int)sys_regs->dx;
    data->flags = 0;                    // this system call has no flags: r10 is not an argument
    sys_regs->si = MATTX_SABOTAGED_PATH;
    return 0;
}

static int entry_handler_faccessat2(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct faccessat2_kretprobe_data *data = (struct faccessat2_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = (int)sys_regs->di;
    int flags = (int)sys_regs->r10;

    data->armed = mattx_kpath_wanted((const char __user *)sys_regs->si, &dfd, flags & AT_EMPTY_PATH, "faccessat2");
    if (!data->armed)
        return 0;
    data->path_value = sys_regs->si;
    data->path_in_di = false;
    data->dfd = dfd;
    data->mode = (int)sys_regs->dx;
    data->flags = flags;
    sys_regs->si = MATTX_SABOTAGED_PATH;
    return 0;
}

// One return handler for the three: they send the same message
static int ret_handler_faccessat2(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct faccessat2_kretprobe_data *data = (struct faccessat2_kretprobe_data *)ri->data;
    struct mattx_faccessat2_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    if (data->path_in_di)                       // on every path: a restart needs the path
        task_pt_regs(current)->di = data->path_value;
    else
        task_pt_regs(current)->si = data->path_value;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_faccessat2_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->dfd = data->dfd;
    tw->mode = data->mode;
    tw->flags = data->flags;
    tw->path = (const char __user *)data->path_value;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- READLINK / READLINKAT HOOKS (0128) ---
struct readlink_kretprobe_data { unsigned long di; void __user *buf; int bufsiz; int dfd; bool armed; };
struct readlinkat_kretprobe_data { unsigned long si; void __user *buf; int bufsiz; int dfd; bool armed; };

struct mattx_readlink_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    const char __user *path;
    void __user *buf;
    int bufsiz;
};

struct mattx_readlinkat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int dfd;
    const char __user *path;
    void __user *buf;
    int bufsiz;
};

static void mattx_readlink_tw_fn(struct callback_head *cb)
{
    struct mattx_readlink_tw *tw = container_of(cb, struct mattx_readlink_tw, cb);
    struct mattx_sys_readlink_req *req = NULL;
    struct mattx_ticket *t = NULL;
    long ret = -EINTR, n;
    u32 size = min_t(u32, tw->bufsiz, PATH_MAX);

    if (fatal_signal_pending(current))
        goto out;
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    n = mattx_kpath_copy(req->path, tw->path, false);
    if (n < 0) {
        ret = n;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, size);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->bufsiz = size;
    req->pathlen = n;
    mattx_dbg("[RPC] Thread %d: readlink('%s') as req %u...\n", current->pid, req->path, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_READLINK_REQ, req, sizeof(*req) + n);
    if (ret > 0) {
        if (!t->data || (size_t)ret > t->data_len || ret > size)
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, ret))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Thread %d: readlink('%s') returned %ld\n", current->pid, req->path, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(req);
    kfree(tw);
}

static void mattx_readlinkat_tw_fn(struct callback_head *cb)
{
    struct mattx_readlinkat_tw *tw = container_of(cb, struct mattx_readlinkat_tw, cb);
    struct mattx_sys_readlinkat_req *req = NULL;
    struct mattx_ticket *t = NULL;
    long ret = -EINTR, n;
    u32 size = min_t(u32, tw->bufsiz, PATH_MAX);

    if (fatal_signal_pending(current))
        goto out;
    req = kzalloc(sizeof(*req) + PATH_MAX, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out;
    }
    n = mattx_kpath_copy(req->path, tw->path, false);
    if (n < 0) {
        ret = n;
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, size);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req->orig_pid = tw->orig_pid;
    req->req_id = t->req_id;
    req->dfd = tw->dfd;
    req->bufsiz = size;
    req->pathlen = n;
    mattx_dbg("[RPC] Thread %d: readlinkat(%d, '%s') as req %u...\n", current->pid, req->dfd, req->path, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_READLINKAT_REQ, req, sizeof(*req) + n);
    if (ret > 0) {
        if (!t->data || (size_t)ret > t->data_len || ret > size)
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, ret))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Thread %d: readlinkat('%s') returned %ld\n", current->pid, req->path, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(req);
    kfree(tw);
}

static int entry_handler_readlink(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct readlink_kretprobe_data *data = (struct readlink_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = AT_FDCWD;
    int bufsiz = (int)sys_regs->dx;

    data->armed = bufsiz > 0 &&         // else the kernel's EINVAL
                  mattx_kpath_wanted((const char __user *)sys_regs->di, &dfd, false, "readlink");
    if (!data->armed)
        return 0;
    data->di = sys_regs->di;
    data->buf = (void __user *)sys_regs->si;
    data->bufsiz = bufsiz;
    sys_regs->di = MATTX_SABOTAGED_PATH;
    return 0;
}

static int ret_handler_readlink(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct readlink_kretprobe_data *data = (struct readlink_kretprobe_data *)ri->data;
    struct mattx_readlink_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the path
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_readlink_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->path = (const char __user *)data->di;
    tw->buf = data->buf;
    tw->bufsiz = data->bufsiz;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

static int entry_handler_readlinkat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct readlinkat_kretprobe_data *data = (struct readlinkat_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int dfd = (int)sys_regs->di;
    int bufsiz = (int)sys_regs->r10;

    data->armed = bufsiz > 0 &&
                  mattx_kpath_wanted((const char __user *)sys_regs->si, &dfd, false, "readlinkat");
    if (!data->armed)
        return 0;
    data->si = sys_regs->si;
    data->buf = (void __user *)sys_regs->dx;
    data->bufsiz = bufsiz;
    data->dfd = dfd;
    sys_regs->si = MATTX_SABOTAGED_PATH;
    return 0;
}

static int ret_handler_readlinkat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct readlinkat_kretprobe_data *data = (struct readlinkat_kretprobe_data *)ri->data;
    struct mattx_readlinkat_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->si = data->si;       // on every path: a restart needs the path
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_readlinkat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->dfd = data->dfd;
    tw->path = (const char __user *)data->si;
    tw->buf = data->buf;
    tw->bufsiz = data->bufsiz;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}




/*
 * getdents64() (0117): a directory that was open before the migration is a Ghost FD, only the Deputy's file knows its
 * position. The call moves that position, so it is never restarted after the request has left: the thread waits for the
 * real answer, and only a fatal signal ends the wait. The buffer is tested before the home node is asked.
 */
#define MATTX_GETDENTS_MAX 32768u
struct getdents64_kretprobe_data { unsigned long di; unsigned long dirp; u32 count; int remote_fd; bool is_ghost; };
static struct kretprobe getdents64_kprobe;

struct mattx_getdents64_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    u32 count;
    void __user *dirp;
};

static void mattx_getdents64_tw_fn(struct callback_head *cb)
{
    struct mattx_getdents64_tw *tw = container_of(cb, struct mattx_getdents64_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_getdents64_req req = {};
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;
    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }
    if (tw->count && fault_in_writeable((char __user *)tw->dirp, tw->count) == tw->count) {
        ret = -EFAULT;          // nothing was asked, the directory position did not move
        goto out;
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, tw->count);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req.orig_pid = tw->orig_pid;
    req.req_id = t->req_id;
    req.fd = tw->remote_fd;
    req.count = tw->count;

    mattx_dbg("[RPC] Thread %d: getdents64(remote fd %d, %u) as req %u, waiting...\n", current->pid, tw->remote_fd, tw->count, t->req_id);
    if (mattx_comm_send(link, MATTX_MSG_SYS_GETDENTS64_REQ, &req, sizeof(req)) < 0) {
        ret = -EIO;
    } else if (mattx_ticket_wait_killable(t) == 0) {
        ret = t->retval;
        if (ret > 0) {
            if (!t->data || t->data_len != ret)
                ret = -EIO;
            else if (copy_to_user(tw->dirp, t->data, ret))
                ret = -EFAULT;
        }
    }
    mattx_ticket_del(t);
    mattx_dbg("[RPC] getdents64(remote fd %d) returned %ld (thread %d)\n", tw->remote_fd, ret, current->pid);
out:
    regs->ax = ret;
    kfree(tw);
}

static int entry_handler_getdents64(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct getdents64_kretprobe_data *data = (struct getdents64_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int local_fd = (int)sys_regs->di;

    data->is_ghost = false;
    if (!real_task_work_add || !is_guest_process(current->tgid))
        return 0;
    if (local_fd >= 0) data->is_ghost = is_wormhole_fd(local_fd, &data->remote_fd);
    if (!data->is_ghost)
        return 0;
    mattx_dbg("[HOOK] getdents64: Intercepted Ghost FD %d (Remote: %d). Tunneling to VM1...\n", local_fd, data->remote_fd);
    data->di = sys_regs->di;
    data->dirp = sys_regs->si;
    data->count = min_t(u32, (u32)sys_regs->dx, MATTX_GETDENTS_MAX);
    sys_regs->di = -1; // Sabotage
    return 0;
}

static int ret_handler_getdents64(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct getdents64_kretprobe_data *data = (struct getdents64_kretprobe_data *)ri->data;
    struct mattx_getdents64_tw *tw;
    int home_node = -1; u32 orig_pid = 0; int i;

    if (!data->is_ghost)
        return 0;
    task_pt_regs(current)->di = data->di;       // the fd register survives a syscall
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING))
        return 0;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);
    if (home_node == -1)
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_getdents64_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = data->remote_fd;
    tw->count = data->count;
    tw->dirp = (void __user *)data->dirp;
    regs->ax = -EINTR;          // the task_work overwrites it with the real result
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- BATCH 2.3: PIPE2 ---
/*
 * 0066: pipe2() on the ticket + task_work pattern (as inotify_init, open, accept). The sabotaged native call returns -EFAULT
 * (pipefd was replaced by NULL); the task_work of the CALLING thread asks the home node for a pipe in the Deputy's table,
 * waits on its own ticket and writes the result into the thread's registers. Before, the legacy path (SIGSTOP + a worker that
 * polls every 100 ms) left the raw -EFAULT / a hard -EINTR in the registers when a recall caught the call in flight, and the
 * home node kept two orphaned pipe FDs. Now an interrupted call answers -ERESTARTSYS (restarted by the kernel) and a reply
 * nobody waits for closes both ends at the home node. The legacy path stays for real_task_work_add == NULL.
 */
struct mattx_pipe2_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int flags;
    int __user *pipefd;         // the application's int[2]: written by the task_work (the thread's own process context)
};

static void mattx_pipe2_tw_close_remote(struct mattx_pipe2_tw *tw, int remote_fd)
{
    struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);

    if (link) {
        struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
        mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
    }
}

static void mattx_pipe2_tw_fn(struct callback_head *cb) {
    struct mattx_pipe2_tw *tw = container_of(cb, struct mattx_pipe2_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_pipe2_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 2 * sizeof(int));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.flags = tw->flags;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: pipe2(flags 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_PIPE2_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: PIPE2_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) != 0) {
        mattx_dbg("[RPC] Thread %d: pipe2 req %u got no answer (the reply, if it still comes, closes the pipe at home)\n", current->pid, t->req_id);
        ret = -EINTR;
        goto done;
    }

    ret = t->retval;
    if (ret == 0) {
        int *remote_fds = (int *)t->data;

        if (!remote_fds || t->data_len != 2 * sizeof(int)) {
            ret = -EIO;
        } else {
            struct mattx_fake_fd_info *fd_info[2] = { NULL, NULL };
            struct file *fake_file[2] = { NULL, NULL };
            int local_fd[2] = { -1, -1 };
            int fdflags = (tw->flags & O_CLOEXEC) ? O_CLOEXEC : 0;
            int k;

            // Two proxy files, one per end (same file ops and flags as the legacy twin injector)
            for (k = 0; k < 2 && ret == 0; k++) {
                fd_info[k] = kmalloc(sizeof(*fd_info[k]), GFP_KERNEL);
                if (!fd_info[k]) { ret = -ENOMEM; break; }
                fd_info[k]->home_node = tw->home_node;
                fd_info[k]->orig_pid = tw->orig_pid;
                fd_info[k]->remote_fd = remote_fds[k];
                fake_file[k] = anon_inode_getfile("mattx_pipe_proxy", &mattx_fops, fd_info[k], O_RDWR);
                if (IS_ERR(fake_file[k])) {
                    ret = PTR_ERR(fake_file[k]);
                    fake_file[k] = NULL;
                    kfree(fd_info[k]);
                    fd_info[k] = NULL;
                    break;
                }
            }
            for (k = 0; k < 2 && ret == 0; k++) {
                local_fd[k] = get_unused_fd_flags(fdflags);       // native allocation: table growth, RLIMIT_NOFILE, O_CLOEXEC
                if (local_fd[k] < 0) { ret = local_fd[k]; local_fd[k] = -1; }
            }
            if (ret == 0) {
                int out_fds[2] = { local_fd[0], local_fd[1] };

                if (copy_to_user(tw->pipefd, out_fds, sizeof(out_fds)))
                    ret = -EFAULT;
            }

            if (ret == 0) {
                fd_install(local_fd[0], fake_file[0]);
                fd_install(local_fd[1], fake_file[1]);
                mattx_dbg("[RPC] Twin Injector Complete! Mapped Remote FDs [%d, %d] to Local FDs [%d, %d] (thread %d, req %u)\n",
                          remote_fds[0], remote_fds[1], local_fd[0], local_fd[1], current->pid, t->req_id);
            } else {
                // Undo: a proxy that exists closes its remote end in release(), the others are closed here
                for (k = 0; k < 2; k++) {
                    if (local_fd[k] >= 0) put_unused_fd(local_fd[k]);
                    if (fake_file[k])
                        fput(fake_file[k]);
                    else
                        mattx_pipe2_tw_close_remote(tw, remote_fds[k]);
                }
                mattx_dbg("[RPC] pipe2: could not build the local FDs (%ld), pipe at home closed again\n", ret);
            }
        }
    }

    mattx_dbg("[RPC] Illusion Complete! pipe2() returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // a pipe2 interrupted by the recall is restarted, not shown to the application
    kfree(tw);
}

struct pipe2_kretprobe_data { void __user *pipefd; int flags; bool sabotaged; };
static struct kretprobe pipe2_kprobe;

static int entry_handler_pipe2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    ((struct pipe2_kretprobe_data *)ri->data)->sabotaged = false;
    if (is_guest_process(current->tgid)) {
        struct pipe2_kretprobe_data *data = (struct pipe2_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->sabotaged = true;
        data->pipefd = (void __user *)sys_regs->di; data->flags = (int)sys_regs->si;
        sys_regs->di = 0; // Sabotage! (Pass NULL so native pipe2 fails safely)
    }
    return 0;
}

static int ret_handler_pipe2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct pipe2_kretprobe_data *data = (struct pipe2_kretprobe_data *)ri->data;

    // The entry hook replaced pipefd (rdi) in the user registers (the sabotage). Put the application's arguments back on
    // EVERY path out of here (legacy fallback, no home node, dying task): a restart of the call (-ERESTARTSYS) or the
    // application looking at its registers afterwards must see its own pointer, not NULL.
    if (data->sabotaged) {
        task_pt_regs(current)->di = (unsigned long)data->pipefd;
        task_pt_regs(current)->si = (unsigned long)(unsigned int)data->flags;
    }

    if (!is_guest_process(current->tgid)) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1 && real_task_work_add) {
        struct mattx_pipe2_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

        if (!tw) {
            regs->ax = -ENOMEM;
            return 0;
        }
        init_task_work(&tw->cb, mattx_pipe2_tw_fn);
        tw->orig_pid = orig_pid;
        tw->home_node = home_node;
        tw->flags = data->flags;
        tw->pipefd = (int __user *)data->pipefd;

        mattx_dbg("[HOOK] Intercepted pipe2(flags 0x%x) for %s. Thread %d waits on its own ticket...\n", data->flags, current->comm, current->pid);
        // The sabotaged call returned -EFAULT; the task_work overwrites it with the real result.
        regs->ax = -EINTR;

        if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            regs->ax = -EAGAIN;
        }
        return 0;
    }

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_pipe2 = true; rpc->pipe2_pipefd = data->pipefd; rpc->pipe2_flags = data->flags;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}


// ============================================================================
// THE INOTIFY WORMHOLE (VM2 side)
// inotify_init / inotify_init1 / inotify_add_watch / inotify_rm_watch
//
// The real inotify instance lives in the Deputy's fd table on VM1. The
// Surrogate only holds a mattx_vfs_proxy fake file, so these four syscalls
// must be tunneled home (see mattx_inotify.h for the full story).
//
// Same ticket pattern as read(), connect() and accept(): the (sabotaged)
// syscall returns, a task_work makes ONLY the calling thread wait on its own
// ticket, and the reply is matched by req_id. The thread that is blocked in
// read() on the proxy keeps sleeping undisturbed until IN_IGNORED wakes it.
// ============================================================================

mattx_sys_inotify_init1_fn real_sys_inotify_init1 = NULL;
mattx_sys_inotify_add_watch_fn real_sys_inotify_add_watch = NULL;
mattx_sys_inotify_rm_watch_fn real_sys_inotify_rm_watch = NULL;

static void *mattx_inotify_resolve_syscall(const char *symbol) {
    struct kprobe kp;
    void *addr = NULL;

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = symbol;
    if (register_kprobe(&kp) == 0) {
        addr = (void *)kp.addr;
        unregister_kprobe(&kp);
    }
    return addr;
}

// ---------------------------------------------------------------------------
// INOTIFY_RM_WATCH
// ---------------------------------------------------------------------------
struct mattx_inotify_rm_watch_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    int wd;
};

static void mattx_inotify_rm_watch_tw_fn(struct callback_head *cb) {
    struct mattx_inotify_rm_watch_tw *tw = container_of(cb, struct mattx_inotify_rm_watch_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_inotify_rm_watch_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    // The reply carries no data: only the result
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.wd = tw->wd;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: inotify_rm_watch(fd=%d, wd=%d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, tw->wd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_INOTIFY_RM_WATCH_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: INOTIFY_RM_WATCH_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

    mattx_dbg("[RPC] Illusion Complete! inotify_rm_watch() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // 0037b
    kfree(tw);
}

struct inotify_rm_watch_kretprobe_data { int fd; int wd; bool is_ghost;  unsigned long di; /* 0143: the register as passed; fd becomes the HOME fd number */ };
static struct kretprobe inotify_rm_watch_kprobe;

static int entry_handler_inotify_rm_watch(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_rm_watch_kretprobe_data *data = (struct inotify_rm_watch_kretprobe_data *)ri->data;
    data->is_ghost = false;

    if (is_guest_process(current->tgid) && real_task_work_add) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        int local_fd = (int)sys_regs->di;

        data->fd = local_fd;
        data->wd = (int)sys_regs->si;
        if (local_fd >= 0) data->is_ghost = is_wormhole_fd(local_fd, &data->fd);

        if (data->is_ghost) {
            mattx_dbg("[HOOK] inotify_rm_watch: Intercepted Ghost FD %d (Remote: %d, wd %d). Tunneling to VM1...\n", local_fd, data->fd, data->wd);
            data->di = sys_regs->di;
            sys_regs->di = -1; // Sabotage! The local syscall must fail.
        }
    }
    return 0;
}

static int ret_handler_inotify_rm_watch(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_rm_watch_kretprobe_data *data = (struct inotify_rm_watch_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the entry hook and the registry lookup below: a call from a non-leader thread of the Surrogate is sabotaged
    // on entry, and with a TID gate here it was never proxied (the application kept the sabotaged error for ever).
    if (!is_guest_process(current->tgid) || !data->is_ghost) return 0;
    // 0143: put the fd back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        // --- THE ATOMIC SHIELD ---
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        {
            struct mattx_inotify_rm_watch_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_inotify_rm_watch_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->fd;
                tw->wd = data->wd;

                mattx_dbg("[HOOK] Intercepted inotify_rm_watch(fd=%d). Thread %d waits on its own ticket...\n", data->fd, current->pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// INOTIFY_ADD_WATCH
// ---------------------------------------------------------------------------
struct mattx_inotify_add_watch_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;
    u32 mask;
    const char __user *path;    // read by the task_work: it runs in the thread's own process context
};

static void mattx_inotify_add_watch_tw_fn(struct callback_head *cb) {
    struct mattx_inotify_add_watch_tw *tw = container_of(cb, struct mattx_inotify_add_watch_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_inotify_add_watch_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    long len;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    memset(&req, 0, sizeof(req));

    // The path is resolved on the Home Node (the Deputy's cwd and root): ship the string, not the pointer.
    len = strncpy_from_user(req.path, tw->path, sizeof(req.path));
    if (len < 0) {
        ret = -EFAULT;
        goto out;
    }
    if (len >= (long)sizeof(req.path)) {
        ret = -ENAMETOOLONG;
        goto out;
    }

    // The reply carries no data: only the watch descriptor (or -errno)
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    req.orig_pid = tw->orig_pid;
    req.fd = tw->remote_fd;
    req.mask = tw->mask;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: inotify_add_watch(fd=%d, '%s', mask 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, req.path, tw->mask, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_INOTIFY_ADD_WATCH_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: INOTIFY_ADD_WATCH_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0)
        ret = t->retval;

    mattx_dbg("[RPC] Illusion Complete! inotify_add_watch() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);       // 0037b
    kfree(tw);
}

struct inotify_add_watch_kretprobe_data { int fd; u32 mask; const char __user *path; bool is_ghost;  unsigned long di; /* 0143: the register as passed; fd becomes the HOME fd number */ };
static struct kretprobe inotify_add_watch_kprobe;

static int entry_handler_inotify_add_watch(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_add_watch_kretprobe_data *data = (struct inotify_add_watch_kretprobe_data *)ri->data;
    data->is_ghost = false;

    if (is_guest_process(current->tgid) && real_task_work_add) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        int local_fd = (int)sys_regs->di;

        data->fd = local_fd;
        data->path = (const char __user *)sys_regs->si;
        data->mask = (u32)sys_regs->dx;
        if (local_fd >= 0) data->is_ghost = is_wormhole_fd(local_fd, &data->fd);

        if (data->is_ghost) {
            mattx_dbg("[HOOK] inotify_add_watch: Intercepted Ghost FD %d (Remote: %d, mask 0x%x). Tunneling to VM1...\n", local_fd, data->fd, data->mask);
            data->di = sys_regs->di;
            sys_regs->di = -1; // Sabotage! The local syscall must fail.
        }
    }
    return 0;
}

static int ret_handler_inotify_add_watch(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_add_watch_kretprobe_data *data = (struct inotify_add_watch_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    // By TGID, like the entry hook and the registry lookup below: a call from a non-leader thread of the Surrogate is sabotaged
    // on entry, and with a TID gate here it was never proxied (the application kept the sabotaged error for ever).
    if (!is_guest_process(current->tgid) || !data->is_ghost) return 0;
    // 0143: put the fd back on every path: an interrupted call is restarted with the user registers (F1)
    task_pt_regs(current)->di = data->di;

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        // --- THE ATOMIC SHIELD ---
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        {
            struct mattx_inotify_add_watch_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_inotify_add_watch_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->fd;
                tw->mask = data->mask;
                tw->path = data->path;

                mattx_dbg("[HOOK] Intercepted inotify_add_watch(fd=%d). Thread %d waits on its own ticket...\n", data->fd, current->pid);
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// INOTIFY_INIT / INOTIFY_INIT1
//
// Plain inotify_init() has no argument we could sabotage, so the local syscall
// is allowed to succeed: its fd is simply the placeholder slot that the proxy
// file is swapped into by the task_work. That keeps the fd number and the
// O_CLOEXEC bit the application sees. If the Home Node cannot create the
// instance (or the thread is interrupted), the Surrogate keeps the local one:
// graceful degradation (local watches) instead of an error that inotify_init()
// never returns natively.
// ---------------------------------------------------------------------------
struct mattx_inotify_init_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int flags;
    int local_fd;   // the placeholder fd the local syscall just created
};

static void mattx_inotify_init_tw_fn(struct callback_head *cb) {
    struct mattx_inotify_init_tw *tw = container_of(cb, struct mattx_inotify_init_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_inotify_init_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = tw->local_fd;    // default: keep the local instance

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        goto out;

    // The reply carries no data: the result is the new remote FD, or -errno
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t)
        goto out;

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.flags = tw->flags;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: inotify_init(flags 0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_INOTIFY_INIT_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: INOTIFY_INIT_REQ send failed. Keeping the local instance.\n", current->pid);
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0 && t->retval >= 0) {
        // The home node created an inotify instance in the Deputy's table as FD 'remote_fd': build the proxy FD
        int remote_fd = (int)t->retval;
        struct mattx_fake_fd_info *fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
        struct file *fake_file = ERR_PTR(-ENOMEM);

        if (fd_info) {
            fd_info->home_node = tw->home_node;
            fd_info->orig_pid = tw->orig_pid;
            fd_info->remote_fd = remote_fd;
            fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, O_RDONLY);
            mattx_proxy_allow_positional(fake_file);
            if (IS_ERR(fake_file)) kfree(fd_info);
        }

        if (!IS_ERR(fake_file)) {
            struct file *old_file = NULL;

            // Swap the proxy into the placeholder slot the local syscall allocated for us.
            spin_lock(&current->files->file_lock);
            {
                struct fdtable *fdt = files_fdtable(current->files);
                if (tw->local_fd < fdt->max_fds) {
                    old_file = rcu_dereference_raw(fdt->fd[tw->local_fd]);
                    if (old_file) rcu_assign_pointer(fdt->fd[tw->local_fd], fake_file);
                }
            }
            spin_unlock(&current->files->file_lock);

            if (old_file) {
                fput(old_file); // Releases the local placeholder instance
                mattx_dbg("[RPC] Illusion Complete! Mapped Remote inotify FD %d to Local FD %d (thread %d)\n", remote_fd, tw->local_fd, current->pid);
            } else {
                // The slot vanished under us (closed by another thread). Drop the proxy again,
                // its release() sends the CLOSE_REQ for the remote instance.
                fput(fake_file);
                ret = -EBADF;
            }
        } else {
            // No proxy: do not leak the instance on the home node
            struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
            mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
            mattx_dbg("[RPC] inotify_init: Failed to create the proxy file (%ld). Keeping the local instance.\n", PTR_ERR(fake_file));
        }
    } else {
        mattx_dbg("[RPC] inotify_init: Home Node gave no instance (%ld). Keeping the local instance.\n", t->retval);
    }

done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(tw);
}

struct inotify_init_kretprobe_data { int flags; bool is_guest; };
static struct kretprobe inotify_init_kprobe;
static struct kretprobe inotify_init1_kprobe;

static int entry_handler_inotify_init(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_init_kretprobe_data *data = (struct inotify_init_kretprobe_data *)ri->data;
    data->is_guest = is_guest_process(current->tgid) && config_migrate_file_io && real_task_work_add;
    data->flags = 0; // plain inotify_init() has no flags
    return 0;
}

static int entry_handler_inotify_init1(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_init_kretprobe_data *data = (struct inotify_init_kretprobe_data *)ri->data;
    data->is_guest = is_guest_process(current->tgid) && config_migrate_file_io && real_task_work_add;
    data->flags = data->is_guest ? (int)SYSCALL_REGS(regs)->di : 0;
    return 0;
}

static int ret_handler_inotify_init(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct inotify_init_kretprobe_data *data = (struct inotify_init_kretprobe_data *)ri->data;
    int local_fd = (int)regs_return_value(regs);
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_guest || local_fd < 0) return 0; // not ours, or the local syscall failed anyway

    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node;
            orig_pid = guest_registry[i].orig_pid;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        // --- THE ATOMIC SHIELD ---
        if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
            mattx_dbg("[HOOK] Surrogate %s is dying. Aborting RPC.\n", current->comm);
            return 0;
        }

        {
            struct mattx_inotify_init_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_inotify_init_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->flags = data->flags;
                tw->local_fd = local_fd;

                mattx_dbg("[HOOK] Intercepted inotify_init(flags 0x%x) for %s. Thread %d waits on its own ticket...\n", data->flags, current->comm, current->pid);

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
        }
    }
    return 0;
}


// ============================================================================
// BATCH 3.1: LOCAL MEMORY ALLOCATORS (Executes natively on VM2)
// ============================================================================

// --- 1. BRK ---
static struct kretprobe brk_kprobe;
static int entry_handler_brk(struct kretprobe_instance *ri, struct pt_regs *regs) {
    // We let brk execute natively on VM2 to allocate local heap memory.
    // (Logging this would spam dmesg and crash the node, as malloc calls it constantly!)
    return 0;
}
static int ret_handler_brk(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 2. MUNMAP ---
static struct kretprobe munmap_kprobe;
static int entry_handler_munmap(struct kretprobe_instance *ri, struct pt_regs *regs) {
    // Let the kernel free the local memory natively.
    return 0;
}
static int ret_handler_munmap(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 3. MREMAP ---
static struct kretprobe mremap_kprobe;
static int entry_handler_mremap(struct kretprobe_instance *ri, struct pt_regs *regs) {
    // Let the kernel resize the local memory natively.
    return 0;
}
static int ret_handler_mremap(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 4. MMAP (The Guardrail) ---
struct mmap_kretprobe_data { bool is_ghost; int fd; };
static struct kretprobe mmap_kprobe;

static int entry_handler_mmap(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct mmap_kretprobe_data *data = (struct mmap_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        
        // In x86_64, the mmap arguments are:
        // rdi=addr, rsi=len, rdx=prot, r10=flags, r8=fd, r9=offset
        int local_fd = (int)sys_regs->r8;
        data->fd = local_fd;
        data->is_ghost = false;

        if (local_fd >= 0) {
            data->is_ghost = is_wormhole_fd(local_fd, NULL);
        }

        if (data->is_ghost) {
            mattx_dbg("[HOOK] mmap: Ghost FD %d detected! Blocking local mmap (DSM not supported yet).\n", local_fd);
            // Sabotage the syscall so the kernel fails it safely
            sys_regs->di = -1; // Invalid address
            sys_regs->si = 0;  // Zero length
        }
    }
    return 0;
}

static int ret_handler_mmap(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct mmap_kretprobe_data *data = (struct mmap_kretprobe_data *)ri->data;
        if (data->is_ghost) {
            // Force Permission Denied! The app must handle the error.
            regs->ax = -EACCES; 
        }
    }
    return 0;
}



// ============================================================================
// BATCH 3.2: LOCAL MEMORY TUNERS (Executes natively on VM2)
// ============================================================================

// --- 1. MPROTECT ---
static struct kretprobe mprotect_kprobe;
static int entry_handler_mprotect(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        // x86_64 args: rdi=addr, rsi=len, rdx=prot
        mattx_dbg("[HOOK] mprotect: Local execution on VM2 (addr: 0x%lx, len: %lu, prot: %d)\n",
                  sys_regs->di, sys_regs->si, (int)sys_regs->dx);
    }
    return 0; // Let it execute natively!
}
static int ret_handler_mprotect(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 2. MADVISE ---
static struct kretprobe madvise_kprobe;
static int entry_handler_madvise(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        // x86_64 args: rdi=addr, rsi=length, rdx=advice
        mattx_dbg("[HOOK] madvise: Local execution on VM2 (addr: 0x%lx, len: %lu, advice: %d)\n",
                  sys_regs->di, sys_regs->si, (int)sys_regs->dx);
    }
    return 0; // Let it execute natively!
}
static int ret_handler_madvise(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 3. MBIND ---
static struct kretprobe mbind_kprobe;
static int entry_handler_mbind(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        // x86_64 args: rdi=addr, rsi=len, rdx=mode
        mattx_dbg("[HOOK] mbind: Local execution on VM2 (addr: 0x%lx, len: %lu, mode: %d)\n",
                  sys_regs->di, sys_regs->si, (int)sys_regs->dx);
    }
    return 0; // Let it execute natively!
}
static int ret_handler_mbind(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }



// ============================================================================
// BATCH 3.3: LOCAL SCHEDULER CONTROLS (Executes natively on VM2)
// ============================================================================

// --- 1. SCHED_GETAFFINITY ---
static struct kretprobe sched_getaffinity_kprobe;
static int entry_handler_sched_getaffinity(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        // x86_64 args: rdi=pid, rsi=len, rdx=user_mask_ptr
        mattx_dbg("[HOOK] sched_getaffinity: Local execution on VM2 (pid: %d, len: %u)\n",
                  (int)sys_regs->di, (unsigned int)sys_regs->si);
    }
    return 0; // Let it execute natively!
}
static int ret_handler_sched_getaffinity(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 2. SCHED_SETAFFINITY ---
static struct kretprobe sched_setaffinity_kprobe;
static int entry_handler_sched_setaffinity(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        // x86_64 args: rdi=pid, rsi=len, rdx=user_mask_ptr
        mattx_dbg("[HOOK] sched_setaffinity: Local execution on VM2 (pid: %d, len: %u)\n",
                  (int)sys_regs->di, (unsigned int)sys_regs->si);
    }
    return 0; // Let it execute natively!
}
static int ret_handler_sched_setaffinity(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }

// --- 3. SCHED_YIELD ---
static struct kretprobe sched_yield_kprobe;
static int entry_handler_sched_yield(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        mattx_dbg("[HOOK] sched_yield: Local execution on VM2. Yielding CPU.\n");
    }
    return 0; // Let it execute natively!
}
static int ret_handler_sched_yield(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }


// ==============================================================================
// 👶 THE CRADLE INTERCEPTOR (Newborn Thread Freezer)
// ==============================================================================
static struct kprobe wake_up_new_task_kprobe;

struct mattx_newborn_ctx {
    struct callback_head cb;
};

static void mattx_newborn_cb(struct callback_head *cb) {
    struct mattx_newborn_ctx *ctx = container_of(cb, struct mattx_newborn_ctx, cb);
    kfree(ctx);
    mattx_dbg("[CRADLE] Newborn thread %d freezing at user-space boundary!\n", current->pid);
    set_current_state(TASK_STOPPED);
    schedule();
}

static int entry_handler_wake_up_new_task(struct kprobe *p, struct pt_regs *regs) {
    // In wake_up_new_task(struct task_struct *p), the child task is in regs->di
    struct task_struct *child = (struct task_struct *)regs->di;
    bool is_growing = false;

    // Check if the current task (the Mother) is actively growing a gang!
    spin_lock(&export_lock);
    for (int i = 0; i < export_count; i++) {
        if (export_registry[i].orig_pid == current->tgid) {
            is_growing = export_registry[i].is_growing_gang;
            break;
        }
    }
    spin_unlock(&export_lock);

    if (is_growing && child) {
        struct mattx_newborn_ctx *ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
        if (ctx) {
            init_task_work(&ctx->cb, mattx_newborn_cb);
            if (real_task_work_add) {
                // Inject the freeze callback directly into the child's brain!
                real_task_work_add(child, &ctx->cb, TWA_SIGNAL);
                mattx_dbg("[CRADLE] Injected freeze callback into newborn thread %d\n", child->pid);
            } else {
                kfree(ctx);
            }
        }
    }
    return 0;
}
// ==============================================================================


// ==============================================================================
// 🎯 THE TGKILL TRANSLATOR (Signal Router)
// ==============================================================================
static struct kretprobe tgkill_kprobe;

static int entry_handler_tgkill(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    
    if (is_guest_process(current->tgid)) {
        u32 target_tid = (u32)sys_regs->si; // A home-node TID, or the real local TID of a thread created after the migration
        u32 target_tgid = (u32)sys_regs->di; // getpid() is spoofed, so this is the home-node PID
        
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                // Found our gang! Let's translate the TID.
                for (int j = 0; j < guest_registry[i].thread_count; j++) {
                    if (guest_registry[i].orig_tids[j] == target_tid) {
                        sys_regs->si = guest_registry[i].local_tids[j]; // Inject real VM2 TID!
                        mattx_dbg("[HOOK] tgkill translated VM1 TID %u -> VM2 TID %u\n", 
                                  target_tid, (u32)sys_regs->si);
                        break;
                    }
                }
                // The tgid must be the local one either way (the kernel checks that the TID
                // belongs to it). Threads created after the migration have no home TID and
                // keep their real one, so this is also needed when no TID was translated.
                if (target_tgid == guest_registry[i].orig_pid)
                    sys_regs->di = current->tgid;
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
    return 0;
}

static int ret_handler_tgkill(struct kretprobe_instance *ri, struct pt_regs *regs) {
    return 0; // We only need to modify the entry arguments!
}
// ==============================================================================




// ============================================================================
// DSM CONTROL PLANE KPROBES
// ============================================================================

// --- SHMGET (0130) ---
struct shmget_kretprobe_data { unsigned long si; int key; int shmflg; bool armed; };
static struct kretprobe shmget_kprobe;

struct mattx_shmget_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int key;
    int shmflg;
    size_t size;
};

static void mattx_shmget_tw_fn(struct callback_head *cb)
{
    struct mattx_shmget_tw *tw = container_of(cb, struct mattx_shmget_tw, cb);
    struct mattx_sys_shmget_req req = { .orig_pid = tw->orig_pid, .key = tw->key, .shmflg = tw->shmflg, .size = tw->size };
    struct mattx_ticket *t = NULL;
    long ret = -EINTR;

    if (fatal_signal_pending(current))
        goto out;
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req.req_id = t->req_id;
    mattx_dbg("[RPC] Thread %d: shmget(0x%x, %zu) as req %u...\n", current->pid, tw->key, tw->size, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_SHMGET_REQ, &req, sizeof(req));
    mattx_dbg("[RPC] Thread %d: shmget(0x%x) returned %ld\n", current->pid, tw->key, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(tw);
}

static int entry_handler_shmget(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmget_kretprobe_data *data = (struct shmget_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->armed = real_task_work_add && is_guest_process(current->tgid);
    if (!data->armed)
        return 0;
    data->key = (int)sys_regs->di;
    data->si = sys_regs->si;
    data->shmflg = (int)sys_regs->dx;
    // The size, not the key: with a key of -1 and IPC_CREAT the local call would CREATE a segment on this node.
    // No segment can have (or get) this size, so the local call changes nothing.
    sys_regs->si = ULONG_MAX;
    return 0;
}

static int ret_handler_shmget(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmget_kretprobe_data *data = (struct shmget_kretprobe_data *)ri->data;
    struct mattx_shmget_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->si = data->si;       // on every path: a restart needs the size
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_shmget_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->key = data->key;
    tw->shmflg = data->shmflg;
    tw->size = data->si;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- SHMCTL (0131) ---
struct shmctl_kretprobe_data { unsigned long di; int shmid; int cmd; void __user *buf; bool armed; };
static struct kretprobe shmctl_kprobe;

struct mattx_shmctl_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int shmid;
    int cmd;
    void __user *buf;
};

static void mattx_shmctl_tw_fn(struct callback_head *cb)
{
    struct mattx_shmctl_tw *tw = container_of(cb, struct mattx_shmctl_tw, cb);
    struct mattx_sys_shmctl_req req = { .orig_pid = tw->orig_pid, .shmid = tw->shmid, .cmd = tw->cmd };
    struct mattx_ticket *t = NULL;
    long ret = -EINTR;
    size_t len;

    if (fatal_signal_pending(current))
        goto out;
    // 0092: IPC_SET reads from the caller's memory, which only this node has
    if (tw->cmd == IPC_SET) {
        if (copy_from_user(req.data, tw->buf, sizeof(struct shmid64_ds))) {
            ret = -EFAULT;
            goto out;
        }
        req.data_len = sizeof(struct shmid64_ds);
    }
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, MATTX_SHMCTL_DATA);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }
    req.req_id = t->req_id;
    mattx_dbg("[RPC] Thread %d: shmctl(%d, %d) as req %u...\n", current->pid, tw->shmid, tw->cmd, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_SHMCTL_REQ, &req, sizeof(req));
    // 0092: as many bytes as the command writes, also for the commands that return a positive number
    len = mattx_shmctl_out_len(tw->cmd);
    if (ret >= 0 && len) {
        if (!t->data || t->data_len < len)
            ret = -EIO;
        else if (copy_to_user(tw->buf, t->data, len))
            ret = -EFAULT;
    }
    mattx_dbg("[RPC] Thread %d: shmctl(%d, %d) returned %ld\n", current->pid, tw->shmid, tw->cmd, ret);
out:
    mattx_ticket_del(t);
    task_pt_regs(current)->ax = ret;
    kfree(tw);
}

static int entry_handler_shmctl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmctl_kretprobe_data *data = (struct shmctl_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    // ALWAYS save the arguments so we can check them in the return handler!
    data->di = sys_regs->di;
    data->shmid = (int)sys_regs->di;
    data->cmd = (int)sys_regs->si;
    data->buf = (void __user *)sys_regs->dx;
    data->armed = real_task_work_add && is_guest_process(current->tgid);
    if (data->armed)
        sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_shmctl(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmctl_kretprobe_data *data = (struct shmctl_kretprobe_data *)ri->data;
    struct mattx_shmctl_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed)
        return 0;
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the id
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_shmctl_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->shmid = data->shmid;
    tw->cmd = data->cmd;
    tw->buf = data->buf;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}

// --- SHMDT (0132) ---
struct shmdt_kretprobe_data { unsigned long shmaddr; bool armed; };
static struct kretprobe shmdt_kprobe;

static void mattx_shm_disarm_schedule(unsigned long addr, long ret);   // 0047 (issue #84), defined below

struct mattx_shmdt_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    unsigned long shmaddr;
};

/*
 * The home node has detached @addr: the Surrogate's Hollow VMA there goes, with its dirty pages sent home first.
 * Runs in the thread that called shmdt().
 */
static void mattx_shm_drop_hollow(u32 orig_pid, int home_node, unsigned long addr)
{
    struct mattx_dsm_mapping dead;
    bool have_dead = false;
    unsigned long size_to_unmap = 0;
    int i, d;

    memset(&dead, 0, sizeof(dead));
    spin_lock(&guest_lock);
    for (i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid != current->tgid)
            continue;
        for (d = 0; d < guest_registry[i].dsm_count; d++) {
            if (guest_registry[i].dsm_map[d].base_addr == addr) {
                size_to_unmap = guest_registry[i].dsm_map[d].size;

                // The mapping (with the registry's reference on its tables) is ours now: it is flushed and freed
                // outside the spinlock. The last slot moves into the hole and is CLEARED, so that a later shmat
                // can never inherit its stale tables.
                dead = guest_registry[i].dsm_map[d];
                have_dead = true;
                guest_registry[i].dsm_map[d] = guest_registry[i].dsm_map[--guest_registry[i].dsm_count];
                memset(&guest_registry[i].dsm_map[guest_registry[i].dsm_count], 0, sizeof(struct mattx_dsm_mapping));
                break;
            }
        }
        break;
    }
    spin_unlock(&guest_lock);

    // Fire the Data Bombs safely outside the spinlock (the pages are freed further down)
    if (have_dead && config_dsm_mode == 2)
        mattx_dsm_map_flush(&dead, orig_pid, home_node, "shmdt");

    // The Magic Trick: Destroy the Hollow VMA on VM2!
    if (size_to_unmap > 0) {
        if (current->mm) {
            vm_munmap(addr, size_to_unmap);
            mattx_dbg("[DSM] Hollow VMA at 0x%lx (Size: %lu) destroyed on VM2.\n", addr, size_to_unmap);
        } else {
            mattx_dbg("[DSM] Warning: Surrogate has no mm, cannot unmap Hollow VMA.\n");
        }
    }

    // Only now, with the Hollow VMA gone and no PTE left that points at them, the pages and the tables can be freed
    if (have_dead)
        mattx_dsm_map_put(&dead);
}

// Asks the home node to detach @addr from the Deputy and waits. Returns what shmdt() returned there, or -errno.
static long mattx_shm_detach_home(u32 orig_pid, int home_node, unsigned long addr)
{
    struct mattx_sys_shmdt_req req = { .orig_pid = orig_pid, .shmaddr = addr };
    struct mattx_ticket *t = mattx_ticket_add(orig_pid, home_node, 0);
    long ret;

    if (!t)
        return -ENOMEM;
    req.req_id = t->req_id;
    mattx_dbg("[RPC] Thread %d: shmdt(0x%lx) as req %u...\n", current->pid, addr, t->req_id);
    ret = mattx_kpath_call(t, home_node, MATTX_MSG_SYS_SHMDT_REQ, &req, sizeof(req));
    mattx_ticket_del(t);
    return ret;
}

static void mattx_shmdt_tw_fn(struct callback_head *cb)
{
    struct mattx_shmdt_tw *tw = container_of(cb, struct mattx_shmdt_tw, cb);
    long ret = -EINTR;

    if (!fatal_signal_pending(current)) {
        ret = mattx_shm_detach_home(tw->orig_pid, tw->home_node, tw->shmaddr);
        // 0091: only if the home node detached. Else the Hollow VMA stays, and its pages with it.
        if (ret == 0)
            mattx_shm_drop_hollow(tw->orig_pid, tw->home_node, tw->shmaddr);
        mattx_dbg("[RPC] Thread %d: shmdt(0x%lx) returned %ld\n", current->pid, tw->shmaddr, ret);
    }
    task_pt_regs(current)->ax = ret;
    kfree(tw);
}

static int entry_handler_shmdt(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmdt_kretprobe_data *data = (struct shmdt_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    // ALWAYS save the address: the return handler of a native process needs it (0047), a guest needs it for the RPC
    data->shmaddr = (unsigned long)sys_regs->di;
    data->armed = real_task_work_add && is_guest_process(current->tgid);
    if (data->armed)
        sys_regs->di = -1; // Sabotage!
    return 0;
}

static int ret_handler_shmdt(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmdt_kretprobe_data *data = (struct shmdt_kretprobe_data *)ri->data;
    struct mattx_shmdt_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed) {
        // 0047 (issue #84): the native shmdt() fails with EINVAL when the P2 write-notify swapped the ops of the VMA
        if (!is_guest_process(current->tgid))
            mattx_shm_disarm_schedule(data->shmaddr, (long)regs_return_value(regs));
        return 0;
    }
    task_pt_regs(current)->di = data->shmaddr;  // on every path: a restart needs the address
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_shmdt_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->shmaddr = data->shmaddr;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}


// --- SHMAT (0133) ---
struct shmat_kretprobe_data { unsigned long di; int shmid; unsigned long shmaddr; int shmflg; bool armed; };
static struct kretprobe shmat_kprobe;

struct mattx_shmat_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int shmid;
    int shmflg;
    unsigned long shmaddr;
};

// Asks the home node to attach segment @shmid to the Deputy. 0: *addr and *size say where and how much.
static long mattx_shm_attach_home(struct mattx_shmat_tw *tw, unsigned long shmaddr, unsigned long *addr,
                                  unsigned long *size)
{
    struct mattx_sys_shmat_req req = { .orig_pid = tw->orig_pid, .shmid = tw->shmid, .shmflg = tw->shmflg,
                                       .shmaddr = shmaddr };
    struct mattx_ticket *t = mattx_ticket_add(tw->orig_pid, tw->home_node, 2 * sizeof(u64));
    long ret;

    if (!t)
        return -ENOMEM;
    req.req_id = t->req_id;
    mattx_dbg("[RPC] Thread %d: shmat(%d, 0x%lx) as req %u...\n", current->pid, tw->shmid, shmaddr, t->req_id);
    ret = mattx_kpath_call(t, tw->home_node, MATTX_MSG_SYS_SHMAT_REQ, &req, sizeof(req));
    if (!ret) {
        if (!t->data || t->data_len != 2 * sizeof(u64)) {
            ret = -EIO;
        } else {
            *addr = ((u64 *)t->data)[0];
            *size = ((u64 *)t->data)[1];
            if (!*size)
                ret = -EIO;
        }
    }
    mattx_ticket_del(t);
    return ret;
}

/*
 * THE HOLLOW CARVING: the blank VMA of @size bytes at exactly @addr (where the Deputy has the segment), its tripwires and
 * its entry in the DSM map. @fixed: what may already be at @addr is replaced, else it must be free.
 */
static long mattx_shm_carve(u32 shmid, int shmflg, unsigned long addr, unsigned long size, unsigned long fixed)
{
    unsigned long prot = PROT_READ | PROT_WRITE;
    struct vm_area_struct *vma;
    unsigned long hollow_addr;

    if (shmflg & SHM_RDONLY)
        prot = PROT_READ;

    // 1. Carve the blank VMA
    hollow_addr = vm_mmap(NULL, addr, size, prot, MAP_SHARED | MAP_ANONYMOUS | fixed, 0);
    if (IS_ERR_VALUE(hollow_addr))
        return (long)hollow_addr;

    // 2. The Tripwire Injection!
    mmap_write_lock(current->mm);
    vma = find_vma(current->mm, hollow_addr);
    if (vma && vma->vm_start == hollow_addr) {
        struct mattx_dsm_mapping dm;

        vma->vm_ops = &mattx_dsm_vm_ops; // Lay the trap!
        vm_flags_set(vma, vma->vm_flags | VM_PFNMAP); // Pure hardware PFN mapping!
        if (shmflg & SHM_RDONLY)
            mattx_vma_deny_write(vma);      // 0136: mprotect() says EACCES, as at home

        // 3. Register it in the DSM Map: its tables are sized by the segment, and the map of a guest grows on
        // demand, so there is no limit on the segments
        if (mattx_dsm_map_init(&dm, hollow_addr, shmid, size) == 0 && mattx_dsm_map_add(current->tgid, &dm) == 0)
            mattx_dbg("[DSM] Hollow VMA carved at 0x%lx (Size: %lu, SHMID: %d). Tripwire armed!\n", hollow_addr, size, shmid);
        else
            printk(KERN_ERR "MattX:[DSM] Could not register the DSM mapping of SHMID %d (Size: %lu): out of memory or Surrogate gone\n", shmid, size);
    }
    mmap_write_unlock(current->mm);
    return (long)hollow_addr;
}

/*
 * The application gets ONE address for its segment: the same here and in the Deputy (shmdt() names it, and after a recall
 * the Deputy's mapping is the one in use). The home node is asked first. If its choice is taken here (this process has
 * mapped memory since it left), a free range of this node is reserved and the home node is asked to attach exactly there.
 */
static long mattx_shm_attach(struct mattx_shmat_tw *tw)
{
    unsigned long addr = 0, size = 0, room, fixed;
    long ret;

    ret = mattx_shm_attach_home(tw, tw->shmaddr, &addr, &size);
    if (ret)
        return ret;
    fixed = (tw->shmflg & SHM_REMAP) ? MAP_FIXED : MAP_FIXED_NOREPLACE;
    ret = mattx_shm_carve(tw->shmid, tw->shmflg, addr, size, fixed);
    if (ret == (long)addr)
        return ret;
    mattx_shm_detach_home(tw->orig_pid, tw->home_node, addr);
    if (tw->shmaddr)
        return ret == -EEXIST ? -EINVAL : ret;  // the caller chose it, and it is taken: what shmat() says natively

    room = vm_mmap(NULL, 0, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, 0);
    if (IS_ERR_VALUE(room))
        return (long)room;
    mattx_dbg("[DSM] SHMID %d: 0x%lx is taken on this node, asking the home node for 0x%lx\n", tw->shmid, addr, room);
    ret = mattx_shm_attach_home(tw, room, &addr, &size);
    if (!ret) {
        ret = mattx_shm_carve(tw->shmid, tw->shmflg, room, size, MAP_FIXED);    // over our own reservation
        if (ret == (long)room)
            return ret;
        mattx_shm_detach_home(tw->orig_pid, tw->home_node, addr);
    }
    vm_munmap(room, size);
    return ret == -EINVAL ? -ENOMEM : ret;      // no address that is free on both nodes
}

static void mattx_shmat_tw_fn(struct callback_head *cb)
{
    struct mattx_shmat_tw *tw = container_of(cb, struct mattx_shmat_tw, cb);
    long ret = -EINTR;

    if (!fatal_signal_pending(current) && current->mm) {
        ret = mattx_shm_attach(tw);
        mattx_dbg("[RPC] Thread %d: shmat(%d) returned 0x%lx\n", current->pid, tw->shmid, ret);
    }
    task_pt_regs(current)->ax = ret;
    kfree(tw);
}

static int entry_handler_shmat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmat_kretprobe_data *data = (struct shmat_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    data->armed = real_task_work_add && is_guest_process(current->tgid);
    if (!data->armed)
        return 0;
    data->di = sys_regs->di;
    data->shmid = (int)sys_regs->di;
    data->shmaddr = (unsigned long)sys_regs->si;
    data->shmflg = (int)sys_regs->dx;
    sys_regs->di = -1; // Sabotage!
    return 0;
}

static void mattx_shm_arm_schedule(long ret);   // P2, defined below

static int ret_handler_shmat(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct shmat_kretprobe_data *data = (struct shmat_kretprobe_data *)ri->data;
    struct mattx_shmat_tw *tw;
    int home_node;
    u32 orig_pid;

    if (!data->armed) {
        if (!is_guest_process(current->tgid))
            mattx_shm_arm_schedule((long)regs_return_value(regs));  // P2: a native shmat() gets write-notify
        return 0;
    }
    task_pt_regs(current)->di = data->di;       // on every path: a restart needs the id
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING) || !mattx_kpath_guest(&orig_pid, &home_node))
        return 0;
    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        regs->ax = -ENOMEM;
        return 0;
    }
    init_task_work(&tw->cb, mattx_shmat_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->shmid = data->shmid;
    tw->shmflg = data->shmflg;
    tw->shmaddr = data->shmaddr;
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
    return 0;
}



// ============================================================================
// THE NATIVE HOME NODE INTERCEPTOR (VM1)
// ============================================================================
struct shmem_fault_kretprobe_data { bool needs_sync; struct inode *inode; u32 ipc_ns; u32 shmid; unsigned long offset; bool is_write; struct vm_fault *vmf; bool sysv; };
static struct kretprobe shmem_fault_kprobe;
static struct kretprobe shmem_page_mkwrite_kprobe; // <-- NEW: Catch native writes to SHARED pages!

static int entry_handler_shmem_fault(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct shmem_fault_kretprobe_data *data = (struct shmem_fault_kretprobe_data *)ri->data;
    data->needs_sync = false;
    data->vmf = NULL;
    data->sysv = false;

    // --- THE VIP PASS ---
    if (current->flags & PF_KTHREAD) return 0;

    if (config_dsm_mode == 2) {
        struct vm_fault *vmf = (struct vm_fault *)regs->di;
        data->vmf = vmf; // Save the VMF pointer so we can unlock the page later!
        
        if (vmf && vmf->vma && vmf->vma->vm_file && vmf->vma->vm_file->f_path.dentry->d_name.name) {
            if (strncmp(vmf->vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                u32 shmid = vmf->vma->vm_file->f_inode->i_ino;
                unsigned long offset = (vmf->address & PAGE_MASK) - vmf->vma->vm_start;
                bool is_write = (vmf->flags & FAULT_FLAG_WRITE) ? true : false;

                // STEP A (debug only): remember every SYSV fault, the ret handler re-checks the directory
                data->sysv = true; data->shmid = shmid; data->inode = vmf->vma->vm_file->f_inode; data->ipc_ns = 0; data->offset = offset; data->is_write = is_write;

                unsigned long page_idx = offset / PAGE_SIZE;
                struct mattx_dsm_master_dir *dir;

                // A page the directory does not know (no directory yet, or beyond the segment) is left alone
                spin_lock(&mattx_dsm_lock);
                dir = mattx_dsm_dir_lookup_inode(data->inode, page_idx);
                if (dir) {
                    data->ipc_ns = dir->ipc_ns;
                    u8 state = dir->page_state[page_idx];
                    u32 owner = dir->page_owner_pid[page_idx];

                    if (state == MATTX_PAGE_EXCLUSIVE && owner != 0) {
                        data->needs_sync = true; // We must flush the remote owner!
                    } else if (is_write && state == MATTX_PAGE_SHARED) {
                        // We must invalidate remote sharers!
                        u64 *mask = mattx_dsm_mask(dir, page_idx);

                        for (int n = 0; mask && n < MAX_NODES; n++) {
                            int n_idx = n / 64; int n_bit = n % 64;
                            if (mask[n_idx] & (1ULL << n_bit)) {
                                data->needs_sync = true; break;
                            }
                        }
                    }
                }
                spin_unlock(&mattx_dsm_lock);

                if (data->needs_sync) {
                    data->shmid = shmid;
                    data->offset = offset;
                    data->is_write = is_write;
                }
            }
        }
    }
    return 0;
}


// STEP E (issue #66). The entry handler above decides from the directory as it was BEFORE shmem_fault() ran;
// the PTE is installed only AFTER it returned. A fetch or write-acquire (state change + shootdown) in between
// is invisible to it. This asks the same question again, when shmem_fault() is done and the folio is locked:
// the pump changes the directory under the same folio lock (the folio fence in mattx_fileio.c), so the answer
// is final until the PTE is installed.
extern int config_mesi_mode;    // 0 = lazy, 1 = atomic, 2 = atomic + P3 (mattx_main.c)

// The atomic engine (STEP E fault re-check, P2 write-notify) runs in MESI_MODE 1 AND 2: mode 2 is mode 1 plus the
// acknowledged INVALIDATE of P3. Same condition as mattx_mesi_atomic() in mattx_fileio.c (static inline there).
// Gating on "== 1" switched the write-notify off in mode 2 and re-opened the read-then-write hole (mattx#66).
static inline bool mattx_hooks_mesi_atomic(void)
{
    return config_dsm_mode == 2 && config_mesi_mode >= 1;
}

static bool mattx_fault_sync_now(struct inode *inode, unsigned long page_idx, bool is_write, u32 *ipc_ns, u8 *state,
                                 int *nsharers)
{
    struct mattx_dsm_master_dir *dir;
    bool need = false;
    int n = 0;

    *state = 0;
    *nsharers = 0;
    spin_lock(&mattx_dsm_lock);
    dir = mattx_dsm_dir_lookup_inode(inode, page_idx);
    if (dir) {
        u64 *mask = mattx_dsm_mask(dir, page_idx);

        *ipc_ns = dir->ipc_ns;
        *state = dir->page_state[page_idx];
        for (int i = 0; mask && i < MAX_NODES / 64; i++)
            n += hweight64(mask[i]);
        *nsharers = n;
        if (*state == MATTX_PAGE_EXCLUSIVE && dir->page_owner_pid[page_idx] != 0)
            need = true;
        else if (is_write && *state == MATTX_PAGE_SHARED && n)
            need = true;
    }
    spin_unlock(&mattx_dsm_lock);
    return need;
}

static int ret_handler_shmem_fault(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct shmem_fault_kretprobe_data *data = (struct shmem_fault_kretprobe_data *)ri->data;

    // STEP E (MESI_MODE=1): the directory as it is NOW, with the folio locked. A fault that was let through at
    // entry, but meanwhile met a fetch / write-acquire, takes the sync way instead of installing a PTE past the
    // directory (it would stay writable for good: the FAULT-RACE of dsmreadwritetest atomic)
    if (!data->needs_sync && data->sysv && (regs->ax & VM_FAULT_LOCKED) && mattx_hooks_mesi_atomic()) {
        u8 st;
        int ns;

        if (mattx_fault_sync_now(data->inode, data->offset / PAGE_SIZE, data->is_write, &data->ipc_ns, &st, &ns)) {
            mattx_dbg("[MESI_VM1] FAULT-RACE: PID %d Page %lu of SHMID %u (%s): no sync at entry, but state=%u sharers=%d NOW -> routed to the sync worker\n",
                      current->pid, data->offset / PAGE_SIZE, data->shmid, data->is_write ? "write" : "read", st, ns);
            data->needs_sync = true;
        } else if (ns > 0) {
            mattx_dbg("[MESI_VM1] Fault passed: PID %d Page %lu of SHMID %u (%s), state=%u sharers=%d -> shmem_fault maps it\n",
                      current->pid, data->offset / PAGE_SIZE, data->shmid, data->is_write ? "write" : "read", st, ns);
        }
    }

    if (data->needs_sync) {
        // --- THE LOCK PICK ---
        // shmem_fault locked the physical page. Because we are aborting the fault,
        // we MUST unlock and release the page, otherwise our Kworker will deadlock trying to read it!
        if ((regs->ax & VM_FAULT_LOCKED) && data->vmf && data->vmf->page) {
            unlock_page(data->vmf->page);
            put_page(data->vmf->page);
            data->vmf->page = NULL;
        }

        // --- NEW: THE LEAKED LOCK FIX ---
        // If we return VM_FAULT_RETRY, the Linux kernel strictly requires us to drop the mmap_read_lock!
        // Since we hijacked the return value, we must do it manually on behalf of the native handler.
        if (current->mm) {
            mmap_read_unlock(current->mm);
        }
        // --------------------------------

        // Force the kernel to retry the fault later!
        regs->ax = VM_FAULT_RETRY;
        
        mattx_dbg("[MESI_VM1] Native Fault intercepted! Freezing PID %d to sync network...\n", current->pid);
        send_sig(SIGSTOP, current, 0);
        
        // Call the dedicated VM1 sync scheduler! (Clean cross-file API!)
        mattx_schedule_vm1_sync(current->pid, data->ipc_ns, data->shmid, data->offset, data->is_write);
    }
    return 0;
}



/*
 * P2: WRITE-NOTIFY ON VM1 (MESI_MODE=1, issue #66)
 *
 * The hole: SysV shm VMAs have no page_mkwrite, so the kernel does not track writes of them: a native READ fault
 * maps the page WRITABLE, and the following store retires without any fault. The directory never hears of it
 * (dsmreadwritetest rw / rwfield: the manager loads, then stores, and the remote sharer keeps its stale copy).
 *
 * The fix, natively: the VMA gets a copy of shm_vm_ops with a real page_mkwrite(). With a page_mkwrite the kernel
 * itself keeps vm_page_prot write-protected (vma_wants_writenotify): a read fault maps the page read-only, and the
 * first store faults into mattx_shm_page_mkwrite(), which asks the directory.
 *
 *  - Armed per VMA, when a native process returns from shmat() (task_work: process context, before the task
 *    runs another user instruction; a kretprobe cannot take mmap_write_lock). Only writable shared non-hugetlb
 *    SYSV VMAs, only in atomic mode. Children of a fork inherit the ops (vm_ops->open).
 *  - page_mkwrite() takes the folio lock and returns VM_FAULT_LOCKED, so the lock is held until the kernel has
 *    made the PTE writable: the folio fence of the pump (mattx_fileio.c) also covers this path.
 *  - A remote holder (the same predicate as the fault intercept) -> unlock, freeze the task, schedule the sync
 *    worker, return VM_FAULT_NOPAGE: the kernel finishes the fault without a PTE and drops the mmap lock itself
 *    (no manual lock handling like the VM_FAULT_RETRY of the shmem_fault intercept), the task stops on its way
 *    back to user space, and the store faults again when the sync worker woke it up.
 *  - Every armed VMA holds a module reference (open: +1, close: -1): rmmod is refused while one exists.
 *
 * Lock/order: folio lock -> mattx_dsm_lock (spinlock), as everywhere else.
 */
static struct vm_operations_struct mattx_shm_vm_ops;                // the clone
static const struct vm_operations_struct *mattx_shm_orig_ops;       // shm_vm_ops of the running kernel, learnt at runtime
static DEFINE_SPINLOCK(mattx_shm_ops_lock);
static atomic_t mattx_shm_armed = ATOMIC_INIT(0);

static vm_fault_t mattx_shm_page_mkwrite(struct vm_fault *vmf)
{
    struct vm_area_struct *vma = vmf->vma;
    struct folio *folio = page_folio(vmf->page);
    u32 shmid = vma->vm_file->f_inode->i_ino;
    unsigned long offset = (vmf->address & PAGE_MASK) - vma->vm_start;
    u32 ipc_ns = 0;
    u8 st;
    int ns;

    folio_lock(folio);
    if (folio->mapping != vma->vm_file->f_mapping) {
        folio_unlock(folio);
        return VM_FAULT_NOPAGE;     // truncated under us: the store faults again
    }

    // Kernel threads (the pump, the sync workers) pass, like in the shmem_fault intercept
    if (!(current->flags & PF_KTHREAD) && mattx_hooks_mesi_atomic() &&
        mattx_fault_sync_now(file_inode(vma->vm_file), offset / PAGE_SIZE, true, &ipc_ns, &st, &ns)) {
        folio_unlock(folio);
        mattx_dbg("[MESI_VM1] Write-notify: PID %d Page %lu of SHMID %u: state=%u sharers=%d -> routed to the sync worker\n",
                  current->pid, offset / PAGE_SIZE, shmid, st, ns);
        send_sig(SIGSTOP, current, 0);
        mattx_schedule_vm1_sync(current->pid, ipc_ns, shmid, offset, true);
        return VM_FAULT_NOPAGE;
    }
    return VM_FAULT_LOCKED;         // the kernel makes the PTE writable under the folio lock
}

// fork() duplicates the VMA: the child holds a module reference as well
static void mattx_shm_open(struct vm_area_struct *vma)
{
    __module_get(THIS_MODULE);
    atomic_inc(&mattx_shm_armed);
    if (mattx_shm_orig_ops->open)
        mattx_shm_orig_ops->open(vma);
}

static void mattx_shm_close(struct vm_area_struct *vma)
{
    if (mattx_shm_orig_ops->close)
        mattx_shm_orig_ops->close(vma);
    atomic_dec(&mattx_shm_armed);
    module_put(THIS_MODULE);
}

// Called with mmap_write_lock held
static void mattx_shm_arm_vma(struct vm_area_struct *vma)
{
    const struct vm_operations_struct *ops = vma->vm_ops;
    const char *name;

    if (!ops || !vma->vm_file || !vma->vm_file->f_path.dentry)
        return;
    if ((vma->vm_flags & (VM_WRITE | VM_SHARED | VM_HUGETLB)) != (VM_WRITE | VM_SHARED))
        return;                     // read-only attach, private, or hugetlb: nothing to track
    name = vma->vm_file->f_path.dentry->d_name.name;
    if (!name || strncmp(name, "SYSV", 4) != 0)
        return;
    if (ops == &mattx_shm_vm_ops || ops->page_mkwrite)
        return;                     // armed already, or somebody else tracks the writes

    spin_lock(&mattx_shm_ops_lock);
    if (!mattx_shm_orig_ops) {
        // The first SysV VMA teaches us the ops of this kernel: no symbol lookup for a static table
        mattx_shm_vm_ops = *ops;
        mattx_shm_vm_ops.open = mattx_shm_open;
        mattx_shm_vm_ops.close = mattx_shm_close;
        mattx_shm_vm_ops.page_mkwrite = mattx_shm_page_mkwrite;
        mattx_shm_orig_ops = ops;
    }
    spin_unlock(&mattx_shm_ops_lock);
    if (ops != mattx_shm_orig_ops)
        return;                     // other kind of SysV ops than the one we cloned: leave it alone

    if (!try_module_get(THIS_MODULE))
        return;
    vma->vm_ops = &mattx_shm_vm_ops;
    // What vma_set_page_prot() does for a VMA that wants write-notify: read faults map read-only from now on.
    // The shared and the private prot of a writable VMA differ in _PAGE_RW only (x86), so only that bit goes.
    // (pgprot_modify() is not an option for a module: its _PAGE_CHG_MASK reads cc_mask, which is not exported)
    vma->vm_page_prot = __pgprot(pgprot_val(vma->vm_page_prot) & ~_PAGE_RW);
    atomic_inc(&mattx_shm_armed);
    mattx_dbg("[MESI_VM1] Write-notify armed: SHMID %lu at 0x%lx (PID %d), %d armed VMA(s)\n",
              vma->vm_file->f_inode->i_ino, vma->vm_start, current->pid, atomic_read(&mattx_shm_armed));
}

struct mattx_shm_arm_work {
    struct callback_head cb;
    unsigned long addr;
};

static void mattx_shm_arm_twork(struct callback_head *cb)
{
    struct mattx_shm_arm_work *w = container_of(cb, struct mattx_shm_arm_work, cb);
    struct mm_struct *mm = current->mm;

    if (mm && mmap_write_lock_killable(mm) == 0) {
        struct vm_area_struct *vma = find_vma(mm, w->addr);

        if (vma && vma->vm_start == w->addr)
            mattx_shm_arm_vma(vma);
        mmap_write_unlock(mm);
    }
    kfree(w);
    module_put(THIS_MODULE);
}

// shmat() of a native process returned @ret: arm its VMA before the task runs user code again
static void mattx_shm_arm_schedule(long ret)
{
    struct mattx_shm_arm_work *w;

    if (!mattx_hooks_mesi_atomic())
        return;
    if (IS_ERR_VALUE((unsigned long)ret) || (current->flags & (PF_KTHREAD | PF_EXITING)) || !current->mm)
        return;
    if (!try_module_get(THIS_MODULE))
        return;
    w = kzalloc(sizeof(*w), GFP_ATOMIC);
    if (!w) {
        module_put(THIS_MODULE);
        return;
    }
    init_task_work(&w->cb, mattx_shm_arm_twork);
    w->addr = (unsigned long)ret;
    /* task_work_add() is not exported to modules; real_task_work_add is the kprobe-resolved pointer (mattx_migr.c) */
    if (!real_task_work_add || real_task_work_add(current, &w->cb, TWA_RESUME)) {
        kfree(w);
        module_put(THIS_MODULE);
    }
}

/*
 * 0047 (issue #84): a native shmdt() of an ARMED VMA failed with EINVAL.
 *
 * ksys_shmdt() finds "its" VMAs by pointer identity: vma->vm_ops == &shm_vm_ops. The write-notify (P2) gave the VMA
 * the CLONE mattx_shm_vm_ops, so the kernel found nothing to unmap and returned its initial -EINVAL (no side effect:
 * the failed shmdt() changed nothing). Natively fixed: the VMA is given its original ops back, then the system call
 * is restarted by the kernel itself, and this time ksys_shmdt() finds the VMA:
 *
 *  - the return handler of shmdt (a native process, EINVAL, at least one armed VMA somewhere) queues a task_work
 *    (TWA_SIGNAL) and does NOT touch the return value: a genuine EINVAL (bad address) must stay an EINVAL
 *  - the task_work runs in the task, on its way back to user space: mmap_write_lock, and the VMAs of THAT attach
 *    (the same rule as ksys_shmdt: (vm_start - addr) / PAGE_SIZE == vm_pgoff, including the fragments left by a
 *    partial munmap()/mprotect()) get shm_vm_ops, vm_page_prot gets its _PAGE_RW back
 *  - ONLY if it really disarmed a VMA, it sets the user return value to -ERESTARTNOINTR: get_signal() runs the task_work
 *    first, and arch_do_signal_or_restart() then rewinds the syscall instruction. No endless restart is possible:
 *    nothing disarmed -> the EINVAL stays
 *  - every armed VMA holds one module reference and one count of mattx_shm_armed (arm: +1 each, open: +1 each);
 *    mattx_shm_close() would give them back, but the original ops have no mattx_shm_close(): the disarm does it
 */
struct mattx_shm_disarm_work {
    struct callback_head cb;
    unsigned long addr;
};

// Called with mmap_write_lock held: true when the VMA was armed (by us) and has its original ops again
static bool mattx_shm_disarm_vma(struct vm_area_struct *vma, pid_t pid)
{
    if (!mattx_shm_orig_ops || vma->vm_ops != &mattx_shm_vm_ops)
        return false;
    vma->vm_ops = mattx_shm_orig_ops;
    vma->vm_page_prot = __pgprot(pgprot_val(vma->vm_page_prot) | _PAGE_RW);     // undo what mattx_shm_arm_vma() took away
    atomic_dec(&mattx_shm_armed);
    module_put(THIS_MODULE);
    mattx_dbg("[MESI_VM1] Write-notify disarmed: SHMID %lu at 0x%lx (PID %d, shmdt), %d armed VMA(s) left\n",
              vma->vm_file->f_inode->i_ino, vma->vm_start, pid, atomic_read(&mattx_shm_armed));
    return true;
}

// Disarms the attach at @addr in @mm (the address space of process @pid), so that shmdt() finds it. Returns the number
// of VMAs disarmed. May sleep. 0091: also used for the shmdt() a migrated process forwards home.
int mattx_shm_disarm_attach(struct mm_struct *mm, unsigned long addr, pid_t pid)
{
    struct vm_area_struct *vma;
    loff_t size = 0;
    int disarmed = 0;

    if (mmap_write_lock_killable(mm))
        return 0;
    vma = find_vma(mm, addr);
    // the same walk as ksys_shmdt(): the VMA that starts the attach, then its fragments
    while (vma && !(size && (loff_t)(vma->vm_end - addr) > size)) {
        if (vma->vm_ops == &mattx_shm_vm_ops && vma->vm_start >= addr &&
            (vma->vm_start - addr) / PAGE_SIZE == vma->vm_pgoff) {
            if (!size)
                size = i_size_read(file_inode(vma->vm_file));
            if (mattx_shm_disarm_vma(vma, pid))
                disarmed++;
        } else if (!size) {
            break;              // the first VMA is not one of ours: nothing to restart for
        }
        vma = find_vma(mm, vma->vm_end);
    }
    mmap_write_unlock(mm);
    return disarmed;
}

static void mattx_shm_disarm_twork(struct callback_head *cb)
{
    struct mattx_shm_disarm_work *w = container_of(cb, struct mattx_shm_disarm_work, cb);
    int disarmed = current->mm ? mattx_shm_disarm_attach(current->mm, w->addr, current->pid) : 0;

    if (disarmed) {
        struct pt_regs *uregs = task_pt_regs(current);

        if (uregs->ax == (unsigned long)-EINVAL) {
            uregs->ax = (unsigned long)-ERESTARTNOINTR;     // the kernel rewinds the syscall instruction: shmdt() again
            mattx_dbg("[MESI_VM1] Write-notify: PID %d shmdt(0x%lx) restarted after disarming %d VMA(s)\n",
                      current->pid, w->addr, disarmed);
        }
    }
    kfree(w);
    module_put(THIS_MODULE);
}

// The shmdt() of a native process returned @ret for the address @addr
static void mattx_shm_disarm_schedule(unsigned long addr, long ret)
{
    struct mattx_shm_disarm_work *w;

    if (ret != -EINVAL || atomic_read(&mattx_shm_armed) <= 0)
        return;                     // success, another error, or no armed VMA at all: nothing to do
    if ((current->flags & (PF_KTHREAD | PF_EXITING)) || !current->mm)
        return;
    if (!try_module_get(THIS_MODULE))
        return;
    w = kzalloc(sizeof(*w), GFP_ATOMIC);
    if (!w) {
        module_put(THIS_MODULE);
        return;
    }
    init_task_work(&w->cb, mattx_shm_disarm_twork);
    w->addr = addr;
    // TWA_SIGNAL: get_signal() runs the work first, then the restart logic sees the return value the work leaves
    if (!real_task_work_add || real_task_work_add(current, &w->cb, TWA_SIGNAL)) {
        kfree(w);
        module_put(THIS_MODULE);
    }
}



// ============================================================================
// MODE 3: THE HARDWARE EXCEPTION CATCHER (DIE NOTIFIER)
// ============================================================================

static int mattx_die_cb(struct notifier_block *nb, unsigned long val, void *data) {
    struct die_args *args = data;
    struct pt_regs *regs = args->regs;

    // We only care about Debug Exceptions (#DB) caused by our Single-Step Trap Flag!
    if (val == DIE_DEBUG && config_dsm_mode == 3 && current->mm && is_guest_process(current->tgid)) {
        bool pending = false;
        bool is_write = false;
        unsigned long fault_addr = 0;
        u32 shmid = 0;
        int home_node = -1;
        u32 orig_pid = 0;

        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                if (guest_registry[i].dsm_step_pending) {
                    pending = true;
                    is_write = guest_registry[i].dsm_step_is_write;
                    fault_addr = guest_registry[i].dsm_step_addr;
                    shmid = guest_registry[i].dsm_step_shmid;
                    home_node = guest_registry[i].home_node;
                    orig_pid = guest_registry[i].orig_pid;
                    guest_registry[i].dsm_step_pending = false; // Clear it!
                }
                break;
            }
        }
        spin_unlock(&guest_lock);

        if (pending) {
            // 1. Clear the Trap Flag so the CPU resumes normal speed
            if (regs) regs->flags &= ~X86_EFLAGS_TF;

            mattx_dbg("[DSM_MODE3] Caught #DB Trap via Die Notifier! Injecting Cleanup Callback...\n");

            // 2. Inject the Cleanup Callback
            mattx_inject_dsm_cleanup(orig_pid, home_node, shmid, fault_addr, is_write);

            // 3. THE SABOTAGE: Tell the kernel "I am a debugger, I handled this!"
            // This instantly aborts the kernel's signal delivery pipeline!
            return NOTIFY_STOP;
        }
    }
    
    // If it wasn't us, let the kernel handle it normally
    return NOTIFY_DONE; 
}

static struct notifier_block mattx_die_notifier = {
    .notifier_call = mattx_die_cb,
    .priority = 0x7fffffff, // Highest priority! We catch it before anyone else!
};

// ============================================================================
// BATCH 4: THE STALE-DEADLINE CLOCK FIX (mattx#20)
// ============================================================================
// clock_nanosleep(CLOCKID, TIMER_ABSTIME, ...) encodes its deadline as a raw
// CLOCK_MONOTONIC/CLOCK_BOOTTIME value, and CLOCK_MONOTONIC is relative to
// each kernel's own boot instant -- NOT wall-clock time. A process that was
// frozen mid-sleep (or whose libc/runtime retry loop re-issues the syscall
// against a stack-resident, pre-migration deadline -- confirmed via
// /proc/<pid>/stack showing a migrated dd_migtest.py Surrogate genuinely
// blocked in hrtimer_nanosleep()/clock_nanosleep() moments after arriving on
// the target node) carries a deadline that's only meaningful in the SOURCE
// node's own clock frame. Reused verbatim on the TARGET node it can be wildly
// wrong -- e.g. forward migration FROM a node with a LARGER CLOCK_MONOTONIC
// TO one with a SMALLER one leaves the process waiting for the target's own
// clock to climb up to a huge stale number it hasn't caught up to yet,
// stalling for a very long time (effectively forever for practical purposes).
//
// This does NOT fix the fully general case of arbitrary userspace code
// computing elapsed time via two separate clock_gettime(CLOCK_MONOTONIC)
// vDSO reads straddling a migration -- that needs real time namespaces
// (CLONE_NEWTIME), which is out of scope here. It fixes exactly the
// clock_nanosleep(CLOCK_MONOTONIC/BOOTTIME, TIMER_ABSTIME) case, which is
// what's actually blocking, since that path is always a real syscall (never
// vDSO-fast-pathed, since it can block).
//
// Plain nanosleep() is NOT hooked: it has no TIMER_ABSTIME concept at all
// (it only ever takes a relative duration), so it cannot carry a stale
// absolute deadline across a migration in the first place.
//
// We hook common_nsleep_timens() -- the internal helper CLOCK_MONOTONIC and
// CLOCK_BOOTTIME route through via clock_nanosleep()'s k_clock ops table on
// this kernel (confirmed by the actual crash's /proc/<pid>/stack showing
// common_nsleep_timens as the direct caller of hrtimer_nanosleep), NOT the
// raw __x64_sys_clock_nanosleep() syscall wrapper. By this point in the call
// chain the timespec has already been copied in from userspace into a
// kernel-local struct timespec64 on the caller's stack, so we can read/
// correct it with a direct pointer dereference -- no access_process_vm()
// round-trip needed, and no risk of racing the syscall's own copy_from_user.
// We also register on common_nsleep() (the non-timens sibling used by other
// clockids on some kernel configurations) as a defensive fallback in case a
// different kernel routes CLOCK_MONOTONIC/BOOTTIME through it instead; it's
// a harmless extra registration if unused.
//
// The offset itself is supplied by mattx_clock_fixup_register()/
// mattx_clock_fixup_consume() (mattx_guest.c), populated once per thread at
// Awakening (both the forward Surrogate wake-up and the Deputy return
// wake-up in mattx_import.c) and consumed AT MOST ONCE per thread here. This
// one-shot consumption is deliberate: only the deadline that was already
// resident in memory at freeze time is stale. Any clock_nanosleep() call a
// thread makes AFTER that first (corrected) one computes its own deadline
// fresh, against the vDSO's live view of whichever node it's now actually
// running on, so it's already correct -- adding the offset again would
// corrupt it. Gating on is_guest_process() alone (which stays true for the
// Surrogate's entire remaining lifetime) would NOT be safe here for exactly
// that reason.
static struct kretprobe clock_nanosleep_timens_kprobe;
static struct kretprobe clock_nanosleep_kprobe;

static int entry_handler_clock_nanosleep(struct kretprobe_instance *ri, struct pt_regs *regs) {
    clockid_t which_clock = (clockid_t)regs->di;
    int flags = (int)regs->si;
    struct timespec64 *rqtp = (struct timespec64 *)regs->dx;
    pid_t my_tgid = current->tgid;
    pid_t my_tid = current->pid;
    s64 offset_ns;
    s64 old_ns, new_ns;

    if (!(flags & TIMER_ABSTIME)) return 0; // Relative sleep -- can't be stale, leave it alone.
    if (which_clock != CLOCK_MONOTONIC && which_clock != CLOCK_BOOTTIME) return 0;
    if (!rqtp) return 0;

    if (!mattx_clock_fixup_consume(my_tgid, my_tid, &offset_ns)) return 0; // nothing pending for this thread
    if (offset_ns == 0) return 0; // Same-clock migration (or no drift) -- nothing to correct.

    old_ns = (s64)rqtp->tv_sec * NSEC_PER_SEC + (s64)rqtp->tv_nsec;
    new_ns = old_ns + offset_ns;
    if (new_ns < 0) new_ns = 0; // Never hand the kernel a negative/garbage deadline.

    rqtp->tv_sec  = new_ns / NSEC_PER_SEC;
    rqtp->tv_nsec = new_ns % NSEC_PER_SEC;

    mattx_dbg("[HOOK] Corrected stale post-migration clock_nanosleep deadline for PID %d (tid %d): "
              "%lld ns -> %lld ns (offset %lld ns)\n", my_tgid, my_tid, old_ns, new_ns, offset_ns);

    return 0;
}
static int ret_handler_clock_nanosleep(struct kretprobe_instance *ri, struct pt_regs *regs) { return 0; }









// --- KPROBE REGISTRATION ---

/*
 * Kretprobes that registered successfully, in registration order.
 *
 * Some hook targets do not exist on every kernel (e.g. shmem_page_mkwrite is
 * gone on 6.12: register_kretprobe() returns -ENOENT) and a failed
 * registration is deliberately non-fatal. Calling unregister_kretprobe() on
 * such a probe is not safe though: it does rethook_free(rp->rh) with rp->rh
 * still NULL and oopses, which took the node down on every "rmmod mattx"
 * (mattx#36). So only probes that registered are ever unregistered.
 */
static struct kretprobe *mattx_registered_krp[128];
static int mattx_nregistered_krp;

static int mattx_register_kretprobe(struct kretprobe *rp)
{
    int ret;

    if (mattx_nregistered_krp >= ARRAY_SIZE(mattx_registered_krp)) {
        printk(KERN_ERR "MattX: too many kretprobes, raise mattx_registered_krp[]\n");
        return -ENOSPC;
    }
    ret = register_kretprobe(rp);
    if (ret == 0)
        mattx_registered_krp[mattx_nregistered_krp++] = rp;
    return ret;
}

int mattx_hooks_init(void) {
    int ret;
    memset(&openat_kprobe, 0, sizeof(openat_kprobe));
    openat_kprobe.kp.symbol_name = "do_sys_openat2";
    openat_kprobe.entry_handler = entry_handler_openat;
    openat_kprobe.handler = ret_handler_openat;
    openat_kprobe.data_size = sizeof(struct kretprobe_data); 
    openat_kprobe.maxactive = 64; 

    ret = mattx_register_kretprobe(&openat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed, returned %d\n", ret);
        return ret;
    }

    memset(&unlinkat_kprobe, 0, sizeof(unlinkat_kprobe));
    unlinkat_kprobe.kp.symbol_name = "__x64_sys_unlinkat";
    unlinkat_kprobe.entry_handler = entry_handler_unlinkat;
    unlinkat_kprobe.handler = ret_handler_unlink;
    unlinkat_kprobe.data_size = sizeof(struct unlink_kretprobe_data);
    unlinkat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&unlinkat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for unlinkat, returned %d\n", ret);
    }

    memset(&unlink_kprobe, 0, sizeof(unlink_kprobe));
    unlink_kprobe.kp.symbol_name = "__x64_sys_unlink";
    unlink_kprobe.entry_handler = entry_handler_unlink;
    unlink_kprobe.handler = ret_handler_unlink;
    unlink_kprobe.data_size = sizeof(struct unlink_kretprobe_data);
    unlink_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&unlink_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for unlink, returned %d\n", ret);
    }

    memset(&rmdir_kprobe, 0, sizeof(rmdir_kprobe));
    rmdir_kprobe.kp.symbol_name = "__x64_sys_rmdir";
    rmdir_kprobe.entry_handler = entry_handler_rmdir;
    rmdir_kprobe.handler = ret_handler_unlink;
    rmdir_kprobe.data_size = sizeof(struct unlink_kretprobe_data);
    rmdir_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&rmdir_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for rmdir, returned %d\n", ret);
    }

    memset(&mkdirat_kprobe, 0, sizeof(mkdirat_kprobe));
    mkdirat_kprobe.kp.symbol_name = "__x64_sys_mkdirat";
    mkdirat_kprobe.entry_handler = entry_handler_mkdirat;
    mkdirat_kprobe.handler = ret_handler_mkdir;
    mkdirat_kprobe.data_size = sizeof(struct mkdir_kretprobe_data);
    mkdirat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&mkdirat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for mkdirat, returned %d\n", ret);
    }

    memset(&mkdir_kprobe, 0, sizeof(mkdir_kprobe));
    mkdir_kprobe.kp.symbol_name = "__x64_sys_mkdir";
    mkdir_kprobe.entry_handler = entry_handler_mkdir;
    mkdir_kprobe.handler = ret_handler_mkdir;
    mkdir_kprobe.data_size = sizeof(struct mkdir_kretprobe_data);
    mkdir_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&mkdir_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for mkdir, returned %d\n", ret);
    }

    memset(&renameat2_kprobe, 0, sizeof(renameat2_kprobe));
    renameat2_kprobe.kp.symbol_name = "__x64_sys_renameat2";
    renameat2_kprobe.entry_handler = entry_handler_renameat2;
    renameat2_kprobe.handler = ret_handler_rename;
    renameat2_kprobe.data_size = sizeof(struct rename_kretprobe_data);
    renameat2_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&renameat2_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for renameat2, returned %d\n", ret);
    }

    memset(&renameat_kprobe, 0, sizeof(renameat_kprobe));
    renameat_kprobe.kp.symbol_name = "__x64_sys_renameat";
    renameat_kprobe.entry_handler = entry_handler_renameat;
    renameat_kprobe.handler = ret_handler_rename;
    renameat_kprobe.data_size = sizeof(struct rename_kretprobe_data);
    renameat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&renameat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for renameat, returned %d\n", ret);
    }

    memset(&rename_kprobe, 0, sizeof(rename_kprobe));
    rename_kprobe.kp.symbol_name = "__x64_sys_rename";
    rename_kprobe.entry_handler = entry_handler_rename;
    rename_kprobe.handler = ret_handler_rename;
    rename_kprobe.data_size = sizeof(struct rename_kretprobe_data);
    rename_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&rename_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for rename, returned %d\n", ret);
    }

    memset(&linkat_kprobe, 0, sizeof(linkat_kprobe));
    linkat_kprobe.kp.symbol_name = "__x64_sys_linkat";
    linkat_kprobe.entry_handler = entry_handler_linkat;
    linkat_kprobe.handler = ret_handler_link;
    linkat_kprobe.data_size = sizeof(struct link_kretprobe_data);
    linkat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&linkat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for linkat, returned %d\n", ret);
    }

    memset(&link_kprobe, 0, sizeof(link_kprobe));
    link_kprobe.kp.symbol_name = "__x64_sys_link";
    link_kprobe.entry_handler = entry_handler_link;
    link_kprobe.handler = ret_handler_link;
    link_kprobe.data_size = sizeof(struct link_kretprobe_data);
    link_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&link_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for link, returned %d\n", ret);
    }

    memset(&symlinkat_kprobe, 0, sizeof(symlinkat_kprobe));
    symlinkat_kprobe.kp.symbol_name = "__x64_sys_symlinkat";
    symlinkat_kprobe.entry_handler = entry_handler_symlinkat;
    symlinkat_kprobe.handler = ret_handler_symlink;
    symlinkat_kprobe.data_size = sizeof(struct symlink_kretprobe_data);
    symlinkat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&symlinkat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for symlinkat, returned %d\n", ret);
    }

    memset(&symlink_kprobe, 0, sizeof(symlink_kprobe));
    symlink_kprobe.kp.symbol_name = "__x64_sys_symlink";
    symlink_kprobe.entry_handler = entry_handler_symlink;
    symlink_kprobe.handler = ret_handler_symlink;
    symlink_kprobe.data_size = sizeof(struct symlink_kretprobe_data);
    symlink_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&symlink_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for symlink, returned %d\n", ret);
    }

    memset(&fchmodat2_kprobe, 0, sizeof(fchmodat2_kprobe));
    fchmodat2_kprobe.kp.symbol_name = "__x64_sys_fchmodat2";
    fchmodat2_kprobe.entry_handler = entry_handler_fchmodat2;
    fchmodat2_kprobe.handler = ret_handler_chmod;
    fchmodat2_kprobe.data_size = sizeof(struct chmod_kretprobe_data);
    fchmodat2_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&fchmodat2_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for fchmodat2, returned %d\n", ret);
    }

    memset(&fchmodat_kprobe, 0, sizeof(fchmodat_kprobe));
    fchmodat_kprobe.kp.symbol_name = "__x64_sys_fchmodat";
    fchmodat_kprobe.entry_handler = entry_handler_fchmodat;
    fchmodat_kprobe.handler = ret_handler_chmod;
    fchmodat_kprobe.data_size = sizeof(struct chmod_kretprobe_data);
    fchmodat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&fchmodat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for fchmodat, returned %d\n", ret);
    }

    memset(&chmod_kprobe, 0, sizeof(chmod_kprobe));
    chmod_kprobe.kp.symbol_name = "__x64_sys_chmod";
    chmod_kprobe.entry_handler = entry_handler_chmod;
    chmod_kprobe.handler = ret_handler_chmod;
    chmod_kprobe.data_size = sizeof(struct chmod_kretprobe_data);
    chmod_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&chmod_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for chmod, returned %d\n", ret);
    }

    memset(&fchownat_kprobe, 0, sizeof(fchownat_kprobe));
    fchownat_kprobe.kp.symbol_name = "__x64_sys_fchownat";
    fchownat_kprobe.entry_handler = entry_handler_fchownat;
    fchownat_kprobe.handler = ret_handler_chown;
    fchownat_kprobe.data_size = sizeof(struct chown_kretprobe_data);
    fchownat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&fchownat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for fchownat, returned %d\n", ret);
    }

    memset(&chown_kprobe, 0, sizeof(chown_kprobe));
    chown_kprobe.kp.symbol_name = "__x64_sys_chown";
    chown_kprobe.entry_handler = entry_handler_chown;
    chown_kprobe.handler = ret_handler_chown;
    chown_kprobe.data_size = sizeof(struct chown_kretprobe_data);
    chown_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&chown_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for chown, returned %d\n", ret);
    }

    memset(&lchown_kprobe, 0, sizeof(lchown_kprobe));
    lchown_kprobe.kp.symbol_name = "__x64_sys_lchown";
    lchown_kprobe.entry_handler = entry_handler_lchown;
    lchown_kprobe.handler = ret_handler_chown;
    lchown_kprobe.data_size = sizeof(struct chown_kretprobe_data);
    lchown_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&lchown_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for lchown, returned %d\n", ret);
    }

    memset(&ftruncate_kprobe, 0, sizeof(ftruncate_kprobe));
    ftruncate_kprobe.kp.symbol_name = "__x64_sys_ftruncate";
    ftruncate_kprobe.entry_handler = entry_handler_ftruncate;
    ftruncate_kprobe.handler = ret_handler_ftruncate;
    ftruncate_kprobe.data_size = sizeof(struct ftruncate_kretprobe_data);
    ftruncate_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&ftruncate_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX:[HOOK] Failed to register ftruncate kretprobe: %d\n", ret);

    memset(&truncate_kprobe, 0, sizeof(truncate_kprobe));
    truncate_kprobe.kp.symbol_name = "__x64_sys_truncate";
    truncate_kprobe.entry_handler = entry_handler_truncate;
    truncate_kprobe.handler = ret_handler_truncate;
    truncate_kprobe.data_size = sizeof(struct truncate_kretprobe_data);
    truncate_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&truncate_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for truncate, returned %d\n", ret);
    }

    memset(&utimensat_kprobe, 0, sizeof(utimensat_kprobe));
    utimensat_kprobe.kp.symbol_name = "__x64_sys_utimensat";
    utimensat_kprobe.entry_handler = entry_handler_utimensat;
    utimensat_kprobe.handler = ret_handler_utimensat;
    utimensat_kprobe.data_size = sizeof(struct utimensat_kretprobe_data);
    utimensat_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&utimensat_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for utimensat, returned %d\n", ret);
    }

    memset(&chdir_kprobe, 0, sizeof(chdir_kprobe));
    chdir_kprobe.kp.symbol_name = "__x64_sys_chdir";
    chdir_kprobe.entry_handler = entry_handler_chdir;
    chdir_kprobe.handler = ret_handler_chdir;
    chdir_kprobe.data_size = sizeof(struct chdir_kretprobe_data);
    chdir_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&chdir_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for chdir, returned %d\n", ret);
    }

    memset(&fchdir_kprobe, 0, sizeof(fchdir_kprobe));
    fchdir_kprobe.kp.symbol_name = "__x64_sys_fchdir";
    fchdir_kprobe.entry_handler = entry_handler_fchdir;
    fchdir_kprobe.handler = ret_handler_fchdir;
    fchdir_kprobe.data_size = sizeof(struct fchdir_kretprobe_data);
    fchdir_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&fchdir_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for fchdir, returned %d\n", ret);
    }

    memset(&getcwd_kprobe, 0, sizeof(getcwd_kprobe));
    getcwd_kprobe.kp.symbol_name = "__x64_sys_getcwd";
    getcwd_kprobe.entry_handler = entry_handler_getcwd;
    getcwd_kprobe.handler = ret_handler_getcwd;
    getcwd_kprobe.data_size = sizeof(struct getcwd_kretprobe_data);
    getcwd_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&getcwd_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for getcwd, returned %d\n", ret);
    }

    memset(&socket_kprobe, 0, sizeof(socket_kprobe));
    socket_kprobe.kp.symbol_name = "__sys_socket";
    socket_kprobe.entry_handler = entry_handler_socket;
    socket_kprobe.handler = ret_handler_socket;
    socket_kprobe.data_size = sizeof(struct socket_kretprobe_data);
    socket_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&socket_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for socket, returned %d\n", ret);
    }

    memset(&connect_kprobe, 0, sizeof(connect_kprobe));
    connect_kprobe.kp.symbol_name = "__sys_connect";
    connect_kprobe.entry_handler = entry_handler_connect;
    connect_kprobe.handler = ret_handler_connect;
    connect_kprobe.data_size = sizeof(struct connect_kretprobe_data);
    connect_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&connect_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for connect, returned %d\n", ret);
    }

    memset(&bind_kprobe, 0, sizeof(bind_kprobe));
    bind_kprobe.kp.symbol_name = "__sys_bind";
    bind_kprobe.entry_handler = entry_handler_bind;
    bind_kprobe.handler = ret_handler_bind;
    bind_kprobe.data_size = sizeof(struct connect_kretprobe_data); // we reuse connect data structure
    bind_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&bind_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for bind, returned %d\n", ret);

    memset(&listen_kprobe, 0, sizeof(listen_kprobe));
    listen_kprobe.kp.symbol_name = "__sys_listen";
    listen_kprobe.entry_handler = entry_handler_listen;
    listen_kprobe.handler = ret_handler_listen;
    listen_kprobe.data_size = sizeof(struct listen_kretprobe_data);
    listen_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&listen_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for listen, returned %d\n", ret);

    // SENDTO / RECVFROM ---
    memset(&sendto_kprobe, 0, sizeof(sendto_kprobe));
    sendto_kprobe.kp.symbol_name = "__sys_sendto";
    sendto_kprobe.entry_handler = entry_handler_sendto;
    sendto_kprobe.handler = ret_handler_sendto;
    sendto_kprobe.data_size = sizeof(struct sendto_kretprobe_data);
    sendto_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&sendto_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for sendto, returned %d\n", ret);

    memset(&recvfrom_kprobe, 0, sizeof(recvfrom_kprobe));
    recvfrom_kprobe.kp.symbol_name = "__sys_recvfrom";
    recvfrom_kprobe.entry_handler = entry_handler_recvfrom;
    recvfrom_kprobe.handler = ret_handler_recvfrom;
    recvfrom_kprobe.data_size = sizeof(struct recvfrom_kretprobe_data);
    recvfrom_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&recvfrom_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for recvfrom, returned %d\n", ret);

    memset(&accept_kprobe, 0, sizeof(accept_kprobe));
    accept_kprobe.kp.symbol_name = "__sys_accept4";
    accept_kprobe.entry_handler = entry_handler_accept;
    accept_kprobe.handler = ret_handler_accept;
    accept_kprobe.data_size = sizeof(struct accept_kretprobe_data);
    accept_kprobe.maxactive = 64;
    
    ret = mattx_register_kretprobe(&accept_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for accept, returned %d\n", ret);

    memset(&lseek_kprobe, 0, sizeof(lseek_kprobe));
    lseek_kprobe.kp.symbol_name = "__x64_sys_lseek";
    lseek_kprobe.entry_handler = entry_handler_lseek; // Use the unified handler!
    lseek_kprobe.handler = ret_handler_lseek;         // Use the unified handler!
    lseek_kprobe.data_size = sizeof(struct lseek_kretprobe_data);
    lseek_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&lseek_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for lseek, returned %d\n", ret);

    memset(&fsync_kprobe, 0, sizeof(fsync_kprobe));
    fsync_kprobe.kp.symbol_name = "__x64_sys_fsync";
    fsync_kprobe.entry_handler = entry_handler_fsync; // Use the unified handler!
    fsync_kprobe.handler = ret_handler_fsync;         // Use the unified handler!
    fsync_kprobe.data_size = sizeof(struct fsync_kretprobe_data);
    fsync_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&fsync_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for fsync, returned %d\n", ret);

    memset(&statx_kprobe, 0, sizeof(statx_kprobe));
    statx_kprobe.kp.symbol_name = "__x64_sys_statx";
    statx_kprobe.entry_handler = entry_handler_statx;
    statx_kprobe.handler = ret_handler_statx;
    statx_kprobe.data_size = sizeof(struct statx_kretprobe_data);
    statx_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&statx_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for statx, returned %d\n", ret);

    memset(&epoll_ctl_kprobe, 0, sizeof(epoll_ctl_kprobe));
    epoll_ctl_kprobe.kp.symbol_name = "__x64_sys_epoll_ctl";
    epoll_ctl_kprobe.entry_handler = entry_handler_epoll_ctl;
    epoll_ctl_kprobe.handler = ret_handler_epoll_ctl;
    epoll_ctl_kprobe.data_size = sizeof(struct epoll_ctl_kretprobe_data);
    epoll_ctl_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&epoll_ctl_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for epoll_ctl, returned %d\n", ret); 

    memset(&epoll_wait_kprobe, 0, sizeof(epoll_wait_kprobe));
    epoll_wait_kprobe.kp.symbol_name = "__x64_sys_epoll_wait";
    epoll_wait_kprobe.entry_handler = entry_handler_epoll_wait;
    epoll_wait_kprobe.handler = ret_handler_epoll_wait;
    epoll_wait_kprobe.data_size = sizeof(struct epoll_wait_kretprobe_data); // <-- THIS ONE!
    epoll_wait_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&epoll_wait_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for epoll_wait, returned %d\n", ret);

    memset(&epoll_pwait_kprobe, 0, sizeof(epoll_pwait_kprobe));
    epoll_pwait_kprobe.kp.symbol_name = "__x64_sys_epoll_pwait";
    epoll_pwait_kprobe.entry_handler = entry_handler_epoll_pwait;
    epoll_pwait_kprobe.handler = ret_handler_epoll_pwait;
    epoll_pwait_kprobe.data_size = sizeof(struct epoll_pwait_kretprobe_data);
    epoll_pwait_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&epoll_pwait_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for epoll_pwait, returned %d\n", ret);

    memset(&epoll_pwait2_kprobe, 0, sizeof(epoll_pwait2_kprobe));
    epoll_pwait2_kprobe.kp.symbol_name = "__x64_sys_epoll_pwait2";
    epoll_pwait2_kprobe.entry_handler = entry_handler_epoll_pwait2;
    epoll_pwait2_kprobe.handler = ret_handler_epoll_pwait2;
    epoll_pwait2_kprobe.data_size = sizeof(struct epoll_pwait2_kretprobe_data);
    epoll_pwait2_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&epoll_pwait2_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for epoll_pwait2, returned %d\n", ret);

    // --- SOCKNAME & PEERNAME ---
    memset(&getsockname_kprobe, 0, sizeof(getsockname_kprobe));
    getsockname_kprobe.kp.symbol_name = "__x64_sys_getsockname";
    getsockname_kprobe.entry_handler = entry_handler_getsockname;
    getsockname_kprobe.handler = ret_handler_getsockname;
    getsockname_kprobe.data_size = sizeof(struct getsockname_kretprobe_data);
    getsockname_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&getsockname_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getsockname, returned %d\n", ret);

    memset(&getpeername_kprobe, 0, sizeof(getpeername_kprobe));
    getpeername_kprobe.kp.symbol_name = "__x64_sys_getpeername";
    getpeername_kprobe.entry_handler = entry_handler_getpeername;
    getpeername_kprobe.handler = ret_handler_getpeername;
    getpeername_kprobe.data_size = sizeof(struct getpeername_kretprobe_data);
    getpeername_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&getpeername_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getpeername, returned %d\n", ret );

    // --- SOCKOPTS ---
    memset(&setsockopt_kprobe, 0, sizeof(setsockopt_kprobe));
    setsockopt_kprobe.kp.symbol_name = "__x64_sys_setsockopt";
    setsockopt_kprobe.entry_handler = entry_handler_setsockopt;
    setsockopt_kprobe.handler = ret_handler_setsockopt;
    setsockopt_kprobe.data_size = sizeof(struct setsockopt_kretprobe_data);
    setsockopt_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&setsockopt_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for setsockopt, returned %d\n", ret);

    memset(&getsockopt_kprobe, 0, sizeof(getsockopt_kprobe));
    getsockopt_kprobe.kp.symbol_name = "__x64_sys_getsockopt";
    getsockopt_kprobe.entry_handler = entry_handler_getsockopt;
    getsockopt_kprobe.handler = ret_handler_getsockopt;
    getsockopt_kprobe.data_size = sizeof(struct getsockopt_kretprobe_data);
    getsockopt_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&getsockopt_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getsockopt, returned %d\n", ret);

    // --- SENDMSG & RECVMSG ---
    memset(&sendmsg_kprobe, 0, sizeof(sendmsg_kprobe));
    sendmsg_kprobe.kp.symbol_name = "__x64_sys_sendmsg";
    sendmsg_kprobe.entry_handler = entry_handler_msg;
    sendmsg_kprobe.handler = ret_handler_msg;
    sendmsg_kprobe.data_size = sizeof(struct msg_kretprobe_data);
    sendmsg_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&sendmsg_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for sendmsg, returned %d\n", ret);

    memset(&sendmmsg_kprobe, 0, sizeof(sendmmsg_kprobe));
    sendmmsg_kprobe.kp.symbol_name = "__x64_sys_sendmmsg";
    sendmmsg_kprobe.entry_handler = entry_handler_sendmmsg; // Flat: its own handlers, the per-datagram work is sendmsg's
    sendmmsg_kprobe.handler = ret_handler_sendmmsg;
    sendmmsg_kprobe.data_size = sizeof(struct mmsg_kretprobe_data);
    sendmmsg_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&sendmmsg_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for sendmmsg, returned %d\n", ret);

    memset(&recvmsg_kprobe, 0, sizeof(recvmsg_kprobe));
    recvmsg_kprobe.kp.symbol_name = "__x64_sys_recvmsg";
    recvmsg_kprobe.entry_handler = entry_handler_recvmsg; // Flat: its own ticket-based handlers
    recvmsg_kprobe.handler = ret_handler_recvmsg;
    recvmsg_kprobe.data_size = sizeof(struct recvmsg_kretprobe_data);
    recvmsg_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&recvmsg_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for recvmsg, returned %d\n", ret);

    memset(&recvmmsg_kprobe, 0, sizeof(recvmmsg_kprobe));
    recvmmsg_kprobe.kp.symbol_name = "__x64_sys_recvmmsg";
    recvmmsg_kprobe.entry_handler = entry_handler_recvmmsg; // Flat: its own handlers, the per-datagram work is recvmsg's
    recvmmsg_kprobe.handler = ret_handler_recvmmsg;
    recvmmsg_kprobe.data_size = sizeof(struct recvmmsg_kretprobe_data);
    recvmmsg_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&recvmmsg_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for recvmmsg, returned %d\n", ret);

    memset(&getpid_kprobe, 0, sizeof(getpid_kprobe));
    getpid_kprobe.kp.symbol_name = "__x64_sys_getpid";
    getpid_kprobe.entry_handler = entry_handler_getpid;
    getpid_kprobe.handler = ret_handler_getpid;
    getpid_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&getpid_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getpid, returned %d\n", ret);

    memset(&gettid_kprobe, 0, sizeof(gettid_kprobe));
    gettid_kprobe.kp.symbol_name = "__x64_sys_gettid";
    gettid_kprobe.entry_handler = entry_handler_getpid;
    gettid_kprobe.handler = ret_handler_gettid; // per-thread, NOT the getpid handler (see above)
    gettid_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&gettid_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for gettid, returned %d\n", ret);

    memset(&uname_kprobe, 0, sizeof(uname_kprobe));
    uname_kprobe.kp.symbol_name = "__x64_sys_newuname";
    uname_kprobe.entry_handler = entry_handler_uname;
    uname_kprobe.handler = ret_handler_uname;
    uname_kprobe.data_size = sizeof(struct uname_kretprobe_data);
    uname_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&uname_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for uname, returned %d\n", ret   );

    memset(&setrlimit_kprobe, 0, sizeof(setrlimit_kprobe));
    setrlimit_kprobe.kp.symbol_name = "__x64_sys_setrlimit";
    setrlimit_kprobe.entry_handler = entry_handler_setrlimit;
    setrlimit_kprobe.handler = ret_handler_setrlimit;
    setrlimit_kprobe.data_size = sizeof(struct setrlimit_kretprobe_data);
    setrlimit_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&setrlimit_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for setrlimit, returned %d\n", ret);

    memset(&prlimit64_kprobe, 0, sizeof(prlimit64_kprobe));
    prlimit64_kprobe.kp.symbol_name = "__x64_sys_prlimit64";
    prlimit64_kprobe.entry_handler = entry_handler_prlimit64;
    prlimit64_kprobe.handler = ret_handler_prlimit64;
    prlimit64_kprobe.data_size = sizeof(struct prlimit_kretprobe_data);
    prlimit64_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&prlimit64_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for prlimit64, returned %d\n", ret   );

    memset(&prctl_kprobe, 0, sizeof(prctl_kprobe));
    prctl_kprobe.kp.symbol_name = "__x64_sys_prctl";
    prctl_kprobe.entry_handler = entry_handler_prctl;
    prctl_kprobe.handler = ret_handler_prctl;
    prctl_kprobe.data_size = sizeof(struct prctl_kretprobe_data);
    prctl_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&prctl_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for prctl, returned %d\n", ret);

    memset(&fcntl_kprobe, 0, sizeof(fcntl_kprobe));
    fcntl_kprobe.kp.symbol_name = "__x64_sys_fcntl";
    fcntl_kprobe.entry_handler = entry_handler_fcntl;
    fcntl_kprobe.handler = ret_handler_fcntl;
    fcntl_kprobe.data_size = sizeof(struct fcntl_kretprobe_data);
    fcntl_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&fcntl_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for fcntl, returned %d\n", ret);

    memset(&ioctl_kprobe, 0, sizeof(ioctl_kprobe));
    ioctl_kprobe.kp.symbol_name = "__x64_sys_ioctl";
    ioctl_kprobe.entry_handler = entry_handler_ioctl;
    ioctl_kprobe.handler = ret_handler_ioctl;
    ioctl_kprobe.data_size = sizeof(struct ioctl_kretprobe_data);
    ioctl_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&ioctl_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for ioctl, returned %d\n", ret);

    memset(&statfs_kprobe, 0, sizeof(statfs_kprobe)); 
    statfs_kprobe.kp.symbol_name = "__x64_sys_statfs"; 
    statfs_kprobe.entry_handler = entry_handler_statfs; 
    statfs_kprobe.handler = ret_handler_statfs; 
    statfs_kprobe.data_size = sizeof(struct statfs_kretprobe_data); 
    statfs_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&statfs_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for statfs, returned %d\n", ret);

    memset(&fstatfs_kprobe, 0, sizeof(fstatfs_kprobe)); 
    fstatfs_kprobe.kp.symbol_name = "__x64_sys_fstatfs"; 
    fstatfs_kprobe.entry_handler = entry_handler_fstatfs; 
    fstatfs_kprobe.handler = ret_handler_fstatfs; 
    fstatfs_kprobe.data_size = sizeof(struct fstatfs_kretprobe_data); 
    fstatfs_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&fstatfs_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for fstatfs, returned %d\n", ret);

    memset(&newfstatat_kprobe, 0, sizeof(newfstatat_kprobe)); 
    newfstatat_kprobe.kp.symbol_name = "__x64_sys_newfstatat"; 
    newfstatat_kprobe.entry_handler = entry_handler_newfstatat; 
    newfstatat_kprobe.handler = ret_handler_newfstatat; 
    newfstatat_kprobe.data_size = sizeof(struct newfstatat_kretprobe_data); 
    newfstatat_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&newfstatat_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for newfstatat, returned %d\n", ret);

    memset(&access_kprobe, 0, sizeof(access_kprobe));
    access_kprobe.kp.symbol_name = "__x64_sys_access";
    access_kprobe.entry_handler = entry_handler_access;
    access_kprobe.handler = ret_handler_faccessat2;
    access_kprobe.data_size = sizeof(struct faccessat2_kretprobe_data);
    access_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&access_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for access, returned %d\n", ret);

    memset(&faccessat_kprobe, 0, sizeof(faccessat_kprobe));
    faccessat_kprobe.kp.symbol_name = "__x64_sys_faccessat";
    faccessat_kprobe.entry_handler = entry_handler_faccessat;
    faccessat_kprobe.handler = ret_handler_faccessat2;
    faccessat_kprobe.data_size = sizeof(struct faccessat2_kretprobe_data);
    faccessat_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&faccessat_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for faccessat, returned %d\n", ret);

    memset(&faccessat2_kprobe, 0, sizeof(faccessat2_kprobe)); 
    faccessat2_kprobe.kp.symbol_name = "__x64_sys_faccessat2"; 
    faccessat2_kprobe.entry_handler = entry_handler_faccessat2; 
    faccessat2_kprobe.handler = ret_handler_faccessat2; 
    faccessat2_kprobe.data_size = sizeof(struct faccessat2_kretprobe_data); 
    faccessat2_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&faccessat2_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for faccessat2, returned %d\n", ret);

    memset(&readlink_kprobe, 0, sizeof(readlink_kprobe)); 
    readlink_kprobe.kp.symbol_name = "__x64_sys_readlink"; 
    readlink_kprobe.entry_handler = entry_handler_readlink; 
    readlink_kprobe.handler = ret_handler_readlink; 
    readlink_kprobe.data_size = sizeof(struct readlink_kretprobe_data); 
    readlink_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&readlink_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for readlink, returned %d\n", ret);

    memset(&readlinkat_kprobe, 0, sizeof(readlinkat_kprobe)); 
    readlinkat_kprobe.kp.symbol_name = "__x64_sys_readlinkat"; 
    readlinkat_kprobe.entry_handler = entry_handler_readlinkat; 
    readlinkat_kprobe.handler = ret_handler_readlinkat; 
    readlinkat_kprobe.data_size = sizeof(struct readlinkat_kretprobe_data); 
    readlinkat_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&readlinkat_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for readlinkat, returned %d\n", ret);

    memset(&getdents64_kprobe, 0, sizeof(getdents64_kprobe)); 
    getdents64_kprobe.kp.symbol_name = "__x64_sys_getdents64"; 
    getdents64_kprobe.entry_handler = entry_handler_getdents64; 
    getdents64_kprobe.handler = ret_handler_getdents64; 
    getdents64_kprobe.data_size = sizeof(struct getdents64_kretprobe_data); 
    getdents64_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&getdents64_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getdents64, returned %d\n", ret);

    memset(&pipe2_kprobe, 0, sizeof(pipe2_kprobe)); 
    pipe2_kprobe.kp.symbol_name = "__x64_sys_pipe2"; 
    pipe2_kprobe.entry_handler = entry_handler_pipe2; 
    pipe2_kprobe.handler = ret_handler_pipe2; 
    pipe2_kprobe.data_size = sizeof(struct pipe2_kretprobe_data); 
    pipe2_kprobe.maxactive = 64; 
    ret = mattx_register_kretprobe(&pipe2_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for pipe2, returned %d\n", ret);

    // --- THE INOTIFY WORMHOLE ---
    BUILD_BUG_ON((int)MATTX_MSG_SYS_REQ_CANCEL >= (int)MATTX_MSG_SYS_INOTIFY_INIT_REQ);
    real_sys_inotify_init1 = (mattx_sys_inotify_init1_fn)mattx_inotify_resolve_syscall("__x64_sys_inotify_init1");
    real_sys_inotify_add_watch = (mattx_sys_inotify_add_watch_fn)mattx_inotify_resolve_syscall("__x64_sys_inotify_add_watch");
    real_sys_inotify_rm_watch = (mattx_sys_inotify_rm_watch_fn)mattx_inotify_resolve_syscall("__x64_sys_inotify_rm_watch");
    if (!real_sys_inotify_init1 || !real_sys_inotify_add_watch || !real_sys_inotify_rm_watch)
        printk(KERN_ERR "MattX: Could not resolve all inotify syscalls! The Home Node cannot execute them for Surrogates.\n");

    memset(&inotify_init_kprobe, 0, sizeof(inotify_init_kprobe));
    inotify_init_kprobe.kp.symbol_name = "__x64_sys_inotify_init";
    inotify_init_kprobe.entry_handler = entry_handler_inotify_init;
    inotify_init_kprobe.handler = ret_handler_inotify_init;
    inotify_init_kprobe.data_size = sizeof(struct inotify_init_kretprobe_data);
    inotify_init_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&inotify_init_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for s_inotify_init, returned %d\n", ret);

    memset(&inotify_init1_kprobe, 0, sizeof(inotify_init1_kprobe));
    inotify_init1_kprobe.kp.symbol_name = "__x64_sys_inotify_init1";
    inotify_init1_kprobe.entry_handler = entry_handler_inotify_init1;
    inotify_init1_kprobe.handler = ret_handler_inotify_init;
    inotify_init1_kprobe.data_size = sizeof(struct inotify_init_kretprobe_data);
    inotify_init1_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&inotify_init1_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for s_inotify_init1, returned %d\n", ret);

    memset(&inotify_add_watch_kprobe, 0, sizeof(inotify_add_watch_kprobe));
    inotify_add_watch_kprobe.kp.symbol_name = "__x64_sys_inotify_add_watch";
    inotify_add_watch_kprobe.entry_handler = entry_handler_inotify_add_watch;
    inotify_add_watch_kprobe.handler = ret_handler_inotify_add_watch;
    inotify_add_watch_kprobe.data_size = sizeof(struct inotify_add_watch_kretprobe_data);
    inotify_add_watch_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&inotify_add_watch_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for s_inotify_add_watch, returned %d\n", ret);

    memset(&inotify_rm_watch_kprobe, 0, sizeof(inotify_rm_watch_kprobe));
    inotify_rm_watch_kprobe.kp.symbol_name = "__x64_sys_inotify_rm_watch";
    inotify_rm_watch_kprobe.entry_handler = entry_handler_inotify_rm_watch;
    inotify_rm_watch_kprobe.handler = ret_handler_inotify_rm_watch;
    inotify_rm_watch_kprobe.data_size = sizeof(struct inotify_rm_watch_kretprobe_data);
    inotify_rm_watch_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&inotify_rm_watch_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for s_inotify_rm_watch, returned %d\n", ret);

    memset(&brk_kprobe, 0, sizeof(brk_kprobe));
    brk_kprobe.kp.symbol_name = "__x64_sys_brk";
    brk_kprobe.entry_handler = entry_handler_brk;
    brk_kprobe.handler = ret_handler_brk;
    brk_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&brk_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for brk, returned %d\n", ret);

    memset(&munmap_kprobe, 0, sizeof(munmap_kprobe));
    munmap_kprobe.kp.symbol_name = "__x64_sys_munmap";
    munmap_kprobe.entry_handler = entry_handler_munmap;
    munmap_kprobe.handler = ret_handler_munmap;
    munmap_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&munmap_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for munmap, returned %d\n", ret);

    memset(&mremap_kprobe, 0, sizeof(mremap_kprobe));
    mremap_kprobe.kp.symbol_name = "__x64_sys_mremap";
    mremap_kprobe.entry_handler = entry_handler_mremap;
    mremap_kprobe.handler = ret_handler_mremap;
    mremap_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&mremap_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for mremap, returned %d\n", ret);

    memset(&mmap_kprobe, 0, sizeof(mmap_kprobe));
    mmap_kprobe.kp.symbol_name = "__x64_sys_mmap";
    mmap_kprobe.entry_handler = entry_handler_mmap;
    mmap_kprobe.handler = ret_handler_mmap;
    mmap_kprobe.data_size = sizeof(struct mmap_kretprobe_data);
    mmap_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&mmap_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for mmap, returned %d\n", ret);

    // --- BATCH 3.2 KPROBES ---
    memset(&mprotect_kprobe, 0, sizeof(mprotect_kprobe));
    mprotect_kprobe.kp.symbol_name = "__x64_sys_mprotect";
    mprotect_kprobe.entry_handler = entry_handler_mprotect;
    mprotect_kprobe.handler = ret_handler_mprotect;
    mprotect_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&mprotect_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for mprotect, returned %d\n", ret);

    memset(&madvise_kprobe, 0, sizeof(madvise_kprobe));
    madvise_kprobe.kp.symbol_name = "__x64_sys_madvise";
    madvise_kprobe.entry_handler = entry_handler_madvise;
    madvise_kprobe.handler = ret_handler_madvise;
    madvise_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&madvise_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for madvise, returned %d\n", ret);

    memset(&mbind_kprobe, 0, sizeof(mbind_kprobe));
    mbind_kprobe.kp.symbol_name = "__x64_sys_mbind";
    mbind_kprobe.entry_handler = entry_handler_mbind;
    mbind_kprobe.handler = ret_handler_mbind;
    mbind_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&mbind_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for mbind, returned %d\n", ret);

    memset(&sched_getaffinity_kprobe, 0, sizeof(sched_getaffinity_kprobe));
    sched_getaffinity_kprobe.kp.symbol_name = "__x64_sys_sched_getaffinity";
    sched_getaffinity_kprobe.entry_handler = entry_handler_sched_getaffinity;
    sched_getaffinity_kprobe.handler = ret_handler_sched_getaffinity;
    sched_getaffinity_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&sched_getaffinity_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for sched_getaffinity, returned %d\n", ret);

    memset(&sched_setaffinity_kprobe, 0, sizeof(sched_setaffinity_kprobe));
    sched_setaffinity_kprobe.kp.symbol_name = "__x64_sys_sched_setaffinity";
    sched_setaffinity_kprobe.entry_handler = entry_handler_sched_setaffinity;
    sched_setaffinity_kprobe.handler = ret_handler_sched_setaffinity;
    sched_setaffinity_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&sched_setaffinity_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for sched_setaffinity, returned %d\n", ret);

    memset(&sched_yield_kprobe, 0, sizeof(sched_yield_kprobe));
    sched_yield_kprobe.kp.symbol_name = "__x64_sys_sched_yield";
    sched_yield_kprobe.entry_handler = entry_handler_sched_yield;
    sched_yield_kprobe.handler = ret_handler_sched_yield;
    sched_yield_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&sched_yield_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for sched_yield, returned %d\n", ret);

    // --- THE CRADLE INTERCEPTOR ---
    memset(&wake_up_new_task_kprobe, 0, sizeof(wake_up_new_task_kprobe));
    wake_up_new_task_kprobe.symbol_name = "wake_up_new_task";
    wake_up_new_task_kprobe.pre_handler = entry_handler_wake_up_new_task;
    ret = register_kprobe(&wake_up_new_task_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kprobe failed for wake_up_new_task, returned %d\n", ret);

    // --- THE TGKILL TRANSLATOR ---
    memset(&tgkill_kprobe, 0, sizeof(tgkill_kprobe));
    tgkill_kprobe.kp.symbol_name = "__x64_sys_tgkill";
    tgkill_kprobe.entry_handler = entry_handler_tgkill;
    tgkill_kprobe.handler = ret_handler_tgkill;
    tgkill_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&tgkill_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for tgkill, returned %d\n", ret);

    memset(&send_signal_kprobe, 0, sizeof(send_signal_kprobe));
    send_signal_kprobe.symbol_name = "__send_signal_locked";
    send_signal_kprobe.pre_handler = pre_handler_send_signal;
    send_signal_kprobe.post_handler = post_handler_send_signal;   // 0095, see there
    ret = register_kprobe(&send_signal_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kprobe failed for __send_signal_locked, returned %d (pthread_cancel() in a migrated process will not work, and SIGCONT can wake a Deputy)\n", ret);

    memset(&send_signal_wake_kretprobe, 0, sizeof(send_signal_wake_kretprobe));
    send_signal_wake_kretprobe.kp.symbol_name = "__send_signal_locked";
    send_signal_wake_kretprobe.entry_handler = entry_handler_mattx_wake;   // 0097, see mattx_wake()
    send_signal_wake_kretprobe.handler = ret_handler_mattx_wake;
    send_signal_wake_kretprobe.data_size = sizeof(struct mattx_wake_saved);
    send_signal_wake_kretprobe.maxactive = 64;
    ret = register_kretprobe(&send_signal_wake_kretprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for __send_signal_locked, returned %d (a migrated program sees MattX's SIGCONTs)\n", ret);

    // --- THE FUNERAL RECORDER ---
    memset(&do_group_exit_kprobe, 0, sizeof(do_group_exit_kprobe));
    do_group_exit_kprobe.symbol_name = "do_group_exit";
    do_group_exit_kprobe.pre_handler = pre_handler_do_group_exit;
    ret = register_kprobe(&do_group_exit_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kprobe failed for do_group_exit, returned %d (the exit status of a Surrogate is only found if its zombie is still around, else its Deputy gets SIGKILL)\n", ret);

    // --- 0043: THE BLACK BOX STACK PEEK ---
    memset(&do_coredump_kprobe, 0, sizeof(do_coredump_kprobe));
    // do_coredump() was renamed to vfs_coredump() in Linux 6.17 (Ubuntu 26.04 / 7.0 has the new name): try both.
    do_coredump_kprobe.symbol_name = "vfs_coredump";
    do_coredump_kprobe.pre_handler = pre_handler_do_coredump;
    ret = register_kprobe(&do_coredump_kprobe);
    if (ret < 0) {
        memset(&do_coredump_kprobe, 0, sizeof(do_coredump_kprobe));
        do_coredump_kprobe.symbol_name = "do_coredump";
        do_coredump_kprobe.pre_handler = pre_handler_do_coredump;
        ret = register_kprobe(&do_coredump_kprobe);
    }
    if (ret < 0) printk(KERN_ERR "MattX: register_kprobe failed for vfs_coredump/do_coredump, returned %d (no stack peek for a recalled process that dies by a core-dumping signal)\n", ret);
    else {
        do_coredump_kprobe_ok = true;
        mattx_dbg("[BLACKBOX] Stack peek armed on %s\n", do_coredump_kprobe.symbol_name);
    }

    // DSM - shared memory syscalls
    memset(&shmget_kprobe, 0, sizeof(shmget_kprobe)); shmget_kprobe.kp.symbol_name = "__x64_sys_shmget";
    shmget_kprobe.entry_handler = entry_handler_shmget; shmget_kprobe.handler = ret_handler_shmget;
    shmget_kprobe.data_size = sizeof(struct shmget_kretprobe_data); shmget_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&shmget_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for shmget, returned %d\n", ret);

    memset(&shmctl_kprobe, 0, sizeof(shmctl_kprobe)); shmctl_kprobe.kp.symbol_name = "__x64_sys_shmctl";
    shmctl_kprobe.entry_handler = entry_handler_shmctl; shmctl_kprobe.handler = ret_handler_shmctl;
    shmctl_kprobe.data_size = sizeof(struct shmctl_kretprobe_data); shmctl_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&shmctl_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for shmctl, returned %d\n", ret);

    memset(&shmdt_kprobe, 0, sizeof(shmdt_kprobe)); shmdt_kprobe.kp.symbol_name = "__x64_sys_shmdt";
    shmdt_kprobe.entry_handler = entry_handler_shmdt; shmdt_kprobe.handler = ret_handler_shmdt;
    shmdt_kprobe.data_size = sizeof(struct shmdt_kretprobe_data); shmdt_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&shmdt_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for shmdt, returned %d\n", ret);

    memset(&shmat_kprobe, 0, sizeof(shmat_kprobe)); shmat_kprobe.kp.symbol_name = "__x64_sys_shmat";
    shmat_kprobe.entry_handler = entry_handler_shmat; shmat_kprobe.handler = ret_handler_shmat;
    shmat_kprobe.data_size = sizeof(struct shmat_kretprobe_data); shmat_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&shmat_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for shmat, returned %d\n", ret);

    memset(&shmem_fault_kprobe, 0, sizeof(shmem_fault_kprobe));
    shmem_fault_kprobe.kp.symbol_name = "shmem_fault";
    shmem_fault_kprobe.entry_handler = entry_handler_shmem_fault;
    shmem_fault_kprobe.handler = ret_handler_shmem_fault;
    shmem_fault_kprobe.data_size = sizeof(struct shmem_fault_kretprobe_data);
    shmem_fault_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&shmem_fault_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for shmem_fault, returned %d\n", ret);

    // shmem_page_mkwrite() is a kernel symbol only on SOME kernels (not on 6.12, not on 7.0: register_kretprobe()
    // returns -ENOENT there). Its absence is expected and no error: native writes to SHARED pages of VM1 are
    // caught by the P2 write-notify (mattx_shm_vm_ops, armed after shmat()), which needs no kernel symbol.
    // So look the symbol up first (kprobe address trick, like the other unexported symbols) and only hook it where
    // it exists.
    if (mattx_inotify_resolve_syscall("shmem_page_mkwrite")) {
        memset(&shmem_page_mkwrite_kprobe, 0, sizeof(shmem_page_mkwrite_kprobe));
        shmem_page_mkwrite_kprobe.kp.symbol_name = "shmem_page_mkwrite";
        shmem_page_mkwrite_kprobe.entry_handler = entry_handler_shmem_fault; // Reuse the exact same handler!
        shmem_page_mkwrite_kprobe.handler = ret_handler_shmem_fault;         // Reuse the exact same handler!
        shmem_page_mkwrite_kprobe.data_size = sizeof(struct shmem_fault_kretprobe_data);
        shmem_page_mkwrite_kprobe.maxactive = 64;
        ret = mattx_register_kretprobe(&shmem_page_mkwrite_kprobe);
        if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for shmem_page_mkwrite, returned %d\n", ret);
    } else {
        mattx_dbg("[HOOKS] shmem_page_mkwrite is not present on this kernel: native write-notify (P2) covers writes to SHARED pages\n");
    }


    // --- Stale-deadline clock_nanosleep() fixup (mattx#20) ---
    // Non-fatal if either fails to resolve: these are internal, unexported
    // helper symbols that could legitimately move/vanish/get inlined on a
    // different kernel version, and this fix is best-effort on top of the
    // already-working migration path, not a prerequisite for it.
    memset(&clock_nanosleep_timens_kprobe, 0, sizeof(clock_nanosleep_timens_kprobe));
    clock_nanosleep_timens_kprobe.kp.symbol_name = "common_nsleep_timens";
    clock_nanosleep_timens_kprobe.entry_handler = entry_handler_clock_nanosleep;
    clock_nanosleep_timens_kprobe.handler = ret_handler_clock_nanosleep;
    clock_nanosleep_timens_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&clock_nanosleep_timens_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for common_nsleep_timens, returned %d (post-migration clock_nanosleep deadlines will NOT be corrected!)\n", ret);

    memset(&clock_nanosleep_kprobe, 0, sizeof(clock_nanosleep_kprobe));
    clock_nanosleep_kprobe.kp.symbol_name = "common_nsleep";
    clock_nanosleep_kprobe.entry_handler = entry_handler_clock_nanosleep;
    clock_nanosleep_kprobe.handler = ret_handler_clock_nanosleep;
    clock_nanosleep_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&clock_nanosleep_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for common_nsleep, returned %d (defensive fallback only, non-fatal)\n", ret);


    // --- THE HARDWARE EXCEPTION CATCHER ---
    if (register_die_notifier(&mattx_die_notifier) < 0) {
        printk(KERN_ERR "MattX: Failed to register Die Notifier!\n");
    }

    mattx_dbg(" Syscall Hooks (Kprobes) registered successfully.\n");
    return 0;
}

void mattx_hooks_exit(void) {
    // Reverse registration order, registered probes only (see mattx_register_kretprobe).
    while (mattx_nregistered_krp > 0)
        unregister_kretprobe(mattx_registered_krp[--mattx_nregistered_krp]);
    unregister_kprobe(&wake_up_new_task_kprobe);
    unregister_kretprobe(&send_signal_wake_kretprobe);
    unregister_kprobe(&send_signal_kprobe);
    unregister_kprobe(&do_group_exit_kprobe);
    if (do_coredump_kprobe_ok) unregister_kprobe(&do_coredump_kprobe);

    unregister_die_notifier(&mattx_die_notifier);

    mattx_dbg(" Syscall Hooks (Kprobes) unregistered.\n");
}


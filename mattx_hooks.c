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
#include "mattx_inotify.h"
#include <linux/wait.h> 
#include <linux/poll.h>
#include <linux/eventpoll.h>
#include <linux/kdebug.h>
#include <linux/pagemap.h> // Required for unlock_page and put_page
#include <linux/task_work.h> // P2: arm the write-notify ops from process context
#include <linux/module.h>

// Helper for modern x86_64 syscall wrappers (__x64_sys_*)
// The first argument (regs->di) is a pointer to the real pt_regs!
#define SYSCALL_REGS(regs) ((struct pt_regs *)(regs)->di)

extern char config_migration_excludes[512];
extern char config_migration_includes[512];


static struct kretprobe openat_kprobe;

// --- IPC WORMHOLE: Read/Write Kprobes ---
struct rw_kretprobe_data {
    int fd;
    void __user *buf;
    size_t count;
    bool is_wormhole;
};

static struct kretprobe read_kprobe;
static struct kretprobe write_kprobe;


static void mattx_rpc_worker(struct work_struct *work) {
    struct mattx_rpc_work *rpc = container_of(work, struct mattx_rpc_work, work);
    int i;
    int remote_fd = -1;
    
    // LSEEK WORKER ---
    if (rpc->is_lseek) {
        // req_id 0 (0063): legacy request, answered through the per-guest slot
        struct mattx_sys_lseek_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->remote_fd, .offset = rpc->offset, .whence = rpc->whence };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_LSEEK_REQ, &req, sizeof(req));

    // FSYNC WORKER ---
    } else if (rpc->is_fsync) {
        // end = LLONG_MAX: the whole file (it was 0, so the home node only flushed byte 0). req_id 0: legacy request
        struct mattx_sys_fsync_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->remote_fd, .end = LLONG_MAX, .datasync = rpc->datasync };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_FSYNC_REQ, &req, sizeof(req));

    // STATX WORKER ---
    } else if (rpc->is_statx) {
        // req_id 0 (0063): legacy request, answered through the per-guest slot
        struct mattx_sys_statx_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->remote_fd, .mask = rpc->mask, .flags = rpc->flags };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_STATX_REQ, &req, sizeof(req));
        
    } else if (rpc->is_dup) {
        struct mattx_sys_dup_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.old_remote_fd = rpc->remote_fd;
        req.new_local_fd = rpc->new_local_fd;
        req.cloexec = (rpc->flags & O_CLOEXEC) ? 1 : 0;     // 0055b: only F_DUPFD_CLOEXEC sets it (see ret_handler_dup)
        req.min_fd = (rpc->dup_minfd > 3) ? (u32)rpc->dup_minfd : 0;   // 0061: the Deputy's slot honours the F_DUPFD minimum too

        mattx_dbg("[RPC] Worker started for PID %d. Sending DUP_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_DUP_REQ, &req, sizeof(req));
        }
    } else if (rpc->is_unlink) {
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

    // EPOLL_CREATE WORKER ---
    } else if (rpc->is_epoll_create) {
        struct mattx_sys_epoll_create_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.flags = rpc->epoll_flags;

        mattx_dbg("[RPC] Worker sending EPOLL_CREATE_REQ to Node %d...\n", rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_EPOLL_CREATE_REQ, &req, sizeof(req));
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

    // IPC WORMHOLE: READ WORKER ---
    } else if (rpc->is_read) {
        struct mattx_sys_read_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        req.count = min_t(size_t, rpc->len, 4096);

        mattx_dbg("[RPC] Worker sending READ_REQ for Ghost FD %d to Node %d...\n", rpc->remote_fd, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_READ_REQ, &req, sizeof(req));
        }

    // IPC WORMHOLE: WRITE WORKER ---
    } else if (rpc->is_write) {
        size_t to_send = min_t(size_t, rpc->len, 4096);
        size_t payload_size = sizeof(struct mattx_syscall_req) + to_send;
        void *payload_buf = kmalloc(payload_size, GFP_KERNEL);
        
        if (payload_buf) {
            struct mattx_syscall_req *req = (struct mattx_syscall_req *)payload_buf;
            req->orig_pid = rpc->orig_pid;
            req->fd = rpc->remote_fd;
            req->len = to_send;
            
            // FIX: Use access_process_vm!
            struct task_struct *s = NULL;
            rcu_read_lock();
            s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID);
            if (s) get_task_struct(s);
            rcu_read_unlock();
            
            if (s) {
                if (access_process_vm(s, (unsigned long)rpc->buff, req->data, to_send, FOLL_FORCE) == to_send) {
                    mattx_dbg("[RPC] Worker sending SYSCALL_FWD (write) for Ghost FD %d to Node %d...\n", rpc->remote_fd, rpc->home_node);
                    if (cluster_map[rpc->home_node]) {
                        mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYSCALL_FWD, payload_buf, payload_size);
                    }
                }
                put_task_struct(s);
            }
            kfree(payload_buf);
        }
        
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                guest_registry[i].rpc_fsync_res = to_send; 
                guest_registry[i].rpc_done = true;
                break;
            }
        }
        spin_unlock(&guest_lock);

    // ACCEPT WORKER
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
    // POLL WORKER
    } else if (rpc->is_poll) {
        struct mattx_sys_poll_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.nfds = rpc->nfds;
        req.timeout = rpc->timeout;
        memcpy(req.fds, rpc->poll_fds, sizeof(struct mattx_pollfd) * rpc->nfds);

        mattx_dbg("[RPC] Worker started for PID %d. Sending POLL_REQ to Node %d...\n", rpc->local_pid, rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_POLL_REQ, &req, sizeof(req));
        }

    // SELECT & PSELECT6 WORKER
    } else if (rpc->is_select || rpc->is_pselect6) {
        struct mattx_sys_poll_req req;
        int poll_idx = 0;
        int fd;
        struct task_struct *surrogate = NULL;

        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.timeout = rpc->timeout_ms; // Use pre-calculated timeout!

        rcu_read_lock();
        surrogate = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID);
        if (surrogate) get_task_struct(surrogate);
        rcu_read_unlock();

        if (surrogate) {
            struct files_struct *files = surrogate->files;
            if (files) {
                spin_lock(&files->file_lock);
                struct fdtable *fdt = files_fdtable(files);
                
                for (fd = 0; fd < rpc->select_nfds && poll_idx < 16; fd++) {
                    short events = 0;
                    // Read from the pre-copied bitmaps!
                    if (rpc->select_readfds_ptr && test_bit(fd, (unsigned long *)&rpc->in_fds)) events |= POLLIN;
                    if (rpc->select_writefds_ptr && test_bit(fd, (unsigned long *)&rpc->out_fds)) events |= POLLOUT;
                    if (rpc->select_exceptfds_ptr && test_bit(fd, (unsigned long *)&rpc->ex_fds)) events |= POLLPRI;

                    if (events && fd < fdt->max_fds) {
                        struct file *f = rcu_dereference_raw(fdt->fd[fd]);
                        if (f && f->f_op == &mattx_fops) {
                            struct mattx_fake_fd_info *fd_info = f->private_data;
                            if (fd_info) {
                                req.fds[poll_idx].fd = fd_info->remote_fd;
                                req.fds[poll_idx].events = events;
                                rpc->poll_fds[poll_idx].fd = fd; 
                                poll_idx++;
                            }
                        }
                    }
                }
                spin_unlock(&files->file_lock);
            }
            put_task_struct(surrogate);
        }

        req.nfds = poll_idx;
        rpc->nfds = poll_idx; 

        mattx_dbg("[RPC] Translated select() to poll(). Sending POLL_REQ to Node %d...\n", rpc->home_node);
        if (cluster_map[rpc->home_node]) {
            mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_POLL_REQ, &req, sizeof(req));
        }

    // SOCKNAME WORKER ---
    } else if (rpc->is_getsockname || rpc->is_getpeername) {
        struct mattx_sys_getsockname_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid;
        req.fd = rpc->remote_fd;
        u32 msg_type = rpc->is_getsockname ? MATTX_MSG_SYS_GETSOCKNAME_REQ : MATTX_MSG_SYS_GETPEERNAME_REQ;
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], msg_type, &req, sizeof(req));

    // SETSOCKOPT WORKER ---
    } else if (rpc->is_setsockopt) {
        size_t req_size = sizeof(struct mattx_sys_setsockopt_req) + rpc->sock_optlen;
        struct mattx_sys_setsockopt_req *req = kzalloc(req_size, GFP_KERNEL);
        if (req) {
            req->orig_pid = rpc->orig_pid; req->fd = rpc->remote_fd; req->level = rpc->sock_level;
            req->optname = rpc->sock_optname; req->optlen = rpc->sock_optlen;
            
            // Safely read the optval from user-space!
            struct task_struct *s = NULL; rcu_read_lock(); s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (s) get_task_struct(s); rcu_read_unlock();
            if (s) { access_process_vm(s, (unsigned long)rpc->buff, req->optval, rpc->sock_optlen, FOLL_FORCE); put_task_struct(s); }
            
            if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SETSOCKOPT_REQ, req, req_size);
            kfree(req);
        }

    // GETSOCKOPT WORKER ---
    } else if (rpc->is_getsockopt) {
        struct mattx_sys_getsockopt_req req;
        memset(&req, 0, sizeof(req));
        // FIXED: Use dots instead of arrows!
        req.orig_pid = rpc->orig_pid; req.fd = rpc->remote_fd; req.level = rpc->sock_level; req.optname = rpc->sock_optname;
        
        struct task_struct *s = NULL; rcu_read_lock(); s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (s) get_task_struct(s); rcu_read_unlock();
        if (s) { access_process_vm(s, (unsigned long)rpc->size, &req.optlen, sizeof(int), FOLL_FORCE); put_task_struct(s); }
        
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_GETSOCKOPT_REQ, &req, sizeof(req));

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

    } else if (rpc->is_uname) {
        struct mattx_sys_uname_req req = { .orig_pid = rpc->orig_pid, .req_id = 0 };   // req_id 0 = legacy
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_UNAME_REQ, &req, sizeof(req));

    } else if (rpc->is_prlimit64) {
        struct mattx_sys_prlimit64_req req;
        memset(&req, 0, sizeof(req));
        req.orig_pid = rpc->orig_pid; 
        req.pid = rpc->prlimit_pid; 
        req.resource = rpc->prlimit_resource;
        req.has_new = rpc->prlimit_has_new; 
        req.has_old = rpc->prlimit_has_old;
        
        if (req.has_new) {
            struct task_struct *s = NULL; rcu_read_lock(); s = pid_task(find_vpid(rpc->local_pid), PIDTYPE_PID); if (s) get_task_struct(s); rcu_read_unlock();
            if (s) { 
                access_process_vm(s, (unsigned long)rpc->prlimit_new_rlim_ptr, &req.new_rlim, sizeof(struct rlimit), FOLL_FORCE); put_task_struct(s); 
            }
        }
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_PRLIMIT64_REQ, &req, sizeof(req));

    } else if (rpc->is_prctl) {
        struct mattx_sys_prctl_req req = { .orig_pid = rpc->orig_pid, .option = rpc->prctl_option, .arg2 = rpc->prctl_arg2, .arg3 = rpc->prctl_arg3, .arg4 = rpc->prctl_arg4, .arg5 = rpc->prctl_arg5 };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_PRCTL_REQ, &req, sizeof(req));

    } else if (rpc->is_fcntl || rpc->is_ioctl) {
        if (rpc->is_fcntl) {
            struct mattx_sys_fcntl_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->remote_fd, .cmd = rpc->fcntl_cmd, .arg = rpc->ioctl_arg, .has_ptr = rpc->ioctl_has_ptr };
            if (req.has_ptr) memcpy(req.data, rpc->ioctl_data, 256);
            if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_FCNTL_REQ, &req, sizeof(req));
        } else {
            struct mattx_sys_ioctl_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->remote_fd, .cmd = rpc->ioctl_cmd, .arg = rpc->ioctl_arg, .has_ptr = rpc->ioctl_has_ptr };
            if (req.has_ptr) memcpy(req.data, rpc->ioctl_data, 256);
            if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_IOCTL_REQ, &req, sizeof(req));
        }

    } else if (rpc->is_statfs) {
        struct mattx_sys_statfs_req req = { .orig_pid = rpc->orig_pid }; strscpy_pad(req.path, rpc->meta_path, sizeof(req.path));
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_STATFS_REQ, &req, sizeof(req));
    
    } else if (rpc->is_fstatfs) {
        struct mattx_sys_fstatfs_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->meta_dfd };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_FSTATFS_REQ, &req, sizeof(req));
    
    } else if (rpc->is_newfstatat) {
        struct mattx_sys_newfstatat_req req = { .orig_pid = rpc->orig_pid, .dfd = rpc->meta_dfd, .flags = rpc->meta_flags }; strscpy_pad(req.path, rpc->meta_path, sizeof(req.path));
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_NEWFSTATAT_REQ, &req, sizeof(req));
    
    } else if (rpc->is_faccessat2) {
        struct mattx_sys_faccessat2_req req = { .orig_pid = rpc->orig_pid, .dfd = rpc->meta_dfd, .mode = rpc->meta_mode, .flags = rpc->meta_flags }; strscpy_pad(req.path, rpc->meta_path, sizeof(req.path));
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_FACCESSAT2_REQ, &req, sizeof(req));
    
    } else if (rpc->is_readlink) {
        struct mattx_sys_readlink_req req = { .orig_pid = rpc->orig_pid, .bufsiz = rpc->meta_bufsiz }; strscpy_pad(req.path, rpc->meta_path, sizeof(req.path));
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_READLINK_REQ, &req, sizeof(req));
    
    } else if (rpc->is_readlinkat) {
        struct mattx_sys_readlinkat_req req = { .orig_pid = rpc->orig_pid, .dfd = rpc->meta_dfd, .bufsiz = rpc->meta_bufsiz }; strscpy_pad(req.path, rpc->meta_path, sizeof(req.path));
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_READLINKAT_REQ, &req, sizeof(req));

    } else if (rpc->is_getdents64) {
        struct mattx_sys_getdents64_req req = { .orig_pid = rpc->orig_pid, .fd = rpc->getdents64_fd, .count = min_t(u32, rpc->getdents64_count, 32768) };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_GETDENTS64_REQ, &req, sizeof(req));
    } else if (rpc->is_pipe2) {
        struct mattx_sys_pipe2_req req = { .orig_pid = rpc->orig_pid, .flags = rpc->pipe2_flags, .req_id = 0 };   // 0066: req_id 0 = legacy
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_PIPE2_REQ, &req, sizeof(req));

    // --- DSM WORKERS ---
    } else if (rpc->is_shmget) {
        struct mattx_sys_shmget_req req = { .orig_pid = rpc->orig_pid, .key = rpc->shm_key, .size = rpc->shm_size, .shmflg = rpc->shm_flg };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SHMGET_REQ, &req, sizeof(req));

    } else if (rpc->is_shmctl) {
        struct mattx_sys_shmctl_req req = { .orig_pid = rpc->orig_pid, .shmid = rpc->shm_id, .cmd = rpc->shm_cmd };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SHMCTL_REQ, &req, sizeof(req));

    } else if (rpc->is_shmdt) {
        struct mattx_sys_shmdt_req req = { .orig_pid = rpc->orig_pid, .shmaddr = rpc->shm_addr };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SHMDT_REQ, &req, sizeof(req));

    } else if (rpc->is_shmat) {
        struct mattx_sys_shmat_req req = { .orig_pid = rpc->orig_pid, .shmid = rpc->shm_id, .shmaddr = rpc->shm_addr, .shmflg = rpc->shm_flg };
        if (cluster_map[rpc->home_node]) mattx_comm_send(cluster_map[rpc->home_node], MATTX_MSG_SYS_SHMAT_REQ, &req, sizeof(req));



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
            // --- LSEEK AWAKENING ---
            } else if (rpc->is_lseek) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                loff_t res = -EINTR;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) res = guest_registry[i].rpc_lseek_res; 
                        break;
                    }
                }
                spin_unlock(&guest_lock);
                if (regs) regs->ax = res;

            // --- FSYNC AWAKENING ---
            } else if (rpc->is_fsync) {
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

            // --- STATX AWAKENING ---
            } else if (rpc->is_statx) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR;
                void *read_buf = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            error = guest_registry[i].rpc_fsync_res; 
                            read_buf = guest_registry[i].rpc_statx_buf; 
                        }
                        guest_registry[i].rpc_statx_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (error == 0 && read_buf) {
                    if (access_process_vm(surrogate, (unsigned long)rpc->statx_buffer, read_buf, sizeof(struct statx), FOLL_WRITE | FOLL_FORCE) != sizeof(struct statx)) {
                        error = -EFAULT;
                    }
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;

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

            // IPC WORMHOLE: READ AWAKENING ---
            } else if (rpc->is_read) {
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
                    mattx_dbg("[RPC] Illusion Complete! read() on Ghost FD returned %zd\n", ret_bytes);
                }

            // IPC WORMHOLE: WRITE AWAKENING ---
            } else if (rpc->is_write) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int bytes_written = -1;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        bytes_written = guest_registry[i].rpc_fsync_res;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (regs) {
                    regs->ax = bytes_written;
                    mattx_dbg("[RPC] Illusion Complete! write() on Ghost FD returned %d\n", bytes_written);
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

            // POLL AWAKENING
            } else if (rpc->is_poll) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int retval = -EBADF;
                bool success = false;
                struct mattx_sys_poll_reply *reply_data = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        retval = guest_registry[i].rpc_fsync_res; 
                        reply_data = guest_registry[i].rpc_read_buf; 
                        guest_registry[i].rpc_read_buf = NULL;
                        success = true;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (success && reply_data) {
                    // Only the revents of each entry go back (the application's fd and events stay as they
                    // are, like native poll), and the user's entries are struct pollfd (8 bytes), not our
                    // struct mattx_pollfd (16 bytes).
                    bool wfault = false;
                    int j;

                    for (j = 0; j < rpc->nfds && j < 16; j++) {
                        short rev = reply_data->fds[j].revents;

                        if (access_process_vm(surrogate, (unsigned long)rpc->poll_ufds + j * sizeof(struct pollfd) + offsetof(struct pollfd, revents),
                                              &rev, sizeof(rev), FOLL_WRITE | FOLL_FORCE) != sizeof(rev)) {
                            wfault = true;
                            break;
                        }
                    }
                    if (wfault) {
                        regs->ax = -EFAULT;
                    } else {
                        regs->ax = retval; 
                        mattx_dbg("[RPC] Illusion Complete! poll returned %d\n", retval);
                    }
                    kfree(reply_data);
                } else {
                    regs->ax = -EBADF;
                }

            // --- SELECT & PSELECT6 AWAKENING ---
            } else if (rpc->is_select || rpc->is_pselect6) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int retval = -EBADF;
                bool success = false;
                struct mattx_sys_poll_reply *reply_data = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        retval = guest_registry[i].rpc_fsync_res; 
                        reply_data = guest_registry[i].rpc_read_buf; 
                        guest_registry[i].rpc_read_buf = NULL;
                        success = true;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (success && reply_data) {
                    memset(&rpc->in_fds, 0, sizeof(fd_set));
                    memset(&rpc->out_fds, 0, sizeof(fd_set));
                    memset(&rpc->ex_fds, 0, sizeof(fd_set));

                    for (int j = 0; j < reply_data->nfds; j++) {
                        int local_fd = rpc->poll_fds[j].fd; 
                        short revents = reply_data->fds[j].revents;

                        if (revents & (POLLIN | POLLERR | POLLHUP)) __set_bit(local_fd, (unsigned long *)&rpc->in_fds);
                        if (revents & (POLLOUT | POLLERR | POLLHUP)) __set_bit(local_fd, (unsigned long *)&rpc->out_fds);
                        if (revents & (POLLPRI | POLLERR | POLLHUP)) __set_bit(local_fd, (unsigned long *)&rpc->ex_fds);
                    }

                    // --- THE STACK SMASH FIX (V2: Kernel 7.0 Guard) ---
                    // Only write the exact number of bytes the user allocated!
                    size_t copy_size = (rpc->select_nfds + 7) / 8;
                    if (copy_size > sizeof(fd_set)) copy_size = sizeof(fd_set);

                    mattx_dbg("[RPC] Injecting %zu bytes into Surrogate %d. RIP: 0x%lx\n", 
                           copy_size, rpc->local_pid, regs->ip);

                    if (rpc->select_readfds_ptr) {
                        mattx_dbg("[RPC] Writing readfds to 0x%lx\n", (unsigned long)rpc->select_readfds_ptr);
                        if (access_process_vm(surrogate, (unsigned long)rpc->select_readfds_ptr, &rpc->in_fds, copy_size, FOLL_WRITE | FOLL_FORCE) != copy_size) {
                            mattx_dbg("[RPC] ERROR: Failed to write readfds!\n");
                        }
                    }
                    if (rpc->select_writefds_ptr) {
                        mattx_dbg("[RPC] Writing writefds to 0x%lx\n", (unsigned long)rpc->select_writefds_ptr);
                        if (access_process_vm(surrogate, (unsigned long)rpc->select_writefds_ptr, &rpc->out_fds, copy_size, FOLL_WRITE | FOLL_FORCE) != copy_size) {
                            mattx_dbg("[RPC] ERROR: Failed to write writefds!\n");
                        }
                    }
                    if (rpc->select_exceptfds_ptr) {
                        mattx_dbg("[RPC] Writing exceptfds to 0x%lx\n", (unsigned long)rpc->select_exceptfds_ptr);
                        if (access_process_vm(surrogate, (unsigned long)rpc->select_exceptfds_ptr, &rpc->ex_fds, copy_size, FOLL_WRITE | FOLL_FORCE) != copy_size) {
                            mattx_dbg("[RPC] ERROR: Failed to write exceptfds!\n");
                        }
                    }

                    regs->ax = retval;
                    mattx_dbg("[RPC] Illusion Complete! select() returned %d\n", retval);
                    kfree(reply_data);
                } else {
                    regs->ax = -EBADF;
                }

            // --- EPOLL_CREATE AWAKENING ---
            } else if (rpc->is_epoll_create) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int local_fd = -1;
                
                if (remote_fd >= 0) {
                    struct mattx_fake_fd_info *fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
                    if (fd_info) {
                        fd_info->home_node = rpc->home_node;
                        fd_info->orig_pid = rpc->orig_pid;
                        fd_info->remote_fd = remote_fd;
                        
                        struct file *fake_file = anon_inode_getfile("mattx_epoll_proxy", &mattx_fops, fd_info, O_RDWR);
                        
                        if (!IS_ERR(fake_file) && surrogate->files) {
                            spin_lock(&surrogate->files->file_lock);
                            struct fdtable *fdt = files_fdtable(surrogate->files);
                            for (int j = 3; j < fdt->max_fds; j++) {
                                if (!rcu_dereference_raw(fdt->fd[j])) {
                                    rcu_assign_pointer(fdt->fd[j], fake_file);
                                    __set_bit(j, fdt->open_fds);
                                    local_fd = j;
                                    break;
                                }
                            }
                            spin_unlock(&surrogate->files->file_lock);
                            
                            if (local_fd >= 0) {
                                regs->ax = local_fd; 
                                mattx_dbg("[RPC] Illusion Complete! Mapped Remote Epoll FD %d to Local FD %d\n", remote_fd, local_fd);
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
                    regs->ax = remote_fd; // Pass the error code (e.g., -ENOSYS)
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

            // --- SOCKNAME AWAKENING ---
            } else if (rpc->is_getsockname || rpc->is_getpeername) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR;
                void *read_buf = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            error = guest_registry[i].rpc_fsync_res; 
                            read_buf = guest_registry[i].rpc_read_buf; 
                        }
                        guest_registry[i].rpc_read_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (error == 0 && read_buf) {
                    struct sockaddr_storage *addr = read_buf;
                    int *addrlen = (int *)((char *)read_buf + sizeof(struct sockaddr_storage));
                    // Inject the struct and the length back into user-space!
                    access_process_vm(surrogate, (unsigned long)rpc->buff, addr, *addrlen, FOLL_WRITE | FOLL_FORCE);
                    access_process_vm(surrogate, (unsigned long)rpc->size, addrlen, sizeof(int), FOLL_WRITE | FOLL_FORCE);
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;

            // --- SETSOCKOPT AWAKENING ---
            } else if (rpc->is_setsockopt) {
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

            // --- GETSOCKOPT AWAKENING ---
            } else if (rpc->is_getsockopt) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR;
                int optlen = 0;
                void *read_buf = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            error = guest_registry[i].rpc_fsync_res; 
                            optlen = guest_registry[i].rpc_lseek_res; // We stored the length here!
                            read_buf = guest_registry[i].rpc_read_buf; 
                        }
                        guest_registry[i].rpc_read_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (rpc->sock_level == SOL_SOCKET && rpc->sock_optname == SO_ERROR)
                    mattx_gpoll_consume(rpc->orig_pid, rpc->remote_fd, EPOLLERR);    // 0079

                if (error == 0) {
                    if (read_buf && optlen > 0) {
                        access_process_vm(surrogate, (unsigned long)rpc->buff, read_buf, optlen, FOLL_WRITE | FOLL_FORCE);
                    }
                    access_process_vm(surrogate, (unsigned long)rpc->size, &optlen, sizeof(int), FOLL_WRITE | FOLL_FORCE);
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;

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
                
            // --- UNAME AWAKENING ---
            } else if (rpc->is_uname) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR; void *read_buf = NULL;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { error = guest_registry[i].rpc_fsync_res; read_buf = guest_registry[i].rpc_read_buf; }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);
                if (error == 0 && read_buf) access_process_vm(surrogate, (unsigned long)rpc->buff, read_buf, sizeof(struct new_utsname), FOLL_WRITE | FOLL_FORCE);
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;

            // --- PRLIMIT64 AWAKENING ---
            } else if (rpc->is_prlimit64) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR; void *read_buf = NULL;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { error = guest_registry[i].rpc_fsync_res; read_buf = guest_registry[i].rpc_read_buf; }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);
                if (error == 0 && rpc->prlimit_has_old && read_buf) access_process_vm(surrogate, (unsigned long)rpc->prlimit_old_rlim_ptr, read_buf, sizeof(struct rlimit), FOLL_WRITE | FOLL_FORCE);
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;

            // --- PRCTL AWAKENING ---
            } else if (rpc->is_prctl) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR;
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

                if (regs) regs->ax = error;                

            // --- FCNTL & IOCTL AWAKENING ---
            } else if (rpc->is_fcntl || rpc->is_ioctl) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR; void *read_buf = NULL;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { error = guest_registry[i].rpc_fsync_res; read_buf = guest_registry[i].rpc_read_buf; }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);
                
                if (rpc->ioctl_has_ptr && read_buf) {
                    access_process_vm(surrogate, rpc->ioctl_arg, read_buf, 256, FOLL_WRITE | FOLL_FORCE);
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;

            // --- META AWAKENING ---
            } else if (rpc->is_statfs || rpc->is_fstatfs || rpc->is_newfstatat || rpc->is_faccessat2 || rpc->is_readlink || rpc->is_readlinkat) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR; void *read_buf = NULL; size_t datalen = 0;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { 
                            error = guest_registry[i].rpc_fsync_res; 
                            datalen = guest_registry[i].rpc_lseek_res; // Reused for datalen
                            read_buf = guest_registry[i].rpc_read_buf; 
                        }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);
                
                if (error >= 0 && read_buf && datalen > 0 && rpc->meta_buf_ptr) {
                    if (access_process_vm(surrogate, (unsigned long)rpc->meta_buf_ptr, read_buf, datalen, FOLL_WRITE | FOLL_FORCE) != datalen) error = -EFAULT;
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;


            // --- GETDENTS64 AWAKENING ---
            } else if (rpc->is_getdents64) {
                struct pt_regs *regs = task_pt_regs(surrogate); int error = -EINTR; void *read_buf = NULL; size_t datalen = 0;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { error = guest_registry[i].rpc_fsync_res; datalen = guest_registry[i].rpc_lseek_res; read_buf = guest_registry[i].rpc_read_buf; }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);
                if (error >= 0 && read_buf && datalen > 0 && rpc->getdents64_dirp) {
                    if (access_process_vm(surrogate, (unsigned long)rpc->getdents64_dirp, read_buf, datalen, FOLL_WRITE | FOLL_FORCE) != datalen) error = -EFAULT;
                }
                if (read_buf) {
                    kfree(read_buf);
                }
                if (regs) {
                    regs->ax = error;
                }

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
            } else if (rpc->is_shmget) {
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


            } else if (rpc->is_shmctl) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR; void *read_buf = NULL;
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) { error = guest_registry[i].rpc_fsync_res; read_buf = guest_registry[i].rpc_read_buf; }
                        guest_registry[i].rpc_read_buf = NULL; break;
                    }
                }
                spin_unlock(&guest_lock);
                
                if (error == 0 && read_buf && rpc->buff) {
                    access_process_vm(surrogate, (unsigned long)rpc->buff, read_buf, 128, FOLL_WRITE | FOLL_FORCE);
                }
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = error;


            // --- SHMDT AWAKENING / DSM MESI PROTOCOL ---
            } else if (rpc->is_shmdt) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int error = -EINTR;
                unsigned long size_to_unmap = 0;

                // --- THE FUNERAL FLUSH (MODE 2) ---
                struct mattx_dsm_mapping dead;
                bool have_dead = false;

                memset(&dead, 0, sizeof(dead));
                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            error = guest_registry[i].rpc_fsync_res; 
                            // Find the Hollow VMA size and remove it from the map!
                            for (int d = 0; d < guest_registry[i].dsm_count; d++) {
                                if (guest_registry[i].dsm_map[d].base_addr == rpc->shm_addr) {
                                    size_to_unmap = guest_registry[i].dsm_map[d].size;

                                    // The mapping (with the registry's reference on its tables) is ours now: it is
                                    // flushed and freed outside the spinlock. The last slot moves into the hole and is
                                    // CLEARED, so that a later shmat can never inherit its stale tables.
                                    dead = guest_registry[i].dsm_map[d];
                                    have_dead = true;
                                    guest_registry[i].dsm_map[d] = guest_registry[i].dsm_map[--guest_registry[i].dsm_count];
                                    memset(&guest_registry[i].dsm_map[guest_registry[i].dsm_count], 0, sizeof(struct mattx_dsm_mapping));
                                    break;
                                }
                            }
                        }
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                // 3. Fire the Data Bombs safely outside the spinlock (the pages are freed further down)
                if (have_dead && config_dsm_mode == 2)
                    mattx_dsm_map_flush(&dead, rpc->orig_pid, rpc->home_node, "shmdt");

                // The Magic Trick: Destroy the Hollow VMA on VM2!
                if (error == 0 && size_to_unmap > 0) {
                    if (surrogate->mm) {
                        kthread_use_mm(surrogate->mm);
                        vm_munmap(rpc->shm_addr, size_to_unmap);
                        kthread_unuse_mm(surrogate->mm);
                        mattx_dbg("[DSM] Hollow VMA at 0x%lx (Size: %lu) destroyed on VM2.\n", rpc->shm_addr, size_to_unmap);
                    } else {
                        mattx_dbg("[DSM] Warning: Surrogate has no mm, cannot unmap Hollow VMA.\n");
                    }
                }

                // Only now, with the Hollow VMA gone and no PTE left that points at them, the pages and the
                // tables can be freed (before, a PTE could point at a freed page for a moment)
                if (have_dead)
                    mattx_dsm_map_put(&dead);

                if (regs) regs->ax = error;


            // --- SHMAT AWAKENING (THE HOLLOW CARVING) ---
            } else if (rpc->is_shmat) {
                struct pt_regs *regs = task_pt_regs(surrogate);
                int rpc_err = -EINTR;
                long final_ret = -EINTR; // 64-bit return value!
                size_t shm_size = 0;
                unsigned long ret_addr = 0;
                void *read_buf = NULL;

                spin_lock(&guest_lock);
                for (i = 0; i < guest_count; i++) {
                    if (mattx_pid_shares_tgid_with_guest(rpc->local_pid, guest_registry[i].local_pid)) {
                        if (guest_registry[i].rpc_done) {
                            rpc_err = guest_registry[i].rpc_fsync_res;
                            shm_size = guest_registry[i].rpc_lseek_res; // We stored the size here!
                            read_buf = guest_registry[i].rpc_read_buf;
                        }
                        guest_registry[i].rpc_read_buf = NULL;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                final_ret = rpc_err; // Default to the RPC error code

                if (rpc_err == 0 && read_buf && shm_size > 0) {
                    memcpy(&ret_addr, read_buf, sizeof(unsigned long));
                    
                    // --- THE HOLLOW CARVING ---
                    kthread_use_mm(surrogate->mm);
                    
                    unsigned long prot = PROT_READ | PROT_WRITE;
                    if (rpc->shm_flg & SHM_RDONLY) prot = PROT_READ;
                    
                    unsigned long map_flags = MAP_SHARED | MAP_ANONYMOUS;
                    if (rpc->shm_addr) map_flags |= MAP_FIXED; // If user requested specific address

                    // 1. Carve the blank VMA
                    unsigned long hollow_addr = vm_mmap(NULL, ret_addr, shm_size, prot, map_flags, 0);
                    
                    if (!IS_ERR_VALUE(hollow_addr)) {
                        // 2. The Tripwire Injection!
                        mmap_write_lock(surrogate->mm);
                        struct vm_area_struct *vma = find_vma(surrogate->mm, hollow_addr);
                        if (vma && vma->vm_start == hollow_addr) {
                            
                            vma->vm_ops = &mattx_dsm_vm_ops; // Lay the trap!
                            vm_flags_set(vma, vma->vm_flags | VM_PFNMAP); // Pure hardware PFN mapping!
                            
                            // 3. Register it in the DSM Map: its tables are sized by the segment, and the
                            // map of a guest grows on demand, so there is no limit on the segments
                            {
                                struct mattx_dsm_mapping dm;

                                if (mattx_dsm_map_init(&dm, hollow_addr, rpc->shm_id, shm_size) == 0 &&
                                    mattx_dsm_map_add(surrogate->tgid, &dm) == 0)
                                    mattx_dbg("[DSM] Hollow VMA carved at 0x%lx (Size: %zu, SHMID: %d). Tripwire armed!\n", hollow_addr, shm_size, rpc->shm_id);
                                else
                                    printk(KERN_ERR "MattX:[DSM] Could not register the DSM mapping of SHMID %d (Size: %zu): out of memory or Surrogate gone\n", rpc->shm_id, shm_size);
                            }
                        }
                        mmap_write_unlock(surrogate->mm);
                        final_ret = (long)hollow_addr; // Safe 64-bit assignment!
                    } else {
                        final_ret = (long)hollow_addr; // Return the mmap error
                    }
                    
                    kthread_unuse_mm(surrogate->mm);
                }
                
                if (read_buf) kfree(read_buf);
                if (regs) regs->ax = final_ret; // Inject the clean 64-bit pointer!


                


            // --- FD-Creating Syscalls (open, socket, dup) fall through here! ---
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
                        // 0055b: F_DUPFD(_CLOEXEC) asks for a slot >= its argument
                        for (fd = (rpc->is_dup && rpc->dup_minfd > 3) ? rpc->dup_minfd : 3; fd < fdt->max_fds; fd++) {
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
                send_sig(SIGCONT, surrogate, 0);
            } else {
                mattx_dbg("[RPC] Worker finished, but Surrogate %d is migrating! Leaving it frozen.\n", rpc->local_pid);
            }
        }
        put_task_struct(surrogate);
    }

    kfree(rpc);
}

// --- UNIVERSAL GHOST FD DETECTOR ---
static bool is_wormhole_fd(int fd, int *remote_fd_out) {
    bool wormhole = false;
    if (fd >= 0) {
        struct file *f = fget(fd);
        if (f) {
            if (f->f_op == &mattx_fops) {
                struct mattx_fake_fd_info *fd_info = f->private_data;
                if (fd_info && remote_fd_out) *remote_fd_out = fd_info->remote_fd;
                wormhole = true;
            } else {
                struct inode *inode = file_inode(f);
                if (S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) {
                    if (remote_fd_out) *remote_fd_out = fd; // 1:1 Mapping!
                    wormhole = true;
                }
            }
            fput(f);
        } else {
            if (remote_fd_out) *remote_fd_out = fd; // Ghost FD! 1:1 Mapping!
            wormhole = true;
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
    pid_t my_pid = current->pid;
    struct kretprobe_data *data = (struct kretprobe_data *)ri->data;

    if (!is_guest_process(my_pid)) return 0; 
    if (config_mattxfs_enabled) return 0; 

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

    if (!is_guest_process(my_pid)) return 0;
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
 * dup() of a Ghost FD (dup, dup2, fcntl F_DUPFD / F_DUPFD_CLOEXEC): the Deputy needs a second slot for the same
 * file and the Surrogate a second proxy. The calling thread waits for the home node on a ticket of its own, in a
 * task_work that runs when the (sabotaged) syscall returns to user mode, and then allocates the local FD in its own
 * table. Same pattern as socket(); the old path froze the whole process and answered through ONE slot per process.
 */
struct mattx_dup_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int remote_fd;      // the home node's FD behind the source proxy
    int newfd;          // dup2: the FD the application wants, -1 otherwise
    unsigned int minfd; // F_DUPFD: lowest FD the application accepts, 0 otherwise
    int flags;          // access mode of the source file, plus O_CLOEXEC if the new FD gets it
};

/*
 * The lowest free FD >= @from in the caller's own table. get_unused_fd_flags() has no minimum, so the free FDs below
 * @from are reserved for a moment and handed back (only exported fd helpers are used).
 */
static int mattx_get_unused_fd_from(unsigned int from, unsigned int flags)
{
    unsigned long *held;
    unsigned int i;
    int fd;

    if (!from)
        return get_unused_fd_flags(flags);
    if (from >= rlimit(RLIMIT_NOFILE))
        return -EINVAL;                 // like f_dupfd()

    held = bitmap_zalloc(from, GFP_KERNEL);
    if (!held)
        return -ENOMEM;
    while ((fd = get_unused_fd_flags(flags)) >= 0 && fd < from)
        __set_bit(fd, held);
    for_each_set_bit(i, held, from)
        put_unused_fd(i);
    bitmap_free(held);
    return fd;
}

static void mattx_dup_tw_close_remote(struct mattx_dup_tw *tw, int remote_fd)
{
    struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
    struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
}

// Installs the proxy for the home node's new FD. Returns the local FD or -errno (the remote FD is closed then).
static long mattx_dup_tw_install(struct mattx_dup_tw *tw, int remote_fd)
{
    struct mattx_fake_fd_info *fd_info;
    struct file *fake_file;
    int local_fd = -1, tries;

    fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
    if (!fd_info) {
        mattx_dup_tw_close_remote(tw, remote_fd);
        return -ENOMEM;
    }
    fd_info->home_node = tw->home_node;
    fd_info->orig_pid = tw->orig_pid;
    fd_info->remote_fd = remote_fd;

    fake_file = anon_inode_getfile("mattx_vfs_proxy", &mattx_fops, fd_info, tw->flags & O_ACCMODE);
    mattx_proxy_allow_positional(fake_file);
    if (IS_ERR(fake_file)) {
        kfree(fd_info);
        mattx_dup_tw_close_remote(tw, remote_fd);
        return PTR_ERR(fake_file);
    }
    mattx_ghost_install_iops(fake_file);

    if (tw->newfd < 0) {
        local_fd = mattx_get_unused_fd_from(tw->minfd, tw->flags & O_CLOEXEC);
    } else if (tw->newfd >= rlimit(RLIMIT_NOFILE)) {
        local_fd = -EBADF;
    } else {
        // dup2: the application names the FD. Free it, then take exactly that one (-EBUSY if another thread wins)
        for (tries = 0; tries < 3; tries++) {
            close_fd(tw->newfd);
            local_fd = mattx_get_unused_fd_from(tw->newfd, tw->flags & O_CLOEXEC);
            if (local_fd < 0 || local_fd == tw->newfd)
                break;
            put_unused_fd(local_fd);
            local_fd = -EBUSY;
        }
    }
    if (local_fd < 0) {
        fput(fake_file);                // its release closes the remote FD at the home node
        return local_fd;
    }

    fd_install(local_fd, fake_file);
    mattx_dbg("[RPC] Illusion Complete! Mapped Remote FD %d to Local FD %d (dup, thread %d)\n", remote_fd, local_fd, current->pid);
    return local_fd;
}

static void mattx_dup_tw_fn(struct callback_head *cb) {
    struct mattx_dup_tw *tw = container_of(cb, struct mattx_dup_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_dup_req req;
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

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.old_remote_fd = tw->remote_fd;
    req.new_local_fd = tw->newfd;
    req.cloexec = (tw->flags & O_CLOEXEC) ? 1 : 0;
    req.min_fd = (tw->minfd > 3) ? tw->minfd : 0;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: dup(remote fd %d) as req %u, sleeping on its own ticket...\n", current->pid, tw->remote_fd, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_DUP_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: DUP_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0)
            ret = mattx_dup_tw_install(tw, ret);
    }

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);
    kfree(tw);
}

// Called from a ret handler (atomic): queues the ticket path. Sets regs->ax in every case.
static void mattx_dup_queue(struct pt_regs *regs, u32 orig_pid, int home_node, int old_fd, int remote_fd,
                            int newfd, unsigned int minfd, bool cloexec)
{
    struct mattx_dup_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    struct file *f;

    if (!tw) {
        regs->ax = -ENOMEM;             // not the sabotaged -EBADF
        return;
    }
    init_task_work(&tw->cb, mattx_dup_tw_fn);
    tw->orig_pid = orig_pid;
    tw->home_node = home_node;
    tw->remote_fd = remote_fd;
    tw->newfd = newfd;
    tw->minfd = minfd;
    f = fget(old_fd);
    tw->flags = (f ? f->f_flags : O_RDWR) & ~O_CLOEXEC;     // 0055b: dup() never carries the close_on_exec bit over
    if (f) fput(f);
    if (cloexec)
        tw->flags |= O_CLOEXEC;

    mattx_dbg("[HOOK] Intercepted dup(fd=%d). Thread %d waits on its own ticket...\n", old_fd, current->pid);
    regs->ax = -EINTR;
    if (real_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        regs->ax = -EAGAIN;
    }
}


struct dup_kretprobe_data {
    int oldfd;
    int newfd;
    bool is_wormhole_fd;
    int old_remote_fd;
};

static struct kretprobe dup_kprobe;
static struct kretprobe dup2_kprobe;

static int entry_handler_dup(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct dup_kretprobe_data *data = (struct dup_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    // By TGID: a dup() from a non-leader thread of the Surrogate must be proxied too
    if (!is_guest_process(current->tgid)) return 0;
    if (config_mattxfs_enabled) return 0; 

    data->oldfd = (int)sys_regs->di;
    
    if (get_kretprobe(ri) == &dup2_kprobe) {
        data->newfd = (int)sys_regs->si;
    } else {
        data->newfd = -1;
    }
    
    data->is_wormhole_fd = false;
    data->old_remote_fd = -1;

    if (data->oldfd >= 0) {
        struct file *f = fget(data->oldfd);
        if (f) {
            if (f->f_op == &mattx_fops) {
                struct mattx_fake_fd_info *fd_info = f->private_data;
                if (fd_info) {
                    data->is_wormhole_fd = true;
                    data->old_remote_fd = fd_info->remote_fd;
                }
            }
            fput(f);
        }
    }

    // dup2(fd, fd) changes nothing and returns fd: the kernel does that correctly by itself
    if (data->is_wormhole_fd && data->newfd == data->oldfd) data->is_wormhole_fd = false;

    if (data->is_wormhole_fd) {
        sys_regs->di = -1; // Sabotage inner FD!
    }
    return 0;
}

static int ret_handler_dup(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct dup_kretprobe_data *data = (struct dup_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(current->tgid) || !data->is_wormhole_fd) return 0;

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
            // Put the sabotaged argument back first: a restarted call must run with the application's FD
            task_pt_regs(current)->di = data->oldfd;
            mattx_dup_queue(regs, orig_pid, home_node, data->oldfd, data->old_remote_fd, data->newfd, 0, false);
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old SIGSTOP + rpc worker way
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            // Fallback path only: reset the per-guest slot the rpc worker waits on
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
            
            rpc->is_dup = true;
            rpc->remote_fd = data->old_remote_fd;
            rpc->new_local_fd = data->newfd;
            
            // We need to pass valid flags/mode to open a new fake file proxy later in mattx_rpc_worker
            struct file *f = fget(data->oldfd);
            if (f) {
                rpc->flags = f->f_flags & ~O_CLOEXEC;   // 0055b: dup() never carries the close_on_exec bit over
                fput(f);
            } else {
                rpc->flags = O_RDWR;
            }
            rpc->mode = 0666;

            mattx_dbg("[HOOK] Intercepted dup(fd=%d). Freezing Surrogate %d and escaping to Workqueue...\n", data->oldfd, my_pid);
            
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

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
};

static struct kretprobe unlinkat_kprobe;
static struct kretprobe unlink_kprobe;
static struct kretprobe rmdir_kprobe;

// Common start: is this one ours? (a Surrogate, kprobe mode, file I/O routed to the home node)
static bool mattx_unlink_entry_wanted(struct unlink_kretprobe_data *data)
{
    data->armed = false;
    data->legacy_unlinkat = false;
    if (!is_guest_process(current->pid)) return false;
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

    if (!is_guest_process(my_pid)) return 0;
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
};

static struct kretprobe mkdirat_kprobe;
static struct kretprobe mkdir_kprobe;

static bool mattx_mkdir_entry_wanted(struct mkdir_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe renameat2_kprobe;
static struct kretprobe renameat_kprobe;
static struct kretprobe rename_kprobe;

static bool mattx_rename_entry_wanted(struct rename_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe linkat_kprobe;
static struct kretprobe link_kprobe;

static bool mattx_link_entry_wanted(struct link_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe symlinkat_kprobe;
static struct kretprobe symlink_kprobe;

static bool mattx_symlink_entry_wanted(struct symlink_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe fchmodat2_kprobe;
static struct kretprobe fchmodat_kprobe;
static struct kretprobe chmod_kprobe;

static bool mattx_chmod_entry_wanted(struct chmod_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe fchownat_kprobe;
static struct kretprobe chown_kprobe;
static struct kretprobe lchown_kprobe;

static bool mattx_chown_entry_wanted(struct chown_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
 * (path, length); the real truncate() runs as the Deputy at the home node. ftruncate() of a Ghost FD is not this: it goes through
 * SYS_FSETATTR. Not hooked before. Without the task_work resolver it stays native.
 */
struct truncate_kretprobe_data {
    const char __user *path;
    long length;
    bool armed;                     // the entry handler took the call (the path was sabotaged)
};

static struct kretprobe truncate_kprobe;

static bool mattx_truncate_entry_wanted(struct truncate_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe utimensat_kprobe;

static bool mattx_utimensat_entry_wanted(struct utimensat_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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
};

static struct kretprobe chdir_kprobe;

static bool mattx_chdir_entry_wanted(struct chdir_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_chdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct chdir_kretprobe_data *data = (struct chdir_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_chdir_entry_wanted(data)) return 0;

    data->path = (const char __user *)sys_regs->di;
    if (!data->path) return 0;      // NULL: the native call returns the kernel's own -EFAULT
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

    if (!data->armed) return 0;                 // not ours: the native result flows back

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
};

static struct kretprobe fchdir_kprobe;

static bool mattx_fchdir_entry_wanted(struct fchdir_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
    if (config_mattxfs_enabled) return false;
    if (!config_migrate_file_io) return false;      // Local Breakout: the native call on the remote node's own filesystem
    if (!real_task_work_add) return false;          // no way to sleep per thread: native
    return true;
}

static int entry_handler_fchdir(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fchdir_kretprobe_data *data = (struct fchdir_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!mattx_fchdir_entry_wanted(data)) return 0;

    data->fd = (int)sys_regs->di;
    if (data->fd < 0) return 0;     // the native call returns the kernel's own -EBADF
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

    if (!data->armed) return 0;                 // not ours: the native result flows back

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
};

static struct kretprobe getcwd_kprobe;

static bool mattx_getcwd_entry_wanted(struct getcwd_kretprobe_data *data)
{
    data->armed = false;
    if (!is_guest_process(current->pid)) return false;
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

// --- POLL HOOK ---
struct poll_kretprobe_data {
    void __user *ufds;
    int nfds;
    int timeout;
    bool is_wormhole;
    struct mattx_pollfd fds[16];
};

static struct kretprobe poll_kprobe;

static int entry_handler_poll(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct poll_kretprobe_data *data = (struct poll_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    int i;

    if (!is_guest_process(my_pid) || !config_migrate_network_io) return 0;

    data->ufds = (void __user *)sys_regs->di;
    data->nfds = (int)sys_regs->si;
    data->timeout = (int)sys_regs->dx;
    data->is_wormhole = false;

    if (data->nfds > 0 && data->nfds <= 16) {
        // The user's array is struct pollfd (8 bytes per entry), ours is struct mattx_pollfd (16 bytes per
        // entry): copy it entry by entry, not as one block.
        struct pollfd kfds[16];

        if (copy_from_user(kfds, data->ufds, data->nfds * sizeof(struct pollfd)) == 0) {
            for (i = 0; i < data->nfds; i++) {
                int remote_fd = -1;

                data->fds[i].fd = kfds[i].fd;
                data->fds[i].events = kfds[i].events;
                data->fds[i].revents = 0;
                data->fds[i].user_data = 0;
                if (is_wormhole_fd(data->fds[i].fd, &remote_fd)) {
                    if (remote_fd != -1) data->fds[i].fd = remote_fd; // Translate if known!
                    data->is_wormhole = true;
                }
            }
        }
    }

    if (data->is_wormhole) sys_regs->di = 0; // Sabotage!
    return 0;
}

/*
 * poll() on files that live on the home node: the thread that called it waits for the reply on its own
 * ticket, in a task_work that runs when the (sabotaged) syscall returns to user mode. Same pattern as
 * read(), recvfrom(), accept() and connect(): only this thread sleeps (the other threads of the process
 * keep running), the reply is matched by req_id. The timeout is enforced by the home node.
 *
 * Like the native poll(), only the revents of the entries are written back: the application's fd and
 * events fields are never touched. -EINTR (signal, freeze of a migration or recall) cancels the request.
 */
struct mattx_poll_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int nfds;
    int timeout;
    struct pollfd __user *ufds;
    struct mattx_pollfd fds[16];
};

static void mattx_poll_tw_fn(struct callback_head *cb) {
    struct mattx_poll_tw *tw = container_of(cb, struct mattx_poll_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_poll_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    long ret = -EINTR;
    int j;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES ||
        tw->nfds <= 0 || tw->nfds > 16)
        goto out;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link) {
        ret = -EIO;
        goto out;
    }

    // The reply's data is the revents array: one struct mattx_pollfd per entry
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, tw->nfds * sizeof(struct mattx_pollfd));
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.nfds = tw->nfds;
    req.timeout = tw->timeout;
    req.req_id = t->req_id;
    memcpy(req.fds, tw->fds, tw->nfds * sizeof(struct mattx_pollfd));

    mattx_dbg("[RPC] Thread %d: poll(nfds=%d, timeout=%d) as req %u, sleeping on its own ticket...\n", current->pid, tw->nfds, tw->timeout, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_POLL_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: POLL_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the result if the home node had already finished it; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0) {
            const struct mattx_pollfd *res = t->data;

            if (!res || t->data_len < tw->nfds * sizeof(*res)) {
                ret = -EIO;
            } else {
                for (j = 0; j < tw->nfds; j++) {
                    if (put_user(res[j].revents, &tw->ufds[j].revents)) {
                        ret = -EFAULT;
                        break;
                    }
                }
            }
        }
        mattx_dbg("[RPC] Illusion Complete! poll returned %ld (thread %d)\n", ret, current->pid);
    }

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno_nohand(ret, tw->timeout);    // 0037c: poll() without a timeout restarts
    kfree(tw);
}

static int ret_handler_poll(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct poll_kretprobe_data *data = (struct poll_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(my_pid) || !config_migrate_network_io || !data->is_wormhole) return 0;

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
            struct mattx_poll_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_poll_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->nfds = data->nfds;
                tw->timeout = data->timeout;
                tw->ufds = (struct pollfd __user *)data->ufds;
                memcpy(tw->fds, data->fds, sizeof(struct mattx_pollfd) * data->nfds);

                mattx_dbg("[HOOK] Intercepted poll(). Thread %d waits on its own ticket...\n", my_pid);
                // The sabotaged call returns -EFAULT; the task_work overwrites it with the real result.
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
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_poll = true;
            rpc->nfds = data->nfds;
            rpc->timeout = data->timeout;
            rpc->poll_ufds = data->ufds;
            memcpy(rpc->poll_fds, data->fds, sizeof(struct mattx_pollfd) * data->nfds);

            mattx_dbg("[HOOK] Intercepted poll(). Freezing Surrogate %d (fallback)...\n", my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

/*
 * select() and pselect6() on files that live on the home node.
 *
 * The thread that called it waits for the reply on its own ticket, in a task_work that runs when the
 * (sabotaged) syscall returns to user mode. Same pattern as read(), recvfrom(), accept(), connect() and
 * poll(): only this thread sleeps, the reply is matched by req_id, the timeout is enforced by the home node.
 *
 * select() and pselect6() only differ in the timeout format, exactly like in the kernel (core_sys_select()),
 * so they share this core: the translation of the three fd sets into a POLL_REQ (the same request, the same
 * home worker and the same reply as poll()) and the translation of the revents back into the three sets.
 * The two syscalls keep their own hooks, their own task_work and their own timeout parsing.
 *
 * Like the native select(): the result is the number of bits set in the three sets, a bit is set only in
 * the set it was asked for (POLLERR and POLLHUP count as readable, POLLERR as writable), all three sets are
 * rewritten (cleared on a timeout), and an FD that does not exist is -EBADF.
 */
struct mattx_select_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int n;
    void __user *inp;
    void __user *outp;
    void __user *exp;
    void __user *tvp;   // struct __kernel_old_timeval (select) or struct __kernel_timespec (pselect6)
    fd_set in_fds;
    fd_set out_fds;
    fd_set ex_fds;
};

// What the kernel's do_select() reports for each of the three sets
#define MATTX_SEL_IN_ASK    (EPOLLIN | EPOLLRDNORM | EPOLLRDBAND)
#define MATTX_SEL_OUT_ASK   (EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND)
#define MATTX_SEL_EX_ASK    (EPOLLPRI)
#define MATTX_SEL_IN_SET    (MATTX_SEL_IN_ASK | EPOLLHUP | EPOLLERR)
#define MATTX_SEL_OUT_SET   (MATTX_SEL_OUT_ASK | EPOLLERR)
#define MATTX_SEL_EX_SET    (EPOLLPRI)

// Copies the user's three fd sets and tells whether one of the fds asked for lives on the home node.
// If none does (or the sets cannot be read), the kernel's own select() is left alone to do its job.
static bool mattx_select_scan(int n, void __user *inp, void __user *outp, void __user *exp,
                              fd_set *in, fd_set *out, fd_set *ex)
{
    size_t copy_size;
    int fd;

    memset(in, 0, sizeof(*in));
    memset(out, 0, sizeof(*out));
    memset(ex, 0, sizeof(*ex));

    if (n <= 0)
        return false;
    if (n > (int)sizeof(fd_set) * 8)
        n = (int)sizeof(fd_set) * 8;
    copy_size = (n + 7) / 8;

    if (inp && copy_from_user(in, inp, copy_size)) return false;
    if (outp && copy_from_user(out, outp, copy_size)) return false;
    if (exp && copy_from_user(ex, exp, copy_size)) return false;

    for (fd = 0; fd < n; fd++) {
        if (!test_bit(fd, in->fds_bits) && !test_bit(fd, out->fds_bits) && !test_bit(fd, ex->fds_bits))
            continue;
        if (is_wormhole_fd(fd, NULL))
            return true;
    }
    return false;
}

// select(): struct __kernel_old_timeval -> milliseconds (-1: no timeout), rounded UP like the kernel does
static long mattx_select_timeval_ms(const void __user *tvp, int *timeout_ms)
{
    struct __kernel_old_timeval tv;
    s64 ms;

    *timeout_ms = -1;
    if (!tvp)
        return 0;
    if (copy_from_user(&tv, tvp, sizeof(tv)))
        return -EFAULT;
    if (tv.tv_sec < 0 || tv.tv_usec < 0 || tv.tv_usec >= USEC_PER_SEC)
        return -EINVAL;

    ms = (s64)tv.tv_sec * MSEC_PER_SEC + DIV_ROUND_UP((s64)tv.tv_usec, USEC_PER_MSEC);
    *timeout_ms = ms > INT_MAX ? INT_MAX : (int)ms;
    return 0;
}

// pselect6(): struct __kernel_timespec -> milliseconds (-1: no timeout), rounded UP like the kernel does
static long mattx_select_timespec_ms(const void __user *tsp, int *timeout_ms)
{
    struct __kernel_timespec ts;
    s64 ms;

    *timeout_ms = -1;
    if (!tsp)
        return 0;
    if (copy_from_user(&ts, tsp, sizeof(ts)))
        return -EFAULT;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= NSEC_PER_SEC)
        return -EINVAL;

    if (ts.tv_sec > INT_MAX / MSEC_PER_SEC)
        ms = INT_MAX;
    else
        ms = ts.tv_sec * MSEC_PER_SEC + DIV_ROUND_UP((s64)ts.tv_nsec, NSEC_PER_MSEC);
    *timeout_ms = ms > INT_MAX ? INT_MAX : (int)ms;
    return 0;
}

static long mattx_select_core(struct mattx_select_tw *tw, int timeout_ms)
{
    struct mattx_sys_poll_req req;
    struct mattx_ticket *t;
    struct mattx_link *link;
    int n = min_t(int, tw->n, (int)sizeof(fd_set) * 8);
    int lfd[16];
    u8 want[16];    // 1: asked for reading, 2: for writing, 4: for exceptions
    int nent = 0;
    int fd, j;
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        return ret;

    link = READ_ONCE(cluster_map[tw->home_node]);
    if (!link)
        return -EIO;

    // The three sets become one entry per fd that lives on the home node (max 16 for this prototype)
    memset(&req, 0, sizeof(req));
    for (fd = 0; fd < n; fd++) {
        short events = 0;
        u8 w = 0;
        int remote_fd = -1;

        if (test_bit(fd, tw->in_fds.fds_bits))  { events |= MATTX_SEL_IN_ASK;  w |= 1; }
        if (test_bit(fd, tw->out_fds.fds_bits)) { events |= MATTX_SEL_OUT_ASK; w |= 2; }
        if (test_bit(fd, tw->ex_fds.fds_bits))  { events |= MATTX_SEL_EX_ASK;  w |= 4; }
        if (!w)
            continue;
        if (!is_wormhole_fd(fd, &remote_fd))
            continue;               // a local fd: never reported, as before

        if (nent >= 16) {
            mattx_dbg("[RPC] Thread %d: select(): more than 16 FDs on the home node, FD %d and the following are not watched\n", current->pid, fd);
            break;
        }
        lfd[nent] = fd;
        want[nent] = w;
        req.fds[nent].fd = (remote_fd != -1) ? remote_fd : fd;
        req.fds[nent].events = events;
        nent++;
    }

    // The reply's data is the revents array: one struct mattx_pollfd per entry
    t = mattx_ticket_add(tw->orig_pid, tw->home_node, nent * sizeof(struct mattx_pollfd));
    if (!t)
        return -ENOMEM;

    req.orig_pid = tw->orig_pid;
    req.nfds = nent;
    req.timeout = timeout_ms;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: select(n=%d) as poll of %d FDs, timeout=%d, req %u, sleeping on its own ticket...\n",
              current->pid, tw->n, nent, timeout_ms, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_POLL_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: POLL_REQ (select) send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the result if the home node had already finished it; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0) {
            const struct mattx_pollfd *res = t->data;
            size_t bytes = (n + 7) / 8;
            long cnt = 0;

            if (nent && (!res || t->data_len < nent * sizeof(*res))) {
                ret = -EIO;
            } else {
                // The three sets are rewritten from scratch: only what is ready, in the set it was asked for
                memset(&tw->in_fds, 0, sizeof(fd_set));
                memset(&tw->out_fds, 0, sizeof(fd_set));
                memset(&tw->ex_fds, 0, sizeof(fd_set));

                for (j = 0; j < nent; j++) {
                    unsigned int rev = (unsigned short)res[j].revents;

                    if (rev & EPOLLNVAL) {
                        ret = -EBADF;   // an FD that does not exist, like the kernel's select()
                        break;
                    }
                    if ((want[j] & 1) && (rev & MATTX_SEL_IN_SET))  { __set_bit(lfd[j], tw->in_fds.fds_bits);  cnt++; }
                    if ((want[j] & 2) && (rev & MATTX_SEL_OUT_SET)) { __set_bit(lfd[j], tw->out_fds.fds_bits); cnt++; }
                    if ((want[j] & 4) && (rev & MATTX_SEL_EX_SET))  { __set_bit(lfd[j], tw->ex_fds.fds_bits);  cnt++; }
                }

                if (ret != -EBADF) {
                    if ((tw->inp && copy_to_user(tw->inp, &tw->in_fds, bytes)) ||
                        (tw->outp && copy_to_user(tw->outp, &tw->out_fds, bytes)) ||
                        (tw->exp && copy_to_user(tw->exp, &tw->ex_fds, bytes)))
                        ret = -EFAULT;
                    else
                        ret = cnt;
                }
            }
        }
        mattx_dbg("[RPC] Illusion Complete! select returned %ld (thread %d)\n", ret, current->pid);
    }

done:
    mattx_ticket_del(t);
    return ret;
}

// --- SELECT HOOK ---
struct select_kretprobe_data {
    int n;
    void __user *inp;
    void __user *outp;
    void __user *exp;
    void __user *tvp;
    bool is_wormhole;   // one of the fds asked for lives on the home node
    fd_set in_fds;      // the user's sets, copied once in the entry handler
    fd_set out_fds;
    fd_set ex_fds;
};

static struct kretprobe select_kprobe;

static int entry_handler_select(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct select_kretprobe_data *data = (struct select_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!is_guest_process(my_pid)) return 0; 
    if (!config_migrate_network_io) return 0;

    data->n = (int)sys_regs->di;
    data->inp = (void __user *)sys_regs->si;
    data->outp = (void __user *)sys_regs->dx;
    data->exp = (void __user *)sys_regs->r10;
    data->tvp = (void __user *)sys_regs->r8;

    // Only a select() that has an fd on the home node is sent there: all others stay with the kernel
    data->is_wormhole = mattx_select_scan(data->n, data->inp, data->outp, data->exp,
                                          &data->in_fds, &data->out_fds, &data->ex_fds);
    if (data->is_wormhole)
        sys_regs->di = -1; // Sabotage inner FD count!
    return 0;
}

static void mattx_select_tw_fn(struct callback_head *cb) {
    struct mattx_select_tw *tw = container_of(cb, struct mattx_select_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    int timeout_ms;
    long ret = mattx_select_timeval_ms(tw->tvp, &timeout_ms);

    if (!ret)
        ret = mattx_select_core(tw, timeout_ms);
    regs->ax = mattx_ticket_errno_nohand(ret, timeout_ms);     // 0037c: select() without a timeout restarts
    kfree(tw);
}

static int ret_handler_select(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct select_kretprobe_data *data = (struct select_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(my_pid) || !config_migrate_network_io || !data->is_wormhole) return 0;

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
            struct mattx_select_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_select_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->n = data->n;
                tw->inp = data->inp;
                tw->outp = data->outp;
                tw->exp = data->exp;
                tw->tvp = data->tvp;
                memcpy(&tw->in_fds, &data->in_fds, sizeof(fd_set));
                memcpy(&tw->out_fds, &data->out_fds, sizeof(fd_set));
                memcpy(&tw->ex_fds, &data->ex_fds, sizeof(fd_set));

                mattx_dbg("[HOOK] Intercepted select(). Thread %d waits on its own ticket...\n", my_pid);
                // The sabotaged call returns -EINVAL; the task_work overwrites it with the real result.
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
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_select = true;
            rpc->select_nfds = data->n;
            rpc->select_readfds_ptr = data->inp;
            rpc->select_writefds_ptr = data->outp;
            rpc->select_exceptfds_ptr = data->exp;
            
            size_t copy_size = (data->n + 7) / 8;
            if (copy_size > sizeof(fd_set)) copy_size = sizeof(fd_set);

            memset(&rpc->in_fds, 0, sizeof(fd_set));
            memset(&rpc->out_fds, 0, sizeof(fd_set));
            memset(&rpc->ex_fds, 0, sizeof(fd_set));
            
            // COPY FROM USER IN THE CORRECT CONTEXT!
            if (data->inp && copy_from_user(&rpc->in_fds, data->inp, copy_size)) {
                mattx_dbg("[HOOK] Warning: Failed to copy readfds from user!\n");
            }
            if (data->outp && copy_from_user(&rpc->out_fds, data->outp, copy_size)) {
                mattx_dbg("[HOOK] Warning: Failed to copy writefds from user!\n");
            }
            if (data->exp && copy_from_user(&rpc->ex_fds, data->exp, copy_size)) {
                mattx_dbg("[HOOK] Warning: Failed to copy exceptfds from user!\n");
            }

            if (data->tvp) {
                struct __kernel_old_timeval tv;
                if (copy_from_user(&tv, data->tvp, sizeof(tv)) == 0) {
                    rpc->timeout_ms = (tv.tv_sec * 1000) + (tv.tv_usec / 1000);
                } else {
                    rpc->timeout_ms = -1;
                }
            } else {
                rpc->timeout_ms = -1;
            }

            mattx_dbg("[HOOK] Intercepted select(). Freezing Surrogate %d (fallback)...\n", my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }

    return 0;
}

// --- PSELECT6 HOOK ---
struct pselect6_kretprobe_data {
    int n;
    void __user *inp;
    void __user *outp;
    void __user *exp;
    void __user *tsp;
    void __user *sig;
    bool is_wormhole;   // one of the fds asked for lives on the home node
    fd_set in_fds;      // the user's sets, copied once in the entry handler
    fd_set out_fds;
    fd_set ex_fds;
};

static struct kretprobe pselect6_kprobe;

static int entry_handler_pselect6(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct pselect6_kretprobe_data *data = (struct pselect6_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!is_guest_process(my_pid)) return 0; 
    if (!config_migrate_network_io) return 0;

    data->n = (int)sys_regs->di;
    data->inp = (void __user *)sys_regs->si;
    data->outp = (void __user *)sys_regs->dx;
    data->exp = (void __user *)sys_regs->r10;
    data->tsp = (void __user *)sys_regs->r8;
    data->sig = (void __user *)sys_regs->r9;

    // Only a pselect6() that has an fd on the home node is sent there: all others stay with the kernel
    data->is_wormhole = mattx_select_scan(data->n, data->inp, data->outp, data->exp,
                                          &data->in_fds, &data->out_fds, &data->ex_fds);
    if (data->is_wormhole)
        sys_regs->di = -1; // Sabotage inner FD count!
    return 0;
}

static void mattx_pselect6_tw_fn(struct callback_head *cb) {
    struct mattx_select_tw *tw = container_of(cb, struct mattx_select_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    int timeout_ms;
    long ret = mattx_select_timespec_ms(tw->tvp, &timeout_ms);

    if (!ret)
        ret = mattx_select_core(tw, timeout_ms);
    regs->ax = mattx_ticket_errno_nohand(ret, timeout_ms);     // 0037c: pselect6() without a timeout restarts
    kfree(tw);
}

static int ret_handler_pselect6(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct pselect6_kretprobe_data *data = (struct pselect6_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(my_pid) || !config_migrate_network_io || !data->is_wormhole) return 0;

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
            struct mattx_select_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_pselect6_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->n = data->n;
                tw->inp = data->inp;
                tw->outp = data->outp;
                tw->exp = data->exp;
                tw->tvp = data->tsp;
                memcpy(&tw->in_fds, &data->in_fds, sizeof(fd_set));
                memcpy(&tw->out_fds, &data->out_fds, sizeof(fd_set));
                memcpy(&tw->ex_fds, &data->ex_fds, sizeof(fd_set));

                mattx_dbg("[HOOK] Intercepted pselect6(). Thread %d waits on its own ticket...\n", my_pid);
                // The sabotaged call returns -EINVAL; the task_work overwrites it with the real result.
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
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            
            rpc->is_pselect6 = true;
            rpc->select_nfds = data->n;
            rpc->select_readfds_ptr = data->inp;
            rpc->select_writefds_ptr = data->outp;
            rpc->select_exceptfds_ptr = data->exp;

            size_t copy_size = (data->n + 7) / 8;
            if (copy_size > sizeof(fd_set)) copy_size = sizeof(fd_set);

            memset(&rpc->in_fds, 0, sizeof(fd_set));
            memset(&rpc->out_fds, 0, sizeof(fd_set));
            memset(&rpc->ex_fds, 0, sizeof(fd_set));
            
            // COPY FROM USER IN THE CORRECT CONTEXT!
            if (data->inp && copy_from_user(&rpc->in_fds, data->inp, copy_size)) {
                mattx_dbg("[HOOK] Warning: Failed to copy readfds from user!\n");
            }
            if (data->outp && copy_from_user(&rpc->out_fds, data->outp, copy_size)) {
                mattx_dbg("[HOOK] Warning: Failed to copy writefds from user!\n");
            }
            if (data->exp && copy_from_user(&rpc->ex_fds, data->exp, copy_size)) {
                mattx_dbg("[HOOK] Warning: Failed to copy exceptfds from user!\n");
            }

            if (data->tsp) {
                struct __kernel_timespec ts;
                if (copy_from_user(&ts, data->tsp, sizeof(ts)) == 0) {
                    rpc->timeout_ms = (ts.tv_sec * 1000) + (ts.tv_nsec / 1000000);
                } else {
                    rpc->timeout_ms = -1;
                }
            } else {
                rpc->timeout_ms = -1;
            }

            mattx_dbg("[HOOK] Intercepted pselect6(). Freezing Surrogate %d (fallback)...\n", my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}

// --- IPC WORMHOLE: Read Handlers ---
static int entry_handler_read(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct rw_kretprobe_data *data = (struct rw_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!is_guest_process(my_pid)) return 0;

    data->fd = (int)sys_regs->di;
    data->buf = (void __user *)sys_regs->si;
    data->count = (size_t)sys_regs->dx;
    data->is_wormhole = false;

    if (data->fd >= 0) {
        struct file *f = fget(data->fd);
        if (f) {
            if (f->f_op != &mattx_fops) {
                struct inode *inode = file_inode(f);
                if (S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) {
                    data->is_wormhole = true;
                }
            }
            fput(f);
        } else {
            data->is_wormhole = true;
        }
    }

    if (data->is_wormhole) {
        sys_regs->di = -1; // Sabotage the inner FD, NOT the wrapper pointer!
    }
    return 0;
}

/*
 * IPC WORMHOLE read(): the thread that called read() waits for the reply on its own ticket, in a
 * task_work that runs when the (sabotaged) syscall returns to user mode. Only this thread sleeps;
 * the other threads of the process keep running (no SIGSTOP of the whole group) and the reply is
 * matched by req_id, not through a slot shared by the whole process.
 */
struct mattx_read_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int fd;
    void __user *buf;
    size_t count;
};

static void mattx_read_tw_fn(struct callback_head *cb) {
    struct mattx_read_tw *tw = container_of(cb, struct mattx_read_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    size_t count = min_t(size_t, tw->count, MATTX_SYS_READ_MAX);   // 0034: the home node still answers 4096 at most for pipes / sockets
    struct mattx_sys_read_req req;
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

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, count);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.fd = tw->fd;
    req.count = count;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: read(fd=%d, %zu) as req %u, sleeping on its own ticket...\n", current->pid, tw->fd, count, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_READ_REQ, &req, sizeof(req)) < 0) {
        // Never sleep for a reply to a request that was never sent
        mattx_dbg("[RPC] Thread %d: READ_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    // Interrupted (signal, freeze of a migration or recall)? The wait cancels the request and still
    // hands back the bytes if the home node had already read them; otherwise we return -EINTR.
    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = mattx_ticket_errno(t->retval);    // 0036a: a cancelled read restarts, the application never sees EINTR
        if (ret > 0) {
            if (!t->data || (size_t)ret > t->data_len)
                ret = -EIO;
            else if (copy_to_user(tw->buf, t->data, ret))
                ret = -EFAULT;
        }
    } else {
        ret = mattx_ticket_errno(-EINTR);
    }
    mattx_dbg("[RPC] Illusion Complete! read() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

done:
    mattx_ticket_del(t);
out:
    regs->ax = ret;
    kfree(tw);
}

static int ret_handler_read(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct rw_kretprobe_data *data = (struct rw_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(my_pid) || !data->is_wormhole) return 0;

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
            struct mattx_read_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_read_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->fd = data->fd;
                tw->buf = data->buf;
                tw->count = data->count;

                mattx_dbg("[HOOK] Intercepted read(fd=%d). Thread %d waits on its own ticket...\n", data->fd, my_pid);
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
            rpc->local_pid = my_pid;
            rpc->orig_pid = orig_pid;
            rpc->home_node = home_node;
            rpc->is_read = true;
            rpc->remote_fd = data->fd;
            rpc->buff = data->buf;
            rpc->len = data->count;

            mattx_dbg("[HOOK] Intercepted read(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}

// --- IPC WORMHOLE: Write Handlers ---
static int entry_handler_write(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct rw_kretprobe_data *data = (struct rw_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs); // Unwrap!

    if (!is_guest_process(my_pid)) return 0;

    data->fd = (int)sys_regs->di;
    data->buf = (void __user *)sys_regs->si;
    data->count = (size_t)sys_regs->dx;
    data->is_wormhole = false;

    if (data->fd >= 0) {
        struct file *f = fget(data->fd);
        if (f) {
            if (f->f_op != &mattx_fops) {
                struct inode *inode = file_inode(f);
                if (S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) {
                    data->is_wormhole = true;
                }
            }
            fput(f);
        } else {
            data->is_wormhole = true; 
        }
    }

    if (data->is_wormhole) {
        sys_regs->di = -1; // Sabotage the inner FD!
    }
    return 0;
}

/*
 * IPC WORMHOLE write(): the thread that called write() waits for the real result on its own ticket, in a
 * task_work that runs when the (sabotaged) syscall returns to user mode (issue #67, P2). It used to be
 * fire-and-forget: the Surrogate was told "written" at once, nothing reached the application (EPIPE, EAGAIN,
 * backpressure) and the home node queued every write in one global FIFO. Same pattern as read(): only this
 * thread sleeps, the other threads of the process keep running, the reply is matched by req_id.
 * mattx_wormhole_write() (mattx_fileio.c) also serves mattx_fake_write(), the fop of the Ghost files.
 */
struct mattx_write_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int fd;
    const char __user *buf;     // read by the task_work: it runs in the thread's own process context
    size_t count;
};

static void mattx_write_tw_fn(struct callback_head *cb) {
    struct mattx_write_tw *tw = container_of(cb, struct mattx_write_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    long ret = -EINTR;

    if (fatal_signal_pending(current) || tw->home_node < 0 || tw->home_node >= MAX_NODES)
        goto out;

    mattx_dbg("[RPC] Thread %d: write(fd=%d, %zu bytes) goes to Node %d...\n", current->pid, tw->fd, tw->count, tw->home_node);
    ret = mattx_wormhole_write(tw->orig_pid, tw->home_node, tw->fd, tw->buf, tw->count, false, 0);   // write(2): the Deputy's file position
    mattx_dbg("[RPC] Illusion Complete! write() on Ghost FD returned %ld (thread %d)\n", ret, current->pid);

out:
    regs->ax = ret;
    kfree(tw);
}

static int ret_handler_write(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct rw_kretprobe_data *data = (struct rw_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!is_guest_process(my_pid) || !data->is_wormhole) return 0;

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
            struct mattx_write_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_write_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->fd = data->fd;
                tw->buf = (const char __user *)data->buf;
                tw->count = data->count;

                mattx_dbg("[HOOK] Intercepted write(fd=%d). Thread %d waits on its own ticket...\n", data->fd, my_pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
            return 0;
        }

        // Fallback if the task_work resolver is missing: the old way (freeze the whole group, fire and
        // forget through SYSCALL_FWD, the rpc worker answers from the per-guest slot).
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
            rpc->is_write = true;
            rpc->remote_fd = data->fd;
            rpc->buff = data->buf;
            rpc->len = data->count;

            mattx_dbg("[HOOK] Intercepted write(fd=%d). Freezing Surrogate %d (fallback)...\n", data->fd, my_pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- FILE I/O KPROBES: LSEEK, FSYNC, STATX ---
struct fileio_kretprobe_data { 
    int fd; 
    bool is_wormhole; 
    loff_t offset; 
    int whence; 
    loff_t start; 
    loff_t end; 
    int datasync; 
    u32 mask; 
    int flags; 
    void __user *buf; 
};

static struct kretprobe lseek_kprobe;
static struct kretprobe fsync_kprobe;
static struct kretprobe statx_kprobe;

static int entry_handler_fileio(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fileio_kretprobe_data *data = (struct fileio_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_wormhole = false;

    if (is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (data->fd >= 0) {
            struct file *f = fget(data->fd);
            if (f) {
                // fsync on a Ghost file needs no sabotage: ->fsync IS mattx_fake_fsync (ticket, process context)
                if (f->f_op == &mattx_fops && !config_mattxfs_enabled && get_kretprobe(ri) != &fsync_kprobe) data->is_wormhole = true;
                else if (f->f_op != &mattx_fops) {
                    struct inode *inode = file_inode(f);
                    if (S_ISFIFO(inode->i_mode) || S_ISSOCK(inode->i_mode)) data->is_wormhole = true;
                }
                fput(f);
            } else { data->is_wormhole = true; }
        }

        if (data->is_wormhole) {
            if (get_kretprobe(ri) == &lseek_kprobe) { data->offset = (loff_t)sys_regs->si; data->whence = (int)sys_regs->dx; }
            else if (get_kretprobe(ri) == &fsync_kprobe) { data->datasync = 0; /* fsync(fd) has ONE argument: rsi was garbage */ }
            else if (get_kretprobe(ri) == &statx_kprobe) { data->flags = (int)sys_regs->dx; data->mask = (u32)sys_regs->r10; data->buf = (void __user *)sys_regs->r8; }
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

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

static int ret_handler_fileio(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fileio_kretprobe_data *data = (struct fileio_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;
    // fsync waits on its own ticket (task_work): it must not touch the per-guest slot of the legacy calls
    bool ticketed = get_kretprobe(ri) == &fsync_kprobe && real_task_work_add;

    if (!data->is_wormhole) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0; // THE ATOMIC SHIELD!

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            if (!ticketed) guest_registry[i].rpc_done = false;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1 && ticketed) {
        struct mattx_fsync_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (tw) {
            init_task_work(&tw->cb, mattx_fsync_tw_fn);
            tw->orig_pid = orig_pid;
            tw->home_node = home_node;
            tw->fd = data->fd;
            tw->datasync = data->datasync;

            mattx_dbg("[HOOK] Intercepted fsync(fd=%d). Thread %d waits on its own ticket...\n", data->fd, current->pid);
            // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
            regs->ax = -EINTR;

            if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                kfree(tw);
        }
        return 0;
    }

    // Fallback (lseek, statx, or no task_work resolver): the old way, freeze the whole group and let the
    // rpc worker poll the per-guest slot. The home node answers fsync with req_id 0 then.
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node; rpc->remote_fd = data->fd;
            
            if (get_kretprobe(ri) == &lseek_kprobe) { rpc->is_lseek = true; rpc->offset = data->offset; rpc->whence = data->whence; }
            else if (get_kretprobe(ri) == &fsync_kprobe) { rpc->is_fsync = true; rpc->datasync = data->datasync; }
            else if (get_kretprobe(ri) == &statx_kprobe) { rpc->is_statx = true; rpc->mask = data->mask; rpc->flags = data->flags; rpc->statx_buffer = data->buf; }

            regs->ax = -EINTR;
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}




// --- THE EPOLL TRANSLATOR: Create Interceptor (Sterile Lab) ---
struct epoll_create_kretprobe_data {
    int flags;
    bool is_guest;
    unsigned long orig_di;      // the sabotaged user argument (flags or size), restored before a restart
};

static struct kretprobe epoll_create_kprobe;
static struct kretprobe epoll_create1_kprobe;

static int entry_handler_epoll_create(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_create_kretprobe_data *data = (struct epoll_create_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    
    // 0078: with truthful ghost poll the Surrogate's own epoll can watch proxy FDs, so it is created natively
    data->is_guest = is_guest_process(current->tgid) && !mattx_gpoll_enabled();

    if (data->is_guest) {
        // For epoll_create1, flags are in DI. For epoll_create, size is in DI.
        // We just grab DI so we can pass it to the Home Node.
        data->orig_di = sys_regs->di;
        data->flags = (int)sys_regs->di;
        if (get_kretprobe(ri) == &epoll_create_kprobe) {
            // epoll_create(size): the argument is a size, not flags. A bad size keeps its native EINVAL.
            if (data->flags <= 0) {
                data->is_guest = false;
                return 0;
            }
            data->flags = 0;
        }
        sys_regs->di = -1; // Sabotage! Force the local syscall to fail.
    }
    return 0;
}

/*
 * epoll_create(1) whose instance lives on the home node: the calling thread waits on a ticket of its own in a
 * task_work and installs the proxy FD in its own table. Same pattern as socket().
 */
struct mattx_epoll_create_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    int flags;
};

static void mattx_epoll_create_tw_close_remote(struct mattx_epoll_create_tw *tw, int remote_fd)
{
    struct mattx_sys_close_req close_req = { .orig_pid = tw->orig_pid, .remote_fd = remote_fd };
    struct mattx_link *link = READ_ONCE(cluster_map[tw->home_node]);

    if (link)
        mattx_comm_send(link, MATTX_MSG_SYS_CLOSE_REQ, &close_req, sizeof(close_req));
}

static void mattx_epoll_create_tw_fn(struct callback_head *cb) {
    struct mattx_epoll_create_tw *tw = container_of(cb, struct mattx_epoll_create_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_sys_epoll_create_req req;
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

    t = mattx_ticket_add(tw->orig_pid, tw->home_node, 0);
    if (!t) {
        ret = -ENOMEM;
        goto out;
    }

    memset(&req, 0, sizeof(req));
    req.orig_pid = tw->orig_pid;
    req.flags = tw->flags;
    req.req_id = t->req_id;

    mattx_dbg("[RPC] Thread %d: epoll_create1(0x%x) as req %u, sleeping on its own ticket...\n", current->pid, tw->flags, t->req_id);

    if (mattx_comm_send(link, MATTX_MSG_SYS_EPOLL_CREATE_REQ, &req, sizeof(req)) < 0) {
        mattx_dbg("[RPC] Thread %d: EPOLL_CREATE_REQ send failed\n", current->pid);
        ret = -EIO;
        goto done;
    }

    if (mattx_ticket_wait(t, MAX_SCHEDULE_TIMEOUT) == 0) {
        ret = t->retval;
        if (ret >= 0) {
            int remote_fd = ret;
            struct mattx_fake_fd_info *fd_info = kmalloc(sizeof(*fd_info), GFP_KERNEL);
            struct file *fake_file;
            int local_fd;

            if (!fd_info) {
                mattx_epoll_create_tw_close_remote(tw, remote_fd);
                ret = -ENOMEM;
                goto done;
            }
            fd_info->home_node = tw->home_node;
            fd_info->orig_pid = tw->orig_pid;
            fd_info->remote_fd = remote_fd;

            fake_file = anon_inode_getfile("mattx_epoll_proxy", &mattx_fops, fd_info, O_RDWR);
            if (IS_ERR(fake_file)) {
                ret = PTR_ERR(fake_file);
                kfree(fd_info);
                mattx_epoll_create_tw_close_remote(tw, remote_fd);
                goto done;
            }

            local_fd = get_unused_fd_flags((tw->flags & EPOLL_CLOEXEC) ? O_CLOEXEC : 0);
            if (local_fd < 0) {
                fput(fake_file);        // its release closes the remote FD at the home node
                ret = local_fd;
                goto done;
            }
            fd_install(local_fd, fake_file);
            ret = local_fd;
            mattx_dbg("[RPC] Illusion Complete! Mapped Remote FD %d to Local FD %d (epoll_create, thread %d)\n", remote_fd, local_fd, current->pid);
        }
    }

done:
    mattx_ticket_del(t);
out:
    regs->ax = mattx_ticket_errno(ret);
    kfree(tw);
}

static int ret_handler_epoll_create(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_create_kretprobe_data *data = (struct epoll_create_kretprobe_data *)ri->data;
    int home_node = -1;
    u32 orig_pid = 0;
    int i;

    if (!data->is_guest) return 0;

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
            struct mattx_epoll_create_tw *tw;

            // Put the sabotaged argument back first: a restarted call must run with the application's value
            task_pt_regs(current)->di = data->orig_di;

            tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_epoll_create_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->flags = data->flags;

                mattx_dbg("[HOOK] Intercepted epoll_create() for %s. Thread %d waits on its own ticket...\n", current->comm, current->pid);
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
            
            rpc->is_epoll_create = true;
            rpc->epoll_flags = data->flags;

            mattx_dbg("[HOOK] Intercepted epoll_create() for %s. Freezing Surrogate %d...\n", current->comm, current->pid);
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}


static struct kretprobe epoll_ctl_kprobe;
static struct kretprobe epoll_wait_kprobe;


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
            // can have another number here than at home. Other FDs keep their number, as before.
            {
                int remote_fd;

                if (is_wormhole_fd(data->fd, &remote_fd))
                    data->fd = remote_fd;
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
};

static void mattx_epoll_wait_tw_fn(struct callback_head *cb) {
    struct mattx_epoll_wait_tw *tw = container_of(cb, struct mattx_epoll_wait_tw, cb);
    struct pt_regs *regs = task_pt_regs(current);
    struct mattx_epoll_pending *p;
    long rc = 0;
    int ret = -EINTR;

    // Same guard as the other Surrogate task_works (connect, read, poll, ...): a thread that is on its way out
    // must not start a proxied wait. The call returns EINTR, nothing is sent and nothing is left pending.
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) {
        mattx_dbg("[GUARD] Surrogate TID %d is exiting: the epoll_wait of PID %u is not sent\n", current->pid, tw->orig_pid);
        goto out;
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
    regs->ax = mattx_ticket_errno_nohand(ret, tw->timeout);    // 0037d: epoll_wait() without a timeout restarts
    kfree(tw);
}

static int ret_handler_epoll_wait(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct epoll_wait_kretprobe_data *data = (struct epoll_wait_kretprobe_data *)ri->data;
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


// --- THE NETWORK HIJACKERS: Sockopts & Names ---
static struct kretprobe getsockname_kprobe;
static struct kretprobe getpeername_kprobe;
static struct kretprobe setsockopt_kprobe;
static struct kretprobe getsockopt_kprobe;

struct sockname_kretprobe_data { int fd; void __user *addr; void __user *len; bool is_ghost; int remote_fd; };
struct sockopt_kretprobe_data { int fd; int level; int optname; void __user *optval; void __user *optlen; bool is_ghost; int remote_fd; };

static int entry_handler_sockname(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct sockname_kretprobe_data *data = (struct sockname_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;
    if (is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (is_wormhole_fd(data->fd, &data->remote_fd)) {
            data->is_ghost = true;
            data->addr = (void __user *)sys_regs->si;
            data->len = (void __user *)sys_regs->dx;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

static int ret_handler_sockname(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct sockname_kretprobe_data *data = (struct sockname_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;
    if (!data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;

            // --- Use strstr to safely identify the syscall! ---
            if (strstr(get_kretprobe(ri)->kp.symbol_name, "getsockname")) rpc->is_getsockname = true; 
            else rpc->is_getpeername = true;            

            rpc->remote_fd = data->remote_fd;
            rpc->buff = data->addr;
            rpc->size = (size_t)data->len; // Reuse size for the length pointer

            regs->ax = -EINTR;
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}

static int entry_handler_sockopt(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct sockopt_kretprobe_data *data = (struct sockopt_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    data->is_ghost = false;
    if (is_guest_process(current->tgid)) {
        data->fd = (int)sys_regs->di;
        if (is_wormhole_fd(data->fd, &data->remote_fd)) {
            data->is_ghost = true;
            data->level = (int)sys_regs->si;
            data->optname = (int)sys_regs->dx;
            data->optval = (void __user *)sys_regs->r10;
            data->optlen = (void __user *)sys_regs->r8;
            sys_regs->di = -1; // Sabotage!
        }
    }
    return 0;
}

static int ret_handler_sockopt(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct sockopt_kretprobe_data *data = (struct sockopt_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;
    if (!data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;

            // --- Use strstr to safely identify the syscall! ---
            if (strstr(get_kretprobe(ri)->kp.symbol_name, "setsockopt")) rpc->is_setsockopt = true;
            else rpc->is_getsockopt = true;            
            
            rpc->remote_fd = data->remote_fd;
            rpc->sock_level = data->level;
            rpc->sock_optname = data->optname;
            rpc->buff = data->optval;
            
            // For setsockopt, optlen is an integer. For getsockopt, it's a pointer!
            if (rpc->is_setsockopt) rpc->sock_optlen = (int)(size_t)data->optlen;
            else rpc->size = (size_t)data->optlen; // Reuse size for the pointer

            regs->ax = -EINTR;
            send_sig(SIGSTOP, current, 0);
            schedule_work(&rpc->work);
        }
    }
    return 0;
}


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

static int pre_handler_send_signal(struct kprobe *p, struct pt_regs *regs) {
    struct kernel_siginfo *info = (struct kernel_siginfo *)regs->si;
    struct task_struct *t = (struct task_struct *)regs->dx;
    int i;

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
struct uname_kretprobe_data { void __user *buf; };
static struct kretprobe uname_kprobe;
static int entry_handler_uname(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        ((struct uname_kretprobe_data *)ri->data)->buf = (void __user *)SYSCALL_REGS(regs)->di;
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
 * nothing for the recall drain to wait for. The legacy path stays for real_task_work_add == NULL.
 */
struct mattx_uname_tw {
    struct callback_head cb;
    u32 orig_pid;
    int home_node;
    void __user *buf;           // the application's struct new_utsname: written by the task_work (the thread's own context)
};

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
    kfree(tw);
}

// --- UNAME RET HANDLER ---
static int ret_handler_uname(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct uname_kretprobe_data *data = (struct uname_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0; int i;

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

    if (home_node != -1 && real_task_work_add) {
        struct mattx_uname_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

        // The entry handler zeroed the buffer pointer in the user registers (the sabotage). A restart of the call
        // (-ERESTARTSYS after a recall) runs the syscall instruction again with the registers as they are now:
        // put the application's argument back.
        task_pt_regs(current)->di = (unsigned long)data->buf;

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

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_uname = true; rpc->buff = data->buf;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



struct prlimit_kretprobe_data { pid_t pid; int resource; void __user *new_rlim; void __user *old_rlim; };
static struct kretprobe prlimit64_kprobe;
static int entry_handler_prlimit64(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct prlimit_kretprobe_data *data = (struct prlimit_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->pid = (pid_t)sys_regs->di; data->resource = (int)sys_regs->si;
        data->new_rlim = (void __user *)sys_regs->dx; data->old_rlim = (void __user *)sys_regs->r10;
        sys_regs->di = -1; // Sabotage!
    }
    return 0;
}


// --- PRLIMIT64 RET HANDLER ---
static int ret_handler_prlimit64(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct prlimit_kretprobe_data *data = (struct prlimit_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0; int i;

    // By TGID, like the entry hook and the registry lookup below: a call from a non-leader thread of the Surrogate is sabotaged
    // on entry, and with a TID gate here it was never proxied (the application kept the sabotaged error for ever).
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
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_prlimit64 = true; rpc->prlimit_pid = data->pid; rpc->prlimit_resource = data->resource;
            rpc->prlimit_has_new = (data->new_rlim != NULL); rpc->prlimit_has_old = (data->old_rlim != NULL);
            rpc->prlimit_new_rlim_ptr = data->new_rlim; rpc->prlimit_old_rlim_ptr = data->old_rlim;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}


struct prctl_kretprobe_data { int option; unsigned long arg2, arg3, arg4, arg5; };
static struct kretprobe prctl_kprobe;
static int entry_handler_prctl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct prctl_kretprobe_data *data = (struct prctl_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->option = (int)sys_regs->di; data->arg2 = sys_regs->si; data->arg3 = sys_regs->dx;
        data->arg4 = sys_regs->r10; data->arg5 = sys_regs->r8;
        sys_regs->di = -1; // Sabotage!
    }
    return 0;
}


// --- PRCTL RET HANDLER ---
static int ret_handler_prctl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    pid_t my_pid = current->pid;
    struct prctl_kretprobe_data *data = (struct prctl_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0; int i;

    // By TGID, like the entry hook and the registry lookup below: a call from a non-leader thread of the Surrogate is sabotaged
    // on entry, and with a TID gate here it was never proxied (the application kept the sabotaged error for ever).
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
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = my_pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_prctl = true; rpc->prctl_option = data->option; rpc->prctl_arg2 = data->arg2;
            rpc->prctl_arg3 = data->arg3; rpc->prctl_arg4 = data->arg4; rpc->prctl_arg5 = data->arg5;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



// --- BATCH 2.1: FCNTL & IOCTL ---
struct fcntl_kretprobe_data { int fd; int cmd; unsigned long arg; bool is_ghost; int remote_fd; };
static struct kretprobe fcntl_kprobe;
static struct kretprobe ioctl_kprobe;

static int entry_handler_fcntl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct fcntl_kretprobe_data *data = (struct fcntl_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->fd = (int)sys_regs->di; data->cmd = (int)sys_regs->si; data->arg = sys_regs->dx;
        data->is_ghost = is_wormhole_fd(data->fd, &data->remote_fd);
        if (data->is_ghost) sys_regs->di = -1; // Sabotage!
    }
    return 0;
}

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

static int ret_handler_fcntl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fcntl_kretprobe_data *data = (struct fcntl_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid) || !data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    int home_node = -1; u32 orig_pid = 0;

    // The blocking locks have their own path; everything else (and a node without the resolved
    // put_files_struct or task_work) keeps the Deputy hijack below
    if (real_task_work_add && real_put_files_struct &&
        (data->cmd == F_SETLKW || data->cmd == F_OFD_SETLKW) &&
        !strstr(get_kretprobe(ri)->kp.symbol_name, "ioctl")) {
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == current->tgid) {
                home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
                break;                          // the per-guest slot is not touched: this lock has its own ticket
            }
        }
        spin_unlock(&guest_lock);

        if (home_node != -1) {
            struct mattx_setlkw_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
            if (tw) {
                init_task_work(&tw->cb, mattx_setlkw_tw_fn);
                tw->orig_pid = orig_pid;
                tw->home_node = home_node;
                tw->remote_fd = data->remote_fd;
                tw->cmd = data->cmd;
                tw->uflock = (const struct flock __user *)data->arg;

                mattx_dbg("[HOOK] Intercepted fcntl(F_SETLKW). Thread %d waits on its own ticket...\n", current->pid);
                // The sabotaged call returns -EBADF; the task_work overwrites it with the real result.
                regs->ax = -EINTR;

                if (real_task_work_add(current, &tw->cb, TWA_RESUME))
                    kfree(tw);
            }
        }
        return 0;
    }
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            // the ticket path of F_DUPFD must not touch the slot another thread may be waiting on
            if (!(real_task_work_add && !strstr(get_kretprobe(ri)->kp.symbol_name, "ioctl") &&
                  (data->cmd == F_DUPFD || data->cmd == F_DUPFD_CLOEXEC)))
                guest_registry[i].rpc_done = false;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        // F_DUPFD / F_DUPFD_CLOEXEC is a dup(): the ticket path of dup(), unless the task_work resolver is missing
        if (real_task_work_add && !strstr(get_kretprobe(ri)->kp.symbol_name, "ioctl") &&
            (data->cmd == F_DUPFD || data->cmd == F_DUPFD_CLOEXEC)) {
            task_pt_regs(current)->di = data->fd;   // put the sabotaged argument back first
            if ((int)data->arg < 0)
                regs->ax = -EINVAL;                 // like the kernel: a negative minimum
            else
                mattx_dup_queue(regs, orig_pid, home_node, data->fd, data->remote_fd, -1, (unsigned int)data->arg,
                                data->cmd == F_DUPFD_CLOEXEC);
            return 0;
        }

        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node; rpc->remote_fd = data->remote_fd;
            
            bool is_ioctl = strstr(get_kretprobe(ri)->kp.symbol_name, "ioctl") != NULL;

            // 0055b: F_DUPFD / F_DUPFD_CLOEXEC on a ghost fd is a dup(): the Deputy gets a second slot for the same
            // file AND the Surrogate gets a proxy in a local slot >= arg. Forwarding it as a plain fcntl handed the
            // Deputy's new fd NUMBER to the application (no proxy behind it, a collision with a live local fd).
            if (!is_ioctl && (data->cmd == F_DUPFD || data->cmd == F_DUPFD_CLOEXEC)) {
                struct file *f;

                if ((int)data->arg < 0) {
                    kfree(rpc);
                    regs->ax = -EINVAL;     // like the kernel: a negative minimum
                    return 0;
                }
                rpc->is_dup = true;
                rpc->new_local_fd = -1;
                rpc->dup_minfd = (int)data->arg;
                rpc->mode = 0666;
                f = fget(data->fd);
                rpc->flags = (f ? f->f_flags : O_RDWR) & ~O_CLOEXEC;
                if (f) fput(f);
                if (data->cmd == F_DUPFD_CLOEXEC) rpc->flags |= O_CLOEXEC;

                mattx_dbg("[HOOK] Intercepted fcntl(%s, fd=%d, min=%d). Freezing Surrogate %d and escaping to Workqueue...\n",
                          data->cmd == F_DUPFD_CLOEXEC ? "F_DUPFD_CLOEXEC" : "F_DUPFD", data->fd, rpc->dup_minfd, current->pid);
                send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
                return 0;
            }

            if (is_ioctl) { rpc->is_ioctl = true; rpc->ioctl_cmd = data->cmd; } 
            else { rpc->is_fcntl = true; rpc->fcntl_cmd = data->cmd; }
            
            rpc->ioctl_arg = data->arg;
            rpc->ioctl_has_ptr = (data->arg > 4096); // Heuristic: If arg > 4096, it's a pointer!
            
            if (rpc->ioctl_has_ptr) {
                struct task_struct *s = NULL; rcu_read_lock(); s = pid_task(find_vpid(current->pid), PIDTYPE_PID); if (s) get_task_struct(s); rcu_read_unlock();
                if (s) { access_process_vm(s, data->arg, rpc->ioctl_data, 256, FOLL_FORCE); put_task_struct(s); }
            }
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}

// --- BATCH 2.1: PREAD64 ---
// 0034: there is no pread64 kretprobe any more. An inherited or proxied fd is a mattx_vfs_proxy with FMODE_PREAD: pread64()
// reaches mattx_fake_read() in the thread that called it (positional READ_REQ on its own ticket, no group stop, no
// task_work). A MattXFS file is read by the VFS. The old hook froze the whole process (SIGSTOP + msleep(100) poll) for every
// 4096 bytes (#74, #79).

// --- BATCH 2.2: DEDICATED METADATA FETCHERS ---
static struct kretprobe statfs_kprobe, fstatfs_kprobe, newfstatat_kprobe, faccessat2_kprobe, readlink_kprobe, readlinkat_kprobe;


struct statfs_kretprobe_data { const char __user *path; void __user *buf; bool is_hpc_fastpath; };

static int entry_handler_statfs(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct statfs_kretprobe_data *data = (struct statfs_kretprobe_data *)ri->data;
        if (config_mattxfs_enabled) {   // MattXFS mode: the native syscall runs against the VFS (lookup/getattr/get_link), no second RPC through the old path
            data->is_hpc_fastpath = true;   // bypass: nothing to do in the ret handler
            return 0;
        }
        data->path = (const char __user *)SYSCALL_REGS(regs)->di; 
        data->buf = (void __user *)SYSCALL_REGS(regs)->si;
        
        data->is_hpc_fastpath = false;
        if (config_hpc_local_libs && data->path) {
            char tmp_path[256] = {0};
            if (strncpy_from_user(tmp_path, data->path, sizeof(tmp_path) - 1) > 0) {
                if (is_hpc_local_lib(tmp_path)) data->is_hpc_fastpath = true;
            }
        }
        if (!data->is_hpc_fastpath) SYSCALL_REGS(regs)->di = 0; // Sabotage
    }
    return 0;
}

static int ret_handler_statfs(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct statfs_kretprobe_data *data = (struct statfs_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid)) return 0;
    if (data->is_hpc_fastpath) return 0; // BYPASS
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;
    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_statfs = true; rpc->meta_buf_ptr = data->buf;
            if (data->path) {
                if (strncpy_from_user(rpc->meta_path, data->path, sizeof(rpc->meta_path) - 1) < 0) {
                    mattx_dbg("[HOOK] Warning: Failed to read path for statfs!\n");
                } else if (config_hpc_local_libs && is_hpc_local_lib(rpc->meta_path)) {
                    mattx_dbg("[HOOK] HPC Fast-Path: Executing statfs('%s') locally.\n", rpc->meta_path);
                    kfree(rpc);
                    return 0;
                }
            }
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}




struct fstatfs_kretprobe_data { int fd; void __user *buf; bool is_ghost; };
static int entry_handler_fstatfs(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct fstatfs_kretprobe_data *data = (struct fstatfs_kretprobe_data *)ri->data;
        int local_fd = (int)SYSCALL_REGS(regs)->di;
        data->fd = local_fd;
        data->is_ghost = false;

        if (local_fd >= 0) data->is_ghost = is_wormhole_fd(local_fd, &data->fd);

        if (data->is_ghost) {
            mattx_dbg("[HOOK] fstatfs: Intercepted Ghost FD %d (Remote: %d). Tunneling to VM1...\n", local_fd, data->fd);
            SYSCALL_REGS(regs)->di = -1; // Sabotage
        } else {
            mattx_dbg("[HOOK] fstatfs: Local FD %d detected. Executing locally on VM2.\n", local_fd);
        }
        data->buf = (void __user *)SYSCALL_REGS(regs)->si;
    }
    return 0;
}

static int ret_handler_fstatfs(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct fstatfs_kretprobe_data *data = (struct fstatfs_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid) || !data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;
    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_fstatfs = true; rpc->meta_dfd = data->fd; rpc->meta_buf_ptr = data->buf;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



struct newfstatat_kretprobe_data { int dfd; const char __user *path; void __user *buf; int flags; bool is_ghost; bool is_hpc_fastpath; };

static int entry_handler_newfstatat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct newfstatat_kretprobe_data *data = (struct newfstatat_kretprobe_data *)ri->data;
        if (config_mattxfs_enabled) {   // MattXFS mode: the native syscall runs against the VFS (lookup/getattr/get_link), no second RPC through the old path
            data->is_ghost = false; data->is_hpc_fastpath = false;
            return 0;
        }
        int local_dfd = (int)SYSCALL_REGS(regs)->di;
        data->dfd = local_dfd;
        data->is_ghost = false;
        data->is_hpc_fastpath = false;
        data->path = (const char __user *)SYSCALL_REGS(regs)->si;
        data->buf = (void __user *)SYSCALL_REGS(regs)->dx; 
        data->flags = (int)SYSCALL_REGS(regs)->r10;

        if (config_hpc_local_libs && data->path) {
            char tmp_path[256] = {0};
            if (strncpy_from_user(tmp_path, data->path, sizeof(tmp_path) - 1) > 0) {
                if (is_hpc_local_lib(tmp_path)) data->is_hpc_fastpath = true;
            }
        }

        if (!data->is_hpc_fastpath) {
            if (local_dfd == AT_FDCWD) data->is_ghost = true;
            else if (local_dfd >= 0) data->is_ghost = is_wormhole_fd(local_dfd, &data->dfd);

            if (data->is_ghost) {
                SYSCALL_REGS(regs)->di = -1; // Sabotage
            }
        }
    }
    return 0;
}

static int ret_handler_newfstatat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct newfstatat_kretprobe_data *data = (struct newfstatat_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid)) return 0;
    if (data->is_hpc_fastpath) return 0; // BYPASS
    if (!data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;
    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_newfstatat = true; rpc->meta_dfd = data->dfd; rpc->meta_flags = data->flags; rpc->meta_buf_ptr = data->buf;
            if (data->path) {
                if (strncpy_from_user(rpc->meta_path, data->path, sizeof(rpc->meta_path) - 1) < 0) {
                    mattx_dbg("[HOOK] Warning: Failed to read path for newfstatat!\n");
                } else if (config_hpc_local_libs && is_hpc_local_lib(rpc->meta_path)) {
                    mattx_dbg("[HOOK] HPC Fast-Path: Executing newfstatat('%s') locally.\n", rpc->meta_path);
                    kfree(rpc);
                    return 0;
                }
            }
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



struct faccessat2_kretprobe_data { int dfd; const char __user *path; int mode; int flags; bool is_ghost; bool is_hpc_fastpath; };

static int entry_handler_faccessat2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct faccessat2_kretprobe_data *data = (struct faccessat2_kretprobe_data *)ri->data;
        if (config_mattxfs_enabled) {   // MattXFS mode: the native syscall runs against the VFS (lookup/getattr/get_link), no second RPC through the old path
            data->is_ghost = false; data->is_hpc_fastpath = false;
            return 0;
        }
        int local_dfd = (int)SYSCALL_REGS(regs)->di;
        data->dfd = local_dfd;
        data->is_ghost = false;
        data->is_hpc_fastpath = false;
        data->path = (const char __user *)SYSCALL_REGS(regs)->si;
        data->mode = (int)SYSCALL_REGS(regs)->dx; 
        data->flags = (int)SYSCALL_REGS(regs)->r10;

        if (config_hpc_local_libs && data->path) {
            char tmp_path[256] = {0};
            if (strncpy_from_user(tmp_path, data->path, sizeof(tmp_path) - 1) > 0) {
                if (is_hpc_local_lib(tmp_path)) data->is_hpc_fastpath = true;
            }
        }

        if (!data->is_hpc_fastpath) {
            if (local_dfd == AT_FDCWD) data->is_ghost = true;
            else if (local_dfd >= 0) data->is_ghost = is_wormhole_fd(local_dfd, &data->dfd);

            if (data->is_ghost) {
                SYSCALL_REGS(regs)->di = -1; // Sabotage
            }
        }
    }
    return 0;
}

static int ret_handler_faccessat2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct faccessat2_kretprobe_data *data = (struct faccessat2_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid)) return 0;
    if (data->is_hpc_fastpath) return 0; // BYPASS
    if (!data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;
    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_faccessat2 = true; rpc->meta_dfd = data->dfd; rpc->meta_mode = data->mode; rpc->meta_flags = data->flags;
            if (data->path) {
                if (strncpy_from_user(rpc->meta_path, data->path, sizeof(rpc->meta_path) - 1) < 0) {
                    mattx_dbg("[HOOK] Warning: Failed to read path for faccessat2!\n");
                } else if (config_hpc_local_libs && is_hpc_local_lib(rpc->meta_path)) {
                    mattx_dbg("[HOOK] HPC Fast-Path: Executing faccessat2('%s') locally.\n", rpc->meta_path);
                    kfree(rpc);
                    return 0;
                }
            }
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



struct readlink_kretprobe_data { const char __user *path; void __user *buf; size_t bufsiz; bool is_hpc_fastpath; };

static int entry_handler_readlink(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct readlink_kretprobe_data *data = (struct readlink_kretprobe_data *)ri->data;
        if (config_mattxfs_enabled) {   // MattXFS mode: the native syscall runs against the VFS (lookup/getattr/get_link), no second RPC through the old path
            data->is_hpc_fastpath = true;   // bypass: nothing to do in the ret handler
            return 0;
        }
        data->path = (const char __user *)SYSCALL_REGS(regs)->di; 
        data->buf = (void __user *)SYSCALL_REGS(regs)->si;
        data->bufsiz = (size_t)SYSCALL_REGS(regs)->dx;
        data->is_hpc_fastpath = false;

        if (config_hpc_local_libs && data->path) {
            char tmp_path[256] = {0};
            if (strncpy_from_user(tmp_path, data->path, sizeof(tmp_path) - 1) > 0) {
                if (is_hpc_local_lib(tmp_path)) data->is_hpc_fastpath = true;
            }
        }

        if (!data->is_hpc_fastpath) SYSCALL_REGS(regs)->di = 0; // Sabotage
    }
    return 0;
}

static int ret_handler_readlink(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct readlink_kretprobe_data *data = (struct readlink_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid)) return 0;
    if (data->is_hpc_fastpath) return 0; // BYPASS
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;
    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_readlink = true; rpc->meta_bufsiz = data->bufsiz; rpc->meta_buf_ptr = data->buf;
            if (data->path) {
                if (strncpy_from_user(rpc->meta_path, data->path, sizeof(rpc->meta_path) - 1) < 0) {
                    mattx_dbg("[HOOK] Warning: Failed to read path for readlink!\n");
                } else if (config_hpc_local_libs && is_hpc_local_lib(rpc->meta_path)) {
                    mattx_dbg("[HOOK] HPC Fast-Path: Executing readlink('%s') locally.\n", rpc->meta_path);
                    kfree(rpc);
                    return 0;
                }
            }
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



struct readlinkat_kretprobe_data { int dfd; const char __user *path; void __user *buf; size_t bufsiz; bool is_ghost; bool is_hpc_fastpath; };

static int entry_handler_readlinkat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct readlinkat_kretprobe_data *data = (struct readlinkat_kretprobe_data *)ri->data;
        if (config_mattxfs_enabled) {   // MattXFS mode: the native syscall runs against the VFS (lookup/getattr/get_link), no second RPC through the old path
            data->is_ghost = false; data->is_hpc_fastpath = false;
            return 0;
        }
        int local_dfd = (int)SYSCALL_REGS(regs)->di;
        data->dfd = local_dfd;
        data->is_ghost = false;
        data->is_hpc_fastpath = false;
        data->path = (const char __user *)SYSCALL_REGS(regs)->si;
        data->buf = (void __user *)SYSCALL_REGS(regs)->dx; 
        data->bufsiz = (size_t)SYSCALL_REGS(regs)->r10;

        if (config_hpc_local_libs && data->path) {
            char tmp_path[256] = {0};
            if (strncpy_from_user(tmp_path, data->path, sizeof(tmp_path) - 1) > 0) {
                if (is_hpc_local_lib(tmp_path)) data->is_hpc_fastpath = true;
            }
        }

        if (!data->is_hpc_fastpath) {
            if (local_dfd == AT_FDCWD) data->is_ghost = true;
            else if (local_dfd >= 0) data->is_ghost = is_wormhole_fd(local_dfd, &data->dfd);

            if (data->is_ghost) SYSCALL_REGS(regs)->di = -1; // Sabotage
        }
    }
    return 0;
}

static int ret_handler_readlinkat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct readlinkat_kretprobe_data *data = (struct readlinkat_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid)) return 0;
    if (data->is_hpc_fastpath) return 0; // BYPASS
    if (!data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;
    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);
    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_readlinkat = true; rpc->meta_dfd = data->dfd; rpc->meta_bufsiz = data->bufsiz; rpc->meta_buf_ptr = data->buf;
            if (data->path) {
                if (strncpy_from_user(rpc->meta_path, data->path, sizeof(rpc->meta_path) - 1) < 0) {
                    mattx_dbg("[HOOK] Warning: Failed to read path for readlinkat!\n");
                } else if (config_hpc_local_libs && is_hpc_local_lib(rpc->meta_path)) {
                    mattx_dbg("[HOOK] HPC Fast-Path: Executing readlinkat('%s') locally.\n", rpc->meta_path);
                    kfree(rpc);
                    return 0;
                }
            }
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- BATCH 2.3: GETDENTS64 ---
struct getdents64_kretprobe_data { int fd; void __user *dirp; u32 count; bool is_ghost; int remote_fd; };
static struct kretprobe getdents64_kprobe;

static int entry_handler_getdents64(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct getdents64_kretprobe_data *data = (struct getdents64_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->fd = (int)sys_regs->di; data->dirp = (void __user *)sys_regs->si; data->count = (u32)sys_regs->dx;
        data->is_ghost = false;
        if (data->fd >= 0) data->is_ghost = is_wormhole_fd(data->fd, &data->remote_fd);
        if (data->is_ghost) sys_regs->di = -1; // Sabotage!
    }
    return 0;
}

static int ret_handler_getdents64(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct getdents64_kretprobe_data *data = (struct getdents64_kretprobe_data *)ri->data;
    if (!is_guest_process(current->tgid) || !data->is_ghost) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    int home_node = -1; u32 orig_pid = 0;
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) { home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid; guest_registry[i].rpc_done = false; break; }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_getdents64 = true; rpc->getdents64_fd = data->remote_fd; 
            rpc->getdents64_dirp = data->dirp; rpc->getdents64_count = data->count;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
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

struct pipe2_kretprobe_data { void __user *pipefd; int flags; };
static struct kretprobe pipe2_kprobe;

static int entry_handler_pipe2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct pipe2_kretprobe_data *data = (struct pipe2_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->pipefd = (void __user *)sys_regs->di; data->flags = (int)sys_regs->si;
        sys_regs->di = 0; // Sabotage! (Pass NULL so native pipe2 fails safely)
    }
    return 0;
}

static int ret_handler_pipe2(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct pipe2_kretprobe_data *data = (struct pipe2_kretprobe_data *)ri->data;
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

        // The entry handler zeroed pipefd in the user registers (the sabotage). A restart of the call (-ERESTARTSYS after a
        // recall) runs the syscall instruction again with the registers as they are now: put the application's arguments back.
        task_pt_regs(current)->di = (unsigned long)data->pipefd;
        task_pt_regs(current)->si = (unsigned long)(unsigned int)data->flags;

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

struct inotify_rm_watch_kretprobe_data { int fd; int wd; bool is_ghost; };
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

struct inotify_add_watch_kretprobe_data { int fd; u32 mask; const char __user *path; bool is_ghost; };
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

// --- SHMGET ---
struct shmget_kretprobe_data { int key; size_t size; int shmflg; };
static struct kretprobe shmget_kprobe;

static int entry_handler_shmget(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct shmget_kretprobe_data *data = (struct shmget_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->key = (int)sys_regs->di;
        data->size = (size_t)sys_regs->si;
        data->shmflg = (int)sys_regs->dx;
        sys_regs->di = -1; // Sabotage!
    }
    return 0;
}

static int ret_handler_shmget(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (!is_guest_process(current->tgid)) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    struct shmget_kretprobe_data *data = (struct shmget_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_shmget = true; rpc->shm_key = data->key; rpc->shm_size = data->size; rpc->shm_flg = data->shmflg;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}

// --- SHMCTL ---
struct shmctl_kretprobe_data { int shmid; int cmd; void __user *buf; };
static struct kretprobe shmctl_kprobe;

static int entry_handler_shmctl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct shmctl_kretprobe_data *data = (struct shmctl_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);
    
    // ALWAYS save the arguments so we can check them in the return handler!
    data->shmid = (int)sys_regs->di;
    data->cmd = (int)sys_regs->si;
    data->buf = (void __user *)sys_regs->dx;

    // Only sabotage the syscall if it's a guest process!
    if (is_guest_process(current->tgid)) {
        sys_regs->di = -1; // Sabotage!
    }
    return 0;
}


static int ret_handler_shmctl(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct shmctl_kretprobe_data *data = (struct shmctl_kretprobe_data *)ri->data;

    // --- NEW: THE GARBAGE COLLECTOR (VM1) ---
    // If ANY process (native, Kworker, or guest) successfully destroys a shared memory segment,
    // we must remove it from the Global Directory to keep the Matrix Monitor clean!
    if (regs->ax == 0 && data->cmd == IPC_RMID) {
        spin_lock(&mattx_dsm_lock);
        for (int d = 0; d < mattx_dsm_dir_cap; d++) {
            if (mattx_global_dsm_dir[d].in_use && mattx_global_dsm_dir[d].shmid == data->shmid) {
                // Only in_use is cleared here: this handler must not sleep, the sweeper thread frees the tables
                mattx_global_dsm_dir[d].in_use = false;
                mattx_dbg("[MESI_VM1] Garbage Collector: SHMID %d destroyed. Directory slot %d freed.\n", data->shmid, d);
                break;
            }
        }
        spin_unlock(&mattx_dsm_lock);
    }
    // ----------------------------------------

    if (!is_guest_process(current->tgid)) return 0;
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    int home_node = -1; u32 orig_pid = 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_shmctl = true; rpc->shm_id = data->shmid; rpc->shm_cmd = data->cmd; rpc->buff = data->buf;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- SHMDT ---
struct shmdt_kretprobe_data { unsigned long shmaddr; };
static struct kretprobe shmdt_kprobe;

static void mattx_shm_disarm_schedule(unsigned long addr, long ret);   // 0047 (issue #84), defined below

static int entry_handler_shmdt(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct shmdt_kretprobe_data *data = (struct shmdt_kretprobe_data *)ri->data;
    struct pt_regs *sys_regs = SYSCALL_REGS(regs);

    // ALWAYS save the address: the return handler of a native process needs it (0047), a guest needs it for the RPC
    data->shmaddr = (unsigned long)sys_regs->di;
    if (is_guest_process(current->tgid)) {
        sys_regs->di = -1; // Sabotage!
    }
    return 0;
}

static int ret_handler_shmdt(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (!is_guest_process(current->tgid)) {
        // 0047 (issue #84): the native shmdt() fails with EINVAL when the P2 write-notify swapped the ops of the VMA
        struct shmdt_kretprobe_data *nd = (struct shmdt_kretprobe_data *)ri->data;
        mattx_shm_disarm_schedule(nd->shmaddr, (long)regs_return_value(regs));
        return 0;
    }
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    struct shmdt_kretprobe_data *data = (struct shmdt_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_shmdt = true; rpc->shm_addr = data->shmaddr;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}


// --- SHMAT ---
struct shmat_kretprobe_data { int shmid; unsigned long shmaddr; int shmflg; };
static struct kretprobe shmat_kprobe;

static int entry_handler_shmat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (is_guest_process(current->tgid)) {
        struct shmat_kretprobe_data *data = (struct shmat_kretprobe_data *)ri->data;
        struct pt_regs *sys_regs = SYSCALL_REGS(regs);
        data->shmid = (int)sys_regs->di;
        data->shmaddr = (unsigned long)sys_regs->si;
        data->shmflg = (int)sys_regs->dx;
        sys_regs->di = -1; // Sabotage!
    }
    return 0;
}

static void mattx_shm_arm_schedule(long ret);   // P2, defined below

static int ret_handler_shmat(struct kretprobe_instance *ri, struct pt_regs *regs) {
    if (!is_guest_process(current->tgid)) {
        mattx_shm_arm_schedule((long)regs_return_value(regs));  // P2: a native shmat() gets write-notify
        return 0;
    }
    if (fatal_signal_pending(current) || (current->flags & PF_EXITING)) return 0;

    struct shmat_kretprobe_data *data = (struct shmat_kretprobe_data *)ri->data;
    int home_node = -1; u32 orig_pid = 0;

    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == current->tgid) {
            home_node = guest_registry[i].home_node; orig_pid = guest_registry[i].orig_pid;
            guest_registry[i].rpc_done = false; break;
        }
    }
    spin_unlock(&guest_lock);

    if (home_node != -1) {
        struct mattx_rpc_work *rpc = kzalloc(sizeof(*rpc), GFP_ATOMIC); 
        if (rpc) {
            INIT_WORK(&rpc->work, mattx_rpc_worker);
            rpc->local_pid = current->pid; rpc->orig_pid = orig_pid; rpc->home_node = home_node;
            rpc->is_shmat = true; rpc->shm_id = data->shmid; rpc->shm_addr = data->shmaddr; rpc->shm_flg = data->shmflg;
            send_sig(SIGSTOP, current, 0); schedule_work(&rpc->work);
        }
    }
    return 0;
}



// ============================================================================
// THE NATIVE HOME NODE INTERCEPTOR (VM1)
// ============================================================================
struct shmem_fault_kretprobe_data { bool needs_sync; u32 shmid; unsigned long offset; bool is_write; struct vm_fault *vmf; bool sysv; };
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
                data->sysv = true; data->shmid = shmid; data->offset = offset; data->is_write = is_write;

                unsigned long page_idx = offset / PAGE_SIZE;
                struct mattx_dsm_master_dir *dir;

                // A page the directory does not know (no directory yet, or beyond the segment) is left alone
                spin_lock(&mattx_dsm_lock);
                dir = mattx_dsm_dir_lookup(shmid, page_idx);
                if (dir) {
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

static bool mattx_fault_sync_now(u32 shmid, unsigned long page_idx, bool is_write, u8 *state, int *nsharers)
{
    struct mattx_dsm_master_dir *dir;
    bool need = false;
    int n = 0;

    *state = 0;
    *nsharers = 0;
    spin_lock(&mattx_dsm_lock);
    dir = mattx_dsm_dir_lookup(shmid, page_idx);
    if (dir) {
        u64 *mask = mattx_dsm_mask(dir, page_idx);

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

        if (mattx_fault_sync_now(data->shmid, data->offset / PAGE_SIZE, data->is_write, &st, &ns)) {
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
        mattx_schedule_vm1_sync(current->pid, data->shmid, data->offset, data->is_write);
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
    u8 st;
    int ns;

    folio_lock(folio);
    if (folio->mapping != vma->vm_file->f_mapping) {
        folio_unlock(folio);
        return VM_FAULT_NOPAGE;     // truncated under us: the store faults again
    }

    // Kernel threads (the pump, the sync workers) pass, like in the shmem_fault intercept
    if (!(current->flags & PF_KTHREAD) && mattx_hooks_mesi_atomic() &&
        mattx_fault_sync_now(shmid, offset / PAGE_SIZE, true, &st, &ns)) {
        folio_unlock(folio);
        mattx_dbg("[MESI_VM1] Write-notify: PID %d Page %lu of SHMID %u: state=%u sharers=%d -> routed to the sync worker\n",
                  current->pid, offset / PAGE_SIZE, shmid, st, ns);
        send_sig(SIGSTOP, current, 0);
        mattx_schedule_vm1_sync(current->pid, shmid, offset, true);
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
static bool mattx_shm_disarm_vma(struct vm_area_struct *vma)
{
    if (!mattx_shm_orig_ops || vma->vm_ops != &mattx_shm_vm_ops)
        return false;
    vma->vm_ops = mattx_shm_orig_ops;
    vma->vm_page_prot = __pgprot(pgprot_val(vma->vm_page_prot) | _PAGE_RW);     // undo what mattx_shm_arm_vma() took away
    atomic_dec(&mattx_shm_armed);
    module_put(THIS_MODULE);
    mattx_dbg("[MESI_VM1] Write-notify disarmed: SHMID %lu at 0x%lx (PID %d, shmdt), %d armed VMA(s) left\n",
              vma->vm_file->f_inode->i_ino, vma->vm_start, current->pid, atomic_read(&mattx_shm_armed));
    return true;
}

static void mattx_shm_disarm_twork(struct callback_head *cb)
{
    struct mattx_shm_disarm_work *w = container_of(cb, struct mattx_shm_disarm_work, cb);
    struct mm_struct *mm = current->mm;
    int disarmed = 0;

    if (mm && mmap_write_lock_killable(mm) == 0) {
        struct vm_area_struct *vma = find_vma(mm, w->addr);
        loff_t size = 0;

        // the same walk as ksys_shmdt(): the VMA that starts the attach, then its fragments
        while (vma && !(size && (loff_t)(vma->vm_end - w->addr) > size)) {
            if (vma->vm_ops == &mattx_shm_vm_ops && vma->vm_start >= w->addr &&
                (vma->vm_start - w->addr) / PAGE_SIZE == vma->vm_pgoff) {
                if (!size)
                    size = i_size_read(file_inode(vma->vm_file));
                if (mattx_shm_disarm_vma(vma))
                    disarmed++;
            } else if (!size) {
                break;              // the first VMA is not one of ours: nothing to restart for
            }
            vma = find_vma(mm, vma->vm_end);
        }
        mmap_write_unlock(mm);
    }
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

    memset(&dup_kprobe, 0, sizeof(dup_kprobe));
    dup_kprobe.kp.symbol_name = "__x64_sys_dup";
    dup_kprobe.entry_handler = entry_handler_dup;
    dup_kprobe.handler = ret_handler_dup;
    dup_kprobe.data_size = sizeof(struct dup_kretprobe_data);
    dup_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&dup_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for dup, returned %d\n", ret);
    }

    memset(&dup2_kprobe, 0, sizeof(dup2_kprobe));
    dup2_kprobe.kp.symbol_name = "__x64_sys_dup2";
    dup2_kprobe.entry_handler = entry_handler_dup;
    dup2_kprobe.handler = ret_handler_dup;
    dup2_kprobe.data_size = sizeof(struct dup_kretprobe_data);
    dup2_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&dup2_kprobe);
    if (ret < 0) {
        printk(KERN_ERR "MattX: register_kretprobe failed for dup2, returned %d\n", ret);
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

    memset(&poll_kprobe, 0, sizeof(poll_kprobe));
    poll_kprobe.kp.symbol_name = "__x64_sys_poll";
    poll_kprobe.entry_handler = entry_handler_poll;
    poll_kprobe.handler = ret_handler_poll;
    poll_kprobe.data_size = sizeof(struct poll_kretprobe_data);
    poll_kprobe.maxactive = 64;

    ret = mattx_register_kretprobe(&poll_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for poll, returned %d\n", ret);

    memset(&select_kprobe, 0, sizeof(select_kprobe));
    select_kprobe.kp.symbol_name = "__x64_sys_select";
    select_kprobe.entry_handler = entry_handler_select;
    select_kprobe.handler = ret_handler_select;
    select_kprobe.data_size = sizeof(struct select_kretprobe_data);
    select_kprobe.maxactive = 64;
    
    ret = mattx_register_kretprobe(&select_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for select, returned %d\n", ret);

    memset(&pselect6_kprobe, 0, sizeof(pselect6_kprobe));
    pselect6_kprobe.kp.symbol_name = "__x64_sys_pselect6";
    pselect6_kprobe.entry_handler = entry_handler_pselect6;
    pselect6_kprobe.handler = ret_handler_pselect6;
    pselect6_kprobe.data_size = sizeof(struct pselect6_kretprobe_data);
    pselect6_kprobe.maxactive = 64;
    
    ret = mattx_register_kretprobe(&pselect6_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for pselect6, returned %d\n", ret);
    
    memset(&read_kprobe, 0, sizeof(read_kprobe));
    read_kprobe.kp.symbol_name = "__x64_sys_read";
    read_kprobe.entry_handler = entry_handler_read;
    read_kprobe.handler = ret_handler_read;
    read_kprobe.data_size = sizeof(struct rw_kretprobe_data);
    read_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&read_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for read, returned %d\n", ret);

    memset(&write_kprobe, 0, sizeof(write_kprobe));
    write_kprobe.kp.symbol_name = "__x64_sys_write";
    write_kprobe.entry_handler = entry_handler_write;
    write_kprobe.handler = ret_handler_write;
    write_kprobe.data_size = sizeof(struct rw_kretprobe_data);
    write_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&write_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for write, returned %d\n", ret);

    memset(&lseek_kprobe, 0, sizeof(lseek_kprobe));
    lseek_kprobe.kp.symbol_name = "__x64_sys_lseek";
    lseek_kprobe.entry_handler = entry_handler_fileio; // Use the unified handler!
    lseek_kprobe.handler = ret_handler_fileio;         // Use the unified handler!
    lseek_kprobe.data_size = sizeof(struct fileio_kretprobe_data);
    lseek_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&lseek_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for lseek, returned %d\n", ret);

    memset(&fsync_kprobe, 0, sizeof(fsync_kprobe));
    fsync_kprobe.kp.symbol_name = "__x64_sys_fsync";
    fsync_kprobe.entry_handler = entry_handler_fileio; // Use the unified handler!
    fsync_kprobe.handler = ret_handler_fileio;         // Use the unified handler!
    fsync_kprobe.data_size = sizeof(struct fileio_kretprobe_data);
    fsync_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&fsync_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for fsync, returned %d\n", ret);

    memset(&statx_kprobe, 0, sizeof(statx_kprobe));
    statx_kprobe.kp.symbol_name = "__x64_sys_statx";
    statx_kprobe.entry_handler = entry_handler_fileio; // Use the unified handler!
    statx_kprobe.handler = ret_handler_fileio;         // Use the unified handler!
    statx_kprobe.data_size = sizeof(struct fileio_kretprobe_data);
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

    memset(&epoll_create_kprobe, 0, sizeof(epoll_create_kprobe));
    epoll_create_kprobe.kp.symbol_name = "__x64_sys_epoll_create";
    epoll_create_kprobe.entry_handler = entry_handler_epoll_create;
    epoll_create_kprobe.handler = ret_handler_epoll_create;
    epoll_create_kprobe.data_size = sizeof(struct epoll_create_kretprobe_data);
    epoll_create_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&epoll_create_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for epoll_create, returned %d\n", ret);

    memset(&epoll_create1_kprobe, 0, sizeof(epoll_create1_kprobe));
    epoll_create1_kprobe.kp.symbol_name = "__x64_sys_epoll_create1";
    epoll_create1_kprobe.entry_handler = entry_handler_epoll_create;
    epoll_create1_kprobe.handler = ret_handler_epoll_create;
    epoll_create1_kprobe.data_size = sizeof(struct epoll_create_kretprobe_data);
    epoll_create1_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&epoll_create1_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for epoll_create1, returned %d\n", ret   );

    // --- SOCKNAME & PEERNAME ---
    memset(&getsockname_kprobe, 0, sizeof(getsockname_kprobe));
    getsockname_kprobe.kp.symbol_name = "__x64_sys_getsockname";
    getsockname_kprobe.entry_handler = entry_handler_sockname;
    getsockname_kprobe.handler = ret_handler_sockname;
    getsockname_kprobe.data_size = sizeof(struct sockname_kretprobe_data);
    getsockname_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&getsockname_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getsockname, returned %d\n", ret);

    memset(&getpeername_kprobe, 0, sizeof(getpeername_kprobe));
    getpeername_kprobe.kp.symbol_name = "__x64_sys_getpeername";
    getpeername_kprobe.entry_handler = entry_handler_sockname; // Shared!
    getpeername_kprobe.handler = ret_handler_sockname;         // Shared!
    getpeername_kprobe.data_size = sizeof(struct sockname_kretprobe_data);
    getpeername_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&getpeername_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for getpeername, returned %d\n", ret );

    // --- SOCKOPTS ---
    memset(&setsockopt_kprobe, 0, sizeof(setsockopt_kprobe));
    setsockopt_kprobe.kp.symbol_name = "__x64_sys_setsockopt";
    setsockopt_kprobe.entry_handler = entry_handler_sockopt;
    setsockopt_kprobe.handler = ret_handler_sockopt;
    setsockopt_kprobe.data_size = sizeof(struct sockopt_kretprobe_data);
    setsockopt_kprobe.maxactive = 64;
    ret = mattx_register_kretprobe(&setsockopt_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kretprobe failed for setsockopt, returned %d\n", ret);

    memset(&getsockopt_kprobe, 0, sizeof(getsockopt_kprobe));
    getsockopt_kprobe.kp.symbol_name = "__x64_sys_getsockopt";
    getsockopt_kprobe.entry_handler = entry_handler_sockopt; // Shared!
    getsockopt_kprobe.handler = ret_handler_sockopt;         // Shared!
    getsockopt_kprobe.data_size = sizeof(struct sockopt_kretprobe_data);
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
    ioctl_kprobe.entry_handler = entry_handler_fcntl; // Reused!
    ioctl_kprobe.handler = ret_handler_fcntl;         // Reused!
    ioctl_kprobe.data_size = sizeof(struct fcntl_kretprobe_data);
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
    ret = register_kprobe(&send_signal_kprobe);
    if (ret < 0) printk(KERN_ERR "MattX: register_kprobe failed for __send_signal_locked, returned %d (pthread_cancel() in a migrated process will not work)\n", ret);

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
    unregister_kprobe(&send_signal_kprobe);
    unregister_kprobe(&do_group_exit_kprobe);
    if (do_coredump_kprobe_ok) unregister_kprobe(&do_coredump_kprobe);

    unregister_die_notifier(&mattx_die_notifier);

    mattx_dbg(" Syscall Hooks (Kprobes) unregistered.\n");
}


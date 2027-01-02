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
#include <linux/seccomp.h>
#include <linux/nsproxy.h>
#include <linux/ipc_namespace.h>
#include <linux/sched/coredump.h>
#include <linux/fs_struct.h>    // 0094: get_fs_pwd
#include <linux/task_work.h>   // For task_work_add
#include <linux/sched/jobctl.h> // JOBCTL_STOPPED (0036b)
#include <linux/completion.h>  // For wait_for_completion
#include <linux/kprobes.h>
#include <linux/timekeeping.h>
#include <linux/magic.h>
#include <linux/dcache.h>

// twa resolver
mattx_task_work_add_fn real_task_work_add = NULL;

// network resolvers
mattx_sys_bind_fn real_sys_bind = NULL;
mattx_sys_connect_fn real_sys_connect = NULL;
mattx_sys_listen_fn real_sys_listen = NULL;
mattx_sys_sendto_fn real_sys_sendto = NULL;
mattx_sys_recvfrom_fn real_sys_recvfrom = NULL;
mattx_sys_socket_fn real_sys_socket = NULL;
mattx_get_unused_fd_fn real_get_unused_fd_flags = NULL;      // 0093: not exported
mattx_sys_accept4_fn real_sys_accept4 = NULL;
mattx_sys_setsockopt_fn real_sys_setsockopt = NULL;
mattx_sys_getsockopt_fn real_sys_getsockopt = NULL;
mattx_sys_sendmsg_fn real_sys_sendmsg = NULL;
mattx_sys_recvmsg_fn real_sys_recvmsg = NULL;
mattx_sys_epoll_create1_fn real_sys_epoll_create1 = NULL;
mattx_sys_eventfd2_fn real_sys_eventfd2 = NULL;      // 0089
mattx_sys_epoll_ctl_fn real_sys_epoll_ctl = NULL;
mattx_sys_epoll_wait_fn real_sys_epoll_wait = NULL;
mattx_do_epoll_ctl_fn real_do_epoll_ctl = NULL;           // 0082
mattx_get_epoll_tfile_fn real_get_epoll_tfile = NULL;     // 0082: needs CONFIG_KCMP

// file-io resolvers
mattx_sys_dup_fn real_sys_dup = NULL;
mattx_sys_dup2_fn real_sys_dup2 = NULL;
mattx_sys_close_fn real_sys_close = NULL;
mattx_sys_prlimit64_fn real_sys_prlimit64 = NULL;
mattx_sys_prctl_fn real_sys_prctl = NULL;
mattx_sys_fcntl_fn real_sys_fcntl = NULL;
mattx_put_files_struct_fn real_put_files_struct = NULL;
mattx_sys_ioctl_fn real_sys_ioctl = NULL;
mattx_sys_statfs_fn real_sys_statfs = NULL;
mattx_sys_newfstatat_fn real_sys_newfstatat = NULL;
mattx_sys_unlinkat_fn real_sys_unlinkat = NULL;
mattx_sys_mkdirat_fn real_sys_mkdirat = NULL;
mattx_sys_renameat2_fn real_sys_renameat2 = NULL;
mattx_sys_linkat_fn real_sys_linkat = NULL;
mattx_sys_symlinkat_fn real_sys_symlinkat = NULL;
mattx_sys_fchmodat2_fn real_sys_fchmodat2 = NULL;
mattx_sys_fchmodat_fn real_sys_fchmodat = NULL;
mattx_sys_fchownat_fn real_sys_fchownat = NULL;
mattx_sys_truncate_fn real_sys_truncate = NULL;
mattx_sys_utimensat_fn real_sys_utimensat = NULL;
mattx_sys_chdir_fn real_sys_chdir = NULL;
mattx_sys_fchdir_fn real_sys_fchdir = NULL;
mattx_sys_getcwd_fn real_sys_getcwd = NULL;
mattx_update_rlimit_cpu_fn real_update_rlimit_cpu = NULL;
mattx_set_dumpable_fn real_set_dumpable = NULL;
mattx_sys_mprotect_fn real_sys_mprotect = NULL;
mattx_sys_madvise_fn real_sys_madvise = NULL;
mattx_sys_faccessat2_fn real_sys_faccessat2 = NULL;
mattx_sys_readlink_fn real_sys_readlink = NULL;
mattx_sys_readlinkat_fn real_sys_readlinkat = NULL;
mattx_sys_getdents64_fn real_sys_getdents64 = NULL;
mattx_sys_pipe2_fn real_sys_pipe2 = NULL;
mattx_sys_exit_fn real_sys_exit = NULL;
mattx_do_group_exit_fn real_do_group_exit = NULL;
mattx_sys_clone_fn real_sys_clone = NULL;
mattx_sys_mremap_fn real_sys_mremap = NULL;
mattx_x86_fsbase_write_task_fn real_x86_fsbase_write_task = NULL;
mattx_x86_gsbase_write_task_fn real_x86_gsbase_write_task = NULL;
mattx_sys_shmget_fn real_sys_shmget = NULL;
mattx_sys_shmctl_fn real_sys_shmctl = NULL;
mattx_sys_shmdt_fn real_sys_shmdt = NULL;
mattx_sys_shmat_fn real_sys_shmat = NULL;
mattx_x86_task_fpu_fn real_x86_task_fpu = NULL;
mattx_zap_vma_ptes_fn real_zap_vma_ptes = NULL;
mattx_vmf_insert_pfn_prot_fn real_vmf_insert_pfn_prot = NULL;
mattx_unmap_mapping_range_fn real_unmap_mapping_range = NULL;
mattx_alloc_file_clone_fn real_alloc_file_clone = NULL;
mattx_do_ftruncate_fn real_do_ftruncate = NULL;


/*
 * 0158: every proxied system call sleeps in a task_work of the calling thread, and the migration freeze and the
 * transplant use it too. There is no other way any more, so without it the module does not load. Called first in
 * mattx_init(), before anything is registered.
 */
int mattx_resolve_task_work_add(void) {
    struct kprobe kp = { .symbol_name = "task_work_add" };
    int rc = register_kprobe(&kp);

    if (rc) {
        printk(KERN_ERR "MattX: cannot find task_work_add() in this kernel (kprobe error %d): the module is NOT loaded.\n", rc);
        return -ENOENT;
    }
    real_task_work_add = (mattx_task_work_add_fn)kp.addr;
    unregister_kprobe(&kp);
    return 0;
}

static void mattx_resolve_hidden_symbols(void) {
    struct kprobe kp; // Only ONE struct on the stack!

    // 0118: directory descriptors
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "alloc_file_clone";
    if (register_kprobe(&kp) == 0) {
        real_alloc_file_clone = (mattx_alloc_file_clone_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 0123: ftruncate() of a proxy
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "do_ftruncate";
    if (register_kprobe(&kp) == 0) {
        real_do_ftruncate = (mattx_do_ftruncate_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 0082: epoll move
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "do_epoll_ctl";
    if (register_kprobe(&kp) == 0) {
        real_do_epoll_ctl = (mattx_do_epoll_ctl_fn)kp.addr;
        unregister_kprobe(&kp);
    }
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "get_epoll_tfile_raw_ptr";
    if (register_kprobe(&kp) == 0) {
        real_get_epoll_tfile = (mattx_get_epoll_tfile_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 2. epoll_create1
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_epoll_create1";
    if (register_kprobe(&kp) == 0) {
        real_sys_epoll_create1 = (mattx_sys_epoll_create1_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_eventfd2";
    if (register_kprobe(&kp) == 0) {
        real_sys_eventfd2 = (mattx_sys_eventfd2_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 3. epoll_ctl
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_epoll_ctl";
    if (register_kprobe(&kp) == 0) {
        real_sys_epoll_ctl = (mattx_sys_epoll_ctl_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 4. epoll_wait
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_epoll_wait";
    if (register_kprobe(&kp) == 0) {
        real_sys_epoll_wait = (mattx_sys_epoll_wait_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 5. bind
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_bind";
    if (register_kprobe(&kp) == 0) {
        real_sys_bind = (mattx_sys_bind_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 6. connect
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_connect";
    if (register_kprobe(&kp) == 0) {
        real_sys_connect = (mattx_sys_connect_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 7. listen
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_listen";
    if (register_kprobe(&kp) == 0) {
        real_sys_listen = (mattx_sys_listen_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 8. sendto
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_sendto";
    if (register_kprobe(&kp) == 0) {
        real_sys_sendto = (mattx_sys_sendto_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    // 9. recvfrom
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_recvfrom";
    if (register_kprobe(&kp) == 0) {
        real_sys_recvfrom = (mattx_sys_recvfrom_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__get_unused_fd_flags";
    if (register_kprobe(&kp) == 0) {
        real_get_unused_fd_flags = (mattx_get_unused_fd_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_socket";
    if (register_kprobe(&kp) == 0) {
        real_sys_socket = (mattx_sys_socket_fn)kp.addr;
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_accept4";
    if (register_kprobe(&kp) == 0) {
        real_sys_accept4 = (mattx_sys_accept4_fn)kp.addr;
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_setsockopt";
    if (register_kprobe(&kp) == 0) { 
        real_sys_setsockopt = (mattx_sys_setsockopt_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_getsockopt";
    if (register_kprobe(&kp) == 0) { 
        real_sys_getsockopt = (mattx_sys_getsockopt_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_sendmsg";
    if (register_kprobe(&kp) == 0) { 
        real_sys_sendmsg = (mattx_sys_sendmsg_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_recvmsg";
    if (register_kprobe(&kp) == 0) { 
        real_sys_recvmsg = (mattx_sys_recvmsg_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_dup";
    if (register_kprobe(&kp) == 0) { 
        real_sys_dup = (mattx_sys_dup_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_dup2";
    if (register_kprobe(&kp) == 0) { 
        real_sys_dup2 = (mattx_sys_dup2_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); kp.symbol_name = "__x64_sys_close";
    if (register_kprobe(&kp) == 0) { 
        real_sys_close = (mattx_sys_close_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_madvise";
    if (register_kprobe(&kp) == 0) {
        real_sys_madvise = (mattx_sys_madvise_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_mprotect";
    if (register_kprobe(&kp) == 0) {
        real_sys_mprotect = (mattx_sys_mprotect_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "set_dumpable";
    if (register_kprobe(&kp) == 0) {
        real_set_dumpable = (mattx_set_dumpable_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "update_rlimit_cpu";
    if (register_kprobe(&kp) == 0) {
        real_update_rlimit_cpu = (mattx_update_rlimit_cpu_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_prlimit64";
    if (register_kprobe(&kp) == 0) { 
        real_sys_prlimit64 = (mattx_sys_prlimit64_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_prctl";
    if (register_kprobe(&kp) == 0) { 
        real_sys_prctl = (mattx_sys_prctl_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_fcntl";
    if (register_kprobe(&kp) == 0) { 
        real_sys_fcntl = (mattx_sys_fcntl_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "put_files_struct";
    if (register_kprobe(&kp) == 0) {
        real_put_files_struct = (mattx_put_files_struct_fn)kp.addr;
        unregister_kprobe(&kp);
    } else {
        printk(KERN_WARNING "MattX: put_files_struct not resolved: F_SETLKW stays on the legacy path\n");
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_ioctl";
    if (register_kprobe(&kp) == 0) { 
        real_sys_ioctl = (mattx_sys_ioctl_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_statfs";
    if (register_kprobe(&kp) == 0) { 
        real_sys_statfs = (mattx_sys_statfs_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_newfstatat";
    if (register_kprobe(&kp) == 0) { 
        real_sys_newfstatat = (mattx_sys_newfstatat_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_unlinkat";
    if (register_kprobe(&kp) == 0) {
        real_sys_unlinkat = (mattx_sys_unlinkat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_mkdirat";
    if (register_kprobe(&kp) == 0) {
        real_sys_mkdirat = (mattx_sys_mkdirat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_renameat2";
    if (register_kprobe(&kp) == 0) {
        real_sys_renameat2 = (mattx_sys_renameat2_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_linkat";
    if (register_kprobe(&kp) == 0) {
        real_sys_linkat = (mattx_sys_linkat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_symlinkat";
    if (register_kprobe(&kp) == 0) {
        real_sys_symlinkat = (mattx_sys_symlinkat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_fchmodat2";
    if (register_kprobe(&kp) == 0) {
        real_sys_fchmodat2 = (mattx_sys_fchmodat2_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_fchmodat";
    if (register_kprobe(&kp) == 0) {
        real_sys_fchmodat = (mattx_sys_fchmodat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_fchownat";
    if (register_kprobe(&kp) == 0) {
        real_sys_fchownat = (mattx_sys_fchownat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_truncate";
    if (register_kprobe(&kp) == 0) {
        real_sys_truncate = (mattx_sys_truncate_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_utimensat";
    if (register_kprobe(&kp) == 0) {
        real_sys_utimensat = (mattx_sys_utimensat_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_chdir";
    if (register_kprobe(&kp) == 0) {
        real_sys_chdir = (mattx_sys_chdir_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_fchdir";
    if (register_kprobe(&kp) == 0) {
        real_sys_fchdir = (mattx_sys_fchdir_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "__x64_sys_getcwd";
    if (register_kprobe(&kp) == 0) {
        real_sys_getcwd = (mattx_sys_getcwd_fn)kp.addr;
        unregister_kprobe(&kp);
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_faccessat2";
    if (register_kprobe(&kp) == 0) { 
        real_sys_faccessat2 = (mattx_sys_faccessat2_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_readlink";
    if (register_kprobe(&kp) == 0) { 
        real_sys_readlink = (mattx_sys_readlink_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_readlinkat";
    if (register_kprobe(&kp) == 0) { 
        real_sys_readlinkat = (mattx_sys_readlinkat_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }
   
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_getdents64";
    if (register_kprobe(&kp) == 0) { 
        real_sys_getdents64 = (mattx_sys_getdents64_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_pipe2";
    if (register_kprobe(&kp) == 0) { 
        real_sys_pipe2 = (mattx_sys_pipe2_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }
    
    // --- THE THREAD GHOST EXORCIST ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_exit";
    if (register_kprobe(&kp) == 0) { 
        real_sys_exit = (mattx_sys_exit_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    // --- THE NATIVE FUNERAL ---
    // do_group_exit(): the Deputy dies with the raw wait status of its Surrogate (see mattx_deputy_funeral())
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "do_group_exit";
    if (register_kprobe(&kp) == 0) {
        real_do_group_exit = (mattx_do_group_exit_fn)kp.addr;
        unregister_kprobe(&kp);
    } else {
        printk(KERN_ERR "MattX: Could not resolve do_group_exit! A Deputy will get SIGKILL instead of the exit status of its Surrogate.\n");
    }

    // --- THE GANG GROWER ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_clone";
    if (register_kprobe(&kp) == 0) { 
        real_sys_clone = (mattx_sys_clone_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    // --- THE vDSO TRANSPLANT ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_mremap";
    if (register_kprobe(&kp) == 0) { 
        real_sys_mremap = (mattx_sys_mremap_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    // --- THE TLS HARDWARE SYNC ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "x86_fsbase_write_task";
    if (register_kprobe(&kp) == 0) { 
        real_x86_fsbase_write_task = (mattx_x86_fsbase_write_task_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "x86_gsbase_write_task";
    if (register_kprobe(&kp) == 0) { 
        real_x86_gsbase_write_task = (mattx_x86_gsbase_write_task_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }
    
    // --- DSM RESOLVERS ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_shmget";
    if (register_kprobe(&kp) == 0) { 
        real_sys_shmget = (mattx_sys_shmget_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_shmctl";
    if (register_kprobe(&kp) == 0) { 
        real_sys_shmctl = (mattx_sys_shmctl_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_shmdt";
    if (register_kprobe(&kp) == 0) { 
        real_sys_shmdt = (mattx_sys_shmdt_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "__x64_sys_shmat";
    if (register_kprobe(&kp) == 0) { 
        real_sys_shmat = (mattx_sys_shmat_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }
    
    // --- THE FPU GHOST RESOLVER ---
    // Only needed (and only possible) where x86_task_fpu() is a real function: kernels >= 6.13 built with
    // CONFIG_X86_DEBUG_FPU. Everywhere else MATTX_TASK_FPU() is the header's own macro or the old
    // thread.fpu field and there is no symbol to find (see mattx.h).
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0) && defined(CONFIG_X86_DEBUG_FPU)
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "x86_task_fpu";
    if (register_kprobe(&kp) == 0) { 
        real_x86_task_fpu = (mattx_x86_task_fpu_fn)kp.addr; 
        unregister_kprobe(&kp); 
        // mattx_dbg("[MIGR] Hacker Magic: Resolved x86_task_fpu at %p\n", real_x86_task_fpu);
    } else {
        printk(KERN_ERR "MattX: FATAL - Could not resolve x86_task_fpu!\n");
    }
#endif

    // --- THE vMA PTE ZAPPER ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "zap_vma_ptes";
    if (register_kprobe(&kp) == 0) { 
        real_zap_vma_ptes = (mattx_zap_vma_ptes_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    // --- THE DSM MESI RESOLVER ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "vmf_insert_pfn_prot";
    if (register_kprobe(&kp) == 0) { 
        real_vmf_insert_pfn_prot = (mattx_vmf_insert_pfn_prot_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }

    // --- THE PTE SHOOTDOWN RESOLVER ---
    memset(&kp, 0, sizeof(kp)); 
    kp.symbol_name = "unmap_mapping_range";
    if (register_kprobe(&kp) == 0) { 
        real_unmap_mapping_range = (mattx_unmap_mapping_range_fn)kp.addr; 
        unregister_kprobe(&kp); 
    }


}




// 0094: the working directory of @task as a path, for the stub to chdir() into behind its chroot. A removed or
// unreachable directory leaves @out empty (the Surrogate then starts in "/", as every Surrogate did before).
// 0105: the Surrogate must enforce the limits of the process, not those of the mattx-stub
static void mattx_pack_rlimits(struct task_struct *task, struct mattx_migration_req *req)
{
    int i;

    BUILD_BUG_ON(MATTX_RLIMITS != RLIM_NLIMITS);
    task_lock(task->group_leader);
    for (i = 0; i < RLIM_NLIMITS; i++) {
        req->rlim[i].cur = task->signal->rlim[i].rlim_cur;
        req->rlim[i].max = task->signal->rlim[i].rlim_max;
    }
    task_unlock(task->group_leader);
    req->rlim_count = RLIM_NLIMITS;
}

// 0108: the name and no_new_privs of one thread, entry idx like threads[idx]
static void mattx_pack_task_state(struct task_struct *t, struct mattx_migration_req *req, int idx)
{
    get_task_comm(req->task_state[idx].comm, t);
    req->task_state[idx].flags = task_no_new_privs(t) ? MATTX_TS_NO_NEW_PRIVS : 0;
    req->state_count = idx + 1;
    if (t->mm)
        req->dumpable = get_dumpable(t->mm);
}

/*
 * 0109: a seccomp filter is kernel state that cannot be rebuilt on another node. Returns the TID of the first filtered
 * thread of the process, 0 if there is none.
 */
static pid_t mattx_seccomp_thread(struct task_struct *task)
{
    pid_t tid = 0;
#ifdef CONFIG_SECCOMP
    struct task_struct *t;

    rcu_read_lock();
    for_each_thread(task, t) {
        if (READ_ONCE(t->seccomp.mode) != SECCOMP_MODE_DISABLED) {
            tid = t->pid;
            break;
        }
    }
    rcu_read_unlock();
#endif
    return tid;
}

// 0151: true when two credentials stand for the same identity
static bool mattx_same_identity(const struct cred *a, const struct cred *b)
{
    int i;

    if (!uid_eq(a->uid, b->uid) || !uid_eq(a->euid, b->euid) || !uid_eq(a->suid, b->suid) || !uid_eq(a->fsuid, b->fsuid) ||
        !gid_eq(a->gid, b->gid) || !gid_eq(a->egid, b->egid) || !gid_eq(a->sgid, b->sgid) || !gid_eq(a->fsgid, b->fsgid))
        return false;
    if (a->cap_inheritable.val != b->cap_inheritable.val || a->cap_permitted.val != b->cap_permitted.val ||
        a->cap_effective.val != b->cap_effective.val || a->cap_bset.val != b->cap_bset.val ||
        a->cap_ambient.val != b->cap_ambient.val || a->securebits != b->securebits || a->user_ns != b->user_ns)
        return false;
    if (a->group_info->ngroups != b->group_info->ngroups)
        return false;
    for (i = 0; i < a->group_info->ngroups; i++)
        if (!gid_eq(a->group_info->gid[i], b->group_info->gid[i]))
            return false;
    return true;
}

/*
 * 0151: what cannot be rebuilt on another node is refused before anything is frozen, as for seccomp (0109). Returns
 * the reason, NULL if the identity of the process can be carried.
 */
static const char *mattx_identity_refusal(struct task_struct *task)
{
    const struct cred *lead = get_task_cred(task);
    const char *why = NULL;
    struct task_struct *t;

    if (lead->user_ns != &init_user_ns) {
        why = "it lives in a user namespace";
    } else if (lead->group_info->ngroups > MATTX_MAX_GROUPS) {
        why = "it has too many supplementary groups";
    } else {
        rcu_read_lock();
        for_each_thread(task, t) {
            if (!mattx_same_identity(lead, __task_cred(t))) {
                why = "its threads have different identities";
                break;
            }
        }
        rcu_read_unlock();
    }
    put_cred(lead);
    return why;
}

// 0151
static void mattx_pack_identity(const struct cred *cred, struct mattx_identity *id)
{
    int i, n = min_t(int, cred->group_info->ngroups, MATTX_MAX_GROUPS);

    id->ruid = from_kuid(&init_user_ns, cred->uid);
    id->euid = from_kuid(&init_user_ns, cred->euid);
    id->suid = from_kuid(&init_user_ns, cred->suid);
    id->fsuid = from_kuid(&init_user_ns, cred->fsuid);
    id->rgid = from_kgid(&init_user_ns, cred->gid);
    id->egid = from_kgid(&init_user_ns, cred->egid);
    id->sgid = from_kgid(&init_user_ns, cred->sgid);
    id->fsgid = from_kgid(&init_user_ns, cred->fsgid);
    id->ngroups = n;
    for (i = 0; i < n; i++)
        id->groups[i] = from_kgid(&init_user_ns, cred->group_info->gid[i]);
    id->cap_inh = cred->cap_inheritable.val;
    id->cap_prm = cred->cap_permitted.val;
    id->cap_eff = cred->cap_effective.val;
    id->cap_bset = cred->cap_bset.val;
    id->cap_amb = cred->cap_ambient.val;
    id->securebits = cred->securebits;
    id->valid = 1;
}

static void mattx_pack_cwd(struct task_struct *task, char *out, size_t size)
{
    struct path pwd;
    bool have = false;
    char *buf, *p;

    task_lock(task);
    if (task->fs) {
        get_fs_pwd(task->fs, &pwd);
        have = true;
    }
    task_unlock(task);
    if (!have)
        return;

    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (buf && !d_unlinked(pwd.dentry)) {
        p = d_path(&pwd, buf, PATH_MAX);
        if (!IS_ERR(p) && p[0] == '/' && strlen(p) < size)
            strscpy(out, p, size);
    }
    if (!out[0])
        printk(KERN_WARNING "MattX:[EXTRACT] PID %d: working directory not usable, the Surrogate starts in /\n", task->pid);
    else
        mattx_dbg("[EXTRACT] Working directory: '%s'\n", out);
    kfree(buf);
    path_put(&pwd);
}

static struct mattx_migration_req *local_migration_req = NULL;
static struct task_struct *migrating_task = NULL;
// 0095: the process the migration worker is moving right now (from before its first freeze until it is registered as
// exported or the migration is dropped), 0: none. Read by the SIGCONT guard (mattx_hooks.c).
pid_t mattx_moving_tgid;
static int migrating_target_node = -1;
static bool is_returning = false; 

// Outgoing migrations run one at a time. The state of the migration in flight (the four variables
// above) is one slot, so two migrations started close together used to overwrite each other: the
// second blueprint replaced the first, one process never moved (frozen on its home node), and two
// data pumps could run on the same slot (NULL deref in mattx_send_vma_data, mattx#58). Requests
// (admin write, balancer, recall) are queued on an ordered workqueue; the worker runs one capture,
// then waits until its data pump has finished (or a timeout) before it takes the next one.
// Nothing here blocks a receiver thread, which has to stay free to process the READY signal.
//
// 0057 (soak round 42): the 60 s below are the HANDSHAKE (blueprint sent -> READY received), nothing else. The data pump
// used to run in the receiver thread and the same 60 s were waited until the END of the pump: a big process (3.3 GB) needs
// 20-60 s to pump, the timeout then freed migrating_task / local_migration_req under the running pump (NULL deref, the
// receiver thread of the node died, the Deputy stayed stopped). Now the READY handler only completes mig_out_ready and the
// migration worker runs the pump itself: it is the only owner of the state of the migration in flight.
#define MATTX_MIG_HANDSHAKE_TIMEOUT_MS 60000
#define MATTX_PUMP_STALL_MS            30000    // no page could be sent for this long: the pump gives up
static struct workqueue_struct *mig_out_wq;
static DECLARE_COMPLETION(mig_out_ready);
// 0153: which forward migration the target may still cancel. The mutex makes "cancel" and "registered as exported"
// exclude each other: a cancel either stops the migration in flight or undoes the registration, never neither.
static DEFINE_MUTEX(mig_out_abort_lock);
static pid_t mig_out_pid;
static bool mig_out_aborted;
static bool mig_out_inflight;   // a blueprint was sent and the migration is not finished (or dropped) yet
static bool mig_out_stopping;

// --- NEW: The Syscall Drainer ---

struct mattx_drain_ctx {
    struct callback_head cb;
    struct completion done;
};


// This function runs INSIDE the target process, right at the user-space boundary!
static void mattx_drain_callback(struct callback_head *cb) {
    struct mattx_drain_ctx *ctx = container_of(cb, struct mattx_drain_ctx, cb);
    complete(&ctx->done);
    // Return normally! Do NOT sleep here, to avoid the SIGCONT ricochet.
}

/*
 * 0036b (issue #83): a thread that is stopped by the group stop of its own gang is ALREADY at the user-space boundary.
 * A task only stops in get_signal(), after the task_work of the exit path has run, so there is nothing left to drain.
 * JOBCTL_STOPPED is set by do_signal_stop() for the thread that really sleeps in the group stop (the
 * SIGNAL_STOP_STOPPED flag of the whole group is not enough: it is only set when the LAST thread has stopped).
 */
static bool mattx_task_in_group_stop(struct task_struct *task)
{
    return (READ_ONCE(task->__state) & __TASK_STOPPED) && (READ_ONCE(task->jobctl) & JOBCTL_STOPPED);
}

static void __mattx_freeze_task(struct task_struct *task, bool gang_member) {
    struct mattx_drain_ctx ctx;
    int ret;

    // The SIGCONT RICOCHET: the Mother is frozen first and its SIGSTOP stops the WHOLE gang. Waking a thread that is
    // stopped like that (the SIGCONT below, to let it run its drain callback) wakes the whole thread group, the frozen
    // Mother included: it ran on to the exit of its own error path (a read of its stdin had just failed) and the
    // recall died with "exited while it was being captured". Such a thread is stable already: leave it alone.
    // (A thread that stops between this check and the task_work_add() below still takes the SIGCONT path: that
    // window is a few instructions wide.)
    if (gang_member && mattx_task_in_group_stop(task)) {
        mattx_dbg("[DRAIN] PID %d is already stopped by the group stop, stable at the user-space boundary (no SIGCONT)\n", task->pid);
        return;
    }

    init_completion(&ctx.done);
    init_task_work(&ctx.cb, mattx_drain_callback);

    if (real_task_work_add) {
        ret = real_task_work_add(task, &ctx.cb, TWA_SIGNAL);
    } else {
        ret = -ENOSYS; 
    }
    
    if (ret == 0) {
        mattx_dbg("[DRAIN] Injected Task Work into PID %d. Waiting for stable state...\n", task->pid);
        
        if (READ_ONCE(task->__state) & __TASK_STOPPED) {
            mattx_wake(task);
        }
        
        wait_for_completion(&ctx.done);
        
        // --- THE TRUE FREEZE ---
        // Explicitly freeze the task from the outside to override any lingering SIGCONT!
        send_sig(SIGSTOP, task, 0);
        
        // Ironclad Verification: Wait until the CPU confirms the task is unconscious!
        int retries = 500; // 5 seconds max
        while (!(READ_ONCE(task->__state) & __TASK_STOPPED) && retries > 0) {
            msleep(10);
            retries--;
        }
        
        if (retries == 0) {
            printk(KERN_WARNING "MattX:[DRAIN] WARNING: PID %d took too long to freeze!\n", task->pid);
        } else {
            mattx_dbg("[DRAIN] PID %d is now stable and frozen at the user-space boundary!\n", task->pid);
        }
    } else {
        printk(KERN_WARNING "MattX:[DRAIN] task_work_add failed for PID %d. Falling back to SIGSTOP.\n", task->pid);
        send_sig(SIGSTOP, task, 0);
        
        int retries = 50;
        while (!(READ_ONCE(task->__state) & __TASK_STOPPED) && retries > 0) {
            msleep(10);
            retries--;
        }
    }
}

void mattx_freeze_task_safely(struct task_struct *task) {
    __mattx_freeze_task(task, false);
}
EXPORT_SYMBOL(mattx_freeze_task_safely);

// A further thread of a gang whose Mother is frozen already (forward capture and recall): no SIGCONT ricochet, see above
static void mattx_freeze_gang_member(struct task_struct *task) {
    __mattx_freeze_task(task, true);
}


/*
 * An exited task (zombie, or PF_EXITING) has had its kernel stack freed:
 * task->stack is NULL, so task_pt_regs(task) -- stack + THREAD_SIZE - sizeof(pt_regs) --
 * is a read at 0x3f48 and oopses (mattx#37). Such a task has nothing left to migrate.
 */
/*
 * 0032 (issue #67, P3): file mappings do not travel as pages.
 * A read-only, non-executable mapping of a big regular file (the weights of an LLM, a dataset) used to be read page by
 * page through access_process_vm() and pushed through the Wormhole as anonymous memory: 19 GB per worker. If the target
 * can reach the same file (under DFSA_DIR: the same path on the shared NAS, otherwise through /mattxfs/<home>), the
 * blueprint only says "this file, this offset, this size, this mtime" and the stub maps it. Pages are then fetched by the
 * target's own page cache on demand.
 * Only what is safe: regular file, !VM_WRITE, !VM_EXEC (libraries keep their path: LOCAL_LIBS), no memory filesystems
 * (tmpfs, ramfs, hugetlbfs: nobody else can reach them / they change), not deleted, path < 256, size >= mmap_file_min_mb,
 * a private mapping without COW pages, and below DFSA_DIR or in MattXFS mode (the target maps it through /mattxfs/<home>).
 * Anything else stays on the page push (nothing changes for it).
 */
static unsigned int mmap_file_min_mb = 16;
module_param_named(mmap_file_min_mb, mmap_file_min_mb, uint, 0644);
MODULE_PARM_DESC(mmap_file_min_mb, "Read-only file mappings of at least this many MB are mapped again at the target instead of sent page by page (0 = off)");

// Is the path below DFSA_DIR (same component boundary)? There the target has the very same file at the very same path.
bool mattx_path_in_dfsa(const char *p)
{
    size_t n = strnlen(config_dfsa_dir, sizeof(config_dfsa_dir));

    while (n > 1 && config_dfsa_dir[n - 1] == '/')
        n--;
    if (n == 0)
        return false;
    return !strncmp(p, config_dfsa_dir, n) && (p[n] == '/' || p[n] == '\0');
}

static bool mattx_vma_is_file_candidate(struct vm_area_struct *vma, char *pathbuf, struct mattx_vma_file *out)
{
    struct file *f = vma->vm_file;
    struct inode *inode;
    struct timespec64 mt;
    const char *p;
    size_t len;
    loff_t isize;

    if (!f || !mmap_file_min_mb)
        return false;
    if (vma->vm_flags & (VM_WRITE | VM_EXEC | VM_IO | VM_PFNMAP | VM_HUGETLB))
        return false;
    // a private mapping that was written and then made read-only has anonymous (COW) pages that are NOT the file
    if (!(vma->vm_flags & VM_SHARED) && vma->anon_vma)
        return false;
    inode = file_inode(f);
    if (!S_ISREG(inode->i_mode))
        return false;
    switch (inode->i_sb->s_magic) {
    case TMPFS_MAGIC: case RAMFS_MAGIC: case HUGETLBFS_MAGIC: case PROC_SUPER_MAGIC: case SYSFS_MAGIC:
    case DEVPTS_SUPER_MAGIC: case CGROUP_SUPER_MAGIC: case CGROUP2_SUPER_MAGIC: case ANON_INODE_FS_MAGIC:
        return false;
    }
    isize = i_size_read(inode);
    if (isize < ((loff_t)mmap_file_min_mb << 20))
        return false;
    if ((vma->vm_end - vma->vm_start) < ((unsigned long)mmap_file_min_mb << 20))
        return false;

    p = d_path(&f->f_path, pathbuf, PATH_MAX);
    if (IS_ERR(p) || p[0] != '/')
        return false;
    len = strlen(p);
    if (len >= sizeof(out->path) || (len > 10 && !strcmp(p + len - 10, " (deleted)")))
        return false;
    // DFSA_DIR: the same file at the same path on the target. A local library tree (LOCAL_LIBS, 0050): the target opens its
    // own copy of the library, with or without MattXFS (every node has the same packages, a hard requirement of MattX).
    // Elsewhere: the target maps it through /mattxfs/<home> (MattXFS .mmap, 0032a), which needs MattXFS mode.
    if (!mattx_path_in_dfsa(p) && !(config_hpc_local_libs && is_hpc_local_lib(p)) && !config_mattxfs_enabled) {
        mattx_dbg("[EXTRACT] File mapping '%s' stays pages: not below DFSA_DIR, not a local library, MattXFS is off\n", p);
        return false;
    }

    mt = inode_get_mtime(inode);
    memset(out, 0, sizeof(*out));
    out->pgoff = (u64)vma->vm_pgoff << PAGE_SHIFT;
    out->size = (u64)isize;
    out->mtime_sec = mt.tv_sec;
    out->mtime_nsec = mt.tv_nsec;
    memcpy(out->path, p, len);
    return true;
}

/*
 * 0035 (issue #74 follow-up): inherited fds of big files are opened again at the target.
 * Every fd of a migrated process used to become a mattx_vfs_proxy file: each read() / pread64() of a model file on the shared
 * NAS crossed the Wormhole and the home node (colibri: ~100 MB of weights per token, ~30x slower than at home). A read-only
 * regular file below DFSA_DIR is the very same file at the very same path on the target: the blueprint carries its path,
 * flags, offset, size and mtime (struct mattx_fd_file) and the target opens it natively (bare metal speed, mmap works).
 * Only what is safe: regular file, not open for writing, no memory filesystem, not deleted, path < 256, below DFSA_DIR, not
 * a proxy of an earlier hop, fd >= 3 (stdio stays a proxy). fds that share one open file description (dup, fork) share one
 * group, so they keep sharing one file offset. Anything else stays a proxy, nothing changes for it.
 */
static bool fd_rebind = true;
module_param_named(fd_rebind, fd_rebind, bool, 0644);
MODULE_PARM_DESC(fd_rebind, "Open inherited read-only regular files below DFSA_DIR again at the target instead of proxying them through the home node");

static bool mattx_fd_is_rebindable(struct file *f, char *pathbuf, struct mattx_fd_file *out)
{
    struct inode *inode = file_inode(f);
    struct timespec64 mt;
    const char *p;
    size_t len;

    if (f->f_op == &mattx_fops)
        return false;                   // a proxy of an earlier hop stays a proxy
    if ((f->f_mode & (FMODE_WRITE | FMODE_PATH)) || !S_ISREG(inode->i_mode))
        return false;
    switch (inode->i_sb->s_magic) {
    case TMPFS_MAGIC: case RAMFS_MAGIC: case HUGETLBFS_MAGIC: case PROC_SUPER_MAGIC: case SYSFS_MAGIC:
    case DEVPTS_SUPER_MAGIC: case CGROUP_SUPER_MAGIC: case CGROUP2_SUPER_MAGIC: case ANON_INODE_FS_MAGIC:
        return false;
    }
    p = d_path(&f->f_path, pathbuf, PATH_MAX);
    if (IS_ERR(p) || p[0] != '/')
        return false;
    len = strlen(p);
    if (len >= sizeof(out->path) || (len > 10 && !strcmp(p + len - 10, " (deleted)")))
        return false;
    if (!mattx_path_in_dfsa(p))
        return false;                   // phase 1: only the shared tree, there the target has the very same file

    mt = inode_get_mtime(inode);
    memset(out, 0, sizeof(*out));
    out->flags = f->f_flags;
    out->pos = (u64)READ_ONCE(f->f_pos);
    out->size = (u64)i_size_read(inode);
    out->mtime_sec = mt.tv_sec;
    out->mtime_nsec = mt.tv_nsec;
    memcpy(out->path, p, len);
    return true;
}

// 0118: the directories the process has open. The target turns its stand-in into one that is also that directory, so the
// kernel there can look up names below it. Only in the forward blueprint: the position stays with the Deputy.
static int mattx_collect_dir_fds(struct task_struct *task, struct mattx_fd_file *out, int room)
{
    struct file **held;
    u32 *fdn;
    char *pathbuf;
    int cnt = 0, k, n = 0;

    if (!task->files || room <= 0)
        return 0;
    held = kcalloc(MAX_CARRY_FDS, sizeof(*held), GFP_KERNEL);
    fdn = kcalloc(MAX_CARRY_FDS, sizeof(*fdn), GFP_KERNEL);
    pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!held || !fdn || !pathbuf)
        goto out;                       // no memory: the plain stand-ins

    spin_lock(&task->files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(task->files);
        int i;

        for (i = 3; i < fdt->max_fds && cnt < MAX_CARRY_FDS; i++) {
            struct file *f = rcu_dereference_raw(fdt->fd[i]);

            if (!f || f->f_op == &mattx_fops || !S_ISDIR(file_inode(f)->i_mode))
                continue;
            held[cnt] = get_file(f);
            fdn[cnt] = i;
            cnt++;
        }
    }
    spin_unlock(&task->files->file_lock);

    for (k = 0; k < cnt; k++) {
        struct inode *inode = file_inode(held[k]);
        const char *p;
        size_t len;

        switch (inode->i_sb->s_magic) {         // made by this kernel: another node has its own
        case PROC_SUPER_MAGIC: case SYSFS_MAGIC: case DEVPTS_SUPER_MAGIC: case CGROUP_SUPER_MAGIC:
        case CGROUP2_SUPER_MAGIC: case ANON_INODE_FS_MAGIC:
            continue;
        }
        if (n >= room || d_unlinked(held[k]->f_path.dentry))
            continue;
        p = d_path(&held[k]->f_path, pathbuf, PATH_MAX);
        if (IS_ERR(p) || p[0] != '/')
            continue;
        len = strlen(p);
        if (len >= sizeof(out->path) || (!config_mattxfs_enabled && !mattx_path_in_dfsa(p)))
            continue;
        memset(&out[n], 0, sizeof(*out));
        out[n].fd = fdn[k];
        out[n].flags = held[k]->f_flags;
        out[n].size = MATTX_FD_FILE_DIR;
        out[n].pos = inode->i_ino;
        memcpy(out[n].path, p, len);
        mattx_dbg("[EXTRACT] fd %u is the directory '%s'\n", fdn[k], out[n].path);
        n++;
    }
    for (k = 0; k < cnt; k++)
        fput(held[k]);
out:
    kfree(held);
    kfree(fdn);
    kfree(pathbuf);
    return n;
}

// Fills out[] (room for MAX_CARRY_FDS entries) and returns how many fds the target can open itself.
static int mattx_collect_fd_files(struct task_struct *task, struct mattx_fd_file *out)
{
    struct file **held;
    int *acc;                           // the entry each held file got, -1 = it stays a proxy
    u32 *fdn;
    u8 *cx;
    char *pathbuf;
    int n = 0, cnt = 0, k, m;
    bool capped = false;                // 0048a: more candidates than the table can hold

    BUILD_BUG_ON(sizeof(struct mattx_fd_file) != MATTX_FD_FILE_SIZE);
    BUILD_BUG_ON(offsetof(struct mattx_migration_req, vmas) != MATTX_REQ_HDR_SIZE);     // 0048a: the stub's mirror asserts the same

    if (!task->files || !config_dfsa_dir[0])
        return 0;

    held = kcalloc(MAX_CARRY_FDS, sizeof(*held), GFP_KERNEL);
    acc = kcalloc(MAX_CARRY_FDS, sizeof(*acc), GFP_KERNEL);
    fdn = kcalloc(MAX_CARRY_FDS, sizeof(*fdn), GFP_KERNEL);
    cx = kcalloc(MAX_CARRY_FDS, sizeof(*cx), GFP_KERNEL);
    pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!held || !acc || !fdn || !cx || !pathbuf)
        goto out;                       // no memory: every fd simply stays a proxy

    // pin the candidates under the table lock, look at them (d_path may take locks) after it
    spin_lock(&task->files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(task->files);
        int i;

        for (i = 3; i < fdt->max_fds; i++) {
            struct file *f = rcu_dereference_raw(fdt->fd[i]);

            if (!f || f->f_op == &mattx_fops || (f->f_mode & (FMODE_WRITE | FMODE_PATH)) || !S_ISREG(file_inode(f)->i_mode))
                continue;
            if (n >= MAX_CARRY_FDS) {
                capped = true;          // the rest keeps being proxies / is not rebound: said below, not silent
                break;
            }
            held[n] = get_file(f);
            fdn[n] = i;
            cx[n] = test_bit(i, fdt->close_on_exec) ? 1 : 0;
            n++;
        }
    }
    spin_unlock(&task->files->file_lock);
    if (capped)
        printk(KERN_WARNING "MattX:[EXTRACT] more than %d regular read-only fds: the fds beyond that are not offered for rebinding\n", MAX_CARRY_FDS);

    for (k = 0; k < n; k++) {
        int first = -1;

        acc[k] = -1;
        for (m = 0; m < k; m++) {
            if (held[m] == held[k]) {
                first = m;
                break;
            }
        }
        if (first >= 0) {               // dup / fork: the same open file description again
            if (acc[first] < 0)
                continue;
            out[cnt] = out[acc[first]];
            out[cnt].fd = fdn[k];
            out[cnt].cloexec = cx[k];
            acc[k] = cnt++;
            mattx_dbg("[EXTRACT] fd %u shares the open file description of fd %u ('%s'): same group\n",
                      fdn[k], fdn[first], out[acc[k]].path);
            continue;
        }
        if (!mattx_fd_is_rebindable(held[k], pathbuf, &out[cnt])) {
            mattx_dbg("[EXTRACT] fd %u stays a proxy (not a read-only regular file below DFSA_DIR, or not reachable)\n", fdn[k]);
            continue;
        }
        out[cnt].fd = fdn[k];
        out[cnt].group = cnt;
        out[cnt].cloexec = cx[k];
        mattx_dbg("[EXTRACT] fd %u: '%s' pos %llu size %llu flags 0x%x: the target opens it itself\n", fdn[k], out[cnt].path,
                  (unsigned long long)out[cnt].pos, (unsigned long long)out[cnt].size, out[cnt].flags);
        acc[k] = cnt++;
    }

out:
    if (held) {
        for (k = 0; k < n; k++)
            fput(held[k]);
    }
    kfree(held);
    kfree(acc);
    kfree(fdn);
    kfree(cx);
    kfree(pathbuf);
    return cnt;
}

static bool mattx_task_capturable(struct task_struct *task)
{
    return !(READ_ONCE(task->flags) & PF_EXITING) && !READ_ONCE(task->exit_state) &&
           READ_ONCE(task->stack);
}

/*
 * 0042a: the quiescence gate.
 *
 * Capturing a gang while one of its threads is in the middle of pthread_cancel()/pthread_join() teardown loses
 * kernel signal state (the Blueprint carries no pending signals): the SIGCANCEL queued on a frozen Surrogate thread
 * dies with the Surrogate, and the process comes home with a half cancelled thread that aborts (SIGABRT, Black Box
 * wait status 0x6). So: before the freeze, wait until the gang is quiet.
 *
 * "In flux" means, for any thread of the gang:
 *   EXITING : PF_EXITING / exit_state set (a thread is on its way out)
 *   RTSIG   : a glibc/musl internal real-time signal (32 SIGCANCEL/SIGTIMER, 33 SIGSETXID/cancel, 34 musl syncall)
 *             is pending on the thread or on the process
 * A gang that is quiet on the very first look costs nothing (no sleep). A gang in flux is polled every 20 ms and
 * released after 3 consecutive quiet polls. A group exit (SIGNAL_GROUP_EXIT) is never waited for: the capture
 * itself notices it. After gate_timeout_ms the migration goes ahead anyway (and says so loudly).
 */
#define MATTX_GATE_POLL_MS      20
#define MATTX_GATE_QUIET_POLLS  3
#define MATTX_GATE_LOG_MS       500
#define MATTX_GATE_SIGBIT(n)    (1UL << ((n) - 1))
#define MATTX_GATE_RTSIG_MASK   (MATTX_GATE_SIGBIT(32) | MATTX_GATE_SIGBIT(33) | MATTX_GATE_SIGBIT(34))

static unsigned int gate_timeout_ms = 5000;
module_param_named(gate_timeout_ms, gate_timeout_ms, uint, 0644);
MODULE_PARM_DESC(gate_timeout_ms, "Max ms to wait for a gang in teardown (exiting threads, pending cancel signals) to settle before a migration/recall capture (0 = gate off)");

enum { MATTX_FLUX_EXITING = 1, MATTX_FLUX_RTSIG = 2, MATTX_FLUX_GROUP_EXIT = 4 };

struct mattx_flux {
    unsigned int why;       // MATTX_FLUX_* bits seen
    int n_exiting;
    int n_rtsig;
    pid_t first_tid;        // first offending thread
    char first_comm[TASK_COMM_LEN];
    unsigned long first_pend; // its pending mask | shared mask
    unsigned int first_state;
};

/* Look at every thread of the gang once. Returns true when something is in flux. */
static bool mattx_gang_flux(struct task_struct *task, struct mattx_flux *f)
{
    struct task_struct *t;
    unsigned long shared;

    memset(f, 0, sizeof(*f));

    rcu_read_lock();
    if (task->signal && (READ_ONCE(task->signal->flags) & SIGNAL_GROUP_EXIT))
        f->why |= MATTX_FLUX_GROUP_EXIT;
    shared = task->signal ? READ_ONCE(task->signal->shared_pending.signal.sig[0]) : 0;

    for_each_thread(task, t) {
        unsigned long pend = READ_ONCE(t->pending.signal.sig[0]) | shared;
        unsigned int why = 0;

        if ((READ_ONCE(t->flags) & PF_EXITING) || READ_ONCE(t->exit_state)) {
            why |= MATTX_FLUX_EXITING;
            f->n_exiting++;
        }
        if (pend & MATTX_GATE_RTSIG_MASK) {
            why |= MATTX_FLUX_RTSIG;
            f->n_rtsig++;
        }
        if (why) {
            f->why |= why;
            if (!f->first_tid) {
                f->first_tid = t->pid;
                memcpy(f->first_comm, t->comm, TASK_COMM_LEN);
                f->first_pend = pend;
                f->first_state = READ_ONCE(t->__state);
            }
        }
    }
    rcu_read_unlock();

    return !!(f->why & (MATTX_FLUX_EXITING | MATTX_FLUX_RTSIG));
}

static void mattx_gang_flux_log(const char *tag, const char *what, struct task_struct *task,
                                struct mattx_flux *f, unsigned int waited_ms)
{
    mattx_dbg("[GATE] %s PID %d: %s after %u ms: exiting=%d rtsig=%d first TID %d (%s) state 0x%x pending 0x%lx\n",
              tag, task->tgid, what, waited_ms, f->n_exiting, f->n_rtsig, f->first_tid, f->first_comm,
              f->first_state, f->first_pend);
}

/*
 * Called right before mattx_freeze_task_safely(), by both capture paths ("EXTRACT" = forward, "RETURN" = recall).
 * Never fails: the worst case is the old behaviour after gate_timeout_ms.
 */
static void mattx_gang_quiesce(struct task_struct *task, const char *tag)
{
    struct mattx_flux f;
    unsigned int waited = 0, next_log = MATTX_GATE_LOG_MS, quiet = 0;
    bool was_in_flux = false;

    if (!gate_timeout_ms || !mattx_task_capturable(task))
        return;

    for (;;) {
        bool flux = mattx_gang_flux(task, &f);

        if (f.why & MATTX_FLUX_GROUP_EXIT) {
            mattx_dbg("[GATE] %s PID %d: group exit in progress, not waiting\n", tag, task->tgid);
            return;
        }
        if (!mattx_task_capturable(task))
            return;

        if (!flux) {
            if (!was_in_flux)
                return;                 // quiet on the first look: zero cost
            if (++quiet >= MATTX_GATE_QUIET_POLLS) {
                mattx_dbg("[GATE] %s PID %d: gang settled after %u ms, capturing\n", tag, task->tgid, waited);
                return;
            }
        } else {
            quiet = 0;
            if (!was_in_flux) {
                was_in_flux = true;
                mattx_gang_flux_log(tag, "gang in flux, holding the capture", task, &f, waited);
            } else if (waited >= next_log) {
                mattx_gang_flux_log(tag, "still in flux", task, &f, waited);
                next_log += MATTX_GATE_LOG_MS;
            }
            if (waited >= gate_timeout_ms) {
                mattx_gang_flux_log(tag, "WARNING: still in flux, timeout, going ahead anyway", task, &f, waited);
                printk(KERN_WARNING "MattX: [GATE] %s PID %d still in flux after %u ms, capturing anyway\n",
                       tag, task->tgid, waited);
                return;
            }
        }
        msleep(MATTX_GATE_POLL_MS);
        waited += MATTX_GATE_POLL_MS;
    }
}

/*
 * 0042b: the same predicate on the FROZEN gang, log only (no behaviour change). If the gate let something through
 * (a thread started its teardown between the gate and the freeze), this line names the thread, so the microscope
 * can tell "gate too early" from "signal state lost for another reason".
 */
static void mattx_gang_flux_report(struct task_struct *task, const char *tag)
{
    struct task_struct *t;
    unsigned long shared;

    rcu_read_lock();
    shared = task->signal ? READ_ONCE(task->signal->shared_pending.signal.sig[0]) : 0;
    for_each_thread(task, t) {
        unsigned long own = READ_ONCE(t->pending.signal.sig[0]);
        bool ex = (READ_ONCE(t->flags) & PF_EXITING) || READ_ONCE(t->exit_state);

        if (ex || ((own | shared) & MATTX_GATE_RTSIG_MASK))
            mattx_dbg("[GATE] %s PID %d: after the freeze TID %d (%s) is %s%s state 0x%x pending 0x%lx shared 0x%lx -- NOT quiet, this state is not carried in the Blueprint\n",
                      tag, task->tgid, t->pid, t->comm, ex ? "exiting" : "",
                      ((own | shared) & MATTX_GATE_RTSIG_MASK) ? " with an RT signal pending" : "",
                      READ_ONCE(t->__state), own, shared);
    }
    rcu_read_unlock();
}

/*
 * 0041a/0041c: the FPU/SSE/AVX register image of a thread in the blueprint.
 *
 * The image is the raw XSAVE area of the task (fpstate->regs). It is carried COMPLETE or not at all: a truncated
 * image (the old 1024 byte buffer on an AVX-512 machine, fpstate->size 2440..2696) keeps an XSTATE_BV header that
 * claims components whose data was cut off, and the thread comes back with stale zmm16-31 -- glibc's EVEX
 * strlen()/memcpy() then work with garbage and the process dies without a single kernel message.
 *
 * 0041c: the images do not travel inside the fixed thread table (see struct mattx_fpu_ext_hdr in mattx.h): they are
 * collected in a scratch area at the end of the blueprint buffer (struct mattx_fpu_pack) and put behind the fd
 * table when the tables are complete.
 */
void mattx_fpu_pack_init(struct mattx_fpu_pack *p, void *scratch)
{
    p->base = scratch;
    p->used = sizeof(struct mattx_fpu_ext_hdr);
    p->count = 0;
}

void mattx_fpu_pack_add(struct mattx_fpu_pack *p, struct task_struct *t, const char *tag)
{
    struct fpu *fpu = MATTX_TASK_FPU(t);
    struct mattx_fpu_ext_ent ent;
    u32 fsize;
    u64 xstate_bv = 0, xcomp_bv = 0;
    u8 *img;

    if (!fpu || !fpu->fpstate)
        return;

    fsize = fpu->fpstate->size;
    if (fsize > MATTX_FPU_IMAGE_MAX || p->count >= MAX_GANG_THREADS ||
        p->used + sizeof(ent) + fsize > MATTX_FPU_EXT_MAX) {
        printk(KERN_ERR "MattX:[%s] FPU image of TID %d is %u bytes (limit %u per thread, %u threads): the FPU/AVX state of this thread is NOT carried\n",
               tag, t->pid, fsize, MATTX_FPU_IMAGE_MAX, p->count);
        return;
    }

    ent.tid = t->pid;
    ent.size = fsize;
    memcpy(p->base + p->used, &ent, sizeof(ent));
    img = p->base + p->used + sizeof(ent);
    memcpy(img, &fpu->fpstate->regs, fsize);
    p->used += sizeof(ent) + fsize;
    p->count++;

    // The XSAVE header (legacy area 512 bytes, then XSTATE_BV and XCOMP_BV) tells which components the image holds
    if (fsize >= 528) {
        memcpy(&xstate_bv, img + 512, sizeof(xstate_bv));
        memcpy(&xcomp_bv, img + 520, sizeof(xcomp_bv));
    }
    mattx_dbg("[%s] FPU capture TID %d: %u bytes (travels behind the blueprint), XSTATE_BV 0x%llx, XCOMP_BV 0x%llx\n",
              tag, t->pid, fsize, xstate_bv, xcomp_bv);
}

// Writes the extension header and moves the extension to dst (right behind the fd table). Returns its length.
size_t mattx_fpu_pack_place(struct mattx_fpu_pack *p, void *dst)
{
    struct mattx_fpu_ext_hdr hdr = { .magic = MATTX_FPU_EXT_MAGIC, .count = p->count };

    memcpy(p->base, &hdr, sizeof(hdr));
    memmove(dst, p->base, p->used);     // dst is below the scratch area: the tables never reach it
    return p->used;
}

// The image of the thread that had TID tid on the source node, or NULL. Every length is checked against the message.
static const u8 *mattx_fpu_ext_find(const struct mattx_migration_req *req, size_t req_len, u32 tid, u32 *size)
{
    const u8 *base = (const u8 *)req, *p, *end = base + req_len;
    struct mattx_fpu_ext_hdr hdr;
    struct mattx_fpu_ext_ent ent;
    size_t off;
    u32 i;

    off = sizeof(*req) + (size_t)req->vma_count * sizeof(struct mattx_vma_info)
          + (size_t)req->file_count * sizeof(struct mattx_vma_file)
          + (size_t)req->fdfile_count * sizeof(struct mattx_fd_file);
    if (off > req_len || req_len - off < sizeof(hdr))
        return NULL;
    memcpy(&hdr, base + off, sizeof(hdr));
    if (hdr.magic != MATTX_FPU_EXT_MAGIC || hdr.count > MAX_GANG_THREADS)
        return NULL;

    p = base + off + sizeof(hdr);
    for (i = 0; i < hdr.count; i++) {
        if ((size_t)(end - p) < sizeof(ent))
            return NULL;
        memcpy(&ent, p, sizeof(ent));
        p += sizeof(ent);
        if (ent.size > (size_t)(end - p))
            return NULL;
        if (ent.tid == tid) {
            *size = ent.size;
            return p;
        }
        p += ent.size;
    }
    return NULL;
}

/*
 * 0041a/0041c: put the captured FPU image of thread t_idx of the blueprint into the (frozen) task t. Returns true if
 * the register file of t was replaced.
 *
 * The image only goes in if it is a complete XSAVE area of THIS machine: same size, same format (compacted or
 * standard) and no component that this kernel does not manage. Anything else would be a partial overwrite with a
 * wrong header, and XRSTOR then either faults (the kernel kills the process with SIGSEGV on its way back to user
 * space) or loads stale registers. In that case the thread keeps the state it has and the mismatch is reported.
 */
bool mattx_fpu_restore(struct task_struct *t, const struct mattx_migration_req *req, size_t req_len, int t_idx, const char *tag)
{
    struct fpu *fpu = MATTX_TASK_FPU(t);
    struct fpstate *fps;
    unsigned int old_last_cpu;
    const u8 *img;
    u32 isize = 0, tid = req->threads[t_idx].tid;

    if (!fpu || !fpu->fpstate)
        return false;
    fps = fpu->fpstate;

    img = mattx_fpu_ext_find(req, req_len, tid, &isize);
    if (!img) {
        printk_ratelimited(KERN_WARNING "MattX:[%s] WARNING: the blueprint carries no FPU image of TID %u: FPU state NOT restored\n", tag, tid);
        return false;
    }

    if (isize != fps->size) {
        printk_ratelimited(KERN_WARNING "MattX:[%s] WARNING: FPU image of TID %u is %u bytes, the local fpstate is %u bytes (CPU features differ, or the image was truncated): FPU state NOT restored\n",
                           tag, tid, isize, fps->size);
        return false;
    }

    if (isize >= 528) {
        u64 img_bv, img_comp, loc_comp;

        memcpy(&img_bv, img + 512, sizeof(img_bv));
        memcpy(&img_comp, img + 520, sizeof(img_comp));
        memcpy(&loc_comp, (const u8 *)&fps->regs + 520, sizeof(loc_comp));

        // bit 63 of XCOMP_BV: compacted (XSAVEC/XSAVES) or standard layout -- the two are not interchangeable
        if (((img_comp ^ loc_comp) >> 63) & 1 || (img_bv & ~fps->xfeatures)) {
            printk_ratelimited(KERN_WARNING "MattX:[%s] WARNING: FPU image of TID %u does not fit this CPU (image XSTATE_BV 0x%llx XCOMP_BV 0x%llx, local XCOMP_BV 0x%llx, local xfeatures 0x%llx): FPU state NOT restored\n",
                               tag, tid, img_bv, img_comp, loc_comp, (u64)fps->xfeatures);
            return false;
        }
    }

    memcpy(&fps->regs, img, isize);

    // The image above went into the task's fpstate in MEMORY only. If this CPU still holds the old register file of
    // this task (fpu->last_cpu == this CPU and the task is still the owner of the FPU registers), the kernel skips
    // the reload on the way back to user space and the thread runs with STALE xmm/ymm registers (mattx#63: an
    // all-ones ymm stored into a pointer, strlen(-1)). Same as ptrace does after it has written a task's xstate:
    // invalidate, so the registers ARE reloaded.
    old_last_cpu = fpu->last_cpu;
    fpu->last_cpu = -1;
    mattx_dbg("[%s] FPU restore TID %d (remote TID %u): %u bytes, last_cpu was %u, task_cpu is %u -> register reload forced\n",
              tag, t->pid, tid, isize, old_last_cpu, task_cpu(t));
    return true;
}

/*
 * 0044: signal dispositions and blocked masks (see struct mattx_sig_ext_hdr in mattx.h).
 */

// Locks the sighand of t (the pattern of lock_task_sighand(), which is not exported). Returns NULL if t has none (it
// is gone); otherwise the caller holds rcu_read_lock() and sh->siglock and must call mattx_sigunlock().
static struct sighand_struct *mattx_siglock(struct task_struct *t, unsigned long *flags)
{
    struct sighand_struct *sh;

    rcu_read_lock();
    for (;;) {
        sh = rcu_dereference(t->sighand);
        if (!sh) {
            rcu_read_unlock();
            return NULL;
        }
        spin_lock_irqsave(&sh->siglock, *flags);
        if (likely(sh == rcu_access_pointer(t->sighand)))
            return sh;
        spin_unlock_irqrestore(&sh->siglock, *flags);
    }
}

static void mattx_sigunlock(struct sighand_struct *sh, unsigned long flags)
{
    spin_unlock_irqrestore(&sh->siglock, flags);
    rcu_read_unlock();
}

// Bit n-1 = signal n, like SigCgt / SigIgn in /proc/<pid>/status
static void mattx_sig_handler_masks(u64 handler, int i, u64 *caught, u64 *ignored)
{
    if (handler == (u64)(unsigned long)SIG_IGN)
        *ignored |= 1ULL << i;
    else if (handler != (u64)(unsigned long)SIG_DFL)
        *caught |= 1ULL << i;
}

void mattx_sig_pack_init(struct mattx_sig_pack *p)
{
    memset(p, 0, sizeof(*p));
}

void mattx_sig_pack_add(struct mattx_sig_pack *p, struct task_struct *t)
{
    if (p->count >= MAX_GANG_THREADS)
        return;
    p->tid[p->count] = t->pid;
    p->blocked[p->count] = READ_ONCE(t->blocked.sig[0]);
    p->count++;
}

// Writes the extension to dst (right behind the FPU extension). Returns its length, 0 if the sigaction table could not
// be read (the receiver then says so and leaves its own table alone).
size_t mattx_sig_pack_place(struct mattx_sig_pack *p, struct task_struct *task, void *dst, const char *tag)
{
    struct mattx_sig_ext_hdr hdr = { .magic = MATTX_SIG_EXT_MAGIC, .nthreads = p->count };
    struct mattx_sig_ext_act act;
    struct mattx_sig_ext_thr thr;
    struct sighand_struct *sh;
    unsigned long flags;
    u64 caught = 0, ignored = 0;
    u8 *out = dst;
    u32 i;

    BUILD_BUG_ON(_NSIG != MATTX_SIG_COUNT);

    sh = mattx_siglock(task, &flags);
    if (!sh) {
        printk(KERN_WARNING "MattX:[%s] PID %d has no sighand: its signal dispositions are NOT carried\n", tag, task->pid);
        return 0;
    }
    // The table goes straight into the message (a stack copy of the 64 entries would be 2 KB): dst is a plain kernel
    // buffer, writing into it under siglock does not sleep.
    memcpy(out, &hdr, sizeof(hdr));
    out += sizeof(hdr);
    for (i = 0; i < MATTX_SIG_COUNT; i++) {
        const struct k_sigaction *ka = &sh->action[i];

        act.handler  = (u64)(unsigned long)ka->sa.sa_handler;
        act.flags    = ka->sa.sa_flags;
        act.restorer = (u64)(unsigned long)ka->sa.sa_restorer;
        act.mask     = ka->sa.sa_mask.sig[0];
        memcpy(out, &act, sizeof(act));
        out += sizeof(act);
        mattx_sig_handler_masks(act.handler, i, &caught, &ignored);
    }
    mattx_sigunlock(sh, flags);

    for (i = 0; i < p->count; i++) {
        memset(&thr, 0, sizeof(thr));
        thr.tid = p->tid[i];
        thr.blocked = p->blocked[i];
        memcpy(out, &thr, sizeof(thr));
        out += sizeof(thr);
    }

    mattx_dbg("[SIGNAL] %s capture PID %d: dispositions carried: SigCgt 0x%016llx SigIgn 0x%016llx, blocked masks of %u thread(s)\n",
              tag, task->pid, caught, ignored, p->count);
    return (size_t)(out - (u8 *)dst);
}

// Finds the signal extension behind the FPU extension (every length is checked against the message). On success
// *hdr is its header and *body points at the action table; the thread entries follow it.
static bool mattx_sig_ext_find(const struct mattx_migration_req *req, size_t req_len, struct mattx_sig_ext_hdr *hdr, const u8 **body)
{
    const u8 *base = (const u8 *)req, *p, *end = base + req_len;
    struct mattx_fpu_ext_hdr fh;
    struct mattx_fpu_ext_ent ent;
    size_t off;
    u32 i;

    off = sizeof(*req) + (size_t)req->vma_count * sizeof(struct mattx_vma_info)
          + (size_t)req->file_count * sizeof(struct mattx_vma_file)
          + (size_t)req->fdfile_count * sizeof(struct mattx_fd_file);
    if (off > req_len || req_len - off < sizeof(fh))
        return false;
    memcpy(&fh, base + off, sizeof(fh));
    if (fh.magic != MATTX_FPU_EXT_MAGIC || fh.count > MAX_GANG_THREADS)
        return false;

    p = base + off + sizeof(fh);
    for (i = 0; i < fh.count; i++) {            // skip the FPU images
        if ((size_t)(end - p) < sizeof(ent))
            return false;
        memcpy(&ent, p, sizeof(ent));
        p += sizeof(ent);
        if (ent.size > (size_t)(end - p))
            return false;
        p += ent.size;
    }

    if ((size_t)(end - p) < sizeof(*hdr))
        return false;
    memcpy(hdr, p, sizeof(*hdr));
    p += sizeof(*hdr);
    if (hdr->magic != MATTX_SIG_EXT_MAGIC || hdr->nthreads > MAX_GANG_THREADS)
        return false;
    if ((size_t)(end - p) < MATTX_SIG_COUNT * sizeof(struct mattx_sig_ext_act) + (size_t)hdr->nthreads * sizeof(struct mattx_sig_ext_thr))
        return false;
    *body = p;
    return true;
}

/*
 * Puts the sigaction table of the source process into the process of task (all its threads share it). SIGKILL and
 * SIGSTOP keep their kernel defaults. The task is frozen here (stopped, about to be woken), so nobody is inside a
 * handler lookup that could see a half written entry; siglock is taken anyway.
 */
bool mattx_sig_restore_actions(struct task_struct *task, const struct mattx_migration_req *req, size_t req_len, const char *tag)
{
    struct mattx_sig_ext_hdr hdr;
    struct mattx_sig_ext_act a;
    struct sighand_struct *sh;
    unsigned long flags;
    const u8 *body;
    u64 before_cgt = 0, before_ign = 0, cgt = 0, ign = 0;
    int i;

    if (!mattx_sig_ext_find(req, req_len, &hdr, &body)) {
        printk_ratelimited(KERN_WARNING "MattX:[%s] WARNING: the blueprint carries no signal dispositions: the signal handlers of this process are NOT applied\n", tag);
        return false;
    }

    sh = mattx_siglock(task, &flags);
    if (!sh)
        return false;
    for (i = 0; i < MATTX_SIG_COUNT; i++) {
        struct k_sigaction *ka = &sh->action[i];
        int sig = i + 1;

        mattx_sig_handler_masks((u64)(unsigned long)ka->sa.sa_handler, i, &before_cgt, &before_ign);
        if (sig == SIGKILL || sig == SIGSTOP)
            continue;
        memcpy(&a, body + (size_t)i * sizeof(a), sizeof(a));
        ka->sa.sa_handler  = (__force __sighandler_t)(unsigned long)a.handler;
        ka->sa.sa_flags    = a.flags;
        ka->sa.sa_restorer = (__force __sigrestore_t)(unsigned long)a.restorer;
        ka->sa.sa_mask.sig[0] = a.mask & ~(sigmask(SIGKILL) | sigmask(SIGSTOP));
        mattx_sig_handler_masks(a.handler, i, &cgt, &ign);
    }
    mattx_sigunlock(sh, flags);

    mattx_dbg("[SIGNAL] %s PID %d: dispositions applied: SigCgt 0x%016llx -> 0x%016llx, SigIgn 0x%016llx -> 0x%016llx\n",
              tag, task->pid, before_cgt, cgt, before_ign, ign);
    return true;
}

// The blocked mask of the thread that had the TID req->threads[t_idx].tid on the source node.
bool mattx_sig_restore_thread(struct task_struct *t, const struct mattx_migration_req *req, size_t req_len, int t_idx, const char *tag)
{
    struct mattx_sig_ext_hdr hdr;
    struct mattx_sig_ext_thr thr;
    struct sighand_struct *sh;
    unsigned long flags;
    const u8 *body;
    u32 i, tid = req->threads[t_idx].tid;
    sigset_t old;

    if (!mattx_sig_ext_find(req, req_len, &hdr, &body))
        return false;

    body += MATTX_SIG_COUNT * sizeof(struct mattx_sig_ext_act);
    for (i = 0; i < hdr.nthreads; i++) {
        memcpy(&thr, body + (size_t)i * sizeof(thr), sizeof(thr));
        if (thr.tid != tid)
            continue;
        sh = mattx_siglock(t, &flags);
        if (!sh)
            return false;
        old = t->blocked;
        t->blocked.sig[0] = thr.blocked & ~(sigmask(SIGKILL) | sigmask(SIGSTOP));
        mattx_sigunlock(sh, flags);
        mattx_dbg("[SIGNAL] %s TID %d (remote TID %u): blocked mask 0x%016lx -> 0x%016llx\n",
                  tag, t->pid, tid, old.sig[0], thr.blocked & ~(sigmask(SIGKILL) | sigmask(SIGSTOP)));
        return true;
    }
    printk_ratelimited(KERN_WARNING "MattX:[%s] WARNING: the blueprint carries no blocked mask of TID %u\n", tag, tid);
    return false;
}

/*
 * 0062: the fd extension (see struct mattx_fd_ext_hdr in mattx.h).
 */

// Surrogate side: lists the ghost files of the Deputy orig_pid with the number the application uses, its close-on-exec
// flag (0087) and the number in the Deputy's table. The extension is always written, so the home node can tell an old
// sender from a clean table. Returns the length of the extension.
size_t mattx_fd_pack_place(struct task_struct *task, u32 orig_pid, void *dst, const char *tag)
{
    struct mattx_fd_ext_hdr hdr = { .magic = MATTX_FD_EXT_MAGIC, .count = 0 };
    u8 *base = dst;
    u32 n = 0;
    bool capped = false;

    BUILD_BUG_ON(sizeof(struct mattx_fd_ext_ent) != 8);

    if (task->files) {
        struct fdtable *fdt;
        unsigned int i;

        spin_lock(&task->files->file_lock);
        fdt = files_fdtable(task->files);
        for (i = 0; i < fdt->max_fds; i++) {
            struct file *f = rcu_dereference_raw(fdt->fd[i]);
            struct mattx_fake_fd_info *fi;
            struct mattx_fd_ext_ent e;

            if (!f || f->f_op != &mattx_fops)
                continue;
            fi = f->private_data;
            // remote_fd >= MATTX_MFS_FD_BASE is a MattXFS export slot, not a slot of the Deputy's table
            if (!fi || fi->orig_pid != orig_pid || fi->remote_fd >= MATTX_MFS_FD_BASE || i >= MATTX_MFS_FD_BASE)
                continue;
            if (n >= MAX_CARRY_FDS) {
                capped = true;
                break;
            }
            // 0087: EVERY ghost is listed, also one that keeps its number: its close-on-exec flag may have changed
            e.local_fd = i | (test_bit(i, fdt->close_on_exec) ? MATTX_FD_CLOEXEC : 0);
            e.remote_fd = fi->remote_fd;
            memcpy(base + sizeof(hdr) + (size_t)n * sizeof(e), &e, sizeof(e));
            mattx_dbg("[%s] 0062: ghost fd %u of the application is fd %u in the Deputy's table\n", tag, i, e.remote_fd);
            n++;
        }
        spin_unlock(&task->files->file_lock);
    }
    if (capped)
        printk(KERN_WARNING "MattX:[%s] more than %d ghost fds: the rest is NOT renumbered at home\n", tag, MAX_CARRY_FDS);

    hdr.count = n;
    memcpy(base, &hdr, sizeof(hdr));
    mattx_dbg("[%s] 0062: %u entries of the ghost fd table travel home\n", tag, n);
    return sizeof(hdr) + (size_t)n * sizeof(struct mattx_fd_ext_ent);
}

// Finds the fd extension: it follows the FPU extension, and the signal extension if there is one (every length is
// checked against the message). On success *hdr is its header and *body points at the entries.
// What follows the signal extension (the fd extension of a return, the epoll extension of a migration), or NULL
const u8 *mattx_ext_after_sig(const struct mattx_migration_req *req, size_t req_len)
{
    const u8 *base = (const u8 *)req, *p, *end = base + req_len;
    struct mattx_fpu_ext_hdr fh;
    struct mattx_fpu_ext_ent ent;
    struct mattx_sig_ext_hdr sh;
    size_t off;
    u32 i;

    off = sizeof(*req) + (size_t)req->vma_count * sizeof(struct mattx_vma_info)
          + (size_t)req->file_count * sizeof(struct mattx_vma_file)
          + (size_t)req->fdfile_count * sizeof(struct mattx_fd_file);
    if (off > req_len || req_len - off < sizeof(fh))
        return NULL;
    memcpy(&fh, base + off, sizeof(fh));
    if (fh.magic != MATTX_FPU_EXT_MAGIC || fh.count > MAX_GANG_THREADS)
        return NULL;

    p = base + off + sizeof(fh);
    for (i = 0; i < fh.count; i++) {            // skip the FPU images
        if ((size_t)(end - p) < sizeof(ent))
            return NULL;
        memcpy(&ent, p, sizeof(ent));
        p += sizeof(ent);
        if (ent.size > (size_t)(end - p))
            return NULL;
        p += ent.size;
    }

    if ((size_t)(end - p) < sizeof(sh))
        return NULL;
    memcpy(&sh, p, sizeof(sh));
    if (sh.magic == MATTX_SIG_EXT_MAGIC) {      // skip the signal extension (it is missing if the sigaction table was unreadable)
        size_t sig_len;

        if (sh.nthreads > MAX_GANG_THREADS)
            return NULL;
        sig_len = sizeof(sh) + MATTX_SIG_COUNT * sizeof(struct mattx_sig_ext_act) + (size_t)sh.nthreads * sizeof(struct mattx_sig_ext_thr);
        if ((size_t)(end - p) < sig_len)
            return NULL;
        p += sig_len;
    }
    return p;
}

static bool mattx_fd_ext_find(const struct mattx_migration_req *req, size_t req_len, struct mattx_fd_ext_hdr *hdr, const u8 **body)
{
    const u8 *end = (const u8 *)req + req_len, *p = mattx_ext_after_sig(req, req_len);

    if (!p)
        return false;
    if ((size_t)(end - p) < sizeof(*hdr))
        return false;
    memcpy(hdr, p, sizeof(*hdr));
    p += sizeof(*hdr);
    if (hdr->magic != MATTX_FD_EXT_MAGIC || hdr->count > MAX_CARRY_FDS)
        return false;
    if ((size_t)(end - p) < (size_t)hdr->count * sizeof(struct mattx_fd_ext_ent))
        return false;
    *body = p;
    return true;
}

/*
 * 0086: makes slot @top exist in @files, the fd table of a Deputy (the caller holds a reference). The kernel's own
 * expand_files() is not exported, so the table is borrowed and dup2() grows it. Numbers from MATTX_MFS_FD_BASE on
 * mean MattXFS files and are refused. May sleep.
 */
int mattx_files_grow(struct files_struct *files, u32 top)
{
    struct files_struct *saved;
    struct pt_regs regs;
    long tmp, ret = 0;
    u32 max_fds;

    spin_lock(&files->file_lock);
    max_fds = files_fdtable(files)->max_fds;
    spin_unlock(&files->file_lock);
    if (top < max_fds)
        return 0;
    if (top >= MATTX_MFS_FD_BASE || !real_sys_dup2 || !real_sys_epoll_create1)
        return -EMFILE;

    task_lock(current);
    saved = current->files;
    current->files = files;
    task_unlock(current);

    memset(&regs, 0, sizeof(regs));
    tmp = real_sys_epoll_create1(&regs);       // any file will do as the source of the dup2()
    if (tmp < 0) {
        ret = tmp;
    } else {
        if (tmp != top) {
            regs.di = tmp;
            regs.si = top;                     // beyond the table, so nothing is there
            ret = real_sys_dup2(&regs);
            if (ret >= 0)
                close_fd(top);
        }
        close_fd(tmp);
    }

    task_lock(current);
    current->files = saved;
    task_unlock(current);
    return ret < 0 ? ret : 0;
}

// 0087: one entry of the fd extension, the close-on-exec bit taken off local_fd
static bool mattx_fd_ent_read(const u8 *body, u32 k, struct mattx_fd_ext_ent *e)
{
    bool cloexec;

    memcpy(e, body + (size_t)k * sizeof(*e), sizeof(*e));
    cloexec = e->local_fd & MATTX_FD_CLOEXEC;
    e->local_fd &= ~MATTX_FD_CLOEXEC;
    return cloexec;
}

/*
 * Home node, the Deputy is stopped: moves the Deputy's files to the numbers the application uses. Entry k says "the file
 * the Deputy has at remote_fd is the application's fd local_fd". All the files are taken out of their old slots first,
 * then put into the new ones, so any permutation works (swaps, cycles). A file that is not there any more (its slot is
 * empty) is skipped. What sits in a target slot and is not one of the moved files is a number the application does
 * not know (it would have been closed by the application): it is closed, like dup2() does. A target beyond the
 * Deputy's table grows it first (0086). All or nothing: if one target still does not fit, nothing is moved and a
 * warning says so.
 * The Surrogate is gone and its ghost files are shielded, so nobody uses the old numbers any more.
 */
bool mattx_fd_restore_table(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len, const char *tag)
{
    struct mattx_fd_ext_hdr hdr;
    struct mattx_fd_ext_ent e;
    struct file **mv = NULL, **displaced = NULL;
    u8 *cx = NULL;
    const u8 *body;
    u32 k, moved = 0, missing = 0, closed = 0;
    bool ok = true;
    struct files_struct *files;
    u32 top = 0;

    if (!mattx_fd_ext_find(req, req_len, &hdr, &body)) {
        printk_ratelimited(KERN_WARNING "MattX:[%s] WARNING: the blueprint carries no fd table: the Deputy's fd numbers are NOT reconciled with the Surrogate's\n", tag);
        return false;
    }
    if (!hdr.count) {
        mattx_dbg("[%s] 0062: the fd numbers of the Surrogate and the Deputy agree, nothing to move\n", tag);
        return true;
    }
    if (!deputy->files)
        return false;

    // 0086: the Surrogate may use higher numbers than the Deputy's table has room for
    for (k = 0; k < hdr.count; k++) {
        mattx_fd_ent_read(body, k, &e);
        if (e.local_fd < MATTX_MFS_FD_BASE)
            top = max(top, e.local_fd);
    }
    task_lock(deputy);
    files = deputy->files;
    if (files)
        atomic_inc(&files->count);
    task_unlock(deputy);
    if (files && real_put_files_struct) {
        int err = mattx_files_grow(files, top);

        if (err)
            printk(KERN_WARNING "MattX:[%s] the Deputy's fd table could not be grown to fd %u (%d)\n", tag, top, err);
        real_put_files_struct(files);
    }

    mv = kcalloc(hdr.count, sizeof(*mv), GFP_KERNEL);
    displaced = kcalloc(hdr.count, sizeof(*displaced), GFP_KERNEL);
    cx = kzalloc(hdr.count, GFP_KERNEL);
    if (!mv || !displaced || !cx) {
        printk(KERN_WARNING "MattX:[%s] no memory for the fd table: the Deputy's fd numbers are NOT reconciled\n", tag);
        ok = false;
        goto out;
    }

    spin_lock(&deputy->files->file_lock);
    {
        struct fdtable *fdt = files_fdtable(deputy->files);

        // 1. look at every entry: all targets must fit, the files are noted (nothing is changed yet)
        for (k = 0; k < hdr.count && ok; k++) {
            cx[k] = mattx_fd_ent_read(body, k, &e);     // 0087: the flag the number has on the Surrogate
            if (e.local_fd >= fdt->max_fds || e.local_fd >= MATTX_MFS_FD_BASE || e.remote_fd >= MATTX_MFS_FD_BASE) {
                printk(KERN_WARNING "MattX:[%s] the application's fd %u does not fit the Deputy's fd table (%u slots): the fd numbers are NOT reconciled\n",
                       tag, e.local_fd, fdt->max_fds);
                ok = false;
                break;
            }
            if (e.remote_fd < fdt->max_fds)
                mv[k] = rcu_dereference_raw(fdt->fd[e.remote_fd]);
            if (!mv[k]) {
                missing++;
                mattx_dbg("[%s] 0062: the Deputy has no fd %u (the application's fd %u): skipped\n", tag, e.remote_fd, e.local_fd);
            }
        }

        if (ok) {
            // 2. take every file out of its old slot (the slot's reference goes with the file; a file listed twice gets one more)
            for (k = 0; k < hdr.count; k++) {
                mattx_fd_ent_read(body, k, &e);
                if (!mv[k])
                    continue;
                if (rcu_dereference_raw(fdt->fd[e.remote_fd]) == mv[k]) {
                    rcu_assign_pointer(fdt->fd[e.remote_fd], NULL);
                    mattx_files_put_slot_locked(deputy->files, e.remote_fd);
                } else {
                    get_file(mv[k]);        // the same slot was taken by an earlier entry
                }
            }
            // 3. put every file into the slot the application uses
            for (k = 0; k < hdr.count; k++) {
                mattx_fd_ent_read(body, k, &e);
                if (!mv[k])
                    continue;
                displaced[k] = rcu_dereference_raw(fdt->fd[e.local_fd]);
                rcu_assign_pointer(fdt->fd[e.local_fd], mv[k]);
                mattx_files_set_slot_locked(deputy->files, e.local_fd, cx[k]);
                if (e.local_fd != e.remote_fd)
                    moved++;
            }
        }
    }
    spin_unlock(&deputy->files->file_lock);

    if (ok) {
        for (k = 0; k < hdr.count; k++) {
            mattx_fd_ent_read(body, k, &e);
            if (!mv[k])
                continue;
            mattx_dbg("[%s] 0062: Deputy fd %u -> %u (the application's number)%s\n", tag, e.remote_fd, e.local_fd,
                      displaced[k] ? ", a file the application does not know was closed there" : "");
            if (displaced[k]) {
                fput(displaced[k]);         // outside the lock
                closed++;
            }
        }
        mattx_dbg("[%s] 0062: %u fd(s) of the Deputy renumbered, %u not there, %u stale file(s) closed\n", tag, moved, missing, closed);
    }
out:
    kfree(mv);
    kfree(displaced);
    kfree(cx);
    return ok;
}

static void mattx_do_capture_and_send_state(struct task_struct *task, int target_node) {
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    struct mattx_migration_req *req;
    struct mattx_fpu_pack fpupack;              // 0041c
    struct mattx_sig_pack sigpack;              // 0044
    const struct cred *cred; 
    size_t max_payload_size;
    size_t actual_payload_size;
    int vma_count = 0;
    bool vma_overflow = false;                  // 0046a: more VMAs than the blueprint can carry
    int fd_bad = -1;                            // 0048a: the first open fd that cannot be carried (>= MATTX_MFS_FD_BASE), -1 = none
    int file_count = 0;                         // 0032: file mappings that go as "map this file" instead of pages
    struct mattx_vma_file *files = NULL;
    char *pathbuf = NULL;
    unsigned char rip_buf[8] = {0}; 

    is_returning = false; 

    if (!mattx_task_capturable(task)) {
        printk(KERN_WARNING "MattX:[EXTRACT] PID %d (%s) has already exited, nothing to migrate.\n", task->pid, task->comm);
        return;
    }

    // 0109: nothing is frozen yet, the process just stays here
    {
        pid_t filtered = mattx_seccomp_thread(task);

        if (filtered) {
            printk_ratelimited(KERN_WARNING "MattX:[EXTRACT] Migration of PID %d (%s) REFUSED: thread %d has a seccomp filter, which cannot be carried to another node.\n",
                               task->pid, task->comm, filtered);
            return;
        }
    }

    // 0151: nothing is frozen yet, the process just stays here
    {
        const char *why = mattx_identity_refusal(task);

        if (why) {
            printk_ratelimited(KERN_WARNING "MattX:[EXTRACT] Migration of PID %d (%s) REFUSED: %s, which cannot be carried to another node.\n",
                               task->pid, task->comm, why);
            return;
        }
    }

    max_payload_size = sizeof(struct mattx_migration_req) + (MAX_VMAS * sizeof(struct mattx_vma_info))
                       + (MAX_FILE_VMAS * sizeof(struct mattx_vma_file))       // 0032: file table behind vmas[]
                       + (MAX_CARRY_FDS * sizeof(struct mattx_fd_file))              // 0035: fd table behind the file table
                       + MATTX_SIG_EXT_MAX                                     // 0044: the signal extension behind the FPU extension
                       + MATTX_EP_EXT_MAX                                      // 0082: the epoll extension behind the signal extension
                       + MATTX_FPU_EXT_MAX;                                    // 0041c: the FPU extension behind everything (its scratch area is the end of the buffer)
    
    // FIX: Use kvzalloc to prevent fragmentation failures!
    req = kvzalloc(max_payload_size, GFP_KERNEL);
    if (!req) return;
    mattx_fpu_pack_init(&fpupack, (char *)req + max_payload_size - MATTX_FPU_EXT_MAX);
    mattx_sig_pack_init(&sigpack);

    mattx_dbg("[EXTRACT] Initiating state capture for PID %d (%s)...\n", task->pid, task->comm);

    // 0042a: let a gang in pthread_cancel/join teardown settle first.
    mattx_gang_quiesce(task, "EXTRACT");

    // Use the Jedi Master Pivot!
    mattx_freeze_task_safely(task);

    // Snapshot OUR (SOURCE) CLOCK_MONOTONIC right at freeze time. See the
    // comment on monotonic_at_freeze in mattx.h -- this is what lets the
    // target node correct a stale absolute clock_nanosleep() deadline
    // after Awakening.
    req->monotonic_at_freeze = ktime_get_ns();

    req->orig_pid = task->pid;

    // Pass the Home Node and Feature Flag to the Stub! ---
    req->home_node = my_node_id;
    task_lock(task);        // 0137: the namespace its SysV segments live in
    if (task->nsproxy)
        req->ipc_ns = task->nsproxy->ipc_ns->ns.inum;
    task_unlock(task);
    req->mattxfs_enabled = config_mattxfs_enabled ? 1 : 0;
    req->local_libs = config_hpc_local_libs ? 1 : 0;      // MattXFS mode: the stub binds the local library trees (HPC fast path)
    // Pack the DFSA path into the Blueprint! ---
    strscpy_pad(req->dfsa_dir, config_dfsa_dir, sizeof(req->dfsa_dir));
    mattx_pack_cwd(task, req->cwd, sizeof(req->cwd));     // 0094
    mattx_pack_rlimits(task, req);                        // 0105

    cred = get_task_cred(task);
    if (cred) {
        req->uid = from_kuid(&init_user_ns, cred->uid);
        req->gid = from_kgid(&init_user_ns, cred->gid);
        mattx_pack_identity(cred, &req->identity);          // 0151
        put_cred(cred); 
        mattx_dbg("[EXTRACT] Captured Identity -> UID: %u, GID: %u\n", req->uid, req->gid);
    }

    get_task_comm(req->comm, task);
    mattx_dbg("[EXTRACT] Captured process name: '%s'\n", req->comm);

    // --- RESTORED: Extract Open File Descriptors ---
    req->fd_count = 0;
    if (task->files) {
        spin_lock(&task->files->file_lock);
        struct fdtable *fdt = files_fdtable(task->files);
        int i;
        for (i = 0; i < fdt->max_fds; i++) {
            if (rcu_dereference_raw(fdt->fd[i]) == NULL)
                continue;
            if (i >= MATTX_MFS_FD_BASE || req->fd_count >= MAX_CARRY_FDS) {
                fd_bad = i;             // 0048a: never truncate silently (the missing fds were a silent death), see below
                break;
            }
            req->open_fds[req->fd_count++] = i | (test_bit(i, fdt->close_on_exec) ? MATTX_FD_CLOEXEC : 0);   // 0087
        }
        spin_unlock(&task->files->file_lock);
        mattx_dbg("[EXTRACT] Captured %u open File Descriptors.\n", req->fd_count);
    }

    if (fd_bad >= 0) {                          // 0048a: refuse instead of migrating a process with lost fds
        struct task_struct *th;

        printk(KERN_ERR "MattX:[EXTRACT] FATAL: Process %d (%s) holds fd %d, but only the fd numbers 0..%d can be carried (%d fds so far; numbers from %d on are the MattXFS export slots)! Migration REFUSED, nothing was changed: waking PID %d (and its gang) back up.\n",
               task->pid, task->comm, fd_bad, MATTX_MFS_FD_BASE - 1, req->fd_count, MATTX_MFS_FD_BASE, task->pid);
        kvfree(req);
        rcu_read_lock();
        for_each_thread(task, th)
            mattx_wake(th);           // the same thaw as the failed blueprint send (mattx#17) and 0046a
        rcu_read_unlock();
        return;
    }

    // --- GANG EXTRACTION (race-safe against lazily-created threads) ---
    struct task_struct *threads[MAX_GANG_THREADS];
    int t_count = 0;
    int frozen_count = 0;
    struct task_struct *t;

    // Runtimes like GROMACS/OpenMP can lazily create additional thread
    // teams at MULTIPLE points throughout a run (e.g. separate teams for
    // PME vs. neighbor-search/pairlist construction, each formed only on
    // first use of that code path, not just once at startup) -- if such a
    // thread appears after we've already snapshotted the thread list but
    // before the VMA walk below, whatever memory it allocates would
    // silently be missing from the blueprint (see docs/BUGS.md BUG-008:
    // real crashes were traced to exactly this -- a live thread executing
    // real code against a heap address that simply didn't exist in any
    // captured VMA, or a freshly-started gomp worker thread jumping through
    // an uninitialized dispatch pointer). Keep re-scanning for_each_thread
    // and freezing anything new, and require several CONSECUTIVE quiet
    // scans (with a short sleep between each) before concluding the thread
    // group has genuinely settled -- a single quiet scan isn't enough
    // evidence, since a thread's clone() can still be in flight and not
    // yet visible for a few scans in a row.
    int stabilize_retries = 200;
    int stable_scans = 0;
    #define MATTX_REQUIRED_STABLE_SCANS 5
    do {
        int before_count = t_count;
        rcu_read_lock();
        for_each_thread(task, t) {
            bool already_have = false;
            for (int j = 0; j < t_count; j++) {
                if (threads[j] == t) { already_have = true; break; }
            }
            if (!already_have && t_count < MAX_GANG_THREADS) {
                get_task_struct(t);
                threads[t_count++] = t;
            }
        }
        rcu_read_unlock();

        for (int i = frozen_count; i < t_count; i++) {
            if (threads[i] != task) mattx_freeze_gang_member(threads[i]); // Mother is already frozen
        }
        frozen_count = t_count;

        if (t_count == before_count) {
            stable_scans++;
            msleep(20);
        } else {
            stable_scans = 0;
        }
    } while (stable_scans < MATTX_REQUIRED_STABLE_SCANS && --stabilize_retries > 0);

    mattx_gang_flux_report(task, "EXTRACT");   // 0042b (log only)
    req->thread_count = t_count;
    bool gone = false;
    for (int i = 0; i < t_count; i++) {
        // A thread can still exit while we freeze/scan the gang; its stack (and so its
        // pt_regs) is then gone. Give up on the whole capture if any thread has lost it:
        // a blueprint without that thread is wrong. (The stack is freed only after the
        // task has fully died, long after PF_EXITING is set, and the threads are frozen,
        // so checking right before the copy is enough; put_task_stack() is not exported
        // to modules, so the stack cannot be pinned.)
        if (gone || !mattx_task_capturable(threads[i])) {
            gone = true;
            put_task_struct(threads[i]);
            continue;
        }
        req->threads[i].tid = threads[i]->pid;
        mattx_pack_task_state(threads[i], req, i);      // 0108
        struct pt_regs *t_regs = task_pt_regs(threads[i]);
        if (t_regs) {
            memcpy(&req->threads[i].regs, t_regs, sizeof(struct pt_regs));
            req->threads[i].fsbase = threads[i]->thread.fsbase;
            req->threads[i].gsbase = threads[i]->thread.gsbase;
            
            // Capture the Futex Pointers! ---
            req->threads[i].clear_child_tid = (uint64_t)threads[i]->clear_child_tid;
            req->threads[i].set_child_tid   = (uint64_t)threads[i]->set_child_tid;

            // Capture FPU/SSE/AVX state! pt_regs alone is only the
            // general-purpose registers -- XMM/YMM/x87 live in the task's
            // separate fpu.fpstate buffer. threads[i] is guaranteed frozen
            // by this point (either just above, or already via the Mother
            // freeze earlier in this function), so its FPU context is
            // safely resident in memory, not live in hardware registers.
            mattx_fpu_pack_add(&fpupack, threads[i], "EXTRACT");
            mattx_sig_pack_add(&sigpack, threads[i]);      // 0044: blocked mask (the dispositions are per process)

            if (threads[i] == task && access_process_vm(task, t_regs->ip, rip_buf, 8, FOLL_FORCE) == 8) {
                mattx_dbg("[DEBUG] Mother Source RIP (0x%lx) contains: %8ph\n", (unsigned long)t_regs->ip, rip_buf);
            }
        }
        put_task_struct(threads[i]);
    }
    if (gone) {
        printk(KERN_WARNING "MattX:[EXTRACT] PID %d exited while it was being captured, migration aborted.\n", task->pid);
        kvfree(req);
        mattx_wake(task); // undo the SIGSTOP fallback of the drainer, if it was used
        return;
    }
    mattx_dbg("[EXTRACT] Packed %d threads into the Gang Blueprint!\n", t_count);

    mm = task->mm;
    if (mm) {
        req->arg_start = mm->arg_start;
        req->arg_end = mm->arg_end;
        req->start_brk = mm->start_brk; // Capture Heap Start
        req->brk = mm->brk;             // Capture Heap End
        req->vdso_addr = (uint64_t)mm->context.vdso; // Capture the vDSO!

        files = kvcalloc(MAX_FILE_VMAS, sizeof(*files), GFP_KERNEL);   // 0033: ~147 KB, heap (kvcalloc survives fragmentation), never the stack
        pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);       // both can fail: then every mapping simply stays on the page push
        mmap_read_lock(mm);
        VMA_ITERATOR(vmi, mm, 0);
        for_each_vma(vmi, vma) {
            if (vma_count >= MAX_VMAS) {
                // 0046a: the walk is in ascending address order, so a truncated list loses the HIGHEST VMAs: the stack,
                // vvar and vdso. The Surrogate then died on its first access to the stack (212 ping-pongs, MAX_VMAS
                // reached). A migration with a truncated blueprint is never useful: refuse it below.
                vma_overflow = true;
                break;
            }
            req->vmas[vma_count].vm_start = vma->vm_start;
            req->vmas[vma_count].vm_end = vma->vm_end;
            req->vmas[vma_count].vm_flags = vma->vm_flags;

            // The DSM Detector ---
            req->vmas[vma_count].is_shm = 0;
            req->vmas[vma_count].shmid = 0;
            if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                    req->vmas[vma_count].is_shm = 1;
                    req->vmas[vma_count].shmid = (u32)vma->vm_file->f_inode->i_ino; // Use inode as unique ID!
                    mattx_dbg("[EXTRACT] Found System V SHM Segment at 0x%lx (ID: %u)\n", vma->vm_start, req->vmas[vma_count].shmid);
                }
            }
                        
            // 0032: a big read-only file mapping is not sent as pages, the target maps the file itself
            req->vmas[vma_count].is_file = 0;
            req->vmas[vma_count].file_idx = 0;
            if (!req->vmas[vma_count].is_shm && files && pathbuf && file_count < MAX_FILE_VMAS &&
                mattx_vma_is_file_candidate(vma, pathbuf, &files[file_count])) {
                req->vmas[vma_count].is_file = 1;
                req->vmas[vma_count].file_idx = file_count;
                mattx_dbg("[EXTRACT] File mapping 0x%lx-0x%lx: '%s' offset %llu size %llu: sent as a file, not as pages\n",
                          vma->vm_start, vma->vm_end, files[file_count].path,
                          (unsigned long long)files[file_count].pgoff, (unsigned long long)files[file_count].size);
                file_count++;
            }

            vma_count++;
        }
        mmap_read_unlock(mm);

        if (vma_overflow) {                     // 0046a: refuse instead of migrating a truncated blueprint
            struct task_struct *th;

            printk(KERN_ERR "MattX:[EXTRACT] FATAL: Process %d (%s) has %d VMAs, more than MAX_VMAS (%d)! Migration REFUSED, nothing was changed: waking PID %d (and its gang) back up.\n",
                   task->pid, task->comm, mm->map_count, MAX_VMAS, task->pid);
            kvfree(files);
            kfree(pathbuf);
            kvfree(req);
            rcu_read_lock();
            for_each_thread(task, th)
                mattx_wake(th);       // the same thaw as the failed blueprint send (mattx#17)
            rcu_read_unlock();
            return;
        }
    }
    
    req->vma_count = vma_count;
    req->file_count = file_count;
    if (file_count)
        memcpy(&req->vmas[vma_count], files, file_count * sizeof(*files));
    kvfree(files);
    kfree(pathbuf);

    // 0035: inherited fds of big files below DFSA_DIR: the target opens them itself (table behind the file table)
    req->fdfile_count = fd_rebind ? mattx_collect_fd_files(task, (struct mattx_fd_file *)((char *)&req->vmas[vma_count] +
                                               (size_t)file_count * sizeof(struct mattx_vma_file))) : 0;
    mattx_dbg("[EXTRACT] %u of %u fds go as 'open it again at the target' (the others stay proxies)\n", req->fdfile_count, req->fd_count);
    {   // 0118: directories go into the same table, behind the files (group = own index, see the import)
        struct mattx_fd_file *tab = (struct mattx_fd_file *)((char *)&req->vmas[vma_count] +
                                    (size_t)file_count * sizeof(struct mattx_vma_file));
        int k, dirs = mattx_collect_dir_fds(task, tab + req->fdfile_count, MAX_CARRY_FDS - (int)req->fdfile_count);

        for (k = 0; k < dirs; k++)
            tab[req->fdfile_count + k].group = req->fdfile_count + k;
        req->fdfile_count += dirs;
    }

    actual_payload_size = sizeof(struct mattx_migration_req) + (vma_count * sizeof(struct mattx_vma_info))
                          + (file_count * sizeof(struct mattx_vma_file))
                          + (req->fdfile_count * sizeof(struct mattx_fd_file));

    // 0041c: the FPU images go right behind the fd table: the stub is never sent them (its length comes from the counts)
    actual_payload_size += mattx_fpu_pack_place(&fpupack, (char *)req + actual_payload_size);
    mattx_dbg("[EXTRACT] %u FPU image(s) travel behind the blueprint, message is %zu bytes\n", fpupack.count, actual_payload_size);

    // 0044: the signal dispositions and blocked masks go right behind the FPU images (the stub is never sent them)
    actual_payload_size += mattx_sig_pack_place(&sigpack, task, (char *)req + actual_payload_size, "EXTRACT");

    // 0082: the epoll instances that move to the target (the stub is never sent them either)
    actual_payload_size += mattx_ep_pack_place(task, (char *)req + actual_payload_size, "EXTRACT");

    // FIX: Use kvfree and kvmalloc!
    if (local_migration_req) kvfree(local_migration_req);
    local_migration_req = kvmalloc(actual_payload_size, GFP_KERNEL);
    if (local_migration_req) memcpy(local_migration_req, req, actual_payload_size);
    
    if (migrating_task) put_task_struct(migrating_task);
    get_task_struct(task);
    migrating_task = task;
    migrating_target_node = target_node;

    if (cluster_map[target_node]) {
        int send_ret;
        mattx_dbg("[MIGRATE] Sending blueprint to Node %d. Waiting for READY signal...\n", target_node);
        mutex_lock(&mig_out_abort_lock);        // 0153
        mig_out_pid = task->pid;
        mutex_unlock(&mig_out_abort_lock);
        mig_out_inflight = true;
        send_ret = mattx_comm_send(cluster_map[target_node], MATTX_MSG_MIGRATE_REQ, req, actual_payload_size);
        if (send_ret < 0) {
            mig_out_inflight = false;
            // mattx#17: the Mother and Gang were already frozen (SIGSTOP'd
            // at the user-space boundary) above, in anticipation of a
            // successful hand-off. If the send itself fails -- e.g.
            // against a stale/dead link right after the target node
            // restarted its mattx service -- there was previously NO
            // recovery path anywhere in mattx_migr.c/mattx_comm.c, so the
            // process stayed frozen (STAT=T) forever. Confirmed via kdump
            // on the lab cluster: "MattX:[COMM] Network send failed!
            // (ret: -32)" (EPIPE) logged here, immediately followed by
            // total silence and a permanently stuck migtest. Thaw
            // everyone back to running instead of abandoning them frozen.
            printk(KERN_ERR "MattX:[MIGRATE] Blueprint send to Node %d failed (%d)! Aborting migration, waking PID %d (and %d gang thread(s)) back up.\n",
                   target_node, send_ret, task->pid, t_count);
            for (int i = 0; i < t_count; i++) {
                mattx_wake(threads[i]);
            }
        }
    } else {
        printk(KERN_ERR "MattX:[MIGRATE] Node %d has no active link! Aborting migration, waking PID %d (and %d gang thread(s)) back up.\n",
               target_node, task->pid, t_count);
        for (int i = 0; i < t_count; i++) {
            mattx_wake(threads[i]);
        }
    }
    kvfree(req); // FIX: Use kvfree!
}

static void mattx_do_capture_and_return_state(struct task_struct *task, u32 orig_pid, int target_node) {
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    struct mattx_migration_req *req;
    struct mattx_fpu_pack fpupack;              // 0041c
    struct mattx_sig_pack sigpack;              // 0044
    size_t max_payload_size;
    size_t actual_payload_size;
    int vma_count = 0;
    bool vma_overflow = false;                  // 0046a: more VMAs than the blueprint can carry
    struct mattx_own_range *own_buf = NULL;     // 0046b: [0, MAX_OWN_RANGES) the stub-own ranges, then the pieces scratch
    struct mattx_own_range *own = NULL;
    struct mattx_own_range *pieces = NULL;
    int own_n = 0;
    unsigned long own_skipped_kb = 0;

    is_returning = true; 

    // Lock the process so RPC workers don't wake it up! ---
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == task->pid) {
            guest_registry[i].is_migrating = true;
            break;
        }
    }
    spin_unlock(&guest_lock);  
      
    max_payload_size = sizeof(struct mattx_migration_req) + (MAX_VMAS * sizeof(struct mattx_vma_info))
                       + (MAX_CARRY_FDS * sizeof(struct mattx_fd_file))              // 0035: offsets of the files opened here, behind vmas[]
                       + MATTX_SIG_EXT_MAX                                     // 0044: the signal extension behind the FPU extension
                       + MATTX_FD_EXT_MAX                                      // 0062: the fd extension behind the signal extension
                       + MATTX_EFD_EXT_MAX                                     // 0089: the eventfd extension behind the fd extension
                       + MATTX_SK_EXT_MAX                                      // 0090: the socketpair extension behind that
                       + MATTX_EPR_EXT_MAX                                     // 0084: the epoll extension behind that
                       + MATTX_FPU_EXT_MAX;                                    // 0041c: the FPU extension behind everything (its scratch area is the end of the buffer)
    
    // FIX: Use kvzalloc!
    req = kvzalloc(max_payload_size, GFP_KERNEL);
    if (!req) return;
    mattx_fpu_pack_init(&fpupack, (char *)req + max_payload_size - MATTX_FPU_EXT_MAX);
    mattx_sig_pack_init(&sigpack);

    mattx_dbg("[EXTRACT] Initiating RETURN state capture for Surrogate PID %d...\n", task->pid);

    // 0042a: let a gang in pthread_cancel/join teardown settle first.
    mattx_gang_quiesce(task, "RETURN");

    // Use the Jedi Master Pivot!
    mattx_freeze_task_safely(task);

    if (mattx_seccomp_thread(task))     // 0109: installed while the process was away
        printk(KERN_WARNING "MattX:[RETURN] WARNING: PID %d (%s) installed a seccomp filter on this node. It CANNOT be carried: the process runs WITHOUT it after the recall.\n",
               task->pid, task->comm);

    // Snapshot OUR (SOURCE, i.e. the Remote node the Surrogate is
    // returning FROM) CLOCK_MONOTONIC right at freeze time -- same
    // reasoning as the forward-migration capture above.
    req->monotonic_at_freeze = ktime_get_ns();

    req->orig_pid = orig_pid;

    // Pass the Home Node and Feature Flag to the Stub! ---
    req->home_node = my_node_id;
    req->mattxfs_enabled = config_mattxfs_enabled ? 1 : 0;
    req->local_libs = config_hpc_local_libs ? 1 : 0;      // MattXFS mode: the stub binds the local library trees (HPC fast path)
    // Pack the DFSA path into the Blueprint! ---
    strscpy_pad(req->dfsa_dir, config_dfsa_dir, sizeof(req->dfsa_dir));

    // --- The "Lazy Oracle" Nametag Capture! ---
    get_task_comm(req->comm, task);
    mattx_dbg("[EXTRACT] Captured RETURN process name: '%s'\n", req->comm);

    // --- GANG RETURN EXTRACTION (race-safe against lazily-created threads) ---
    struct task_struct *threads[MAX_GANG_THREADS];
    int t_count = 0;
    int frozen_count = 0;
    struct task_struct *t;

    // See the matching comment in mattx_capture_and_send_state() above --
    // keep re-scanning for_each_thread and freezing anything new, and
    // require several CONSECUTIVE quiet scans (with a short sleep between
    // each) before concluding the thread group has genuinely settled.
    int stabilize_retries = 200;
    int stable_scans = 0;
    do {
        int before_count = t_count;
        rcu_read_lock();
        for_each_thread(task, t) {
            bool already_have = false;
            for (int j = 0; j < t_count; j++) {
                if (threads[j] == t) { already_have = true; break; }
            }
            if (!already_have && t_count < MAX_GANG_THREADS) {
                get_task_struct(t);
                threads[t_count++] = t;
            }
        }
        rcu_read_unlock();

        for (int i = frozen_count; i < t_count; i++) {
            if (threads[i] != task) mattx_freeze_gang_member(threads[i]); // Mother is already frozen
        }
        frozen_count = t_count;

        if (t_count == before_count) {
            stable_scans++;
            msleep(20);
        } else {
            stable_scans = 0;
        }
    } while (stable_scans < MATTX_REQUIRED_STABLE_SCANS && --stabilize_retries > 0);

    mattx_gang_flux_report(task, "RETURN");    // 0042b (log only)
    req->thread_count = t_count;
    bool gone = false;
    for (int i = 0; i < t_count; i++) {
        // Same as the forward capture (mattx#37): a gang thread that exited while the gang
        // was frozen/scanned has no kernel stack left, task_pt_regs() would read 0x3f48.
        // Recalling a Surrogate that is being killed (e.g. MattX unloaded under it) hit this.
        if (gone || !mattx_task_capturable(threads[i])) {
            gone = true;
            put_task_struct(threads[i]);
            continue;
        }
        req->threads[i].tid = threads[i]->pid;
        mattx_pack_task_state(threads[i], req, i);      // 0108
        struct pt_regs *t_regs = task_pt_regs(threads[i]);
        if (t_regs) {
            memcpy(&req->threads[i].regs, t_regs, sizeof(struct pt_regs));

            // --- The "Lazy Oracle" TLS Capture! ---
            req->threads[i].fsbase = threads[i]->thread.fsbase;
            req->threads[i].gsbase = threads[i]->thread.gsbase;

            // Capture the Futex Pointers on Return! ---
            req->threads[i].clear_child_tid = (uint64_t)threads[i]->clear_child_tid;
            req->threads[i].set_child_tid   = (uint64_t)threads[i]->set_child_tid;

            // Capture FPU/SSE/AVX state on return! See the forward-path
            // capture above for why this is needed.
            mattx_fpu_pack_add(&fpupack, threads[i], "RETURN");
            mattx_sig_pack_add(&sigpack, threads[i]);      // 0044: blocked mask (the dispositions are per process)
        }
        put_task_struct(threads[i]);
    }
    if (gone) {
        printk(KERN_WARNING "MattX:[EXTRACT] PID %d exited while it was being captured, recall aborted.\n", task->pid);
        kvfree(req);
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == task->pid) {
                guest_registry[i].is_migrating = false;
                break;
            }
        }
        spin_unlock(&guest_lock);
        mattx_wake(task); // undo the SIGSTOP fallback of the drainer, if it was used
        return;
    }
    mattx_dbg("[EXTRACT] Packed %d threads into the Return Blueprint!\n", t_count);


    mm = task->mm;
    if (mm) {
        req->arg_start = mm->arg_start;
        req->arg_end = mm->arg_end;
        req->start_brk = mm->start_brk; // Capture Heap Start
        req->brk = mm->brk;             // Capture Heap End
        req->vdso_addr = (uint64_t)mm->context.vdso; // Capture the vDSO!

        // --- 0046b (issue #85): THE STUB OWNS ITS MAPPINGS ---
        // The Surrogate mm also holds the mappings of the stub itself (libc, ld.so, libnl, heap, stack...): they are not
        // the app's memory and must not go home (every recall used to add ~10 VMAs / 2.4 MB to the Deputy). They were
        // recorded at import; they are subtracted below at RANGE level (anonymous rwx VMAs merge, a VMA can be a mix).
        // The copy is made BEFORE mmap_lock: guest_lock is a spinlock. No memory: the old behaviour (ship everything).
        own_buf = kmalloc_array(2 * MAX_OWN_RANGES + 1, sizeof(*own_buf), GFP_KERNEL);
        if (own_buf) {
            own = own_buf;
            pieces = own_buf + MAX_OWN_RANGES;
            own_n = mattx_guest_copy_own_ranges(task->pid, own, MAX_OWN_RANGES);
        } else {
            printk(KERN_WARNING "MattX:[EXTRACT] Out of memory: the stub-own mappings of PID %d are NOT subtracted, they travel home\n", task->pid);
        }

        mmap_read_lock(mm);
        VMA_ITERATOR(vmi, mm, 0);
        for_each_vma(vmi, vma) {
            struct mattx_own_range whole = { vma->vm_start, vma->vm_end };
            struct mattx_own_range *pc = pieces ? pieces : &whole;
            int np = 1;

            if (pieces) {
                np = mattx_range_subtract(vma->vm_start, vma->vm_end, own, own_n, pieces, MAX_OWN_RANGES + 1);
                if (np > MAX_OWN_RANGES + 1) np = MAX_OWN_RANGES + 1;   // cannot happen: at most own_n + 1 pieces
            }

            for (int pi = 0; pi < np; pi++) {
                if (vma_count >= MAX_VMAS) {
                    vma_overflow = true;        // 0046a: see the forward path, a truncated list loses the highest VMAs
                    break;
                }
                req->vmas[vma_count].vm_start = pc[pi].start;
                req->vmas[vma_count].vm_end = pc[pi].end;
                req->vmas[vma_count].vm_flags = vma->vm_flags;

                // The DSM Detector ---
                req->vmas[vma_count].is_shm = 0;
                req->vmas[vma_count].shmid = 0;
                if (vma->vm_file && vma->vm_file->f_path.dentry->d_name.name) {
                    if (strncmp(vma->vm_file->f_path.dentry->d_name.name, "SYSV", 4) == 0) {
                        req->vmas[vma_count].is_shm = 1;
                        req->vmas[vma_count].shmid = (u32)vma->vm_file->f_inode->i_ino; // Use inode as unique ID!
                        mattx_dbg("[EXTRACT] Found System V SHM Segment at 0x%lx (ID: %u)\n", pc[pi].start, req->vmas[vma_count].shmid);
                    }
                }

                vma_count++;
            }
            if (vma_overflow) break;

            // what the own ranges took out of this VMA stays here
            {
                unsigned long kept = 0;

                for (int pi = 0; pi < np; pi++) kept += pc[pi].end - pc[pi].start;
                own_skipped_kb += (vma->vm_end - vma->vm_start - kept) >> 10;
            }
        }
        mmap_read_unlock(mm);
        kfree(own_buf);
        own_buf = NULL;
        mattx_dbg("[EXTRACT] 0046b: %d stub-own ranges: %lu KB of stub mappings stay on this node, %d VMAs go home\n",
                  own_n, own_skipped_kb, vma_count);

        if (vma_overflow) {                     // 0046a: refuse the recall instead of sending a truncated blueprint
            struct task_struct *th;

            printk(KERN_ERR "MattX:[EXTRACT] FATAL: Surrogate %d (%s) has %d VMAs, more than MAX_VMAS (%d)! Recall REFUSED, the process keeps running here: waking PID %d (and its gang) back up.\n",
                   task->pid, task->comm, mm->map_count, MAX_VMAS, task->pid);
            kvfree(req);
            spin_lock(&guest_lock);
            for (int i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == task->pid) {
                    guest_registry[i].is_migrating = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);
            rcu_read_lock();
            for_each_thread(task, th)
                mattx_wake(th);       // the same thaw as the failed blueprint send (mattx#17)
            rcu_read_unlock();
            return;
        }
    }
    
    req->vma_count = vma_count;

    // 0035: the read-only DFSA files this process has open here (the ones 0035b opened natively, and any it opened itself)
    // go home with their file offsets: the Deputy's own file offset did not move while a native fd advanced here. The
    // home node applies an entry only to an fd of the Deputy that is the very same file (same path). file_count is 0.
    req->file_count = 0;
    req->fdfile_count = mattx_collect_fd_files(task, (struct mattx_fd_file *)&req->vmas[vma_count]);
    mattx_dbg("[EXTRACT] %u native file offsets travel home in the Return Blueprint\n", req->fdfile_count);

    actual_payload_size = sizeof(struct mattx_migration_req) + (vma_count * sizeof(struct mattx_vma_info))
                          + (req->fdfile_count * sizeof(struct mattx_fd_file));

    // 0041c: the FPU images go right behind the fd table (see the forward path)
    actual_payload_size += mattx_fpu_pack_place(&fpupack, (char *)req + actual_payload_size);
    mattx_dbg("[EXTRACT] %u FPU image(s) travel home behind the return blueprint, message is %zu bytes\n", fpupack.count, actual_payload_size);

    // 0044: the signal dispositions and blocked masks go right behind the FPU images (the stub is never sent them)
    actual_payload_size += mattx_sig_pack_place(&sigpack, task, (char *)req + actual_payload_size, "RETURN");

    // 0062: the ghost fds whose number differs from the Deputy's go right behind the signal extension
    actual_payload_size += mattx_fd_pack_place(task, orig_pid, (char *)req + actual_payload_size, "RETURN");

    // 0089: the eventfds created here, behind the fd extension
    {
        const void *efd_ext = (char *)req + actual_payload_size;
        const void *sk_ext;

        actual_payload_size += mattx_efd_pack_place(task, (char *)req + actual_payload_size);

        // 0090: the socketpairs created here, with their queued data, behind that
        sk_ext = (char *)req + actual_payload_size;
        actual_payload_size += mattx_sk_pack_place(task, (char *)req + actual_payload_size);

        // 0084: the interest lists of the epoll instances, behind that
        actual_payload_size += mattx_epr_pack_place(task, orig_pid, target_node, (char *)req + actual_payload_size, efd_ext, sk_ext);
    }

    // FIX: Use kvfree and kvmalloc!
    if (local_migration_req) kvfree(local_migration_req);
    local_migration_req = kvmalloc(actual_payload_size, GFP_KERNEL);
    if (local_migration_req) memcpy(local_migration_req, req, actual_payload_size);
    
    if (migrating_task) put_task_struct(migrating_task);
    get_task_struct(task);
    migrating_task = task;
    migrating_target_node = target_node;

    if (cluster_map[target_node]) {
            int send_ret;
            mattx_dbg("[MIGRATE] RETURN Blueprint built! VMA Count: %d, Total Payload Size: %zu bytes.\n",
                    vma_count, actual_payload_size);
            mattx_dbg("[MIGRATE] Sending RETURN blueprint to Node %d. Waiting for READY signal...\n", target_node);
            // 0036c: from here on the death of the Surrogate is the normal end of the recall (see mattx.h)
            spin_lock(&guest_lock);
            for (int i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == task->pid) {
                    guest_registry[i].recall_committed = true;
                    break;
                }
            }
            spin_unlock(&guest_lock);
            mig_out_inflight = true;
            send_ret = mattx_comm_send(cluster_map[target_node], MATTX_MSG_RETURN_BLUEPRINT, req, actual_payload_size);
            if (send_ret < 0) {
                mig_out_inflight = false;
                // mattx#17: same discarded-return-value hazard as the
                // forward-migration path in mattx_capture_and_send_state()
                // above -- the Surrogate and Gang were already frozen
                // above in anticipation of a successful hand-off home. On
                // failure, thaw them back to running AND release the
                // per-guest is_migrating lock taken above, so the wormhole
                // (mattx_hooks.c / mattx_fileio.c RPC paths, which check
                // is_migrating) doesn't treat this guest as permanently
                // mid-migration.
                printk(KERN_ERR "MattX:[MIGRATE] RETURN Blueprint send to Node %d failed (%d)! Aborting return migration, waking PID %d (and %d gang thread(s)) back up.\n",
                       target_node, send_ret, task->pid, t_count);
                for (int i = 0; i < t_count; i++) {
                    mattx_wake(threads[i]);
                }
                spin_lock(&guest_lock);
                for (int i = 0; i < guest_count; i++) {
                    if (guest_registry[i].local_pid == task->pid) {
                        guest_registry[i].is_migrating = false;
                        guest_registry[i].recall_committed = false;
                        break;
                    }
                }
                spin_unlock(&guest_lock);
            }
        } else {
            printk(KERN_ERR "MattX:[MIGRATE] Node %d has no active link! Aborting return migration, waking PID %d (and %d gang thread(s)) back up.\n",
                   target_node, task->pid, t_count);
            for (int i = 0; i < t_count; i++) {
                mattx_wake(threads[i]);
            }
            spin_lock(&guest_lock);
            for (int i = 0; i < guest_count; i++) {
                if (guest_registry[i].local_pid == task->pid) {
                    guest_registry[i].is_migrating = false;
                    guest_registry[i].recall_committed = false;
                    break;
                }
            }
            spin_unlock(&guest_lock);
        }
        kvfree(req); // FIX: Use kvfree!
}


// 0112 / 0115: true if a VMA of the Surrogate that is read-only now cannot hold anything the Deputy does not have:
// an untouched file mapping that came with the process. A file mapped on this node (a dlopen()ed library) did not.
static bool mattx_vma_unchanged(struct task_struct *task, const struct mattx_vma_info *v)
{
    struct mm_struct *mm = task->mm;
    struct vm_area_struct *vma;
    bool unchanged;

    if (v->is_shm)
        return true;
    if (!mm)
        return false;
    mmap_read_lock(mm);
    vma = find_vma(mm, v->vm_start);
    unchanged = vma && vma->vm_start <= v->vm_start && vma->vm_file && !vma->anon_vma &&
                mattx_guest_has_file_map(task->pid, vma);
    mmap_read_unlock(mm);
    return unchanged;
}

/*
 * 0113: a guard region (MADV_GUARD_INSTALL, e.g. the stack guards of glibc 2.42+) is a mark in the page table, not a
 * mapping of its own, and it cannot be read. So an unreadable page of a readable anonymous mapping is reported as one.
 */
static bool mattx_is_guard_page(struct mm_struct *mm, unsigned long addr)
{
    struct vm_area_struct *vma;
    bool guard;

    if (!mm)
        return false;
    mmap_read_lock(mm);
    vma = find_vma(mm, addr);
    guard = vma && vma->vm_start <= addr && !vma->vm_file && (vma->vm_flags & VM_READ) &&
            !(vma->vm_flags & (VM_SPECIAL | VM_HUGETLB | VM_UFFD_MISSING));
    mmap_read_unlock(mm);
    return guard;
}

int mattx_send_vma_data(void) {
    int total_pages = 0;
    int sent_pages = 0;
    int skipped_pages = 0;
    int network_errors = 0;
    unsigned long last_progress = jiffies;      // 0057: pump watchdog
    const char *abort_why = "";

    if (!local_migration_req || !migrating_task || migrating_target_node == -1) return -ENOENT;
    if (!cluster_map[migrating_target_node]) return -ENOTCONN;

    mattx_dbg("[MIGRATE] =====================================================\n");
    mattx_dbg("[MIGRATE] Starting data pipeline to Node %d...\n", migrating_target_node);
    mattx_dbg("[MIGRATE] Blueprint Size: %zu bytes, VMA Count: %u, Is Returning: %d\n",
              sizeof(struct mattx_migration_req) + (local_migration_req->vma_count * sizeof(struct mattx_vma_info)),
              local_migration_req->vma_count, is_returning);

    for (int i = 0; i < local_migration_req->vma_count; i++) {
        unsigned long start = local_migration_req->vmas[i].vm_start;
        unsigned long end = local_migration_req->vmas[i].vm_end;
        unsigned long vma_flags = local_migration_req->vmas[i].vm_flags;
        unsigned long curr = start;
        unsigned long vma_size = end - start;
        int vma_pages = (vma_size + PAGE_SIZE - 1) / PAGE_SIZE;
        int pages_sent_this_vma = 0;

        mattx_dbg("[MIGRATE] Processing VMA %d/%d: 0x%lx - 0x%lx (Size: %lu bytes, ~%d pages, Flags: 0x%lx)\n",
                  i + 1, local_migration_req->vma_count, start, end, vma_size, vma_pages, vma_flags);

        // --- The Smart Return Optimization ---
        // Only skip a VMA that is neither writable NOR executable. A VMA
        // can gain new content after being made non-writable again -- most
        // notably runtime JIT code generation (e.g. FFTW's FFT codelets,
        // which GROMACS's PME path uses): mmap RW, write the generated
        // machine code, then mprotect back to RX (a standard W^X-safe JIT
        // pattern). If that codegen happens on the Surrogate sometime after
        // the forward migration but before a recall, this VMA now reports
        // VM_WRITE unset even though its content differs from whatever the
        // frozen Deputy has from the original capture -- skipping it would
        // silently leave the Deputy with stale/missing code and crash on
        // first use. Only truly-inert regions (no write, no exec -- e.g.
        // relocated .rodata/GOT/PLT) are safe to assume unchanged.
        // 0112: the protections are real now, so "read-only" says nothing about what happened before: an anonymous area
        // may have been written and then locked. Only an untouched file mapping that came with the process (0115) and a
        // DSM segment stay here.
        if (is_returning && !(vma_flags & (VM_WRITE | VM_EXEC)) &&
            mattx_vma_unchanged(migrating_task, &local_migration_req->vmas[i])) {
            mattx_dbg("[MIGRATE] -> Skipping VMA %d (Read-Only, non-exec during Return)\n", i);
            continue;
        }
        
        // --- THE DSM HOLLOW FILTER ---
        // If this is a forward migration and the VMA is Shared Memory, DO NOT send the pages!
        // We want it to arrive on VM2 completely hollow so the Page Fault Tripwire catches it.
        if (!is_returning && local_migration_req->vmas[i].is_shm) {
            mattx_dbg("[MIGRATE] -> Skipping VMA %d (DSM Segment - Leaving Hollow for Tripwire)\n", i);
            continue;
        }

        // --- 0032: FILE MAPPING FILTER ---
        // The stub maps the file itself at the target (DFSA path or /mattxfs/<home>): its pages come from the target's
        // own page cache on demand. Sending them would push the whole file through the Wormhole.
        if (!is_returning && local_migration_req->vmas[i].is_file) {
            mattx_dbg("[MIGRATE] -> Skipping VMA %d (File mapping - the Surrogate maps the file itself)\n", i);
            continue;
        }

        mattx_dbg("[MIGRATE] -> VMA %d: Entering page extraction loop...\n", i);

        while (curr < end) {
            u32 chunk_size = PAGE_SIZE;

            // 0057: the pump runs in the migration worker and gives up by itself (nobody frees its state under it any more)
            if (unlikely(READ_ONCE(mig_out_stopping) || !cluster_map[migrating_target_node])) {
                abort_why = "the link to the target is gone (or the module is unloading)";
                goto pump_abort;
            }
            if (unlikely(!is_returning && READ_ONCE(mig_out_aborted))) {                          // 0153
                abort_why = "the target cancelled the migration";
                goto pump_abort;
            }
            if (unlikely(time_after(jiffies, last_progress + msecs_to_jiffies(MATTX_PUMP_STALL_MS)))) {
                abort_why = "no page could be sent for 30 s (the target does not take data)";
                goto pump_abort;
            }

            if (curr + chunk_size > end) chunk_size = end - curr;
            total_pages++;

            void *page_buf = kmalloc(chunk_size, GFP_KERNEL);
            if (page_buf) {
                int bytes_read = access_process_vm(migrating_task, curr, page_buf, chunk_size, FOLL_FORCE);
                if (bytes_read > 0) {
                    size_t payload_size = sizeof(struct mattx_page_header) + bytes_read;
                    void *payload_buf = kmalloc(payload_size, GFP_KERNEL);
                    
                    if (payload_buf) {
                        struct mattx_page_header *p_page_hdr = (struct mattx_page_header *)payload_buf;
                        
                        p_page_hdr->absolute_addr = curr;
                        p_page_hdr->length = bytes_read;

                        memcpy(payload_buf + sizeof(struct mattx_page_header), page_buf, bytes_read);
                        
                        if (pages_sent_this_vma % 256 == 0) {
                            mattx_dbg("[MIGRATE] -> VMA %d: Sending page %d/%d (Offset: 0x%lx, Payload: %zu bytes)...\n",
                                      i, pages_sent_this_vma, vma_pages, curr - start, payload_size);
                        }

                        int send_res = mattx_comm_send(cluster_map[migrating_target_node], MATTX_MSG_PAGE_TRANSFER, payload_buf, payload_size);
                        
                        if (send_res < payload_size) {
                            mattx_dbg("[MIGRATE] -> ERROR: Network send blocked/failed at VMA %d, Offset 0x%lx (Sent %d/%zu bytes)\n", 
                                      i, curr - start, send_res, payload_size);
                            network_errors++;
                        } else {
                            sent_pages++;
                            pages_sent_this_vma++;
                            last_progress = jiffies;
                        }
                        
                        kfree(payload_buf);
                    } else {
                        mattx_dbg("[MIGRATE] -> ERROR: Failed to allocate payload_buf for VMA %d, Offset 0x%lx\n", i, curr - start);
                    }
                } else {
                    skipped_pages++;
                    last_progress = jiffies;    // nothing to send there, not a network problem
                    if (mattx_is_guard_page(migrating_task->mm, curr)) {                          // 0113 / 0114
                        struct mattx_page_header guard = { .absolute_addr = curr, .length = chunk_size };

                        if (mattx_comm_send(cluster_map[migrating_target_node], MATTX_MSG_GUARD_PAGE, &guard, sizeof(guard)) < (int)sizeof(guard))
                            network_errors++;
                    }
                }
                kfree(page_buf);
            } else {
                mattx_dbg("[MIGRATE] -> ERROR: Failed to allocate page_buf for VMA %d, Offset 0x%lx\n", i, curr - start);
            }
            curr += chunk_size;

            // --- NEW: THE BREATHING PUMP ---
            // Give the CPU a chance to process network ACKs and let VM1 catch up!
            // We also add a tiny 1ms sleep every 1024 pages (4MB) to guarantee the TCP window stays open.
            cond_resched();
            if (pages_sent_this_vma % 1024 == 0) {
                msleep(1);
            }
        }

        mattx_dbg("[MIGRATE] -> VMA %d finished. Sent %d pages.\n", i, pages_sent_this_vma);
    }
    
    mattx_dbg("[MIGRATE] Pipeline stats: %d total, %d sent, %d skipped, %d net errors\n", 
           total_pages, sent_pages, skipped_pages, network_errors);
    mattx_dbg("[MIGRATE] =====================================================\n");

    if (is_returning) {
        mattx_dbg("[MIGRATE] Return pipeline complete. Sending RETURN_DONE signal.\n");
        mattx_comm_send(cluster_map[migrating_target_node], MATTX_MSG_RETURN_DONE, NULL, 0);
        
        mattx_dbg("[RECALL] Executing local Surrogate PID %d...\n", migrating_task->pid);
        send_sig(SIGKILL, migrating_task, 0);

    } else {
        // 0153: registered BEFORE DONE goes out, so that a quick cancel finds the entry
        mutex_lock(&mig_out_abort_lock);
        if (mig_out_aborted) {
            mutex_unlock(&mig_out_abort_lock);
            abort_why = "the target cancelled the migration";
            goto pump_abort;
        }
        add_export_process(migrating_task->pid, migrating_target_node);
        mig_out_pid = 0;
        mutex_unlock(&mig_out_abort_lock);
        mattx_dbg("[REGISTRY] PID %d registered as Exported to Node %d.\n", migrating_task->pid, migrating_target_node);

        mattx_dbg("[MIGRATE] Data pipeline complete. Sending DONE signal.\n");
        mattx_comm_send(cluster_map[migrating_target_node], MATTX_MSG_MIGRATE_DONE, NULL, 0);
    }
    
    // 0057: migrating_task / local_migration_req are released by the migration worker (mig_out_free_state())
    return 0;

pump_abort:
    printk(KERN_ERR "MattX:[MIGRATE] Data pump of PID %d to Node %d ABORTED after %d pages (%d net errors): %s.\n",
           migrating_task->pid, migrating_target_node, sent_pages, network_errors, abort_why);
    return -EIO;
}

struct mig_out_item {
    struct work_struct work;
    struct task_struct *task;
    u32 orig_pid;
    int target;
    bool ret;
};

// 0057: the state of the migration in flight is released here, and only here (the worker is its one owner)
static void mig_out_free_state(void) {
    if (migrating_task) { put_task_struct(migrating_task); migrating_task = NULL; }
    if (local_migration_req) { kvfree(local_migration_req); local_migration_req = NULL; }
    migrating_target_node = -1;             // a READY that arrives later finds nothing waiting for it
}

// 0057: the migration did not happen. The captured threads were frozen in anticipation of the hand-off: wake them (the same
// thaw as the failed blueprint send, mattx#17), release the guest bookkeeping of a recall, free the state.
static void mig_out_drop(struct mig_out_item *m, const char *why) {
    struct task_struct *th;

    printk(KERN_ERR "MattX:[MIGRATE] %s: the %s of PID %d to Node %d is dropped, waking PID %d (and its gang) back up.\n",
           why, m->ret ? "recall" : "migration", m->task->pid, m->target, m->task->pid);
    rcu_read_lock();
    for_each_thread(m->task, th)
        mattx_wake(th);
    rcu_read_unlock();
    if (m->ret) {
        spin_lock(&guest_lock);
        for (int i = 0; i < guest_count; i++) {
            if (guest_registry[i].local_pid == m->task->pid) {
                guest_registry[i].is_migrating = false;
                guest_registry[i].recall_committed = false;
                break;
            }
        }
        spin_unlock(&guest_lock);
    }
    mig_out_free_state();
}

static void mig_out_fn(struct work_struct *work) {
    struct mig_out_item *m = container_of(work, struct mig_out_item, work);

    if (!READ_ONCE(mig_out_stopping)) {
        reinit_completion(&mig_out_ready);
        mig_out_inflight = false;
        mutex_lock(&mig_out_abort_lock);                    // 0153
        mig_out_pid = 0;
        mig_out_aborted = false;
        mutex_unlock(&mig_out_abort_lock);
        WRITE_ONCE(mattx_moving_tgid, m->task->tgid);       // 0095
        if (m->ret)
            mattx_do_capture_and_return_state(m->task, m->orig_pid, m->target);
        else
            mattx_do_capture_and_send_state(m->task, m->target);

        if (!mig_out_inflight) {
            mig_out_free_state();           // refused or failed above (the threads were thawed there)
        } else if (!wait_for_completion_timeout(&mig_out_ready, msecs_to_jiffies(MATTX_MIG_HANDSHAKE_TIMEOUT_MS))) {
            mig_out_inflight = false;
            printk(KERN_ERR "MattX:[MIGRATE] Node %d never answered the blueprint of PID %d (no READY within %d s), dropping this migration.\n",
                   m->target, m->task->pid, MATTX_MIG_HANDSHAKE_TIMEOUT_MS / 1000);
            mig_out_drop(m, "no READY");
        } else if (READ_ONCE(mig_out_stopping)) {
            mig_out_inflight = false;
            mig_out_drop(m, "module is unloading");
        } else if (!m->ret && READ_ONCE(mig_out_aborted)) {  // 0153
            mig_out_inflight = false;
            mig_out_drop(m, "the target cancelled it");
        } else {
            mattx_dbg("[MIGRATE] READY of Node %d received: the migration worker runs the data pump (the receiver thread stays free)\n", m->target);
            if (mattx_send_vma_data() < 0) {
                mig_out_inflight = false;
                mig_out_drop(m, "data pump aborted");
            } else {
                mig_out_inflight = false;
                mig_out_free_state();
            }
        }
        mutex_lock(&mig_out_abort_lock);                    // 0153
        mig_out_pid = 0;
        mutex_unlock(&mig_out_abort_lock);
        WRITE_ONCE(mattx_moving_tgid, 0);                   // 0095
    }
    put_task_struct(m->task);
    kfree(m);
}

static void mig_out_enqueue(struct task_struct *task, u32 orig_pid, int target_node, bool ret) {
    struct mig_out_item *m = mig_out_wq ? kzalloc(sizeof(*m), GFP_KERNEL) : NULL;

    if (!m) {   // no queue (or no memory): the old, unserialised behaviour
        if (ret) mattx_do_capture_and_return_state(task, orig_pid, target_node);
        else mattx_do_capture_and_send_state(task, target_node);
        return;
    }
    get_task_struct(task);
    m->task = task;
    m->orig_pid = orig_pid;
    m->target = target_node;
    m->ret = ret;
    INIT_WORK(&m->work, mig_out_fn);
    queue_work(mig_out_wq, &m->work);
}

void mattx_capture_and_send_state(struct task_struct *task, int target_node) {
    mig_out_enqueue(task, 0, target_node, false);
}

void mattx_capture_and_return_state(struct task_struct *task, u32 orig_pid, int target_node) {
    mig_out_enqueue(task, orig_pid, target_node, true);
}

// Called first thing in mattx_exit(): the worker stops waiting and drops what is still queued.
void mattx_migr_queue_stop(void) {
    WRITE_ONCE(mig_out_stopping, true);
    complete_all(&mig_out_ready);
    // 0057: the worker may be pumping pages: it sees mig_out_stopping at once and returns. Wait for it HERE, the links are
    // disconnected after this.
    if (mig_out_wq) flush_workqueue(mig_out_wq);
}

// Called once the receiver threads are gone: waits until no work item runs in module text any more.
void mattx_migr_queue_destroy(void) {
    if (mig_out_wq) {
        destroy_workqueue(mig_out_wq);
        mig_out_wq = NULL;
    }
}

// --- THE NODE DRAINER (Expel) ---
int mattx_expel_guest(pid_t local_pid) {
    u32 orig_pid = 0;
    int home_node = -1;
    struct task_struct *surrogate = NULL;
    bool found = false;

    // 1. Find the guest in the registry
    spin_lock(&guest_lock);
    for (int i = 0; i < guest_count; i++) {
        if (guest_registry[i].local_pid == local_pid) {
            orig_pid = guest_registry[i].orig_pid;
            home_node = guest_registry[i].home_node;
            found = true;
            break;
        }
    }
    spin_unlock(&guest_lock);

    if (!found) {
        printk(KERN_WARNING "MattX: [EXPEL] PID %d is not a MattX guest!\n", local_pid);
        return -ENOENT;
    }

    if (!cluster_map[home_node]) {
        printk(KERN_ERR "MattX: [EXPEL] Home Node %d is disconnected! Cannot expel PID %d.\n", home_node, local_pid);
        return -ENOTCONN;
    }


    // 2. Grab the task struct
    rcu_read_lock();
    surrogate = pid_task(find_vpid(local_pid), PIDTYPE_PID);
    if (surrogate) {
        surrogate = surrogate->group_leader; // Grab the Mother!
        get_task_struct(surrogate);
    }
    rcu_read_unlock();

    if (surrogate) {
        mattx_dbg("[EXPEL] Initiating forced return for Surrogate PID %d to Node %d...\n", local_pid, home_node);

        // 3. Trigger the exact same return pipeline as a Recall!
        mattx_capture_and_return_state(surrogate, orig_pid, home_node);
        put_task_struct(surrogate);

        // 4. BLOCKING WAIT: Wait until the guest is fully removed from the registry
        //
        // Bounded by MATTX_EXPEL_DRAIN_TIMEOUT_MS: this used to be `while (1)`,
        // which meant a guest that never dies (e.g. the #20 clock-skew wedge)
        // would spin here forever. Since this runs synchronously under a
        // /proc/mattx/admin write() issued from `systemctl stop` / the init
        // script's drain loop, a wedged guest here wedged the whole stop path
        // until systemd force-SIGKILLed it (mattx#23).
        mattx_dbg("[EXPEL] Waiting for migration of PID %d to complete...\n", local_pid);
        {
            unsigned long expire = jiffies + msecs_to_jiffies(MATTX_EXPEL_DRAIN_TIMEOUT_MS);
            while (1) {
                found = false;
                spin_lock(&guest_lock);
                for (int i = 0; i < guest_count; i++) {
                    if (guest_registry[i].local_pid == local_pid) {
                        found = true;
                        break;
                    }
                }
                spin_unlock(&guest_lock);

                if (!found) break; // It's gone! Migration complete!

                if (time_after(jiffies, expire)) {
                    // Give up rather than hang the caller forever. Deliberately
                    // DON'T force-remove the guest_registry entry or SIGKILL
                    // anything further here: the Guest Watcher (mattx_sched.c)
                    // keeps polling guest_registry on its own independent
                    // BALANCER_INTERVAL_MS cadence regardless of what we do,
                    // and it - not us - owns freeing guest_registry's DSM
                    // page pointers/rpc buffers. Ripping the entry out from
                    // under it here (or re-signalling a task we no longer hold
                    // a reference to) risks a use-after-free/double-free race
                    // against whatever the stuck Surrogate/Watcher is still
                    // doing. Leaving the registry untouched lets the Watcher
                    // finish the drain later if/when the stuck condition
                    // clears, and lets the caller (the init script's cordon
                    // loop, which ignores our return value) move on to the
                    // next guest / continue shutdown instead of hanging.
                    printk(KERN_WARNING "MattX: [EXPEL] Timed out after %dms waiting for "
                           "PID %d (orig PID %u, home Node %d) to drain from the guest "
                           "registry - giving up, guest state left as-is.\n",
                           MATTX_EXPEL_DRAIN_TIMEOUT_MS, local_pid, orig_pid, home_node);
                    return -ETIMEDOUT;
                }

                // Sleep for 100ms and check again. This safely blocks the /proc write!
                msleep(100);
            }
        }
        mattx_dbg("[EXPEL] Successfully expelled PID %d!\n", local_pid);
        return 0;
    }

    return -ESRCH;
}


void mattx_trigger_recall(pid_t orig_pid) {
    int target_node = get_export_target(orig_pid);
    struct mattx_recall_req req;

    if (target_node == -1) {
        printk(KERN_WARNING "MattX: [RECALL] PID %d is not in the export registry. Cannot recall.\n", orig_pid);
        return;
    }

    if (!cluster_map[target_node]) {
        printk(KERN_ERR "MattX:[RECALL] Target Node %d is disconnected. Cannot recall PID %d.\n", target_node, orig_pid);
        return;
    }

    req.orig_pid = orig_pid;

    mattx_dbg(" [RECALL] Sending RECALL_REQ for PID %d to Node %d...\n", orig_pid, target_node);
    mattx_comm_send(cluster_map[target_node], MATTX_MSG_RECALL_REQ, &req, sizeof(req));
}

/*
 * 0153: the target could not complete a migration. It has not run anything, the process here is only frozen. Accepted
 * from the target of that migration only.
 */
static void handle_migrate_abort(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_migrate_abort *msg = payload;
    struct task_struct *task, *t;
    bool exported = false;
    int i;

    if (!payload || hdr->length < sizeof(*msg))
        return;
    msg->why[sizeof(msg->why) - 1] = '\0';

    mutex_lock(&mig_out_abort_lock);
    if (mig_out_pid && mig_out_pid == msg->orig_pid && (int)hdr->sender_id == READ_ONCE(migrating_target_node)) {
        printk(KERN_ERR "MattX:[MIGRATE] Node %u cancelled the migration of PID %u: %s.\n",
               hdr->sender_id, msg->orig_pid, msg->why);
        mig_out_aborted = true;                 // the migration worker drops it and wakes the process
        complete(&mig_out_ready);
        mutex_unlock(&mig_out_abort_lock);
        return;
    }
    mutex_unlock(&mig_out_abort_lock);

    // everything was sent already: undo the export
    spin_lock(&export_lock);
    for (i = 0; i < export_count; i++) {
        if (export_registry[i].orig_pid == msg->orig_pid && export_registry[i].target_node == (int)hdr->sender_id) {
            remove_export_process(i);
            exported = true;
            break;
        }
    }
    spin_unlock(&export_lock);
    if (!exported)
        return;                                 // dropped already (no READY in time)

    rcu_read_lock();
    task = pid_task(find_vpid(msg->orig_pid), PIDTYPE_PID);
    if (task) {
        printk(KERN_ERR "MattX:[MIGRATE] Node %u cancelled the migration of PID %u: %s. Waking PID %u (and its gang) back up.\n",
               hdr->sender_id, msg->orig_pid, msg->why, msg->orig_pid);
        for_each_thread(task, t)
            mattx_wake(t);
    }
    rcu_read_unlock();
}

static void handle_ready_for_data(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    mattx_dbg("[EXPORT] Received READY signal from Node %u.\n", hdr->sender_id);
    // 0057: the receiver thread never pumps pages: it hands READY to the migration worker, which owns the migration
    if (!READ_ONCE(mig_out_inflight) || (int)hdr->sender_id != READ_ONCE(migrating_target_node)) {
        mattx_dbg("[EXPORT] READY from Node %u ignored: no migration waits for it (dropped already?)\n", hdr->sender_id);
        return;
    }
    complete(&mig_out_ready);
}

static void handle_recall_req(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    if (payload) {
        struct mattx_recall_req *req = (struct mattx_recall_req *)payload;
        pid_t local_stub_pid = -1;
        int i;

        mattx_dbg("[EXPORT] Received RECALL request for Orig PID %u from Node %u\n", 
               req->orig_pid, hdr->sender_id);
        
        spin_lock(&guest_lock);
        for (i = 0; i < guest_count; i++) {
            if (guest_registry[i].orig_pid == req->orig_pid && guest_registry[i].home_node == hdr->sender_id) {
                local_stub_pid = guest_registry[i].local_pid;
                break; 
            }
        }
        spin_unlock(&guest_lock);

        if (local_stub_pid != -1) {
            struct task_struct *surrogate = NULL;
            rcu_read_lock();
            surrogate = pid_task(find_vpid(local_stub_pid), PIDTYPE_PID);
            if (surrogate) get_task_struct(surrogate);
            rcu_read_unlock();

            if (surrogate) {
                mattx_dbg("[EXPORT] Found Surrogate PID %d. Capturing state...\n", surrogate->pid);
                mattx_capture_and_return_state(surrogate, req->orig_pid, hdr->sender_id);
                put_task_struct(surrogate);
            } else {
                printk(KERN_WARNING "MattX:[EXPORT] Surrogate PID %d not found!\n", local_stub_pid);
            }
        } else {
            printk(KERN_WARNING "MattX:[EXPORT] Could not find guest registry entry for Orig PID %u\n", req->orig_pid);
        }
    }
}

/*
 * RECALL_REQ must NOT be served in the receiver kthread.
 *
 * handle_recall_req() drains the Surrogate: mattx_freeze_task_safely() waits for every thread of the
 * Surrogate to reach a stable state. A thread that sleeps in mattx_ticket_wait() (read, recvfrom, accept4,
 * connect, poll, select, ...) is interrupted by that drain, sends its CANCEL and then waits for the home
 * node's final answer, which only the per-link receiver kthread can deliver to the ticket. Served inline,
 * the receiver sat in the drain waiting for the thread while the thread sat in the ticket waiting for the
 * receiver: a 5 s stall (MATTX_TICKET_CANCEL_WAIT) per blocked thread and per retry, and the recall never
 * got to the data transfer.
 *
 * So the receiver only queues the request. The queue is ordered: recalls run one after the other, like they
 * did in the receiver kthread (the capture code keeps its state in file-scope statics).
 */
struct mattx_recall_work {
    struct work_struct work;
    struct mattx_header hdr;
    struct mattx_recall_req req;
};

static struct workqueue_struct *mattx_recall_wq;

static void mattx_recall_worker(struct work_struct *work) {
    struct mattx_recall_work *rw = container_of(work, struct mattx_recall_work, work);

    handle_recall_req(NULL, &rw->hdr, &rw->req);
    kfree(rw);
}

static void handle_recall_req_queue(struct mattx_link *link, struct mattx_header *hdr, void *payload) {
    struct mattx_recall_work *rw;

    if (!payload || hdr->length < sizeof(struct mattx_recall_req))
        return;

    rw = mattx_recall_wq ? kmalloc(sizeof(*rw), GFP_KERNEL) : NULL;
    if (!rw) {
        // No queue (or no memory): serve it inline like before. Slow if threads are blocked, but never lost.
        printk(KERN_WARNING "MattX:[EXPORT] No recall worker available, serving RECALL inline\n");
        handle_recall_req(link, hdr, payload);
        return;
    }
    INIT_WORK(&rw->work, mattx_recall_worker);
    memcpy(&rw->hdr, hdr, sizeof(rw->hdr));
    memcpy(&rw->req, payload, sizeof(rw->req));
    queue_work(mattx_recall_wq, &rw->work);
}

// Module unload: waits for a recall that is still being served. The receivers must still be alive here
// (they deliver the replies the drain waits for).
void mattx_migr_exit(void) {
    if (mattx_recall_wq) {
        destroy_workqueue(mattx_recall_wq);
        mattx_recall_wq = NULL;
    }
}

void mattx_migr_init_handlers(void) {
    mig_out_stopping = false;
    mig_out_wq = alloc_ordered_workqueue("mattx_mig_out", WQ_MEM_RECLAIM);
    if (!mig_out_wq)
        printk(KERN_WARNING "MattX: no workqueue for outgoing migrations, they will not be serialised\n");
    // Resolve hidden kernel 7.x symbols before we do anything else!
    mattx_resolve_hidden_symbols();

    mattx_register_handler(MATTX_MSG_READY_FOR_DATA, handle_ready_for_data);
    mattx_register_handler(MATTX_MSG_MIGRATE_ABORT, handle_migrate_abort);   // 0153
    mattx_recall_wq = alloc_ordered_workqueue("mattx_recall", 0);
    mattx_register_handler(MATTX_MSG_RECALL_REQ, handle_recall_req_queue);
    mattx_dbg(" [EXPORT] Network handlers registered.\n");
}


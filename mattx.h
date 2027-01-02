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

#ifndef MATTX_H
#define MATTX_H

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <net/genetlink.h>
#include <net/sock.h>
#include <linux/in.h>
#include <net/tcp.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/sched.h>         
#include <linux/sched/loadavg.h> 
#include <linux/mm.h>            
#include <linux/sched/signal.h>  
#include <linux/sched/task.h>    
#include <linux/rcupdate.h>      
#include <linux/mmap_lock.h>     
#include <asm/ptrace.h>          
#include <linux/umh.h>           
#include <linux/highmem.h>       
#include <linux/cred.h>          
#include <linux/uidgid.h>        
#include <linux/fs.h>            
#include <linux/fdtable.h>       
#include <linux/anon_inodes.h>   
#include <linux/uaccess.h>       
#include <linux/mman.h>
#include <linux/shm.h>
#include <uapi/linux/shm.h>  // 0092: IPC_INFO, SHM_STAT, struct shm_info, struct shmid64_ds
#include <linux/mmu_context.h>   
#include <linux/kprobes.h>       
#include <linux/workqueue.h>     
#include <linux/bitops.h>        
#include <linux/stat.h>
#include <linux/fcntl.h>       // struct flock (F_SETLKW)
#include <linux/filelock.h>    // struct file_lock, FL_POSIX / FL_FLOCK / FL_OFDLCK (MattXFS locks, issue #67 P3)
#include <linux/statfs.h>          
#include <linux/version.h>
#include <linux/time64.h> // Ensure we have time64_t
#include <linux/task_work.h>
#include <linux/utsname.h>
#include <linux/resource.h>

// --- SYSTEM V IPC FLAGS (Hidden by the kernel) ---
#ifndef SHM_RDONLY
#define SHM_RDONLY 010000
#endif

// --- KERNEL COMPATIBILITY: The Sockaddr Evolution ---
// In late 2025 (Linux 6.18/6.19+), the kernel replaced 'struct sockaddr *' 
// with 'struct sockaddr_unsized *' in internal socket APIs to fix flexible array bounds checking.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    #define MATTX_SA_CAST(addr) ((struct sockaddr_unsized *)(addr))
#else
    #define MATTX_SA_CAST(addr) ((struct sockaddr *)(addr))
#endif

// --- KERNEL 7.0.x COMPATIBILITY: the uffd-wp PTE accessors were renamed ---
// The mm series "rename uffd-wp PTE accessors to uffd" (userfaultfd RWP, May 2026) turned pte_uffd_wp() into
// pte_uffd(). It reached Ubuntu 7.0.0-48 although the version still says 7.0, so LINUX_VERSION_CODE cannot tell:
// the Makefile looks at the headers of the kernel it builds against and defines MATTX_HAVE_PTE_UFFD.
#ifdef MATTX_HAVE_PTE_UFFD
    #define mattx_pte_uffd(pte) pte_uffd(pte)
#else
    #define mattx_pte_uffd(pte) pte_uffd_wp(pte)
#endif

// --- KERNEL 7.0 COMPATIBILITY: The FPU Evolution ---
// In kernel 7.0, 'struct fpu' was removed from 'thread_struct' to keep it a constant size.
// It is now dynamically allocated at the end of task_struct and accessed via x86_task_fpu().
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
    #ifdef CONFIG_X86_DEBUG_FPU
        // x86_task_fpu() is a real out-of-line function in this configuration: use the Ghost Resolver!
        #define MATTX_TASK_FPU(t) (real_x86_task_fpu ? real_x86_task_fpu(t) : NULL)
    #else
        // Without CONFIG_X86_DEBUG_FPU the kernel header only has a macro,
        //   #define x86_task_fpu(task) ((struct fpu *)((void *)(task) + sizeof(*(task))))
        // and no such symbol exists to resolve (Fedora 44's 7.2, most distro kernels): the Ghost
        // Resolver then returned NULL ("FATAL - Could not resolve x86_task_fpu"), silently skipping
        // the FPU/SSE/AVX state of every thread on migration and return. Use the macro itself.
        #define MATTX_TASK_FPU(t) x86_task_fpu(t)
    #endif
#else
    #define MATTX_TASK_FPU(t) (&(t)->thread.fpu)
#endif

#define MATTX_PORT 7226
#define MAX_NODES 1024
#define BALANCER_INTERVAL_MS 2000

// How long mattx_expel_guest() will wait (in ms) for a guest to drain out of
// guest_registry before giving up. Normal drain completes within one or two
// Guest Watcher cycles (BALANCER_INTERVAL_MS = 2000ms) after the Surrogate's
// SIGKILL lands, so a few seconds is the expected case; 30s gives generous
// headroom for scheduler/lock contention on a busy node while still bounding
// the wait so a genuinely stuck guest (e.g. #20-style clock skew wedge)
// cannot hang systemctl stop / module unload forever.
#define MATTX_EXPEL_DRAIN_TIMEOUT_MS 30000

#define FIXED_LOAD_1_0 2048
#define FIXED_LOAD_0_2 409
#define MAX_VMAS 1024 
#define MAX_OWN_RANGES 256      // 0046b (issue #85): stub-own address ranges one Surrogate remembers (see struct mattx_own_range)
#define MAX_FILE_VMAS 512       // file-backed read-only VMAs a blueprint can carry as "map this file there" (issue #67, P3, 0032/0033: one per shard for colibri COLI_MMAP)
#define MAX_GUESTS 1024 
#define MAX_GANG_THREADS 16
/*
 * 0048a: MAX_FDS used to mean three things at once (256 each):
 *   MAX_CARRY_FDS    - the fds a blueprint carries (open_fds[] below, the fd file table, the stub's fd table)
 *   MAX_EXPORT_FILES - MattXFS files one Surrogate has open through the export registry (slot = fd - MATTX_MFS_FD_BASE),
 *                      and the global table of files this node opened for remote MattXFS clients (mfs_open_files)
 * An fd number >= MATTX_MFS_FD_BASE means "MattXFS export slot" in the syscall paths (fileio), so only the numbers
 * 0 .. MATTX_MFS_FD_BASE-1 can be carried: that is the ceiling of MAX_CARRY_FDS, a process holding an fd above it is
 * REFUSED (never silently truncated: the missing fds were the silent death of the colibri worker).
 */
#define MATTX_MFS_FD_BASE 1000
#define MAX_CARRY_FDS MATTX_MFS_FD_BASE
// 0087: close-on-exec of an fd number, carried in open_fds[] and in mattx_fd_ext_ent.local_fd (numbers are < 1000)
#define MATTX_FD_CLOEXEC 0x80000000U
#define MAX_EXPORT_FILES 256
// The byte offset of vmas[] in struct mattx_migration_req. The stub keeps a mirror of the struct (bin/mattx_stub.c); both
// sides assert this number at compile time, so a drifting mirror is a build error and not a blueprint that parses as garbage.
#define MATTX_REQ_HDR_SIZE 29866
#define MATTX_CWD_MAX 4096              // 0094: cwd[] of the blueprint
#define MATTX_RLIMITS 16                // 0105: rlim[] of the blueprint (RLIM_NLIMITS)
struct mattx_rlimit { uint64_t cur; uint64_t max; };
// 0108: kernel state of one thread that the pages and registers do not carry
#define MATTX_TS_NO_NEW_PRIVS 1U
struct mattx_task_state { char comm[16]; uint32_t flags; };
#define MAX_DSM_PAGES 256 // 1MB max per segment for this prototype

// LEGACY inline FPU buffer of struct mattx_thread_info. Since 0041c the register image of a thread does NOT travel
// in here any more (it is far bigger than 1024 bytes on an AVX-512 machine, see struct mattx_fpu_ext_hdr below), the
// field stays only because mattx-stub mirrors the layout of this struct byte for byte. It is 1024 on purpose: a
// bigger buffer makes every blueprint bigger (16 threads * 3 KB), and a blueprint over 60000 bytes needs a second
// netlink chunk to mattx-stub, which is what made every migration hang with the 4096 byte buffer of 0041a.
// MUST match MATTX_FPU_STATE_MAX in bin/mattx_stub.c.
#define MATTX_FPU_STATE_MAX 1024

#define MATTX_MAGIC 0x4D415454 
#define MATTX_MAX_PAYLOAD (10 * 1024 * 1024) 
// max dsm segments
#define MAX_DSM_SEGMENTS 16


enum mattx_msg_type {
    MATTX_MSG_HEARTBEAT = 1,
    MATTX_MSG_LOAD_UPDATE,
    MATTX_MSG_MIGRATE_REQ,
    MATTX_MSG_READY_FOR_DATA, 
    MATTX_MSG_PAGE_TRANSFER, 
    MATTX_MSG_MIGRATE_DONE,   
    MATTX_MSG_PROCESS_EXIT,   
    MATTX_MSG_KILL_SURROGATE, 
    MATTX_MSG_SYSCALL_FWD,
    MATTX_MSG_RECALL_REQ,     
    MATTX_MSG_RETURN_BLUEPRINT, 
    MATTX_MSG_RETURN_DONE,    
    MATTX_MSG_SYS_OPEN_REQ,   
    MATTX_MSG_SYS_OPEN_REPLY, 
    MATTX_MSG_SYS_CLOSE_REQ, 
    MATTX_MSG_SYS_READ_REQ,
    MATTX_MSG_SYS_READ_REPLY,
    MATTX_MSG_SYS_LSEEK_REQ,
    MATTX_MSG_SYS_LSEEK_REPLY,
    MATTX_MSG_SYS_STATX_REQ,
    MATTX_MSG_SYS_STATX_REPLY,
    MATTX_MSG_SYS_DUP_REQ,
    MATTX_MSG_SYS_DUP_REPLY,
    MATTX_MSG_SYS_FSYNC_REQ,
    MATTX_MSG_SYS_FSYNC_REPLY,
    MATTX_MSG_SYS_SOCKET_REQ,
    MATTX_MSG_SYS_SOCKET_REPLY,
    MATTX_MSG_SYS_CONNECT_REQ,
    MATTX_MSG_SYS_CONNECT_REPLY,
    MATTX_MSG_SYS_BIND_REQ,
    MATTX_MSG_SYS_BIND_REPLY,
    MATTX_MSG_SYS_LISTEN_REQ,
    MATTX_MSG_SYS_LISTEN_REPLY,
    MATTX_MSG_SYS_SEND_REQ,
    MATTX_MSG_SYS_SEND_REPLY,
    MATTX_MSG_SYS_RECV_REQ,
    MATTX_MSG_SYS_RECV_REPLY,
    MATTX_MSG_SYS_ACCEPT_REQ,
    MATTX_MSG_SYS_ACCEPT_REPLY,
    MATTX_MSG_SYS_POLL_REQ,
    MATTX_MSG_SYS_POLL_REPLY,
    MATTX_MSG_VFS_GETATTR_REQ,
    MATTX_MSG_VFS_GETATTR_REPLY,
    MATTX_MSG_VFS_READDIR_REQ,
    MATTX_MSG_VFS_READDIR_REPLY,
    MATTX_MSG_VFS_OPEN_REQ,
    MATTX_MSG_VFS_OPEN_REPLY,
    MATTX_MSG_VFS_READ_REQ,
    MATTX_MSG_VFS_READ_REPLY,
    MATTX_MSG_VFS_WRITE_REQ,
    MATTX_MSG_VFS_WRITE_REPLY,
    MATTX_MSG_VFS_CLOSE_REQ,
    MATTX_MSG_VFS_LSEEK_REQ,
    MATTX_MSG_VFS_LSEEK_REPLY,
    MATTX_MSG_VFS_FSYNC_REQ,
    MATTX_MSG_VFS_FSYNC_REPLY,
    MATTX_MSG_SYS_UNLINK_REQ,
    MATTX_MSG_SYS_UNLINK_REPLY,
    MATTX_MSG_SYS_EPOLL_CREATE_REQ,
    MATTX_MSG_SYS_EPOLL_CREATE_REPLY,
    MATTX_MSG_SYS_EPOLL_CTL_REQ,
    MATTX_MSG_SYS_EPOLL_CTL_REPLY,
    MATTX_MSG_SYS_EPOLL_WAIT_REQ,
    MATTX_MSG_SYS_EPOLL_WAIT_REPLY,
    MATTX_MSG_SYS_GETSOCKNAME_REQ,
    MATTX_MSG_SYS_GETSOCKNAME_REPLY,
    MATTX_MSG_SYS_GETPEERNAME_REQ,
    MATTX_MSG_SYS_GETPEERNAME_REPLY,
    MATTX_MSG_SYS_SETSOCKOPT_REQ,
    MATTX_MSG_SYS_SETSOCKOPT_REPLY,
    MATTX_MSG_SYS_GETSOCKOPT_REQ,
    MATTX_MSG_SYS_GETSOCKOPT_REPLY,
    MATTX_MSG_SYS_SENDMSG_REQ,
    MATTX_MSG_SYS_SENDMSG_REPLY,
    MATTX_MSG_SYS_RECVMSG_REQ,
    MATTX_MSG_SYS_RECVMSG_REPLY,
    MATTX_MSG_SYS_UNAME_REQ,
    MATTX_MSG_SYS_UNAME_REPLY,
    MATTX_MSG_SYS_PRLIMIT64_REQ,
    MATTX_MSG_SYS_PRLIMIT64_REPLY,
    MATTX_MSG_SYS_PRCTL_REQ,
    MATTX_MSG_SYS_PRCTL_REPLY,
    MATTX_MSG_SYS_FCNTL_REQ,
    MATTX_MSG_SYS_FCNTL_REPLY,
    MATTX_MSG_SYS_IOCTL_REQ,
    MATTX_MSG_SYS_IOCTL_REPLY,
    MATTX_MSG_SYS_STATFS_REQ, 
    MATTX_MSG_SYS_STATFS_REPLY,
    MATTX_MSG_SYS_FSTATFS_REQ, 
    MATTX_MSG_SYS_FSTATFS_REPLY,
    MATTX_MSG_SYS_NEWFSTATAT_REQ, 
    MATTX_MSG_SYS_NEWFSTATAT_REPLY,
    MATTX_MSG_SYS_FACCESSAT2_REQ, 
    MATTX_MSG_SYS_FACCESSAT2_REPLY,
    MATTX_MSG_SYS_READLINK_REQ, 
    MATTX_MSG_SYS_READLINK_REPLY,
    MATTX_MSG_SYS_READLINKAT_REQ, 
    MATTX_MSG_SYS_READLINKAT_REPLY,
    MATTX_MSG_SYS_GETDENTS64_REQ, 
    MATTX_MSG_SYS_GETDENTS64_REPLY,
    MATTX_MSG_SYS_PIPE2_REQ, 
    MATTX_MSG_SYS_PIPE2_REPLY,
    MATTX_MSG_SYS_SHMGET_REQ,
    MATTX_MSG_SYS_SHMGET_REPLY,
    MATTX_MSG_SYS_SHMAT_REQ,
    MATTX_MSG_SYS_SHMAT_REPLY,
    MATTX_MSG_SYS_SHMDT_REQ,
    MATTX_MSG_SYS_SHMDT_REPLY,
    MATTX_MSG_SYS_SHMCTL_REQ,
    MATTX_MSG_SYS_SHMCTL_REPLY,
    MATTX_MSG_DSM_PAGE_FAULT_REQ,
    MATTX_MSG_DSM_PAGE_FAULT_REPLY,
    MATTX_MSG_DSM_PAGE_UPDATE,
    MATTX_MSG_DSM_WRITE_ACQUIRE_REQ,
    MATTX_MSG_DSM_WRITE_ACQUIRE_REPLY,
    MATTX_MSG_DSM_INVALIDATE_REQ,
    MATTX_MSG_DSM_INVALIDATE_REPLY,
    MATTX_MSG_DSM_FLUSH_REQ,
    MATTX_MSG_DSM_FLUSH_REPLY,
    MATTX_MSG_SYS_EPOLL_WAIT_CANCEL, // appended last so the numbering of the older messages is unchanged
    MATTX_MSG_SYS_REQ_CANCEL,        // generic: a Surrogate thread gives up on a ticket-based request
    MATTX_MSG_SYS_WRITE_REQ,         // issue #67 (P2): write() of a Surrogate to a Deputy file, ticket based
    MATTX_MSG_SYS_WRITE_REPLY,
    MATTX_MSG_SYS_SETLKW_REQ,        // issue #67 (P2): F_SETLKW / F_OFD_SETLKW of a Surrogate on a Deputy file, ticket based
    MATTX_MSG_SYS_SETLKW_REPLY,
    MATTX_MSG_VFS_LOCK_REQ,          // issue #67 (P3): fcntl locks of a MattXFS file (F_SETLK / F_SETLKW / F_GETLK), ticket based
    MATTX_MSG_VFS_LOCK_REPLY,
    MATTX_MSG_VFS_FLOCK_REQ,         // issue #67 (P3): flock() of a MattXFS file, ticket based
    MATTX_MSG_VFS_FLOCK_REPLY,
    MATTX_MSG_SYS_FLOCK_REQ,         // issue #67 (P3): flock() of a Surrogate on a Deputy file (Ghost file), ticket based
    MATTX_MSG_SYS_FLOCK_REPLY,
    MATTX_MSG_VFS_SETATTR_REQ,       // issue #67 (P3): truncate() / ftruncate() (later chmod, chown, utimes) of a MattXFS file, ticket based
    MATTX_MSG_VFS_SETATTR_REPLY,
    MATTX_MSG_SYS_FSETATTR_REQ,      // issue #67 (P3): ftruncate / fchmod / fchown / futimens of a Surrogate on a Deputy file (Ghost file), ticket based
    MATTX_MSG_SYS_FSETATTR_REPLY,
    MATTX_MSG_VFS_MKDIR_REQ,         // issue #67 (P3, Track M): mkdir() on /mattxfs, ticket based
    MATTX_MSG_VFS_MKDIR_REPLY,
    MATTX_MSG_VFS_RMDIR_REQ,         // issue #67 (P3, Track M): rmdir() on /mattxfs, ticket based
    MATTX_MSG_VFS_RMDIR_REPLY,
    MATTX_MSG_VFS_RENAME_REQ,        // issue #67 (P3, Track M): rename() on /mattxfs, ticket based
    MATTX_MSG_VFS_RENAME_REPLY,
    MATTX_MSG_VFS_SYMLINK_REQ,       // issue #67 (P3, Track M): symlink() on /mattxfs, ticket based
    MATTX_MSG_VFS_SYMLINK_REPLY,
    MATTX_MSG_VFS_LINK_REQ,          // issue #67 (P3, Track M): link() on /mattxfs, ticket based
    MATTX_MSG_VFS_LINK_REPLY,
    MATTX_MSG_VFS_READLINK_REQ,      // issue #67 (P3, Track M): the target of a symlink of /mattxfs, ticket based
    MATTX_MSG_VFS_READLINK_REPLY,
    MATTX_MSG_VFS_FALLOCATE_REQ,     // issue #67 (P3, Track M): fallocate() on a MattXFS file, ticket based
    MATTX_MSG_VFS_FALLOCATE_REPLY,
    MATTX_MSG_SYS_FALLOCATE_REQ,     // issue #67 (P3, Track M): fallocate() of a Surrogate on a Deputy file (Ghost file), ticket based
    MATTX_MSG_SYS_FALLOCATE_REPLY,
    MATTX_MSG_SYS_UNLINKAT_REQ,      // issue #67 (P3, Track K): unlink / unlinkat / rmdir of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_UNLINKAT_REPLY,
    MATTX_MSG_SYS_MKDIRAT_REQ,       // issue #67 (P3, Track K): mkdir / mkdirat of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_MKDIRAT_REPLY,
    MATTX_MSG_SYS_RENAMEAT2_REQ,     // issue #67 (P3, Track K): rename / renameat / renameat2 of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_RENAMEAT2_REPLY,
    MATTX_MSG_SYS_LINKAT_REQ,     // issue #67 (P3, Track K): link / linkat of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_LINKAT_REPLY,
    MATTX_MSG_SYS_SYMLINKAT_REQ,  // issue #67 (P3, Track K): symlink / symlinkat of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_SYMLINKAT_REPLY,
    MATTX_MSG_SYS_FCHMODAT2_REQ,  // issue #67 (P3, Track K): chmod / fchmodat / fchmodat2 of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_FCHMODAT2_REPLY,
    MATTX_MSG_SYS_FCHOWNAT_REQ,  // issue #67 (P3, Track K): chown / lchown / fchownat of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_FCHOWNAT_REPLY,
    MATTX_MSG_SYS_TRUNCATE_REQ,  // issue #67 (P3, Track K): truncate of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_TRUNCATE_REPLY,
    MATTX_MSG_SYS_UTIMENSAT_REQ,  // issue #67 (P3, Track K): utimensat of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_UTIMENSAT_REPLY,
    MATTX_MSG_SYS_CHDIR_REQ,  // issue #67 (P3, Track K): chdir of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_CHDIR_REPLY,
    MATTX_MSG_SYS_FCHDIR_REQ,  // issue #67 (P3, Track K): fchdir of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_FCHDIR_REPLY,
    MATTX_MSG_SYS_GETCWD_REQ,  // issue #67 (P3, Track K): getcwd of a Surrogate (kprobe mode), Identity Theft, ticket based
    MATTX_MSG_SYS_GETCWD_REPLY,
    MATTX_MSG_VFS_STATFS_REQ,  // issue #67 (P3, Track M): statfs() / df of /mattxfs: the numbers of the home filesystem, ticket based
    MATTX_MSG_VFS_STATFS_REPLY,
    MATTX_MSG_POLL_ARM,       // 0078: Surrogate -> home: watch a proxied file for bits not yet known
    MATTX_MSG_POLL_EVENT,     // 0078: home -> Surrogate: the watched file shows these bits
    MATTX_MSG_POLL_DISARM,    // 0078: Surrogate -> home: the proxy FD is gone
    MATTX_MSG_GUARD_PAGE,     // 0113: a page of the migration that is a guard region (struct mattx_page_header, no data)
    MATTX_MSG_SYS_STATXAT_REQ,   // 0126: statx() by path of a Surrogate (kprobe mode), ticket based
    MATTX_MSG_SYS_STATXAT_REPLY,
    MATTX_MSG_MIGRATE_ABORT,  // 0153: target -> home: the import failed, the process stays at home
};

// 0153
struct mattx_migrate_abort {
    u32 orig_pid;
    char why[96];
} __attribute__((packed));

struct mattx_header {
    u32 magic; 
    u32 type;
    u32 length;
    u32 sender_id;
};

struct mattx_load_info {
    u32 cpu_load;    // Now instantaneous runqueue length!
    u32 mem_free_mb;
    u32 affinity;    // Node Speed / Affinity
    u32 accept_guests; // Explicit Cordon Flag!
};

struct mattx_vma_info {
    unsigned long vm_start;
    unsigned long vm_end;
    unsigned long vm_flags;
    u32 shmid; // The unique DSM ID
    u8 is_shm; // Flag indicating this is Shared Memory    
    u8 is_file;     // issue #67 (P3, 0032): a file mapping: no pages are sent, the stub maps the file at the target (mattx_vma_file)
    u16 file_idx;   // index into the mattx_vma_file table behind vmas[] (only if is_file)
};                  // (is_file + file_idx use the padding: sizeof() is still 32, the stub mirror is unchanged in size)

// One entry per is_file VMA, stored behind vmas[vma_count] in the blueprint (file_count entries)
struct mattx_vma_file {
    u64 pgoff;          // offset into the file, in BYTES
    u64 size;           // i_size at the home node: the target compares it before it maps
    s64 mtime_sec;      // mtime at the home node: same check
    s64 mtime_nsec;
    char path[256];     // absolute path at the home node (under DFSA_DIR: also on the target, else via /mattxfs/<home>)
} __attribute__((packed));

/*
 * One entry per inherited fd that the target opens itself instead of proxying (issue #74 follow-up, P3, 0035): a read-only
 * regular file below DFSA_DIR. Stored behind the file table of the blueprint (fdfile_count entries). The fds of the entries
 * that share one open file description (dup, fork) share one entry group: "group" is the index of the first entry of the
 * group, an entry with group == its own index opens the file, the others only get the same struct file again.
 */
struct mattx_fd_file {
    u32 fd;             // fd number
    u32 group;          // index of the first entry that has the same open file description (own index: the first)
    u32 flags;          // f_flags at the home node (O_NONBLOCK, O_DIRECT, ...)
    u32 cloexec;        // FD_CLOEXEC of this fd number
    u64 pos;            // f_pos at the home node (the freeze point)
    u64 size;           // i_size at the home node: the target compares it before it uses the file
    s64 mtime_sec;      // mtime at the home node: same check
    s64 mtime_nsec;
    char path[256];     // absolute path below DFSA_DIR
} __attribute__((packed));
// 0118: an entry with this size is a directory the Deputy has open (pos = its inode number at home, not a position)
#define MATTX_FD_FILE_DIR (~0ULL)
#define MATTX_FD_FILE_SIZE 304   // sizeof(struct mattx_fd_file): the stub carries a mirror of it, both sides check this

struct mattx_cpu_regs {
    uint64_t r15, r14, r13, r12, rbp, rbx, r11, r10;
    uint64_t r9, r8, rax, rcx, rdx, rsi, rdi, orig_rax;
    uint64_t rip, cs, eflags, rsp, ss;

};


// --- MESI Page States ---
enum mattx_dsm_page_state {
    MATTX_PAGE_INVALID = 0,
    MATTX_PAGE_SHARED,    // Read-Only
    MATTX_PAGE_EXCLUSIVE  // Read-Write (Dirty)
};


// NOTE: bin/mattx_stub.c hand-mirrors this struct (and mattx_migration_req
// below) byte-for-byte, since it's a separate userspace program that can't
// #include this kernel header. Keep both in sync -- a layout mismatch here
// silently corrupts the vmas[] flexible array offset the stub parses,
// which fails every page injection ("Failed to inject... res: 0") without
// any obvious error pointing back at the struct mismatch itself.
struct mattx_thread_info {
    uint32_t tid;
    struct mattx_cpu_regs regs;
    uint64_t fsbase;
    uint64_t gsbase;
    uint64_t clear_child_tid; // The Futex Wake Pointer!
    uint64_t set_child_tid;   // The Thread Init Pointer!
    // struct mattx_cpu_regs above is general-purpose registers only (it
    // mirrors struct pt_regs). It does NOT cover the FPU/SSE/AVX register
    // file (XMM/YMM/x87/MXCSR), which lives in a completely separate
    // per-task structure. Virtually every compiler-generated x86_64 binary
    // uses those registers routinely (glibc's memcpy/memset/strlen are
    // SSE2-vectorized by default on this ABI), so without capturing and
    // restoring this too, the resumed thread runs with the freshly-spawned
    // stub's own leftover FPU garbage instead of the real captured state.
    uint32_t fpu_size; // 0041c: always 0 -- the image travels in the FPU extension behind the blueprint (struct mattx_fpu_ext_hdr)
    u8 fpu_state[MATTX_FPU_STATE_MAX]; // legacy, unused since 0041c (the stub mirrors this layout)
} __attribute__((packed)); // FORCE EXACT LAYOUT

/*
 * 0151: who the process is. All of it is applied by mattx-stub with ordinary system calls, before it creates the
 * threads, and checked by the module before it takes the stub over. MUST STAY IN SYNC with bin/mattx_stub.c.
 */
#define MATTX_MAX_GROUPS 256            // a process with more supplementary groups is not migrated
struct mattx_identity {
    u32 ruid, euid, suid, fsuid;
    u32 rgid, egid, sgid, fsgid;
    u32 ngroups;
    u32 groups[MATTX_MAX_GROUPS];
    u64 cap_inh, cap_prm, cap_eff, cap_bset, cap_amb;
    u32 securebits;
    u32 valid;                          // 1: filled in (forward migration)
} __attribute__((packed));

struct mattx_migration_req {
    u32 orig_pid;
    u32 uid; 
    u32 gid; 
    u32 home_node; 
    
    u32 thread_count;
    struct mattx_thread_info threads[MAX_GANG_THREADS]; 
    
    uint64_t arg_start; 
    uint64_t arg_end;   
    uint64_t start_brk; // The start of the Heap
    uint64_t brk;       // The current end of the Heap
    uint64_t vdso_addr; // The vDSO Transplant Address!

    // The SOURCE node's CLOCK_MONOTONIC reading (ns since ITS OWN boot),
    // taken at freeze time. CLOCK_MONOTONIC is boot-relative, not
    // wall-clock, so this value is meaningless on any other node by
    // itself -- it only exists so the target node can compute the delta
    // needed to reinterpret a stale absolute clock_nanosleep() deadline
    // still resident in the migrated process's memory/stack. See
    // mattx_clock_fixup_register()/mattx_clock_fixup_consume() and the
    // clock_nanosleep kretprobe in mattx_hooks.c.
    uint64_t monotonic_at_freeze;

    char comm[16]; 
    char dfsa_dir[256]; 
    u32 fd_count;          
    u32 open_fds[MAX_CARRY_FDS];
    u32 vma_count;
    u8 mattxfs_enabled; 
    u8 local_libs;          // LOCAL_LIBS of the home node: the stub bind-mounts the local library trees into the MattXFS namespace (HPC fast path)
    u32 file_count;         // issue #67 (P3, 0032): mattx_vma_file entries behind vmas[vma_count]
    u32 fdfile_count;       // issue #74 (P3, 0035): mattx_fd_file entries behind the mattx_vma_file table
    char cwd[MATTX_CWD_MAX]; // 0094: the working directory of the process (home path), "": unknown, the stub stays in "/"
    u32 rlim_count;         // 0105: MATTX_RLIMITS when rlim[] is filled in (forward migration), else 0
    struct mattx_rlimit rlim[MATTX_RLIMITS]; // 0105: the resource limits of the process
    u32 state_count;        // 0108: entries of task_state[], same order as threads[]
    u32 dumpable;           // 0108: PR_GET_DUMPABLE of the process
    struct mattx_task_state task_state[MAX_GANG_THREADS]; // 0108
    u32 ipc_ns;             // 0137: the IPC namespace of the process at home (inode number): a shmid is only unique inside it
    struct mattx_identity identity; // 0151
    struct mattx_vma_info vmas[]; 
} __attribute__((packed)); // <-- FORCE EXACT LAYOUT

/*
 * 0041c: THE FPU EXTENSION of a blueprint.
 *
 * The complete XSAVE image of every thread (2440..2696 bytes with AVX-512, ~11 KB with AMX) does not fit the fixed
 * thread table of the blueprint, and it must not grow it: mattx-stub fetches the blueprint over netlink in chunks and
 * the stub never needs the FPU state (the kernel restores it at the hijack). So the images travel BEHIND the
 * blueprint, in the same wormhole message:
 *
 *   [ struct mattx_migration_req | vmas[] | mattx_vma_file[] | mattx_fd_file[] | FPU extension ]
 *
 * The stub is only sent the part in front of the extension (the length is computed from the three counts), the
 * receiving kernel keeps the whole message in pending_migration (pending_migration_len bytes). The extension is
 * struct mattx_fpu_ext_hdr, followed by 'count' entries of struct mattx_fpu_ext_ent + 'size' bytes of XSAVE image,
 * found by the TID the thread had on the source node (threads[i].tid).
 */
#define MATTX_FPU_EXT_MAGIC 0x3055504dU     // "MPU0"
#define MATTX_FPU_IMAGE_MAX 16384           // one thread's image: AVX-512 + AMX tiles still fit
struct mattx_fpu_ext_hdr {
    u32 magic;
    u32 count;
} __attribute__((packed));
struct mattx_fpu_ext_ent {
    u32 tid;
    u32 size;
} __attribute__((packed));
#define MATTX_FPU_EXT_MAX (sizeof(struct mattx_fpu_ext_hdr) + MAX_GANG_THREADS * (sizeof(struct mattx_fpu_ext_ent) + MATTX_FPU_IMAGE_MAX))

// Builds the extension in a scratch area at the very end of the (zeroed) blueprint buffer, behind everything the
// blueprint tables can ever fill, and moves it behind the fd table once the real length of the tables is known.
struct mattx_fpu_pack {
    u8 *base;       // scratch: MATTX_FPU_EXT_MAX bytes
    u32 used;       // header + entries so far
    u32 count;
};

/*
 * 0044: THE SIGNAL EXTENSION of a blueprint.
 *
 * The signal DISPOSITIONS (sigaction table: handler, flags, restorer, mask of the 64 signals) and the BLOCKED mask
 * of every thread are kernel state of the task, not memory: they do not travel with the pages. glibc installs its
 * SIGCANCEL handler lazily at the first pthread_cancel() and remembers that in memory (init_sigcancel), so after a
 * migration the pages say "installed" while the new task has no handler: the next cancel signal kills the process
 * (signal 32), and a handler set before the migration (SIGABRT, SIGSEGV ...) is gone on the other side.
 *
 * The extension sits right behind the FPU extension (the stub is never sent it, see struct mattx_fpu_ext_hdr):
 *
 *   [ ... | FPU extension | struct mattx_sig_ext_hdr | 64 x mattx_sig_ext_act | nthreads x mattx_sig_ext_thr ]
 *
 * Handler and restorer addresses are valid on the target: both sides run the same memory image.
 */
#define MATTX_SIG_EXT_MAGIC 0x3047534dU     // "MSG0"
#define MATTX_SIG_COUNT     64              // _NSIG on x86-64
struct mattx_sig_ext_hdr {
    u32 magic;
    u32 nthreads;
} __attribute__((packed));
struct mattx_sig_ext_act {                  // one signal: struct k_sigaction
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
} __attribute__((packed));
struct mattx_sig_ext_thr {                  // one thread, found by the TID it had on the source node
    u32 tid;
    u32 pad;
    u64 blocked;
} __attribute__((packed));
#define MATTX_SIG_EXT_MAX (sizeof(struct mattx_sig_ext_hdr) + MATTX_SIG_COUNT * sizeof(struct mattx_sig_ext_act) + \
                           MAX_GANG_THREADS * sizeof(struct mattx_sig_ext_thr))

// The blocked masks are collected while the threads are pinned (the capture holds a reference), placed at the end.
struct mattx_sig_pack {
    u32 count;
    u32 tid[MAX_GANG_THREADS];
    u64 blocked[MAX_GANG_THREADS];
};

/*
 * 0062: THE FD EXTENSION of the RETURN blueprint.
 *
 * The Surrogate's fd numbers are the application's fd numbers; the Deputy's table can hold the very same files under
 * OTHER numbers (a pipe created at home lands at 9 while the Surrogate hand-picks its own lowest free slot 3, a
 * F_DUPFD with a minimum, an fd given back out of order ...). Every ghost file of the Surrogate knows its number in
 * the Deputy's table (struct mattx_fake_fd_info.remote_fd). On the way home the Surrogate lists the ghosts whose two
 * numbers differ, the home node moves those files to the numbers the application uses before the Deputy is woken, so
 * a system call restarted at the recall (read/wait/poll ... on that fd) and everything the program does next hits the
 * right files. The extension sits right behind the signal extension (the stub is never sent it):
 *
 *   [ ... | FPU extension | signal extension | struct mattx_fd_ext_hdr | count x struct mattx_fd_ext_ent ]
 */
#define MATTX_FD_EXT_MAGIC 0x3044464dU      // "MFD0"
struct mattx_fd_ext_hdr {
    u32 magic;
    u32 count;
} __attribute__((packed));
struct mattx_fd_ext_ent {
    u32 local_fd;       // the number in the Surrogate's table (the application's number), plus MATTX_FD_CLOEXEC
    u32 remote_fd;      // the number in the Deputy's table (struct mattx_fake_fd_info.remote_fd)
} __attribute__((packed));
#define MATTX_FD_EXT_MAX (sizeof(struct mattx_fd_ext_hdr) + MAX_CARRY_FDS * sizeof(struct mattx_fd_ext_ent))

/*
 * 0082: THE EPOLL EXTENSION of the FORWARD blueprint (mattx_epmove.c): the epoll instances that move to the target.
 *
 *   [ ... | FPU extension | signal extension | struct mattx_ep_ext_hdr | count x (struct mattx_ep_inst | items) ]
 */
#define MATTX_EP_EXT_MAGIC 0x3050454dU      // "MEP0"
#define MATTX_EP_MAX_INST 32
#define MATTX_EP_MAX_ITEMS 2048             // of all instances together
struct mattx_ep_ext_hdr {
    u32 magic;
    u32 count;
} __attribute__((packed));
struct mattx_ep_inst {
    u32 fd;
    u32 cloexec;
    u32 nitems;
} __attribute__((packed));
struct mattx_ep_item {
    u32 tfd;
    u32 events;
    u64 data;
} __attribute__((packed));
#define MATTX_EP_EXT_MAX (sizeof(struct mattx_ep_ext_hdr) + MATTX_EP_MAX_INST * sizeof(struct mattx_ep_inst) + \
                          MATTX_EP_MAX_ITEMS * sizeof(struct mattx_ep_item))



struct mattx_page_header {
    uint64_t absolute_addr; // <--: The exact memory address!
    u32 length;
};

struct mattx_process_exit {
    u32 orig_pid;
    int exit_code; 
};

struct mattx_syscall_req {
    u32 orig_pid;
    u32 fd;
    u32 len;
    char data[]; 
};

struct mattx_recall_req {
    u32 orig_pid;
};

/*
 * open() / openat() (issue #67, P3): the path is the variable tail of the request, so every path the kernel accepts
 * (up to PATH_MAX - 1 bytes) can be sent; the request is sizeof(struct) + pathlen bytes long.
 */
struct mattx_sys_open_req {
    u32 orig_pid;
    int flags;
    int mode;
    u32 req_id;                 // ticket id (issue #67, P2); 0: legacy request, answered through the per-guest slot
    s32 dirfd;                  // AT_FDCWD: a relative path starts at the Deputy's cwd (a directory fd: see openat)
    u32 pathlen;                // bytes of filename[] including the NUL: 1 .. PATH_MAX
    char filename[];            // NUL terminated, must stay the LAST member
};

struct mattx_sys_open_reply {
    u32 orig_pid;
    int remote_fd;
    int error;
    u32 req_id;                 // echo of the request's ticket id (0: legacy)
};

struct mattx_sys_close_req {
    u32 orig_pid;
    u32 remote_fd;
};

struct mattx_sys_read_req {
    u32 orig_pid;
    u32 fd;
    size_t count;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = none)
    u32 flags;  // MATTX_READ_POSITIONAL or 0 (issue #67, P3: preadv)
    s64 pos;    // MATTX_READ_POSITIONAL: where to read (>= 0), the file position of the Deputy's file stays
};

// preadv(): read at pos and leave the file position of the Deputy's file alone (like MATTX_WRITE_POSITIONAL)
#define MATTX_READ_POSITIONAL 0x1

// issue #67, P3 (0034): the most one READ_REQ asks for. The home node decides what it really reads: a file with
// ->poll (pipe, socket, tty: a short read is normal there) keeps the old 4096 bytes, a regular file gets up to this.
// A bigger read() / pread() is split by the Surrogate into several requests (mattx_fake_read_one()).
#define MATTX_SYS_READ_MAX (1024 * 1024)

struct mattx_sys_read_reply {
    u32 orig_pid;
    ssize_t bytes_read;
    int error;
    u32 req_id; // echo of the request's ticket id; 0 = legacy reply (read(2) SIGSTOP fallback, no task_work)
    char data[];
};

struct mattx_sys_lseek_req {
    u32 orig_pid;
    u32 fd;
    loff_t offset;
    int whence;
    u32 req_id;                 // 0063: ticket id (the thread that asked waits on its own ticket); 0: legacy request, answered through the per-guest slot
};

struct mattx_sys_lseek_reply {
    u32 orig_pid;
    loff_t result_offset;
    int error;
    u32 req_id;                 // 0063: echo of the request's ticket id (0: legacy)
};

struct mattx_sys_statx_req {
    u32 orig_pid;
    u32 fd;
    u32 mask;
    u32 flags;
    u32 req_id;                 // 0063: ticket id (the thread that asked waits on its own ticket); 0: legacy request, answered through the per-guest slot
};

struct mattx_sys_statx_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // 0063: echo of the request's ticket id (0: legacy)
    struct statx statx_buf;
};

struct mattx_sys_dup_req {
    u32 orig_pid;
    u32 old_remote_fd;
    u32 new_local_fd; // -1 if dynamic dup, else specific fd for dup2/dup3
    u32 cloexec;      // 0055b: F_DUPFD_CLOEXEC: set the close_on_exec bit of the Deputy's new slot (dup/dup2 clear it)
    u32 min_fd;       // 0061: F_DUPFD(_CLOEXEC): the Deputy's slot is the lowest free one >= max(3, min_fd) (0 = plain dup)
    u32 req_id;     // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

struct mattx_sys_dup_reply {
    u32 orig_pid;
    int new_remote_fd;
    int error;
    u32 req_id;     // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_fsync_req {
    u32 orig_pid;
    u32 fd;
    loff_t start;
    loff_t end;
    int datasync;
    u32 req_id;                 // ticket id (issue #67, P2); 0: legacy request, answered through the per-guest slot
};

struct mattx_sys_fsync_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id (0: legacy)
};

// flock() on a Ghost file (issue #67, P3): the lock is taken on the Deputy's real file, on the home node
struct mattx_sys_flock_req {
    u32 orig_pid;
    u32 fd;
    u32 req_id;                 // ticket id, never 0
    int cmd;                    // F_SETLK (LOCK_NB) or F_SETLKW
    int type;                   // F_RDLCK (LOCK_SH), F_WRLCK (LOCK_EX) or F_UNLCK (LOCK_UN)
    u32 pad;
};

struct mattx_sys_flock_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * setattr of a MattXFS file (VFS_SETATTR, 0017a / 0017c) or of a Ghost file (SYS_FSETATTR, 0017d): truncate() /
 * ftruncate(), chmod / chown / utimes. The file is named by the message around it. valid tells what to change, it mirrors the
 * struct iattr of the VFS: SIZE, MODE (new_mode), UID / GID (new_uid / new_gid), ATIME / MTIME and, if the caller
 * gave an explicit time (utimensat() with a time, not UTIME_NOW), ATIME_SET / MTIME_SET with atime_* / mtime_*:
 * without them the HOME node's clock is used (no clock skew between the nodes). TIMES_SET makes the home node
 * do the owner check of utimensat() with explicit times; KILL_* are the ATTR_KILL_* flags of chown(). An unknown
 * bit is answered with -EINVAL. uid / gid: the home node wears the identity of the caller for the permission checks.
 */
#define MATTX_SETATTR_SIZE       0x001
#define MATTX_SETATTR_MODE       0x002
#define MATTX_SETATTR_UID        0x004
#define MATTX_SETATTR_GID        0x008
#define MATTX_SETATTR_ATIME      0x010
#define MATTX_SETATTR_MTIME      0x020
#define MATTX_SETATTR_ATIME_SET  0x040
#define MATTX_SETATTR_MTIME_SET  0x080
#define MATTX_SETATTR_TIMES_SET  0x100
#define MATTX_SETATTR_KILL_SUID  0x200
#define MATTX_SETATTR_KILL_SGID  0x400
#define MATTX_SETATTR_KILL_PRIV  0x800
#define MATTX_SETATTR_ALL        0xfff

struct mattx_setattr_attrs {
    u32 valid;              // MATTX_SETATTR_*
    u32 new_mode;           // MATTX_SETATTR_MODE
    u32 new_uid;            // MATTX_SETATTR_UID
    u32 new_gid;            // MATTX_SETATTR_GID
    s64 size;               // MATTX_SETATTR_SIZE (>= 0)
    s64 atime_sec;          // MATTX_SETATTR_ATIME_SET
    s64 atime_nsec;
    s64 mtime_sec;          // MATTX_SETATTR_MTIME_SET
    s64 mtime_nsec;
};

// ftruncate() / fchmod() / fchown() / futimens() on a Ghost file (issue #67, P3): the Deputy's real file is changed at the home node
struct mattx_sys_fsetattr_req {
    u32 orig_pid;
    u32 fd;
    u32 req_id;                 // ticket id, never 0
    u32 pad;
    struct mattx_setattr_attrs a;
};

struct mattx_sys_fsetattr_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

// fallocate() on a Ghost file (issue #67, P3): done on the Deputy's real file at the home node, the mode goes through unchanged
struct mattx_sys_fallocate_req {
    u32 orig_pid;
    u32 fd;
    u32 req_id;                 // ticket id, never 0
    u32 mode;                   // FALLOC_FL_*
    s64 offset;
    s64 len;
};

struct mattx_sys_fallocate_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * unlink() / unlinkat() / rmdir() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL
 * unlinkat() as the Deputy (Identity Theft), so cwd, dirfd, permissions, sticky bit and the errno are the kernel's.
 * unlink(p) is unlinkat(AT_FDCWD, p, 0) and rmdir(p) is unlinkat(AT_FDCWD, p, AT_REMOVEDIR) in the kernel itself:
 * the Surrogate sends all three as this one request. dirfd is the Deputy's FD (the Surrogate maps its Ghost directory
 * FD), AT_FDCWD for an absolute path or the Deputy's cwd. The path is the tail, same rules as the open request.
 */
struct mattx_sys_unlinkat_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 dirfd;
    u32 flags;                  // 0 or AT_REMOVEDIR (anything else is the kernel's -EINVAL)
    u32 pathlen;                // bytes of path[] including the NUL: 1 .. PATH_MAX
    u32 pad;
    char path[];                // NUL terminated, must stay the LAST member
};

struct mattx_sys_unlinkat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * mkdir() / mkdirat() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL mkdirat() as the
 * Deputy (Identity Theft), so the Deputy's umask, cwd, credentials and the errno are the kernel's. mkdir(p, m) is
 * mkdirat(AT_FDCWD, p, m) in the kernel itself. mode is what the application passed (the umask is applied at the home node).
 * dirfd and path: same rules as the unlinkat request.
 */
struct mattx_sys_mkdirat_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 dirfd;
    u32 mode;
    u32 pathlen;                // bytes of path[] including the NUL: 1 .. PATH_MAX
    u32 pad;
    char path[];                // NUL terminated, must stay the LAST member
};

struct mattx_sys_mkdirat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * rename() / renameat() / renameat2() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL
 * renameat2() as the Deputy (Identity Theft): cwd, both directory FDs, permissions, sticky bit, RENAME_NOREPLACE /
 * RENAME_EXCHANGE / RENAME_WHITEOUT and the errno are the kernel's. rename(a, b) is renameat2(AT_FDCWD, a, AT_FDCWD, b, 0) and
 * renameat() has flags 0. paths[] holds the old name (oldlen bytes incl. NUL) immediately followed by the new name (newlen
 * bytes incl. NUL), each 1 .. PATH_MAX. Each dirfd is the Deputy's FD (AT_FDCWD for an absolute path or the Deputy's cwd).
 */
struct mattx_sys_renameat2_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 olddirfd;
    s32 newdirfd;
    u32 flags;                  // RENAME_*; an unknown bit is the kernel's -EINVAL
    u32 oldlen;
    u32 newlen;
    u32 pad;
    char paths[];               // old NUL new NUL, must stay the LAST member
};

struct mattx_sys_renameat2_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * link() / linkat() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL linkat() as the Deputy
 * (Identity Theft): cwd, both directory FDs, permissions, protected_hardlinks, AT_SYMLINK_FOLLOW / AT_EMPTY_PATH and the
 * errno are the kernel's. link(a, b) is linkat(AT_FDCWD, a, AT_FDCWD, b, 0) in the kernel itself. paths[] holds the old name
 * (oldlen bytes incl. NUL; a single NUL is the empty name of AT_EMPTY_PATH) immediately followed by the new name (newlen bytes
 * incl. NUL), each 1 .. PATH_MAX. Each dirfd is the Deputy's FD (AT_FDCWD for an absolute path or the Deputy's cwd).
 */
struct mattx_sys_linkat_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 olddirfd;
    s32 newdirfd;
    u32 flags;                  // AT_SYMLINK_FOLLOW / AT_EMPTY_PATH; an unknown bit is the kernel's -EINVAL
    u32 oldlen;
    u32 newlen;
    u32 pad;
    char paths[];               // old NUL new NUL, must stay the LAST member
};

struct mattx_sys_linkat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * symlink() / symlinkat() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL symlinkat() as
 * the Deputy (Identity Theft). symlink(t, l) is symlinkat(t, AT_FDCWD, l) in the kernel itself. paths[] holds the TARGET
 * (targetlen bytes incl. NUL, 1 .. PATH_MAX) immediately followed by the link name (linklen bytes incl. NUL, 1 .. PATH_MAX).
 * The target is only stored, never resolved and never mapped: it is the application's string, byte for byte (a relative
 * target stays relative to the directory of the link). Only the link name has a directory FD (newdirfd, the Deputy's FD or
 * AT_FDCWD for an absolute link name or the Deputy's cwd).
 */
struct mattx_sys_symlinkat_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 newdirfd;
    u32 targetlen;
    u32 linklen;
    u32 pad;
    char paths[];               // target NUL linkname NUL, must stay the LAST member
};

struct mattx_sys_symlinkat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * chmod() / fchmodat() / fchmodat2() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL
 * fchmodat2() as the Deputy (Identity Theft): cwd, dirfd, permissions, the setuid/setgid rules and the errno are the kernel's.
 * chmod(p, m) is fchmodat2(AT_FDCWD, p, m, 0) and fchmodat(d, p, m) is fchmodat2(d, p, m, 0) in the kernel itself. flags is
 * AT_SYMLINK_NOFOLLOW / AT_EMPTY_PATH (an unknown bit is the kernel's -EINVAL); the dirfd is the Deputy's FD or AT_FDCWD.
 */
struct mattx_sys_fchmodat2_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 dirfd;
    u32 mode;
    u32 flags;
    u32 pathlen;                // with the NUL, 1 .. PATH_MAX
    char path[];                // must stay the LAST member
};

struct mattx_sys_fchmodat2_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * chown() / lchown() / fchownat() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL fchownat()
 * as the Deputy (Identity Theft): cwd, dirfd, CAP_CHOWN of the Deputy's credentials, the setuid clearing and the errno are the
 * kernel's. chown(p, u, g) is fchownat(AT_FDCWD, p, u, g, 0) and lchown() has AT_SYMLINK_NOFOLLOW in the kernel itself. uid and
 * gid are passed as they come (-1 = unchanged, 0xffffffff). flags is AT_SYMLINK_NOFOLLOW / AT_EMPTY_PATH (an unknown bit is the
 * kernel's -EINVAL); the dirfd is the Deputy's FD or AT_FDCWD.
 */
struct mattx_sys_fchownat_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 dirfd;
    u32 uid;
    u32 gid;
    u32 flags;
    u32 pathlen;                // with the NUL, 1 .. PATH_MAX
    char path[];                // must stay the LAST member
};

struct mattx_sys_fchownat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * truncate() (by path) of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL truncate() as the
 * Deputy (Identity Theft): cwd, write permission, immutable / append-only and the errno are the
 * kernel's. A negative length is the kernel's -EINVAL. (ftruncate() on a Ghost FD is a different path: SYS_FSETATTR.)
 */
struct mattx_sys_truncate_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s64 length;
    u32 pathlen;                // with the NUL, 1 .. PATH_MAX
    u32 pad;
    char path[];                // must stay the LAST member
};

struct mattx_sys_truncate_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * utimensat() of a Surrogate in kprobe mode (issue #67, P3, Track K): the home node runs the REAL utimensat() as the Deputy
 * (Identity Theft): cwd, dirfd, ownership / write permission (UTIME_NOW needs less than an explicit time), UTIME_NOW / UTIME_OMIT,
 * AT_SYMLINK_NOFOLLOW / AT_EMPTY_PATH and the errno are the kernel's. times[] holds the two struct __kernel_timespec of the
 * application by value (atime sec, atime nsec, mtime sec, mtime nsec) when has_times is 1; 0 means times == NULL (both now).
 * The path is NOT NULL here: utimensat(fd, NULL, ..) is futimens() and is not ours.
 */
struct mattx_sys_utimensat_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 dirfd;
    u32 flags;
    u32 has_times;              // 0: the application passed times == NULL
    u32 pathlen;                // with the NUL, 1 .. PATH_MAX
    s64 times[4];               // atime sec, atime nsec, mtime sec, mtime nsec (two struct __kernel_timespec)
    char path[];                // must stay the LAST member
};

struct mattx_sys_utimensat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * chdir() of a Surrogate in kprobe mode (issue #67, P3, Track K, step 0028): the home node runs the REAL chdir() as the Deputy
 * (Identity Theft): current->fs is the Deputy's fs_struct during the call, so the DEPUTY's cwd changes (the one every relative
 * path RPC resolves against); the Surrogate keeps no cwd of its own. Search permission, ENOTDIR, ELOOP and the errno are the
 * kernel's. path is 1 .. PATH_MAX bytes with the NUL.
 */
struct mattx_sys_chdir_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    u32 pathlen;                // with the NUL, 1 .. PATH_MAX
    u32 pad;
    char path[];                // must stay the LAST member
};

struct mattx_sys_chdir_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * fchdir() of a Surrogate in kprobe mode (issue #67, P3, Track K, step 0028): the home node runs the REAL fchdir() as the Deputy
 * (Identity Theft), so the DEPUTY's cwd changes. fd is the Deputy's FD behind the Surrogate's Ghost directory FD.
 */
struct mattx_sys_fchdir_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    s32 fd;
    u32 pad;
};

struct mattx_sys_fchdir_reply {
    u32 orig_pid;
    int error;
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
};

/*
 * getcwd() of a Surrogate in kprobe mode (issue #67, P3, Track K, step 0028): the home node runs the REAL getcwd() as the Deputy
 * (Identity Theft) and answers with the DEPUTY's cwd, the one every relative path RPC resolves against (and the one chdir() /
 * fchdir() of the Surrogate change). size is the application's buffer size, clamped to PATH_MAX by the Surrogate; the kernel's
 * -ERANGE / -ENOENT (removed cwd) / "(unreachable)" rules are the real call's. The reply's error is the length INCLUDING the NUL
 * (the real call's result) or -errno, the string itself is the tail (ticket payload).
 */
struct mattx_sys_getcwd_req {
    u32 orig_pid;
    u32 req_id;                 // ticket id, never 0
    u32 size;                   // 1 .. PATH_MAX
    u32 pad;
};

struct mattx_sys_getcwd_reply {
    u32 orig_pid;
    int error;                  // length incl. NUL, or -errno
    u32 req_id;                 // echo of the request's ticket id
    u32 pad;
    char data[];                // the cwd, error bytes incl. the NUL when error > 0; must stay the LAST member
};

struct mattx_sys_socket_req {
    u32 orig_pid;
    int domain;
    int type;
    int protocol;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

struct mattx_sys_socket_reply {
    u32 orig_pid;
    int remote_fd;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_connect_req {
    u32 orig_pid;
    u32 fd;
    struct sockaddr_storage addr;
    int addrlen;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

struct mattx_sys_connect_reply {
    u32 orig_pid;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_bind_req {
    u32 orig_pid;
    u32 fd;
    struct sockaddr_storage addr;
    int addrlen;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

struct mattx_sys_bind_reply {
    u32 orig_pid;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_listen_req {
    u32 orig_pid;
    u32 fd;
    int backlog;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

struct mattx_sys_listen_reply {
    u32 orig_pid;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
};

// Send/Recv Payloads ---
/*
 * SEND (sendto, issue #67 P2). Ticket based: the Surrogate thread waits for the real result on its own
 * ticket. One request carries at most MATTX_SEND_CHUNK bytes. A stream socket may be fed chunk by chunk;
 * a datagram / seqpacket socket cannot be split: total_len (what the application asked to send) tells the
 * home node that this request is only a part of it, and the answer is -EMSGSIZE, never a truncated datagram.
 */
#define MATTX_SEND_CHUNK (64 * 1024)

// The send flags that are carried to the home node (the home node always adds MSG_DONTWAIT | MSG_NOSIGNAL
// itself and does the waiting and the SIGPIPE on behalf of the application, see mattx_send_cancellable())
#define MATTX_SEND_FLAGS (MSG_OOB | MSG_DONTROUTE | MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE | MSG_EOR | MSG_CONFIRM)

struct mattx_sys_send_req {
    u32 orig_pid;
    u32 fd;
    int flags;
    size_t len;                 // bytes in data[], at most MATTX_SEND_CHUNK
    u32 req_id;                 // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
    u32 total_len;              // everything the application asked to send (0 = legacy: same as len)
    int addrlen;                // destination address (sendto's dest_addr), 0: none
    struct sockaddr_storage addr;
    char data[];                // must stay the LAST member
};

struct mattx_sys_send_reply {
    u32 orig_pid;
    ssize_t bytes_sent;         // bytes sent (0 .. len) or -errno; -EINTR: cancelled, nothing was sent
    int error;
    u32 req_id;                 // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_recv_req {
    u32 orig_pid;
    u32 fd;
    size_t size;
    int flags;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
    u32 want_addr; // 0054b: recvfrom() was called with a src_addr: the reply carries the source address (0 = no)
};

/*
 * 0054b: with want_addr the reply carries, in front of the data, a slot of sizeof(struct sockaddr_storage) bytes with the
 * source address (addrlen of them are valid; a stream socket leaves it at 0). Without want_addr (the bulk TCP path) the
 * data starts right at data[] and the reply keeps its size. The ticket gets the reply from addrlen on (struct
 * mattx_recvfrom_blob); the BUILD_BUG_ONs in handle_sys_recv_reply() keep the two layouts in sync.
 */
struct mattx_sys_recv_reply {
    u32 orig_pid;
    ssize_t bytes_recv;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
    u32 want_addr; // echo of the request's want_addr: the first sizeof(struct sockaddr_storage) bytes of data[] are the source address
    // From here on this is what the ticket carries when want_addr is set (see struct mattx_recvfrom_blob)
    int addrlen;   // length of the source address (0: none)
    int rsvd;
    char data[];
};

struct mattx_recvfrom_blob {
    int addrlen;
    int rsvd;
    struct sockaddr_storage addr;
    char data[];
};

struct mattx_sys_accept_req {
    u32 orig_pid;
    u32 fd; // The listening socket
    int flags;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

struct mattx_sys_accept_reply {
    u32 orig_pid;
    int remote_fd; // The newly created socket for the connection
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
    struct sockaddr_storage addr; // The IP of the client who connected
    int addrlen;
};

// Poll Structures
struct mattx_pollfd {
    u32 fd;
    short events;
    short revents;
    u64 user_data; // Carry the epoll payload across the network! ---
};

struct mattx_sys_poll_req {
    u32 orig_pid;
    int nfds;
    int timeout;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path: select, pselect6, fallback)
    struct mattx_pollfd fds[16]; // Max 16 FDs for this prototype
};

struct mattx_sys_poll_reply {
    u32 orig_pid;
    int nfds;
    int error;
    int retval; // The number of FDs with events
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
    struct mattx_pollfd fds[16];
};

struct mattx_sys_epoll_create_req {
    u32 orig_pid;
    int flags; // For epoll_create1
    u32 req_id; // ticket id of the waiting thread (0 = legacy SIGSTOP path)
};

struct mattx_sys_epoll_create_reply {
    u32 orig_pid;
    int remote_fd;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_epoll_ctl_req {
    u32 orig_pid;
    int epfd;
    int op;
    int fd;
    struct epoll_event event; // We pass the actual struct, not a pointer!
    u32 req_id; // ticket id of the waiting thread (0 = legacy SIGSTOP path)
};

// The first two members are the layout handle_sys_generic_int_reply reads (legacy path)
struct mattx_sys_epoll_ctl_reply {
    u32 orig_pid;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_epoll_wait_req {
    u32 orig_pid;
    int epfd;
    int maxevents;
    int timeout;
    u32 req_id; // matches the reply to the one thread that is waiting for it
};

struct mattx_sys_epoll_wait_reply {
    u32 orig_pid;
    int retval; // Number of events, or error
    u32 req_id;
    struct epoll_event events[]; // Flexible array for the returned events!
};

/*
 * A Surrogate thread blocked in a proxied epoll_wait(). Only that thread sleeps (see
 * mattx_epoll_wait_tw_fn() in mattx_hooks.c); the other threads of the process keep running,
 * which they must, since one of them is usually what makes the epoll ready.
 */
struct mattx_epoll_pending {
    struct list_head node;
    u32 orig_pid;
    u32 req_id;
    int home_node;
    struct completion done;
    int retval;
    struct epoll_event *events; // kmalloc'ed by the reply handler, owned by the waiter afterwards
};
struct mattx_sys_epoll_wait_cancel {
    u32 orig_pid;
    u32 req_id;
};
/*
 * THE TICKET: one proxied request that exactly ONE Surrogate thread waits for (the skeleton is in
 * mattx_fileio.c, the task_works in mattx_hooks.c show the pattern). The syscall-specific parts
 * stay flat and per syscall; only this small skeleton is shared.
 */
struct mattx_ticket {
    struct list_head node;
    u32 orig_pid;
    int home_node;
    u32 req_id;                 // never 0
    struct completion done;
    long retval;                // the syscall's result on the home node, or -errno
    void *data;                 // optional reply payload (kmalloc'ed), owned by the ticket
    size_t data_len;
    size_t data_cap;            // most bytes the waiter can take: a bigger reply is a protocol error
};

// A Surrogate thread gives up on a ticket-based request: the home node finishes it (generic CANCEL)
struct mattx_sys_req_cancel {
    u32 orig_pid;
    u32 req_id;
};

/*
 * WRITE (issue #67, P2): write() of a Surrogate to a pipe / FIFO / socket / eventfd / file of the Deputy.
 * No longer fire-and-forget: the Surrogate thread waits on its own ticket for the real result, so errors
 * (EPIPE, EAGAIN, EBADF), blocking (full pipe / socket buffer) and backpressure reach the application.
 * One request carries at most MATTX_WRITE_CHUNK bytes; the Surrogate asks chunk by chunk.
 */
#define MATTX_WRITE_CHUNK 4096

/*
 * pwrite64() (issue #67, P3): MATTX_WRITE_POSITIONAL says "write at pos and leave the file position of the Deputy's
 * file alone". Without it (write(2)) the home node writes at, and advances, the position of its own file.
 */
#define MATTX_WRITE_POSITIONAL 0x1

struct mattx_sys_write_req {
    u32 orig_pid;
    u32 fd;
    u32 req_id;                 // ticket id, never 0
    u32 len;                    // bytes in data[], at most MATTX_WRITE_CHUNK
    u32 flags;                  // MATTX_WRITE_POSITIONAL or 0
    u32 pad;
    s64 pos;                    // MATTX_WRITE_POSITIONAL: where to write (>= 0)
    char data[];                // must stay the LAST member
};

/*
 * F_SETLKW / F_OFD_SETLKW (issue #67, P2): the blocking lock of a Surrogate thread on a file of the Deputy.
 * The request carries the struct flock; the kernel does not write it back for these commands, so the reply
 * is only the result. The home node waits in the kernel's own lock wait (fairness, EDEADLK) in an Engine 2
 * helper that wears the identity of the Deputy; the Deputy itself is not woken.
 */
struct mattx_sys_setlkw_req {
    u32 orig_pid;
    int fd;                     // the FD in the Deputy's table
    int cmd;                    // F_SETLKW or F_OFD_SETLKW
    u32 req_id;                 // ticket id, never 0
    struct flock fl;
};

struct mattx_sys_setlkw_reply {
    u32 orig_pid;
    u32 req_id;                 // echo of the request's ticket id
    s64 retval;                 // 0 or -errno; -EINTR: cancelled
};

struct mattx_sys_write_reply {
    u32 orig_pid;
    u32 req_id;                 // echo of the request's ticket id
    s64 retval;                 // bytes written (0 .. len) or -errno; -EINTR: cancelled, nothing was written
};

/*
 * ENGINE 2 (home node): a wait that has no poll interface (open of a FIFO, F_SETLKW, ...) runs in a
 * helper kthread that accepts SIGKILL. The kworker of the request owns it: it waits in short rounds,
 * looks for CANCEL / unload / lost link every round and kicks the helper (a signal) when the Surrogate
 * gave up. mattx_blocker_finish() always joins the helper, so nothing outlives the kworker.
 */
struct mattx_blocker;
struct mattx_blocker *mattx_blocker_start(const char *name, long (*fn)(void *arg), void *arg);
bool mattx_blocker_wait(struct mattx_blocker *b, unsigned long timeout);   // true: fn has returned
void mattx_blocker_kick(struct mattx_blocker *b);                          // SIGKILL: the interruptible wait in fn returns
long mattx_blocker_finish(struct mattx_blocker *b);                        // join, free, return fn's result

/*
 * Read-only coverage counter as a module parameter (/sys/module/mattx/parameters/<name>): an atomic_long_t that the
 * code bumps with atomic_long_inc() and sysfs reads with atomic_long_read().
 */
#define MATTX_COUNTER_PARAM(name, var)                                                          \
    static int mattx_param_##name##_get(char *buf, const struct kernel_param *kp)               \
    { return sysfs_emit(buf, "%ld\n", atomic_long_read(&(var))); }                              \
    static const struct kernel_param_ops mattx_param_##name##_ops = { .get = mattx_param_##name##_get }; \
    module_param_cb(name, &mattx_param_##name##_ops, NULL, 0444)

struct mattx_ticket *mattx_ticket_add(u32 orig_pid, int home_node, size_t data_cap);
void mattx_ticket_del(struct mattx_ticket *t);
bool mattx_ticket_complete(int home_node, u32 orig_pid, u32 req_id, long retval, const void *data, size_t len);
int mattx_ticket_wait(struct mattx_ticket *t, long timeout);
int mattx_ticket_wait_killable(struct mattx_ticket *t);     // 0032a; 0094: used by the cwd mirror

/*
 * 0036a (issue #83): what an interrupted request shows the application.
 * A migration freeze or a recall interrupts the wait of a Surrogate thread with a task_work (TIF_NOTIFY_SIGNAL), a
 * signal with TIF_SIGPENDING: signal_pending() is true for both. The home node answers the CANCEL with the final
 * result, which is -EINTR when nothing was consumed. -EINTR must NOT reach the application then: a C program that
 * reads stdin (colibri) takes the read error for the end of its input and exits. A native read() on a pipe returns
 * -ERESTARTSYS in the same situation and the kernel restarts it (or turns it into EINTR if a handler without
 * SA_RESTART ran), so do the same. Without a pending signal / task_work (lost link, dead home node) there is nothing
 * that restarts a system call: -ERESTARTSYS would leak as errno 512, so it stays -EINTR.
 */
static inline long mattx_ticket_errno(long retval)
{
    if (retval == -EINTR && signal_pending(current))
        return -ERESTARTSYS;
    return retval;
}

/*
 * 0037c: the same for poll(), select() and pselect6(), which natively return -ERESTARTNOHAND: restart the call if no
 * signal handler ran (a stop/continue, the freeze of a migration or recall), EINTR if one did. Only for a wait
 * WITHOUT a timeout (timeout < 0): a restart would run the full timeout again. A call with a timeout keeps its
 * EINTR (a native select() with a timeout returns EINTR as well, and a poll() applications must handle it).
 */
static inline long mattx_ticket_errno_nohand(long retval, int timeout_ms)
{
    if (timeout_ms < 0 && retval == -EINTR && signal_pending(current))
        return -ERESTARTNOHAND;
    return retval;
}
// write() of a Surrogate thread to a Deputy file (issue #67, P2): chunks of MATTX_WRITE_CHUNK, one ticket each.
// Bytes written or -errno. Raises SIGPIPE on -EPIPE, like write(2). Runs in the calling thread (task_work or fop).
int mattx_wormhole_flock(u32 orig_pid, int home_node, u32 remote_fd, int cmd, int type);
int mattx_wormhole_fsetattr(u32 orig_pid, int home_node, u32 remote_fd, const struct iattr *attr);
int mattx_wormhole_fallocate(u32 orig_pid, int home_node, u32 remote_fd, int mode, loff_t offset, loff_t len);
u32 mattx_setattr_valid_from_iattr(const struct iattr *attr, struct mattx_setattr_attrs *a);
ssize_t mattx_wormhole_write(u32 orig_pid, int home_node, u32 remote_fd, const char __user *ubuf, size_t count,
                              bool positional, loff_t pos);
// fsync()/fdatasync() of a Surrogate thread on a Deputy file (issue #67, P2): one request, one ticket. 0 or -errno.
int mattx_wormhole_fsync(u32 orig_pid, int home_node, u32 remote_fd, loff_t start, loff_t end, int datasync);
struct mattx_epoll_pending *mattx_epoll_pending_add(u32 orig_pid, int home_node);
void mattx_epoll_pending_del(struct mattx_epoll_pending *p);
void mattx_epoll_cancelled_purge(void);

struct mattx_sys_getsockname_req { 
    u32 orig_pid; int fd; 
    u32 req_id;                 // 0098: the ticket of the waiting thread
};

struct mattx_sys_getsockname_reply { 
    u32 orig_pid; 
    int error; 
    struct sockaddr_storage addr; 
    int addrlen; 
    u32 req_id;                 // 0098
};

struct mattx_sys_getpeername_req { 
    u32 orig_pid; int fd; 
    u32 req_id;                 // 0099: the ticket of the waiting thread
};

struct mattx_sys_getpeername_reply { 
    u32 orig_pid; 
    int error; 
    struct sockaddr_storage addr; 
    int addrlen; 
    u32 req_id;                 // 0099
};

#define MATTX_SOCKOPT_MAX 4096          // 0100: most bytes of an option value that travel

struct mattx_sys_setsockopt_req { 
    u32 orig_pid; 
    int fd; 
    int level; 
    int optname; 
    int optlen; 
    u32 req_id;                 // 0100: the ticket of the waiting thread
    char optval[]; 
};

struct mattx_sys_setsockopt_reply { 
    u32 orig_pid; 
    int error; 
    u32 req_id;                 // 0100
};

struct mattx_sys_getsockopt_req { 
    u32 orig_pid; 
    int fd; 
    int level; 
    int optname; 
    int optlen;                 // 0101: at most MATTX_SOCKOPT_MAX
    u32 req_id;                 // 0101
    char optval[];              // 0101: what the caller's buffer holds, some options read it
};

struct mattx_sys_getsockopt_reply { 
    u32 orig_pid; 
    int error; 
    u32 req_id;                 // 0101
    int optlen;                 // the length the kernel wrote back, may exceed the buffer; optval[] follows it
    char optval[]; 
};

struct mattx_sys_sendmsg_req {
    u32 orig_pid;
    int fd;
    int flags;
    int addrlen;
    size_t datalen;             // bytes in data[], at most MATTX_SEND_CHUNK
    struct sockaddr_storage addr;
    u32 req_id;                 // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
    u32 total_len;              // everything the application asked to send (0 = legacy: same as datalen)
    char data[]; // Flexible array for the flattened data!
};

struct mattx_sys_sendmsg_reply {
    u32 orig_pid;
    ssize_t bytes_sent;         // bytes sent (0 .. datalen) or -errno; -EINTR: cancelled, nothing was sent
    int error;
    u32 req_id;                 // echo of the request's ticket id (0 = legacy reply)
};

struct mattx_sys_recvmsg_req {
    u32 orig_pid;
    int fd;
    int flags;
    int addrlen;
    size_t datalen;
    u32 req_id; // ticket id: matches the reply to the one thread that waits for it (0 = legacy SIGSTOP path)
};

// The flags a Ghost recvmsg() forwards to the home node. MSG_ERRQUEUE is not one of them: it needs ancillary data.
#define MATTX_RECVMSG_FLAGS (MSG_PEEK | MSG_WAITALL | MSG_TRUNC | MSG_DONTWAIT | MSG_OOB)

// What a ticket-based RECVMSG_REPLY hands to the waiting thread: the reply from addrlen on. Keep the
// layout in sync with the tail of struct mattx_sys_recvmsg_reply (BUILD_BUG_ONs in mattx_recvmsg_tw_fn()).
struct mattx_recvmsg_blob {
    int addrlen;                    // length of the source address (0: none)
    int msg_flags;                  // MSG_TRUNC, MSG_EOR, MSG_OOB, MSG_CTRUNC
    struct sockaddr_storage addr;
    char data[];
};

struct mattx_sys_recvmsg_reply {
    u32 orig_pid;
    ssize_t bytes_recv;
    int error;
    u32 req_id; // echo of the request's ticket id (0 = legacy reply)
    // From here on this is what the ticket carries (see struct mattx_recvmsg_blob)
    int addrlen;
    int msg_flags;
    struct sockaddr_storage addr;
    char data[]; // Flexible array for the flattened data!
};

struct mattx_sys_uname_req { 
    u32 orig_pid; 
    u32 req_id;                 // ticket id, 0 = legacy request of the SIGSTOP fallback (per-guest slot)
};
struct mattx_sys_uname_reply { 
    u32 orig_pid; 
    int error; 
    struct new_utsname uts; 
    u32 req_id;                 // echo of the request's ticket id (0: legacy slot reply)
};

struct mattx_sys_prlimit64_req {         // 0106: the Surrogate changed a limit, the Deputy follows
    u32 orig_pid;
    u32 req_id;
    u32 resource;
    u32 pad;
    u64 cur;
    u64 max;
};
struct mattx_sys_prlimit64_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
};

struct mattx_sys_prctl_req {            // 0107: PR_SET_PDEATHSIG / PR_GET_PDEATHSIG only
    u32 orig_pid;
    u32 req_id;
    int option;
    int sig;                            // PR_SET_PDEATHSIG
};
struct mattx_sys_prctl_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    int sig;                            // PR_GET_PDEATHSIG
};


#define MATTX_CTL_MAX 4096              // 0103: largest struct an fcntl() / ioctl() of a ghost fd may carry

struct mattx_sys_fcntl_req { 
    u32 orig_pid;
    int fd;
    int cmd;
    u32 req_id;
    u32 in_len;                 // bytes of the caller's struct that follow
    u32 out_len;                // bytes wanted back; in_len == out_len == 0: arg is a plain value
    u64 arg;
    u8 data[];
};

struct mattx_sys_fcntl_reply { 
    u32 orig_pid; 
    int error;                  // the result of the call, >= 0 or -errno
    u32 req_id;
    u32 out_len;
    u8 data[];
};

struct mattx_sys_ioctl_req { 
    u32 orig_pid; 
    int fd; 
    u32 cmd;
    u32 req_id;
    u32 in_len;                 // bytes of the caller's struct that follow
    u32 out_len;                // bytes wanted back; in_len == out_len == 0: arg is a plain value
    u64 arg;                    // SIOCGIFCONF: 1 = the caller passed a buffer
    u8 data[];
};

struct mattx_sys_ioctl_reply { 
    u32 orig_pid; 
    int error;                  // the result of the call, >= 0 or -errno
    u32 req_id;
    int ifc_len;                // SIOCGIFCONF only; data[] follows it directly
    u8 data[];
};


// statfs() (0125, kprobe mode): ticket based, the path is the tail of the request (PATH_MAX, with the NUL)
struct mattx_sys_statfs_req {
    u32 orig_pid;
    u32 req_id;
    u32 pathlen;
    u32 pad;
    char path[];                // must stay the LAST member
};

struct mattx_sys_statfs_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    u32 pad;
    struct statfs buf;
};

struct mattx_sys_fstatfs_req {          // 0110
    u32 orig_pid;
    u32 req_id;
    int fd;
};

struct mattx_sys_fstatfs_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    struct statfs buf;
};

// stat() / lstat() / fstatat() by path (0126, kprobe mode): ticket based, the path is the tail (PATH_MAX, with the NUL)
struct mattx_sys_newfstatat_req {
    u32 orig_pid;
    u32 req_id;
    s32 dfd;                    // the Deputy's directory or AT_FDCWD
    s32 flags;
    u32 pathlen;
    u32 pad;
    char path[];                // must stay the LAST member
};

struct mattx_sys_newfstatat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    u32 pad;
    struct stat buf;
};

// statx() by path (0126). statx() of a Ghost descriptor itself is MATTX_MSG_SYS_STATX_REQ, sent by its getattr()
struct mattx_sys_statxat_req {
    u32 orig_pid;
    u32 req_id;
    s32 dfd;
    s32 flags;
    u32 mask;
    u32 pathlen;
    char path[];                // must stay the LAST member
};

struct mattx_sys_statxat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    u32 pad;
    struct statx buf;
};

// access() / faccessat() / faccessat2() (0127, kprobe mode): ticket based, the path is the tail (PATH_MAX, with the NUL)
struct mattx_sys_faccessat2_req {
    u32 orig_pid;
    u32 req_id;
    s32 dfd;                    // the Deputy's directory or AT_FDCWD
    s32 mode;
    s32 flags;                  // access() and faccessat() have none
    u32 pathlen;
    char path[];                // must stay the LAST member
};

struct mattx_sys_faccessat2_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    u32 pad;
};

// readlink() / readlinkat() (0128, kprobe mode): ticket based, the path is the tail (PATH_MAX, with the NUL)
struct mattx_sys_readlink_req {
    u32 orig_pid;
    u32 req_id;
    u32 bufsiz;
    u32 pathlen;
    char path[];                // must stay the LAST member
};

struct mattx_sys_readlink_reply {
    u32 orig_pid;
    int error;                  // the length of data[], or -errno
    u32 req_id;
    u32 pad;
    char data[];
};

struct mattx_sys_readlinkat_req {
    u32 orig_pid;
    u32 req_id;
    s32 dfd;                    // the Deputy's directory or AT_FDCWD
    u32 bufsiz;
    u32 pathlen;
    u32 pad;
    char path[];                // must stay the LAST member
};

struct mattx_sys_readlinkat_reply {
    u32 orig_pid;
    int error;
    u32 req_id;
    u32 pad;
    char data[];
};

struct mattx_sys_getdents64_req {       // 0117
    u32 orig_pid;
    u32 req_id;
    int fd; u32 count;
};

struct mattx_sys_getdents64_reply {
    u32 orig_pid;
    u32 req_id;
    int error;                          // bytes in data[] (linux_dirent64 records), or -errno
    u32 pad;
    char data[];
};

struct mattx_sys_pipe2_req { 
    u32 orig_pid; 
    int flags; 
    u32 req_id;                 // 0066: ticket id, 0 = legacy request of the SIGSTOP fallback (per-guest slot)
};

struct mattx_sys_pipe2_reply { 
    u32 orig_pid; 
    int error; 
    int fd0; 
    int fd1; 
    u32 req_id;                 // 0066: echo of the request's ticket id (0: legacy slot reply)
};







struct mattx_fake_fd_info {
    int home_node;
    u32 orig_pid;
    u32 remote_fd;
};

// 0078: truthful ghost poll (mattx_gpoll.c)
struct mattx_poll_arm {
    u32 orig_pid;
    u32 remote_fd;
    u32 watch_id;
    u32 seq;
    u32 have;           // poll bits the Surrogate already knows
};
struct mattx_poll_event {
    u32 watch_id;
    u32 seq;
    u32 mask;
};
struct mattx_poll_disarm {
    u32 watch_id;
};
#define MATTX_POLL_IN_BITS  (EPOLLIN | EPOLLRDNORM | EPOLLRDBAND | EPOLLPRI | EPOLLERR)
#define MATTX_POLL_OUT_BITS (EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND | EPOLLERR)
#define MATTX_POLL_ALL_BITS ((__force __poll_t)~0U)
__poll_t mattx_gpoll_poll(struct file *file, struct poll_table_struct *wait);
void mattx_gpoll_consume(u32 orig_pid, u32 remote_fd, __poll_t bits);
void mattx_gpoll_release(struct file *file);
void mattx_gpoll_node_gone(int node);
void mattx_gpoll_init(void);
void mattx_gpoll_exit(void);
struct file *mattx_get_deputy_file(u32 orig_pid, int remote_fd);

/*
 * An anon_inode file never gets FMODE_PREAD / FMODE_PWRITE (only do_dentry_open() sets them), so pread64() / pwrite64()
 * on an inherited or proxied fd failed with ESPIPE in the Surrogate before the request left the node. The Deputy's
 * node decides: it answers ESPIPE itself when the real file cannot do positional I/O (a pipe, a socket).
 */
static inline void mattx_proxy_allow_positional(struct file *f)
{
    if (f && !IS_ERR(f))
        f->f_mode |= FMODE_PREAD | FMODE_PWRITE;
}

struct mattx_rpc_work {
    struct work_struct work;
    pid_t local_pid;
    u32 orig_pid;
    int home_node;
    
    // For OPEN
    char filename[256];
    int flags;
    int mode;

    // For STATX
    bool is_statx;
    int remote_fd;
    u32 mask;
    struct statx __user *statx_buffer;

    // For DUP
    int new_local_fd; // -1 if just dup()
    
    // For UNLINK
    bool is_unlink; // For the Kprobe worker

    // For LSEEK
    bool is_lseek;
    loff_t offset;
    int whence;

    // For FSYNC
    bool is_fsync;
    loff_t fsync_start;
    loff_t fsync_end;
    int datasync;

    // For SOCKET
    bool is_socket;
    int domain;
    int type;
    int protocol;

    // For CONNECT / BIND
    bool is_connect;
    bool is_bind;
    struct sockaddr_storage addr;
    int addrlen;

    // For LISTEN
    bool is_listen;
    int backlog;

    // --- Send/Recv Workqueue Fields ---
    bool is_sendto;
    bool is_recvfrom;
    void __user *buff;
    size_t len;
    size_t size;    

    // For ACCEPT
    bool is_accept;

    int nfds;
    int timeout;
    int timeout_ms;     // the home side epoll_wait waiter

    // For EPOLL_CTL ---
    bool is_epoll_ctl;
    int epoll_op;
    struct epoll_event epoll_ev;

    // For EPOLL_WAIT ---
    bool is_epoll_wait;
    int epoll_maxevents;
    void __user *epoll_events_ptr;
    u32 epoll_req_id; // home-node side: echoed back in the reply


    // For SENDMSG & RECVMSG ---
    bool is_sendmsg;
    bool is_recvmsg;
    struct msghdr __user *msg_ptr;


    // For PRLIMIT64



    // For META FETCHERS (Microstep 2.2)
    bool is_statfs, is_newfstatat, is_faccessat2, is_readlink, is_readlinkat;
    int meta_dfd, meta_flags, meta_mode;
    size_t meta_bufsiz;
    char meta_path[256];
    void __user *meta_buf_ptr;


    // For PIPE2
    bool is_pipe2;
    int pipe2_flags;
    void __user *pipe2_pipefd;

    // For DSM Control Plane ---
    bool is_shmget;
    bool is_shmctl;
    bool is_shmdt;
    bool is_shmat;
    int shm_key;
    size_t shm_size;
    int shm_flg;
    int shm_id;
    int shm_cmd;
    unsigned long shm_addr;
};

struct mattx_link {
    int node_id;
    u32 ip_addr; 
    struct socket *sock;
    struct sock *sk;
    struct task_struct *receiver_thread;
};


struct mattx_dsm_mapping {
    unsigned long base_addr;
    u32 shmid;
    u32 ipc_ns;                     // 0137: copied from the guest, for the Data Bombs
    unsigned long size;
    // The three tables have one entry per page of the segment (npages), allocated from the segment's size
    // (mattx_dsm_map_init() in mattx_guest.c): there is no limit on the size of a segment.
    unsigned long npages;           // DIV_ROUND_UP(size, PAGE_SIZE)
    unsigned long *present_pages;   // Tracks mapped pages! (bitmap of npages bits)
    void **pages;                   // The Physical Page Pool!
    u8 *page_states;                // Local MESI State (VM2)
    struct mattx_dsm_tables *tbl;   // owns the three tables (one reference-counted block); NULL: none
};


// 0046b (issue #85): a plain [start, end) address range. A Surrogate remembers the ranges of its stub's OWN mappings (the
// stub's libc, ld.so, libnl, heap, stack, dummy-thread stacks: everything the blueprint did not carve) so they are not
// shipped home with every recall. Sorted by start, never overlapping.
struct mattx_own_range {
    unsigned long start;
    unsigned long end;
};

// 0115: a file mapping the stub made for the forward blueprint: the Deputy still has exactly this one
struct mattx_file_range {
    unsigned long start;
    unsigned long end;
    unsigned long pgoff;
    dev_t dev;
    unsigned long ino;
};

struct mattx_guest_info {
    pid_t local_pid;
    u32 orig_pid;
    int home_node;
    u32 ipc_ns;             // 0137: IPC namespace of the process at home; (home_node, ipc_ns, shmid) names a segment
    wait_queue_head_t *rpc_wq;
    int rpc_remote_fd;
    bool rpc_done;
    void *rpc_read_buf;
    ssize_t rpc_read_bytes;
    loff_t rpc_lseek_res;
    struct statx *rpc_statx_buf;
    int rpc_fsync_res;
    bool is_migrating; // The Migration Lock!
    // 0036c (issue #83): the RETURN blueprint of a recall is on its way home (set just before it is sent). A Surrogate
    // that dies after this point is the normal end of a recall (the Deputy is resumed with the blueprint). One that
    // dies while is_migrating is set but this is not: the recall never delivered anything, the Deputy is still
    // stopped and needs its exit notice, or it stays stopped for ever.
    bool recall_committed;

    // 0046b (issue #85): the stub's own mappings (kmalloc'd, MAX_OWN_RANGES at most), recorded at import, freed in
    // remove_guest_process(). They are the ranges the return blueprint must NOT carry: they are not the app's memory.
    struct mattx_own_range *own_ranges;
    int own_count;

    // 0115: the file mappings the stub made at import (kmalloc'd), freed in remove_guest_process(). Only these may be
    // left out of the return pump: a file mapped later, on this node, is not known to the Deputy.
    struct mattx_file_range *file_ranges;
    int file_range_count;

    // The real wait status of the Surrogate: the raw status word do_group_exit() takes ((code & 0xff) << 8 for
    // exit_group(), the signal number (| 0x80: core) for a death by signal), recorded by the do_group_exit kprobe
    // (mattx_hooks.c). The Guest Watcher sends it home as mattx_process_exit.exit_code; -1 means "unknown".
    bool exit_status_valid;
    int exit_status;

    // The Guest Watcher: when the LEADER of the Surrogate was first seen as a zombie while other threads of the
    // group were still inside do_exit() (in jiffies, 0: not seen). Bounds how long the funeral waits for them.
    unsigned long zombie_since;

    // The TID Translation Map ---
    int thread_count;
    u32 orig_tids[MAX_GANG_THREADS];
    pid_t local_tids[MAX_GANG_THREADS];    

    // The DSM Translation Map ---
    int dsm_count;
    int dsm_cap;                            // entries allocated in dsm_map
    struct mattx_dsm_mapping *dsm_map;      // grows on demand: there is no limit on the segments of a guest

    // --- MODE 3: Single-Step Tracking ---
    bool dsm_step_pending;
    bool dsm_step_is_write;
    unsigned long dsm_step_addr;
    u32 dsm_step_shmid;
};


// A shared mapping that must never become writable (SHM_RDONLY): mprotect(PROT_WRITE) then fails with EACCES.
// The mapping was counted as "may write" when it was made, that count is given back. Under mmap_write_lock.
static inline void mattx_vma_deny_write(struct vm_area_struct *vma)
{
    if (vma->vm_file && (vma->vm_flags & (VM_SHARED | VM_MAYWRITE)) == (VM_SHARED | VM_MAYWRITE))
        mapping_unmap_writable(vma->vm_file->f_mapping);
    vm_flags_clear(vma, VM_MAYWRITE);
}

// DSM MESI: The Master Directory (VM1) ---
struct mattx_dsm_master_dir {
    bool in_use;                        // <-- Tracks if this slot is active
    u32 shmid;
    u32 ipc_ns;                         // 0137: the IPC namespace of the segment (inode number)
    u32 home_pid;                       // <-- The PID on VM1 to use for memory reading!    
    // The tables have one entry per page of the segment (npages): there is no limit on the size of a segment
    unsigned long npages;               // DIV_ROUND_UP(segment size, PAGE_SIZE)
    unsigned long sweep_pos;            // where the native sweeper continues (it shoots down a few pages per round)
    struct file *file;                  // a SYSV file of the segment (referenced): the entry lives while somebody maps it
    u8 *page_state;                     // Global state of the page
    u32 *page_owner_pid;                // PID of the EXCLUSIVE owner

    // The sharers of a page: a bitmap of MAX_NODES bits (16 u64s), allocated lazily for the pages that really
    // are shared (xarray: page index -> u64[MAX_NODES / 64])
    struct xarray *page_shared_mask;
};


// --- The Global Node-Local Directory & Lock ---
// A dynamic array: it grows on demand, its entries never move (an index stays valid). Under mattx_dsm_lock.
extern struct mattx_dsm_master_dir *mattx_global_dsm_dir;
extern int mattx_dsm_dir_cap;
extern spinlock_t mattx_dsm_lock;


struct mattx_export_info {
    pid_t orig_pid;
    int target_node;
    struct file *remote_files[MAX_EXPORT_FILES];
    bool abort_rpc; // The Kworker Kill-Switch! ---
    bool is_growing_gang; // The Gang Grower Flag!
};

#define MATTX_GETATTR_NOFOLLOW  0x1     // lstat(): a symlink is reported itself, not its target

struct mattx_vfs_getattr_req {
    u64 req_id;
    u32 flags;              // MATTX_GETATTR_*
    u32 pad;
    char path[256];
};

struct mattx_vfs_getattr_reply {
    u64 req_id;
    int error;
    u32 mode;
    u64 size;
    u64 blocks;
    u32 blksize;
    u32 uid;
    u32 gid;
    u32 nlink;
    u64 ino;                // issue #67 (P3): inode number and times, so stat() of a MattXFS file is right
    s64 atime_sec;
    s64 atime_nsec;
    s64 mtime_sec;
    s64 mtime_nsec;
    s64 ctime_sec;
    s64 ctime_nsec;
};

struct mattx_dirent {
    u64 ino;
    u64 offset; // Track the offset of each specific file!
    u8 type;
    char name[256];         // NAME_MAX + NUL: a longer name used to be cut at 63 bytes, and the cut name does not exist (ls: d?????????)
};

struct mattx_vfs_readdir_req {
    u64 req_id;
    u64 offset;
    char path[256];
};

struct mattx_vfs_readdir_reply {
    u64 req_id;
    int error;
    u64 new_offset;
    u32 entry_count;
    struct mattx_dirent entries[20]; // block of 20 dir entries
};

struct mattx_vfs_open_req {
    u64 req_id;
    int flags;
    int mode;
    u32 uid; // Teleport the user's ID!
    u32 gid; // Teleport the user's group ID!    
    char path[256];
};

struct mattx_vfs_open_reply {
    u64 req_id;
    int remote_fd;
    int error;
};

/*
 * MattXFS read (issue #67, P3): the Surrogate thread waits on its own ticket, the ticket id travels in req_id
 * (orig_pid 0, as for the MattXFS open). One request carries at most MATTX_VFS_READ_MAX bytes: a bigger read()
 * is a short read, which read(2) allows. The reply carries the bytes (or -errno in 'error').
 */
#define MATTX_VFS_READ_MAX (1024 * 1024)

struct mattx_vfs_read_req {
    u64 req_id;
    int remote_fd;
    size_t count;
    loff_t pos;
};

struct mattx_vfs_read_reply {
    u64 req_id;
    ssize_t bytes_read;
    int error;
    char data[]; 
};

struct mattx_vfs_write_req {
    u64 req_id;
    int remote_fd;
    size_t count;
    loff_t pos;
    char data[]; 
};

/*
 * MattXFS write (issue #67, P3): like the read, the Surrogate thread waits on its own ticket (ticket id in req_id,
 * orig_pid 0). One request carries at most MATTX_VFS_WRITE_MAX bytes; the Surrogate's write fop asks chunk by chunk
 * until everything is written, a short write or an error (a blocking pipe write must not return short).
 */
#define MATTX_VFS_WRITE_MAX (1024 * 1024)

struct mattx_vfs_write_reply {
    u64 req_id;
    ssize_t bytes_written;
    int error;
};

/*
 * MattXFS file locks (issue #67, P3). The lock lives on the HOME node: its struct file in mfs_open_files[] is the
 * owner (OFD style), so every node and every native process of the home node exclude each other. The Surrogate
 * thread that locks waits on its own ticket (ticket id in req_id, orig_pid 0). The numbers are the ones of the
 * kernel (F_RDLCK / F_WRLCK / F_UNLCK, F_GETLK / F_SETLK / F_SETLKW), both nodes run the same build.
 */
struct mattx_vfs_lock_req {
    u64 req_id;
    int remote_fd;
    int cmd;                // F_GETLK, F_SETLK or F_SETLKW
    int type;               // F_RDLCK, F_WRLCK or F_UNLCK
    int pad;
    s64 start;
    s64 end;                // OFFSET_MAX: up to the end of the file
};

struct mattx_vfs_lock_reply {
    u64 req_id;
    int error;
    int type;               // F_GETLK: F_UNLCK, or the type of the conflicting lock
    s64 start;              // F_GETLK: the conflicting range
    s64 end;
};

struct mattx_vfs_flock_req {
    u64 req_id;
    int remote_fd;
    int cmd;                // F_SETLK (LOCK_NB) or F_SETLKW
    int type;               // F_RDLCK (LOCK_SH), F_WRLCK (LOCK_EX) or F_UNLCK (LOCK_UN)
    int pad;
};

struct mattx_vfs_flock_reply {
    u64 req_id;
    int error;
    int pad;
};

struct mattx_vfs_setattr_req {
    u64 req_id;
    s32 remote_fd;          // >= 0: the open file at the home node; -1: path
    u32 uid;                // fsuid / fsgid of the caller
    u32 gid;
    u32 pad;
    struct mattx_setattr_attrs a;
    char path[256];         // NUL terminated, used if remote_fd is -1
};

struct mattx_vfs_setattr_reply {
    u64 req_id;
    int error;
    int pad;
};

/*
 * Directory operations of MattXFS (issue #67, P3, Track M): the home node runs the operation through the VFS while
 * wearing the identity of the caller. Convention of all these requests: u64 req_id is the FIRST member (the ticket id,
 * set by mattx_vfs_rpc_sync()); the answer of every one of them is a struct mattx_vfs_status_reply.
 */
struct mattx_vfs_mkdir_req {
    u64 req_id;
    u32 uid;                // fsuid / fsgid of the caller
    u32 gid;
    u32 mode;               // the umask is applied already (by the VFS of the Surrogate)
    u32 pad;
    char path[256];         // NUL terminated
};

struct mattx_vfs_rmdir_req {
    u64 req_id;
    u32 uid;
    u32 gid;
    char path[256];         // NUL terminated
};

struct mattx_vfs_rename_req {
    u64 req_id;
    u32 uid;
    u32 gid;
    u32 flags;              // RENAME_NOREPLACE / RENAME_EXCHANGE (nothing else is carried: RENAME_WHITEOUT is refused by the Surrogate)
    u32 pad;
    char oldpath[256];      // both names are on the same node, NUL terminated
    char newpath[256];
};

struct mattx_vfs_symlink_req {
    u64 req_id;
    u32 uid;
    u32 gid;
    char target[256];       // what the link says, NUL terminated (never looked at by the home node)
    char linkpath[256];     // the new name
};

struct mattx_vfs_link_req {
    u64 req_id;
    u32 uid;
    u32 gid;
    char oldpath[256];      // the existing file (not followed if it is a symlink: like link(2))
    char newpath[256];      // the new name, on the same node
};

struct mattx_vfs_readlink_req {
    u64 req_id;
    char path[256];
};

struct mattx_vfs_readlink_reply {
    u64 req_id;
    int error;
    u32 len;                // bytes of target (no NUL)
    char target[256];
};

// statfs() of a MattXFS path: the home filesystem's numbers (struct kstatfs is not a wire format, so explicit fields)
struct mattx_vfs_statfs_req {
    u64 req_id;
    char path[256];
};

struct mattx_vfs_statfs_reply {
    u64 req_id;
    int error;
    u32 bsize;
    u32 frsize;
    u32 namelen;
    u32 flags;
    u64 blocks;
    u64 bfree;
    u64 bavail;
    u64 files;
    u64 ffree;
};

// fallocate() of an open MattXFS file: the mode (FALLOC_FL_*) goes through unchanged, the home filesystem decides what it can do
struct mattx_vfs_fallocate_req {
    u64 req_id;
    s32 remote_fd;
    u32 uid;
    u32 gid;
    u32 mode;
    s64 offset;
    s64 len;
};

struct mattx_vfs_status_reply {
    u64 req_id;
    int error;
    int pad;
};

struct mattx_vfs_close_req {
    int remote_fd;
};

struct mattx_vfs_lseek_req {
    u64 req_id;
    int remote_fd;
    loff_t offset;
    int whence;
};

struct mattx_vfs_lseek_reply {
    u64 req_id;
    loff_t offset;
    int error;
};

struct mattx_vfs_fsync_req {
    u64 req_id;
    int remote_fd;
    loff_t start;
    loff_t end;
    int datasync;
};

struct mattx_vfs_fsync_reply {
    u64 req_id;
    int error;
};

// Notice we include BOTH req_id (for MattXFS) and orig_pid (for Kprobes)!
struct mattx_sys_unlink_req {
    u64 req_id;
    u32 orig_pid;
    u32 uid; // Teleport the user's ID!
    u32 gid; // Teleport the user's group ID!    
    char path[256];
};

struct mattx_sys_unlink_reply {
    u64 req_id;
    u32 orig_pid;
    int error;
};




// --- DSM Payloads ---
// shmget() (0130): ticket based
struct mattx_sys_shmget_req { u32 orig_pid; u32 req_id; s32 key; s32 shmflg; u64 size; };
struct mattx_sys_shmget_reply { u32 orig_pid; int error; u32 req_id; u32 pad; };   // error: the shmid, or -errno

// shmat() (0133): ticket based
struct mattx_sys_shmat_req { u32 orig_pid; u32 req_id; s32 shmid; s32 shmflg; u64 shmaddr; };
struct mattx_sys_shmat_reply { u32 orig_pid; int error; u32 req_id; u32 pad; u64 addr; u64 size; };  // addr, size: together

// shmdt() (0132): ticket based. req_id 0: nobody waits (an attach that nobody took is undone)
struct mattx_sys_shmdt_req { u32 orig_pid; u32 req_id; u64 shmaddr; };
struct mattx_sys_shmdt_reply { u32 orig_pid; int error; u32 req_id; u32 pad; };

#define MATTX_SHMCTL_DATA 128               // the largest buffer of shmctl() fits (struct shmid64_ds)
// shmctl() (0131): ticket based
struct mattx_sys_shmctl_req {
    u32 orig_pid; u32 req_id; s32 shmid; s32 cmd;
    u32 data_len;                           // 0092: IPC_SET: the caller's struct, else 0
    u32 pad;
    char data[MATTX_SHMCTL_DATA];
};
struct mattx_sys_shmctl_reply {
    u32 orig_pid; int error; u32 req_id; u32 pad;   // error: the return value of shmctl()
    char data[MATTX_SHMCTL_DATA];
};

// 0092: how many bytes a successful shmctl(@cmd) writes to the caller's buffer
static inline size_t mattx_shmctl_out_len(int cmd)
{
    switch (cmd) {
    case IPC_STAT:
    case SHM_STAT:
    case SHM_STAT_ANY:
        return sizeof(struct shmid64_ds);
    case IPC_INFO:
        return sizeof(struct shminfo64);
    case SHM_INFO:
        return sizeof(struct shm_info);
    default:
        return 0;
    }
}

// --- DSM Page Fault Payloads ---
struct mattx_dsm_page_fault_req {
    u64 req_id;
    u32 orig_pid;
    u32 shmid;
    unsigned long offset;
    u32 ipc_ns;             // 0137
    u32 pad;
};

struct mattx_dsm_page_fault_reply {
    u64 req_id;
    int error;
    char data[4096]; // Exactly one PAGE_SIZE!
};

struct mattx_dsm_page_update_req {
    u32 orig_pid;
    u32 shmid;
    unsigned long offset;
    u32 ipc_ns;             // 0137
    u32 pad;
    char data[4096]; // The updated page content!
};


// --- DSM MESI Payloads (Mode 2) ---
struct mattx_dsm_write_acquire_req {
    u64 req_id;
    u32 orig_pid;
    u32 shmid;
    unsigned long offset;
    u32 ipc_ns;             // 0137
    u32 pad;
};

struct mattx_dsm_write_acquire_reply {
    u64 req_id;
    int error;
};

struct mattx_dsm_invalidate_req {
    u64 req_id;
    u32 orig_pid;
    u32 shmid;
    unsigned long offset;
    u32 ipc_ns;             // 0137
    u32 pad;
};

struct mattx_dsm_invalidate_reply {
    u64 req_id;
    int error;
};

struct mattx_dsm_flush_req {
    u64 req_id;
    u32 orig_pid;
    u32 shmid;
    unsigned long offset;
};

struct mattx_dsm_flush_reply {
    u64 req_id;
    int error;
    char data[4096]; // The envelope for the dirty 4KB page!
};



// The master directory of the DSM (VM1, mattx_fileio.c): one entry per segment, sized by the segment. All of
// these need mattx_dsm_lock, except the ones that say otherwise.
struct mattx_dsm_master_dir *mattx_dsm_dir_lookup(u32 ipc_ns, u32 shmid, unsigned long page_idx); // NULL: unknown segment, or the page is beyond its end
struct mattx_dsm_master_dir *mattx_dsm_dir_lookup_inode(struct inode *inode, unsigned long page_idx); // the same, for a native mapping
u64 *mattx_dsm_mask(struct mattx_dsm_master_dir *dir, unsigned long page_idx);        // the sharers of a page; NULL: nobody
u64 *mattx_dsm_mask_get(struct mattx_dsm_master_dir *dir, unsigned long page_idx);    // creates the mask; NULL: out of memory
void mattx_dsm_mask_clear(struct mattx_dsm_master_dir *dir, unsigned long page_idx);  // nobody shares the page any more
int mattx_dsm_dir_register(u32 ipc_ns, u32 shmid, u32 home_pid, unsigned long npages, struct file *file); // may sleep: NO lock held
void mattx_dsm_dir_reap(void);                                                        // may sleep: NO lock held
void mattx_dsm_dir_exit(void);                                                        // module unload

// This defines the standard signature for all message handlers
typedef void (*mattx_msg_handler_fn)(struct mattx_link *link, struct mattx_header *hdr, void *payload);

// Function to let other files register their handlers
void mattx_register_handler(u32 type, mattx_msg_handler_fn handler);

extern struct mattx_load_info cluster_load_table[MAX_NODES];
extern struct mattx_link *cluster_map[MAX_NODES];
extern struct mattx_migration_req *pending_migration;
extern size_t pending_migration_len;   // 0041c: bytes of the whole message behind pending_migration (blueprint tables + FPU extension)
extern struct genl_family mattx_genl_family;
extern int pending_source_node;
extern struct task_struct *hijacked_stub_task;

extern struct mattx_guest_info guest_registry[MAX_GUESTS];
extern int guest_count;
extern spinlock_t guest_lock;

/*
 * 0061: the fd table of a Deputy is changed BY HAND in many places (the kworkers plant files into free slots and pluck
 * them out again). A slot given back that way must hand back everything a real close hands back (__put_unused_fd()):
 * the open bit, the close_on_exec bit, the full_fds_bits summary bit and the next_fd hint. Without the hint the next
 * REAL pipe2()/epoll_create()/eventfd() of the Deputy (the kworker runs the syscall as the Deputy) is allocated above
 * the freed slots, while the Surrogate's own table reuses the lowest free number: the two tables drift apart and a
 * system call restarted after a recall hits the wrong file (issue #87). The caller holds files->file_lock.
 */
static inline void mattx_files_put_slot_locked(struct files_struct *files, unsigned int fd)
{
    struct fdtable *fdt = files_fdtable(files);

    __clear_bit(fd, fdt->open_fds);
    __clear_bit(fd, fdt->close_on_exec);
    __clear_bit(fd / BITS_PER_LONG, fdt->full_fds_bits);
    if (fd < files->next_fd)
        files->next_fd = fd;
}

static inline void mattx_files_set_slot_locked(struct files_struct *files, unsigned int fd, bool cloexec)
{
    struct fdtable *fdt = files_fdtable(files);

    __set_bit(fd, fdt->open_fds);
    if (cloexec)
        __set_bit(fd, fdt->close_on_exec);
    else
        __clear_bit(fd, fdt->close_on_exec);
    if (!~fdt->open_fds[fd / BITS_PER_LONG])
        __set_bit(fd / BITS_PER_LONG, fdt->full_fds_bits);
}

// guest_registry is keyed by the GUEST's thread-group leader PID (see
// add_guest_process()), but a wormhole-hooked syscall (open/read/write/
// lseek/fsync/poll/...) can be issued by ANY thread in a multi-threaded
// Gang, not just the leader -- current->pid for a non-leader thread is
// its own unique TID, not the shared TGID. Comparing that raw per-thread
// pid directly against guest_registry[i].local_pid never matches for a
// non-leader thread, so its RPC-wait loop immediately concludes "Surrogate
// disappeared" and gives up -- without ever sending the SIGCONT to un-stop
// the very thread the hook itself had just SIGSTOP'd, permanently wedging
// the whole Gang (see docs/BUGS.md BUG-007). Use this everywhere a
// thread-specific pid needs to be checked against a (leader-keyed)
// guest_registry entry.
static inline bool mattx_pid_shares_tgid_with_guest(pid_t local_pid, pid_t guest_local_pid) {
    struct task_struct *t;
    bool match;

    if (local_pid == guest_local_pid) return true; // fast path: it IS the leader

    rcu_read_lock();
    t = pid_task(find_vpid(local_pid), PIDTYPE_PID);
    match = t && (t->tgid == guest_local_pid);
    rcu_read_unlock();
    return match;
}

extern struct mattx_export_info export_registry[MAX_GUESTS];
extern int export_count;
extern spinlock_t export_lock;

extern bool balancer_enabled;
extern u32 my_node_id; 
extern u32 my_ip_addr; 
extern bool config_mattxfs_enabled; // The MattxFs Feature Flag
extern char config_dfsa_dir[256]; // and the DFSA exclude
extern bool config_debug_mode; // NEW: The Debug Toggle

extern char config_migration_excludes[512]; // The Blacklist! ---
extern char config_migration_includes[512]; // The VIP Whitelist! ---
extern u32 config_node_affinity;
u32 mattx_calc_local_load(void);

// --- THE GHOST RESOLVERS FOR EPOLL ---
typedef int (*mattx_task_work_add_fn)(struct task_struct *task, struct callback_head *twork, enum task_work_notify_mode mode);
extern mattx_task_work_add_fn real_task_work_add;
// 0118: alloc_file_clone() is not exported
typedef struct file *(*mattx_alloc_file_clone_fn)(struct file *base, int flags, const struct file_operations *fops);
extern mattx_alloc_file_clone_fn real_alloc_file_clone;

// 0123: ftruncate() of a proxy runs the kernel's own do_ftruncate() on the Deputy's file
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
typedef int (*mattx_do_ftruncate_fn)(struct file *file, loff_t length, int small);
#else
typedef long (*mattx_do_ftruncate_fn)(struct file *file, loff_t length, int small);
#endif
extern mattx_do_ftruncate_fn real_do_ftruncate;
bool mattx_path_in_dfsa(const char *p);

typedef long (*mattx_sys_epoll_create1_fn)(const struct pt_regs *regs);
extern mattx_sys_epoll_create1_fn real_sys_epoll_create1;
typedef long (*mattx_sys_eventfd2_fn)(const struct pt_regs *regs);
extern mattx_sys_eventfd2_fn real_sys_eventfd2;

typedef long (*mattx_sys_epoll_ctl_fn)(const struct pt_regs *regs);
extern mattx_sys_epoll_ctl_fn real_sys_epoll_ctl;

typedef long (*mattx_sys_epoll_wait_fn)(const struct pt_regs *regs);
extern mattx_sys_epoll_wait_fn real_sys_epoll_wait;


// --- THE NETWORK GHOST RESOLVERS ---
typedef long (*mattx_sys_bind_fn)(const struct pt_regs *regs);
extern mattx_sys_bind_fn real_sys_bind;

typedef long (*mattx_sys_connect_fn)(const struct pt_regs *regs);
extern mattx_sys_connect_fn real_sys_connect;

typedef long (*mattx_sys_listen_fn)(const struct pt_regs *regs);
extern mattx_sys_listen_fn real_sys_listen;

typedef long (*mattx_sys_sendto_fn)(const struct pt_regs *regs);
extern mattx_sys_sendto_fn real_sys_sendto;

typedef long (*mattx_sys_recvfrom_fn)(const struct pt_regs *regs);
extern mattx_sys_recvfrom_fn real_sys_recvfrom;

typedef long (*mattx_sys_socket_fn)(const struct pt_regs *regs);
extern mattx_sys_socket_fn real_sys_socket;
typedef int (*mattx_get_unused_fd_fn)(unsigned flags, unsigned long nofile);    // 0093
extern mattx_get_unused_fd_fn real_get_unused_fd_flags;

typedef long (*mattx_sys_accept4_fn)(const struct pt_regs *regs);
extern mattx_sys_accept4_fn real_sys_accept4;

typedef long (*mattx_sys_setsockopt_fn)(const struct pt_regs *regs);
extern mattx_sys_setsockopt_fn real_sys_setsockopt;

typedef long (*mattx_sys_getsockopt_fn)(const struct pt_regs *regs);
extern mattx_sys_getsockopt_fn real_sys_getsockopt;

typedef long (*mattx_sys_sendmsg_fn)(const struct pt_regs *regs);
extern mattx_sys_sendmsg_fn real_sys_sendmsg;

typedef long (*mattx_sys_recvmsg_fn)(const struct pt_regs *regs);
extern mattx_sys_recvmsg_fn real_sys_recvmsg;



// --- THE FILE-IO GHOST RESOLVERS ---
typedef long (*mattx_sys_dup_fn)(const struct pt_regs *regs);
extern mattx_sys_dup_fn real_sys_dup;

typedef long (*mattx_sys_dup2_fn)(const struct pt_regs *regs);
extern mattx_sys_dup2_fn real_sys_dup2;

typedef long (*mattx_sys_close_fn)(const struct pt_regs *regs);
extern mattx_sys_close_fn real_sys_close;

typedef long (*mattx_sys_prlimit64_fn)(const struct pt_regs *regs);
extern mattx_sys_prlimit64_fn real_sys_prlimit64;

typedef long (*mattx_sys_prctl_fn)(const struct pt_regs *regs);
extern mattx_sys_prctl_fn real_sys_prctl;

typedef long (*mattx_sys_fcntl_fn)(const struct pt_regs *regs);
extern mattx_sys_fcntl_fn real_sys_fcntl;

// put_files_struct() is not exported: resolved at load like the syscalls above. F_SETLKW pins the files table of
// the Deputy for the whole (possibly long) lock wait with it; without it F_SETLKW stays on the legacy path.
typedef void (*mattx_put_files_struct_fn)(struct files_struct *files);
extern mattx_put_files_struct_fn real_put_files_struct;

// 0082: epoll move (mattx_epmove.c)
typedef int (*mattx_do_epoll_ctl_fn)(int epfd, int op, int fd, struct epoll_event *epds, bool nonblock);
typedef struct file *(*mattx_get_epoll_tfile_fn)(struct file *file, int tfd, unsigned long toff);
extern mattx_do_epoll_ctl_fn real_do_epoll_ctl;
extern mattx_get_epoll_tfile_fn real_get_epoll_tfile;
const u8 *mattx_ext_after_sig(const struct mattx_migration_req *req, size_t req_len);
size_t mattx_ep_pack_place(struct task_struct *task, void *dst, const char *tag);

/*
 * 0084: THE EPOLL EXTENSION of the RETURN blueprint, behind the fd extension:
 *
 *   [ ... | fd extension | struct mattx_ep_ext_hdr | count x (struct mattx_epr_inst | fds | items) ]
 */
#define MATTX_EPR_EXT_MAGIC 0x3052454dU     // "MER0"
#define MATTX_EPR_MAX_FDS 8                 // of one instance (dup)
#define MATTX_EPR_BORN 0xffffffffU          // 0085: created on the target, there is no original at home
struct mattx_epr_inst {
    u32 origin;         // the fd of the original at home, or MATTX_EPR_BORN
    u32 nfds;           // 0: the application closed it
    u32 nitems;
} __attribute__((packed));
struct mattx_epr_fd {
    u32 fd;
    u32 cloexec;
} __attribute__((packed));
#define MATTX_EPR_EXT_MAX (sizeof(struct mattx_ep_ext_hdr) + \
                           MATTX_EP_MAX_INST * (sizeof(struct mattx_epr_inst) + MATTX_EPR_MAX_FDS * sizeof(struct mattx_epr_fd)) + \
                           MATTX_EP_MAX_ITEMS * sizeof(struct mattx_ep_item))
size_t mattx_epr_pack_place(struct task_struct *task, u32 orig_pid, int home_node, void *dst, const void *efd_ext, const void *sk_ext);

/*
 * 0089: THE EVENTFD EXTENSION of the RETURN blueprint (mattx_efdmove.c), between the fd and the epoll extension:
 *
 *   [ ... | fd extension | struct mattx_efd_ext_hdr | count x struct mattx_efd_ent | epoll extension ]
 *
 * One entry per fd number. Entries with the same @group are one eventfd (dup).
 */
#define MATTX_EFD_EXT_MAGIC 0x30444645U     // "EFD0"
#define MATTX_EFD_MAX 512
#define MATTX_EFD_F_SEMAPHORE 1U
#define MATTX_EFD_F_NONBLOCK  2U
#define MATTX_EFD_F_CLOEXEC   4U            // of this fd number
struct mattx_efd_ext_hdr {
    u32 magic;
    u32 count;
} __attribute__((packed));
struct mattx_efd_ent {
    u32 fd;
    u32 group;          // index of the first entry of the same eventfd
    u32 flags;
    u32 value;          // the counter; eventfd2() takes 32 bits
} __attribute__((packed));
#define MATTX_EFD_EXT_MAX (sizeof(struct mattx_efd_ext_hdr) + MATTX_EFD_MAX * sizeof(struct mattx_efd_ent))
size_t mattx_efd_pack_place(struct task_struct *task, void *dst);
bool mattx_efd_listed(const void *efd_ext, u32 fd);
const u8 *mattx_ext_after_efd(const struct mattx_migration_req *req, size_t req_len);
void mattx_efd_restore(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len, bool fds_ok);

/*
 * 0090: THE SOCKETPAIR EXTENSION of the RETURN blueprint (mattx_sockmove.c), between the eventfd and the epoll extension:
 *
 *   [ ... | eventfd extension | struct mattx_sk_hdr | npairs x struct mattx_sk_pair | count x struct mattx_sk_ent |
 *     data_len bytes: the queued data, pair by pair, end 0 then end 1 | epoll extension ]
 *
 * One entry per fd number. An end with present == 0 was closed by the application.
 */
#define MATTX_SK_EXT_MAGIC 0x30504b53U      // "SKP0"
#define MATTX_SK_MAX_PAIRS 64
#define MATTX_SK_MAX_FDS 256
#define MATTX_SK_END_MAX (256 * 1024)       // queued for one end
#define MATTX_SK_DATA_MAX (1024 * 1024)     // queued in all pairs together
struct mattx_sk_hdr {
    u32 magic;
    u32 npairs;
    u32 count;
    u32 data_len;
} __attribute__((packed));
struct mattx_sk_end {
    u32 present;
    u32 flags;          // O_NONBLOCK
    u32 shutdown;       // sk_shutdown bits
    u32 sndbuf;
    u32 rcvbuf;
    u32 userlocks;      // which of the two the application set itself
    u32 rcvtimeo_ms;    // 0: none
    u32 sndtimeo_ms;
    u32 data_len;       // queued for this end to read
} __attribute__((packed));
struct mattx_sk_pair {
    u32 type;           // SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET
    struct mattx_sk_end end[2];
} __attribute__((packed));
struct mattx_sk_ent {
    u32 fd;
    u32 pair;
    u32 end;
    u32 cloexec;
} __attribute__((packed));
#define MATTX_SK_EXT_MAX (sizeof(struct mattx_sk_hdr) + MATTX_SK_MAX_PAIRS * sizeof(struct mattx_sk_pair) + \
                          MATTX_SK_MAX_FDS * sizeof(struct mattx_sk_ent) + MATTX_SK_DATA_MAX)
size_t mattx_sk_pack_place(struct task_struct *task, void *dst);
bool mattx_sk_listed(const void *sk_ext, u32 fd);
const u8 *mattx_ext_after_sk(const struct mattx_migration_req *req, size_t req_len);
void mattx_sk_restore(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len, bool fds_ok);
int mattx_shm_disarm_attach(struct mm_struct *mm, unsigned long addr, pid_t pid);     // 0091 (mattx_hooks.c)
void mattx_ep_forget(u32 orig_pid, int home_node);
struct mattx_ep_sync;
struct mattx_ep_sync *mattx_ep_sync_prepare(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len);
void mattx_ep_sync_apply(struct mattx_ep_sync *s, struct task_struct *deputy, const struct mattx_migration_req *req,
                         size_t req_len, bool fds_ok);
void mattx_ep_restore(struct task_struct *stub, const struct mattx_migration_req *req, size_t req_len);

typedef long (*mattx_sys_ioctl_fn)(const struct pt_regs *regs);
extern mattx_sys_ioctl_fn real_sys_ioctl;

typedef long (*mattx_sys_statfs_fn)(const struct pt_regs *regs);
extern mattx_sys_statfs_fn real_sys_statfs;


typedef long (*mattx_sys_newfstatat_fn)(const struct pt_regs *regs);
extern mattx_sys_newfstatat_fn real_sys_newfstatat;

typedef long (*mattx_sys_unlinkat_fn)(const struct pt_regs *regs);
extern mattx_sys_unlinkat_fn real_sys_unlinkat;

typedef long (*mattx_sys_mkdirat_fn)(const struct pt_regs *regs);
extern mattx_sys_mkdirat_fn real_sys_mkdirat;

typedef long (*mattx_sys_renameat2_fn)(const struct pt_regs *regs);
extern mattx_sys_renameat2_fn real_sys_renameat2;

typedef long (*mattx_sys_linkat_fn)(const struct pt_regs *regs);
extern mattx_sys_linkat_fn real_sys_linkat;
typedef long (*mattx_sys_symlinkat_fn)(const struct pt_regs *regs);
extern mattx_sys_symlinkat_fn real_sys_symlinkat;
typedef long (*mattx_sys_fchmodat2_fn)(const struct pt_regs *regs);
extern mattx_sys_fchmodat2_fn real_sys_fchmodat2;
typedef long (*mattx_sys_fchmodat_fn)(const struct pt_regs *regs);
extern mattx_sys_fchmodat_fn real_sys_fchmodat;
typedef long (*mattx_sys_fchownat_fn)(const struct pt_regs *regs);
extern mattx_sys_fchownat_fn real_sys_fchownat;
typedef long (*mattx_sys_truncate_fn)(const struct pt_regs *regs);
extern mattx_sys_truncate_fn real_sys_truncate;
typedef long (*mattx_sys_utimensat_fn)(const struct pt_regs *regs);
extern mattx_sys_utimensat_fn real_sys_utimensat;
typedef long (*mattx_sys_chdir_fn)(const struct pt_regs *regs);
extern mattx_sys_chdir_fn real_sys_chdir;
typedef long (*mattx_sys_fchdir_fn)(const struct pt_regs *regs);
extern mattx_sys_fchdir_fn real_sys_fchdir;
typedef long (*mattx_sys_getcwd_fn)(const struct pt_regs *regs);
extern mattx_sys_getcwd_fn real_sys_getcwd;
typedef int (*mattx_update_rlimit_cpu_fn)(struct task_struct *task, unsigned long rlim_new);
extern mattx_update_rlimit_cpu_fn real_update_rlimit_cpu;       // 0105: not exported
typedef void (*mattx_set_dumpable_fn)(struct mm_struct *mm, int value);
extern mattx_set_dumpable_fn real_set_dumpable;                  // 0108: not exported
typedef long (*mattx_sys_mprotect_fn)(const struct pt_regs *regs);
extern mattx_sys_mprotect_fn real_sys_mprotect;                  // 0111
typedef long (*mattx_sys_madvise_fn)(const struct pt_regs *regs);
extern mattx_sys_madvise_fn real_sys_madvise;                    // 0113
#ifndef MADV_GUARD_INSTALL                                       // Linux 6.13+
#define MADV_GUARD_INSTALL 102
#define MADV_GUARD_REMOVE 103
#endif

typedef long (*mattx_sys_faccessat2_fn)(const struct pt_regs *regs);
extern mattx_sys_faccessat2_fn real_sys_faccessat2;

typedef long (*mattx_sys_readlink_fn)(const struct pt_regs *regs);
extern mattx_sys_readlink_fn real_sys_readlink;

typedef long (*mattx_sys_readlinkat_fn)(const struct pt_regs *regs);
extern mattx_sys_readlinkat_fn real_sys_readlinkat;

typedef long (*mattx_sys_getdents64_fn)(const struct pt_regs *regs);
extern mattx_sys_getdents64_fn real_sys_getdents64;

typedef long (*mattx_sys_pipe2_fn)(const struct pt_regs *regs);
extern mattx_sys_pipe2_fn real_sys_pipe2;


// --- THE DSM GHOST RESOLVERS ---
typedef long (*mattx_sys_shmget_fn)(const struct pt_regs *regs);
extern mattx_sys_shmget_fn real_sys_shmget;

typedef long (*mattx_sys_shmctl_fn)(const struct pt_regs *regs);
extern mattx_sys_shmctl_fn real_sys_shmctl;

typedef long (*mattx_sys_shmdt_fn)(const struct pt_regs *regs);
extern mattx_sys_shmdt_fn real_sys_shmdt;

typedef long (*mattx_sys_shmat_fn)(const struct pt_regs *regs);
extern mattx_sys_shmat_fn real_sys_shmat;

// The DSM Tripwire Struct ---
extern const struct vm_operations_struct mattx_dsm_vm_ops;

// --- THE DSM SWEEPER ---
typedef void (*mattx_zap_vma_ptes_fn)(struct vm_area_struct *vma, unsigned long address, unsigned long size);
extern mattx_zap_vma_ptes_fn real_zap_vma_ptes;

extern int config_dsm_mode; // Expose the config toggle!
int mattx_dsm_sweeper_loop(void *data); // Expose the Sweeper thread!

// DSM MESI: resolver for vmf_insert_pfn_prot
typedef vm_fault_t (*mattx_vmf_insert_pfn_prot_fn)(struct vm_area_struct *vma, unsigned long addr, unsigned long pfn, pgprot_t pgprot);
extern mattx_vmf_insert_pfn_prot_fn real_vmf_insert_pfn_prot;



// --- THE FPU GHOST RESOLVER ---
struct fpu; // Forward declaration just in case
typedef struct fpu *(*mattx_x86_task_fpu_fn)(struct task_struct *task);
extern mattx_x86_task_fpu_fn real_x86_task_fpu;

// --- THE THREAD GHOST EXORCIST RESOLVER ---
typedef long (*mattx_sys_exit_fn)(const struct pt_regs *regs);
extern mattx_sys_exit_fn real_sys_exit;

// --- THE NATIVE FUNERAL RESOLVER ---
// do_group_exit() takes the raw wait status: the Deputy dies with exactly the status its Surrogate died with.
typedef void (*mattx_do_group_exit_fn)(int exit_code);
extern mattx_do_group_exit_fn real_do_group_exit;

// --- THE GANG GROWER RESOLVER ---
typedef long (*mattx_sys_clone_fn)(const struct pt_regs *regs);
extern mattx_sys_clone_fn real_sys_clone;

// --- THE vDSO TRANSPLANT RESOLVER ---
typedef long (*mattx_sys_mremap_fn)(const struct pt_regs *regs);
extern mattx_sys_mremap_fn real_sys_mremap;

// --- THE TLS HARDWARE SYNC RESOLVERS ---
typedef void (*mattx_x86_fsbase_write_task_fn)(struct task_struct *task, unsigned long fsbase);
typedef void (*mattx_x86_gsbase_write_task_fn)(struct task_struct *task, unsigned long gsbase);
extern mattx_x86_fsbase_write_task_fn real_x86_fsbase_write_task;
extern mattx_x86_gsbase_write_task_fn real_x86_gsbase_write_task;


// --- THE PTE SHOOTDOWN RESOLVER ---
struct address_space;
typedef void (*mattx_unmap_mapping_range_fn)(struct address_space *mapping, loff_t const holebegin, loff_t const holelen, int even_cows);
extern mattx_unmap_mapping_range_fn real_unmap_mapping_range;


// The Extreme Debugging Macro ---
// This replaces printk(KERN_INFO...). It checks the flag before printing!
#define mattx_dbg(fmt, ...) \
    do { if (config_debug_mode) printk(KERN_INFO "MattX:" fmt, ##__VA_ARGS__); } while (0)

// Configuration Toggles
extern bool config_migrate_file_io;
extern bool config_migrate_network_io;
extern bool config_accept_guests;
extern bool config_hpc_local_libs; // The HPC Fast-Path Toggle!

// Expose the balancer thread so we can borrow its host root filesystem!
extern struct task_struct *balancer_thread;

// The HPC Fast-Path Helper
bool is_hpc_local_lib(const char *path);
int mattx_vfs_open_node(int node_id, const char *path);    // 0050a: the node that serves an open (my_node_id for a LOCAL_LIBS path)

int mattx_expel_guest(pid_t local_pid);

int mattx_comm_send(struct mattx_link *link, u32 type, void *data, u32 len);
int mattx_comm_send_ctrl(struct mattx_link *link, u32 type, void *data, u32 len);
struct mattx_link* mattx_comm_connect(__be32 ip_addr, int node_id);
void mattx_comm_disconnect(int node_id);
void mattx_vfs_node_gone(int node_id);     // closes the MattXFS files a dead node had open here (mattx_fileio.c)
int mattx_listener_loop(void *data);
int mattx_balancer_loop(void *data);
void mattx_fpu_pack_init(struct mattx_fpu_pack *p, void *scratch);                                  // 0041c
void mattx_fpu_pack_add(struct mattx_fpu_pack *p, struct task_struct *t, const char *tag);          // 0041c: whole XSAVE image of t, or loudly none
size_t mattx_fpu_pack_place(struct mattx_fpu_pack *p, void *dst);                                   // 0041c: header + entries to dst, returns the bytes
bool mattx_fpu_restore(struct task_struct *t, const struct mattx_migration_req *req, size_t req_len, int t_idx, const char *tag); // 0041a/c: validated restore into the fpstate of t
void mattx_sig_pack_init(struct mattx_sig_pack *p);                                                  // 0044
void mattx_sig_pack_add(struct mattx_sig_pack *p, struct task_struct *t);                             // 0044: TID + blocked mask of t
size_t mattx_sig_pack_place(struct mattx_sig_pack *p, struct task_struct *task, void *dst, const char *tag); // 0044: extension to dst, returns the bytes
bool mattx_sig_restore_actions(struct task_struct *task, const struct mattx_migration_req *req, size_t req_len, const char *tag); // 0044: sigaction table into the process of task
bool mattx_sig_restore_thread(struct task_struct *t, const struct mattx_migration_req *req, size_t req_len, int t_idx, const char *tag); // 0044: blocked mask of thread t_idx into t
size_t mattx_fd_pack_place(struct task_struct *task, u32 orig_pid, void *dst, const char *tag);   // 0062: ghost fds whose number differs at home, extension to dst, returns the bytes
bool mattx_fd_restore_table(struct task_struct *deputy, const struct mattx_migration_req *req, size_t req_len, const char *tag); // 0062: moves the Deputy's files to the Surrogate's numbers
int mattx_files_grow(struct files_struct *files, u32 top);    // 0086: makes slot @top exist in another task's fd table
void mattx_homecomer_register(pid_t tgid); // 0041b: a process that was recalled home: its death is recorded (Black Box)
void mattx_watcher_kick(void); // The Funeral Bell: a guest is about to die, the Guest Watcher looks at once
void mattx_capture_and_send_state(struct task_struct *task, int target_node);
extern pid_t mattx_moving_tgid;           // 0095
void mattx_wake(struct task_struct *t);   // 0097: SIGCONT that the program's own handler does not see
void mattx_capture_and_return_state(struct task_struct *task, u32 orig_pid, int target_node); 
int mattx_send_vma_data(void);   // 0057: 0 = done, <0 = aborted (the migration worker drops the migration)
void mattx_freeze_task_safely(struct task_struct *task); // Expose the Freezer!

bool is_guest_process(pid_t pid);
bool is_rpc_pending(pid_t pid); // Check if a Wormhole is open!
bool check_rpc_done(pid_t pid);

// --- Clock-Offset Fixup Table (mattx_guest.c) ---------------------------
// Registered once at Awakening (both forward Surrogate wake-up in
// handle_migrate_done() and Deputy return wake-up in handle_return_done(),
// both in mattx_import.c) and consumed at most once per thread by the
// clock_nanosleep kretprobe in mattx_hooks.c. Deliberately independent of
// guest_registry: a returned Deputy is no longer a guest (is_guest_process()
// must say false for it so other Wormhole hooks stop routing its syscalls
// home), yet it still needs this same one-shot deadline correction.
void mattx_clock_fixup_register(pid_t local_pid, s64 offset_ns, int thread_count, const pid_t *tids);
bool mattx_clock_fixup_consume(pid_t local_pid, pid_t tid, s64 *out_offset_ns);

void add_guest_process(pid_t local_pid, u32 orig_pid, int home_node);

// 0046b (issue #85): the stub-own mappings of a Surrogate (mattx_guest.c)
int mattx_range_subtract(unsigned long start, unsigned long end, const struct mattx_own_range *cuts, int ncuts,
                         struct mattx_own_range *out, int cap);
int mattx_own_ranges_collect(struct task_struct *stub, const struct mattx_migration_req *bp,
                             struct mattx_own_range *out, int cap);
void mattx_guest_set_own_ranges(pid_t local_pid, struct mattx_own_range *ranges, int n);
int mattx_guest_copy_own_ranges(pid_t local_pid, struct mattx_own_range *dst, int cap);
void mattx_guest_record_file_maps(struct task_struct *stub, const struct mattx_migration_req *bp);
bool mattx_guest_has_file_map(pid_t local_pid, const struct vm_area_struct *vma);

// DSM mapping tables of a Surrogate (mattx_guest.c): sized by the segment, freed outside the spinlocks
int mattx_dsm_map_init(struct mattx_dsm_mapping *m, unsigned long base, u32 shmid, unsigned long size);
void mattx_dsm_map_get(struct mattx_dsm_mapping *m);
void mattx_dsm_map_put(struct mattx_dsm_mapping *m);
int mattx_dsm_map_add(pid_t local_pid, struct mattx_dsm_mapping *m);
void mattx_dsm_map_flush(struct mattx_dsm_mapping *m, u32 orig_pid, int home_node, const char *why);
void mattx_guest_exit(void);

void remove_guest_process(int index);

void add_export_process(pid_t orig_pid, int target_node);
void remove_export_process(int index);

// --- Migration counters (/proc/mattx/stats) and per-pid history (/proc/mattx/migrations) ---
// Monotonic since module load. Counted where the registries change, so they are exact: a
// migration that completes and finishes again between two reads of /proc/mattx/{remote,guests}
// is still counted.
extern atomic64_t mattx_stat_out;          // own process left for another node (export registered)
extern atomic64_t mattx_stat_in;           // foreign process arrived here (guest registered)
extern atomic64_t mattx_stat_return;       // own process came back home
extern atomic64_t mattx_stat_departed;     // a guest left this node again (recalled or exited)
extern atomic64_t mattx_stat_remote_exit;  // own process ended while running remotely (funeral)
extern atomic64_t mattx_stat_reaped;       // export entry of a dead peer or process removed by the reaper
void mattx_hist_bump(pid_t orig_pid);
int mattx_hist_get(int slot, pid_t *pid, u32 *count);
int get_export_target(pid_t orig_pid); 
void mattx_trigger_recall(pid_t orig_pid); 

int mattx_proc_init(void);
void mattx_proc_exit(void);

int mattx_hooks_init(void);
void mattx_hooks_exit(void);

void mattx_sched_init_handlers(void);
void mattx_import_init_handlers(void);
void mattx_import_queue_stop(void);     // incoming-migration worker: stop waiting
void mattx_import_queue_destroy(void);  // after the receiver threads are gone
void mattx_import_abort(const char *why);   // 0153: give up the incoming migration and tell the home node
void mattx_migr_queue_stop(void);       // outgoing-migration worker: stop waiting
void mattx_migr_queue_destroy(void);
void mattx_migr_init_handlers(void);
void mattx_migr_exit(void); // waits for a recall that is still being served
void mattx_guest_init_handlers(void);
void mattx_fileio_init_handlers(void);
void mattx_dsm_update_barrier(void);     // VM1: returns when every Data Bomb received so far is applied (may sleep)
void mattx_fileio_exit(void); // The Cleanup function!
void mattx_fileio_waiters_stop(void);    // rmmod: tell the poll/epoll waiter kworkers to leave
void mattx_fileio_waiters_destroy(void); // rmmod: wait until they are gone (after the receivers are)

extern const struct file_operations mattx_fops; 
extern const struct inode_operations mattx_iops;
void mattx_ghost_install_iops(struct file *fake_file);     // the inode_operations of the Ghost files, see mattx_fileio.c

// DSM single step mode 3
void mattx_inject_dsm_cleanup(u32 orig_pid, int home_node, u32 shmid, unsigned long fault_addr, bool is_write);
// MESI mode 2 VM1 native worker sync
void mattx_schedule_vm1_sync(pid_t pid, u32 ipc_ns, u32 shmid, unsigned long offset, bool is_write);



// API for MattXFS ---
int mattx_get_active_nodes(int *node_array, int max_nodes);
int mattx_rpc_vfs_getattr(int node_id, const char *path, struct kstat *stat_out);
int mattx_rpc_vfs_getattr_flags(int node_id, const char *path, struct kstat *stat_out, u32 flags);       // MATTX_GETATTR_*
int mattx_rpc_vfs_symlink(int node_id, const char *target, const char *linkpath);                      // MattXFS .symlink
int mattx_rpc_vfs_link(int node_id, const char *oldpath, const char *newpath);                         // MattXFS .link
int mattx_rpc_vfs_fallocate(int node_id, int remote_fd, int mode, loff_t offset, loff_t len);                // MattXFS .fallocate
int mattx_rpc_vfs_readlink(int node_id, const char *path, char *buf, size_t size);                     // MattXFS .get_link (returns the length)
int mattx_rpc_vfs_statfs(int node_id, const char *path, struct kstatfs *out);                          // MattXFS .statfs (df): the home filesystem's numbers
int mattx_rpc_vfs_readdir(int node_id, const char *path, u64 *offset, struct mattx_dirent *entries, u32 *out_count);
int mattx_rpc_vfs_open(int node_id, const char *path, int flags, int mode, int *remote_fd);
ssize_t mattx_rpc_vfs_read(int node_id, int remote_fd, void *buf, size_t count, loff_t *pos);
ssize_t mattx_rpc_vfs_read_mmap(int node_id, int remote_fd, void *buf, size_t count, loff_t *pos);     // 0032a: page cache reads, only a fatal signal aborts
ssize_t mattx_rpc_vfs_write(int node_id, int remote_fd, const void *buf, size_t count, loff_t *pos);
void mattx_rpc_vfs_close(int node_id, int remote_fd);
loff_t mattx_rpc_vfs_llseek(int node_id, int remote_fd, loff_t offset, int whence);
int mattx_rpc_vfs_fsync(int node_id, int remote_fd, loff_t start, loff_t end, int datasync);
int mattx_rpc_vfs_lock(int node_id, int remote_fd, int cmd, struct file_lock *fl);    // MattXFS .lock
int mattx_rpc_vfs_flock(int node_id, int remote_fd, int cmd, struct file_lock *fl);   // MattXFS .flock
int mattx_rpc_vfs_unlink(int node_id, const char *path);
int mattx_rpc_vfs_setattr(int node_id, int remote_fd, const char *path, const struct iattr *attr);   // MattXFS .setattr
int mattx_rpc_vfs_mkdir(int node_id, const char *path, umode_t mode);                                  // MattXFS .mkdir
int mattx_rpc_vfs_rmdir(int node_id, const char *path);                                                // MattXFS .rmdir
int mattx_rpc_vfs_rename(int node_id, const char *oldpath, const char *newpath, unsigned int flags);   // MattXFS .rename

#endif // MATTX_H


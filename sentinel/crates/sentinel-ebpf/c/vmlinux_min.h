#ifndef SENTINEL_VMLINUX_MIN_H
#define SENTINEL_VMLINUX_MIN_H
/* Confirmed against host BTF (bpftool btf dump /sys/kernel/btf/vmlinux):
 * task_struct has pid_t pid, pid_t tgid, struct task_struct *real_parent,
 * const struct cred *cred. */
typedef unsigned char __u8;  typedef unsigned short __u16;
typedef unsigned int  __u32; typedef unsigned long long __u64;
typedef signed char __s8;  typedef short __s16;
typedef int __s32; typedef long long __s64;
typedef __u16 __be16; typedef __u32 __be32; typedef __u64 __be64;
typedef __u16 __le16; typedef __u32 __le32; typedef __u64 __le64;
typedef __u16 __sum16; typedef __u32 __wsum;
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
struct hlist_node { struct hlist_node *next, **pprev; };
struct list_head { struct list_head *next, *prev; };
struct hlist_head { struct hlist_node *first; };
/* seccomp.mode: 0 = SECCOMP_MODE_DISABLED. */
struct seccomp { int mode; };
/* S5 §1.2: the current task's mount namespace (nsfs inode number). */
struct ns_common { unsigned int inum; };
struct mnt_namespace { struct ns_common ns; };
struct nsproxy { struct mnt_namespace *mnt_ns; };
struct file;
/* S5 §1.2: the executable of PID 1 (systemd-shutdown at the very end). S5
 * §3.2: the new image's argument and environment blocks. */
struct mm_struct { struct file *exe_file; unsigned long arg_start, arg_end, env_start, env_end; };
/* S5 §3.2: a task's fds 0-2. */
struct fdtable { unsigned int max_fds; struct file **fd; };
struct files_struct { struct fdtable *fdt; };
/* A task's cgroup v2 id (what bpf_get_current_cgroup_id returns for the
 * current one): task->cgroups->dfl_cgrp->kn->id. For a guard report that
 * names a task other than the current one (plan amendment 13). */
struct kernfs_node { __u64 id; };
struct cgroup { struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
/* Code scanning alert #63: signal->live counts the thread group's threads
 * not yet past do_exit's decrement of it. */
typedef struct { int counter; } atomic_t;
/* The threads of a process: signal->thread_head, by their thread_node. */
struct signal_struct { atomic_t live; struct list_head thread_head; };
struct fs_struct;
struct task_struct {
    unsigned int flags;
    int pid; int tgid;
    int exit_code;
    unsigned long long start_boottime;
    unsigned long long self_exec_id;
    struct list_head thread_node;
    struct signal_struct *signal;
    struct task_struct *real_parent;
    const struct cred *cred;
    struct seccomp seccomp;
    struct nsproxy *nsproxy;
    struct fs_struct *fs;
    struct mm_struct *mm;
    struct files_struct *files;
    struct hlist_node pid_links[4];
    struct css_set *cgroups;
};
/* kuid_t/kgid_t are struct { uid_t val; } in-kernel; the shim reads ->val */
typedef struct { __u32 val; } kuid_t;
struct cred { kuid_t uid; kuid_t euid; };
/* exec-file info. mount.mnt_id confirmed in host BTF. */
struct qstr { const unsigned char *name; };
struct inode;
struct dentry { struct qstr d_name; struct inode *d_inode; struct dentry *d_parent; };
/* S5 §3.1: the user namespace a superblock was mounted in; level 0 is
 * init_user_ns, the only one with no parent. */
struct user_namespace { int level; };
struct super_block { unsigned int s_dev; unsigned long s_magic; struct user_namespace *s_user_ns; };
struct inode { unsigned short i_mode; unsigned int i_nlink; unsigned int i_rdev; unsigned long i_ino; struct super_block *i_sb; };
/* S5 §1.2: the task a /proc/<pid>/ inode names, and a perf event's target. */
struct pid { struct hlist_head tasks[4]; };
struct proc_inode { struct pid *pid; struct inode vfs_inode; };
struct hw_perf_event { struct task_struct *target; };
struct perf_event { struct hw_perf_event hw; };
/* FileId on btrfs: BTRFS_I(inode)->root->root_key.objectid, the id statx
 * reports as stx_subvol. btrfs is built in (CONFIG_BTRFS_FS=y), so these are
 * in vmlinux BTF; CO-RE matches the members by name. */
struct btrfs_key { __u64 objectid; __u8 type; __u64 offset; } __attribute__((packed));
struct btrfs_root { struct btrfs_key root_key; unsigned int anon_dev; };
struct btrfs_inode { struct btrfs_root *root; struct inode vfs_inode; };
struct vfsmount { struct dentry *mnt_root; struct super_block *mnt_sb; int mnt_flags; };
/* S5 §1.2: object ids, for the bpf_map / bpf_prog backstop hooks. S5 §1.3:
 * the instructions of a program being loaded. In the kernel insnsi is a
 * flexible array in an anonymous struct of an anonymous union; CO-RE
 * matches the member by name through them. */
struct bpf_map { __u32 id; };
/* S5 §1.3, amendment 15b: kprobe_write_ctx (7.x) -- the verifier let a
 * kprobe-type program write its pt_regs, as a uprobe may. */
struct bpf_prog_aux { __u32 id; _Bool kprobe_write_ctx; };
struct bpf_insn { __u8 code; __u8 regs; __s16 off; __s32 imm; };
struct bpf_prog { struct bpf_prog_aux *aux; __u32 len; struct bpf_insn insnsi[]; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
/* Code scanning alert #99: a task's root directory (chroot moves it). */
struct fs_struct { struct path root; };
struct file { struct inode *f_inode; struct path f_path; unsigned int f_mode; void *private_data; };
/* S5 §1.2: mnt_id_unique is never reused (6.8); mnt_group_id is the shared
 * peer group, 0 when the mount is not shared. */
struct mount {
    struct mount *mnt_parent;
    struct dentry *mnt_mountpoint;
    struct vfsmount mnt;
    struct list_head mnt_mounts;
    struct list_head mnt_child;
    int mnt_id;
    __u64 mnt_id_unique;
    int mnt_group_id;
};
/* `filename` is the path execve was given. CO-RE matches by name, so listing
 * it after `file` costs nothing and does not depend on the kernel's order. */
struct linux_binprm { struct file *file; const char *filename; int unsafe; };
typedef unsigned short sa_family_t;
struct in_addr { __be32 s_addr; };
struct in6_addr { __u8 s6_addr[16]; };
struct sockaddr { sa_family_t sa_family; };
struct sockaddr_in { sa_family_t sin_family; __be16 sin_port; struct in_addr sin_addr; };
struct sockaddr_in6 { sa_family_t sin6_family; __be16 sin6_port; struct in6_addr sin6_addr; };
/* socket -> sock -> __sk_common: skc_rcv_saddr (BE), skc_num (HOST order), family, v6 addr.
 * skc_rcv_saddr/skc_num live in anonymous unions in the kernel; CO-RE matches by name. */
struct sock_common {
    __be32 skc_rcv_saddr;
    __u16 skc_num;
    unsigned short skc_family;
    struct in6_addr skc_v6_rcv_saddr;
};
struct sock { struct sock_common __sk_common; };
/* type: SOCK_STREAM 1, SOCK_DGRAM 2, ... (the bind hook, code scanning alert #102). */
struct socket { short type; struct sock *sk; };
/* msg_name: the kernel's copy of the destination a send names, NULL on a
 * connected socket's send. */
struct msghdr { void *msg_name; };
/* do_filp_open args. In newer kernels filename.name sits in an anonymous
 * __filename_head; CO-RE matches the member by name through it. */
struct filename { const char *name; };
struct nameidata { struct filename *name; };
struct open_flags { int open_flag; __u16 mode; int acc_mode; int intent; int lookup_flags; };
/* bpf_attr: BPF_PROG_LOAD's anonymous struct has __u32 prog_type first (matched by name). */
union bpf_attr { struct { __u32 prog_type; __u32 insn_cnt; __u32 attach_btf_id; }; };
#pragma clang attribute pop
#endif

#ifndef SENTINEL_SHIM_TYPES_H
#define SENTINEL_SHIM_TYPES_H
struct sentinel_task_core { unsigned int pid, tid, ppid, uid, euid; unsigned long long cgroup_id; };
/* sentinel_common::wire::FsId (S5 §3.1): a FileId without the inode. */
struct sentinel_fs_id { unsigned int kind; unsigned int dev; unsigned long long id; };
/* bprm->file: its filesystem, the mount it was reached through, nlink
 * (deleted), memfd, and whether its superblock was mounted in a user
 * namespace other than the initial one. */
struct sentinel_exec_info { struct sentinel_fs_id fs; unsigned int mnt_id; int nlink; int is_memfd; int userns;
                            unsigned long long dentry; /* f_path.dentry, for the subvolume walk */ };
struct sentinel_addr { unsigned short family; unsigned short port_be; unsigned char addr[16]; };
struct sentinel_file_dev { unsigned int mode; unsigned int rdev; int name_len; unsigned char name[64]; };
/* sentinel_common::wire::FileId (S5 §1.1). */
struct sentinel_file_id { unsigned int kind; unsigned int dev; unsigned long long id; unsigned long long ino; };
#define SENTINEL_FILE_ID_BTRFS 1
#define SENTINEL_FILE_ID_DEV 2
#define SENTINEL_BTRFS_SUPER_MAGIC 0x9123683EUL
#define SENTINEL_PROC_SUPER_MAGIC 0x9fa0UL
#define SENTINEL_SYSFS_MAGIC 0x62656572UL
/* linux_binprm.unsafe bits (include/linux/security.h). */
#define SENTINEL_LSM_UNSAFE_SHARE 1
#define SENTINEL_LSM_UNSAFE_PTRACE 2
/* S5 §1.2: one step of a walk over a mount subtree, in preorder. */
struct sentinel_mount_walk {
    __u64 cur;                      /* struct mount * to examine; 0 once done */
    __u64 root;                     /* the subtree's root */
    struct sentinel_file_id mp;     /* the examined mount's mountpoint inode */
    __u32 parent_shared;            /* its parent is in a peer group */
    __u32 _pad;
};
/* The new image's argument and environment block bounds (S5 §3.2). */
struct sentinel_exec_mm { unsigned long long arg_start, arg_end, env_start, env_end; };
#define SENTINEL_S_IFMT 0170000
#define SENTINEL_S_IFSOCK 0140000
#endif

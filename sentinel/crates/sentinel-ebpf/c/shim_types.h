#ifndef SENTINEL_SHIM_TYPES_H
#define SENTINEL_SHIM_TYPES_H
struct sentinel_task_core { unsigned int pid, tid, ppid, uid, euid; unsigned long long cgroup_id; };
struct sentinel_exec_info { unsigned int mnt_id; int nlink; int is_memfd; unsigned char name[64]; int name_len; };
struct sentinel_addr { unsigned short family; unsigned short port_be; unsigned char addr[16]; };
struct sentinel_file_dev { unsigned int mode; unsigned int rdev; int name_len; unsigned char name[64]; };
/* sentinel_common::wire::FileId (S5 §1.1). */
struct sentinel_file_id { unsigned int kind; unsigned int dev; unsigned long long id; unsigned long long ino; };
#define SENTINEL_FILE_ID_BTRFS 1
#define SENTINEL_FILE_ID_DEV 2
#define SENTINEL_BTRFS_SUPER_MAGIC 0x9123683EUL
/* linux_binprm.unsafe bits (include/linux/security.h). */
#define SENTINEL_LSM_UNSAFE_SHARE 1
#define SENTINEL_LSM_UNSAFE_PTRACE 2
/* S5 §1.2: what the bpffs guard asks of a mount. */
struct sentinel_mount_facts {
    __u64 id;           /* mount.mnt_id_unique */
    __u32 group;        /* mount.mnt_group_id, 0 = not shared */
    __u32 dev;          /* mnt.mnt_sb->s_dev */
    __u32 parent_group; /* mnt_parent->mnt_group_id */
    __u32 _pad;
};
#endif

#include "vmlinux_min.h"
#include "shim_types.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/* The kernel skips a tracing program that already runs on the processor, and
 * tells only its own counter (`recursion_misses`). Since Linux 7.4 a
 * tracepoint's program can be put aside for another task in the middle, whose
 * fork, exec or end then goes unseen: a busy computer lost thousands. That is
 * why the record is made between these two. It can still happen just before
 * the first and just after the second (`first_to_tell`). An LSM program is
 * never skipped. */
extern void bpf_preempt_disable(void) __ksym __weak;
extern void bpf_preempt_enable(void) __ksym __weak;

void shim_stay(void) {
    if (bpf_ksym_exists(bpf_preempt_disable))
        bpf_preempt_disable();
}

void shim_stay_end(void) {
    if (bpf_ksym_exists(bpf_preempt_enable))
        bpf_preempt_enable();
}

int shim_current_core(const void *task, struct sentinel_task_core *o) {
    const struct task_struct *t = task;
    int e = 0;
    e |= BPF_CORE_READ_INTO(&o->pid,  t, tgid);
    e |= BPF_CORE_READ_INTO(&o->tid,  t, pid);
    e |= BPF_CORE_READ_INTO(&o->ppid, t, real_parent, tgid);
    e |= BPF_CORE_READ_INTO(&o->uid,  t, cred, uid.val);
    e |= BPF_CORE_READ_INTO(&o->euid, t, cred, euid.val);
    return e;  /* cgroup_id is filled by the Rust side via the helper */
}

/* container_of(vfsmnt, struct mount, mnt)->mnt_id, with a CO-RE field offset. */
static __always_inline int mount_id_of(const struct vfsmount *vfsmnt, unsigned int *out) {
    unsigned long off = bpf_core_field_offset(((struct mount *)0)->mnt);
    const struct mount *m = (const struct mount *)((const char *)vfsmnt - off);
    int id = 0;
    int e = BPF_CORE_READ_INTO(&id, m, mnt_id);
    *out = (unsigned int)id;
    return e;
}

/* bprm->filename: the path execve was given, as a string.
 *
 * The exec hook runs before the new image is installed, so /proc/<pid>/exe
 * still names the caller's old image. Reading the path here is the only way
 * an `exe` rule can match the program actually being executed.
 *
 * Returns the string length including the NUL, or negative on failure. */
int shim_exec_path(const void *bprm, unsigned char *out, int cap) {
    const struct linux_binprm *b = bprm;
    const char *p = 0;
    if (cap <= 0) return -1;
    out[0] = 0;
    if (BPF_CORE_READ_INTO(&p, b, filename)) return -1;
    if (!p) return -1;
    return bpf_core_read_str(out, cap, p);
}

int shim_task_tgid(const void *task, unsigned int *out) {
    const struct task_struct *t = task;
    int v = 0;
    int e = BPF_CORE_READ_INTO(&v, t, tgid);
    *out = (unsigned int)v;
    return e;
}

/* What tells `task`'s fork and its end, or its last exec, from those of any
 * other task: when it started, its id, and for an exec how many it has done.
 * Multiplied, so that no two sums of them come out the same. */
int shim_task_moment(const void *task, int exec, unsigned int *pid, unsigned long long *out) {
    const struct task_struct *t = task;
    unsigned long long start = 0, execs = 0;
    int id = 0, e = 0;
    e |= BPF_CORE_READ_INTO(&id, t, pid);
    e |= BPF_CORE_READ_INTO(&start, t, start_boottime);
    if (exec)
        e |= BPF_CORE_READ_INTO(&execs, t, self_exec_id);
    *pid = (unsigned int)id;
    *out = start ^ ((((unsigned long long)*pid << 32) + execs + 1) * 0x9E3779B97F4A7C15ULL);
    return e;
}

/* The cgroup v2 id of an arbitrary task_struct* (plan amendment 13): a
 * guard report about a task other than the current one. */
int shim_task_cgroup_id(const void *task, unsigned long long *out) {
    const struct task_struct *t = task;
    return BPF_CORE_READ_INTO(out, t, cgroups, dfl_cgrp, kn, id);
}

/* task->flags: past the start of do_exit. */
#define PF_EXITING 0x00000004
/* How many threads of a process are asked, at most, whether they live. One
 * that has exited is gone at once, but for the main one and those traced. */
#define THREADS_ASKED 512

/* The cgroup v2 id of what runs of `task`'s process. When a process is moved,
 * a main thread that has exited stays behind in the cgroup it was in, and it
 * is the one its number names; so for a task that has exited this is the
 * cgroup of the first thread of its process that lives. 0 with *out set; 1
 * when none lives; negative when unread, or none was found among so many. */
int shim_live_cgroup_id(const void *task, unsigned long long *out) {
    const struct task_struct *t = task;
    const struct list_head *head, *at;
    struct signal_struct *sig = 0;
    unsigned int flags = 0;

    if (BPF_CORE_READ_INTO(&flags, t, flags))
        return -1;
    if (!(flags & PF_EXITING))
        return shim_task_cgroup_id(t, out);
    if (BPF_CORE_READ_INTO(&sig, t, signal) || !sig)
        return -1;
    head = (const void *)((const char *)sig +
                          bpf_core_field_offset(((struct signal_struct *)0)->thread_head));
    at = head;
    for (int i = 0; i < THREADS_ASKED; i++) {
        struct list_head *next = 0;

        if (BPF_CORE_READ_INTO(&next, at, next) || !next)
            return -1;
        if (next == head)
            return 1;
        at = next;
        t = (const void *)((const char *)at -
                           bpf_core_field_offset(((struct task_struct *)0)->thread_node));
        if (BPF_CORE_READ_INTO(&flags, t, flags))
            return -1;
        if (!(flags & PF_EXITING))
            return shim_task_cgroup_id(t, out);
    }
    return -1;
}

/* Code scanning alert #63: 1 when `task` leads its thread group -- a new
 * process -- and 0 for a thread clone(CLONE_THREAD) made; negative when
 * unread. sched_process_fork fires for both. */
int shim_task_is_leader(const void *task) {
    const struct task_struct *t = task;
    int pid = 0, tgid = 0;
    if (BPF_CORE_READ_INTO(&pid, t, pid) || BPF_CORE_READ_INTO(&tgid, t, tgid))
        return -1;
    return pid == tgid;
}

/* Code scanning alert #63: 1 when the exiting `task` leaves no live thread
 * in its group -- the process is gone -- and 0 while others run on;
 * negative when unread. do_exit drops signal->live before
 * sched_process_exit fires, which fires for every thread. */
int shim_task_group_dead(const void *task) {
    const struct task_struct *t = task;
    int live = 1;
    if (BPF_CORE_READ_INTO(&live, t, signal, live.counter))
        return -1;
    return live == 0;
}

int shim_task_exit_code(const void *task, int *out) {
    const struct task_struct *t = task;
    return BPF_CORE_READ_INTO(out, t, exit_code);
}

/* An IPv4-mapped IPv6 address, ::ffff:a.b.c.d (RFC 4291 2.5.5.2), is the
 * IPv4 host a.b.c.d: a dual-stack AF_INET6 socket reaches it through that
 * address. Report it as AF_INET, so the rules' IPv4 CIDRs, the lockdown and
 * its loopback exemption judge the host it reaches. */
static __always_inline void unmap_v4(struct sentinel_addr *o) {
    const unsigned char *a = o->addr;
    if (a[0] | a[1] | a[2] | a[3] | a[4] | a[5] | a[6] | a[7] | a[8] | a[9])
        return;
    if (a[10] != 0xff || a[11] != 0xff)
        return;
    o->family = 2;
    o->addr[0] = a[12];
    o->addr[1] = a[13];
    o->addr[2] = a[14];
    o->addr[3] = a[15];
    __builtin_memset(&o->addr[4], 0, 12);
}

/* sockaddr: family, address (v4 in addr[0..4]), port (network byte order).
 * An IPv4-mapped address comes back as the IPv4 one. */
int shim_sockaddr(const void *address, struct sentinel_addr *o) {
    const struct sockaddr *sa = address;
    unsigned short fam = 0;
    int e = BPF_CORE_READ_INTO(&fam, sa, sa_family);
    o->family = fam;
    o->port_be = 0;
    if (fam == 2) {
        const struct sockaddr_in *s4 = address;
        unsigned int a4 = 0;
        e |= BPF_CORE_READ_INTO(&a4, s4, sin_addr.s_addr);
        e |= BPF_CORE_READ_INTO(&o->port_be, s4, sin_port);
        __builtin_memcpy(o->addr, &a4, 4);
    } else if (fam == 10) {
        const struct sockaddr_in6 *s6 = address;
        e |= bpf_core_read(o->addr, 16, &s6->sin6_addr);
        e |= BPF_CORE_READ_INTO(&o->port_be, s6, sin6_port);
        unmap_v4(o);
    }
    return e;
}

/* struct socket's type (SOCK_STREAM 1, SOCK_DGRAM 2, ...), for the bind
 * hook (code scanning alert #102). */
int shim_sock_type(const void *sock, unsigned short *type) {
    const struct socket *so = sock;
    short t = 0;
    int e = BPF_CORE_READ_INTO(&t, so, type);
    *type = (unsigned short)t;
    return e;
}

/* The address family of a struct socket's own sock: what the socket is,
 * whatever a caller's sockaddr says. */
int shim_sock_family(const void *sock, unsigned short *family) {
    const struct socket *so = sock;
    const struct sock *sk = 0;
    int e = BPF_CORE_READ_INTO(&sk, so, sk);
    if (!sk) return -1;
    return e | BPF_CORE_READ_INTO(family, sk, __sk_common.skc_family);
}

/* The destination a send names (struct msghdr*): msg_name, the kernel's
 * copy of what sendto(2), sendmsg(2), sendmmsg(2) or io_uring was given --
 * read as shim_sockaddr reads a connect's, an IPv4-mapped address as IPv4.
 * 1 when the send names none (a connected socket's), 0 when read, -1 when
 * it cannot be read. */
int shim_msg_dest(const void *msg, struct sentinel_addr *o) {
    const struct msghdr *m = msg;
    const void *name = 0;
    if (BPF_CORE_READ_INTO(&name, m, msg_name)) return -1;
    if (!name) return 1;
    return shim_sockaddr(name, o) ? -1 : 0;
}

/* Bound local address of a struct socket*. Port is returned big-endian
 * (skc_num is host order) so it shares the SockAddr convention; an
 * IPv4-mapped address comes back as the IPv4 one. */
int shim_sock_laddr(const void *sock, struct sentinel_addr *o) {
    const struct socket *so = sock;
    const struct sock *sk = 0;
    unsigned short fam = 0, num = 0;
    int e = BPF_CORE_READ_INTO(&sk, so, sk);
    if (!sk) return -1;
    e |= BPF_CORE_READ_INTO(&fam, sk, __sk_common.skc_family);
    e |= BPF_CORE_READ_INTO(&num, sk, __sk_common.skc_num);
    o->family = fam;
    o->port_be = __builtin_bswap16(num);
    if (fam == 2) {
        unsigned int a4 = 0;
        e |= BPF_CORE_READ_INTO(&a4, sk, __sk_common.skc_rcv_saddr);
        __builtin_memcpy(o->addr, &a4, 4);
    } else if (fam == 10) {
        e |= bpf_core_read(o->addr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
        unmap_v4(o);
    }
    return e;
}

/* file->f_inode i_mode / i_rdev and dentry name (first 64 bytes). */
int shim_file_dev(const void *file, struct sentinel_file_dev *o) {
    const struct file *f = file;
    const struct dentry *d = 0;
    const unsigned char *name = 0;
    unsigned short mode = 0;
    int e = 0;
    e |= BPF_CORE_READ_INTO(&mode, f, f_inode, i_mode);
    e |= BPF_CORE_READ_INTO(&o->rdev, f, f_inode, i_rdev);
    o->mode = mode;
    e |= BPF_CORE_READ_INTO(&d, f, f_path.dentry);
    e |= BPF_CORE_READ_INTO(&name, d, d_name.name);
    o->name_len = bpf_core_read_str(o->name, sizeof(o->name), name);
    return e;
}

/* mnt/dentry of a struct path*. */
int shim_path_parts(const void *path, const void **mnt, const void **dentry) {
    const struct path *p = path;
    int e = 0;
    *mnt = 0;
    *dentry = 0;
    e |= BPF_CORE_READ_INTO(mnt, p, mnt);
    e |= BPF_CORE_READ_INTO(dentry, p, dentry);
    return e;
}

/* 1 when the kernel is about to refuse to open the file at `path`, as `file`,
 * for writing, since the mount is read-only: what do_dentry_open asks
 * mnt_get_write_access. Pipes, sockets and devices open on any mount. 0 when
 * it is not, or cannot be read. */
int shim_refuses_write(const void *path, const void *file) {
    enum { FOR_WRITING = 0x2 /* FMODE_WRITE */, READONLY = 0x40 /* MNT_READONLY */ };
    const struct path *p = path;
    const struct file *f = file;
    unsigned short mode = 0;
    unsigned int fmode = 0;
    int flags = 0;

    if (BPF_CORE_READ_INTO(&fmode, f, f_mode) || !(fmode & FOR_WRITING))
        return 0;
    if (BPF_CORE_READ_INTO(&mode, p, dentry, d_inode, i_mode) ||
        (mode & SENTINEL_S_IFMT) != 0100000)
        return 0;
    if (BPF_CORE_READ_INTO(&flags, p, mnt, mnt_flags))
        return 0;
    return !!(flags & READONLY);
}

/* f_path.mnt, f_path.dentry and f_mode of a struct file*. */
int shim_file_path(const void *file, const void **mnt, const void **dentry, unsigned int *fmode) {
    const struct file *f = file;
    int e = 0;
    *mnt = 0;
    *dentry = 0;
    *fmode = 0;
    e |= BPF_CORE_READ_INTO(mnt, f, f_path.mnt);
    e |= BPF_CORE_READ_INTO(dentry, f, f_path.dentry);
    e |= BPF_CORE_READ_INTO(fmode, f, f_mode);
    return e;
}

/* One step of a bounded walk towards the root: the inode number of `dentry`
 * (0 for a negative dentry) and its parent, or NULL at the root of the mount
 * (where d_parent == dentry). */
int shim_dentry_step(const void *dentry, unsigned long long *ino, const void **parent) {
    const struct dentry *d = dentry;
    const struct dentry *p = 0;
    *ino = 0;
    *parent = 0;
    if (BPF_CORE_READ_INTO(&p, d, d_parent)) return -1;
    /* a negative dentry has no inode: the read fails and leaves ino at 0 */
    BPF_CORE_READ_INTO(ino, d, d_inode, i_ino);
    if (p == d) p = 0;
    *parent = p;
    return 0;
}

/* dentry name of a struct file*, NUL-terminated into out (cap <= 64). */
int shim_file_name(const void *file, unsigned char *out, int cap) {
    const struct file *f = file;
    const struct dentry *d = 0;
    const unsigned char *name = 0;
    int e = 0;
    if (cap <= 0 || cap > 64) return -1;
    e |= BPF_CORE_READ_INTO(&d, f, f_path.dentry);
    e |= BPF_CORE_READ_INTO(&name, d, d_name.name);
    if (e || !name) return -1;
    bpf_core_read_str(out, cap, name);
    return 0;
}

/* target task tgid and cred->uid */
int shim_ptrace(const void *child, unsigned int *tgid, unsigned int *uid) {
    const struct task_struct *t = child;
    int v = 0, e = 0;
    e |= BPF_CORE_READ_INTO(&v, t, tgid);
    *tgid = (unsigned int)v;
    e |= BPF_CORE_READ_INTO(uid, t, cred, uid.val);
    return e;
}

/* 1 if any ancestor (real_parent chain, bounded) of child has tgid == ancestor_tgid. */
int shim_is_descendant(const void *child, unsigned int ancestor_tgid) {
    const struct task_struct *t = child;
    for (int i = 0; i < 32; i++) {
        const struct task_struct *p = 0;
        int tg = 0;
        if (BPF_CORE_READ_INTO(&p, t, real_parent)) return 0;
        if (!p || p == t) return 0;
        if (BPF_CORE_READ_INTO(&tg, p, tgid)) return 0;
        if ((unsigned int)tg == ancestor_tgid) return 1;
        if (tg <= 1) return 0;
        t = p;
    }
    return 0;
}

/* BPF_PROG_LOAD attr->prog_type (kernel copy of bpf_attr) */
int shim_bpf_prog_type(const void *attr, unsigned int *out) {
    const union bpf_attr *a = attr;
    return BPF_CORE_READ_INTO(out, a, prog_type);
}

/* BPF_PROG_LOAD's insn_cnt, from the kernel's copy of bpf_attr (S5 §4
 * gauntlet, P3: a feature probe has at most two). */
int shim_bpf_prog_insn_cnt(const void *attr, unsigned int *out) {
    const union bpf_attr *a = attr;
    return BPF_CORE_READ_INTO(out, a, insn_cnt);
}

/* struct filename->name (kernel string) into out, NUL-terminated (cap <= 256). */
int shim_filename(const void *filename, unsigned char *out, int cap) {
    const struct filename *f = filename;
    const unsigned char *name = 0;
    if (cap <= 0 || cap > 256) return -1;
    if (BPF_CORE_READ_INTO(&name, f, name) || !name) return -1;
    return bpf_core_read_str(out, cap, name) < 0 ? -1 : 0;
}

/* nameidata->name->name (path_openat's requested path). */
int shim_nd_filename(const void *nd, unsigned char *out, int cap) {
    const struct nameidata *n = nd;
    const struct filename *f = 0;
    if (BPF_CORE_READ_INTO(&f, n, name) || !f) return -1;
    return shim_filename(f, out, cap);
}

/* struct open_flags->open_flag */
int shim_open_flag(const void *op, int *out) {
    const struct open_flags *o = op;
    return BPF_CORE_READ_INTO(out, o, open_flag);
}

/* ---- filesystem identity (S5 §1.1) ---- */

/* The FileId of an inode: the device its inode numbers belong to (on btrfs
 * the subvolume's anonymous device, BTRFS_I(inode)->root->anon_dev, which is
 * what statx reports as stx_dev; elsewhere the superblock's s_dev), the
 * btrfs subvolume id (elsewhere s_dev again), and the inode number. Unlike a
 * mount id it is the same in every mount namespace and through every bind
 * mount; unlike a subvolume id it differs between two btrfs filesystems. */
static __always_inline int file_id_of(const struct inode *inode, struct sentinel_file_id *o)
{
	const struct super_block *sb = 0;
	unsigned long magic = 0;
	int e = 0;

	o->kind = 0;
	o->dev = 0;
	o->id = 0;
	o->ino = 0;
	if (!inode)
		return -1;
	e |= BPF_CORE_READ_INTO(&sb, inode, i_sb);
	if (e || !sb)
		return -1;
	e |= BPF_CORE_READ_INTO(&magic, sb, s_magic);
	e |= BPF_CORE_READ_INTO(&o->ino, inode, i_ino);
	if (magic == SENTINEL_BTRFS_SUPER_MAGIC) {
		unsigned long off = bpf_core_field_offset(((struct btrfs_inode *)0)->vfs_inode);
		const struct btrfs_inode *bi = (const void *)((const char *)inode - off);
		const struct btrfs_root *root = 0;

		e |= BPF_CORE_READ_INTO(&root, bi, root);
		if (e || !root)
			return -1;
		e |= BPF_CORE_READ_INTO(&o->id, root, root_key.objectid);
		e |= BPF_CORE_READ_INTO(&o->dev, root, anon_dev);
		o->kind = SENTINEL_FILE_ID_BTRFS;
	} else {
		unsigned int dev = 0;

		e |= BPF_CORE_READ_INTO(&dev, sb, s_dev);
		o->dev = dev;
		o->id = dev;
		o->kind = SENTINEL_FILE_ID_DEV;
	}
	return e;
}

/* The filesystem a struct file* is on (S5 §3.1), the id of the mount it was
 * reached through, and whether its superblock was mounted in a user
 * namespace other than the initial one (s_user_ns->level != 0). */
static __always_inline int file_fs_of(const struct file *f, struct sentinel_fs_id *fs,
				      unsigned int *mnt_id, int *userns)
{
	const struct inode *inode = 0;
	const struct vfsmount *mnt = 0;
	const struct user_namespace *ns = 0;
	struct sentinel_file_id id;
	int level = 0, e = 0;

	if (BPF_CORE_READ_INTO(&inode, f, f_inode) || !inode)
		return -1;
	if (file_id_of(inode, &id))
		return -1;
	fs->kind = id.kind;
	fs->dev = id.dev;
	fs->id = id.id;
	*mnt_id = 0;
	if (!BPF_CORE_READ_INTO(&mnt, f, f_path.mnt) && mnt)
		e |= mount_id_of(mnt, mnt_id);
	*userns = 0;
	if (!BPF_CORE_READ_INTO(&ns, inode, i_sb, s_user_ns) && ns &&
	    !BPF_CORE_READ_INTO(&level, ns, level))
		*userns = level != 0;
	return e;
}

/* bprm->file: its filesystem and mount (above), nlink (deleted) and
 * whether its name is memfd:'s. Only the name's first six bytes are read. */
int shim_exec_info(const void *bprm, struct sentinel_exec_info *o)
{
	const struct linux_binprm *b = bprm;
	const struct file *f = 0;
	const struct dentry *d = 0;
	const unsigned char *name = 0;
	unsigned char n[8] = {};
	int e = 0;

	if (BPF_CORE_READ_INTO(&f, b, file) || !f)
		return -1;
	e |= BPF_CORE_READ_INTO(&o->nlink, f, f_inode, i_nlink);
	e |= BPF_CORE_READ_INTO(&d, f, f_path.dentry);
	o->dentry = (unsigned long long)d;
	e |= BPF_CORE_READ_INTO(&name, d, d_name.name);
	bpf_core_read_str(n, sizeof(n), name);
	o->is_memfd = n[0] == 'm' && n[1] == 'e' && n[2] == 'm' && n[3] == 'f' && n[4] == 'd' &&
		      n[5] == ':';
	e |= file_fs_of(f, &o->fs, &o->mnt_id, &o->userns);
	return e;
}

/* The filesystem and mount of a struct file* (S5 §3.5: where a module file
 * lives). */
int shim_file_fs(const void *file, struct sentinel_fs_id *fs, unsigned int *mnt_id)
{
	int userns = 0;

	return file_fs_of(file, fs, mnt_id, &userns);
}

/* ---- the file guard (S5 §1.4) ---- */

/* sentinel_common::wire::GM_* and MAX_GUARD_IDS. */
#define SENTINEL_GM_GUARD 1u
#define SENTINEL_GM_ANCESTOR 2u
#define SENTINEL_GM_CG_SELF 4u
#define SENTINEL_GM_CG_ANCESTOR 8u
#define SENTINEL_GM_CG_CTL 16u
#define SENTINEL_MAX_GUARD_IDS 1024
/* How many dentries a walk looks at: the target and seven ancestors. */
#define SENTINEL_GUARD_WALK 8

/* Guard marks by the inode's FileId, which the daemon writes for the inodes
 * it holds open (S5 §1.4). Keyed by filesystem identity rather than held in
 * inode storage: the 7.3 verifier refuses bpf_inode_storage_get on the
 * dentries a walk reaches (S5 §1 spike row c), while a FileId takes only
 * scalar CO-RE reads. `const`, so bpf-linker puts it in the one `.maps`
 * section aya reads, and exported by build.rs, so its relocations name it
 * (spike toolchain finding 2). */
const struct {
	__uint(type, 1); /* BPF_MAP_TYPE_HASH */
	__uint(max_entries, SENTINEL_MAX_GUARD_IDS);
	__type(key, struct sentinel_file_id);
	__type(value, __u32);
} GUARD_IDS SEC(".maps");

static __always_inline __u32 marks_of(const struct inode *inode)
{
	struct sentinel_file_id id;
	__u32 *m;

	if (!inode || file_id_of(inode, &id))
		return 0;
	m = bpf_map_lookup_elem((void *)&GUARD_IDS, &id);
	return m ? *m : 0;
}

/* OR of the marks on `d` and up to seven ancestors on its filesystem. A
 * negative dentry (a name being created) has no inode: its parent is
 * checked. A dentry is the same object through every bind mount and mount
 * namespace, and an inode's FileId is the same through every hardlink.
 * `parent`, when not NULL, gets the marks of the parent alone. */
static __always_inline __u32 walk_marks(const struct dentry *d, __u32 *parent)
{
	__u32 acc = 0;

	for (int i = 0; i < SENTINEL_GUARD_WALK; i++) {
		const struct inode *inode = 0;
		const struct dentry *p = 0;
		__u32 m = 0;

		if (!d)
			break;
		if (!BPF_CORE_READ_INTO(&inode, d, d_inode))
			m = marks_of(inode);
		acc |= m;
		if (parent && i == 1)
			*parent = m;
		if (BPF_CORE_READ_INTO(&p, d, d_parent) || p == d)
			break;
		d = p;
	}
	return acc;
}

/* The marks on a struct dentry* and its ancestors. */
int shim_dentry_marks(const void *dentry)
{
	return walk_marks(dentry, 0);
}

/* ---- the daemon's cgroup (S5 §1.5) ---- */

/* Is the dentry's name cgroup.kill or cgroup.freeze? 1 also when the name
 * cannot be read: asked only in a parent of the daemon's cgroup, it fails
 * closed. */
static __always_inline int cg_kill_or_freeze(const struct dentry *d)
{
	const unsigned char *name = 0;
	char n[16] = {};

	if (BPF_CORE_READ_INTO(&name, d, d_name.name) || !name)
		return 1;
	if (bpf_probe_read_kernel_str(n, sizeof(n), name) < 0)
		return 1;
	if (!(n[0] == 'c' && n[1] == 'g' && n[2] == 'r' && n[3] == 'o' && n[4] == 'u' &&
	      n[5] == 'p' && n[6] == '.'))
		return 0;
	if (n[7] == 'k' && n[8] == 'i' && n[9] == 'l' && n[10] == 'l' && n[11] == 0)
		return 1;
	return n[7] == 'f' && n[8] == 'r' && n[9] == 'e' && n[10] == 'e' && n[11] == 'z' &&
	       n[12] == 'e' && n[13] == 0;
}

/* The marks a write-open of a struct dentry* meets: the walk's (S5 §1.4),
 * with GM_CG_SELF | GM_CG_CTL added for cgroup.kill or cgroup.freeze
 * directly in a directory marked GM_CG_ANCESTOR or GM_CG_SELF -- either
 * would take the daemon down with every other cgroup below that parent (S5
 * §1.5). Those files carry the bits by their own identity too; the name
 * also covers one that appeared since. One walk, one lookup per level, as
 * for every other write-open; the name is read only in such a parent. */
int shim_open_marks(const void *dentry)
{
	__u32 parent = 0;
	__u32 m = walk_marks(dentry, &parent);

	if ((parent & (SENTINEL_GM_CG_ANCESTOR | SENTINEL_GM_CG_SELF)) && cg_kill_or_freeze(dentry))
		m |= SENTINEL_GM_CG_SELF | SENTINEL_GM_CG_CTL;
	return m;
}

/* Does a dentry's name equal the string literal `want` (`len` bytes with its
 * NUL, at most 24)? An unreadable name is no match. */
static __always_inline int dentry_name_is(const struct dentry *d, const char *want, int len)
{
	const unsigned char *name = 0;
	char n[24] = {};
	int i;

	if (!d || BPF_CORE_READ_INTO(&name, d, d_name.name) || !name)
		return 0;
	if (bpf_probe_read_kernel_str(n, sizeof(n), name) < 0)
		return 0;
	for (i = 0; i < len && i < 24; i++)
		if (n[i] != want[i])
			return 0;
	return 1;
}
#define DENTRY_NAME_IS(d, lit) dentry_name_is((d), (lit), sizeof(lit))

/* 1 when a struct dentry* is aios_sentinel.slice/aios-sentinel.service/
 * cgroup.procs -- the daemon's unit's own (sentinel_common::wire::
 * DAEMON_SLICE, DAEMON_SERVICE), where systemd's executor attaches itself at
 * a restart (S5 §4 gauntlet, P1) -- else 0. By name: the unit's cgroup is
 * made again for every start, so no identity marks it beforehand. */
int shim_cg_service_procs(const void *dentry)
{
	const struct dentry *d = dentry;
	const struct dentry *svc = 0;
	const struct dentry *slice = 0;

	if (!DENTRY_NAME_IS(d, "cgroup.procs"))
		return 0;
	if (BPF_CORE_READ_INTO(&svc, d, d_parent) || !DENTRY_NAME_IS(svc, "aios-sentinel.service"))
		return 0;
	if (BPF_CORE_READ_INTO(&slice, svc, d_parent))
		return 0;
	return DENTRY_NAME_IS(slice, "aios_sentinel.slice");
}

/* s_magic of a struct super_block*: which filesystem a mount gets. */
int shim_sb_magic(const void *sb, unsigned long long *magic)
{
	const struct super_block *b = sb;
	unsigned long m = 0;

	if (!b || BPF_CORE_READ_INTO(&m, b, s_magic))
		return -1;
	*magic = m;
	return 0;
}

/* 1 when a struct inode* is a regular file carrying GM_CG_SELF itself: one
 * of the daemon's cgroup's files -- its cgroup.procs, as the permission
 * check of clone3(CLONE_INTO_CGROUP) names it, with no path -- else 0.
 * Directories are left alone: creating and removing names in them is not
 * a write the cgroup guard refuses. */
int shim_inode_cg_self(const void *inode)
{
	const struct inode *i = inode;
	unsigned short mode = 0;

	if (!i || BPF_CORE_READ_INTO(&mode, i, i_mode))
		return 0;
	if ((mode & 0170000) != 0100000)
		return 0;
	return (marks_of(i) & SENTINEL_GM_CG_SELF) != 0;
}

/* The same from a struct path*'s dentry. */
int shim_path_marks(const void *path)
{
	const struct path *p = path;
	const struct dentry *d = 0;

	if (BPF_CORE_READ_INTO(&d, p, dentry))
		return 0;
	return walk_marks(d, 0);
}

static __always_inline int own_marks(const struct dentry *d)
{
	const struct inode *inode = 0;
	struct sentinel_file_id id;
	__u32 *m;

	if (BPF_CORE_READ_INTO(&inode, d, d_inode) || !inode)
		return -1;
	if (file_id_of(inode, &id))
		return -1;
	m = bpf_map_lookup_elem((void *)&GUARD_IDS, &id);
	return m ? (int)*m : 0;
}

/* The marks on a struct path*'s own inode only (a mount point's GM_GUARD,
 * which refuses the mount, or GM_ANCESTOR, which reports it); negative
 * when the inode or its identity cannot be read: the caller fails closed. */
int shim_path_own_marks(const void *path)
{
	const struct path *p = path;
	const struct dentry *d = 0;

	if (BPF_CORE_READ_INTO(&d, p, dentry) || !d)
		return -1;
	return own_marks(d);
}

/* The same of a struct dentry*; negative also when it has no inode, as the new
 * name of a rename that replaces nothing. */
int shim_dentry_own_marks(const void *dentry)
{
	return own_marks(dentry);
}

/* For S5 §3 (exe_on, the lockdown /usr check) as much as for §1. */
int shim_inode_file_id(const void *inode, struct sentinel_file_id *o)
{
	return file_id_of(inode, o);
}

int shim_file_id(const void *file, struct sentinel_file_id *o)
{
	const struct file *f = file;
	const struct inode *inode = 0;

	if (BPF_CORE_READ_INTO(&inode, f, f_inode))
		return -1;
	return file_id_of(inode, o);
}

/* The image an exec installs: bprm->file. */
int shim_exec_file_id(const void *bprm, struct sentinel_file_id *o)
{
	const struct linux_binprm *b = bprm;
	const struct file *f = 0;

	if (BPF_CORE_READ_INTO(&f, b, file) || !f)
		return -1;
	return shim_file_id(f, o);
}

/* Nonzero when the exec now committing must not earn a trust mark (S5 §1.1):
 * it is traced (LSM_UNSAFE_PTRACE: the tracer drives the new image), it
 * shares its fs_struct with a task outside it (LSM_UNSAFE_SHARE), or it runs
 * under seccomp, whose filter or user-notification supervisor can fake the
 * answers to its system calls. Fails closed: a field that cannot be read
 * withholds the mark. */
int shim_exec_untrusted(const void *bprm)
{
	const struct linux_binprm *b = bprm;
	const struct task_struct *t = (const void *)bpf_get_current_task();
	int unsafe = 0, mode = 0;

	if (BPF_CORE_READ_INTO(&unsafe, b, unsafe))
		return 1;
	if (unsafe & (SENTINEL_LSM_UNSAFE_SHARE | SENTINEL_LSM_UNSAFE_PTRACE))
		return 1;
	if (BPF_CORE_READ_INTO(&mode, t, seccomp.mode))
		return 1;
	return mode != 0;
}

/* ---- BPF object identities (S5 §1.2) ---- */

int shim_bpf_map_id(const void *map, unsigned int *id)
{
	const struct bpf_map *m = map;

	return BPF_CORE_READ_INTO(id, m, id);
}

int shim_bpf_prog_id(const void *prog, unsigned int *id)
{
	const struct bpf_prog *p = prog;

	return BPF_CORE_READ_INTO(id, p, aux, id);
}

/* ---- what a bpf_loaders executable loads (S5 §1.3) ---- */

/* BPF_PROG_LOAD attr->attach_btf_id (kernel copy): a struct_ops program's
 * struct type (amendment 15b). */
int shim_bpf_attach_btf_id(const void *attr, unsigned int *out)
{
	const union bpf_attr *a = attr;

	return BPF_CORE_READ_INTO(out, a, attach_btf_id);
}

/* prog->aux->kprobe_write_ctx: 1 when the verifier let the program write its
 * context, 0 when not; negative when this kernel has no such field or it
 * cannot be read (amendment 15b). */
int shim_prog_writes_ctx(const void *prog)
{
	const struct bpf_prog *p = prog;
	_Bool w = 0;

	if (!bpf_core_field_exists(((struct bpf_prog_aux *)0)->kprobe_write_ctx))
		return -1;
	if (BPF_CORE_READ_INTO(&w, p, aux, kprobe_write_ctx))
		return -1;
	return w ? 1 : 0;
}

/* prog->len: how many instructions a program being loaded has. */
int shim_prog_len(const void *prog, unsigned int *len)
{
	const struct bpf_prog *p = prog;

	return BPF_CORE_READ_INTO(len, p, len);
}

/* Instruction i of a program being loaded, as the 8 bytes of its struct
 * bpf_insn: the kernel's own copy (prog->insnsi), which bpf_prog_load()
 * fills before security_bpf_prog_load() and the verifier rewrites only
 * after it -- no user memory, so nothing to race. */
int shim_prog_insn(const void *prog, unsigned int i, __u64 *raw)
{
	unsigned long off = bpf_core_field_offset(((struct bpf_prog *)0)->insnsi);

	*raw = 0;
	return bpf_probe_read_kernel(raw, sizeof(*raw),
				     (const char *)prog + off + (unsigned long)i * sizeof(*raw));
}

/* ---- the mounts Sentinel's pins hang on (S5 §1.2) ---- */

static __always_inline const struct mount *real_mount_of(const void *vfsmnt)
{
	unsigned long off = bpf_core_field_offset(((struct mount *)0)->mnt);

	return (const struct mount *)((const char *)vfsmnt - off);
}

/* mount.mnt_id_unique of the mount behind a struct vfsmount*. */
int shim_mount_unique_id(const void *vfsmnt, unsigned long long *id)
{
	return BPF_CORE_READ_INTO(id, real_mount_of(vfsmnt), mnt_id_unique);
}

/* Start a walk over the subtree of the mount behind a struct vfsmount*. */
void shim_mount_walk_start(const void *vfsmnt, struct sentinel_mount_walk *w)
{
	w->cur = (__u64)real_mount_of(vfsmnt);
	w->root = w->cur;
	w->parent_shared = 0;
	w->_pad = 0;
}

/* Examine w->cur -- the FileId of the inode it is mounted on, and whether its
 * parent is shared (a namespace root and a detached mount are their own
 * parent) -- then move w->cur to the next mount of the subtree in preorder,
 * 0 at the end (the kernel's next_mnt()). Negative when something cannot be
 * read, or the subtree is deeper than the walk climbs. */
int shim_mount_walk_step(struct sentinel_mount_walk *w)
{
	unsigned long mounts_off = bpf_core_field_offset(((struct mount *)0)->mnt_mounts);
	unsigned long child_off = bpf_core_field_offset(((struct mount *)0)->mnt_child);
	const struct mount *m = (const void *)w->cur;
	const struct mount *p = 0;
	const struct dentry *mp = 0;
	const struct inode *inode = 0;
	const char *next = 0;
	int group = 0;

	if (!m)
		return -1;
	if (BPF_CORE_READ_INTO(&p, m, mnt_parent) || !p)
		return -1;
	if (BPF_CORE_READ_INTO(&mp, m, mnt_mountpoint) || !mp)
		return -1;
	if (BPF_CORE_READ_INTO(&inode, mp, d_inode) || !inode)
		return -1;
	if (file_id_of(inode, &w->mp))
		return -1;
	if (BPF_CORE_READ_INTO(&group, p, mnt_group_id))
		return -1;
	w->parent_shared = p != m && group != 0;

	/* First child, if any. */
	if (BPF_CORE_READ_INTO(&next, m, mnt_mounts.next))
		return -1;
	if (next != (const char *)m + mounts_off) {
		w->cur = (__u64)(next - child_off);
		return 0;
	}
	/* Else the next sibling of the nearest ancestor, within the root. */
	for (int i = 0; i < 32; i++) {
		const struct mount *up = 0;

		if ((__u64)m == w->root) {
			w->cur = 0;
			return 0;
		}
		if (BPF_CORE_READ_INTO(&next, m, mnt_child.next))
			return -1;
		if (BPF_CORE_READ_INTO(&up, m, mnt_parent) || !up)
			return -1;
		if (next != (const char *)up + mounts_off) {
			w->cur = (__u64)(next - child_off);
			return 0;
		}
		m = up;
	}
	return -1;
}

/* The vfsmount of a struct path*, and whether the path is that mount's root
 * (the mount itself, as a propagation change or move_mount's target names
 * it): 1 yes, 0 no, negative when unreadable. */
int shim_path_mount_root(const void *path, const void **mnt)
{
	const struct path *p = path;
	const struct vfsmount *v = 0;
	const struct dentry *d = 0, *root = 0;

	if (BPF_CORE_READ_INTO(&v, p, mnt) || BPF_CORE_READ_INTO(&d, p, dentry) || !v)
		return -1;
	if (BPF_CORE_READ_INTO(&root, v, mnt_root))
		return -1;
	*mnt = v;
	return root == d;
}

/* nsfs inode number of a task's mount namespace. */
int shim_current_mnt_ns_inum(const void *task, unsigned int *inum)
{
	const struct task_struct *t = task;

	return BPF_CORE_READ_INTO(inum, t, nsproxy, mnt_ns, ns.inum);
}

/* Whether a task sees the system's file tree (code scanning alert #99): 1
 * when its root directory is the root of the mount `root_mnt_id` (unique
 * id) names -- PID 1's root -- 0 otherwise (a chroot, or a mount namespace
 * of its own, whose copy of that mount has another id), -1 when it cannot
 * be read. */
int shim_task_sees_system_root(const void *task, __u64 root_mnt_id)
{
	const struct task_struct *t = task;
	const struct vfsmount *root_mnt = 0;
	const struct dentry *root_dentry = 0, *mnt_root = 0;
	unsigned long off = bpf_core_field_offset(((struct mount *)0)->mnt);
	__u64 id = 0;
	int e = 0;

	e |= BPF_CORE_READ_INTO(&root_mnt, t, fs, root.mnt);
	e |= BPF_CORE_READ_INTO(&root_dentry, t, fs, root.dentry);
	if (e || !root_mnt)
		return -1;
	if (BPF_CORE_READ_INTO(&mnt_root, root_mnt, mnt_root))
		return -1;
	if (BPF_CORE_READ_INTO(&id, (const struct mount *)((const char *)root_mnt - off),
			       mnt_id_unique))
		return -1;
	return root_mnt_id != 0 && id == root_mnt_id && root_dentry == mnt_root;
}

/* ---- what kills the daemon without task_kill (S5 §1.2) ---- */

/* FileId of the current task's executable (mm->exe_file). */
int shim_current_exe_file_id(struct sentinel_file_id *o)
{
	const struct task_struct *t = (const void *)bpf_get_current_task();
	const struct file *f = 0;

	if (BPF_CORE_READ_INTO(&f, t, mm, exe_file) || !f)
		return -1;
	return shim_file_id(f, o);
}

/* tgid of the task a pid names (pid->tasks[PIDTYPE_PID]); 0 when it has none. */
static __always_inline int pid_task_tgid(const struct pid *pid, unsigned int *tgid)
{
	unsigned long off = bpf_core_field_offset(((struct task_struct *)0)->pid_links);
	const struct hlist_node *first = 0;
	const struct task_struct *t;
	int tg = 0;

	if (BPF_CORE_READ_INTO(&first, pid, tasks[0].first))
		return -1;
	if (!first) {
		*tgid = 0;
		return 0;
	}
	t = (const void *)((const char *)first - off);
	if (BPF_CORE_READ_INTO(&tg, t, tgid))
		return -1;
	*tgid = (unsigned int)tg;
	return 0;
}

/* The class of a /proc/<pid>/ file whose write changes that task, not its
 * writer (S5 §1.2, §1.5): 1 oom_score_adj or oom_adj (the OOM killer's
 * choice), 2 autogroup or timerslack_ns (its scheduling: the kernel checks
 * the writer's nice and CAP_SYS_NICE, never the target's guard); 0 none. */
static __always_inline int proc_task_knob_class(const char *n)
{
	if (n[0] == 'o' && n[1] == 'o' && n[2] == 'm' && n[3] == '_' &&
	    ((n[4] == 'a' && n[5] == 'd' && n[6] == 'j' && n[7] == 0) ||
	     (n[4] == 's' && n[5] == 'c' && n[6] == 'o' && n[7] == 'r' && n[8] == 'e' &&
	      n[9] == '_' && n[10] == 'a' && n[11] == 'd' && n[12] == 'j' && n[13] == 0)))
		return 1;
	if (n[0] == 'a' && n[1] == 'u' && n[2] == 't' && n[3] == 'o' && n[4] == 'g' &&
	    n[5] == 'r' && n[6] == 'o' && n[7] == 'u' && n[8] == 'p' && n[9] == 0)
		return 2;
	if (n[0] == 't' && n[1] == 'i' && n[2] == 'm' && n[3] == 'e' && n[4] == 'r' &&
	    n[5] == 's' && n[6] == 'l' && n[7] == 'a' && n[8] == 'c' && n[9] == 'k' &&
	    n[10] == '_' && n[11] == 'n' && n[12] == 's' && n[13] == 0)
		return 2;
	return 0;
}

/* For a write-open of one of those /proc/<pid>/ files: its class (above),
 * with the tgid of the task it belongs to; 0 for every other file; the
 * class negated when such a file's task cannot be read. */
int shim_proc_task_knob(const void *file, unsigned int *tgid)
{
	const struct file *f = file;
	const struct inode *inode = 0;
	const struct super_block *sb = 0;
	const struct dentry *d = 0;
	const unsigned char *name = 0;
	const struct proc_inode *pi;
	const struct pid *pid = 0;
	unsigned long magic = 0;
	unsigned long off = bpf_core_field_offset(((struct proc_inode *)0)->vfs_inode);
	char n[16] = {};
	int class;

	if (BPF_CORE_READ_INTO(&inode, f, f_inode) || !inode)
		return 0;
	if (BPF_CORE_READ_INTO(&sb, inode, i_sb) || !sb)
		return 0;
	if (BPF_CORE_READ_INTO(&magic, sb, s_magic) || magic != SENTINEL_PROC_SUPER_MAGIC)
		return 0;
	if (BPF_CORE_READ_INTO(&d, f, f_path.dentry) || !d)
		return 0;
	if (BPF_CORE_READ_INTO(&name, d, d_name.name) || !name)
		return 0;
	if (bpf_probe_read_kernel_str(n, sizeof(n), name) < 0)
		return 0;
	class = proc_task_knob_class(n);
	if (!class)
		return 0;
	pi = (const void *)((const char *)inode - off);
	if (BPF_CORE_READ_INTO(&pid, pi, pid) || !pid)
		return -class;
	if (pid_task_tgid(pid, tgid))
		return -class;
	return class;
}

/* Eight characters of a name, as a load of them gives on this little-endian target. */
#define NAME8(a, b, c, d, e, f, g, h)                                                       \
	((__u64)(a) | (__u64)(b) << 8 | (__u64)(c) << 16 | (__u64)(d) << 24 |                \
	 (__u64)(e) << 32 | (__u64)(f) << 40 | (__u64)(g) << 48 | (__u64)(h) << 56)

/* Is the file one of the kernel's kill switches (S5 §1.2)? By the kind of its
 * filesystem and its name, never by its identity: each mount of procfs is a
 * superblock of its own and sysfs has one for each network namespace, so a
 * FileId names one copy out of as many as root cares to mount. The names occur
 * nowhere else in the two. ftrace_enabled is one as well: Sentinel's programs
 * hang on ftrace, and only the kernel's own refusal to switch it off while
 * they do (7.3) stands before that. 1 for a switch, 0 for any other file and
 * for what cannot be read. */
int shim_kill_switch(const void *file)
{
	const struct file *f = file;
	const struct inode *inode = 0;
	const struct super_block *sb = 0;
	const struct dentry *d = 0;
	const unsigned char *name = 0;
	unsigned long magic = 0;
	__u64 n[3] = {};

	if (BPF_CORE_READ_INTO(&inode, f, f_inode) || !inode)
		return 0;
	if (BPF_CORE_READ_INTO(&sb, inode, i_sb) || !sb)
		return 0;
	if (BPF_CORE_READ_INTO(&magic, sb, s_magic) ||
	    (magic != SENTINEL_PROC_SUPER_MAGIC && magic != SENTINEL_SYSFS_MAGIC))
		return 0;
	if (BPF_CORE_READ_INTO(&d, f, f_path.dentry) || !d)
		return 0;
	if (BPF_CORE_READ_INTO(&name, d, d_name.name) || !name)
		return 0;
	if (bpf_probe_read_kernel_str(n, sizeof(n), name) < 0)
		return 0;
	if (magic == SENTINEL_PROC_SUPER_MAGIC)
		return (n[0] == NAME8('s', 'y', 's', 'r', 'q', '-', 't', 'r') &&
			n[1] == NAME8('i', 'g', 'g', 'e', 'r', 0, 0, 0)) ||
		       (n[0] == NAME8('f', 't', 'r', 'a', 'c', 'e', '_', 'e') &&
			n[1] == NAME8('n', 'a', 'b', 'l', 'e', 'd', 0, 0));
	return (n[0] == NAME8('h', 'a', 'r', 'd', '_', 'o', 'f', 'f') ||
		n[0] == NAME8('s', 'o', 'f', 't', '_', 'o', 'f', 'f')) &&
	       n[1] == NAME8('l', 'i', 'n', 'e', '_', 'p', 'a', 'g') &&
	       n[2] == NAME8('e', 0, 0, 0, 0, 0, 0, 0);
}

/* A perf event's target task (event->hw.target): 1 with its tgid, 0 for an
 * event with no target task, negative when unreadable. */
int shim_perf_target_tgid(const void *event, unsigned int *tgid)
{
	const struct perf_event *e = event;
	const struct task_struct *t = 0;
	int tg = 0;

	if (BPF_CORE_READ_INTO(&t, e, hw.target))
		return -1;
	if (!t)
		return 0;
	if (BPF_CORE_READ_INTO(&tg, t, tgid))
		return -1;
	*tgid = (unsigned int)tg;
	return 1;
}

/* ---- PID 1's loader files and the kernel's kill switches (S5 §1.2) ---- */

/* FileId of a dentry's inode. */
int shim_dentry_file_id(const void *dentry, struct sentinel_file_id *o)
{
	const struct dentry *d = dentry;
	const struct inode *inode = 0;

	if (BPF_CORE_READ_INTO(&inode, d, d_inode) || !inode)
		return -1;
	return file_id_of(inode, o);
}

/* The guarded name classes of a dentry's name (S5 §1.2): 1 ld.so.preload or
 * ld.so.cache, 2 system.conf or system.conf.d, 4 systemd, 8 nextroot, 16
 * lib64, lib, bin, sbin, usr, etc or run, 0 none; negative when
 * unreadable. */
int shim_dentry_name_class(const void *dentry)
{
	const struct dentry *d = dentry;
	const unsigned char *name = 0;
	char n[16] = {};

	if (BPF_CORE_READ_INTO(&name, d, d_name.name) || !name)
		return -1;
	if (bpf_probe_read_kernel_str(n, sizeof(n), name) < 0)
		return -1;
	if (n[0] == 'l' && n[1] == 'd' && n[2] == '.' && n[3] == 's' && n[4] == 'o' && n[5] == '.') {
		if (n[6] == 'p' && n[7] == 'r' && n[8] == 'e' && n[9] == 'l' && n[10] == 'o' &&
		    n[11] == 'a' && n[12] == 'd' && n[13] == 0)
			return 1;
		if (n[6] == 'c' && n[7] == 'a' && n[8] == 'c' && n[9] == 'h' && n[10] == 'e' &&
		    n[11] == 0)
			return 1;
		return 0;
	}
	if (n[0] == 'n' && n[1] == 'e' && n[2] == 'x' && n[3] == 't' && n[4] == 'r' && n[5] == 'o' &&
	    n[6] == 'o' && n[7] == 't' && n[8] == 0)
		return 8;
	if ((n[0] == 'l' && n[1] == 'i' && n[2] == 'b' &&
	     (n[3] == 0 || (n[3] == '6' && n[4] == '4' && n[5] == 0))) ||
	    (n[0] == 'b' && n[1] == 'i' && n[2] == 'n' && n[3] == 0) ||
	    (n[0] == 's' && n[1] == 'b' && n[2] == 'i' && n[3] == 'n' && n[4] == 0) ||
	    (n[0] == 'u' && n[1] == 's' && n[2] == 'r' && n[3] == 0) ||
	    (n[0] == 'e' && n[1] == 't' && n[2] == 'c' && n[3] == 0) ||
	    (n[0] == 'r' && n[1] == 'u' && n[2] == 'n' && n[3] == 0))
		return 16;
	if (!(n[0] == 's' && n[1] == 'y' && n[2] == 's' && n[3] == 't' && n[4] == 'e' && n[5] == 'm'))
		return 0;
	if (n[6] == 'd' && n[7] == 0)
		return 4;
	if (n[6] == '.' && n[7] == 'c' && n[8] == 'o' && n[9] == 'n' && n[10] == 'f' &&
	    (n[11] == 0 || (n[11] == '.' && n[12] == 'd' && n[13] == 0)))
		return 2;
	return 0;
}

/* mount.mnt_group_id of the mount behind a struct vfsmount*: 0 = not shared. */
int shim_mount_group(const void *vfsmnt, unsigned int *group)
{
	int g = 0;

	if (BPF_CORE_READ_INTO(&g, real_mount_of(vfsmnt), mnt_group_id))
		return -1;
	*group = (unsigned int)g;
	return 0;
}

/* ---- refused writes (S5 §3.3) ---- */

/* The FileId of the root of the mount behind a struct vfsmount*: for a bind
 * mount, the inode of its source -- the same in every namespace's copy. */
int shim_mount_root_id(const void *vfsmnt, struct sentinel_file_id *o)
{
	const struct vfsmount *m = vfsmnt;
	const struct dentry *d = 0;
	const struct inode *inode = 0;

	if (BPF_CORE_READ_INTO(&d, m, mnt_root) || !d)
		return -1;
	if (BPF_CORE_READ_INTO(&inode, d, d_inode) || !inode)
		return -1;
	return file_id_of(inode, o);
}

/* ---- the exec-commit event (S5 §3.2) ---- */

/* The argument and environment block bounds of a task's mm. At
 * sched_process_exec create_elf_tables has just set them for the new image. */
int shim_exec_mm(const void *task, struct sentinel_exec_mm *o)
{
	const struct task_struct *t = task;
	const struct mm_struct *mm = 0;
	int e = 0;

	if (BPF_CORE_READ_INTO(&mm, t, mm) || !mm)
		return -1;
	e |= BPF_CORE_READ_INTO(&o->arg_start, mm, arg_start);
	e |= BPF_CORE_READ_INTO(&o->arg_end, mm, arg_end);
	e |= BPF_CORE_READ_INTO(&o->env_start, mm, env_start);
	e |= BPF_CORE_READ_INTO(&o->env_end, mm, env_end);
	return e;
}

/* Bit i of *mask: fd i (0..2) of `task` is an AF_INET or AF_INET6 socket. A
 * socket file has S_IFSOCK in its inode mode and its struct socket in
 * private_data. AF_UNIX (journald's stream), netlink and the rest are not. */
int shim_stdio_inet(const void *task, unsigned int *mask)
{
	const struct task_struct *t = task;
	const struct files_struct *files = 0;
	const struct fdtable *fdt = 0;
	struct file **fd = 0;
	unsigned int max = 0;

	*mask = 0;
	if (BPF_CORE_READ_INTO(&files, t, files) || !files)
		return -1;
	if (BPF_CORE_READ_INTO(&fdt, files, fdt) || !fdt)
		return -1;
	if (BPF_CORE_READ_INTO(&max, fdt, max_fds) || BPF_CORE_READ_INTO(&fd, fdt, fd) || !fd)
		return -1;
	for (int i = 0; i < 3; i++) {
		const struct file *f = 0;
		const struct socket *so = 0;
		unsigned short mode = 0, fam = 0;

		if ((unsigned int)i >= max)
			break;
		if (bpf_probe_read_kernel(&f, sizeof(f), &fd[i]) || !f)
			continue;
		if (BPF_CORE_READ_INTO(&mode, f, f_inode, i_mode))
			continue;
		if ((mode & SENTINEL_S_IFMT) != SENTINEL_S_IFSOCK)
			continue;
		if (BPF_CORE_READ_INTO(&so, f, private_data) || !so)
			continue;
		if (BPF_CORE_READ_INTO(&fam, so, sk, __sk_common.skc_family))
			continue;
		if (fam == 2 || fam == 10)
			*mask |= 1u << i;
	}
	return 0;
}

/* DIAGNOSIS ONLY */
void shim_untold(int exit) {
    if (exit)
        bpf_printk("UNTOLD exit");
    else
        bpf_printk("UNTOLD fork");
}

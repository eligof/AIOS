/* bpf_ops: one bpf(2) operation per run, for the self-guard scenarios.
 *   bpf_ops map-id N | prog-id N | link-id N   open an fd by id
 *   bpf_ops obj-get PATH                       open a pin
 *   bpf_ops own-map                            create a map, reopen it by id
 *   bpf_ops pin-maps PATH...                   create one map, pin it at every PATH
 *   bpf_ops decoy PATH [PROG_ID]               a map shaped and named like Sentinel's
 *                                              GUARDED_BPF, holding a key, pinned at PATH,
 *                                              and bound to program PROG_ID if given
 *   bpf_ops prog TYPE                          load a 3-instruction program of TYPE:
 *       kprobe tracepoint raw_tp perf_event tracing lsm ext socket_filter
 *       sched_cls cgroup_skb cgroup_sock cgroup_device cgroup_sock_addr syscall
 *       uprobe_multi (a kprobe-type program for a uprobe_multi link)
 *   bpf_ops probe TYPE                         load libbpf's 2-instruction feature
 *                                              probe (r0 = 0; exit) as TYPE
 *   bpf_ops ctxwrite TYPE                      load a TYPE program that writes its context
 *                                              (pt_regs ip, as a uprobe on 7.x may)
 *   bpf_ops struct_ops ID MEMBER [vmlinux]     load a struct_ops program for member
 *                                              MEMBER of the struct of BTF id ID, naming
 *                                              it through a vmlinux BTF fd if asked
 *   bpf_ops helper TYPE N                      load a TYPE program calling helper N
 *                                              with arguments the verifier accepts
 *   bpf_ops kfunc TYPE ID                      load a TYPE program calling the kfunc
 *                                              of vmlinux BTF id ID on its context
 *   bpf_ops subprog TYPE                       load a TYPE program with a bpf-to-bpf call
 *   bpf_ops task TYPE PID FROM REL [SEND]      load a TYPE program that takes PID's task
 *                                              (kfunc FROM, bpf_task_from_pid), signals
 *                                              it SIGKILL with kfunc SEND
 *                                              (bpf_send_signal_task) if given, and
 *                                              releases it (kfunc REL); a syscall
 *                                              program is then run (BPF_PROG_TEST_RUN)
 *   bpf_ops after FILE OP...                   wait until FILE exists (30 s at
 *                                              most), then run OP: a process
 *                                              marked at its exec that acts later
 * Prints "ok" and exits 0, or "errno=N" and exits 1. A tracing, lsm or ext
 * load names no attach target, so the kernel fails it with EINVAL once the
 * self-guard lets it through: anything but errno=1 means "not refused". */
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long sys_bpf(int cmd, union bpf_attr *a)
{
	return syscall(SYS_bpf, cmd, a, sizeof(*a));
}

static int done(long rc)
{
	if (rc < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}

static int by_id(int cmd, const char *id)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_id = (uint32_t)strtoul(id, NULL, 10); /* map_id, prog_id and link_id share offset 0 */
	return done(sys_bpf(cmd, &a));
}

static int obj_get(const char *path)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.pathname = (uint64_t)(uintptr_t)path;
	return done(sys_bpf(BPF_OBJ_GET, &a));
}

static long new_map(void)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_type = BPF_MAP_TYPE_ARRAY;
	a.key_size = 4;
	a.value_size = 4;
	a.max_entries = 1;
	return sys_bpf(BPF_MAP_CREATE, &a);
}

static int own_map(void)
{
	union bpf_attr a;
	struct bpf_map_info info;
	long fd = new_map();

	if (fd < 0)
		return done(fd);
	memset(&info, 0, sizeof(info));
	memset(&a, 0, sizeof(a));
	a.info.bpf_fd = (uint32_t)fd;
	a.info.info_len = sizeof(info);
	a.info.info = (uint64_t)(uintptr_t)&info;
	if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &a) < 0)
		return done(-1);
	memset(&a, 0, sizeof(a));
	a.map_id = info.id;
	return done(sys_bpf(BPF_MAP_GET_FD_BY_ID, &a));
}

/* A forged pin set: one map of our own, pinned under every given name. */
static int pin_maps(int n, char **paths)
{
	long fd = new_map();

	if (fd < 0)
		return done(fd);
	for (int i = 0; i < n; i++) {
		union bpf_attr a;

		memset(&a, 0, sizeof(a));
		a.bpf_fd = (uint32_t)fd;
		a.pathname = (uint64_t)(uintptr_t)paths[i];
		if (sys_bpf(BPF_OBJ_PIN, &a) < 0) {
			fprintf(stderr, "pin %s: errno %d\n", paths[i], errno);
			return done(-1);
		}
	}
	return done(0);
}

/* A decoy: what a start that trusted a map's name and shape would take for a
 * live kernel side. */
static int decoy(const char *path, const char *prog_id)
{
	union bpf_attr a;
	uint64_t key = 1;
	uint8_t one = 1;
	long fd, prog;

	memset(&a, 0, sizeof(a));
	a.map_type = BPF_MAP_TYPE_HASH;
	a.key_size = 8;
	a.value_size = 1;
	a.max_entries = 256;
	strncpy(a.map_name, "GUARDED_BPF", sizeof(a.map_name) - 1);
	fd = sys_bpf(BPF_MAP_CREATE, &a);
	if (fd < 0)
		return done(fd);
	memset(&a, 0, sizeof(a));
	a.map_fd = (uint32_t)fd;
	a.key = (uint64_t)(uintptr_t)&key;
	a.value = (uint64_t)(uintptr_t)&one;
	if (sys_bpf(BPF_MAP_UPDATE_ELEM, &a) < 0)
		return done(-1);
	memset(&a, 0, sizeof(a));
	a.bpf_fd = (uint32_t)fd;
	a.pathname = (uint64_t)(uintptr_t)path;
	if (sys_bpf(BPF_OBJ_PIN, &a) < 0)
		return done(-1);
	if (!prog_id)
		return done(0);
	memset(&a, 0, sizeof(a));
	a.prog_id = (uint32_t)strtoul(prog_id, NULL, 10);
	prog = sys_bpf(BPF_PROG_GET_FD_BY_ID, &a);
	if (prog < 0)
		return done(prog);
	memset(&a, 0, sizeof(a));
	a.prog_bind_map.prog_fd = (uint32_t)prog;
	a.prog_bind_map.map_fd = (uint32_t)fd;
	return done(sys_bpf(BPF_PROG_BIND_MAP, &a));
}

static const struct prog_kind {
	const char *name;
	int type;
	int attach;
	int flags;
} kinds[] = {
	{ "kprobe", BPF_PROG_TYPE_KPROBE, 0, 0 },
	{ "tracepoint", BPF_PROG_TYPE_TRACEPOINT, 0, 0 },
	{ "raw_tp", BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0 },
	{ "perf_event", BPF_PROG_TYPE_PERF_EVENT, 0, 0 },
	{ "tracing", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, 0 },
	{ "lsm", BPF_PROG_TYPE_LSM, BPF_LSM_MAC, 0 },
	{ "ext", BPF_PROG_TYPE_EXT, 0, 0 },
	{ "socket_filter", BPF_PROG_TYPE_SOCKET_FILTER, 0, 0 },
	/* What systemd loads per unit, and what any root may load. */
	{ "sched_cls", BPF_PROG_TYPE_SCHED_CLS, 0, 0 },
	{ "cgroup_skb", BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS, 0 },
	{ "cgroup_sock", BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE, 0 },
	{ "cgroup_device", BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE, 0 },
	{ "cgroup_sock_addr", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, 0 },
	{ "syscall", BPF_PROG_TYPE_SYSCALL, 0, BPF_F_SLEEPABLE },
	{ "uprobe_multi", BPF_PROG_TYPE_KPROBE, BPF_TRACE_UPROBE_MULTI, 0 },
};

static struct bpf_insn ins(uint8_t code, uint8_t dst, uint8_t src, int16_t off, int32_t imm)
{
	struct bpf_insn i;

	memset(&i, 0, sizeof(i));
	i.code = code;
	i.dst_reg = dst;
	i.src_reg = src;
	i.off = off;
	i.imm = imm;
	return i;
}

#define MOV_IMM(dst, imm) ins(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)
#define MOV_REG(dst, src) ins(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)
#define ADD_IMM(dst, imm) ins(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)
#define CALL(src, imm) ins(BPF_JMP | BPF_CALL, 0, src, 0, imm)
#define EXIT() ins(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

/* Load n instructions as a program of the named type: its fd, -1 with
 * errno set when the kernel refuses it, or -2 for an unknown type. */
static long load_fd(const char *type, const struct bpf_insn *insn, int n)
{
	for (unsigned i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		union bpf_attr a;

		if (strcmp(type, kinds[i].name))
			continue;
		memset(&a, 0, sizeof(a));
		a.prog_type = kinds[i].type;
		a.expected_attach_type = kinds[i].attach;
		a.prog_flags = kinds[i].flags;
		a.insn_cnt = n;
		a.insns = (uint64_t)(uintptr_t)insn;
		a.license = (uint64_t)(uintptr_t)"GPL";
		return sys_bpf(BPF_PROG_LOAD, &a);
	}
	fprintf(stderr, "unknown program type %s\n", type);
	return -2;
}

/* Load n instructions as a program of the named type, and report it. */
static int load(const char *type, const struct bpf_insn *insn, int n)
{
	long fd = load_fd(type, insn, n);

	return fd == -2 ? 2 : done(fd);
}

/* A program of the named type: three instructions, so not the shape of
 * a feature probe (S5 §4 gauntlet, P3), which the guard reports apart. */
static int prog(const char *type)
{
	struct bpf_insn insn[] = { MOV_IMM(BPF_REG_0, 0), MOV_IMM(BPF_REG_0, 0), EXIT() };

	return load(type, insn, 3);
}

/* libbpf's feature probe: r0 = 0; exit. */
static int probe(const char *type)
{
	struct bpf_insn insn[] = { MOV_IMM(BPF_REG_0, 0), EXIT() };

	return load(type, insn, 2);
}

/* A call of helper n, with arguments of the types it takes: the program
 * would load if nothing refused the helper. */
static int helper(const char *type, const char *n)
{
	struct bpf_insn insn[16];
	int id = atoi(n), k = 0;

	switch (id) {
	case 36: /* probe_write_user(dst, src, len): 8 stack bytes to NULL */
		insn[k++] = ins(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_10, 0, -8, 0);
		insn[k++] = MOV_IMM(BPF_REG_1, 0);
		insn[k++] = MOV_REG(BPF_REG_2, BPF_REG_10);
		insn[k++] = ADD_IMM(BPF_REG_2, -8);
		insn[k++] = MOV_IMM(BPF_REG_3, 8);
		break;
	case 58: /* override_return(ctx, rc): r1 holds the context on entry */
		insn[k++] = MOV_IMM(BPF_REG_2, 0);
		break;
	case 109: /* send_signal(sig) */
	case 117: /* send_signal_thread(sig) */
		insn[k++] = MOV_IMM(BPF_REG_1, 9);
		break;
	default: /* no arguments, e.g. 5 ktime_get_ns */
		break;
	}
	insn[k++] = CALL(0, id);
	insn[k++] = MOV_IMM(BPF_REG_0, 0);
	insn[k++] = EXIT();
	return load(type, insn, k);
}

/* A call of the kfunc with vmlinux BTF id `id`, on the program's context
 * (r1 on entry), e.g. bpf_cast_to_kern_ctx. */
static int kfunc(const char *type, const char *id)
{
	struct bpf_insn insn[] = {
		CALL(BPF_PSEUDO_KFUNC_CALL, (int32_t)strtol(id, NULL, 10)),
		MOV_IMM(BPF_REG_0, 0),
		EXIT(),
	};

	return load(type, insn, 3);
}

/* bpf_task_from_pid(pid), then -- if send is given -- bpf_send_signal_task
 * (task, SIGKILL, PIDTYPE_PID, 0), then bpf_task_release(task): what a
 * program needs to signal any task without passing task_kill. A syscall
 * program is run once loaded. */
static int task(const char *type, const char *pid, const char *from, const char *rel,
		const char *send)
{
	struct bpf_insn insn[16];
	union bpf_attr a;
	long fd;
	int k = 0, skip;

	insn[k++] = MOV_IMM(BPF_REG_1, atoi(pid));
	insn[k++] = CALL(BPF_PSEUDO_KFUNC_CALL, atoi(from));
	skip = k++; /* if r0 == 0 goto out */
	insn[k++] = MOV_REG(BPF_REG_6, BPF_REG_0);
	if (send) {
		insn[k++] = MOV_REG(BPF_REG_1, BPF_REG_6);
		insn[k++] = MOV_IMM(BPF_REG_2, 9);
		insn[k++] = MOV_IMM(BPF_REG_3, 0);
		insn[k++] = MOV_IMM(BPF_REG_4, 0);
		insn[k++] = CALL(BPF_PSEUDO_KFUNC_CALL, atoi(send));
	}
	insn[k++] = MOV_REG(BPF_REG_1, BPF_REG_6);
	insn[k++] = CALL(BPF_PSEUDO_KFUNC_CALL, atoi(rel));
	insn[skip] = ins(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, k - skip - 1, 0);
	insn[k++] = MOV_IMM(BPF_REG_0, 0);
	insn[k++] = EXIT();
	fd = load_fd(type, insn, k);
	if (fd == -2)
		return 2;
	if (fd < 0 || strcmp(type, "syscall"))
		return done(fd);
	memset(&a, 0, sizeof(a));
	a.test.prog_fd = (uint32_t)fd;
	return done(sys_bpf(BPF_PROG_TEST_RUN, &a));
}

/* A program that zeroes pt_regs->ip (x86-64: the 17th word) of its context:
 * attached as a uprobe in a process, it would crash it (S5 §1.3). */
static int ctxwrite(const char *type)
{
	struct bpf_insn insn[] = {
		ins(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_1, 0, 16 * 8, 0),
		MOV_IMM(BPF_REG_0, 0),
		EXIT(),
	};

	return load(type, insn, 3);
}

/* A struct_ops program returning 0 for member `member` (its index) of the
 * struct of vmlinux BTF id `id`; with `vmlinux`, the struct is named through
 * a vmlinux BTF fd (attach_btf_obj_fd) instead of by its id alone. */
static int struct_ops(const char *id, const char *member, int vmlinux)
{
	struct bpf_insn insn[] = { MOV_IMM(BPF_REG_0, 0), EXIT() };
	union bpf_attr a;
	long btf = 0;

	if (vmlinux) {
		memset(&a, 0, sizeof(a));
		a.btf_id = 1; /* vmlinux's BTF */
		btf = sys_bpf(BPF_BTF_GET_FD_BY_ID, &a);
		if (btf < 0)
			return done(btf);
	}
	memset(&a, 0, sizeof(a));
	a.prog_type = BPF_PROG_TYPE_STRUCT_OPS;
	a.expected_attach_type = atoi(member);
	a.attach_btf_id = (uint32_t)atoi(id);
	a.attach_btf_obj_fd = (uint32_t)btf;
	a.insn_cnt = 2;
	a.insns = (uint64_t)(uintptr_t)insn;
	a.license = (uint64_t)(uintptr_t)"GPL";
	return done(sys_bpf(BPF_PROG_LOAD, &a));
}

/* A bpf-to-bpf call (BPF_PSEUDO_CALL) of a subprogram returning 0. */
static int subprog(const char *type)
{
	struct bpf_insn insn[] = {
		CALL(BPF_PSEUDO_CALL, 2),
		MOV_IMM(BPF_REG_0, 0),
		EXIT(),
		MOV_IMM(BPF_REG_0, 0),
		EXIT(),
	};

	return load(type, insn, 5);
}

int main(int argc, char **argv)
{
	if (argc >= 4 && !strcmp(argv[1], "after")) {
		for (int i = 0; i < 600 && access(argv[2], F_OK) != 0; i++)
			usleep(50000);
		return main(argc - 2, argv + 2);
	}
	if (argc == 2 && !strcmp(argv[1], "own-map"))
		return own_map();
	if (argc == 4 && !strcmp(argv[1], "decoy"))
		return decoy(argv[2], argv[3]);
	if (argc >= 3 && !strcmp(argv[1], "pin-maps"))
		return pin_maps(argc - 2, argv + 2);
	if (argc == 4 && !strcmp(argv[1], "helper"))
		return helper(argv[2], argv[3]);
	if (argc == 4 && !strcmp(argv[1], "kfunc"))
		return kfunc(argv[2], argv[3]);
	if ((argc == 4 || argc == 5) && !strcmp(argv[1], "struct_ops"))
		return struct_ops(argv[2], argv[3], argc == 5 && !strcmp(argv[4], "vmlinux"));
	if ((argc == 6 || argc == 7) && !strcmp(argv[1], "task"))
		return task(argv[2], argv[3], argv[4], argv[5], argc == 7 ? argv[6] : NULL);
	if (argc != 3) {
		fprintf(stderr, "usage: see the header comment of bpf_ops.c\n");
		return 2;
	}
	if (!strcmp(argv[1], "map-id"))
		return by_id(BPF_MAP_GET_FD_BY_ID, argv[2]);
	if (!strcmp(argv[1], "prog-id"))
		return by_id(BPF_PROG_GET_FD_BY_ID, argv[2]);
	if (!strcmp(argv[1], "link-id"))
		return by_id(BPF_LINK_GET_FD_BY_ID, argv[2]);
	if (!strcmp(argv[1], "obj-get"))
		return obj_get(argv[2]);
	if (!strcmp(argv[1], "decoy"))
		return decoy(argv[2], NULL);
	if (!strcmp(argv[1], "prog"))
		return prog(argv[2]);
	if (!strcmp(argv[1], "probe"))
		return probe(argv[2]);
	if (!strcmp(argv[1], "subprog"))
		return subprog(argv[2]);
	if (!strcmp(argv[1], "ctxwrite"))
		return ctxwrite(argv[2]);
	fprintf(stderr, "unknown operation %s\n", argv[1]);
	return 2;
}

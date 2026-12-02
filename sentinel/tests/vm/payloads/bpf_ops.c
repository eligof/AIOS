/* bpf_ops: one bpf(2) operation per run, for the self-guard scenarios.
 *   bpf_ops map-id N | prog-id N | link-id N   open an fd by id
 *   bpf_ops obj-get PATH                       open a pin
 *   bpf_ops own-map                            create a map, reopen it by id
 *   bpf_ops pin-maps PATH...                   create one map, pin it at every PATH
 *   bpf_ops decoy PATH [PROG_ID]               a map shaped and named like Sentinel's
 *                                              GUARDED_BPF, holding a key, pinned at PATH,
 *                                              and bound to program PROG_ID if given
 *   bpf_ops prog TYPE                          load a 2-instruction program of TYPE:
 *       kprobe tracepoint raw_tp perf_event tracing lsm ext socket_filter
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

static int prog(const char *type)
{
	static const struct { const char *name; int type; int attach; } k[] = {
		{ "kprobe", BPF_PROG_TYPE_KPROBE, 0 },
		{ "tracepoint", BPF_PROG_TYPE_TRACEPOINT, 0 },
		{ "raw_tp", BPF_PROG_TYPE_RAW_TRACEPOINT, 0 },
		{ "perf_event", BPF_PROG_TYPE_PERF_EVENT, 0 },
		{ "tracing", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY },
		{ "lsm", BPF_PROG_TYPE_LSM, BPF_LSM_MAC },
		{ "ext", BPF_PROG_TYPE_EXT, 0 },
		{ "socket_filter", BPF_PROG_TYPE_SOCKET_FILTER, 0 },
	};

	for (unsigned i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
		struct bpf_insn insn[2];
		union bpf_attr a;

		if (strcmp(type, k[i].name))
			continue;
		memset(insn, 0, sizeof(insn));
		insn[0].code = BPF_ALU64 | BPF_MOV | BPF_K; /* r0 = 0 */
		insn[1].code = BPF_JMP | BPF_EXIT;
		memset(&a, 0, sizeof(a));
		a.prog_type = k[i].type;
		a.expected_attach_type = k[i].attach;
		a.insn_cnt = 2;
		a.insns = (uint64_t)(uintptr_t)insn;
		a.license = (uint64_t)(uintptr_t)"GPL";
		return done(sys_bpf(BPF_PROG_LOAD, &a));
	}
	fprintf(stderr, "unknown program type %s\n", type);
	return 2;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "own-map"))
		return own_map();
	if (argc == 4 && !strcmp(argv[1], "decoy"))
		return decoy(argv[2], argv[3]);
	if (argc >= 3 && !strcmp(argv[1], "pin-maps"))
		return pin_maps(argc - 2, argv + 2);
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
	fprintf(stderr, "unknown operation %s\n", argv[1]);
	return 2;
}

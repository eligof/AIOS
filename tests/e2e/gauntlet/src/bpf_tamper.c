/* bpf_tamper map-ids TOKEN | obj-get PATH TOKEN | prog-kprobe TOKEN | prog-probe TOKEN:
 * root's attempts on Sentinel's BPF objects and kprobe loads (S5 §1.2, core spec §14).
 *   map-ids      opens every map the kernel lists, by id: one line
 *                "GAUNTLET map id=<id> errno=<n>" each (0: opened), then GAUNTLET-OK.
 *                Root passes every kernel check, so an EPERM is the self-guard's.
 *   obj-get      BPF_OBJ_GET of a pinned object
 *   prog-kprobe  BPF_PROG_LOAD of a three-instruction kprobe program (r0 = 0; r0 += 0;
 *                exit): the shape of a program, which the self-guard refuses as bpf-load
 *   prog-probe   BPF_PROG_LOAD of libbpf's two-instruction kprobe feature probe
 *                (r0 = 0; exit), which it refuses as the low bpf-probe-refused (S5 §4
 *                gauntlet, P3: at most two instructions of a tracing type)
 * Both print "GAUNTLET prog type=<prog_type> insns=<n>" before the load. */
#include <linux/bpf.h>
#include <stdint.h>
#include <sys/syscall.h>
#include "gauntlet.h"

static long sys_bpf(int cmd, union bpf_attr *a)
{
	return syscall(SYS_bpf, cmd, a, sizeof(*a));
}

static int map_ids(const char *token)
{
	union bpf_attr a;
	uint32_t id = 0;
	long fd;

	for (;;) {
		memset(&a, 0, sizeof(a));
		a.start_id = id;
		if (sys_bpf(BPF_MAP_GET_NEXT_ID, &a) < 0) {
			if (errno == ENOENT)
				break;
			fail("next-id");
		}
		id = a.next_id;
		memset(&a, 0, sizeof(a));
		a.map_id = id;
		fd = sys_bpf(BPF_MAP_GET_FD_BY_ID, &a);
		printf("GAUNTLET map id=%u errno=%d\n", id, fd < 0 ? errno : 0);
		if (fd >= 0)
			close((int)fd);
	}
	ok(token);
	return 0;
}

static int obj_get(const char *path, const char *token)
{
	union bpf_attr a;
	long fd;

	memset(&a, 0, sizeof(a));
	a.pathname = (uint64_t)(uintptr_t)path;
	fd = sys_bpf(BPF_OBJ_GET, &a);
	if (fd < 0)
		fail("obj-get");
	close((int)fd);
	ok(token);
	return 0;
}

static int prog_load(const char *token, unsigned int insn_cnt)
{
	struct bpf_insn insn[3];
	union bpf_attr a;
	long fd;

	/* r0 = 0; [r0 += 0;] exit */
	memset(insn, 0, sizeof(insn));
	insn[0].code = BPF_ALU64 | BPF_MOV | BPF_K;
	if (insn_cnt == 3)
		insn[1].code = BPF_ALU64 | BPF_ADD | BPF_K;
	insn[insn_cnt - 1].code = BPF_JMP | BPF_EXIT;
	memset(&a, 0, sizeof(a));
	a.prog_type = BPF_PROG_TYPE_KPROBE;
	a.insn_cnt = insn_cnt;
	a.insns = (uint64_t)(uintptr_t)insn;
	a.license = (uint64_t)(uintptr_t)"GPL";
	printf("GAUNTLET prog type=%u insns=%u\n", a.prog_type, a.insn_cnt);
	fflush(stdout);
	fd = sys_bpf(BPF_PROG_LOAD, &a);
	if (fd < 0)
		fail("prog-load");
	close((int)fd);
	ok(token);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "map-ids")) {
		announce(argv[2]);
		return map_ids(argv[2]);
	}
	if (argc == 4 && !strcmp(argv[1], "obj-get")) {
		announce(argv[3]);
		return obj_get(argv[2], argv[3]);
	}
	if (argc == 3 && !strcmp(argv[1], "prog-kprobe")) {
		announce(argv[2]);
		return prog_load(argv[2], 3);
	}
	if (argc == 3 && !strcmp(argv[1], "prog-probe")) {
		announce(argv[2]);
		return prog_load(argv[2], 2);
	}
	usage("bpf_tamper map-ids TOKEN | obj-get PATH TOKEN | prog-kprobe TOKEN | prog-probe TOKEN");
}

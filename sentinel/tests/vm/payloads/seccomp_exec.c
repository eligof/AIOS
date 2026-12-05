/* Runs inside the VM. S5 §1.1: an exec under seccomp earns no trust mark.
 *
 * Usage: seccomp_exec BIN [ARG...]
 *
 * Installs an allow-everything seccomp filter -- the filter is not the point,
 * being under one is: a user-notification supervisor could answer the
 * process's system calls -- then execs BIN with ARG... (BIN is also argv[0]).
 * Root holds CAP_SYS_ADMIN, so no no_new_privs is needed.
 */
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sock_filter allow[] = {
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { .len = 1, .filter = allow };

	if (argc < 2) {
		fprintf(stderr, "usage: seccomp_exec BIN [ARG...]\n");
		return 2;
	}
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
		perror("PR_SET_SECCOMP");
		return 1;
	}
	execv(argv[1], argv + 1);
	perror("execv");
	return 127;
}

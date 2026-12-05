/* clone_into CGROUP_DIR: clone3(CLONE_INTO_CGROUP) a child straight into
 * CGROUP_DIR -- no cgroup.procs is opened or written. Prints "ok" (the child
 * was made there and exited) or "errno=N". */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct clone_args args;
	int cfd, st;
	long pid;

	if (argc != 2) {
		fprintf(stderr, "usage: clone_into CGROUP_DIR\n");
		return 2;
	}
	cfd = open(argv[1], O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (cfd < 0) {
		printf("errno=%d (open %s)\n", errno, argv[1]);
		return 1;
	}
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_INTO_CGROUP;
	args.exit_signal = SIGCHLD;
	args.cgroup = (uint64_t)cfd;
	pid = syscall(SYS_clone3, &args, sizeof(args));
	if (pid < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	if (pid == 0)
		_exit(0);
	if (waitpid((pid_t)pid, &st, 0) < 0) {
		printf("errno=%d (waitpid)\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}

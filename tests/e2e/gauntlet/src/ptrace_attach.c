/* ptrace_attach PID TOKEN: PTRACE_ATTACH to PID, wait for its stop, detach: the
 * ptrace-other row (root, an unrelated process; core spec §14) and the refusal sweep's
 * attach to the daemon. */
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	pid_t pid;

	if (argc != 3)
		usage("ptrace_attach PID TOKEN");
	announce(argv[2]);
	pid = (pid_t)atoi(argv[1]);
	if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0)
		fail("attach");
	if (waitpid(pid, NULL, __WALL) < 0)
		fail("waitpid");
	if (ptrace(PTRACE_DETACH, pid, NULL, NULL) < 0)
		fail("detach");
	ok(argv[2]);
	sleep(1);
	return 0;
}

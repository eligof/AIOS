/* crowd N CMD...: start N processes that do nothing, and go on as CMD. They
 * share the memory of this one, so that thousands of them fit in. */
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int nothing(void *unused)
{
	(void)unused;
	for (;;)
		syscall(SYS_pause);
	return 0;
}

int main(int argc, char **argv)
{
	const size_t size = 4096;
	int n = argc > 2 ? atoi(argv[1]) : 0;
	char *stacks = mmap(NULL, n * size, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (n < 1 || stacks == MAP_FAILED) {
		fprintf(stderr, "usage: crowd N CMD...\n");
		return 1;
	}
	for (int i = 1; i <= n; i++)
		if (clone(nothing, stacks + i * size, CLONE_VM | SIGCHLD, NULL) < 0) {
			perror("crowd: clone");
			return 1;
		}
	execv(argv[2], argv + 2);
	perror("crowd: exec");
	return 1;
}

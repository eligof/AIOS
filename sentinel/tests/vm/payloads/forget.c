/* forget N WORKER COUNTER CMD...: start WORKER COUNTER by way of a process that
 * ends, then N more processes that end and leave one behind each, and go on as
 * CMD. A process table that keeps the ended ones only up to a number lets go
 * of the first, and of what ties the worker to this one. Those left behind
 * share the memory of this one, as in crowd.c. */
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define SIZE 4096

static int nothing(void *unused)
{
	(void)unused;
	for (;;)
		syscall(SYS_pause);
	return 0;
}

static int leave_one(void *stack)
{
	clone(nothing, stack, CLONE_VM | SIGCHLD, NULL);
	syscall(SYS_exit_group, 0);
	return 0;
}

int main(int argc, char **argv)
{
	int n = argc > 4 ? atoi(argv[1]) : 0;
	char *stacks = mmap(NULL, 2 * SIZE * (size_t)n, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (n < 1 || stacks == MAP_FAILED) {
		fprintf(stderr, "usage: forget N WORKER COUNTER CMD...\n");
		return 1;
	}
	if (fork() == 0) {
		if (fork() == 0) {
			execl(argv[2], argv[2], argv[3], NULL);
			_exit(1);
		}
		_exit(0);
	}
	wait(NULL);
	for (int i = 0; i < n; i++) {
		char *top = stacks + 2 * SIZE * (size_t)i;

		if (clone(leave_one, top + SIZE, CLONE_VM | SIGCHLD, top + 2 * SIZE) < 0) {
			perror("forget: clone");
			return 1;
		}
		wait(NULL);
		/* No record is to be lost. */
		if (i % 100 == 99)
			usleep(20000);
	}
	sleep(1);
	execv(argv[4], argv + 4);
	perror("forget: exec");
	return 1;
}

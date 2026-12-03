/* Runs inside the VM. S5 §1.1: a traced exec earns no trust mark.
 *
 * Usage: traced_exec BIN VICTIM
 *        traced_exec --run BIN [ARG...]
 *
 * Forks a child that asks to be traced (PTRACE_TRACEME) and execs the trusted
 * binary BIN. At the stop after that exec, before BIN has run an instruction
 * of its own, injects kill(VICTIM, SIGKILL) into the child -- what a tracer
 * would do with a trusted process -- and reports the kernel's answer. Then
 * kills the child from this (untrusted) process and reports that answer too.
 *
 * With --run (S5 §1.3), the child execs BIN with ARG... (BIN is argv[0])
 * under the tracer, which detaches at the stop after the exec and lets it
 * run: whatever BIN prints is all that is printed, and its exit status is
 * traced_exec's.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __x86_64__
#error "traced_exec injects an x86-64 syscall instruction"
#endif

/* Exec argv[0] traced, detach after the exec, and pass on its exit status. */
static int run_traced(char **argv)
{
	pid_t c = fork();
	int st;

	if (c < 0) {
		perror("fork");
		return 1;
	}
	if (c == 0) {
		ptrace(PTRACE_TRACEME, 0, 0, 0);
		execv(argv[0], argv);
		_exit(127);
	}
	if (waitpid(c, &st, 0) != c || !WIFSTOPPED(st)) {
		fprintf(stderr, "TRACED the child did not stop after exec\n");
		return 1;
	}
	if (ptrace(PTRACE_DETACH, c, 0, 0)) {
		perror("PTRACE_DETACH");
		return 1;
	}
	if (waitpid(c, &st, 0) != c)
		return 1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

int main(int argc, char **argv)
{
	struct user_regs_struct r;
	long orig, patched;
	pid_t victim, c;
	int st, rc;

	if (argc >= 3 && !strcmp(argv[1], "--run"))
		return run_traced(argv + 2);
	if (argc != 3) {
		fprintf(stderr, "usage: traced_exec BIN VICTIM\n");
		return 2;
	}
	victim = (pid_t)atoi(argv[2]);
	c = fork();
	if (c < 0) {
		perror("fork");
		return 1;
	}
	if (c == 0) {
		ptrace(PTRACE_TRACEME, 0, 0, 0);
		execl(argv[1], "sentineld", "--help", (char *)0);
		_exit(127);
	}
	if (waitpid(c, &st, 0) != c || !WIFSTOPPED(st)) {
		printf("TRACED the child did not stop after exec\n");
		return 1;
	}
	printf("TRACED tracee %d stopped after exec\n", c);
	if (ptrace(PTRACE_GETREGS, c, 0, &r)) {
		perror("PTRACE_GETREGS");
		return 1;
	}
	errno = 0;
	orig = ptrace(PTRACE_PEEKTEXT, c, (void *)r.rip, 0);
	if (errno) {
		perror("PTRACE_PEEKTEXT");
		return 1;
	}
	patched = (orig & ~0xffffL) | 0x050fL; /* syscall */
	if (ptrace(PTRACE_POKETEXT, c, (void *)r.rip, (void *)patched)) {
		perror("PTRACE_POKETEXT");
		return 1;
	}
	r.rax = 62; /* __NR_kill */
	r.rdi = (unsigned long long)victim;
	r.rsi = SIGKILL;
	if (ptrace(PTRACE_SETREGS, c, 0, &r)) {
		perror("PTRACE_SETREGS");
		return 1;
	}
	if (ptrace(PTRACE_SINGLESTEP, c, 0, 0)) {
		perror("PTRACE_SINGLESTEP");
		return 1;
	}
	if (waitpid(c, &st, 0) != c || !WIFSTOPPED(st)) {
		printf("TRACED the child did not stop after the injected syscall\n");
		return 1;
	}
	if (ptrace(PTRACE_GETREGS, c, 0, &r)) {
		perror("PTRACE_GETREGS");
		return 1;
	}
	printf("TRACED injected kill(%d, SIGKILL) = %lld\n", victim, (long long)r.rax);
	rc = kill(c, SIGKILL);
	printf("TRACED kill(tracee, SIGKILL) = %d\n", rc);
	fflush(stdout);
	waitpid(c, &st, 0);
	return 0;
}

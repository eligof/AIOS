/* Runs inside the VM. S5 §1.1: a traced exec earns no trust mark.
 *
 * Usage: traced_exec BIN VICTIM
 *
 * Forks a child that asks to be traced (PTRACE_TRACEME) and execs the trusted
 * binary BIN. At the stop after that exec, before BIN has run an instruction
 * of its own, injects kill(VICTIM, SIGKILL) into the child -- what a tracer
 * would do with a trusted process -- and reports the kernel's answer. Then
 * kills the child from this (untrusted) process and reports that answer too.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __x86_64__
#error "traced_exec injects an x86-64 syscall instruction"
#endif

int main(int argc, char **argv)
{
	struct user_regs_struct r;
	long orig, patched;
	pid_t victim, c;
	int st, rc;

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

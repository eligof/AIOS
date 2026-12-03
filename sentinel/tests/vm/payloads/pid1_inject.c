/* pid1_inject GOFILE OUTFILE: make PID 1 write "<pid>\n" into a
 * cgroup.procs, as systemd's cg_attach does for AttachProcessesToUnit or a
 * scope's PIDs= -- PID 1 as the deputy that moves the daemon (S5 §1.5).
 * Seizes PID 1 at once, before the guard is up (a ptrace attach is judged
 * only when it is made), forwards PID 1's signals while it waits, and when
 * GOFILE appears (line 1: the cgroup.procs path, line 2: the pid) injects
 * openat/write/close into PID 1, restores it and detaches. OUTFILE gets a
 * line per step: "pid1 write("<pid>") = <ret>[ (EPERM)]". x86-64 only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static const pid_t T = 1;
static int pending_sig;
static FILE *out;

static int poke_buf(unsigned long addr, const char *s, size_t n)
{
	for (size_t i = 0; i < n; i += 8) {
		unsigned long w = 0;
		memcpy(&w, s + i, (n - i) < 8 ? (n - i) : 8);
		if (ptrace(PTRACE_POKEDATA, T, addr + i, w))
			return -1;
	}
	return 0;
}

/* Wait for the next stop; a signal-delivery stop's signal is remembered
 * (re-delivered at detach) and reported as 0 so the caller retries. */
static int next_stop(int *sig)
{
	int st;
	for (;;) {
		pid_t r = waitpid(T, &st, __WALL);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		break;
	}
	if (!WIFSTOPPED(st))
		return -1;
	*sig = WSTOPSIG(st);
	if ((st >> 16) == PTRACE_EVENT_STOP)
		*sig = -1; /* an interrupt / group stop */
	return 0;
}

static long inject(const struct user_regs_struct *base, unsigned long sc_ip, long nr, long a1,
		   long a2, long a3)
{
	struct user_regs_struct r = *base;
	r.rip = sc_ip;
	r.rax = nr;
	r.orig_rax = -1;
	r.rdi = a1;
	r.rsi = a2;
	r.rdx = a3;
	r.r10 = r.r8 = r.r9 = 0;
	for (int tries = 0; tries < 16; tries++) {
		int sig;
		if (ptrace(PTRACE_SETREGS, T, 0, &r))
			return -100000 - errno;
		if (ptrace(PTRACE_SINGLESTEP, T, 0, 0))
			return -200000 - errno;
		if (next_stop(&sig))
			return -300000;
		if (sig == SIGTRAP) {
			struct user_regs_struct after;
			if (ptrace(PTRACE_GETREGS, T, 0, &after))
				return -400000;
			if (after.rip == sc_ip + 2)
				return (long)after.rax;
			return -500000; /* stepped somewhere else */
		}
		if (sig > 0)
			pending_sig = sig; /* e.g. SIGCHLD: give it back at detach */
		/* not executed yet: set the registers again and retry */
	}
	return -600000;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <gofile> <outfile>\n", argv[0]);
		return 2;
	}
	out = fopen(argv[2], "w");
	if (!out)
		return 2;
	setvbuf(out, NULL, _IONBF, 0);
	if (ptrace(PTRACE_SEIZE, T, 0, 0)) {
		fprintf(out, "seize failed: %s\n", strerror(errno));
		return 1;
	}
	fprintf(out, "seized pid 1\n");

	/* Forward PID 1's signals until the go file appears. */
	char path[512] = {0}, pidstr[32] = {0};
	for (;;) {
		int st;
		pid_t r = waitpid(T, &st, __WALL | WNOHANG);
		if (r == T && WIFSTOPPED(st)) {
			int sig = WSTOPSIG(st);
			if ((st >> 16) == PTRACE_EVENT_STOP)
				sig = 0;
			ptrace(PTRACE_CONT, T, 0, sig);
			continue;
		}
		FILE *g = fopen(argv[1], "r");
		if (g) {
			int ok = fgets(path, sizeof(path), g) && fgets(pidstr, sizeof(pidstr), g);
			fclose(g);
			if (ok)
				break;
		}
		usleep(20000);
	}
	path[strcspn(path, "\n")] = 0;
	pidstr[strcspn(pidstr, "\n")] = 0;
	strcat(pidstr, "\n");

	if (ptrace(PTRACE_INTERRUPT, T, 0, 0)) {
		fprintf(out, "interrupt failed: %s\n", strerror(errno));
		return 1;
	}
	int sig;
	for (;;) {
		if (next_stop(&sig)) {
			fprintf(out, "wait failed\n");
			return 1;
		}
		if (sig == -1)
			break;
		/* a signal-delivery stop first: remember it, keep it stopped by
		 * continuing it with the signal and waiting for the interrupt */
		ptrace(PTRACE_CONT, T, 0, sig);
	}
	struct user_regs_struct saved;
	if (ptrace(PTRACE_GETREGS, T, 0, &saved)) {
		fprintf(out, "getregs failed\n");
		return 1;
	}
	unsigned long sc_ip = 0, orig_word = 0;
	int patched = 0;
	errno = 0;
	unsigned long w = ptrace(PTRACE_PEEKTEXT, T, saved.rip - 2, 0);
	if (!errno && (long)saved.orig_rax >= 0 && (w & 0xffff) == 0x050f) {
		sc_ip = saved.rip - 2;
	} else {
		errno = 0;
		orig_word = ptrace(PTRACE_PEEKTEXT, T, saved.rip, 0);
		unsigned long nw = (orig_word & ~0xffffUL) | 0x050f;
		if (errno || ptrace(PTRACE_POKETEXT, T, saved.rip, nw)) {
			fprintf(out, "no syscall instruction\n");
			return 1;
		}
		sc_ip = saved.rip;
		patched = 1;
	}
	unsigned long buf = (saved.rsp - 4096) & ~15UL;
	size_t pl = strlen(path) + 1, nl = strlen(pidstr);
	if (poke_buf(buf, path, pl) || poke_buf(buf + 1024, pidstr, nl + 1)) {
		fprintf(out, "poke failed: %s\n", strerror(errno));
		return 1;
	}
	long fd = inject(&saved, sc_ip, SYS_openat, AT_FDCWD, (long)buf, O_WRONLY | O_CLOEXEC);
	fprintf(out, "pid1 openat(%s) = %ld\n", path, fd);
	if (fd >= 0) {
		long wr = inject(&saved, sc_ip, SYS_write, fd, (long)(buf + 1024), (long)nl);
		fprintf(out, "pid1 write(\"%.*s\") = %ld%s\n", (int)(nl - 1), pidstr, wr,
			wr == -EPERM ? " (EPERM)" : "");
		long cl = inject(&saved, sc_ip, SYS_close, fd, 0, 0);
		fprintf(out, "pid1 close = %ld\n", cl);
	}
	if (patched)
		ptrace(PTRACE_POKETEXT, T, saved.rip, orig_word);
	ptrace(PTRACE_SETREGS, T, 0, &saved);
	ptrace(PTRACE_DETACH, T, 0, pending_sig);
	fprintf(out, "detached (re-delivered signal %d)\n", pending_sig);
	return 0;
}

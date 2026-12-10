/* pid1_call: one system call, made by this process or by PID 1, for the
 * lockdown and shutdown scenarios (S5 §2.1, §2.2). x86-64 only.
 *   pid1_call self OP...        make the call in this process
 *   pid1_call pid1 OP...        seize PID 1 now and make it make the call
 *   pid1_call wait WHO GO OUT   WHO is self or pid1. pid1: seize PID 1 at
 *                               once -- an attach is judged only when it is
 *                               made, so this works under a self-guard that
 *                               comes up later -- and forward its signals;
 *                               self: just wait. Once the file GO holds a
 *                               line, make the call it names (the OP words).
 *                               OUT gets "seized pid 1" (pid1), then the
 *                               result.
 * OP: exec PATH          execve(PATH, {PATH, NULL}, {NULL})
 *     connect ADDR PORT  a UDP socket, connect(ADDR:PORT), close: the LSM
 *                        hook runs before routing, and UDP never blocks
 *     kill PID SIG       kill(PID, SIG)
 *     forkumount PATH    fork, and in the child -- which execs nothing, as
 *                        systemd-shutdown's (sd-umount) -- umount2(PATH,
 *                        MNT_DETACH), then exit; the result is the child's
 * The result is one line: "errno=N" when the call failed, "ret=N" when it
 * returned N >= 0. Exit 0 when the call was made, 1 when it could not be,
 * 2 on a usage error. Exec only a +x file in no executable format: the LSM
 * check (bprm_check_security) runs before the binfmt search, so an allowed
 * exec fails with ENOEXEC (8) and a refused one with EPERM (1), and the
 * caller -- PID 1 included -- lives on either way. The injection is
 * pid1_inject.c's: reuse the syscall instruction PID 1 stopped after, or
 * patch one in at its rip, and put everything back before detaching. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/* The tracee being driven: PID 1, or for a moment the child it forked. */
static pid_t T = 1;
static int pending_sig;

struct op {
	char kind; /* 'e' exec, 'c' connect, 'k' kill, 'u' forkumount */
	char path[256];
	struct sockaddr_in sa;
	long pid, sig;
};

static int parse_op(int argc, char **argv, struct op *o)
{
	memset(o, 0, sizeof(*o));
	if (argc == 2 && !strcmp(argv[0], "exec") && strlen(argv[1]) < sizeof(o->path)) {
		o->kind = 'e';
		strcpy(o->path, argv[1]);
		return 0;
	}
	if (argc == 3 && !strcmp(argv[0], "connect")) {
		o->kind = 'c';
		o->sa.sin_family = AF_INET;
		o->sa.sin_port = htons((unsigned short)atoi(argv[2]));
		return inet_pton(AF_INET, argv[1], &o->sa.sin_addr) == 1 ? 0 : -1;
	}
	if (argc == 3 && !strcmp(argv[0], "kill")) {
		o->kind = 'k';
		o->pid = atol(argv[1]);
		o->sig = atol(argv[2]);
		return 0;
	}
	if (argc == 2 && !strcmp(argv[0], "forkumount") && strlen(argv[1]) < sizeof(o->path)) {
		o->kind = 'u';
		strcpy(o->path, argv[1]);
		return 0;
	}
	return -1;
}

/* An OP line from the GO file, split on blanks. */
static int parse_line(char *line, struct op *o)
{
	char *w[4];
	int n = 0;

	for (char *t = strtok(line, " \t\n"); t && n < 4; t = strtok(NULL, " \t\n"))
		w[n++] = t;
	return parse_op(n, w, o);
}

static void put(FILE *f, long r)
{
	if (r < 0)
		fprintf(f, "errno=%ld\n", -r);
	else
		fprintf(f, "ret=%ld\n", r);
	fflush(f);
}

/* The call in this process, as the raw system calls: -errno on failure. */
static long self_call(const struct op *o)
{
	long r;
	int s;

	switch (o->kind) {
	case 'e': {
		char *av[] = { (char *)o->path, NULL };
		char *ev[] = { NULL };

		r = syscall(SYS_execve, o->path, av, ev);
		return r < 0 ? -errno : r;
	}
	case 'c':
		s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s < 0)
			return -errno;
		r = connect(s, (const struct sockaddr *)&o->sa, sizeof(o->sa)) < 0 ? -errno : 0;
		close(s);
		return r;
	case 'k':
		return kill((pid_t)o->pid, (int)o->sig) < 0 ? -errno : 0;
	case 'u': {
		pid_t c = fork();
		int st;

		if (c < 0)
			return -errno;
		if (c == 0)
			_exit(umount2(o->path, MNT_DETACH) ? errno : 0);
		if (waitpid(c, &st, 0) != c || !WIFEXITED(st))
			return -EINVAL;
		return -WEXITSTATUS(st);
	}
	}
	return -EINVAL;
}

static int poke_buf(unsigned long addr, const void *src, size_t n)
{
	const char *s = src;

	for (size_t i = 0; i < n; i += 8) {
		unsigned long w = 0;

		memcpy(&w, s + i, (n - i) < 8 ? (n - i) : 8);
		if (ptrace(PTRACE_POKEDATA, T, addr + i, w))
			return -1;
	}
	return 0;
}

/* The next stop of PID 1; a signal-delivery stop's signal is in *sig, an
 * interrupt or group stop is -1. */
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
		*sig = -1;
	return 0;
}

/* One system call in PID 1, from the stopped registers `base`, through the
 * syscall instruction at sc_ip. Returns its rax, or <= -100000 when PID 1
 * could not be driven. */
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
			pending_sig = sig; /* e.g. SIGCHLD: given back at detach */
	}
	return -600000;
}

/* PID 1 forks -- clone(SIGCHLD | CLONE_PTRACE): the child starts traced by
 * us and stopped, with no fork event stop in PID 1 -- and the child, a copy
 * that has exec'd nothing, makes umount2(path, MNT_DETACH) through the same
 * syscall instruction, then exit_group(0) (or SIGKILL when it cannot be
 * driven). PID 1's SIGCHLD stays queued for it. Returns the child's umount2
 * result, or <= -100000. */
static long fork_umount(const struct user_regs_struct *saved, unsigned long sc_ip,
			unsigned long path)
{
	struct user_regs_struct cr;
	int keep = pending_sig, sig, st, got;
	long child, r = -300000;

	child = inject(saved, sc_ip, SYS_clone, SIGCHLD | CLONE_PTRACE, 0, 0);
	if (child <= 0)
		return child == 0 ? -900000 : child;
	T = (pid_t)child;
	got = next_stop(&sig) == 0 && !ptrace(PTRACE_GETREGS, T, 0, &cr);
	if (got)
		r = inject(&cr, sc_ip, SYS_umount2, (long)path, MNT_DETACH, 0);
	if (got) {
		cr.rip = sc_ip;
		cr.rax = SYS_exit_group;
		cr.orig_rax = -1;
		cr.rdi = 0;
	}
	if (!got || ptrace(PTRACE_SETREGS, T, 0, &cr) || ptrace(PTRACE_CONT, T, 0, 0))
		kill(T, SIGKILL);
	for (;;) {
		pid_t w = waitpid(T, &st, __WALL);

		if (w < 0 && errno == EINTR)
			continue;
		if (w != T || WIFEXITED(st) || WIFSIGNALED(st))
			break;
		ptrace(PTRACE_CONT, T, 0, 0);
	}
	T = 1;
	pending_sig = keep;
	return r;
}

static int seize(FILE *err)
{
	if (ptrace(PTRACE_SEIZE, T, 0, 0)) {
		fprintf(err, "seize failed: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

/* Stop the seized PID 1, make it make the call, put it back, detach. */
static long pid1_call(const struct op *o)
{
	struct user_regs_struct saved;
	unsigned long sc_ip, orig_word = 0, buf, w;
	int sig, patched = 0;
	long r = -700000;

	if (ptrace(PTRACE_INTERRUPT, T, 0, 0))
		return -800000;
	for (;;) {
		if (next_stop(&sig))
			return -300000;
		if (sig == -1)
			break;
		ptrace(PTRACE_CONT, T, 0, sig);
	}
	if (ptrace(PTRACE_GETREGS, T, 0, &saved))
		return -400000;
	errno = 0;
	w = ptrace(PTRACE_PEEKTEXT, T, saved.rip - 2, 0);
	if (!errno && (long)saved.orig_rax >= 0 && (w & 0xffff) == 0x050f) {
		sc_ip = saved.rip - 2;
	} else {
		errno = 0;
		orig_word = ptrace(PTRACE_PEEKTEXT, T, saved.rip, 0);
		if (errno ||
		    ptrace(PTRACE_POKETEXT, T, saved.rip, (orig_word & ~0xffffUL) | 0x050f))
			goto out;
		sc_ip = saved.rip;
		patched = 1;
	}
	buf = (saved.rsp - 4096) & ~15UL;
	switch (o->kind) {
	case 'e': {
		unsigned long argv_at = buf + 512, words[2] = { buf, 0 };

		if (poke_buf(buf, o->path, strlen(o->path) + 1) ||
		    poke_buf(argv_at, words, sizeof(words)))
			break;
		/* envp: the NULL that ends argv. */
		r = inject(&saved, sc_ip, SYS_execve, (long)buf, (long)argv_at, (long)(argv_at + 8));
		break;
	}
	case 'c': {
		long s;

		if (poke_buf(buf, &o->sa, sizeof(o->sa)))
			break;
		s = inject(&saved, sc_ip, SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s < 0) {
			r = s;
			break;
		}
		r = inject(&saved, sc_ip, SYS_connect, s, (long)buf, (long)sizeof(o->sa));
		inject(&saved, sc_ip, SYS_close, s, 0, 0);
		break;
	}
	case 'k':
		r = inject(&saved, sc_ip, SYS_kill, o->pid, o->sig, 0);
		break;
	case 'u':
		if (poke_buf(buf, o->path, strlen(o->path) + 1))
			break;
		r = fork_umount(&saved, sc_ip, buf);
		break;
	}
	if (patched)
		ptrace(PTRACE_POKETEXT, T, saved.rip, orig_word);
out:
	ptrace(PTRACE_SETREGS, T, 0, &saved);
	ptrace(PTRACE_DETACH, T, 0, pending_sig);
	return r;
}

int main(int argc, char **argv)
{
	struct op o;
	long r;

	if (argc >= 3 && !strcmp(argv[1], "self")) {
		if (parse_op(argc - 2, argv + 2, &o))
			goto usage;
		put(stdout, self_call(&o));
		return 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "pid1")) {
		if (parse_op(argc - 2, argv + 2, &o))
			goto usage;
		if (seize(stderr))
			return 1;
		r = pid1_call(&o);
		if (r <= -100000) {
			fprintf(stderr, "could not drive PID 1 (%ld)\n", r);
			return 1;
		}
		put(stdout, r);
		return 0;
	}
	if (argc == 5 && !strcmp(argv[1], "wait") &&
	    (!strcmp(argv[2], "self") || !strcmp(argv[2], "pid1"))) {
		int pid1 = !strcmp(argv[2], "pid1");
		char line[512];
		FILE *out = fopen(argv[4], "w");

		if (!out)
			return 2;
		setvbuf(out, NULL, _IONBF, 0);
		if (pid1) {
			if (seize(out))
				return 1;
			fprintf(out, "seized pid 1\n");
		}
		for (;;) {
			FILE *g;

			if (pid1) {
				int st;

				if (waitpid(T, &st, __WALL | WNOHANG) == T && WIFSTOPPED(st)) {
					int sig = WSTOPSIG(st);

					if ((st >> 16) == PTRACE_EVENT_STOP)
						sig = 0;
					ptrace(PTRACE_CONT, T, 0, sig);
					continue;
				}
			}
			g = fopen(argv[3], "r");
			if (g) {
				int ok = fgets(line, sizeof(line), g) != NULL;

				fclose(g);
				if (ok)
					break;
			}
			usleep(20000);
		}
		if (parse_line(line, &o)) {
			fprintf(out, "bad op: %s", line);
			return 2;
		}
		r = pid1 ? pid1_call(&o) : self_call(&o);
		if (r <= -100000) {
			fprintf(out, "could not drive PID 1 (%ld)\n", r);
			return 1;
		}
		put(out, r);
		return 0;
	}
usage:
	fprintf(stderr, "usage: pid1_call self|pid1 OP... | pid1_call wait self|pid1 GO OUT\n");
	return 2;
}

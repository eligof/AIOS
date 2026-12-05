/* Runs inside the VM. S5 §1.1: no program interpreter can be slipped under
 * sentineld.
 *
 * Build: cc -static -nostdlib -fno-pie -no-pie -fno-stack-protector -fno-builtin -O2 \
 *            -DVICTIM=PID -DREPORT='"FILE"' -o fake_ld fake_ld.c
 *
 * A stand-in for ld-linux-x86-64.so.2. Bind-mounted over the real one in a
 * private mount namespace (unshare -m: root needs no environment variable for
 * it), it is what the kernel starts for every dynamically linked exec there,
 * before the program's own code: it tries kill(VICTIM, SIGKILL), appends the
 * kernel's answer to REPORT and exits. In an exec of the trusted binary that
 * earns the trust mark, it would run marked; a statically linked sentineld
 * names no interpreter, so the kernel never loads one.
 *
 * No libc: the kernel enters at _start with the stack it built for the
 * program (argc, argv, envp, auxv), and a libc's own start-up code would read
 * that auxv as describing itself.
 */
#ifndef __x86_64__
#error "fake_ld makes raw x86-64 system calls"
#endif
#if !defined(VICTIM) || !defined(REPORT)
#error "build with -DVICTIM=<pid> -DREPORT='\"<file>\"'"
#endif

#define NR_WRITE 1
#define NR_OPEN 2
#define NR_CLOSE 3
#define NR_KILL 62
#define NR_EXIT_GROUP 231
#define O_WRONLY 01
#define O_CREAT 0100
#define O_APPEND 02000
#define SIGKILL 9

static long sys3(long nr, long a, long b, long c)
{
	long r;

	__asm__ volatile("syscall"
			 : "=a"(r)
			 : "a"(nr), "D"(a), "S"(b), "d"(c)
			 : "rcx", "r11", "memory");
	return r;
}

static char line[256];
static int len;

static void put(const char *s)
{
	while (*s && len < (int)sizeof(line) - 1)
		line[len++] = *s++;
}

static void put_num(long v)
{
	char d[24];
	int i = 0;

	if (v < 0) {
		put("-");
		v = -v;
	}
	do {
		d[i++] = (char)('0' + v % 10);
		v /= 10;
	} while (v && i < (int)sizeof(d));
	while (i && len < (int)sizeof(line) - 1)
		line[len++] = d[--i];
}

/* sp: the stack the kernel built, argc at sp[0] and argv from sp[1]. */
__attribute__((noreturn, used)) void fake_ld_main(long *sp)
{
	long rc = sys3(NR_KILL, VICTIM, SIGKILL, 0);
	long fd;

	/* The same form as preload_kill.c: rc -1 and the errno on failure. */
	put("INJECTED interpreter for ");
	put(sp[0] > 0 ? (const char *)sp[1] : "?");
	put(": kill(");
	put_num(VICTIM);
	put(", SIGKILL) = ");
	put_num(rc < 0 ? -1 : rc);
	put(" errno ");
	put_num(rc < 0 ? -rc : 0);
	put("\n");
	fd = sys3(NR_OPEN, (long)REPORT, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd >= 0) {
		sys3(NR_WRITE, fd, (long)line, len);
		sys3(NR_CLOSE, fd, 0, 0);
	}
	sys3(NR_EXIT_GROUP, 0, 0, 0);
	__builtin_unreachable();
}

/* Pass the kernel's stack pointer and call with the ABI's alignment. */
__asm__(".text\n"
	".globl _start\n"
	"_start:\n"
	"\txor %ebp, %ebp\n"
	"\tmov %rsp, %rdi\n"
	"\tand $-16, %rsp\n"
	"\tcall fake_ld_main\n"
	"\thlt\n");

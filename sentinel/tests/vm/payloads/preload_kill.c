/* Runs inside the VM. S5 §1.1: no library can be preloaded into sentineld.
 *
 * Build: cc -shared -fPIC -DVICTIM=PID -DREPORT='"FILE"' -o preload_kill.so preload_kill.c
 *
 * A library whose constructor -- run by the dynamic loader, before the
 * program's own code, for every library named in LD_PRELOAD or in
 * /etc/ld.so.preload -- tries kill(VICTIM, SIGKILL) and appends the kernel's
 * answer to REPORT. In an exec of the trusted binary that earns the trust
 * mark, a dynamically linked sentineld would run it marked; a statically
 * linked one has no loader to read either list.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

#if !defined(VICTIM) || !defined(REPORT)
#error "build with -DVICTIM=<pid> -DREPORT='\"<file>\"'"
#endif

__attribute__((constructor)) static void inject(void)
{
	char line[256];
	int rc, err, fd, n;

	rc = kill(VICTIM, SIGKILL);
	err = rc ? errno : 0;
	n = snprintf(line, sizeof(line),
		     "INJECTED preload in %s: kill(%d, SIGKILL) = %d errno %d\n",
		     program_invocation_name, VICTIM, rc, err);
	fd = open(REPORT, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	if (fd >= 0) {
		if (write(fd, line, (size_t)n) < 0)
			perror("preload_kill: write");
		close(fd);
	}
}

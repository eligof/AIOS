/* spawn_attach FILE [orphan]: write this process's pid to FILE (a cgroup's
 * cgroup.procs, say), as systemd's executor does to place itself in its
 * unit's cgroup (cg_attach). With "orphan", first wait (up to 5 s) until
 * PID 1 is the parent: the scenario starts it in a subshell that exits, as
 * PID 1's posix_spawn makes the executor PID 1's child. Prints "ok", or
 * "errno=N" for the open or the write, or "not PID 1's child". */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char buf[32];
	int fd, n, i;

	if (argc < 2)
		return 2;
	if (argc > 2 && strcmp(argv[2], "orphan") == 0) {
		for (i = 0; getppid() != 1 && i < 500; i++)
			usleep(10000);
		if (getppid() != 1) {
			printf("not PID 1's child\n");
			return 1;
		}
	}
	fd = open(argv[1], O_WRONLY);
	if (fd < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	n = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	if (write(fd, buf, n) != n) {
		printf("errno=%d\n", errno);
		return 1;
	}
	close(fd);
	printf("ok\n");
	return 0;
}

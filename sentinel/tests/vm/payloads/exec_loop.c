/* exec_loop PATH STOPFILE [GAP_US [NAMES]]: fork and exec PATH until STOPFILE
 * exists, GAP_US microseconds apart; print how many execs ran (child exited
 * 0), were refused (exec failed with EPERM) or failed otherwise. With NAMES,
 * PATH0, PATH1 and so on, in turn, are as many different programs. */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	long ran = 0, refused = 0, other = 0, names, n = 0;
	char path[PATH_MAX];
	useconds_t gap;

	if (argc < 3 || argc > 5) {
		fprintf(stderr, "usage: exec_loop PATH STOPFILE [GAP_US [NAMES]]\n");
		return 2;
	}
	gap = argc > 3 ? (useconds_t)atol(argv[3]) : 0;
	names = argc > 4 ? atol(argv[4]) : 0;
	snprintf(path, sizeof(path), "%s", argv[1]);
	while (access(argv[2], F_OK) != 0) {
		int st;
		pid_t p;

		if (gap)
			usleep(gap);
		if (names > 0)
			snprintf(path, sizeof(path), "%s%ld", argv[1], n++ % names);
		p = fork();
		if (p == 0) {
			execl(path, path, (char *)0);
			_exit(errno == EPERM ? 126 : 127);
		}
		if (p < 0 || waitpid(p, &st, 0) < 0) {
			other++;
			continue;
		}
		if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
			ran++;
		else if (WIFEXITED(st) && WEXITSTATUS(st) == 126)
			refused++;
		else
			other++;
	}
	printf("ran=%ld refused=%ld other=%ld\n", ran, refused, other);
	return 0;
}

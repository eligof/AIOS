/* stdio_exec: run PROGRAM with fds 0-2 on a socket (S5 §3.2).
 *   stdio_exec tcp|tcp6|unix [-f] PROGRAM [ARGS...]
 * tcp, tcp6: a connected loopback TCP socket (the listener is this process's
 * own, left open and never accepted); unix: one end of an AF_UNIX socketpair,
 * like journald's stream. -f: exec through execveat(open(PROGRAM, O_PATH),
 * "", AT_EMPTY_PATH), as fexecve does -- the kernel then names the program
 * /dev/fd/N (review F3). Exit 2 on a setup error. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int tcp_client(int family)
{
	struct sockaddr_storage ss;
	socklen_t len;
	int l = socket(family, SOCK_STREAM, 0), c = socket(family, SOCK_STREAM, 0);

	if (l < 0 || c < 0)
		return -1;
	memset(&ss, 0, sizeof(ss));
	if (family == AF_INET) {
		struct sockaddr_in *a = (struct sockaddr_in *)&ss;

		a->sin_family = AF_INET;
		a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		len = sizeof(*a);
	} else {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;

		a->sin6_family = AF_INET6;
		a->sin6_addr = in6addr_loopback;
		len = sizeof(*a);
	}
	if (bind(l, (struct sockaddr *)&ss, len) || listen(l, 1) ||
	    getsockname(l, (struct sockaddr *)&ss, &len) || connect(c, (struct sockaddr *)&ss, len))
		return -1;
	return c;
}

extern char **environ;

int main(int argc, char **argv)
{
	int s = -1, sv[2], fd_exec = 0, first = 2;

	if (argc > 2 && !strcmp(argv[2], "-f")) {
		fd_exec = 1;
		first = 3;
	}
	if (argc < first + 1) {
		fprintf(stderr, "usage: stdio_exec tcp|tcp6|unix [-f] PROGRAM [ARGS...]\n");
		return 2;
	}
	if (!strcmp(argv[1], "tcp"))
		s = tcp_client(AF_INET);
	else if (!strcmp(argv[1], "tcp6"))
		s = tcp_client(AF_INET6);
	else if (!strcmp(argv[1], "unix") && !socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
		s = sv[0];
	if (s < 0) {
		perror("socket setup");
		return 2;
	}
	for (int fd = 0; fd < 3; fd++)
		if (dup2(s, fd) < 0)
			return 2;
	if (fd_exec) {
		int fd = open(argv[first], O_PATH | O_CLOEXEC);

		if (fd < 0)
			return 2;
		execveat(fd, "", argv + first, environ, AT_EMPTY_PATH);
		return 2;
	}
	execv(argv[first], argv + first);
	return 2;
}

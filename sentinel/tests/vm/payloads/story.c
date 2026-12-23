/* story: what a remote shell does before it is one (spec 2026-12-23 §3).
 *   story FLOOD DEVICE PROGRAM [ARGS...]
 * Runs /usr/bin/true and waits for it, opens DEVICE, connects to
 * 10.0.2.99:4444, makes FLOOD more connects to as many other destinations,
 * and 300 ms later becomes PROGRAM with fds 0-2 on a loopback TCP socket. The
 * connects need no network: the hook sees the attempt. Exit 2 on a setup
 * error. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void try_connect(uint32_t host, uint16_t port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);

	a.sin_addr.s_addr = htonl(host);
	if (s < 0)
		_exit(2);
	(void)!connect(s, (struct sockaddr *)&a, sizeof(a));
	close(s);
}

/* A connected loopback TCP socket; its listener stays open. */
static int loopback(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET };
	socklen_t len = sizeof(a);
	int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (l < 0 || c < 0 || bind(l, (struct sockaddr *)&a, len) || listen(l, 1) ||
	    getsockname(l, (struct sockaddr *)&a, &len) ||
	    connect(c, (struct sockaddr *)&a, len))
		return -1;
	return c;
}

int main(int argc, char **argv)
{
	const uint32_t host = 0x0a000263; /* 10.0.2.99 */
	int flood, s, dev;
	pid_t helper;

	if (argc < 4) {
		fprintf(stderr, "usage: story FLOOD DEVICE PROGRAM [ARGS...]\n");
		return 2;
	}
	flood = atoi(argv[1]);
	helper = fork();
	if (helper < 0)
		return 2;
	if (!helper) {
		execl("/usr/bin/true", "true", "ac-helper", (char *)NULL);
		_exit(2);
	}
	if (waitpid(helper, NULL, 0) != helper)
		return 2;
	dev = open(argv[2], O_RDONLY | O_NONBLOCK);
	if (dev >= 0)
		close(dev);
	try_connect(host, 4444);
	for (int i = 0; i < flood; i++)
		try_connect(host, 5000 + i);
	usleep(300 * 1000);
	s = loopback();
	if (s < 0) {
		perror("loopback");
		return 2;
	}
	for (int fd = 0; fd < 3; fd++)
		if (dup2(s, fd) < 0)
			return 2;
	execv(argv[3], argv + 3);
	return 2;
}

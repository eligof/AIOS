/* netlink_connect HOW: one connect(2) whose address says AF_NETLINK. Prints
 * the errno it failed with, or 0. HOW:
 *   netlink   a netlink socket, connected to the kernel, as ip(8) does since
 *             iproute2 7.4
 *   disguise  a TCP socket, with the address of 10.0.2.98:9 under AF_NETLINK
 * Build: cc -o netlink_connect netlink_connect.c */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	int rc, s;

	if (argc != 2)
		return 2;
	if (!strcmp(argv[1], "netlink")) {
		struct sockaddr_nl nl = {.nl_family = AF_NETLINK};

		s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
		if (s < 0)
			return 2;
		rc = connect(s, (struct sockaddr *)&nl, sizeof(nl));
	} else if (!strcmp(argv[1], "disguise")) {
		struct sockaddr_in in = {.sin_family = AF_NETLINK, .sin_port = htons(9)};

		inet_pton(AF_INET, "10.0.2.98", &in.sin_addr);
		s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (s < 0)
			return 2;
		rc = connect(s, (struct sockaddr *)&in, sizeof(in));
	} else {
		return 2;
	}
	printf("%d\n", rc == 0 ? 0 : errno);
	close(s);
	return 0;
}

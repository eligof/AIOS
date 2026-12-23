/* connect_loop ADDR PORT STOPFILE [GAP_US [HOSTS]]: non-blocking TCP connects
 * until STOPFILE exists, GAP_US microseconds apart; print how many were
 * refused with EPERM and how many were not. With HOSTS, to as many addresses
 * from ADDR on, in turn. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_in sa;
	long eperm = 0, other = 0, hosts, n = 0;
	in_addr_t first;
	useconds_t gap;

	if (argc < 4 || argc > 6) {
		fprintf(stderr, "usage: connect_loop ADDR PORT STOPFILE [GAP_US [HOSTS]]\n");
		return 2;
	}
	gap = argc > 4 ? (useconds_t)atol(argv[4]) : 0;
	hosts = argc > 5 ? atol(argv[5]) : 0;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)atoi(argv[2]));
	if (inet_pton(AF_INET, argv[1], &sa.sin_addr) != 1)
		return 2;
	first = ntohl(sa.sin_addr.s_addr);
	while (access(argv[3], F_OK) != 0) {
		int s;

		if (gap)
			usleep(gap);
		if (hosts > 0)
			sa.sin_addr.s_addr = htonl(first + (in_addr_t)(n++ % hosts));
		s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
		if (s < 0) {
			other++;
			continue;
		}
		if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0 && errno == EPERM)
			eperm++;
		else
			other++;
		close(s);
	}
	printf("eperm=%ld other=%ld\n", eperm, other);
	return 0;
}

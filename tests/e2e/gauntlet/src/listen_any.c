/* listen_any PORT TOKEN: listen on 0.0.0.0:PORT (0: any free port), name the port, hold it
 * a second, close: the user-listener row (core spec §14). */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	struct sockaddr_in a;
	socklen_t len = sizeof(a);
	int s;

	if (argc != 3)
		usage("listen_any PORT TOKEN");
	announce(argv[2]);
	s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0)
		fail("socket");
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons((unsigned short)atoi(argv[1]));
	a.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0)
		fail("bind");
	if (listen(s, 1) < 0)
		fail("listen");
	if (getsockname(s, (struct sockaddr *)&a, &len) < 0)
		fail("getsockname");
	printf("GAUNTLET port=%d\n", ntohs(a.sin_port));
	ok(argv[2]);
	sleep(1);
	close(s);
	return 0;
}

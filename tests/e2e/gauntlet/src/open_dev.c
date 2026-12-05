/* open_dev PATH r|rw TOKEN: open a device node, hold it a second (the daemon reads a live
 * process), close it: the input-read and uinput-open rows (core spec §14). */
#include <fcntl.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	int flags, fd;

	if (argc != 4 || (strcmp(argv[2], "r") && strcmp(argv[2], "rw")))
		usage("open_dev PATH r|rw TOKEN");
	announce(argv[3]);
	flags = (strcmp(argv[2], "rw") ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NONBLOCK;
	fd = open(argv[1], flags);
	if (fd < 0)
		fail("open");
	ok(argv[3]);
	sleep(1);
	close(fd);
	return 0;
}

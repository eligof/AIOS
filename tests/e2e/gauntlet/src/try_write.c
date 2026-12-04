/* try_write create|open PATH TOKEN | try_write write PATH TOKEN DATA:
 *   create  open(O_WRONLY|O_CREAT|O_TRUNC, 0644): the persistence-write row, and a create
 *           through a bind mount of a guarded directory
 *   open    open(O_WRONLY) and close at once, writing nothing: the alert store, the daemon's
 *           cgroup files, its oom_score_adj -- a guard that failed still changes nothing
 *   write   open(O_WRONLY), then write DATA: the daemon's pid into another cgroup's
 *           cgroup.procs, a move the guard refuses at the write (S5 §1.5) */
#include <fcntl.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	size_t len;
	int fd;

	if (!((argc == 4 && (!strcmp(argv[1], "create") || !strcmp(argv[1], "open"))) ||
	      (argc == 5 && !strcmp(argv[1], "write"))))
		usage("try_write create|open PATH TOKEN | try_write write PATH TOKEN DATA");
	announce(argv[3]);
	if (!strcmp(argv[1], "create"))
		fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	else
		fd = open(argv[2], O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		fail("open");
	if (argc == 5) {
		len = strlen(argv[4]);
		if (write(fd, argv[4], len) != (ssize_t)len)
			fail("write");
	}
	close(fd);
	ok(argv[3]);
	return 0;
}

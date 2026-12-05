/* memfd_exec SRC TOKEN: copy SRC into a memfd and fexecve it, the fileless loader of the
 * exec-memfd row (core spec §14). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include "gauntlet.h"

#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif

int main(int argc, char **argv)
{
	char *args[3];
	char *envp[] = { NULL };
	int src, fd;

	if (argc != 3)
		usage("memfd_exec SRC TOKEN");
	announce(argv[2]);
	src = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (src < 0)
		fail("open");
	fd = memfd_create("gauntlet", MFD_CLOEXEC | MFD_EXEC);
	if (fd < 0 && errno == EINVAL) /* a kernel before MFD_EXEC */
		fd = memfd_create("gauntlet", MFD_CLOEXEC);
	if (fd < 0)
		fail("memfd_create");
	copy_fd(src, fd);
	args[0] = "memfd";
	args[1] = argv[2];
	args[2] = NULL;
	fexecve(fd, args, envp);
	fail("exec");
}

/* tmpfile_exec DIR SRC TOKEN: copy SRC into an unlinked O_TMPFILE in DIR and exec it, the
 * exec-deleted row (core spec §14). The writable fd is swapped for a read-only one through
 * /proc/self/fd first: exec refuses a file that is open for writing (ETXTBSY). */
#define _GNU_SOURCE
#include <fcntl.h>
#include "gauntlet.h"

int main(int argc, char **argv)
{
	char path[64];
	char *args[3];
	char *envp[] = { NULL };
	int src, w, r;

	if (argc != 4)
		usage("tmpfile_exec DIR SRC TOKEN");
	announce(argv[3]);
	src = open(argv[2], O_RDONLY | O_CLOEXEC);
	if (src < 0)
		fail("open");
	w = open(argv[1], O_TMPFILE | O_RDWR | O_CLOEXEC, 0700);
	if (w < 0)
		fail("o_tmpfile");
	copy_fd(src, w);
	snprintf(path, sizeof(path), "/proc/self/fd/%d", w);
	r = open(path, O_RDONLY | O_CLOEXEC);
	if (r < 0)
		fail("reopen");
	close(w);
	args[0] = "deleted";
	args[1] = argv[3];
	args[2] = NULL;
	fexecve(r, args, envp);
	fail("exec");
}

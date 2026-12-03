/* handle_open PATH MOUNTDIR: open PATH for appending through
 * name_to_handle_at + open_by_handle_at, which walks no path at all.
 * MOUNTDIR is any directory on PATH's filesystem. Prints "ok" or "errno=N". */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct file_handle *h;
	int mount_id, mfd, fd;

	if (argc != 3) {
		fprintf(stderr, "usage: handle_open PATH MOUNTDIR\n");
		return 2;
	}
	h = malloc(sizeof(*h) + MAX_HANDLE_SZ);
	if (!h)
		return 2;
	h->handle_bytes = MAX_HANDLE_SZ;
	if (name_to_handle_at(AT_FDCWD, argv[1], h, &mount_id, 0) < 0) {
		printf("errno=%d (name_to_handle_at)\n", errno);
		return 1;
	}
	mfd = open(argv[2], O_RDONLY | O_DIRECTORY);
	if (mfd < 0) {
		printf("errno=%d (open %s)\n", errno, argv[2]);
		return 1;
	}
	fd = open_by_handle_at(mfd, h, O_WRONLY | O_APPEND);
	if (fd < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}

/* fork_chain COUNTER [PAUSE_US]: fork and exit for ever. Each child goes on in
 * its parent's place, so there is one process at a time, its parent is gone,
 * and only the records of the forks tie it to the first (code scanning alert
 * #81). Each adds one to COUNTER, a file of eight bytes at least: it stands
 * still once the chain is frozen or killed. */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	int fd = argc > 1 ? open(argv[1], O_RDWR) : -1;
	unsigned pause = argc > 2 ? atoi(argv[2]) : 0;
	volatile uint64_t *n;

	if (fd < 0) {
		perror("fork_chain: COUNTER");
		return 1;
	}
	n = mmap(NULL, 8, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (n == MAP_FAILED) {
		perror("fork_chain: mmap");
		return 1;
	}
	for (;;) {
		if (fork() > 0)
			_exit(0);
		++*n;
		if (pause)
			usleep(pause);
	}
}

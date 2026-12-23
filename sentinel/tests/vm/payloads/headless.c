/* headless COUNTER: a program that ends its main thread and goes on in another
 * one, which adds one to COUNTER, a file of eight bytes at least, every
 * millisecond. The number of the process names the main thread. That stays in
 * the control group it was in when the process is moved, and cgroup.procs of
 * the new one does not list the process. */
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

static void *count(void *n)
{
	for (;;) {
		++*(volatile uint64_t *)n;
		usleep(1000);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	int fd = argc > 1 ? open(argv[1], O_RDWR) : -1;
	pthread_t t;
	void *n;

	if (fd < 0) {
		perror("headless: COUNTER");
		return 1;
	}
	n = mmap(NULL, 8, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (n == MAP_FAILED || pthread_create(&t, NULL, count, n)) {
		perror("headless");
		return 1;
	}
	pthread_exit(NULL);
}

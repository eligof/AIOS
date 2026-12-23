/* stuck DIR: a program that keeps others waiting for ever. One thread of it
 * touches a page of a file on a FUSE mount of its own, in DIR. The server fails
 * the first read of it, and the kernel tries once more, with the lock of the
 * program's memory held; that read is never answered. Another thread waits for
 * the lock to change the memory, and everyone who comes after it waits behind
 * that one: a reader of /proc/PID/cmdline, and an execve in a process that
 * shares the memory. That one holds a lock of its process meanwhile, which a
 * reader of /proc/CHILD/stat, or of the links there, waits for in turn.
 * Prints "PID CHILD" once all of them stand.
 *
 * stuck DIR ADDR PORT [CMD...]: one that connects to ADDR:PORT and sends the
 * page there. The socket stays locked, and whoever closes it from outside
 * waits. Then it starts CMD. Prints "PID".
 *
 * Any user can do it (fusermount3 mounts for them; here root does, and the
 * program goes on as uid 65534). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096UL

static void answer(int dev, uint64_t unique, int error, const void *body, size_t len)
{
	char buf[1024];
	struct fuse_out_header h = {
		.len = sizeof(h) + len, .error = error, .unique = unique,
	};

	memcpy(buf, &h, sizeof(h));
	if (len)
		memcpy(buf + sizeof(h), body, len);
	if (write(dev, buf, h.len) < 0)
		perror("stuck: answer");
}

static struct fuse_attr attr_of(uint64_t node)
{
	struct fuse_attr a = { .ino = node, .nlink = 1, .uid = 65534, .gid = 65534,
			       .blksize = PAGE };

	a.mode = node == 1 ? S_IFDIR | 0755 : S_IFREG | 0644;
	a.size = node == 1 ? 0 : PAGE;
	return a;
}

/* The file system: a directory with one file in it, whatever name is asked.
 * The first read of it fails when that is asked for; no other is answered. */
static void serve(int dev, int fail_first)
{
	static char req[1 << 20];
	int reads = 0;

	for (;;) {
		struct fuse_in_header *in = (void *)req;

		if (read(dev, req, sizeof(req)) < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == ENOENT)
				continue;
			_exit(0);
		}
		switch (in->opcode) {
		case FUSE_INIT: {
			struct fuse_init_in *i = (void *)(in + 1);
			struct fuse_init_out o = { .major = FUSE_KERNEL_VERSION,
				.minor = i->minor < FUSE_KERNEL_MINOR_VERSION
					? i->minor : FUSE_KERNEL_MINOR_VERSION,
				.max_readahead = 0, .max_write = PAGE };
			answer(dev, in->unique, 0, &o, sizeof(o));
			break;
		}
		case FUSE_LOOKUP: {
			struct fuse_entry_out o = { .nodeid = 2, .entry_valid = 1000,
				.attr_valid = 1000, .attr = attr_of(2) };
			answer(dev, in->unique, 0, &o, sizeof(o));
			break;
		}
		case FUSE_GETATTR: {
			struct fuse_attr_out o = { .attr_valid = 1000,
				.attr = attr_of(in->nodeid) };
			answer(dev, in->unique, 0, &o, sizeof(o));
			break;
		}
		case FUSE_OPEN: {
			struct fuse_open_out o = { .fh = 1 };
			answer(dev, in->unique, 0, &o, sizeof(o));
			break;
		}
		case FUSE_READ:
			if (fail_first && reads++ == 0)
				answer(dev, in->unique, -EIO, NULL, 0);
			break;
		case FUSE_FORGET:
		case FUSE_BATCH_FORGET:
		case FUSE_INTERRUPT:
			break;
		default:
			answer(dev, in->unique, -ENOSYS, NULL, 0);
		}
	}
}

static struct sockaddr_in there;
static volatile pid_t child;

/* 1. Wait for the page, with the lock of the memory held from the second try
 *    on. */
static void *touch(void *page)
{
	usleep(200000);
	return (void *)(long)*(volatile char *)page;
}

/* 2. Wait for the lock, to change the memory. Everyone after this waits. */
static void *change(void *unused)
{
	(void)unused;
	usleep(400000);
	return mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

/* 3. A process that shares the memory starts a program. That has to let go of
 *    the memory first, holding another lock, of its own process. */
static void *start(void *unused)
{
	(void)unused;
	usleep(500000);
	if (vfork() == 0) {
		child = getpid();
		execl("/usr/bin/true", "true", (char *)0);
		_exit(1);
	}
	return NULL;
}

/* A connection, and a send on it that waits for the page with the lock of the
 * socket held. */
static void *say(void *page)
{
	int s = socket(AF_INET, SOCK_STREAM, 0);

	if (connect(s, (void *)&there, sizeof(there))) {
		perror("stuck: connect");
		_exit(1);
	}
	return (void *)send(s, page, PAGE, 0);
}

int main(int argc, char **argv)
{
	char path[256], me[32];
	pthread_t a, b, c;
	void *page;
	int f, n;

	if (getuid() == 0) { /* mount, serve, and go on as the user */
		char opts[128];
		int dev = open("/dev/fuse", O_RDWR | O_CLOEXEC);

		snprintf(opts, sizeof(opts),
			 "fd=%d,rootmode=40000,user_id=65534,group_id=65534", dev);
		if (dev < 0 || mount("stuck", argv[1], "fuse", MS_NOSUID | MS_NODEV, opts)) {
			perror("stuck: mount");
			return 1;
		}
		if (setgid(65534) || setuid(65534))
			return 1;
		if (fork() == 0)
			serve(dev, argc < 4);
		execv("/proc/self/exe", argv);
		return 1;
	}
	snprintf(path, sizeof(path), "%s/f", argv[1]);
	f = open(path, O_RDONLY);
	page = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, f, 0);
	if (f < 0 || page == MAP_FAILED) {
		perror("stuck: map");
		return 1;
	}
	if (argc >= 4) {
		there.sin_family = AF_INET;
		there.sin_port = htons(atoi(argv[3]));
		inet_pton(AF_INET, argv[2], &there.sin_addr);
		pthread_create(&a, NULL, say, page);
		usleep(300000);
		if (argc > 4 && fork() == 0)
			execv(argv[4], argv + 4);
		printf("%d\n", getpid());
		fflush(stdout);
		pause();
	}
	/* Once the memory is locked, whoever needs a page more waits as well: the
	 * variables have theirs before that, and what is printed is made in what
	 * there is. */
	child = -1;
	pthread_create(&a, NULL, touch, page);
	pthread_create(&b, NULL, change, NULL);
	pthread_create(&c, NULL, start, NULL);
	usleep(700000);
	n = snprintf(me, sizeof(me), "%d %d\n", getpid(), child);
	if (write(1, me, n) != n)
		return 1;
	pause();
	return 0;
}

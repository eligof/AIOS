/* fd_probe: take another process's BPF map handles, for the ptrace
 * self-guard scenario (plan amendment 14).
 *   fd_probe getfd PID FD   pidfd_getfd(2) of fd FD (an attach-mode check)
 *   fd_probe reopen PID     open /proc/PID/fd/N of every BPF map fd PID holds,
 *                           and use what opens as a map (BPF_OBJ_GET_INFO_BY_FD)
 * Prints "ok" and exits 0 when a handle was taken, "errno=N" (the last
 * failure) and exits 1 when none was, "none" and exits 2 when PID holds no
 * map fd. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int getfd(int pid, int fd)
{
	long pidfd = syscall(SYS_pidfd_open, pid, 0);
	long got;

	if (pidfd < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	got = syscall(SYS_pidfd_getfd, pidfd, fd, 0);
	if (got < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}

static int reopen(int pid)
{
	char dir[64], path[384], link[128];
	struct dirent *e;
	int last = 0, seen = 0;
	DIR *d;

	snprintf(dir, sizeof(dir), "/proc/%d/fd", pid);
	d = opendir(dir);
	if (!d) {
		printf("errno=%d\n", errno);
		return 1;
	}
	while ((e = readdir(d))) {
		union bpf_attr a;
		struct bpf_map_info info;
		ssize_t n;
		int fd;

		if (e->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
		n = readlink(path, link, sizeof(link) - 1);
		if (n < 0)
			continue;
		link[n] = 0;
		if (strcmp(link, "anon_inode:bpf-map"))
			continue;
		seen = 1;
		fd = open(path, O_RDWR);
		if (fd < 0)
			fd = open(path, O_RDONLY);
		if (fd < 0) {
			last = errno;
			continue;
		}
		memset(&a, 0, sizeof(a));
		memset(&info, 0, sizeof(info));
		a.info.bpf_fd = (unsigned)fd;
		a.info.info_len = sizeof(info);
		a.info.info = (unsigned long)&info;
		if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &a, sizeof(a)) == 0) {
			printf("ok\n");
			return 0;
		}
		last = errno;
		close(fd);
	}
	closedir(d);
	if (!seen) {
		printf("none\n");
		return 2;
	}
	printf("errno=%d\n", last);
	return 1;
}

int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "getfd"))
		return getfd(atoi(argv[2]), atoi(argv[3]));
	if (argc == 3 && !strcmp(argv[1], "reopen"))
		return reopen(atoi(argv[2]));
	fprintf(stderr, "usage: see the header comment of fd_probe.c\n");
	return 2;
}

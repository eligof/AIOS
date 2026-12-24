// new_names STOPFILE: until STOPFILE exists, start itself again and again, each
// time with another command line, to start a memory-only program, which is
// refused. No alert about one repeats another.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "one") == 0) {
        int fd = memfd_create("m", 0);
        if (write(fd, "#!/bin/true\n", 12) != 12) return 3;
        fexecve(fd, argv, environ);
        return 4;
    }
    if (argc != 2) return 2;
    long n = 0;
    while (access(argv[1], F_OK) != 0) {
        pid_t pid = fork();
        if (pid == 0) {
            char arg[32];
            snprintf(arg, sizeof arg, "%ld", n);
            execl("/proc/self/exe", argv[0], "one", arg, NULL);
            _exit(5);
        }
        waitpid(pid, NULL, 0);
        n++;
    }
    printf("%ld", n);
    return 0;
}

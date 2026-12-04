/* init_module_mem: load a "module" from memory (S5 §3.5). The buffer is no
 * module, so init_module fails; the LSM hook (kernel_load_data) runs before
 * the kernel looks at it. Prints the result. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
	static char buf[4096];
	long rc = syscall(SYS_init_module, buf, sizeof(buf), "");

	printf("init_module: rc=%ld errno=%d\n", rc, rc ? errno : 0);
	return 0;
}

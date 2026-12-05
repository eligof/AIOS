/* exec_chain N: exec itself N more times through /proc/self/exe, with no
 * fork in between -- one exec-commit record per exec and nothing on the
 * event ring (S5 §3.2: a storm of commits). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	long n = argc > 1 ? atol(argv[1]) : 0;
	char next[32];

	if (n <= 0)
		return 0;
	snprintf(next, sizeof(next), "%ld", n - 1);
	execl("/proc/self/exe", "exec_chain", next, (char *)0);
	perror("execl");
	return 1;
}

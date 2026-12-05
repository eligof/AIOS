/* autoload: ask for protocol families no module provides yet, so the kernel
 * requests "net-pf-N" modules in this process's context (S5 §3.5). Families
 * removed from the kernel are requested all the same, then socket() fails.
 * With an argument, only that family. Prints how many were refused. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	static const int all[] = { 4, 5, 9, 12, 19, 21, 29, 30, 35, 36, 37, 41, 42, 43 };
	int one[1];
	const int *fams = all;
	unsigned n = sizeof(all) / sizeof(all[0]), refused = 0;

	if (argc > 1) {
		one[0] = atoi(argv[1]);
		fams = one;
		n = 1;
	}
	for (unsigned i = 0; i < n; i++) {
		int s = socket(fams[i], SOCK_DGRAM, 0);

		if (s < 0)
			refused++;
		else
			close(s);
	}
	printf("autoload: %u of %u families refused\n", refused, n);
	return 0;
}

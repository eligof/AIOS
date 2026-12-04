/* try_exec PATH TOKEN: become PATH (with TOKEN as its one argument), so the exec keeps the
 * pid announced first. A refused exec is GAUNTLET-ERR exec: the /dev/shm, /tmp, /var/tmp,
 * nested-subvolume and PrivateTmp rows. */
#include "gauntlet.h"

int main(int argc, char **argv)
{
	char *args[3];

	if (argc != 3)
		usage("try_exec PATH TOKEN");
	announce(argv[2]);
	args[0] = argv[1];
	args[1] = argv[2];
	args[2] = NULL;
	execv(argv[1], args);
	fail("exec");
}

/* marker TOKEN: the program the exec rows try to run. Its GAUNTLET-OK is the proof that an
 * exec happened; a denied row asserts it never printed (S5 §4.2). */
#include "gauntlet.h"

int main(int argc, char **argv)
{
	if (argc != 2)
		usage("marker TOKEN");
	announce(argv[1]);
	ok(argv[1]);
	return 0;
}

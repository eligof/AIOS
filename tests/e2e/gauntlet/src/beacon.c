/* beacon HOST PORT TOKEN LOG [INTERVAL_MS [COUNT]]: the simulated beacon (S5 §0, §4.3).
 *
 * Benign by construction: every INTERVAL_MS (default 5000) ± 10 % it opens one TCP
 * connection to HOST:PORT and closes it at once. It sends nothing, reads nothing and runs
 * nothing. The harness's listener counts the connections it accepts, and Sentinel sees a
 * periodic connect from an executable in /tmp, which is all exec-tmp and the beacon
 * detector need. COUNT (default 0) stops it after that many attempts; 0 runs until it is
 * stopped.
 *
 * LOG gets "# pid=<pid> token=<token>", then one line per attempt:
 * "<n> <CLOCK_MONOTONIC ms> ok" or "<n> <ms> errno=<e>" (drivers/beacon_report.py). */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include "gauntlet.h"

static long long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* One connection: connect, close. 0 or the errno. */
static int attempt(const struct sockaddr_in *to)
{
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int e = 0;

	if (s < 0)
		return errno;
	/* Linux bounds a blocking connect by SO_SNDTIMEO. */
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(s, (const struct sockaddr *)to, sizeof(*to)) < 0)
		e = errno;
	close(s);
	return e;
}

int main(int argc, char **argv)
{
	struct sockaddr_in to;
	long interval = 5000, count = 0;
	unsigned int seed;
	FILE *log;

	if (argc < 5 || argc > 7)
		usage("beacon HOST PORT TOKEN LOG [INTERVAL_MS [COUNT]]");
	if (argc >= 6)
		interval = atol(argv[5]);
	if (argc == 7)
		count = atol(argv[6]);
	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_port = htons((unsigned short)atoi(argv[2]));
	if (interval < 10 || inet_pton(AF_INET, argv[1], &to.sin_addr) != 1)
		usage("beacon HOST PORT TOKEN LOG [INTERVAL_MS [COUNT]] (HOST: IPv4, INTERVAL_MS >= 10)");
	log = fopen(argv[4], "a");
	if (!log)
		fail("log");
	announce(argv[3]);
	fprintf(log, "# pid=%d token=%s\n", (int)getpid(), argv[3]);
	fflush(log);
	seed = (unsigned int)getpid() ^ (unsigned int)now_ms();
	for (long n = 1; count == 0 || n <= count; n++) {
		long long t = now_ms();
		int e = attempt(&to);
		long long delay;
		struct timespec d;

		if (e)
			fprintf(log, "%ld %lld errno=%d\n", n, t, e);
		else
			fprintf(log, "%ld %lld ok\n", n, t);
		fflush(log);
		if (count && n == count)
			break;
		/* INTERVAL_MS x [0.9, 1.1] */
		delay = interval * 9 / 10 + rand_r(&seed) % (interval / 5 + 1);
		d.tv_sec = delay / 1000;
		d.tv_nsec = (delay % 1000) * 1000000;
		while (nanosleep(&d, &d) < 0 && errno == EINTR)
			;
	}
	fclose(log);
	return 0;
}

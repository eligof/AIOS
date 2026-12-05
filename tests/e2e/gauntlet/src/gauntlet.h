/* Shared by the gauntlet's guest helpers (S5 §4.2). Each helper is a static binary built on
 * the host (tests/e2e/assets.py) and run from the read-only CD-ROM at /run/gauntlet/bin.
 * It prints, one line each and flushed before anything can exec or exit:
 *   GAUNTLET pid=<pid> token=<token>     first, so the harness can match the alert by pid
 *   GAUNTLET-OK <token>                  the step the row is about went through
 *   GAUNTLET-ERR <step> errno=<n>        a step was refused; the helper exits 3
 * and a usage line on stderr with exit 2 when it is called wrongly. The harness parses
 * them with rows.parse_helper. */
#ifndef GAUNTLET_H
#define GAUNTLET_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define GAUNTLET_REFUSED 3

static inline void announce(const char *token)
{
	printf("GAUNTLET pid=%d token=%s\n", (int)getpid(), token);
	fflush(stdout);
}

static inline void ok(const char *token)
{
	printf("GAUNTLET-OK %s\n", token);
	fflush(stdout);
}

static inline __attribute__((noreturn)) void fail(const char *step)
{
	int e = errno;

	printf("GAUNTLET-ERR %s errno=%d\n", step, e);
	fflush(stdout);
	exit(GAUNTLET_REFUSED);
}

static inline __attribute__((noreturn)) void usage(const char *text)
{
	fprintf(stderr, "usage: %s\n", text);
	exit(2);
}

/* Copy everything readable from `from` to `to`. */
static inline void copy_fd(int from, int to)
{
	char buf[65536];
	ssize_t n;

	while ((n = read(from, buf, sizeof(buf))) > 0)
		if (write(to, buf, (size_t)n) != n)
			fail("write");
	if (n < 0)
		fail("read");
}

#endif

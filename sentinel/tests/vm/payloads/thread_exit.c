/* thread_exit: print the pid, start a thread and join it, then start a
 * second thread and end the main one with pthread_exit; the second thread
 * ends the process a second later. One process throughout: the kernel side
 * must report neither thread as a fork nor any thread's end but the last as
 * the process's exit (code scanning alert #63). */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void *quick(void *a)
{
	return a;
}

static void *last(void *a)
{
	(void)a;
	sleep(1);
	exit(0);
}

int main(void)
{
	pthread_t t;

	printf("%d\n", (int)getpid());
	fflush(stdout);
	if (pthread_create(&t, NULL, quick, NULL) || pthread_join(t, NULL))
		return 1;
	if (pthread_create(&t, NULL, last, NULL))
		return 1;
	pthread_exit(NULL);
}

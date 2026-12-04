/* send_probe HOW ADDR PORT: one send of one byte that names its destination,
 * ADDR:PORT (IPv6 when ADDR has a ':'). Prints the errno it failed with, or
 * 0 when it went out -- a TCP fast-open SYN in flight (EINPROGRESS) counts
 * as out. HOW:
 *   sendto          UDP sendto(2)
 *   sendmmsg        UDP sendmmsg(2), two messages to the address
 *   fastopen        TCP sendto(2) with MSG_FASTOPEN on an unconnected socket
 *   uring-sendmsg   io_uring IORING_OP_SENDMSG, UDP
 *   uring-sendto    io_uring IORING_OP_SEND with a destination, UDP
 * Build: cc -o send_probe send_probe.c -luring */
#define _GNU_SOURCE /* sendmmsg */
#include <arpa/inet.h>
#include <errno.h>
#include <liburing.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int uring_send(int s, int sendmsg, struct msghdr *mh)
{
	struct io_uring r;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int rc = io_uring_queue_init(4, &r, 0);

	if (rc < 0)
		return -rc;
	sqe = io_uring_get_sqe(&r);
	if (sendmsg)
		io_uring_prep_sendmsg(sqe, s, mh, 0);
	else
		io_uring_prep_sendto(sqe, s, mh->msg_iov->iov_base, mh->msg_iov->iov_len, 0,
				     mh->msg_name, mh->msg_namelen);
	rc = io_uring_submit(&r);
	if (rc < 0)
		return -rc;
	rc = io_uring_wait_cqe(&r, &cqe);
	if (rc < 0)
		return -rc;
	rc = cqe->res < 0 ? -cqe->res : 0;
	io_uring_queue_exit(&r);
	return rc;
}

int main(int argc, char **argv)
{
	struct sockaddr_storage ss;
	struct iovec iov;
	struct msghdr mh;
	socklen_t len;
	char b = 'x';
	int err = 0, s;

	if (argc != 4) {
		fprintf(stderr, "usage: send_probe HOW ADDR PORT\n");
		return 2;
	}
	memset(&ss, 0, sizeof(ss));
	if (strchr(argv[2], ':')) {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;

		a->sin6_family = AF_INET6;
		a->sin6_port = htons((unsigned short)atoi(argv[3]));
		if (inet_pton(AF_INET6, argv[2], &a->sin6_addr) != 1)
			return 2;
		len = sizeof(*a);
	} else {
		struct sockaddr_in *a = (struct sockaddr_in *)&ss;

		a->sin_family = AF_INET;
		a->sin_port = htons((unsigned short)atoi(argv[3]));
		if (inet_pton(AF_INET, argv[2], &a->sin_addr) != 1)
			return 2;
		len = sizeof(*a);
	}
	iov.iov_base = &b;
	iov.iov_len = 1;
	memset(&mh, 0, sizeof(mh));
	mh.msg_name = &ss;
	mh.msg_namelen = len;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;

	if (!strcmp(argv[1], "fastopen")) {
		s = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK, 0);
		if (s < 0)
			err = errno;
		else if (sendto(s, &b, 1, MSG_FASTOPEN, (struct sockaddr *)&ss, len) < 0 &&
			 errno != EINPROGRESS)
			err = errno;
	} else {
		s = socket(ss.ss_family, SOCK_DGRAM, 0);
		if (s < 0) {
			err = errno;
		} else if (!strcmp(argv[1], "sendto")) {
			if (sendto(s, &b, 1, 0, (struct sockaddr *)&ss, len) < 0)
				err = errno;
		} else if (!strcmp(argv[1], "sendmmsg")) {
			struct mmsghdr m[2];
			int n;

			memset(m, 0, sizeof(m));
			m[0].msg_hdr = mh;
			m[1].msg_hdr = mh;
			n = sendmmsg(s, m, 2, 0);
			if (n < 0)
				err = errno;
			else if (n != 2)
				err = 1000 + n; /* a partial batch */
		} else if (!strcmp(argv[1], "uring-sendmsg")) {
			err = uring_send(s, 1, &mh);
		} else if (!strcmp(argv[1], "uring-sendto")) {
			err = uring_send(s, 0, &mh);
		} else {
			fprintf(stderr, "send_probe: unknown HOW %s\n", argv[1]);
			return 2;
		}
	}
	printf("%d\n", err);
	return 0;
}

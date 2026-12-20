/* listen_probe IP PORT [udp]: socket+bind+listen, then hold briefly. With
 * `udp`, a datagram socket and its bind alone: UDP has no listen(2). Exits 3
 * when bind() fails, 4 when listen() does, 0 when it holds. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int udp = argc > 3 && strcmp(argv[3], "udp") == 0;
    int s = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[2]))};
    inet_pton(AF_INET, argv[1], &a.sin_addr);
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) return 3;
    if (!udp && listen(s, 4) < 0) return 4;
    usleep(300000);
    close(s);
    return 0;
}

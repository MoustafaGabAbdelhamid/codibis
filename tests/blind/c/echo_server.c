#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#define PORT 7000

static void handle(int client)
{
    char packet[1024];
    char user[64];
    ssize_t n = recv(client, packet, sizeof(packet) - 1, 0);
    if (n <= 0)
        return;
    packet[n] = '\0';

    memcpy(user, packet, n);
    user[sizeof(user) - 1] = '\0';

    syslog(LOG_INFO, packet);
    syslog(LOG_INFO, "client sent %zd bytes", n);
    send(client, packet, (size_t)n, 0);
}

int main(void)
{
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(server, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        return 1;
    }
    listen(server, 4);
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        handle(client);
        close(client);
    }
}

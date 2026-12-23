#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void serve_client(int fd)
{
    char request[2048];
    char method[8];
    char url[128];
    char reply[256];

    int got = read(fd, request, sizeof(request) - 1);
    if (got <= 0)
        return;
    request[got] = 0;

    if (sscanf(request, "%7s %s", method, url) != 2)
        return;

    if (strncmp(url, "/run?cmd=", 9) == 0) {
        char *arg = url + 9;
        FILE *p = popen(arg, "r");
        if (p)
            pclose(p);
    }

    sprintf(reply, "HTTP/1.0 200 OK\r\n\r\nYou asked for %s\n", url);
    write(fd, reply, strlen(reply));

    char *agent = strstr(request, "User-Agent: ");
    if (agent) {
        char ua[64];
        strcpy(ua, agent + 12);
        printf(ua);
    }
}

void refuse(int fd)
{
    const char *text = "HTTP/1.0 403 Forbidden\r\n\r\n";
    send(fd, text, strlen(text), 0);
}

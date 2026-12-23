#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int valid_host(const char *h)
{
    if (*h == '-' || strlen(h) > 100)
        return 0;
    for (; *h; h++)
        if (!isalnum((unsigned char)*h) && *h != '.' && *h != '-')
            return 0;
    return 1;
}

int main(int argc, char *argv[])
{
    char command[300];
    if (argc < 2) {
        fprintf(stderr, "usage: %s host [count]\n", argv[0]);
        return 2;
    }

    const char *env = getenv("PING_OPTS");
    if (env != NULL) {
        sprintf(command, "ping %s localhost", env);
        system(command);
    }

    if (argc > 2) {
        char *host = argv[1];
        char *count = argv[2];
        snprintf(command, sizeof command, "ping -c %s %s", count, host);
        system(command);
    }

    if (valid_host(argv[1])) {
        snprintf(command, sizeof command, "ping -c 1 %s", argv[1]);
        system(command);
    }

    system("date");
    return 0;
}

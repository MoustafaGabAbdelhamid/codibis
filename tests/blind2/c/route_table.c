#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void (*route_fn)(int fd, const char *arg);

static void reply(int fd, const char *text)
{
    write(fd, text, strlen(text));
}

static void do_status(int fd, const char *arg)
{
    (void)arg;
    system("systemctl is-active webd");
    reply(fd, "ok\n");
}

static void do_resolve(int fd, const char *arg)
{
    char cmd[256];
    snprintf(cmd, sizeof cmd, "getent hosts %s", arg);
    FILE *p = popen(cmd, "r");
    if (!p)
        return;
    char line[128];
    while (fgets(line, sizeof line, p))
        reply(fd, line);
    pclose(p);
}

static const struct {
    const char *path;
    route_fn fn;
} routes[] = { {"/status", do_status}, {"/resolve", do_resolve} };

void dispatch(int fd)
{
    char req[1024];
    char path[64];
    ssize_t n = read(fd, req, sizeof req - 1);
    if (n <= 0)
        return;
    req[n] = '\0';
    char *target = strtok(req + 4, " ?");
    char *query = strtok(NULL, " ");
    if (!target)
        return;
    strcpy(path, target);
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++)
        if (strcmp(path, routes[i].path) == 0)
            routes[i].fn(fd, query ? query : "localhost");
}

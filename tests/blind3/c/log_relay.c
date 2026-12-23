#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

struct relay {
    char host[64];
    char tag[16];
    int forward;
};

static struct relay cfg;

static void load_env(void)
{
    const char *host = getenv("RELAY_HOST");
    const char *tag = getenv("RELAY_TAG");
    if (host)
        snprintf(cfg.host, sizeof cfg.host, "%s", host);
    if (tag)
        strcpy(cfg.tag, tag);
    cfg.forward = host != NULL;
}

static void record(const char *message)
{
    syslog(LOG_NOTICE, message);
    fprintf(stderr, "%s: %s\n", cfg.tag, message);
}

static void forward(const char *message)
{
    char cmd[512];
    snprintf(cmd, sizeof cmd, "logger -n %s '%s'", cfg.host, message);
    system(cmd);
}

int main(void)
{
    char *line = NULL;
    size_t cap = 0;
    load_env();
    while (getline(&line, &cap, stdin) > 0) {
        line[strcspn(line, "\n")] = '\0';
        record(line);
        if (cfg.forward)
            forward(line);
    }
    free(line);
    system("logger relay stopped");
    return 0;
}

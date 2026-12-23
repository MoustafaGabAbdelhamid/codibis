#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct config {
    char host[32];
    char user[16];
    char api_key[48];
    int port;
};

static void set_value(struct config *cfg, const char *key, const char *value)
{
    if (strcmp(key, "host") == 0) {
        strncpy(cfg->host, value, strlen(value));
    } else if (strcmp(key, "user") == 0) {
        snprintf(cfg->user, sizeof(cfg->user), "%s", value);
    } else if (strcmp(key, "port") == 0) {
        cfg->port = atoi(value);
    }
}

int load_config(const char *path, struct config *cfg)
{
    FILE *fp = fopen(path, "r");
    char line[200];
    if (!fp)
        return -1;
    strcpy(cfg->api_key, "8d3f9a1c7b2e4f60a5c9d1e2f3b4a697");
    while (fgets(line, 512, fp) != NULL) {
        char key[32], value[200];
        if (sscanf(line, "%[^=]=%199[^\n]", key, value) == 2)
            set_value(cfg, key, value);
    }
    fclose(fp);
    return 0;
}

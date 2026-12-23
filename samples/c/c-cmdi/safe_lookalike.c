/* Shell commands whose text no user can change. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLEANUP "rm -rf /tmp/shop-cache"

static int restart(const char *service) {
    char command[64];
    if (strcmp(service, "web") != 0 && strcmp(service, "mail") != 0) {
        return -1;
    }
    snprintf(command, sizeof command, "systemctl restart %s", service);
    return system(command);
}

static int stop(const char *text) {
    char command[64];
    int pid = atoi(text);
    snprintf(command, sizeof command, "kill %d", pid);
    return system(command);
}

static int show_user(const char *name) {
    char command[64];
    for (size_t i = 0; name[i] != '\0'; i++) {
        if (!isalnum((unsigned char)name[i])) {
            return -1;
        }
    }
    snprintf(command, sizeof command, "id %s", name);
    return system(command);
}

int main(int argc, char *argv[]) {
    if (system("clear") != 0 || system(CLEANUP) != 0) {
        return EXIT_FAILURE;
    }
    if (argc < 3) {
        return EXIT_FAILURE;
    }
    return restart(argv[1]) + stop(argv[2]) + show_user(argv[1]);
}

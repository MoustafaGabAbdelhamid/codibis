/* Backup helper: the folder name becomes part of a shell command. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int archive(const char *folder) {
    char command[256];
    snprintf(command, sizeof command, "tar -czf backup.tgz %s", folder);
    return system(command);
}

int main(int argc, char *argv[]) {
    char command[256];
    char entry[128];
    FILE *list;

    if (argc < 2) {
        return EXIT_FAILURE;
    }
    snprintf(command, sizeof command, "ls -1 %s", argv[1]);
    list = popen(command, "r");
    if (list == NULL) {
        return EXIT_FAILURE;
    }
    while (fgets(entry, sizeof entry, list) != NULL) {
        printf("%s", entry);
    }
    pclose(list);
    return archive(argv[1]);
}

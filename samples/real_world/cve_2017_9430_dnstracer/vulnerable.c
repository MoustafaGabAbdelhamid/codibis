/*
 * Pattern behind CVE-2017-9430 (dnstracer up to 1.9): a long name on the
 * command line overflows a fixed buffer through strcpy(). Our own small
 * example of the pattern, not code from the project.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_MAX_LENGTH 1024

int main(int argc, char **argv) {
    char name[NAME_MAX_LENGTH];

    if (argc < 2) {
        fprintf(stderr, "usage: %s name\n", argv[0]);
        return EXIT_FAILURE;
    }
    strcpy(name, argv[1]);
    if (name[strlen(name) - 1] == '.') {
        name[strlen(name) - 1] = '\0';
    }
    printf("Tracing %s\n", name);
    return EXIT_SUCCESS;
}

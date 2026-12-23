/* The same program, but a name that does not fit is refused. */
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
    if (argv[1][0] == '\0' || strlen(argv[1]) >= sizeof name) {
        fprintf(stderr, "the name is empty or too long\n");
        return EXIT_FAILURE;
    }
    strcpy(name, argv[1]);
    if (name[strlen(name) - 1] == '.') {
        name[strlen(name) - 1] = '\0';
    }
    printf("Tracing %s\n", name);
    return EXIT_SUCCESS;
}

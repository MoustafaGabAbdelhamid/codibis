/* free() is close to every use here, but the memory is always valid. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *replace_text(char *old, const char *text) {
    free(old);
    old = malloc(strlen(text) + 1);
    if (old != NULL) {
        memcpy(old, text, strlen(text) + 1);
    }
    return old;
}

int main(int argc, char *argv[]) {
    char *line = malloc(64);
    char *title = NULL;

    if (line == NULL) {
        return EXIT_FAILURE;
    }
    if (argc < 2) {
        free(line);
        return EXIT_FAILURE;
    }
    snprintf(line, 64, "%s", argv[1]);
    title = replace_text(title, line);
    title = replace_text(title, "second title");
    if (title != NULL) {
        puts(title);
    }
    free(line);
    printf("a line has %zu bytes\n", sizeof *line * 64);
    line = title;
    if (line != NULL) {
        puts(line);
    }
    free(line);
    return EXIT_SUCCESS;
}

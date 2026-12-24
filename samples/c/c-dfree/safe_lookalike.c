/* free() appears twice for the same name, but never for the same memory. */
#include <stdio.h>
#include <stdlib.h>

struct item {
    char *name;
    char *text;
};

static void drop_item(struct item *item) {
    free(item->name);
    free(item->text);
    free(item);
}

int main(int argc, char *argv[]) {
    char *names[4];
    struct item *item = calloc(1, sizeof *item);
    char *line = malloc(80);

    if (item == NULL || line == NULL) {
        free(item);
        free(line);
        return EXIT_FAILURE;
    }
    if (argc > 1) {
        puts(argv[1]);
        free(line);
    } else {
        free(line);
    }
    for (int i = 0; i < 4; i++) {
        names[i] = malloc(16);
    }
    for (int i = 0; i < 4; i++) {
        free(names[i]);
    }
    drop_item(item);
    line = malloc(40);
    free(line);
    return EXIT_SUCCESS;
}

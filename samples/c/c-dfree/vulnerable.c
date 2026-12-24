/* Upload handling: the same memory is given back twice. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void drop_buffer(char *buffer) {
    free(buffer);
}

static int store(const char *text) {
    char *copy = malloc(64);
    int result = 0;

    if (copy == NULL) {
        return -1;
    }
    if (strlen(text) > 63) {
        free(copy);
        result = -1;
        goto cleanup;
    }
    strncpy(copy, text, 63);
cleanup:
    free(copy);
    return result;
}

int main(void) {
    char *header = malloc(32);
    char *body = malloc(32);

    if (header == NULL || body == NULL) {
        return EXIT_FAILURE;
    }
    free(header);
    free(header);
    drop_buffer(body);
    free(body);
    return store("a short text");
}

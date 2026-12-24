/* Numbers from outside that cannot leave the array. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *days[7] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};

int main(int argc, char *argv[]) {
    int letters[26] = {0};

    if (argc < 2) {
        return EXIT_FAILURE;
    }
    unsigned long number = strtoul(argv[1], NULL, 10);
    puts(days[number % 7]);
    for (int i = 1; i < argc; i++) {
        puts(argv[i]);
    }
    char *copy = malloc(strlen(argv[1]) + 1);
    if (copy == NULL) {
        return EXIT_FAILURE;
    }
    memcpy(copy, argv[1], strlen(argv[1]) + 1);
    for (size_t i = 0; copy[i] != '\0'; i++) {
        if (copy[i] >= 'a' && copy[i] <= 'z') {
            letters[copy[i] - 'a']++;
        }
    }
    free(copy);
    return letters[0] > 3;
}

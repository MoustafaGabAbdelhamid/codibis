/* Price list: every number is compared with its limits first. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PRICE_COUNT 4
#define MAX_TABLE 4096

static int prices[PRICE_COUNT] = {120, 80, 450, 35};

static int is_position(int position) {
    return position >= 0 && position < PRICE_COUNT;
}

int main(int argc, char *argv[]) {
    char line[32];
    int counts[8] = {0};

    if (argc < 3) {
        return EXIT_FAILURE;
    }
    int position = atoi(argv[1]);
    if (!is_position(position)) {
        return EXIT_FAILURE;
    }
    printf("%d\n", prices[position]);
    size_t size = strtoul(argv[2], NULL, 10);
    if (size == 0 || size > MAX_TABLE) {
        return EXIT_FAILURE;
    }
    char *table = malloc(size);
    free(table);
    if (fgets(line, sizeof line, stdin) != NULL) {
        int slot = atoi(line);
        if (slot < 0 || slot >= 8) {
            return EXIT_FAILURE;
        }
        counts[slot] = 1;
    }
    return counts[0];
}

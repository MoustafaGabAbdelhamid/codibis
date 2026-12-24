/* Price list: numbers from outside decide about memory. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PRICE_COUNT 4

static int prices[PRICE_COUNT] = {120, 80, 450, 35};

static int price_at(int position) {
    return prices[position];
}

int main(int argc, char *argv[]) {
    char line[32];
    int counts[8] = {0};

    if (argc < 3) {
        return EXIT_FAILURE;
    }
    printf("%d\n", price_at(atoi(argv[1])));
    size_t size = strtoul(argv[2], NULL, 10);
    char *table = malloc(size);
    free(table);
    if (fgets(line, sizeof line, stdin) != NULL) {
        int slot = atoi(line);
        counts[slot] = 1;
    }
    return counts[0];
}

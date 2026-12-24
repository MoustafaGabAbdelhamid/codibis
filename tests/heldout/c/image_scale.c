#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SIDE 4096

unsigned char *blank(int width, int height)
{
    return calloc((size_t)width * height, 1);
}

int scale(FILE *in)
{
    char text[32];
    int width, height;
    unsigned char *pixels, *copy;

    if (fgets(text, sizeof text, in) == NULL)
        return 1;
    width = atoi(text);
    if (fgets(text, sizeof text, in) == NULL)
        return 1;
    height = atoi(text);
    if (width <= 0 || width > MAX_SIDE || height <= 0 || height > MAX_SIDE)
        return 1;
    pixels = malloc(width * height);
    if (pixels == NULL)
        return 1;
    copy = malloc(width * height);
    if (copy == NULL) {
        free(pixels);
        return 1;
    }
    memset(pixels, 0, width * height);
    free(pixels);
    memcpy(copy, pixels, 16);
    free(copy);
    free(pixels);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        int count = atoi(argv[1]);
        int *table = malloc(count * sizeof(int));
        if (table == NULL)
            return 1;
        table[0] = 1;
        free(table);
    }
    return scale(stdin);
}

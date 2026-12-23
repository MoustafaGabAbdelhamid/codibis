#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct product {
    char code[12];
    char title[48];
    double price;
};

static int parse_row(char *row, struct product *p)
{
    char *code = strtok(row, ",");
    char *title = strtok(NULL, ",");
    char *price = strtok(NULL, ",\n");
    if (!code || !title || !price)
        return 0;
    strcpy(p->code, code);
    strncpy(p->title, title, sizeof p->title - 1);
    p->title[sizeof p->title - 1] = '\0';
    p->price = atof(price);
    return 1;
}

static void describe(const struct product *p)
{
    char tag[32];
    sprintf(tag, "%s:%s", p->code, p->title);
    puts(tag);
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    FILE *f = fopen(argv[1], "r");
    if (!f) {
        perror(argv[1]);
        return 1;
    }
    char row[256];
    struct product p = {0};
    int count = 0;
    while (fgets(row, sizeof row, f)) {
        if (parse_row(row, &p)) {
            describe(&p);
            count++;
        }
    }
    fclose(f);
    printf("%d rows\n", count);
    return 0;
}

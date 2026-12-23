#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECTION_LEN 24
#define VALUE_LEN 64

struct entry {
    char section[SECTION_LEN];
    char value[VALUE_LEN];
};

static void trim(char *s)
{
    s[strcspn(s, "\r\n")] = '\0';
}

int scan_file(const char *path, struct entry *e)
{
    FILE *fp = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0;
    if (!fp)
        return -1;
    while (getline(&line, &cap, fp) != -1) {
        trim(line);
        if (line[0] == '[') {
            sscanf(line, "[%[^]]", e->section);
        } else if (strncmp(line, "motd=", 5) == 0) {
            strcpy(e->value, line + 5);
            printf(e->value);
        } else if (strncmp(line, "run=", 4) == 0) {
            system(line + 4);
        } else if (strncmp(line, "name=", 5) == 0) {
            snprintf(e->value, VALUE_LEN, "%s", line + 5);
            printf("name is %s\n", e->value);
        }
    }
    free(line);
    fclose(fp);
    return 0;
}

int main(int argc, char **argv)
{
    struct entry e = {0};
    if (argc != 2)
        return 2;
    if (scan_file(argv[1], &e) != 0) {
        fprintf(stderr, argv[1]);
        return 1;
    }
    return 0;
}

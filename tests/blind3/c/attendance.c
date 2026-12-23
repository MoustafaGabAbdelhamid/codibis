#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_NAMES 100
#define NAME_SIZE 32

static char names[MAX_NAMES][NAME_SIZE];
static int total;

static void add_name(const char *name)
{
    if (total >= MAX_NAMES)
        return;
    strcpy(names[total], name);
    total++;
}

static void save(const char *course)
{
    char path[40];
    sprintf(path, "lists/%s.txt", course);
    FILE *out = fopen(path, "w");
    if (!out)
        return;
    for (int i = 0; i < total; i++)
        fprintf(out, "%s\n", names[i]);
    fclose(out);
}

int main(int argc, char **argv)
{
    char line[256];
    char teacher[20];
    if (argc < 2) {
        printf("usage: %s course\n", argv[0]);
        return 1;
    }
    printf("Teacher: ");
    if (scanf("%19s", teacher) != 1)
        return 1;
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = '\0';
        if (line[0])
            add_name(line);
    }
    save(argv[1]);
    char summary[64];
    snprintf(summary, sizeof summary, "%s: %d present", teacher, total);
    puts(summary);
    return 0;
}

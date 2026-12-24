#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void release(char *text)
{
    free(text);
}

char *read_line(FILE *in)
{
    char *line = malloc(256);
    if (!line)
        return NULL;
    if (fgets(line, 256, in) == NULL) {
        free(line);
        return NULL;
    }
    line[strcspn(line, "\n")] = '\0';
    return line;
}

int edit(FILE *in)
{
    char *line = read_line(in);
    if (line == NULL)
        return -1;
    if (strcmp(line, "quit") == 0) {
        release(line);
        line = NULL;
    }
    if (line != NULL)
        puts(line);
    free(line);
    return 0;
}

int show(FILE *in)
{
    char *line = read_line(in);
    if (line == NULL)
        return -1;
    release(line);
    puts(line);
    return 0;
}

int count(FILE *in)
{
    char *line = read_line(in);
    int n;
    if (line == NULL)
        return -1;
    n = (int)strlen(line);
    release(line);
    if (n == 0)
        puts("empty");
    free(line);
    return n;
}

int main(void)
{
    edit(stdin);
    show(stdin);
    return count(stdin) < 0;
}

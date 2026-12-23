#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HISTORY 10
#define WIDTH 40

static char history[HISTORY][WIDTH];
static int used;

static void remember(const char *line)
{
    memcpy(history[used % HISTORY], line, strlen(line) + 1);
    used++;
}

static void run_external(char *line)
{
    FILE *p = popen(line + 1, "r");
    if (!p)
        return;
    int c;
    while ((c = fgetc(p)) != EOF)
        putchar(c);
    pclose(p);
}

int main(void)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) > 0) {
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '!')
            run_external(line);
        else if (strncmp(line, "say ", 4) == 0)
            printf(line + 4);
        else if (strcmp(line, "cls") == 0)
            system("clear");
        else
            remember(line);
    }
    free(line);
    return 0;
}

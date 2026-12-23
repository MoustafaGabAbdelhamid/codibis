#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TITLE_MAX 32

struct track {
    char title[TITLE_MAX];
    int seconds;
    struct track *next;
};

static struct track *head;

static struct track *track_new(const char *title, int seconds)
{
    struct track *t = calloc(1, sizeof *t);
    if (!t)
        return NULL;
    strcpy(t->title, title);
    t->seconds = seconds;
    t->next = head;
    head = t;
    return t;
}

static void rename_track(struct track *t, const char *title)
{
    strncpy(t->title, title, TITLE_MAX - 1);
    t->title[TITLE_MAX - 1] = '\0';
}

int main(void)
{
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, stdin) > 0) {
        char *name = strtok(line, ";\n");
        char *len = strtok(NULL, ";\n");
        if (name && len)
            track_new(name, atoi(len));
    }
    if (head)
        rename_track(head, "latest");
    for (struct track *t = head; t; t = t->next)
        printf("%-31s %d\n", t->title, t->seconds);
    free(line);
    return 0;
}

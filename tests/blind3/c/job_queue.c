#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LABEL_MAX 40

struct job {
    char label[LABEL_MAX];
    int priority;
    struct job *next;
};

static struct job *queue;

static int push_job(const char *label, int priority)
{
    struct job *j = malloc(sizeof *j);
    if (!j)
        return -1;
    snprintf(j->label, LABEL_MAX, "%s", label);
    j->priority = priority;
    struct job **at = &queue;
    while (*at && (*at)->priority >= priority)
        at = &(*at)->next;
    j->next = *at;
    *at = j;
    return 0;
}

static void drain(void)
{
    while (queue) {
        struct job *j = queue;
        queue = j->next;
        printf("%d %s\n", j->priority, j->label);
        free(j);
    }
}

int main(void)
{
    char label[128];
    int priority;
    while (scanf("%127s %d", label, &priority) == 2) {
        if (push_job(label, priority) != 0)
            return 1;
    }
    drain();
    return 0;
}

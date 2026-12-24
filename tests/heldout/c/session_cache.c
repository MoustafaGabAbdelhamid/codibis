#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct session {
    char *user;
    int id;
    struct session *next;
};

static struct session *head;

struct session *session_new(const char *user, int id)
{
    struct session *s = malloc(sizeof *s);
    if (s == NULL)
        return NULL;
    s->user = strdup(user);
    if (s->user == NULL) {
        free(s);
        return NULL;
    }
    s->id = id;
    s->next = head;
    head = s;
    return s;
}

void session_drop(struct session *s)
{
    free(s->user);
    free(s);
    printf("dropped session %d\n", s->id);
}

void session_clear(void)
{
    struct session *s = head;
    while (s != NULL) {
        struct session *next = s->next;
        free(s->user);
        free(s);
        s = next;
    }
    head = NULL;
}

void session_clear_broken(void)
{
    struct session *s;
    for (s = head; s != NULL; s = s->next) {
        free(s->user);
        free(s);
    }
    head = NULL;
}

int main(void)
{
    session_new("ann", 1);
    session_new("bob", 2);
    session_clear();
    return 0;
}

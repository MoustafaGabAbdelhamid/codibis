/* Session list: memory is given back only when nobody needs it any more. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct session {
    char name[32];
    int is_admin;
    struct session *next;
};

static void end_session(struct session **session) {
    printf("%s left\n", (*session)->name);
    free(*session);
    *session = NULL;
}

static struct session *start_session(const char *name) {
    struct session *session = calloc(1, sizeof *session);
    if (session != NULL) {
        snprintf(session->name, sizeof session->name, "%s", name);
    }
    return session;
}

int main(void) {
    struct session *guest = start_session("guest");
    struct session *list = start_session("first");
    char *note = malloc(16);

    if (guest == NULL || list == NULL || note == NULL) {
        return EXIT_FAILURE;
    }
    if (guest->is_admin) {
        puts("welcome back");
    }
    end_session(&guest);
    while (list != NULL) {
        struct session *next = list->next;
        free(list);
        list = next;
    }
    snprintf(note, 16, "done");
    puts(note);
    free(note);
    return EXIT_SUCCESS;
}

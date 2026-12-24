/* Session list: memory is used after it was given back. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct session {
    char name[32];
    int is_admin;
    struct session *next;
};

static void end_session(struct session *session) {
    printf("%s left\n", session->name);
    free(session);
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
    end_session(guest);
    if (guest->is_admin) {
        puts("welcome back");
    }
    for (struct session *one = list; one != NULL; one = one->next) {
        free(one);
    }
    snprintf(note, 16, "done");
    free(note);
    puts(note);
    return EXIT_SUCCESS;
}

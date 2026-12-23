/* Member card printer: every copy knows the size of its destination. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct member {
    char name[32];
    char city[16];
};

static void set_name(struct member *m, const char *name) {
    snprintf(m->name, sizeof m->name, "%s", name);
}

static void greet(const char *name) {
    char line[40] = "Welcome back, ";
    strncat(line, name, sizeof line - strlen(line) - 1);
    puts(line);
}

static void print_label(const char *name, int number) {
    char label[24];
    snprintf(label, sizeof label, "%s / card %d", name, number);
    puts(label);
}

static void copy_photo(const char *photo, size_t length) {
    char buffer[256] = {0};
    if (length > sizeof buffer) {
        length = sizeof buffer;
    }
    memcpy(buffer, photo, length);
    fwrite(buffer, 1, sizeof buffer, stdout);
}

int main(int argc, char *argv[]) {
    struct member m;
    char answer[8];

    if (argc < 3) {
        return EXIT_FAILURE;
    }
    set_name(&m, argv[1]);
    printf("City: ");
    if (scanf("%15s", m.city) != 1) {
        return EXIT_FAILURE;
    }
    printf("Print the card (yes/no)? ");
    if (fgets(answer, sizeof answer, stdin) == NULL) {
        return EXIT_FAILURE;
    }
    greet(m.name);
    print_label(argv[1], argc);
    copy_photo(argv[2], strlen(argv[2]));
    return EXIT_SUCCESS;
}

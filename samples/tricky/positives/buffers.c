/* Overflows that need the sizes, not just the function name. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE 128
#define SHORT (LINE / 4)

static void off_by_one(const char *name) {
    char copy[SHORT];
    if (strlen(name) > sizeof copy) {
        return;
    }
    strcpy(copy, name);
    puts(copy);
}

static void too_wide(void) {
    char word[16];
    if (scanf("%16s", word) == 1) {
        puts(word);
    }
}

static void wrong_limit(void) {
    char small[SHORT];
    if (fgets(small, LINE, stdin) != NULL) {
        puts(small);
    }
}

static void limit_of_the_source(const char *text) {
    char copy[SHORT];
    strncpy(copy, text, strlen(text));
    copy[SHORT - 1] = '\0';
    puts(copy);
}

static void grows(void) {
    char line[LINE];
    char quoted[LINE];
    if (fgets(line, sizeof line, stdin) != NULL) {
        sprintf(quoted, "\"%s\"", line);
        puts(quoted);
    }
}

int main(int argc, char *argv[]) {
    char command[LINE];
    char *folder;

    if (argc < 2) {
        return EXIT_FAILURE;
    }
    off_by_one(argv[1]);
    too_wide();
    wrong_limit();
    limit_of_the_source(argv[1]);
    grows();
    folder = strdup(argv[1]);
    snprintf(command, sizeof command, "ls %s", folder);
    return system(command);
}

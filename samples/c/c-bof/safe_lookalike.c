/* The same risky function names, but every copy provably fits. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_SIZE 64

static void banner(void) {
    char title[NAME_SIZE];
    strcpy(title, "Shop tools");
    strcat(title, " 2.0");
    puts(title);
}

static int remember(const char *name) {
    char copy[NAME_SIZE];
    if (strlen(name) >= sizeof(copy)) {
        return -1;
    }
    strcpy(copy, name);
    return (int)strlen(copy);
}

static char *duplicate(const char *text) {
    char *copy = malloc(strlen(text) + 1);
    if (copy == NULL) {
        return NULL;
    }
    strcpy(copy, text);
    return copy;
}

static void show_total(int items, unsigned int cents) {
    char line[64];
    sprintf(line, "%d items, %u cents", items, cents);
    puts(line);
}

static void ask(void) {
    char word[16];
    char line[40];
    if (scanf("%15s", word) == 1) {
        sprintf(line, "You typed %s.", word);
        puts(line);
    }
}

int main(int argc, char *argv[]) {
    /* gets(line) and strcpy(a, b) in a comment are not code */
    banner();
    show_total(argc, 1250u);
    ask();
    if (argc > 1) {
        char *copy = duplicate(argv[1]);
        printf("%d gets(strcpy) %s\n", remember(argv[1]), copy ? copy : "");
        free(copy);
    }
    return EXIT_SUCCESS;
}

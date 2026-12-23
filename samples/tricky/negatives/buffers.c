/* Copies that are safe because of a size, a check or a dead block. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME 32
#define COMMAND "date"

struct order {
    char code[NAME];
    int amount;
};

#if 0
static void old_version(char *text) {
    char copy[4];
    strcpy(copy, text);
    gets(copy);
    system(text);
}
#endif

static int set_code(struct order *order, const char *code) {
    size_t length = strlen(code);
    if (length >= sizeof order->code) {
        return -1;
    }
    memcpy(order->code, code, length + 1);
    return 0;
}

static void clip(const char *text, size_t length) {
    char copy[NAME];
    size_t count = length < sizeof copy - 1 ? length : sizeof copy - 1;
    memcpy(copy, text, count);
    copy[count] = '\0';
    printf("%s\n", copy);
}

static void nested(void) {
    char first[8];
    char second[32];
    if (fgets(first, sizeof first, stdin) == NULL) {
        return;
    }
    strcpy(second, "value: ");
    strcat(second, first);
    printf("%.8s", second);
}

static void hint(void) {
    puts("Do not use gets(line), strcpy(a, b) or system(text).");
}

int main(int argc, char *argv[]) {
    struct order order = {{0}, argc};

    hint();
    nested();
    if (argc > 1 && set_code(&order, argv[1]) == 0) {
        clip(order.code, strlen(order.code));
    }
    return system(COMMAND);
}

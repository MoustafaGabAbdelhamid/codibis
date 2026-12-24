/* Corner Shop label printer: the corrected version. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LABEL_SIZE 48
#define SIZE_COUNT 4

struct job {
    int copies;
    struct job *next;
};

static int check_operator(void) {
    const char *password = getenv("PRINTER_PASSWORD");
    char typed[16];

    printf("Password: ");
    if (password == NULL || fgets(typed, sizeof typed, stdin) == NULL) {
        return 0;
    }
    typed[strcspn(typed, "\n")] = '\0';
    return strcmp(typed, password) == 0;
}

static void print_label(const char *product) {
    char label[LABEL_SIZE];

    snprintf(label, sizeof label, "%s", product);
    puts(label);
}

static void print_size(const char *product, int size) {
    static const int widths[SIZE_COUNT] = {30, 48, 62, 80};
    char *text;

    if (size < 0 || size >= SIZE_COUNT) {
        return;
    }
    text = malloc(200);
    if (text == NULL) {
        return;
    }
    snprintf(text, 200, "%.100s, %d mm", product, widths[size]);
    puts(text);
    free(text);
}

static void clear_queue(struct job *first) {
    while (first != NULL) {
        struct job *next = first->next;
        free(first);
        first = next;
    }
}

int main(int argc, char *argv[]) {
    struct job *queue = calloc(1, sizeof *queue);

    if (argc < 3 || !check_operator()) {
        printf("usage: label_printer product printer\n");
        return EXIT_FAILURE;
    }
    print_label(argv[1]);
    if (argc > 3) {
        print_size(argv[1], atoi(argv[3]));
    }
    printf("%s", argv[1]);
    clear_queue(queue);
    execl("/usr/bin/lp", "lp", "-d", argv[2], "label.txt", (char *)NULL);
    return EXIT_FAILURE;
}

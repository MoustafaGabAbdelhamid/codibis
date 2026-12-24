/* Corner Shop label printer: insecure on purpose. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LABEL_SIZE 48

struct job {
    int copies;
    struct job *next;
};

static int check_operator(void) {
    const char *password = "Pr1nter!42";
    char typed[16];

    printf("Password: ");
    gets(typed);
    return strcmp(typed, password) == 0;
}

static void print_label(const char *product) {
    char label[LABEL_SIZE];

    strcpy(label, product);
    puts(label);
}

static void print_size(const char *product, int size) {
    static const int widths[4] = {30, 48, 62, 80};
    char *text = malloc(200);

    if (text == NULL) {
        return;
    }
    snprintf(text, 200, "%.100s, %d mm", product, widths[size]);
    puts(text);
    free(text);
    free(text);
}

static void clear_queue(struct job *first) {
    for (struct job *job = first; job != NULL; job = job->next) {
        free(job);
    }
}

int main(int argc, char *argv[]) {
    char command[128];
    struct job *queue = calloc(1, sizeof *queue);

    if (argc < 3 || !check_operator()) {
        printf("usage: label_printer product printer\n");
        return EXIT_FAILURE;
    }
    print_label(argv[1]);
    if (argc > 3) {
        print_size(argv[1], atoi(argv[3]));
    }
    printf(argv[1]);
    clear_queue(queue);
    snprintf(command, sizeof command, "lp -d %s label.txt", argv[2]);
    return system(command);
}

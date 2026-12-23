/* Corner Shop label printer: the corrected version. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LABEL_SIZE 48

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

int main(int argc, char *argv[]) {
    if (argc < 3 || !check_operator()) {
        printf("usage: label_printer product printer\n");
        return EXIT_FAILURE;
    }
    print_label(argv[1]);
    printf("%s", argv[1]);
    execl("/usr/bin/lp", "lp", "-d", argv[2], "label.txt", (char *)NULL);
    return EXIT_FAILURE;
}

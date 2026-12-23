/* Corner Shop label printer: insecure on purpose. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LABEL_SIZE 48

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

int main(int argc, char *argv[]) {
    char command[128];

    if (argc < 3 || !check_operator()) {
        printf("usage: label_printer product printer\n");
        return EXIT_FAILURE;
    }
    print_label(argv[1]);
    printf(argv[1]);
    snprintf(command, sizeof command, "lp -d %s label.txt", argv[2]);
    return system(command);
}

/* Formats that are not written in place, but are still constant. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#define USAGE "usage: %s file\n"
#define PREFIX "[shop] "

static void log_line(const char *format, ...) {
    va_list values;
    va_start(values, format);
    vfprintf(stderr, format, values);
    va_end(values);
}

int main(int argc, char *argv[]) {
    const char *format = "%d of %d\n";

    if (argc < 2) {
        printf(USAGE, argv[0]);
        return EXIT_FAILURE;
    }
    printf(format, 1, argc);
    printf(argc > 2 ? "several files\n" : "one file\n");
    printf(PREFIX "opening %s\n", argv[1]);
    log_line("checked %s\n", argv[1]);
    fputs(argv[1], stdout);
    return EXIT_SUCCESS;
}

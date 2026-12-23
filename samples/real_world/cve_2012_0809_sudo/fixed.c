/* The program name is printed as data, and only the caller's format is used. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static void debug_message(const char *program, const char *format, ...) {
    va_list values;

    fprintf(stderr, "%s: ", program);
    va_start(values, format);
    vfprintf(stderr, format, values);
    va_end(values);
    fputc('\n', stderr);
}

int main(int argc, char *argv[]) {
    debug_message(argv[0], "started with %d arguments", argc);
    return EXIT_SUCCESS;
}

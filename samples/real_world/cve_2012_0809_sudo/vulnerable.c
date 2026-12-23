/*
 * Pattern behind CVE-2012-0809 (sudo 1.8.0 to 1.8.3p1): the program name,
 * which a local user can choose, became part of a format string. Our own small
 * example of the pattern, not code from the project.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static void debug_message(const char *program, const char *format, ...) {
    char full_format[512];
    va_list values;

    snprintf(full_format, sizeof full_format, "%s: %s\n", program, format);
    va_start(values, format);
    vfprintf(stderr, full_format, values);
    va_end(values);
}

int main(int argc, char *argv[]) {
    debug_message(argv[0], "started with %d arguments", argc);
    return EXIT_SUCCESS;
}

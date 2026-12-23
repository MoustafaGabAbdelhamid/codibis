#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char title[40] = "Daily report";

static void set_title(const char *text)
{
    snprintf(title, sizeof title, "%s", text);
}

static void warnf(const char *fmt, ...)
{
    char buf[128];
    va_list ap;
    va_start(ap, fmt);
    vsprintf(buf, fmt, ap);
    va_end(ap);
    fputs(buf, stderr);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fputs("usage: report <title> [file]\n", stderr);
        return 2;
    }
    set_title(argv[1]);
    printf("== %s ==\n", title);
    if (argc > 2) {
        FILE *f = fopen(argv[2], "r");
        if (!f) {
            warnf("cannot open %s\n", argv[2]);
            return 1;
        }
        char row[128];
        while (fgets(row, sizeof row, f))
            fputs(row, stdout);
        fclose(f);
    }
    return 0;
}

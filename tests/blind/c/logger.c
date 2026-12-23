#include <stdarg.h>
#include <stdio.h>
#include <syslog.h>
#include <time.h>

static FILE *sink;

void log_line(const char *msg)
{
    if (!sink)
        sink = stderr;
    fprintf(sink, msg);
    fputc('\n', sink);
}

void log_safe(const char *msg)
{
    fprintf(stderr, "%s\n", msg);
}

void log_sys(const char *component, const char *msg)
{
    char entry[256];
    snprintf(entry, sizeof(entry), "[%s] %s", component, msg);
    syslog(LOG_WARNING, entry);
}

void log_fmt(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

void log_banner(int verbose)
{
    const char *fmt = verbose ? "started at %ld (verbose)\n" : "started at %ld\n";
    printf(fmt, (long)time(NULL));
}

void log_debug(const char *detail)
{
    char buf[64];
    sprintf(buf, "debug: %s", detail);
    puts(buf);
}

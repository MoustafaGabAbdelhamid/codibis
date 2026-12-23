/* Log viewer: the format is always fixed text. */
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>

static void log_message(const char *message) {
    syslog(LOG_INFO, "%s", message);
}

int main(int argc, char *argv[]) {
    char line[128];
    char report[256];

    if (argc > 1) {
        printf("%s", argv[1]);
        log_message(argv[1]);
    }
    while (fgets(line, sizeof line, stdin) != NULL) {
        snprintf(report, sizeof report, "line: %s", line);
        fprintf(stderr, "%s", report);
    }
    return EXIT_SUCCESS;
}

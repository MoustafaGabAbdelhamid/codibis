/*
 * Pattern behind CVE-2023-1389 (TP-Link Archer AX21 before 1.1.4 Build
 * 20230219): the country field of a web form reached popen(). Our own small
 * example of the pattern, not code from the project.
 */
#include <stdio.h>
#include <stdlib.h>

static int write_country(const char *country) {
    char command[256];
    FILE *output;

    snprintf(command, sizeof command, "uci set wireless.country=%s", country);
    output = popen(command, "r");
    if (output == NULL) {
        return -1;
    }
    return pclose(output);
}

int main(void) {
    const char *country = getenv("QUERY_COUNTRY");
    char log_command[256];

    if (country == NULL) {
        return EXIT_FAILURE;
    }
    snprintf(log_command, sizeof log_command, "logger country=%s", country);
    system(log_command);
    return write_country(country);
}

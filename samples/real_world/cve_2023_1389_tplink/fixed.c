/* Only two capital letters are accepted, and no shell is involved. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int write_country(const char *country) {
    char setting[64];

    snprintf(setting, sizeof setting, "wireless.country=%s", country);
    return execl("/sbin/uci", "uci", "set", setting, (char *)NULL);
}

int main(void) {
    const char *country = getenv("QUERY_COUNTRY");

    if (country == NULL || strlen(country) != 2) {
        return EXIT_FAILURE;
    }
    if (!isupper((unsigned char)country[0]) || !isupper((unsigned char)country[1])) {
        return EXIT_FAILURE;
    }
    return write_country(country);
}

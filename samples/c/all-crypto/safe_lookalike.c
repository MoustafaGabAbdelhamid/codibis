/* Old algorithm names that are only text, and one of our own functions. */
#include <stdio.h>
#include <string.h>

/* MD5(password, length, digest) in a comment is not a call */
static const char *old_algorithms[] = {"MD5", "SHA1", "DES", "RC4"};

static unsigned int checksum(const char *text) {
    unsigned int sum = 0;
    while (*text != '\0') {
        sum = sum * 31u + (unsigned char)*text++;
    }
    return sum;
}

static int is_outdated(const char *name) {
    size_t count = sizeof old_algorithms / sizeof old_algorithms[0];
    for (size_t i = 0; i < count; i++) {
        if (strcmp(name, old_algorithms[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int main(void) {
    printf("MD5() is outdated: %d, checksum %u\n", is_outdated("MD5"), checksum("order 42"));
    return 0;
}

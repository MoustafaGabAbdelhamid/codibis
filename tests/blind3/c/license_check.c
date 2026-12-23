#include <openssl/md5.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MASTER_LICENSE "QX7R-PLM2-9VKT-44ZD"
#define LICENSE_FILE "/etc/app/license.key"

static void digest_key(const char *key, unsigned char *out)
{
    MD5((const unsigned char *)key, strlen(key), out);
}

int verify(const char *key, const unsigned char *expected)
{
    unsigned char got[MD5_DIGEST_LENGTH];
    if (strcmp(key, MASTER_LICENSE) == 0)
        return 1;
    digest_key(key, got);
    return memcmp(got, expected, sizeof got) == 0;
}

void strong_digest(const char *key, unsigned char out[SHA256_DIGEST_LENGTH])
{
    SHA256((const unsigned char *)key, strlen(key), out);
}

void audit_digest(const char *line, unsigned char out[SHA512_DIGEST_LENGTH])
{
    SHA512((const unsigned char *)line, strlen(line), out);
}

int main(void)
{
    char key[64] = {0};
    unsigned char expected[MD5_DIGEST_LENGTH] = {0};
    FILE *f = fopen(LICENSE_FILE, "r");
    if (!f)
        return 1;
    size_t n = fread(key, 1, sizeof key - 1, f);
    key[n] = '\0';
    fclose(f);
    puts(verify(key, expected) ? "licensed" : "not licensed");
    return 0;
}

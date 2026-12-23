#include <openssl/md5.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *ADMIN_PASSWORD = "R7v!qZ2m#Lp9";
#define PROMPT_PASSWORD "Enter password: "

int check_admin(const char *attempt)
{
    return strcmp(attempt, ADMIN_PASSWORD) == 0;
}

void hash_password(const char *pw, unsigned char out[MD5_DIGEST_LENGTH])
{
    MD5((const unsigned char *)pw, strlen(pw), out);
}

void session_token(const char *seed, unsigned char out[SHA_DIGEST_LENGTH])
{
    SHA1((const unsigned char *)seed, strlen(seed), out);
}

void better_hash(const char *data, unsigned char out[SHA256_DIGEST_LENGTH])
{
    SHA256((const unsigned char *)data, strlen(data), out);
}

int main(void)
{
    char attempt[64];
    printf(PROMPT_PASSWORD);
    if (!fgets(attempt, sizeof attempt, stdin))
        return 1;
    attempt[strcspn(attempt, "\n")] = '\0';
    const char *db_pass = getenv("DB_PASSWORD");
    if (db_pass == NULL)
        db_pass = "";
    puts(check_admin(attempt) ? "ok" : "denied");
    return 0;
}

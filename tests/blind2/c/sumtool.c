#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

typedef const EVP_MD *(*md_factory)(void);

static int digest_with(md_factory make, const void *data, size_t len, unsigned char *out)
{
    unsigned int outlen = 0;
    return EVP_Digest(data, len, out, &outlen, make(), NULL);
}

int token_for(const char *user, unsigned char *out)
{
    return digest_with(EVP_md5, user, strlen(user), out);
}

int content_id(const void *data, size_t len, unsigned char *out)
{
    return digest_with(EVP_sha256, data, len, out);
}

void signature(const unsigned char *msg, size_t len, unsigned char out[SHA_DIGEST_LENGTH])
{
    SHA1(msg, len, out);
}

void request_mac(const unsigned char *key, int keylen, const unsigned char *msg, size_t len,
                 unsigned char *out, unsigned int *outlen)
{
    HMAC(EVP_sha1(), key, keylen, msg, len, out, outlen);
}

void strong_sum(const unsigned char *msg, size_t len, unsigned char out[SHA512_DIGEST_LENGTH])
{
    SHA512(msg, len, out);
}

void print_hex(const unsigned char *d, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", d[i]);
    putchar('\n');
}

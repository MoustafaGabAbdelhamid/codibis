#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *signing_secret = "bravo-kestrel-signing-6620";

struct header {
    uint32_t magic;
    uint32_t length;
};

void sign_image(const unsigned char *img, size_t len, unsigned char out[SHA_DIGEST_LENGTH])
{
    SHA_CTX c;
    SHA1_Init(&c);
    SHA1_Update(&c, signing_secret, strlen(signing_secret));
    SHA1_Update(&c, img, len);
    SHA1_Final(out, &c);
}

int encrypt_image(EVP_CIPHER_CTX *ctx, const unsigned char *key)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key, NULL);
}

int encrypt_image_cbc(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
}

int read_image(FILE *f, unsigned char *dst, size_t cap)
{
    struct header h;
    if (fread(&h, sizeof h, 1, f) != 1)
        return -1;
    if (h.length > cap)
        return -1;
    return fread(dst, 1, h.length, f) == h.length ? 0 : -1;
}

int load_boot_block(FILE *f)
{
    unsigned char block[512];
    struct header h;
    if (fread(&h, sizeof h, 1, f) != 1)
        return -1;
    if (fread(block, 1, h.length, f) != h.length)
        return -1;
    return block[0];
}

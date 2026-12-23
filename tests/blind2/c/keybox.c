#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNLOCK_PHRASE "granite-otter-5931!"
#define PHRASE_ENV "KEYBOX_PHRASE"

static const unsigned char pad_key[16] = { 0x5a, 0x1f, 0xc3, 0x88, 0x02, 0x9d, 0x4e, 0x71, 0xb6, 0x2a, 0xee, 0x13, 0x67, 0xf0, 0x3c, 0xa9 };

int keybox_unlock(const char *given)
{
    const char *want = getenv(PHRASE_ENV);
    if (!want)
        want = UNLOCK_PHRASE;
    return strcmp(given, want) == 0;
}

int keybox_seal(EVP_CIPHER_CTX *ctx)
{
    return EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, pad_key, NULL);
}

int keybox_seal_fast(EVP_CIPHER_CTX *ctx)
{
    return EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, pad_key, NULL);
}

int keybox_seal_new(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *nonce)
{
    return EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce);
}

int main(void)
{
    char entry[64];
    if (scanf("%63s", entry) != 1)
        return 1;
    puts(keybox_unlock(entry) ? "open" : "locked");
    return 0;
}

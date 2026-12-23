#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rc4.h>
#include <string.h>

void encrypt_block(const_DES_cblock *in, DES_cblock *out, DES_key_schedule *ks)
{
    DES_ecb_encrypt(in, out, ks, DES_ENCRYPT);
}

void scramble(const unsigned char *key, size_t keylen, unsigned char *buf, size_t len)
{
    RC4_KEY rk;
    RC4_set_key(&rk, (int)keylen, key);
    RC4(&rk, len, buf, buf);
}

int encrypt_session(EVP_CIPHER_CTX *ctx, const unsigned char *key)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
}

int encrypt_modern(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

void sign_message(const unsigned char *msg, size_t len, unsigned char sig[16])
{
    MD5_CTX c;
    MD5_Init(&c);
    MD5_Update(&c, msg, len);
    MD5_Final(sig, &c);
}

void wipe(char *secret_text)
{
    memset(secret_text, 0, strlen(secret_text));
}

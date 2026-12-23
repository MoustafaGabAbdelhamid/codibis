/* Password store and backup encryption with broken algorithms. */
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <string.h>

void hash_password(const char *password, unsigned char digest[MD5_DIGEST_LENGTH]) {
    MD5((const unsigned char *)password, strlen(password), digest);
}

void sign_token(const char *token, unsigned char digest[SHA_DIGEST_LENGTH]) {
    SHA1((const unsigned char *)token, strlen(token), digest);
}

int start_backup(EVP_CIPHER_CTX *context, const unsigned char *key) {
    return EVP_EncryptInit_ex(context, EVP_aes_128_ecb(), NULL, key, NULL);
}

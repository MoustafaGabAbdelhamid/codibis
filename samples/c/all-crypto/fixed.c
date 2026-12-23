/* Password store and backup encryption with current algorithms. */
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <string.h>

int hash_password(const char *password, const unsigned char salt[16], unsigned char key[32]) {
    return PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, 16, 600000, EVP_sha256(), 32, key);
}

void sign_token(const char *token, unsigned char digest[SHA256_DIGEST_LENGTH]) {
    SHA256((const unsigned char *)token, strlen(token), digest);
}

int start_backup(EVP_CIPHER_CTX *context, const unsigned char *key, const unsigned char *nonce) {
    return EVP_EncryptInit_ex(context, EVP_aes_256_gcm(), NULL, key, nonce);
}

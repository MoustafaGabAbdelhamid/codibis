/* Names that sound like credentials, values that are not. */
#include <stdio.h>
#include <stdlib.h>

#define PASSWORD_FILE "/etc/shop/password.txt"
#define TOKEN_HEADER "X-Shop-Token"
#define SECRET_ENV "SHOP_SECRET"

static const char *password_prompt = "Password: ";
static const char *password_help = "Use at least 12 characters.";

int main(void) {
    const char *password = getenv("SHOP_PASSWORD");
    const char *token = "";
    printf("%s%s%s%s", password_prompt, password_help, PASSWORD_FILE, TOKEN_HEADER);
    printf("%s%s%s\n", password ? "set" : "missing", token, SECRET_ENV);
    return 0;
}

/* Database client with its credentials in the program file. */
#include <stdio.h>
#include <string.h>

#define API_KEY "sk_live_EXAMPLE_77c1d2e3"

static const char *db_password = "Blu3Lamp42";

static int is_admin(const char *password) {
    return strcmp(password, "Adm1n!2024") == 0;
}

int main(void) {
    const char *token = "tok-9f8a7b6c5d4e";
    printf("%zu %zu %zu\n", strlen(API_KEY), strlen(db_password), strlen(token));
    return is_admin("guest");
}

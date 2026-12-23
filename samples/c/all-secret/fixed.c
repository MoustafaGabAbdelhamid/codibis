/* Database client that reads its credentials from the environment. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *setting(const char *name) {
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set\n", name);
        exit(EXIT_FAILURE);
    }
    return value;
}

static int is_admin(const char *password) {
    return strcmp(password, setting("SHOP_ADMIN_PASSWORD")) == 0;
}

int main(void) {
    const char *db_password = setting("SHOP_DB_PASSWORD");
    const char *token = setting("SHOP_TOKEN");
    printf("%zu %zu\n", strlen(db_password), strlen(token));
    return is_admin("guest");
}

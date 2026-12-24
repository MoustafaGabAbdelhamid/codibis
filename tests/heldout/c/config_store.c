#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct config {
    char *path;
    char *theme;
};

static char *copy_text(const char *text)
{
    size_t size = strlen(text) + 1;
    char *copy = malloc(size);
    if (copy)
        memcpy(copy, text, size);
    return copy;
}

void config_free(struct config *c)
{
    if (!c)
        return;
    free(c->path);
    free(c->theme);
    free(c);
}

int config_set_theme(struct config *c, const char *theme)
{
    char *fresh = copy_text(theme);
    if (!fresh)
        return -1;
    free(c->theme);
    c->theme = fresh;
    return printf("theme %s\n", c->theme);
}

int config_grow(struct config *c, size_t extra)
{
    char *bigger = realloc(c->path, strlen(c->path) + extra + 1);
    if (!bigger) {
        free(c->path);
        c->path = NULL;
        return -1;
    }
    c->path = bigger;
    return 0;
}

char *config_theme_name(struct config *c)
{
    char *name = c->theme;
    free(c->theme);
    c->theme = NULL;
    return name;
}

int main(void)
{
    struct config *c = calloc(1, sizeof *c);
    if (!c)
        return 1;
    c->path = copy_text("/etc/demo");
    c->theme = copy_text("dark");
    config_set_theme(c, "light");
    config_free(c);
    config_free(c);
    return 0;
}

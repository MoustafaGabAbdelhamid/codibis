#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_CAP 64

struct blob {
    char name[NAME_CAP];
    uint8_t *data;
    uint32_t size;
};

int blob_load(const char *path, struct blob *b)
{
    int rc = -1;
    uint32_t name_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    if (fread(&name_len, sizeof name_len, 1, f) != 1)
        goto out;
    if (fread(b->name, 1, name_len, f) != name_len)
        goto out;
    if (fread(&b->size, sizeof b->size, 1, f) != 1)
        goto out;
    if (b->size > (1u << 20))
        goto out;
    b->data = malloc(b->size);
    if (!b->data)
        goto out;
    if (fread(b->data, 1, b->size, f) != b->size) {
        free(b->data);
        b->data = NULL;
        goto out;
    }
    rc = 0;
out:
    fclose(f);
    return rc;
}

void blob_banner(const struct blob *b, const char *fmt)
{
    char head[NAME_CAP + 16];
    snprintf(head, sizeof head, "blob %.63s", b->name);
    fprintf(stdout, fmt, head);
}

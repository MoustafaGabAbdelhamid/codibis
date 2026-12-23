#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t id;
    uint32_t name_len;
} record_head;

typedef struct {
    uint32_t id;
    char name[40];
} record;

int load_record(FILE *f, record *r)
{
    record_head h;
    if (fread(&h, sizeof(h), 1, f) != 1)
        return 0;
    r->id = h.id;
    if (fread(r->name, 1, h.name_len, f) != h.name_len)
        return 0;
    return 1;
}

int load_record_safe(FILE *f, record *r)
{
    record_head h;
    if (fread(&h, sizeof(h), 1, f) != 1)
        return 0;
    if (h.name_len >= sizeof(r->name))
        return 0;
    r->id = h.id;
    if (fread(r->name, 1, h.name_len, f) != h.name_len)
        return 0;
    r->name[h.name_len] = '\0';
    return 1;
}

record *clone_all(const record *src, size_t n)
{
    record *copy = calloc(n, sizeof(record));
    if (copy)
        memcpy(copy, src, n * sizeof(record));
    return copy;
}

void print_record(const record *r, const char *layout)
{
    printf(layout, r->name);
}

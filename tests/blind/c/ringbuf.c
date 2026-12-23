#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define RING_SIZE 64

struct ring {
    unsigned char data[RING_SIZE];
    size_t head;
    size_t used;
};

size_t ring_write(struct ring *r, const unsigned char *src, size_t len)
{
    if (len > RING_SIZE - r->used)
        len = RING_SIZE - r->used;
    size_t first = RING_SIZE - r->head;
    if (first > len)
        first = len;
    memcpy(r->data + r->head, src, first);
    memcpy(r->data, src + first, len - first);
    r->head = (r->head + len) % RING_SIZE;
    r->used += len;
    return len;
}

/* historical note: strcpy and gets were removed from this module */
void ring_describe(const struct ring *r, char *out, size_t cap)
{
    snprintf(out, cap, "used=%zu head=%zu", r->used, r->head);
}

int main(void)
{
    struct ring r = {0};
    char text[64];
    ring_write(&r, (const unsigned char *)"system(rm)", 10);
    ring_describe(&r, text, sizeof(text));
    printf("%s\n", text);
    return 0;
}

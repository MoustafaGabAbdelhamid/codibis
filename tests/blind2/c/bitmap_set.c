#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BITS 256
#define WORDS (BITS / 32)

typedef struct {
    uint32_t w[WORDS];
} bitset;

static void bs_set(bitset *b, unsigned i)
{
    if (i < BITS)
        b->w[i / 32] |= 1u << (i % 32);
}

static void bs_copy(bitset *dst, const bitset *src)
{
    memcpy(dst->w, src->w, sizeof dst->w);
}

static void bs_describe(const bitset *b, char *out, size_t cap)
{
    size_t off = 0;
    for (unsigned i = 0; i < WORDS && off < cap; i++) {
        int n = snprintf(out + off, cap - off, "%08x", (unsigned)b->w[i]);
        if (n < 0)
            break;
        off += (size_t)n;
    }
}

int main(void)
{
    bitset a = {{0}}, b;
    char text[128];
    for (unsigned i = 0; i < BITS; i += 7)
        bs_set(&a, i);
    bs_copy(&b, &a);
    bs_describe(&b, text, sizeof text);
    printf("%s\n", text);
    return 0;
}

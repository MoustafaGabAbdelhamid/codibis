#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#define SLOT_SIZE 128
#define SLOT_COUNT 8

struct spool {
    uint8_t slot[SLOT_COUNT][SLOT_SIZE];
    unsigned head;
};

int spool_recv(struct spool *s, int sock)
{
    uint8_t wire[2048];
    ssize_t got = recv(sock, wire, sizeof wire, 0);
    if (got <= 0)
        return -1;
    memcpy(s->slot[s->head], wire, (size_t)got);
    s->head = (s->head + 1) % SLOT_COUNT;
    return 0;
}

int spool_put(struct spool *s, const uint8_t *data, size_t len)
{
    if (len > SLOT_SIZE)
        len = SLOT_SIZE;
    memcpy(s->slot[s->head], data, len);
    s->head = (s->head + 1) % SLOT_COUNT;
    return (int)len;
}

int spool_direct(struct spool *s, int sock)
{
    ssize_t got = recv(sock, s->slot[s->head], 512, 0);
    return got > 0 ? 0 : -1;
}

void spool_peek(const struct spool *s, uint8_t out[SLOT_SIZE])
{
    memcpy(out, s->slot[s->head % SLOT_COUNT], SLOT_SIZE);
}

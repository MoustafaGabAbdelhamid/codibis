#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

struct packet {
    size_t length;
    unsigned char *data;
};

struct queue {
    struct packet *slots[32];
    int used;
};

int queue_push(struct queue *q, struct packet *p)
{
    if (q->used >= 32) {
        free(p->data);
        free(p);
        return -1;
    }
    q->slots[q->used++] = p;
    return 0;
}

int receive(int fd, struct queue *q)
{
    uint32_t size;
    struct packet *p;

    if (recv(fd, &size, sizeof size, 0) != sizeof size)
        return -1;
    p = malloc(sizeof *p);
    if (p == NULL)
        return -1;
    p->data = malloc(size);
    if (p->data == NULL) {
        free(p);
        return -1;
    }
    p->length = size;
    if (recv(fd, p->data, size, 0) < 0) {
        free(p->data);
        free(p);
        return -1;
    }
    return queue_push(q, p);
}

int receive_limited(int fd, struct queue *q)
{
    uint32_t size;
    unsigned char *data;

    if (recv(fd, &size, sizeof size, 0) != sizeof size)
        return -1;
    if (size > 1500)
        return -1;
    data = malloc(size);
    if (data == NULL)
        return -1;
    if (recv(fd, data, size, 0) < 0) {
        free(data);
        goto failed;
    }
    q->used += data[0] != 0;
    free(data);
    return 0;
failed:
    return -1;
}

void queue_reset(struct queue *q)
{
    int failed = 0;
    for (int i = 0; i < q->used; i++) {
        struct packet *p = q->slots[i];
        free(p->data);
        if (p->length == 0)
            failed++;
        free(p);
    }
    q->used = failed;
}

void packet_retry(struct packet *p, int error)
{
    if (error) {
        free(p->data);
    }
    memset(p->data, 0, p->length);
}

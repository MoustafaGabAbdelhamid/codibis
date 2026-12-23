#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define MAX_BODY 128

struct header {
    uint8_t type;
    uint8_t flags;
    uint16_t length;
};

struct message {
    struct header hdr;
    char body[MAX_BODY];
};

int parse_checked(const uint8_t *buf, size_t len, struct message *out)
{
    if (len < sizeof(struct header))
        return -1;
    memcpy(&out->hdr, buf, sizeof(struct header));
    size_t body = out->hdr.length;
    if (body > MAX_BODY || body > len - sizeof(struct header))
        return -1;
    memcpy(out->body, buf + sizeof(struct header), body);
    return 0;
}

int parse_fast(const uint8_t *buf, struct message *out)
{
    struct header h;
    memcpy(&h, buf, sizeof(h));
    size_t want = h.length;
    memcpy(out->body, buf + sizeof(h), want);
    out->hdr = h;
    return 0;
}

int read_message(int fd, struct message *msg)
{
    if (read(fd, &msg->hdr, sizeof(msg->hdr)) != (ssize_t)sizeof(msg->hdr))
        return -1;
    int size = msg->hdr.length;
    if (read(fd, msg->body, size) != size)
        return -1;
    return 0;
}

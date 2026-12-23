#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define KEY_LEN 16
#define VAL_LEN 64

struct slot {
    char key[KEY_LEN];
    char val[VAL_LEN];
};

static struct slot table[32];
static int used;

static void put(const char *key, const char *val)
{
    if (used == 32)
        return;
    strcpy(table[used].key, key);
    snprintf(table[used].val, VAL_LEN, "%s", val);
    used++;
}

static void serve(int fd)
{
    char buf[512];
    char echo[64];
    ssize_t n = recv(fd, buf, sizeof buf - 1, 0);
    if (n <= 0)
        return;
    buf[n] = '\0';
    char *cmd = strtok(buf, " \r\n");
    char *key = strtok(NULL, " \r\n");
    char *val = strtok(NULL, "\r\n");
    if (cmd && key && val && strcmp(cmd, "SET") == 0) {
        put(key, val);
    } else if (cmd && key && strcmp(cmd, "ECHO") == 0) {
        strncpy(echo, key, strlen(key) + 1);
        char reply[96];
        snprintf(reply, sizeof reply, echo);
        write(fd, reply, strlen(reply));
    } else if (cmd) {
        fprintf(stderr, "bad command %s\n", cmd);
    }
}

int main(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(6390);
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0 || listen(s, 8) < 0)
        return 1;
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c >= 0) {
            serve(c);
            close(c);
        }
    }
}

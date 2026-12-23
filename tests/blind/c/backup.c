#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define SFTP_PASSWORD "Vq8$kLm2!nRt5"

static const char *targets[] = {"/etc", "/home", "/var/www"};

static int run(const char *cmd)
{
    return system(cmd);
}

static void usage(void)
{
    puts("backup [-d dest]   (runs tar via system())");
}

int main(int argc, char **argv)
{
    const char *dest = "/mnt/backup";
    int opt;
    while ((opt = getopt(argc, argv, "d:h")) != -1) {
        if (opt == 'd')
            dest = optarg;
        else {
            usage();
            return 0;
        }
    }
    for (int i = 0; i < 3; i++) {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "tar -czf %s/part%d.tgz %s", dest, i, targets[i]);
        if (run(cmd) != 0)
            fprintf(stderr, "failed: %s\n", targets[i]);
    }
    execlp("sshpass", "sshpass", "-p", SFTP_PASSWORD, "sftp", "backup@nas", (char *)NULL);
    return 1;
}

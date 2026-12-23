/* Backup helper: programs get their arguments directly, without a shell. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(char *const arguments[]) {
    int status = 0;
    pid_t child = fork();
    if (child < 0) {
        return -1;
    }
    if (child == 0) {
        execv(arguments[0], arguments);
        _exit(127);
    }
    waitpid(child, &status, 0);
    return status;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        return EXIT_FAILURE;
    }
    char *list[] = {"/bin/ls", "-1", "--", argv[1], NULL};
    char *archive[] = {"/bin/tar", "-czf", "backup.tgz", "--", argv[1], NULL};
    if (run(list) != 0) {
        return EXIT_FAILURE;
    }
    return run(archive);
}

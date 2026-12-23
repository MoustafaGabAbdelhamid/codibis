#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* helpers used by the sync scripts */

int compress_file(const char *path)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "gzip -f %s", path);
    return system(cmd);
}

void show_disk(void)
{
    system("df -h");
}

FILE *list_dir(const char *dir)
{
    char command[256] = "ls -l ";
    strncat(command, dir, sizeof(command) - strlen(command) - 1);
    return popen(command, "r");
}

char *join_path(const char *a, const char *b)
{
    size_t need = strlen(a) + strlen(b) + 2;
    char *out = malloc(need);
    if (!out)
        return NULL;
    sprintf(out, "%s/%s", a, b);
    return out;
}

int copy_name(const char *src, char *dst, size_t cap)
{
    if (strlen(src) >= cap)
        return -1;
    strcpy(dst, src);
    return 0;
}

void build_backup_name(const char *src)
{
    char name[48];
    strcpy(name, src);
    strcat(name, ".bak");
    puts(name);
}

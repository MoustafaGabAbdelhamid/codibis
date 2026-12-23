#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void make_thumb(const char *dir, const char *file)
{
    char cmd[600];
    snprintf(cmd, sizeof cmd, "convert %s/%s -resize 128 thumb_%s", dir, file, file);
    system(cmd);
}

static int is_jpeg(const char *file)
{
    const char *dot = strrchr(file, '.');
    return dot && strcmp(dot, ".jpg") == 0;
}

int main(int argc, char **argv)
{
    char prefix[16];
    char target[256];
    if (argc < 3) {
        fputs("usage: photo_rename dir prefix\n", stderr);
        return 2;
    }
    strcpy(prefix, argv[2]);
    DIR *d = opendir(argv[1]);
    if (!d)
        return 1;
    struct dirent *e;
    int index = 0;
    while ((e = readdir(d)) != NULL) {
        if (!is_jpeg(e->d_name))
            continue;
        snprintf(target, sizeof target, "%s_%04d.jpg", prefix, index++);
        printf("%s -> %s\n", e->d_name, target);
        make_thumb(argv[1], e->d_name);
    }
    closedir(d);
    system("sync");
    return 0;
}

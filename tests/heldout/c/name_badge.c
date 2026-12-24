#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME 24

static void copy_name(char *out, const char *in)
{
    strcpy(out, in);
}

static void copy_checked(char *out, size_t size, const char *in)
{
    if (strlen(in) >= size)
        return;
    strcpy(out, in);
}

static void greet(const char *text)
{
    printf(text);
}

static void title(const char *text)
{
    printf(text);
}

static void print_file(const char *name)
{
    char command[128];
    snprintf(command, sizeof command, "lpr %s", name);
    system(command);
}

static void beep(int times)
{
    char command[64];
    snprintf(command, sizeof command, "beep -r %d", times);
    system(command);
}

int main(int argc, char *argv[])
{
    char name[NAME];
    char town[NAME] = "";
    if (argc < 4)
        return 1;
    title("Badge printer\n");
    copy_name(name, argv[1]);
    copy_checked(town, sizeof town, argv[2]);
    greet(argv[1]);
    print_file(argv[3]);
    beep(2);
    printf("%s %s\n", name, town);
    return 0;
}

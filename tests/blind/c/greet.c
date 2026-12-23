#include <stdio.h>
#include <string.h>

/* small exercise: greet the user */
void greet(const char *who)
{
    char line[32];
    strcpy(line, "Hello, ");
    strcat(line, who);
    puts(line);
}

int main(int argc, char **argv)
{
    char name[64];
    char city[40];

    printf("Your name? ");
    if (scanf("%63s", name) != 1)
        return 1;
    printf("Your city? ");
    if (scanf("%s", city) != 1)
        return 1;
    greet(name);
    printf(city);
    printf("\n");
    if (argc > 1) {
        char first[16];
        strncpy(first, argv[1], sizeof(first) - 1);
        first[sizeof(first) - 1] = '\0';
        printf("%s\n", first);
    }
    return 0;
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *db_password = "Walnut!River#73";
static const char *prompt = "Password: ";

static void backup_table(void)
{
    char table[32];
    char cmd[256];
    printf("table: ");
    if (scanf("%31s", table) != 1)
        return;
    sprintf(cmd, "mysqldump -p'%s' shop %s > dump.sql", db_password, table);
    system(cmd);
}

static void show_file(void)
{
    char file[64];
    char cmd[96];
    printf("file: ");
    gets(file);
    strcpy(cmd, "cat reports/");
    strcat(cmd, file);
    FILE *p = popen(cmd, "r");
    if (p)
        pclose(p);
}

static void banner(const char *user)
{
    char text[64];
    snprintf(text, sizeof text, "Welcome %s\n", user);
    printf(text);
}

int main(void)
{
    const char *user = getenv("USER");
    banner(user ? user : "admin");
    fputs(prompt, stdout);
    int choice = getchar() - '0';
    getchar();
    if (choice == 1)
        backup_table();
    else if (choice == 2)
        show_file();
    else
        system("clear");
    return 0;
}

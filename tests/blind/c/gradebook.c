#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_LEN 24
#define MAX_STUDENTS 50

struct student {
    char name[NAME_LEN];
    int score;
};

static struct student roster[MAX_STUDENTS];
static int count;

static void add_student(const char *name, int score)
{
    if (count >= MAX_STUDENTS)
        return;
    sprintf(roster[count].name, "%s", name);
    roster[count].score = score;
    count++;
}

static void read_note(void)
{
    char note[80];
    printf("note: ");
    gets(note);
    fputs(note, stdout);
}

int main(void)
{
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        char who[256];
        int score;
        if (sscanf(line, "%255s %d", who, &score) == 2)
            add_student(who, score);
    }
    for (int i = 0; i < count; i++) {
        char row[64];
        sprintf(row, "%d: %d", i, roster[i].score);
        puts(row);
    }
    read_note();
    return 0;
}

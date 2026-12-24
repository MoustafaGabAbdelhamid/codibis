#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COLUMNS 16

int read_number(const char *prompt)
{
    char line[32];
    printf("%s: ", prompt);
    if (!fgets(line, sizeof line, stdin))
        return 0;
    return (int)strtol(line, NULL, 10);
}

double average(void)
{
    int count = read_number("count");
    double sum = 0;
    double *values;
    if (count < 1 || count > 1000)
        return 0;
    values = malloc(count * sizeof *values);
    if (!values)
        return 0;
    for (int i = 0; i < count; i++) {
        values[i] = read_number("value");
        sum += values[i];
    }
    free(values);
    return sum / count;
}

int column(void)
{
    static int widths[COLUMNS];
    int which = read_number("column");
    if (which < COLUMNS)
        return widths[which];
    return 0;
}

char *row(void)
{
    int length = read_number("length");
    char *text = malloc(length + 1);
    if (!text)
        return NULL;
    memset(text, ' ', 1);
    return text;
}

int main(void)
{
    char *text;
    printf("%f %d\n", average(), column());
    text = row();
    free(text);
    return 0;
}

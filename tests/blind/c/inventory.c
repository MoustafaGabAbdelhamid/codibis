#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS 16

struct item {
    char label[20];
    int qty;
};

static struct item shelf[SLOTS];

static void rename_item(int slot, const char *label)
{
    if (slot < 0 || slot >= SLOTS)
        return;
    size_t len = strlen(label);
    if (len > sizeof(shelf[slot].label) - 1)
        len = sizeof(shelf[slot].label) - 1;
    memcpy(shelf[slot].label, label, len);
    shelf[slot].label[len] = '\0';
}

static void describe(const struct item *it)
{
    char summary[48];
    char *p = summary;
    sprintf(p, "%s x%d", it->label, it->qty);
    puts(summary);
}

static void import_line(const char *line)
{
    char copy[40];
    const char *comma = strchr(line, ',');
    if (!comma)
        return;
    size_t n = (size_t)(comma - line);
    memcpy(copy, line, n);
    copy[n] = '\0';
    rename_item(atoi(comma + 1), copy);
}

int main(void)
{
    char input[512];
    while (fgets(input, sizeof input, stdin))
        import_line(input);
    for (int i = 0; i < SLOTS; ++i)
        describe(&shelf[i]);
    return 0;
}

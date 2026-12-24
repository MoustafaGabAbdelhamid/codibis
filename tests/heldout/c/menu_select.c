#include <stdio.h>
#include <stdlib.h>

static const char *items[] = {"open", "save", "close", "quit"};
static int prices[8] = {3, 5, 8, 2, 9, 4, 7, 1};

static int ask(void)
{
    int choice = 0;
    if (scanf("%d", &choice) != 1)
        return -1;
    return choice;
}

void show_item(void)
{
    int choice = ask();
    if (choice < 0 || choice >= 4) {
        puts("no such entry");
        return;
    }
    puts(items[choice]);
}

void show_price(void)
{
    int choice = ask();
    printf("%d\n", prices[choice]);
}

void set_price(void)
{
    int slot, value;
    if (scanf("%d %d", &slot, &value) != 2)
        return;
    prices[slot] = value;
}

void sum_prices(void)
{
    int total = 0;
    for (int i = 0; i < 8; i++)
        total += prices[i];
    printf("%d\n", total);
}

int main(void)
{
    show_item();
    show_price();
    set_price();
    sum_prices();
    return 0;
}

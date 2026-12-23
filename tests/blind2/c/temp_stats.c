#include <stdio.h>
#include <string.h>

#define SAMPLES 24
#define LABEL_LEN 16

struct series {
    char label[LABEL_LEN];
    double value[SAMPLES];
    int count;
};

static void series_init(struct series *s)
{
    memset(s, 0, sizeof *s);
    strcpy(s->label, "greenhouse");
}

static void series_add(struct series *s, double v)
{
    if (s->count < SAMPLES)
        s->value[s->count++] = v;
}

static double series_mean(const struct series *s)
{
    double total = 0;
    for (int i = 0; i < s->count; i++)
        total += s->value[i];
    return s->count ? total / s->count : 0;
}

int main(void)
{
    struct series s;
    char word[24];
    series_init(&s);
    while (scanf("%23s", word) == 1) {
        double v;
        if (sscanf(word, "%lf", &v) == 1)
            series_add(&s, v);
    }
    char report[64];
    snprintf(report, sizeof report, "%s %.2f", s.label, series_mean(&s));
    puts(report);
    return 0;
}

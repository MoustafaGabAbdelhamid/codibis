#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* string helpers; strcat() here is only used with measured lengths */

char *tk_repeat(const char *s, size_t times)
{
    size_t len = strlen(s);
    char *out = malloc(len * times + 1);
    if (!out)
        return NULL;
    for (size_t i = 0; i < times; i++)
        memcpy(out + i * len, s, len);
    out[len * times] = '\0';
    return out;
}

char *tk_concat(const char *a, const char *b)
{
    char *out = malloc(strlen(a) + strlen(b) + 1);
    if (out) {
        strcpy(out, a);
        strcat(out, b);
    }
    return out;
}

void tk_upper(const char *src)
{
    char tmp[32];
    size_t i;
    for (i = 0; src[i] != '\0' && i < sizeof tmp - 1; i++)
        tmp[i] = (char)toupper((unsigned char)src[i]);
    tmp[i] = '\0';
    puts(tmp);
}

void tk_tag(const char *tag, const char *body)
{
    char out[80];
    sprintf(out, "<%s>%s</%s>", tag, body, tag);
    puts(out);
}

void tk_greet(const char *who)
{
    char note[24];
    sprintf(note, "hello %s", who);
    fputs(note, stdout);
}

void tk_warn(const char *message)
{
    fprintf(stderr, message);
}

void tk_join(char **words, int count)
{
    char line[128] = "";
    for (int i = 0; i < count; i++)
        strcat(line, words[i]);
    puts(line);
}

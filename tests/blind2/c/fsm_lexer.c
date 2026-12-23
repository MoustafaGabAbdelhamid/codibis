#include <stdio.h>
#include <string.h>

/* tokenizer for quoted arguments */

enum state { IDLE, WORD, QUOTED };

#define TOKEN_MAX 48

static void emit(const char *tok)
{
    printf("token: %s\n", tok);
}

void lex_checked(const char *input)
{
    char tok[TOKEN_MAX];
    size_t n = 0;
    enum state st = IDLE;
    for (const char *p = input; *p; p++) {
        switch (st) {
        case IDLE:
            if (*p == '"')
                st = QUOTED;
            else if (*p != ' ') {
                st = WORD;
                tok[n++] = *p;
            }
            break;
        case WORD:
        case QUOTED:
            if ((st == WORD && *p == ' ') || (st == QUOTED && *p == '"')) {
                tok[n] = '\0';
                emit(tok);
                n = 0;
                st = IDLE;
            } else if (n < TOKEN_MAX - 1) {
                tok[n++] = *p;
            }
            break;
        }
    }
}

void lex_words(char *input)
{
    char last[TOKEN_MAX];
    for (char *w = strtok(input, " \t"); w; w = strtok(NULL, " \t")) {
        strcpy(last, w);
        emit(last);
    }
}

void lex_quoted(const char *input)
{
    char tok[TOKEN_MAX];
    const char *open = strchr(input, '"');
    if (!open)
        return;
    const char *close = strchr(open + 1, '"');
    if (!close)
        return;
    size_t len = (size_t)(close - open - 1);
    memcpy(tok, open + 1, len);
    tok[len] = '\0';
    emit(tok);
}

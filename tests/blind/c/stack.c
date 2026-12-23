#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* integer calculator in reverse Polish notation */

#define DEPTH 32

static long stack[DEPTH];
static int top;

static int push(long v)
{
    if (top == DEPTH)
        return 0;
    stack[top++] = v;
    return 1;
}

static int pop(long *v)
{
    if (top == 0)
        return 0;
    *v = stack[--top];
    return 1;
}

int main(void)
{
    char tok[32];
    while (scanf("%31s", tok) == 1) {
        long a, b;
        if (strcmp(tok, "+") == 0 && pop(&a) && pop(&b))
            push(a + b);
        else if (strcmp(tok, "*") == 0 && pop(&a) && pop(&b))
            push(a * b);
        else
            push(strtol(tok, NULL, 10));
    }
    long result;
    if (pop(&result))
        printf("%ld\n", result);
    return 0;
}

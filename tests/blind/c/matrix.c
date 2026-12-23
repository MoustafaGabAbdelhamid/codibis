#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct matrix {
    size_t rows, cols;
    double *cells;
};

struct matrix *matrix_new(size_t rows, size_t cols)
{
    struct matrix *m = malloc(sizeof *m);
    if (!m)
        return NULL;
    m->rows = rows;
    m->cols = cols;
    m->cells = calloc(rows * cols, sizeof *m->cells);
    if (!m->cells) {
        free(m);
        return NULL;
    }
    return m;
}

void matrix_copy(struct matrix *dst, const struct matrix *src)
{
    if (dst->rows != src->rows || dst->cols != src->cols)
        return;
    memcpy(dst->cells, src->cells, src->rows * src->cols * sizeof *src->cells);
}

void matrix_print(const struct matrix *m)
{
    for (size_t r = 0; r < m->rows; r++) {
        for (size_t c = 0; c < m->cols; c++)
            printf("%8.3f ", m->cells[r * m->cols + c]);
        putchar('\n');
    }
}

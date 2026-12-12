/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: Read and close a lint selftest's complete diagnostic report. */
#ifndef ZCL_LINTC_STREAM_H
#define ZCL_LINTC_STREAM_H

#include "lintc.h"
#include <stdlib.h>

/* csr_slurp alone permits a prefix. Never judge a partial diagnostic. */
static inline int lintc_close_report(FILE *f, char *buf, size_t cap, size_t *len)
{
    if (len)
        *len = 0;
    if (!f)
        return die("z23-lint: no selftest report\n", "");
    int bad = !buf || !cap || ferror(f) || fflush(f) != 0 ||
              fseek(f, 0, SEEK_SET) != 0 || csr_slurp(f, buf, cap) ||
              fgetc(f) != EOF || ferror(f);
    long end = bad ? -1 : ftell(f);
    if (fclose(f) != 0 || end < 0 || (size_t)end >= cap)
        return die("z23-lint: incomplete selftest report\n", "");
    if (len)
        *len = (size_t)end;
    return 0;
}

/* Append-only binary lintc_tmpfile. The caller owns the resulting string. */
static inline int lintc_collect_report(FILE *f, char **text, size_t *len)
{
    *text = NULL;
    if (len)
        *len = 0;
    long n = f && !ferror(f) && fflush(f) == 0 ? ftell(f) : -1;
    size_t cap = n < 0 ? 0 : (size_t)n + 1;
    char *buf = cap ? malloc(cap) : NULL; // raw-alloc-ok:lint-runtime
    size_t read_len;
    if (lintc_close_report(f, buf, cap, &read_len) || read_len != (size_t)n) {
        free(buf);
        return 2;
    }
    *text = buf;
    if (len)
        *len = read_len;
    return 0;
}

#endif

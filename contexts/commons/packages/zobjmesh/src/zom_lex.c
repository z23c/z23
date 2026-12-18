/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zom_internal.h"

#include <float.h>
#include <stdlib.h>
#include <string.h>

int zom_is_ws(char c)
{
    return c != 0 && strchr(" \t\r\v\f", c) != NULL;
}

int zom_next_line(zom_span *src, zom_span *line)
{
    size_t i = 0;
    if (src->len == 0) return 0;
    while (i < src->len && src->data[i] != '\n') i++;
    line->data = src->data;
    line->len = i;
    if (i < src->len) i++;
    src->data += i;
    src->len -= i;
    if (line->len && line->data[line->len - 1] == '\r') line->len--;
    return 1;
}

int zom_next_tok(zom_span *line, zom_span *tok)
{
    size_t i = 0;
    while (line->len && zom_is_ws(line->data[0])) {
        line->data++;
        line->len--;
    }
    if (line->len == 0 || line->data[0] == '#') {
        line->len = 0;
        return 0;
    }
    while (i < line->len && !zom_is_ws(line->data[i]) && line->data[i] != '#')
        i++;
    tok->data = line->data;
    tok->len = i;
    line->data += i;
    line->len -= i;
    return 1;
}

int zom_tok_is(zom_span tok, const char *lit)
{
    size_t n = strlen(lit);
    return tok.len == n && memcmp(tok.data, lit, n) == 0;
}

static int num_class(zom_span tok)
{
    for (size_t i = 0; i < tok.len; i++) {
        unsigned char c = (unsigned char)tok.data[i];
        if (strchr("0123456789+-.eE", c)) continue;
        if (strchr("nNiI", c)) return ZOM_ERR_NONFINITE;
        return ZOM_ERR_SYNTAX;
    }
    return ZOM_OK;
}

int zom_parse_f32(zom_span tok, float *out)
{
    char buf[64];
    char *end = NULL;
    float v;
    int kind;
    if (tok.len == 0 || tok.len >= sizeof buf) return ZOM_ERR_SYNTAX;
    kind = num_class(tok);
    if (kind != ZOM_OK) return kind;
    memcpy(buf, tok.data, tok.len);
    buf[tok.len] = '\0';
    v = strtof(buf, &end);
    if (end != buf + tok.len) return ZOM_ERR_SYNTAX;
    if (!(v <= FLT_MAX && v >= -FLT_MAX)) return ZOM_ERR_NONFINITE;
    *out = v;
    return ZOM_OK;
}

int zom_parse_index(zom_span tok, int64_t *out)
{
    size_t i = 0;
    int neg = 0;
    int64_t v = 0;
    if (tok.len == 0) return ZOM_ERR_SYNTAX;
    if (tok.data[0] == '-') {
        neg = 1;
        i = 1;
    }
    if (i >= tok.len) return ZOM_ERR_SYNTAX;
    for (; i < tok.len; i++) {
        unsigned char c = (unsigned char)tok.data[i];
        if (c < '0' || c > '9') return ZOM_ERR_SYNTAX;
        /* Accumulate negatively so INT64_MIN is representable. */
        int digit = c - '0';
        if (v < (INT64_MIN + digit) / 10) return ZOM_ERR_SYNTAX;
        v = v * 10 - digit;
    }
    if (!neg && v == INT64_MIN) return ZOM_ERR_SYNTAX;
    *out = neg ? v : -v;
    return ZOM_OK;
}

int zom_take_f32s(zom_span *line, float *out, size_t n)
{
    zom_span extra;
    for (size_t i = 0; i < n; i++) {
        zom_span t;
        int st;
        if (!zom_next_tok(line, &t)) return ZOM_ERR_SYNTAX;
        st = zom_parse_f32(t, &out[i]);
        if (st != ZOM_OK) return st;
    }
    if (zom_next_tok(line, &extra)) return ZOM_ERR_SYNTAX;
    return ZOM_OK;
}

void zom_copy_trunc(char *dst, size_t cap, const char *s, size_t n)
{
    if (cap == 0) return;
    if (n >= cap) n = cap - 1;
    if (n) memcpy(dst, s, n);
    dst[n] = '\0';
}

void zom_trim_comment(zom_span *line)
{
    size_t i = 0;
    while (line->len && zom_is_ws(line->data[0])) {
        line->data++;
        line->len--;
    }
    for (; i < line->len; i++) {
        if (line->data[i] == '#') {
            line->len = i;
            break;
        }
    }
    while (line->len && zom_is_ws(line->data[line->len - 1])) line->len--;
}

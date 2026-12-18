/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

int zpngi_mem_next(void *ctx, uint8_t *o)
{
    struct zpng_mem *m = ctx;
    if (m->i >= m->n) return -1;
    *o = m->p[m->i++];
    return 0;
}

int zpngi_idat_next(void *ctx, uint8_t *o)
{
    struct zpng_idat *s = ctx;
    /* The parser validated the entire consecutive IDAT run, including empty chunks. */
    while (!s->remaining) {
        if (s->p == s->end) return -1;
        s->p += 4; /* CRC */
        s->remaining = zpngi_be32(s->p);
        s->p += 8; /* length and type */
    }
    *o = *s->p++;
    s->remaining--;
    return 0;
}

void zpngi_bits_init(struct zpng_bits *b, int (*next)(void *, uint8_t *), void *ctx)
{
    b->next = next;
    b->ctx = ctx;
    b->acc = 0;
    b->nbit = 0;
}

int zpngi_pull(struct zpng_bits *b, int n, unsigned *o)
{
    unsigned v = 0;
    int i;
    if (n < 0 || n > 16) return ZPNG_ERR_RANGE;
    for (i = 0; i < n; i++) {
        if (b->nbit == 0) {
            uint8_t by;
            if (b->next(b->ctx, &by)) return ZPNG_ERR_TRUNC;
            b->acc = by;
            b->nbit = 8;
        }
        v |= (b->acc & 1u) << i;
        b->acc >>= 1;
        b->nbit--;
    }
    *o = v;
    return ZPNG_OK;
}

void zpngi_align(struct zpng_bits *b)
{
    b->acc = 0;
    b->nbit = 0;
}

int zpngi_byte(struct zpng_bits *b, uint8_t *o)
{
    if (b->nbit != 0) return ZPNG_ERR_FORMAT;
    if (b->next(b->ctx, o)) return ZPNG_ERR_TRUNC;
    return ZPNG_OK;
}

int zpngi_u16(struct zpng_bits *b, unsigned *o)
{
    uint8_t lo, hi;
    if (zpngi_byte(b, &lo) || zpngi_byte(b, &hi)) return ZPNG_ERR_TRUNC;
    *o = (unsigned)lo | ((unsigned)hi << 8);
    return ZPNG_OK;
}

int zpngi_wbits(struct zpng_wbits *w, unsigned v, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        w->acc |= ((v >> i) & 1u) << w->nbit;
        w->nbit++;
        if (w->nbit == 8) {
            if (w->n >= w->cap) return ZPNG_ERR_SMALL;
            w->p[w->n++] = (uint8_t)w->acc;
            w->acc = 0;
            w->nbit = 0;
        }
    }
    return ZPNG_OK;
}

int zpngi_wflush(struct zpng_wbits *w)
{
    if (w->nbit) {
        if (w->n >= w->cap) return ZPNG_ERR_SMALL;
        w->p[w->n++] = (uint8_t)w->acc;
        w->acc = 0;
        w->nbit = 0;
    }
    return ZPNG_OK;
}

int zpngi_whuff(struct zpng_wbits *w, unsigned code, int len)
{
    unsigned rev = 0;
    int i;
    for (i = 0; i < len; i++) {
        rev = (rev << 1) | (code & 1u);
        code >>= 1;
    }
    return zpngi_wbits(w, rev, len);
}

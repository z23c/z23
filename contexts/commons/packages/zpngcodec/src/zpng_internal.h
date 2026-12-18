/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPNG_INTERNAL_H
#define ZPNG_INTERNAL_H

#include "zpngcodec/zpngcodec.h"

enum {
    ZPNG_MAX_DIM = 2048,
    ZPNG_WIN = 32768
};

struct zpng_mem {
    const uint8_t *p;
    size_t n, i;
};

struct zpng_idat {
    const uint8_t *p, *end;
    size_t remaining;
};

struct zpng_bits {
    int (*next)(void *, uint8_t *);
    void *ctx;
    uint32_t acc;
    int nbit;
};

struct zpng_wbits {
    uint8_t *p;
    size_t cap, n;
    uint32_t acc;
    int nbit;
};

struct zpng_sink {
    uint8_t *flat;
    size_t cap, len;
    uint8_t hist[ZPNG_WIN];
    uint32_t s1, s2;
    int ovf;
    int (*emit)(void *, uint8_t);
    void *ectx;
};

struct zpng_huff {
    uint16_t count[16];
    uint16_t first[16];
    uint16_t index[16];
    uint16_t symbol[288];
    int maxb;
};

struct zpng_comp {
    int method;
    struct zpng_wbits w;
    size_t store_hdr;
    size_t store_lenpos;
    size_t store_len;
    int store_open;
    uint32_t s1, s2;
};

struct zpng_doc {
    uint32_t w, h;
    uint8_t ch;
    struct zpng_idat idat;
};

int zpngi_mem_next(void *ctx, uint8_t *o);
int zpngi_idat_next(void *ctx, uint8_t *o);
void zpngi_bits_init(struct zpng_bits *b, int (*next)(void *, uint8_t *), void *ctx);
int zpngi_pull(struct zpng_bits *b, int n, unsigned *o);
void zpngi_align(struct zpng_bits *b);
int zpngi_byte(struct zpng_bits *b, uint8_t *o);
int zpngi_u16(struct zpng_bits *b, unsigned *o);

int zpngi_wbits(struct zpng_wbits *w, unsigned v, int n);
int zpngi_wflush(struct zpng_wbits *w);
int zpngi_whuff(struct zpng_wbits *w, unsigned code, int len);

int zpngi_huff_build(struct zpng_huff *h, const uint8_t *lens, int nsym);
int zpngi_huff_dec(const struct zpng_huff *h, struct zpng_bits *b, unsigned *sym);
void zpngi_fixed_lens(uint8_t *lit, uint8_t *dist);
int zpngi_len_decode(unsigned sym, struct zpng_bits *b, unsigned *len);
int zpngi_dist_decode(unsigned code, struct zpng_bits *b, unsigned *dist);
int zpngi_len_encode(unsigned length, unsigned *sym, unsigned *extra, int *eb);
int zpngi_dist_encode(unsigned dist, unsigned *sym, unsigned *extra, int *eb);

int zpngi_emit(struct zpng_sink *s, uint8_t v);
int zpngi_inflate_stream(struct zpng_bits *b, struct zpng_sink *s);

int zpngi_comp_begin(struct zpng_comp *c, int method, uint8_t *dst, size_t cap);
int zpngi_comp_write(struct zpng_comp *c, const uint8_t *p, size_t n);
int zpngi_comp_end(struct zpng_comp *c);

uint32_t zpngi_be32(const uint8_t *p);
void zpngi_put_be32(uint8_t *p, uint32_t v);
int zpngi_overlap(const void *a, size_t an, const void *b, size_t bn);
int zpngi_measure(uint32_t w, uint32_t h, uint8_t ch, size_t *pix, size_t *raw);

int zpngi_filter_row(const uint8_t *raw, const uint8_t *prev, int n, int bpp,
                     int filt, uint8_t *dst);
int zpngi_unfilter_row(const uint8_t *src, const uint8_t *prev, int n, int bpp,
                       uint8_t *raw);
int zpngi_pick_filter(const uint8_t *raw, const uint8_t *prev, int n, int bpp,
                      uint8_t *dst);

int zpngi_parse(const uint8_t *in, size_t n, struct zpng_doc *doc);

#endif

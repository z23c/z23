/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

#include <string.h>

int zpngi_emit(struct zpng_sink *s, uint8_t v)
{
    int er;
    if (s->len >= s->cap) return s->ovf;
    s->hist[s->len & (ZPNG_WIN - 1)] = v;
    if (s->flat) s->flat[s->len] = v;
    s->len++;
    s->s1 += v;
    if (s->s1 >= 65521u) s->s1 -= 65521u;
    s->s2 += s->s1;
    if (s->s2 >= 65521u) s->s2 -= 65521u;
    if (!s->emit) return ZPNG_OK;
    er = s->emit(s->ectx, v);
    return er ? er : ZPNG_OK;
}

static int emit_match(struct zpng_sink *s, unsigned dist, unsigned length)
{
    unsigned i;
    if (dist == 0u || dist > s->len || dist > (unsigned)ZPNG_WIN)
        return ZPNG_ERR_FORMAT;
    if (length == 0u || length > 258u) return ZPNG_ERR_FORMAT;
    for (i = 0; i < length; i++) {
        uint8_t v = s->hist[(s->len - dist) & (ZPNG_WIN - 1)];
        int rc = zpngi_emit(s, v);
        if (rc) return rc;
    }
    return ZPNG_OK;
}

static int inflate_stored(struct zpng_bits *b, struct zpng_sink *s)
{
    unsigned len, nlen, i;
    zpngi_align(b);
    if (zpngi_u16(b, &len)) return ZPNG_ERR_TRUNC;
    if (zpngi_u16(b, &nlen)) return ZPNG_ERR_TRUNC;
    if ((len ^ 0xffffu) != nlen) return ZPNG_ERR_FORMAT;
    for (i = 0; i < len; i++) {
        uint8_t v;
        int rc;
        if (zpngi_byte(b, &v)) return ZPNG_ERR_TRUNC;
        rc = zpngi_emit(s, v);
        if (rc) return rc;
    }
    return ZPNG_OK;
}

static int inflate_codes(struct zpng_bits *b, struct zpng_sink *s,
                         const struct zpng_huff *lit, const struct zpng_huff *dist)
{
    for (;;) {
        unsigned sym, ln, dc, ds;
        int rc = zpngi_huff_dec(lit, b, &sym);
        if (rc) return rc;
        if (sym < 256u) {
            rc = zpngi_emit(s, (uint8_t)sym);
            if (rc) return rc;
        } else if (sym == 256u) {
            return ZPNG_OK;
        } else {
            rc = zpngi_len_decode(sym, b, &ln);
            if (rc) return rc;
            rc = zpngi_huff_dec(dist, b, &dc);
            if (rc) return rc;
            rc = zpngi_dist_decode(dc, b, &ds);
            if (rc) return rc;
            rc = emit_match(s, ds, ln);
            if (rc) return rc;
        }
    }
}

static int inflate_fixed(struct zpng_bits *b, struct zpng_sink *s)
{
    struct zpng_huff lit, dist;
    uint8_t ll[288], dd[32];
    int rc;
    zpngi_fixed_lens(ll, dd);
    rc = zpngi_huff_build(&lit, ll, 288);
    if (rc) return rc;
    rc = zpngi_huff_build(&dist, dd, 32);
    if (rc) return rc;
    return inflate_codes(b, s, &lit, &dist);
}

static const uint8_t k_ord[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};

static int dyn_header(struct zpng_bits *b, struct zpng_huff *clen,
                      unsigned *nlit, unsigned *ndist)
{
    unsigned hlit, hdist, hclen, i;
    uint8_t lens[19];
    if (zpngi_pull(b, 5, &hlit) || zpngi_pull(b, 5, &hdist) || zpngi_pull(b, 4, &hclen))
        return ZPNG_ERR_TRUNC;
    *nlit = hlit + 257u;
    *ndist = hdist + 1u;
    hclen += 4u;
    if (*nlit > 286u || *ndist > 32u) return ZPNG_ERR_FORMAT;
    memset(lens, 0, sizeof lens);
    for (i = 0; i < hclen; i++) {
        unsigned L;
        if (zpngi_pull(b, 3, &L)) return ZPNG_ERR_TRUNC;
        lens[k_ord[i]] = (uint8_t)L;
    }
    return zpngi_huff_build(clen, lens, 19);
}

static int dyn_rep(uint8_t *lens, unsigned *filled, unsigned total,
                   uint8_t v, unsigned rep)
{
    if (*filled > total || rep > total - *filled) return ZPNG_ERR_FORMAT;
    while (rep) {
        lens[(*filled)++] = v;
        rep--;
    }
    return ZPNG_OK;
}

static int dyn_sym(struct zpng_bits *b, const struct zpng_huff *h, uint8_t *lens,
                   unsigned *filled, unsigned total, uint8_t *prev)
{
    unsigned sym, extra = 0;
    int rc = zpngi_huff_dec(h, b, &sym);
    if (rc) return rc;
    if (sym < 16u) {
        if (*filled >= total) return ZPNG_ERR_FORMAT;
        lens[(*filled)++] = (uint8_t)sym;
        *prev = (uint8_t)sym;
        return ZPNG_OK;
    }
    if (sym == 16u) {
        if (*filled == 0u) return ZPNG_ERR_FORMAT;
        if (zpngi_pull(b, 2, &extra)) return ZPNG_ERR_TRUNC;
        return dyn_rep(lens, filled, total, *prev, extra + 3u);
    }
    if (sym == 17u) {
        if (zpngi_pull(b, 3, &extra)) return ZPNG_ERR_TRUNC;
        *prev = 0;
        return dyn_rep(lens, filled, total, 0, extra + 3u);
    }
    if (sym == 18u) {
        if (zpngi_pull(b, 7, &extra)) return ZPNG_ERR_TRUNC;
        *prev = 0;
        return dyn_rep(lens, filled, total, 0, extra + 11u);
    }
    return ZPNG_ERR_FORMAT;
}

static int dyn_lens(struct zpng_bits *b, const struct zpng_huff *h,
                    uint8_t *lens, unsigned total)
{
    unsigned filled = 0;
    uint8_t prev = 0;
    while (filled < total) {
        int rc = dyn_sym(b, h, lens, &filled, total, &prev);
        if (rc) return rc;
    }
    return ZPNG_OK;
}

static int inflate_dynamic(struct zpng_bits *b, struct zpng_sink *s)
{
    struct zpng_huff clen, lit, dist;
    uint8_t lens[318];
    unsigned nlit = 0, ndist = 0;
    int rc = dyn_header(b, &clen, &nlit, &ndist);
    if (rc) return rc;
    rc = dyn_lens(b, &clen, lens, nlit + ndist);
    if (rc) return rc;
    if (lens[256] == 0) return ZPNG_ERR_FORMAT;
    rc = zpngi_huff_build(&lit, lens, (int)nlit);
    if (rc) return rc;
    rc = zpngi_huff_build(&dist, lens + nlit, (int)ndist);
    if (rc) return rc;
    return inflate_codes(b, s, &lit, &dist);
}

static int inflate_blocks(struct zpng_bits *b, struct zpng_sink *s)
{
    for (;;) {
        unsigned bfinal, btype;
        int rc;
        if (zpngi_pull(b, 1, &bfinal) || zpngi_pull(b, 2, &btype))
            return ZPNG_ERR_TRUNC;
        if (btype == 0u) rc = inflate_stored(b, s);
        else if (btype == 1u) rc = inflate_fixed(b, s);
        else if (btype == 2u) rc = inflate_dynamic(b, s);
        else return ZPNG_ERR_FORMAT;
        if (rc) return rc;
        if (bfinal) return ZPNG_OK;
    }
}

static int read_adler(struct zpng_bits *b, const struct zpng_sink *s)
{
    uint8_t a[4], extra;
    unsigned i;
    uint32_t got, expect;
    zpngi_align(b);
    for (i = 0; i < 4u; i++) {
        if (zpngi_byte(b, &a[i])) return ZPNG_ERR_TRUNC;
    }
    if (zpngi_byte(b, &extra) == ZPNG_OK) return ZPNG_ERR_FORMAT;
    got = ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) |
          ((uint32_t)a[2] << 8) | (uint32_t)a[3];
    expect = (s->s2 << 16) | s->s1;
    if (got != expect) return ZPNG_ERR_ADLER;
    return ZPNG_OK;
}

int zpngi_inflate_stream(struct zpng_bits *b, struct zpng_sink *s)
{
    uint8_t cmf, flg;
    int rc;
    if (zpngi_byte(b, &cmf) || zpngi_byte(b, &flg)) return ZPNG_ERR_TRUNC;
    if ((cmf & 15u) != 8u || (cmf >> 4) > 7u) return ZPNG_ERR_FORMAT;
    if ((((unsigned)cmf << 8) + flg) % 31u != 0u) return ZPNG_ERR_FORMAT;
    if (flg & 32u) return ZPNG_ERR_FORMAT;
    rc = inflate_blocks(b, s);
    if (rc) return rc;
    return read_adler(b, s);
}

int zpng_inflate(const uint8_t *src, size_t src_len,
                 uint8_t *dst, size_t dst_cap, size_t *dst_len)
{
    struct zpng_mem mem;
    struct zpng_bits bits;
    struct zpng_sink sink;
    int rc;
    if (!src || !dst || !dst_len) return ZPNG_ERR_NULL;
    if (zpngi_overlap(src, src_len, dst, dst_cap)) return ZPNG_ERR_ALIAS;
    memset(&sink, 0, sizeof sink);
    sink.flat = dst;
    sink.cap = dst_cap;
    sink.s1 = 1;
    sink.ovf = ZPNG_ERR_SMALL;
    mem.p = src;
    mem.n = src_len;
    mem.i = 0;
    zpngi_bits_init(&bits, zpngi_mem_next, &mem);
    rc = zpngi_inflate_stream(&bits, &sink);
    if (rc) return rc;
    *dst_len = sink.len;
    return ZPNG_OK;
}

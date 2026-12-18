/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

static void adler_byte(struct zpng_comp *c, uint8_t v)
{
    c->s1 += v;
    if (c->s1 >= 65521u) c->s1 -= 65521u;
    c->s2 += c->s1;
    if (c->s2 >= 65521u) c->s2 -= 65521u;
}

static int put_adler(struct zpng_comp *c)
{
    uint32_t a;
    if (c->w.n + 4u > c->w.cap) return ZPNG_ERR_SMALL;
    a = (c->s2 << 16) | c->s1;
    c->w.p[c->w.n++] = (uint8_t)(a >> 24);
    c->w.p[c->w.n++] = (uint8_t)(a >> 16);
    c->w.p[c->w.n++] = (uint8_t)(a >> 8);
    c->w.p[c->w.n++] = (uint8_t)a;
    return ZPNG_OK;
}

static int emit_sym(struct zpng_wbits *w, unsigned sym)
{
    unsigned code;
    int len;
    if (sym <= 143u) {
        code = 0x30u + sym;
        len = 8;
    } else if (sym <= 255u) {
        code = 0x190u + (sym - 144u);
        len = 9;
    } else if (sym <= 279u) {
        code = sym - 256u;
        len = 7;
    } else if (sym <= 287u) {
        code = 0xc0u + (sym - 280u);
        len = 8;
    } else {
        return ZPNG_ERR_FORMAT;
    }
    return zpngi_whuff(w, code, len);
}

static int emit_match(struct zpng_wbits *w, unsigned length, unsigned dist)
{
    unsigned sym, extra;
    int eb, rc;
    if (zpngi_len_encode(length, &sym, &extra, &eb)) return ZPNG_ERR_FORMAT;
    rc = emit_sym(w, sym);
    if (rc) return rc;
    if (eb && (rc = zpngi_wbits(w, extra, eb))) return rc;
    if (zpngi_dist_encode(dist, &sym, &extra, &eb)) return ZPNG_ERR_FORMAT;
    rc = zpngi_whuff(w, sym, 5);
    if (rc) return rc;
    if (eb) return zpngi_wbits(w, extra, eb);
    return ZPNG_OK;
}

static unsigned find_match(const uint8_t *p, size_t n, size_t i, unsigned *dist)
{
    size_t best = 0, bd = 0, j, start;
    if (i + 3u > n) return 0;
    start = i > 64u ? i - 64u : 0u;
    for (j = start; j < i; j++) {
        size_t k = 0, max = n - i;
        if (max > 32u) max = 32u;
        while (k < max && p[j + k] == p[i + k]) k++;
        if (k >= 3u && k > best) {
            best = k;
            bd = i - j;
        }
    }
    *dist = (unsigned)bd;
    return (unsigned)best;
}

static int fixed_write(struct zpng_comp *c, const uint8_t *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        unsigned dist = 0, m;
        int rc;
        m = find_match(p, n, i, &dist);
        if (m >= 3u) {
            rc = emit_match(&c->w, m, dist);
            if (rc) return rc;
            i += m;
        } else {
            rc = emit_sym(&c->w, p[i]);
            if (rc) return rc;
            i++;
        }
    }
    return ZPNG_OK;
}

static int store_open(struct zpng_comp *c)
{
    if (c->w.n + 5u > c->w.cap) return ZPNG_ERR_SMALL;
    c->store_hdr = c->w.n;
    c->w.p[c->w.n++] = 0x00;
    c->store_lenpos = c->w.n;
    c->w.p[c->w.n++] = 0;
    c->w.p[c->w.n++] = 0;
    c->w.p[c->w.n++] = 0;
    c->w.p[c->w.n++] = 0;
    c->store_len = 0;
    c->store_open = 1;
    return ZPNG_OK;
}

static void store_close(struct zpng_comp *c, int final)
{
    size_t pos = c->store_lenpos;
    uint16_t len = (uint16_t)c->store_len;
    uint16_t nlen = (uint16_t)~len;
    c->w.p[c->store_hdr] = (uint8_t)(final ? 0x01 : 0x00);
    c->w.p[pos] = (uint8_t)len;
    c->w.p[pos + 1u] = (uint8_t)(len >> 8);
    c->w.p[pos + 2u] = (uint8_t)nlen;
    c->w.p[pos + 3u] = (uint8_t)(nlen >> 8);
    c->store_open = 0;
}

static int store_byte(struct zpng_comp *c, uint8_t v)
{
    int rc;
    if (!c->store_open) {
        rc = store_open(c);
        if (rc) return rc;
    }
    if (c->store_len == 65535u) {
        store_close(c, 0);
        rc = store_open(c);
        if (rc) return rc;
    }
    if (c->w.n >= c->w.cap) return ZPNG_ERR_SMALL;
    c->w.p[c->w.n++] = v;
    c->store_len++;
    return ZPNG_OK;
}

static int store_write(struct zpng_comp *c, const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int rc = store_byte(c, p[i]);
        if (rc) return rc;
    }
    return ZPNG_OK;
}

int zpngi_comp_begin(struct zpng_comp *c, int method, uint8_t *dst, size_t cap)
{
    c->method = method;
    c->store_hdr = 0;
    c->store_lenpos = 0;
    c->store_len = 0;
    c->store_open = 0;
    c->s1 = 1;
    c->s2 = 0;
    c->w.p = dst;
    c->w.cap = cap;
    c->w.n = 0;
    c->w.acc = 0;
    c->w.nbit = 0;
    if (cap < 2u) return ZPNG_ERR_SMALL;
    dst[0] = 0x78;
    dst[1] = 0x01;
    c->w.n = 2;
    if (method != ZPNG_FIXED) return ZPNG_OK;
    if (zpngi_wbits(&c->w, 1u, 1)) return ZPNG_ERR_SMALL;
    if (zpngi_wbits(&c->w, 1u, 2)) return ZPNG_ERR_SMALL;
    return ZPNG_OK;
}

int zpngi_comp_write(struct zpng_comp *c, const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) adler_byte(c, p[i]);
    if (c->method == ZPNG_FIXED) return fixed_write(c, p, n);
    return store_write(c, p, n);
}

int zpngi_comp_end(struct zpng_comp *c)
{
    int rc;
    if (c->method == ZPNG_FIXED) {
        rc = emit_sym(&c->w, 256u);
        if (rc) return rc;
        rc = zpngi_wflush(&c->w);
        if (rc) return rc;
    } else {
        if (!c->store_open) {
            rc = store_open(c);
            if (rc) return rc;
        }
        store_close(c, 1);
    }
    return put_adler(c);
}

int zpng_deflate(const uint8_t *src, size_t src_len, int method,
                 uint8_t *dst, size_t dst_cap, size_t *dst_len)
{
    struct zpng_comp comp;
    int rc;
    if ((!src && src_len) || !dst || !dst_len) return ZPNG_ERR_NULL;
    if (method != ZPNG_STORE && method != ZPNG_FIXED) return ZPNG_ERR_RANGE;
    if (src && zpngi_overlap(src, src_len, dst, dst_cap)) return ZPNG_ERR_ALIAS;
    rc = zpngi_comp_begin(&comp, method, dst, dst_cap);
    if (rc) return rc;
    if (src_len) {
        rc = zpngi_comp_write(&comp, src, src_len);
        if (rc) return rc;
    }
    rc = zpngi_comp_end(&comp);
    if (rc) return rc;
    *dst_len = comp.w.n;
    return ZPNG_OK;
}

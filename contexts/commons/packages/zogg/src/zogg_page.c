/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zogg_internal.h"

#include <stdint.h>
#include <string.h>

static int overlap(const void *a, uint32_t an, const void *b, uint32_t bn) {
    uintptr_t au;
    uintptr_t bu;
    if (!a || !b || an == 0 || bn == 0)
        return 0;
    au = (uintptr_t)a;
    bu = (uintptr_t)b;
    if (an > UINTPTR_MAX - au || bn > UINTPTR_MAX - bu)
        return 1;
    return au < bu + bn && bu < au + an;
}

static void st32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void st64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t ld32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t ld64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void st_gran(uint8_t *p, int64_t g) {
    uint64_t u;
    memcpy(&u, &g, sizeof u);
    st64(p, u);
}

static int64_t ld_gran(const uint8_t *p) {
    uint64_t u = ld64(p);
    int64_t g;
    memcpy(&g, &u, sizeof g);
    return g;
}

static int capture_ok(const uint8_t *s) {
    return s[0] == 0x4f && s[1] == 0x67 && s[2] == 0x67 && s[3] == 0x53;
}

static int need_or_trunc(int final) {
    return final ? ZOGG_ERR_TRUNC : ZOGG_NEED;
}

static int decode_prefix(const uint8_t *src, uint32_t len, int final,
                         uint32_t *hdr, uint32_t *body) {
    uint32_t h;
    uint32_t b = 0;
    uint8_t nseg;
    if (len < 4)
        return need_or_trunc(final);
    if (!capture_ok(src))
        return ZOGG_ERR_CAPTURE;
    if (len < 27)
        return need_or_trunc(final);
    if (src[4] != 0)
        return ZOGG_ERR_VERSION;
    if ((src[5] & 0xf8u) != 0)
        return ZOGG_ERR_RANGE;
    nseg = src[26];
    h = 27u + nseg;
    if (len < h)
        return need_or_trunc(final);
    for (uint32_t i = 0; i < nseg; i++)
        b += src[27u + i];
    if (b > UINT32_MAX - h)
        return ZOGG_ERR_OVERFLOW;
    *hdr = h;
    *body = b;
    return ZOGG_OK;
}

static void page_fill(zogg_page *out, const uint8_t *src, uint32_t hdr,
                      uint32_t body) {
    memset(out, 0, sizeof *out);
    out->version = src[4];
    out->flags = src[5];
    out->granule = ld_gran(src + 6);
    out->serial = ld32(src + 14);
    out->sequence = ld32(src + 18);
    out->crc = ld32(src + 22);
    out->nseg = src[26];
    if (out->nseg)
        memcpy(out->lace, src + 27, out->nseg);
    out->body = body ? src + hdr : NULL;
    out->body_len = body;
    out->page_len = hdr + body;
}

static int args_decode(const uint8_t *src, uint32_t len, const zogg_page *out) {
    if (!out || (len && !src))
        return ZOGG_ERR_NULL;
    if (src && overlap(src, len, out, (uint32_t)sizeof *out))
        return ZOGG_ERR_ALIAS;
    return ZOGG_OK;
}

int zogg_page_decode(const uint8_t *src, uint32_t len, int final, zogg_page *out) {
    uint32_t hdr = 0;
    uint32_t body = 0;
    uint32_t total;
    int st = args_decode(src, len, out);
    if (st)
        return st;
    st = decode_prefix(src, len, final, &hdr, &body);
    if (st)
        return st;
    total = hdr + body;
    if (len < total)
        return need_or_trunc(final);
    if (zogg_crc32_masked(src, total, 22, 26) != ld32(src + 22))
        return ZOGG_ERR_CRC;
    page_fill(out, src, hdr, body);
    return ZOGG_OK;
}

static int flag_ok(uint8_t flags) {
    return (flags & 0xf8u) == 0;
}

static void write_head(uint8_t *dst, uint8_t flags, int64_t granule,
                       uint32_t serial, uint32_t sequence,
                       const uint8_t *lace, uint8_t nseg) {
    dst[0] = 0x4f;
    dst[1] = 0x67;
    dst[2] = 0x67;
    dst[3] = 0x53;
    dst[4] = 0;
    dst[5] = flags;
    st_gran(dst + 6, granule);
    st32(dst + 14, serial);
    st32(dst + 18, sequence);
    st32(dst + 22, 0);
    dst[26] = nseg;
    if (nseg)
        memcpy(dst + 27, lace, nseg);
}

static void seal(uint8_t *dst, uint32_t total) {
    st32(dst + 22, zogg_crc32_masked(dst, total, 22, 26));
}

static int encode_fit(uint32_t cap, uint8_t nseg, uint32_t body, uint32_t *total) {
    uint32_t hdr = 27u + nseg;
    if (body > UINT32_MAX - hdr)
        return ZOGG_ERR_OVERFLOW;
    if (hdr + body > cap)
        return ZOGG_ERR_OVERFLOW;
    *total = hdr + body;
    return ZOGG_OK;
}

int zogg_page_encode(uint8_t *dst, uint32_t cap, uint32_t *out_len,
                     uint8_t flags, int64_t granule, uint32_t serial,
                     uint32_t sequence, const uint8_t *body, uint32_t body_len,
                     const uint8_t *lace, uint8_t nseg) {
    uint32_t sum = 0;
    uint32_t total = 0;
    int st;
    if (!dst || !out_len || (nseg && !lace) || (body_len && !body))
        return ZOGG_ERR_NULL;
    if (!flag_ok(flags))
        return ZOGG_ERR_RANGE;
    for (uint32_t i = 0; i < nseg; i++)
        sum += lace[i];
    if (sum != body_len)
        return ZOGG_ERR_RANGE;
    st = encode_fit(cap, nseg, body_len, &total);
    if (st)
        return st;
    if (overlap(dst, total, body, body_len) || overlap(dst, total, lace, nseg))
        return ZOGG_ERR_ALIAS;
    write_head(dst, flags, granule, serial, sequence, lace, nseg);
    if (body_len)
        memcpy(dst + 27u + nseg, body, body_len);
    seal(dst, total);
    *out_len = total;
    return ZOGG_OK;
}

static int lace_one(uint8_t *lace, uint8_t *nseg, uint32_t len) {
    uint32_t left = len;
    while (left >= 255u) {
        if (*nseg == ZOGG_MAX_SEGMENTS)
            return ZOGG_ERR_OVERFLOW;
        lace[(*nseg)++] = 255;
        left -= 255u;
    }
    if (*nseg == ZOGG_MAX_SEGMENTS)
        return ZOGG_ERR_OVERFLOW;
    lace[(*nseg)++] = (uint8_t)left;
    return ZOGG_OK;
}

static int lace_fit(const zogg_slice *pkts, uint32_t npkts, uint8_t *lace,
                    uint8_t *nseg, uint32_t *body) {
    *nseg = 0;
    *body = 0;
    for (uint32_t i = 0; i < npkts; i++) {
        int st;
        if (pkts[i].len && !pkts[i].data)
            return ZOGG_ERR_NULL;
        if (pkts[i].len > UINT32_MAX - *body)
            return ZOGG_ERR_OVERFLOW;
        *body += pkts[i].len;
        st = lace_one(lace, nseg, pkts[i].len);
        if (st)
            return st;
    }
    return ZOGG_OK;
}

static int alias_slices(const uint8_t *dst, uint32_t total,
                        const zogg_slice *pkts, uint32_t npkts) {
    for (uint32_t i = 0; i < npkts; i++) {
        if (overlap(dst, total, pkts[i].data, pkts[i].len))
            return ZOGG_ERR_ALIAS;
    }
    return ZOGG_OK;
}

static void copy_slices(uint8_t *dst, uint32_t hdr, const zogg_slice *pkts,
                        uint32_t npkts) {
    uint32_t off = hdr;
    for (uint32_t i = 0; i < npkts; i++) {
        if (pkts[i].len) {
            memcpy(dst + off, pkts[i].data, pkts[i].len);
            off += pkts[i].len;
        }
    }
}

int zogg_pack_page(uint8_t *dst, uint32_t cap, uint32_t *out_len,
                   uint8_t flags, int64_t granule, uint32_t serial,
                   uint32_t sequence, const zogg_slice *pkts, uint32_t npkts) {
    uint8_t lace[ZOGG_MAX_SEGMENTS] = { 0 };
    uint8_t nseg = 0;
    uint32_t body = 0;
    uint32_t total = 0;
    int st;
    if (!dst || !out_len || (npkts && !pkts))
        return ZOGG_ERR_NULL;
    if (!flag_ok(flags))
        return ZOGG_ERR_RANGE;
    st = lace_fit(pkts, npkts, lace, &nseg, &body);
    if (st)
        return st;
    st = encode_fit(cap, nseg, body, &total);
    if (st)
        return st;
    st = alias_slices(dst, total, pkts, npkts);
    if (st)
        return st;
    write_head(dst, flags, granule, serial, sequence, lace, nseg);
    copy_slices(dst, 27u + nseg, pkts, npkts);
    seal(dst, total);
    *out_len = total;
    return ZOGG_OK;
}

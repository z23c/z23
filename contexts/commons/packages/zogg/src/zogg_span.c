/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zogg/zogg.h"

#include <stddef.h>

struct zogg_chunk {
    uint32_t n;
    uint8_t lace[ZOGG_MAX_SEGMENTS];
    uint8_t nseg;
    uint8_t finish;
};

static int plan_chunk(uint32_t pkt_len, uint32_t off, uint32_t max_payload,
                      struct zogg_chunk *c) {
    uint32_t remain = pkt_len - off;
    uint32_t room = remain < max_payload ? remain : max_payload;
    uint32_t full = room / 255u;
    c->n = full * 255u;
    c->nseg = (uint8_t)full;
    for (uint32_t i = 0; i < full; i++)
        c->lace[i] = 255;
    /* Only a final page may carry a short (including zero) lace. */
    c->finish = remain <= max_payload && full < ZOGG_MAX_SEGMENTS;
    if (c->finish) {
        c->lace[c->nseg++] = (uint8_t)(remain - c->n);
        c->n = remain;
    }
    if (c->nseg == 0)
        return ZOGG_ERR_RANGE;
    return ZOGG_OK;
}

static int span_args(uint8_t *dst, uint32_t *out_len, uint32_t *npages,
                     const uint8_t *pkt, uint32_t pkt_len, uint32_t max_payload) {
    if (!dst || !out_len || !npages || (pkt_len && !pkt))
        return ZOGG_ERR_NULL;
    if (max_payload == 0 || max_payload > 255u * 255u)
        return ZOGG_ERR_RANGE;
    return ZOGG_OK;
}

static uint8_t span_flags(uint32_t pages, int finish, uint8_t bos, uint8_t eos) {
    uint8_t f = 0;
    if (pages == 0 && bos)
        f = (uint8_t)(f | ZOGG_BOS);
    if (pages > 0)
        f = (uint8_t)(f | ZOGG_CONT);
    if (finish && eos)
        f = (uint8_t)(f | ZOGG_EOS);
    return f;
}

static const uint8_t *span_body(const uint8_t *pkt, uint32_t off, uint32_t n) {
    if (!n)
        return NULL;
    return pkt + off;
}

int zogg_packet_pages(uint8_t *dst, uint32_t cap, uint32_t *out_len,
                      uint32_t *npages, uint8_t bos, uint8_t eos,
                      int64_t granule, uint32_t serial, uint32_t sequence,
                      const uint8_t *pkt, uint32_t pkt_len,
                      uint32_t max_payload) {
    uint32_t off = 0;
    uint32_t used = 0;
    uint32_t seq = sequence;
    uint32_t pages = 0;
    int st = span_args(dst, out_len, npages, pkt, pkt_len, max_payload);
    if (st)
        return st;
    for (;;) {
        struct zogg_chunk ch = { 0 };
        uint32_t n = 0;
        int64_t g;
        st = plan_chunk(pkt_len, off, max_payload, &ch);
        if (st)
            return st;
        if (!ch.finish && ch.n == 0)
            return ZOGG_ERR_STATE;
        if (used > cap)
            return ZOGG_ERR_OVERFLOW;
        g = ch.finish ? granule : (int64_t)-1;
        st = zogg_page_encode(dst + used, cap - used, &n,
                              span_flags(pages, ch.finish, bos, eos), g, serial,
                              seq, span_body(pkt, off, ch.n), ch.n, ch.lace,
                              ch.nseg);
        if (st)
            return st;
        used += n;
        seq++;
        pages++;
        off += ch.n;
        if (ch.finish)
            break;
        if (pages > 100000u)
            return ZOGG_ERR_OVERFLOW;
    }
    *out_len = used;
    *npages = pages;
    return ZOGG_OK;
}

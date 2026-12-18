/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zogg_internal.h"

#include <string.h>

int zogg_reasm_init(zogg_reasm *r, uint8_t *buf, uint32_t cap) {
    if (!r || (cap && !buf))
        return ZOGG_ERR_NULL;
    memset(r, 0, sizeof *r);
    r->acc = buf;
    r->acc_cap = cap;
    return ZOGG_OK;
}

static int begin_args(const zogg_reasm *r, const zogg_page *page) {
    if (!r || !page)
        return ZOGG_ERR_NULL;
    if (r->primed)
        return ZOGG_ERR_STATE;
    if (page->body_len && !page->body)
        return ZOGG_ERR_NULL;
    return ZOGG_OK;
}

static int begin_link(const zogg_reasm *r, const zogg_page *page) {
    int cont = (page->flags & ZOGG_CONT) != 0;
    if (cont && !r->open)
        return ZOGG_ERR_STATE;
    if (!cont && r->open)
        return ZOGG_ERR_STATE;
    if (cont && page->nseg == 0)
        return ZOGG_ERR_TRUNC;
    return ZOGG_OK;
}

int zogg_reasm_begin(zogg_reasm *r, const zogg_page *page) {
    int st = begin_args(r, page);
    if (st)
        return st;
    st = begin_link(r, page);
    if (st)
        return st;
    r->body = page->body;
    r->body_len = page->body_len;
    r->body_off = 0;
    r->lace = page->lace;
    r->nseg = page->nseg;
    r->seg_i = 0;
    r->flags = page->flags;
    r->granule = page->granule;
    r->serial = page->serial;
    if ((page->flags & ZOGG_BOS) != 0)
        r->latched_bos = 1;
    r->primed = 1;
    return ZOGG_OK;
}

static void packet_mark(zogg_reasm *r, zogg_packet *pkt) {
    uint32_t n = r->acc_len - r->pkt_at;
    pkt->serial = r->serial;
    pkt->granule = r->granule;
    pkt->len = n;
    pkt->data = n ? r->acc + r->pkt_at : NULL;
    pkt->bos = r->latched_bos;
    pkt->eos = 0;
    if ((r->flags & ZOGG_EOS) && r->seg_i == r->nseg)
        pkt->eos = 1;
    r->latched_bos = 0;
    r->pkt_at = r->acc_len;
    r->open = 0;
}

static int finish_open(zogg_reasm *r) {
    r->open = 0;
    if (r->nseg > 0 && r->lace[r->nseg - 1] == 255)
        r->open = 1;
    r->primed = 0;
    if ((r->flags & ZOGG_EOS) && r->open)
        return ZOGG_ERR_EOS;
    return ZOGG_NEED;
}

int zogg_reasm_reserve(zogg_reasm *r, uint32_t bytes) {
    uint32_t pending = r->acc_len - r->pkt_at;
    if (bytes > r->acc_cap - pending)
        return ZOGG_ERR_OVERFLOW;
    if (bytes > r->acc_cap - r->acc_len) {
        if (pending)
            memmove(r->acc, r->acc + r->pkt_at, pending);
        r->acc_len = pending;
        r->pkt_at = 0;
    }
    return ZOGG_OK;
}

int zogg_reasm_next(zogg_reasm *r, zogg_packet *pkt) {
    if (!r || !pkt)
        return ZOGG_ERR_NULL;
    if (!r->primed)
        return ZOGG_NEED;
    uint8_t end = r->seg_i;
    uint32_t bytes = 0;
    while (end < r->nseg) {
        uint8_t seg = r->lace[end++];
        bytes += seg;
        if (seg < 255)
            break;
    }
    if (bytes > r->body_len - r->body_off)
        return ZOGG_ERR_TRUNC;
    int st = zogg_reasm_reserve(r, bytes);
    if (st)
        return st;
    if (bytes)
        memcpy(r->acc + r->acc_len, r->body + r->body_off, bytes);
    r->acc_len += bytes;
    r->body_off += bytes;
    r->seg_i = end;
    if (!end || r->lace[end - 1] == 255)
        return finish_open(r);
    packet_mark(r, pkt);
    if (end == r->nseg)
        r->primed = 0;
    return ZOGG_OK;
}

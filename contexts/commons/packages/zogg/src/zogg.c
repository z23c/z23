/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zogg_internal.h"

#include <string.h>

struct zogg_cursor { // hardening-ok: standalone zero-dep capsule cursor
    const uint8_t *data;
    uint32_t len;
    uint32_t off;
};

int zogg_demux_init(zogg_demux *d) {
    if (!d)
        return ZOGG_ERR_NULL;
    memset(d, 0, sizeof *d);
    return ZOGG_OK;
}

int zogg_demux_bind(zogg_demux *d, uint32_t index, uint8_t *buf, uint32_t cap) {
    int st;
    if (!d || (cap && !buf))
        return ZOGG_ERR_NULL;
    if (index >= ZOGG_MAX_STREAMS)
        return ZOGG_ERR_RANGE;
    st = zogg_reasm_init(&d->st[index].re, buf, cap);
    if (st)
        return st;
    d->st[index].ready = 1;
    return ZOGG_OK;
}

int zogg_demux_closed(const zogg_demux *d) {
    if (!d || d->n == 0)
        return 0;
    for (uint32_t i = 0; i < d->n; i++) {
        if (!d->st[i].eos)
            return 0;
    }
    return 1;
}

static zogg_stream *find_stream(zogg_demux *d, uint32_t serial) {
    for (uint32_t i = 0; i < d->n; i++) {
        if (d->st[i].serial == serial)
            return &d->st[i];
    }
    return NULL;
}

static int open_stream(zogg_demux *d, zogg_stream **out) {
    zogg_stream *s;
    if (d->n >= ZOGG_MAX_STREAMS)
        return ZOGG_ERR_OVERFLOW;
    s = &d->st[d->n];
    if (!s->ready)
        return ZOGG_ERR_STATE;
    *out = s;
    return ZOGG_OK;
}

static int vet_page(const zogg_demux *d, const zogg_stream *s, const zogg_page *pg) {
    uint8_t bos = (uint8_t)(pg->flags & ZOGG_BOS);
    if (s->eos)
        return ZOGG_ERR_EOS;
    if (pg->sequence != s->next_seq)
        return ZOGG_ERR_SEQUENCE;
    if (bos && (s->bos || s->saw_data || d->saw_non_bos))
        return ZOGG_ERR_BOS;
    if (!bos && !s->bos)
        return ZOGG_ERR_BOS;
    if ((pg->flags & ZOGG_BOS) && (pg->flags & ZOGG_CONT))
        return ZOGG_ERR_STATE;
    return ZOGG_OK;
}

static int admit(zogg_demux *d, const zogg_page *pg, zogg_stream **out) {
    zogg_stream *s = find_stream(d, pg->serial);
    int st;
    if (!s) {
        if ((pg->flags & ZOGG_BOS) == 0 || d->saw_non_bos)
            return ZOGG_ERR_BOS;
        st = open_stream(d, &s);
        if (st)
            return st;
    }
    st = vet_page(d, s, pg);
    if (st)
        return st;
    *out = s;
    return ZOGG_OK;
}

static void commit_page(zogg_demux *d, zogg_stream *s, const zogg_page *pg) {
    uint8_t bos = (uint8_t)(pg->flags & ZOGG_BOS);
    if (s == d->st + d->n) {
        s->serial = pg->serial;
        d->n++;
    }
    s->next_seq = pg->sequence + 1u;
    if (bos)
        s->bos = 1;
    if (!bos) {
        s->saw_data = 1;
        d->saw_non_bos = 1;
    }
    if (pg->flags & ZOGG_EOS)
        s->eos = 1;
}

static int pull_packets(zogg_reasm *r, const zogg_page *pg, zogg_packet *out,
                        uint32_t cap, uint32_t *nout) {
    uint32_t n = 0;
    /* Reserve the entire batch so later packets cannot overwrite earlier ones. */
    uint32_t count = 0;
    for (uint32_t i = 0; i < pg->nseg; i++)
        count += pg->lace[i] < 255;
    if (count > cap)
        return ZOGG_ERR_OVERFLOW;
    zogg_reasm next = *r;
    int st = zogg_reasm_begin(&next, pg);
    if (st)
        return st;
    if ((pg->flags & ZOGG_EOS) && pg->nseg && pg->lace[pg->nseg - 1] == 255)
        return ZOGG_ERR_EOS;
    st = zogg_reasm_reserve(&next, pg->body_len);
    if (st)
        return st;
    for (;;) {
        zogg_packet pk;
        st = zogg_reasm_next(&next, &pk);
        if (st == ZOGG_NEED) {
            *r = next;
            *nout = n;
            return ZOGG_OK;
        }
        if (st != ZOGG_OK)
            return st;
        out[n++] = pk;
    }
}

static int push_args(const zogg_demux *d, const uint8_t *src, uint32_t len,
                     const uint32_t *consumed, const zogg_packet *out,
                     uint32_t out_cap, const uint32_t *nout) {
    if (!d || !consumed || !nout || (len && !src) || (out_cap && !out))
        return ZOGG_ERR_NULL;
    return ZOGG_OK;
}

int zogg_demux_push(zogg_demux *d, const uint8_t *src, uint32_t len, int final,
                    uint32_t *consumed, zogg_packet *out, uint32_t out_cap,
                    uint32_t *nout) {
    struct zogg_cursor cur;
    zogg_page pg;
    zogg_stream *s = NULL;
    int st = push_args(d, src, len, consumed, out, out_cap, nout);
    if (st)
        return st;
    cur.data = src;
    cur.len = len;
    cur.off = 0;
    *consumed = 0;
    *nout = 0;
    st = zogg_page_decode(cur.data, cur.len, final, &pg);
    if (st)
        return st;
    st = admit(d, &pg, &s);
    if (st)
        return st;
    st = pull_packets(&s->re, &pg, out, out_cap, nout);
    if (st)
        return st;
    commit_page(d, s, &pg);
    cur.off = pg.page_len;
    *consumed = cur.off;
    return ZOGG_OK;
}

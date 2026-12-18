/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

#include <string.h>

struct zpng_st {
    int ihdr, idat, closed, iend;
};

static int tag4(const uint8_t *t, char a, char b, char c, char d)
{
    return t[0] == (uint8_t)a && t[1] == (uint8_t)b &&
           t[2] == (uint8_t)c && t[3] == (uint8_t)d;
}

static int on_ihdr(struct zpng_doc *d, struct zpng_st *st,
                   const uint8_t *data, uint32_t len)
{
    int rc;
    if (st->ihdr || st->idat) return ZPNG_ERR_FORMAT;
    if (len != 13u) return ZPNG_ERR_FORMAT;
    if (data[8] != 8u) return ZPNG_ERR_FORMAT;
    if (data[10] != 0u || data[11] != 0u || data[12] != 0u) return ZPNG_ERR_FORMAT;
    if (data[9] == 2u) d->ch = 3;
    else if (data[9] == 6u) d->ch = 4;
    else return ZPNG_ERR_FORMAT;
    d->w = zpngi_be32(data);
    d->h = zpngi_be32(data + 4);
    rc = zpngi_measure(d->w, d->h, d->ch, NULL, NULL);
    if (rc) return rc;
    st->ihdr = 1;
    return ZPNG_OK;
}

static int on_idat(struct zpng_doc *d, struct zpng_st *st,
                   const uint8_t *data, uint32_t len)
{
    if (!st->ihdr || st->closed || st->iend) return ZPNG_ERR_FORMAT;
    st->idat = 1;
    if (len == 0u) return ZPNG_OK;
    if (!d->idat.p) {
        d->idat.p = data;
        d->idat.remaining = len;
    }
    d->idat.end = data + len;
    return ZPNG_OK;
}

static int on_iend(struct zpng_st *st, uint32_t len)
{
    if (!st->ihdr || !st->idat || st->iend) return ZPNG_ERR_FORMAT;
    if (len != 0u) return ZPNG_ERR_FORMAT;
    st->iend = 1;
    return ZPNG_OK;
}

static int on_plte(const struct zpng_st *st, uint32_t len)
{
    if (!st->ihdr || st->idat || st->iend) return ZPNG_ERR_FORMAT;
    if (len == 0u || (len % 3u) != 0u || len > 768u) return ZPNG_ERR_FORMAT;
    return ZPNG_OK;
}

static int on_skip(struct zpng_st *st, uint8_t kind)
{
    if (!st->ihdr || st->iend) return ZPNG_ERR_FORMAT;
    if ((kind & 0x20u) == 0u) return ZPNG_ERR_FORMAT;
    if (st->idat) st->closed = 1;
    return ZPNG_OK;
}

static int dispatch(struct zpng_doc *d, struct zpng_st *st, const uint8_t *type,
                    const uint8_t *data, uint32_t len)
{
    if (tag4(type, 'I', 'H', 'D', 'R')) return on_ihdr(d, st, data, len);
    if (tag4(type, 'I', 'D', 'A', 'T')) return on_idat(d, st, data, len);
    if (tag4(type, 'I', 'E', 'N', 'D')) return on_iend(st, len);
    if (tag4(type, 'P', 'L', 'T', 'E')) return on_plte(st, len);
    return on_skip(st, type[0]);
}

static int one_chunk(const uint8_t *in, size_t n, size_t *o,
                     struct zpng_doc *d, struct zpng_st *st)
{
    uint32_t len, got, crc;
    const uint8_t *type, *data;
    if (*o > n || n - *o < 12u) return ZPNG_ERR_TRUNC;
    len = zpngi_be32(in + *o);
    if (len > n - *o - 12u) return ZPNG_ERR_TRUNC;
    type = in + *o + 4;
    data = type + 4;
    got = zpngi_be32(data + len);
    crc = zpng_crc32(type, (size_t)len + 4u);
    if (got != crc) return ZPNG_ERR_CRC;
    *o += (size_t)len + 12u;
    return dispatch(d, st, type, data, len);
}

int zpngi_parse(const uint8_t *in, size_t n, struct zpng_doc *doc)
{
    static const uint8_t sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    struct zpng_st st;
    size_t o = 8;
    if (!in || !doc) return ZPNG_ERR_NULL;
    if (n < 8u) return ZPNG_ERR_TRUNC;
    if (memcmp(in, sig, 8) != 0) return ZPNG_ERR_FORMAT;
    memset(doc, 0, sizeof *doc);
    memset(&st, 0, sizeof st);
    while (o < n && !st.iend) {
        int rc = one_chunk(in, n, &o, doc, &st);
        if (rc) return rc;
    }
    if (!st.iend || o != n || !doc->idat.p) return ZPNG_ERR_FORMAT;
    return ZPNG_OK;
}

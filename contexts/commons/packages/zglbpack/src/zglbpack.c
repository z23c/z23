/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglbpack_internal.h"

#include <string.h>

static int fail(zglbpack_doc *out, int rc)
{
    memset(out, 0, sizeof *out);
    return rc;
}

static void wu32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static int load_u32(const uint8_t *p, size_t n, size_t off, uint32_t *o)
{
    if (off > n || n - off < 4u) return ZGLBPACK_ERR_TRUNC;
    *o = (uint32_t)p[off] | ((uint32_t)p[off + 1u] << 8) | ((uint32_t)p[off + 2u] << 16) |
         ((uint32_t)p[off + 3u] << 24);
    return ZGLBPACK_OK;
}

static int header_ok(const uint8_t *buf, size_t len, uint32_t *total)
{
    uint32_t magic = 0;
    uint32_t ver = 0;
    int rc;
    if (!buf) return ZGLBPACK_ERR_ARG;
    rc = load_u32(buf, len, 0, &magic);
    if (rc) return rc;
    if (magic != ZGLBPACK_MAGIC) return ZGLBPACK_ERR_MAGIC;
    if (len < 12u) return ZGLBPACK_ERR_TRUNC;
    rc = load_u32(buf, len, 4, &ver);
    if (rc) return rc;
    if (ver != ZGLBPACK_VERSION) return ZGLBPACK_ERR_VERSION;
    rc = load_u32(buf, len, 8, total);
    if (rc) return rc;
    if (*total != len) return ZGLBPACK_ERR_LENGTH;
    if ((*total & 3u) != 0) return ZGLBPACK_ERR_ALIGN;
    return ZGLBPACK_OK;
}

static int take_chunk(const uint8_t *buf, size_t len, size_t at, uint32_t *type, uint32_t *clen,
                      const uint8_t **data)
{
    uint32_t n = 0;
    uint32_t t = 0;
    int rc = load_u32(buf, len, at, &n);
    if (rc) return rc;
    rc = load_u32(buf, len, at + 4u, &t);
    if (rc) return rc;
    if ((n & 3u) != 0) return ZGLBPACK_ERR_ALIGN;
    if ((size_t)n > len - (at + 8u)) return ZGLBPACK_ERR_TRUNC;
    *clen = n;
    *type = t;
    *data = buf + at + 8u;
    return ZGLBPACK_OK;
}

static int note(zglbpack_doc *out, uint32_t type, size_t at, uint32_t clen, uint32_t payload)
{
    zglbpack_chunk *c;
    if (out->chunk_count >= ZGLBPACK_MAX_CHUNKS) return ZGLBPACK_ERR_CHUNK;
    if (at > UINT32_MAX - 8u) return ZGLBPACK_ERR_OVERFLOW;
    c = &out->chunks[out->chunk_count];
    c->type = type;
    c->data_off = (uint32_t)(at + 8u);
    c->length = clen;
    c->payload = payload;
    out->chunk_count++;
    return ZGLBPACK_OK;
}

static int take_json(zglbpack_doc *out, const uint8_t *data, uint32_t clen, uint32_t type, size_t at)
{
    size_t payload = 0;
    int rc;
    if (type != ZGLBPACK_CHUNK_JSON) return ZGLBPACK_ERR_ORDER;
    rc = zglbpack_json_payload(data, clen, &payload);
    if (rc) return rc;
    out->json = data;
    out->json_len = payload;
    return note(out, type, at, clen, (uint32_t)payload);
}

static int take_bin(zglbpack_doc *out, const uint8_t *data, uint32_t clen, size_t at, uint32_t index)
{
    size_t payload = 0;
    int rc;
    if (index != 1u) return ZGLBPACK_ERR_ORDER;
    if (out->bin_present) return ZGLBPACK_ERR_CHUNK;
    rc = zglbpack_bin_payload(out->json, out->json_len, data, clen, &payload);
    if (rc) return rc;
    out->bin = data;
    out->bin_len = payload;
    out->bin_present = 1;
    return note(out, ZGLBPACK_CHUNK_BIN, at, clen, (uint32_t)payload);
}

static int take_unknown(zglbpack_doc *out, uint32_t type, uint32_t clen, size_t at, uint32_t flags)
{
    if ((flags & ZGLBPACK_F_REJECT_UNKNOWN) != 0) return ZGLBPACK_ERR_CHUNK;
    return note(out, type, at, clen, clen);
}

static int consume(const uint8_t *buf, size_t len, size_t *at, uint32_t index, uint32_t flags,
                   zglbpack_doc *out)
{
    uint32_t type = 0;
    uint32_t clen = 0;
    const uint8_t *data = 0;
    int rc = take_chunk(buf, len, *at, &type, &clen, &data);
    if (rc) return rc;
    if (index == 0) rc = take_json(out, data, clen, type, *at);
    else if (type == ZGLBPACK_CHUNK_JSON) rc = ZGLBPACK_ERR_CHUNK;
    else if (type == ZGLBPACK_CHUNK_BIN) rc = take_bin(out, data, clen, *at, index);
    else rc = take_unknown(out, type, clen, *at, flags);
    if (rc) return rc;
    *at += 8u + (size_t)clen;
    return ZGLBPACK_OK;
}

static int ranges_overlap(const uint8_t *a, size_t an, const uint8_t *b, size_t bn);

int zglbpack_parse(const uint8_t *buf, size_t len, uint32_t flags, zglbpack_doc *out)
{
    uint32_t total = 0;
    size_t at = 12;
    uint32_t index = 0;
    int rc;
    if (!out) return ZGLBPACK_ERR_ARG;
    if (ranges_overlap(buf, len, (const uint8_t *)out, sizeof *out)) return ZGLBPACK_ERR_ALIAS;
    memset(out, 0, sizeof *out);
    rc = header_ok(buf, len, &total);
    if (rc) return fail(out, rc);
    while (at < len) {
        rc = consume(buf, len, &at, index, flags, out);
        if (rc) return fail(out, rc);
        index++;
        if (index > 64u) return fail(out, ZGLBPACK_ERR_CHUNK);
    }
    if (!out->json) return fail(out, ZGLBPACK_ERR_CHUNK);
    out->bytes = buf;
    out->size = len;
    return ZGLBPACK_OK;
}

static int padded(size_t n, size_t *out)
{
    size_t k = (size_t)((4u - (n & 3u)) & 3u);
    if (n > SIZE_MAX - k) return ZGLBPACK_ERR_OVERFLOW;
    *out = n + k;
    return ZGLBPACK_OK;
}

static int add_chunk(size_t *total, size_t payload)
{
    size_t p = 0;
    int rc = padded(payload, &p);
    if (rc) return rc;
    if (p > UINT32_MAX) return ZGLBPACK_ERR_OVERFLOW;
    if (*total > SIZE_MAX - 8u || *total + 8u > SIZE_MAX - p) return ZGLBPACK_ERR_OVERFLOW;
    *total += 8u + p;
    return ZGLBPACK_OK;
}

static int file_size(size_t json_len, const uint8_t *bin, size_t bin_len, size_t *out)
{
    size_t total = 12;
    int rc = add_chunk(&total, json_len);
    if (rc) return rc;
    if (bin) {
        rc = add_chunk(&total, bin_len);
        if (rc) return rc;
    }
    if (total > UINT32_MAX) return ZGLBPACK_ERR_OVERFLOW;
    *out = total;
    return ZGLBPACK_OK;
}

static int ranges_overlap(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    uintptr_t as;
    uintptr_t ae;
    uintptr_t bs;
    uintptr_t be;
    if (!a || !b) return 0;
    if (an == 0 || bn == 0) return 0;
    as = (uintptr_t)a;
    bs = (uintptr_t)b;
    if (an > UINTPTR_MAX - as) return 1;
    if (bn > UINTPTR_MAX - bs) return 1;
    ae = as + an;
    be = bs + bn;
    if (as < be && bs < ae) return 1;
    return 0;
}

static uint8_t *emit_chunk(uint8_t *p, uint32_t type, const uint8_t *src, size_t n, uint8_t padb)
{
    size_t k = (size_t)((4u - (n & 3u)) & 3u);
    size_t i;
    wu32(p, (uint32_t)(n + k));
    wu32(p + 4, type);
    p += 8;
    if (n) memcpy(p, src, n);
    p += n;
    for (i = 0; i < k; i++) p[i] = padb;
    return p + k;
}

int zglbpack_pack(const uint8_t *json, size_t json_len, const uint8_t *bin, size_t bin_len,
                  uint8_t *dst, size_t cap, size_t *written)
{
    size_t need = 0;
    uint8_t *p;
    int rc;
    if (!json || json_len == 0 || !dst || !written) return ZGLBPACK_ERR_ARG;
    if (bin_len > 0 && !bin) return ZGLBPACK_ERR_ARG;
    rc = file_size(json_len, bin, bin_len, &need);
    if (rc) return rc;
    if (need > cap) return ZGLBPACK_ERR_RANGE;
    if (ranges_overlap(dst, need, json, json_len)) return ZGLBPACK_ERR_ALIAS;
    if (bin && ranges_overlap(dst, need, bin, bin_len)) return ZGLBPACK_ERR_ALIAS;
    wu32(dst, ZGLBPACK_MAGIC);
    wu32(dst + 4, ZGLBPACK_VERSION);
    wu32(dst + 8, (uint32_t)need);
    p = emit_chunk(dst + 12, ZGLBPACK_CHUNK_JSON, json, json_len, (uint8_t)ZGLBPACK_PAD_JSON);
    if (bin) p = emit_chunk(p, ZGLBPACK_CHUNK_BIN, bin, bin_len, (uint8_t)ZGLBPACK_PAD_BIN);
    if ((size_t)(p - dst) != need) return ZGLBPACK_ERR_LENGTH;
    *written = need;
    return ZGLBPACK_OK;
}

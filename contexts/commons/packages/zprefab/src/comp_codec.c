/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Canonical little-endian binary component codec: fail-sticky writer and
 * reader primitives over caller-owned storage, the checksummed "ZPFB"
 * component record envelope, and the FNV-1a-64 integrity hash.
 */
#include <float.h>
#include <string.h>

#include "zprefab/zprefab.h"

static_assert(sizeof(float) == 4, "binary32 float required");
static_assert(sizeof(double) == 8, "binary64 double required");
static_assert(FLT_RADIX == 2, "radix-2 float format required");
static_assert(FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128, "IEEE-754 binary32 required");
static_assert(DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024, "IEEE-754 binary64 required");

static const uint8_t ZPFB_MAGIC[4] = { 'Z', 'P', 'F', 'B' };
static const uint64_t FNV_PRIME = 0x100000001b3ULL;
static const uint64_t EXP64 = 0x7ff0000000000000ULL; /* binary64 exponent mask */
static const uint64_t EXP32 = 0x7f800000ULL;         /* binary32 exponent mask */

/* ZPFB_OK when n more bytes fit in the writer; otherwise the first error
 * is recorded and replayed by every later call (fail-sticky). */
static int w_room(zpfb_writer *w, size_t n)
{
    if (w == NULL) return ZPFB_ERR_ARGS;
    if (w->status != ZPFB_OK) return w->status;
    if (w->buf == NULL) { w->status = ZPFB_ERR_ARGS; return ZPFB_ERR_ARGS; }
    if (n > w->cap - w->len) { w->status = ZPFB_ERR_BOUNDS; return ZPFB_ERR_BOUNDS; }
    return ZPFB_OK;
}

/* Same contract for a reader: out must be valid and n bytes must remain. */
static int r_check(zpfb_decoder *r, const void *out, size_t n)
{
    if (r == NULL) return ZPFB_ERR_ARGS;
    if (r->status != ZPFB_OK) return r->status;
    if (out == NULL || r->buf == NULL) { r->status = ZPFB_ERR_ARGS; return ZPFB_ERR_ARGS; }
    if (n > r->cap - r->pos) { r->status = ZPFB_ERR_TRUNC; return ZPFB_ERR_TRUNC; }
    return ZPFB_OK;
}

/* need is 64-bit so payload_len + 8 cannot wrap on a 32-bit size_t. */
static int r_need(zpfb_decoder *r, uint64_t need)
{
    if (r->status != ZPFB_OK) return r->status;
    if (need > (uint64_t)(r->cap - r->pos)) { r->status = ZPFB_ERR_TRUNC; return ZPFB_ERR_TRUNC; }
    return ZPFB_OK;
}

static void store_le(uint8_t *dst, uint64_t v, unsigned n)
{
    for (unsigned i = 0; i < n; i++) dst[i] = (uint8_t)(v >> (8u * i));
}

static uint64_t load_le(const uint8_t *src, unsigned n)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < n; i++) v |= (uint64_t)src[i] << (8u * i);
    return v;
}

uint64_t zpfb_fnv1a64_update(uint64_t state, const void *data, size_t len)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < len; i++) { state ^= p[i]; state *= FNV_PRIME; }
    return state;
}

uint64_t zpfb_fnv1a64(const void *data, size_t len)
{
    return zpfb_fnv1a64_update(ZPFB_FNV_BASIS, data, len);
}

int zpfb_writer_init(zpfb_writer *w, uint8_t *buf, size_t cap)
{
    if (w == NULL || buf == NULL) return ZPFB_ERR_ARGS;
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->status = ZPFB_OK;
    return ZPFB_OK;
}

int zpfb_decoder_init(zpfb_decoder *r, const uint8_t *buf, size_t cap)
{
    if (r == NULL || buf == NULL) return ZPFB_ERR_ARGS;
    r->buf = buf;
    r->cap = cap;
    r->pos = 0;
    r->status = ZPFB_OK;
    return ZPFB_OK;
}

static int put_uint(zpfb_writer *w, uint64_t v, unsigned n)
{
    int s = w_room(w, n);
    if (s != ZPFB_OK) return s;
    store_le(w->buf + w->len, v, n);
    w->len += n;
    return ZPFB_OK;
}

int zpfb_put_u8(zpfb_writer *w, uint8_t v) { return put_uint(w, v, 1); }
int zpfb_put_u16(zpfb_writer *w, uint16_t v) { return put_uint(w, v, 2); }
int zpfb_put_u32(zpfb_writer *w, uint32_t v) { return put_uint(w, v, 4); }
int zpfb_put_u64(zpfb_writer *w, uint64_t v) { return put_uint(w, v, 8); }

/* Strict float write: an all-ones exponent field (NaN or infinity) has no
 * single canonical bit pattern, so it is rejected. */
static int put_float(zpfb_writer *w, const void *v, unsigned n)
{
    uint64_t mask = n == 4 ? EXP32 : EXP64;
    uint64_t bits = 0;
    int s = w_room(w, n);
    if (s != ZPFB_OK) return s;
    memcpy(&bits, v, n);
    if ((bits & mask) == mask) { w->status = ZPFB_ERR_FLOAT; return ZPFB_ERR_FLOAT; }
    store_le(w->buf + w->len, bits, n);
    w->len += n;
    return ZPFB_OK;
}

int zpfb_put_f32(zpfb_writer *w, float v) { return put_float(w, &v, sizeof v); }
int zpfb_put_f64(zpfb_writer *w, double v) { return put_float(w, &v, sizeof v); }

int zpfb_put_bytes(zpfb_writer *w, const void *data, size_t len)
{
    int s = w_room(w, len);
    if (s != ZPFB_OK) return s;
    if (data == NULL && len != 0) { w->status = ZPFB_ERR_ARGS; return ZPFB_ERR_ARGS; }
    if (len != 0) memcpy(w->buf + w->len, data, len);
    w->len += len;
    return ZPFB_OK;
}

int zpfb_get_u8(zpfb_decoder *r, uint8_t *out)
{
    int s = r_check(r, out, 1);
    if (s != ZPFB_OK) return s;
    *out = r->buf[r->pos];
    r->pos += 1;
    return ZPFB_OK;
}

int zpfb_get_u16(zpfb_decoder *r, uint16_t *out)
{
    int s = r_check(r, out, 2);
    if (s != ZPFB_OK) return s;
    *out = (uint16_t)load_le(r->buf + r->pos, 2);
    r->pos += 2;
    return ZPFB_OK;
}

int zpfb_get_u32(zpfb_decoder *r, uint32_t *out)
{
    int s = r_check(r, out, 4);
    if (s != ZPFB_OK) return s;
    *out = (uint32_t)load_le(r->buf + r->pos, 4);
    r->pos += 4;
    return ZPFB_OK;
}

int zpfb_get_u64(zpfb_decoder *r, uint64_t *out)
{
    int s = r_check(r, out, 8);
    if (s != ZPFB_OK) return s;
    *out = load_le(r->buf + r->pos, 8);
    r->pos += 8;
    return ZPFB_OK;
}

int zpfb_get_f32(zpfb_decoder *r, float *out)
{
    uint32_t bits;
    int s = r_check(r, out, 4);
    if (s != ZPFB_OK) return s;
    bits = (uint32_t)load_le(r->buf + r->pos, 4);
    memcpy(out, &bits, sizeof bits);
    r->pos += 4;
    return ZPFB_OK;
}

int zpfb_get_f64(zpfb_decoder *r, double *out)
{
    uint64_t bits;
    int s = r_check(r, out, 8);
    if (s != ZPFB_OK) return s;
    bits = load_le(r->buf + r->pos, 8);
    memcpy(out, &bits, sizeof bits);
    r->pos += 8;
    return ZPFB_OK;
}

int zpfb_get_bytes(zpfb_decoder *r, void *out, size_t len)
{
    int s = r_check(r, out, len);
    if (s != ZPFB_OK) return s;
    if (len != 0) memcpy(out, r->buf + r->pos, len);
    r->pos += len;
    return ZPFB_OK;
}

int zpfb_write_record(zpfb_writer *w, uint32_t type_id, const void *payload,
                      uint32_t payload_len)
{
    size_t start;
    int s;
    if (w == NULL) return ZPFB_ERR_ARGS;
    if (payload == NULL && payload_len != 0) { w->status = ZPFB_ERR_ARGS; return ZPFB_ERR_ARGS; }
    start = w->len;
    s = zpfb_put_bytes(w, ZPFB_MAGIC, sizeof ZPFB_MAGIC);
    if (s == ZPFB_OK) s = zpfb_put_u16(w, ZPFB_SCHEMA_VERSION);
    if (s == ZPFB_OK) s = zpfb_put_u32(w, type_id);
    if (s == ZPFB_OK) s = zpfb_put_u32(w, payload_len);
    if (s == ZPFB_OK) s = zpfb_put_bytes(w, payload, payload_len);
    if (s != ZPFB_OK) return s;
    return zpfb_put_u64(w, zpfb_fnv1a64(w->buf + start, w->len - start));
}

/* Reads the 14-byte header; the checksum covers it, so a wrong magic or
 * schema is reported before any payload byte is examined. */
static int read_header(zpfb_decoder *r, zpfb_record *rec)
{
    uint8_t magic[4];
    int s = zpfb_get_bytes(r, magic, sizeof magic);
    if (s != ZPFB_OK) return s;
    if (memcmp(magic, ZPFB_MAGIC, sizeof magic) != 0) {
        r->status = ZPFB_ERR_MAGIC;
        return ZPFB_ERR_MAGIC;
    }
    s = zpfb_get_u16(r, &rec->schema_ver);
    if (s == ZPFB_OK && rec->schema_ver != ZPFB_SCHEMA_VERSION) {
        r->status = ZPFB_ERR_SCHEMA;
        return ZPFB_ERR_SCHEMA;
    }
    if (s == ZPFB_OK) s = zpfb_get_u32(r, &rec->type_id);
    if (s == ZPFB_OK) s = zpfb_get_u32(r, &rec->payload_len);
    return s;
}

int zpfb_read_record(zpfb_decoder *r, zpfb_record *out)
{
    zpfb_record rec = {0, 0, NULL, 0, 0};
    uint64_t sum;
    size_t start;
    int s;
    if (r == NULL) return ZPFB_ERR_ARGS;
    if (out == NULL) { r->status = ZPFB_ERR_ARGS; return ZPFB_ERR_ARGS; }
    start = r->pos;
    s = read_header(r, &rec);
    if (s != ZPFB_OK) return s;
    if (r_need(r, (uint64_t)rec.payload_len + 8u) != ZPFB_OK) return r->status;
    rec.payload = r->buf + r->pos;
    rec.checksum = load_le(r->buf + r->pos + rec.payload_len, 8);
    sum = zpfb_fnv1a64(r->buf + start, r->pos - start + rec.payload_len);
    if (sum != rec.checksum) { r->status = ZPFB_ERR_CHECKSUM; return ZPFB_ERR_CHECKSUM; }
    r->pos += (size_t)rec.payload_len + 8u;
    *out = rec;
    return ZPFB_OK;
}

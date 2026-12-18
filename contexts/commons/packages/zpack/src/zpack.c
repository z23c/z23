/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpack/zpack.h"

#include <float.h>
#include <string.h>

static_assert(sizeof(double) == 8 && FLT_RADIX == 2 && DBL_MANT_DIG == 53 &&
              DBL_MAX_EXP == 1024 && DBL_MIN_EXP == -1021, "binary64 required");

static uint64_t load_le(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    while (n) v = (v << 8) | p[--n];
    return v;
}

static void store_le(uint8_t *p, unsigned n, uint64_t v)
{
    for (unsigned i = 0; i < n; ++i) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static bool nan_bits(uint64_t bits)
{
    return (bits & UINT64_C(0x7fffffffffffffff)) > UINT64_C(0x7ff0000000000000);
}

static size_t put_var(uint8_t *p, uint64_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 127;
        v >>= 7;
        p[n++] = v ? b | 128 : b;
    } while (v);
    return n;
}

static bool append(struct zpack_enc *e, uint16_t id, enum zpack_wire_type type,
                   const void *data, size_t len)
{
    uint8_t header[13];
    store_le(header, 2, id);
    header[2] = (uint8_t)type;
    size_t n = 3;
    if (type >= ZPACK_BYTES) n += put_var(header + 3, len);
    if (!e || !e->data || e->len > e->cap || (!data && len)) return false;
    size_t room = e->cap - e->len;
    if (room < n || len > room - n) return false;
    uint8_t *p = e->data + e->len;
    if (len) memmove(p + n, data, len);
    memcpy(p, header, n);
    e->len += n + len;
    return true;
}

bool zpack_enc_u64(struct zpack_enc *e, uint16_t id, uint64_t v)
{
    uint8_t buf[10];
    size_t n = put_var(buf, v);
    return append(e, id, ZPACK_U64, buf, n);
}

bool zpack_enc_i64(struct zpack_enc *e, uint16_t id, int64_t v)
{
    uint8_t buf[10];
    uint64_t zig = ((uint64_t)v << 1) ^ (uint64_t)-(v < 0);
    size_t n = put_var(buf, zig);
    return append(e, id, ZPACK_I64, buf, n);
}

bool zpack_enc_f64(struct zpack_enc *e, uint16_t id, double v)
{
    uint64_t bits;
    uint8_t buf[8];
    memcpy(&bits, &v, sizeof bits);
    if (e && e->strict && nan_bits(bits)) return false;
    store_le(buf, 8, bits);
    return append(e, id, ZPACK_F64, buf, sizeof buf);
}

bool zpack_enc_bytes(struct zpack_enc *e, uint16_t id, const void *data, size_t len)
{
    return append(e, id, ZPACK_BYTES, data, len);
}

bool zpack_enc_str(struct zpack_enc *e, uint16_t id, const char *data, size_t len)
{
    return append(e, id, ZPACK_STR, data, len);
}

static bool valid(struct zpack_dec d)
{
    while (d.len)
        if (!zpack_dec_skip(&d)) return false;
    return true;
}

bool zpack_enc_nested(struct zpack_enc *e, uint16_t id, const void *data, size_t len)
{
    if (!e || e->len > e->cap || len > e->cap - e->len) return false;
    struct zpack_dec child = {data, len, e->strict, 1};
    return valid(child) && append(e, id, ZPACK_NESTED, data, len);
}

static void consume(struct zpack_dec *d, size_t n)
{
    d->data += n;
    d->len -= n;
}

static bool get_var(struct zpack_dec *d, uint64_t *out)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 10 && d->len; ++i) {
        uint8_t b = *d->data;
        consume(d, 1);
        if (i == 9 && b > 1) return false;
        v |= (uint64_t)(b & 127) << (7 * i);
        if (b < 128) {
            if (i && !b) return false;
            *out = v;
            return true;
        }
    }
    return false;
}

bool zpack_dec_peek(const struct zpack_dec *d, uint16_t *id, enum zpack_wire_type *type)
{
    if (!d || !d->data || d->len < 3 || !id || !type || d->depth > ZPACK_MAX_DEPTH)
        return false;
    uint8_t tag = d->data[2];
    if (tag < ZPACK_U64 || tag > ZPACK_NESTED) return false;
    *id = (uint16_t)load_le(d->data, 2);
    *type = (enum zpack_wire_type)tag;
    return true;
}

static bool read_span(struct zpack_dec *d, struct zpack_field *f)
{
    uint64_t n;
    if (!get_var(d, &n) || n > d->len) return false;
    if (f->type == ZPACK_NESTED) {
        if (d->depth >= ZPACK_MAX_DEPTH) return false;
        f->value.nested = (struct zpack_dec){d->data, n, d->strict, d->depth + 1};
        if (!valid(f->value.nested)) return false;
    } else {
        f->value.bytes.data = d->data;
        f->value.bytes.len = n;
    }
    consume(d, n);
    return true;
}

static bool read_value(struct zpack_dec *d, struct zpack_field *f)
{
    uint64_t v;
    switch (f->type) {
    case ZPACK_U64:
        return get_var(d, &f->value.u64);
    case ZPACK_I64:
        if (!get_var(d, &v)) return false;
        f->value.i64 = (v & 1) ? -1 - (int64_t)(v >> 1) : (int64_t)(v >> 1);
        return true;
    case ZPACK_F64:
        if (d->len < 8) return false;
        v = load_le(d->data, 8);
        if (d->strict && nan_bits(v)) return false;
        memcpy(&f->value.f64, &v, sizeof v);
        consume(d, 8);
        return true;
    default:
        return read_span(d, f);
    }
}

bool zpack_dec_next(struct zpack_dec *d, struct zpack_field *field)
{
    struct zpack_field f;
    if (!field || !zpack_dec_peek(d, &f.id, &f.type)) return false;
    struct zpack_dec next = *d;
    consume(&next, 3);
    if (!read_value(&next, &f)) return false;
    *field = f;
    *d = next;
    return true;
}

bool zpack_dec_skip(struct zpack_dec *d)
{
    struct zpack_field ignored;
    return zpack_dec_next(d, &ignored);
}

static uint64_t digest(const uint8_t *frame, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i) {
        if (i >= 8 && i < ZPACK_HEADER_SIZE) continue;
        h = (h ^ frame[i]) * UINT64_C(1099511628211);
    }
    return h;
}

bool zpack_seal_frame(const struct zpack_enc *payload, uint16_t version,
                      uint8_t *out, size_t cap, size_t *written)
{
    if (!payload || !out || !written || cap < ZPACK_HEADER_SIZE) return false;
    size_t n = payload->len;
    if (n > payload->cap || n > UINT32_MAX || n > cap - ZPACK_HEADER_SIZE) return false;
    if (!valid((struct zpack_dec){payload->data, n, payload->strict, 0})) return false;
    if (n) memmove(out + ZPACK_HEADER_SIZE, payload->data, n);
    out[0] = 0x5a;
    out[1] = 0x50;
    store_le(out + 2, 2, version);
    store_le(out + 4, 4, n);
    store_le(out + 8, 8, digest(out, ZPACK_HEADER_SIZE + n));
    *written = ZPACK_HEADER_SIZE + n;
    return true;
}

bool zpack_open_frame(const uint8_t *frame, size_t len, bool strict,
                      uint16_t *version, struct zpack_dec *payload)
{
    if (!frame || !version || !payload || len < ZPACK_HEADER_SIZE) return false;
    if (frame[0] != 0x5a || frame[1] != 0x50) return false;
    size_t n = len - ZPACK_HEADER_SIZE;
    if (load_le(frame + 4, 4) != n || load_le(frame + 8, 8) != digest(frame, len))
        return false;
    struct zpack_dec d = {frame + ZPACK_HEADER_SIZE, n, strict, 0};
    if (!valid(d)) return false;
    *version = (uint16_t)load_le(frame + 2, 2);
    *payload = d;
    return true;
}

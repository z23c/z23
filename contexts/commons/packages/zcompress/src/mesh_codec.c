/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompress/zcompress.h"

uint32_t zcomp_zigzag_encode(int32_t value) {
    uint32_t n = (uint32_t)value;
    return (n << 1) ^ (0u - (n >> 31));
}

int32_t zcomp_zigzag_decode(uint32_t value) {
    uint32_t sign = 0u - (value & 1u);
    return (int32_t)((value >> 1) ^ sign);
}

static int varint_group(uint32_t *acc, uint32_t bits, uint32_t i) {
    if (i >= 5u) return 0;
    if (i == 4u && bits > 0x0fu) return 0;
    *acc |= bits << (i * 7u);
    return 1;
}

size_t zcomp_varint_encode(uint32_t value, uint8_t *dst, size_t cap) {
    uint8_t tmp[5];
    size_t n = 0;
    size_t i;
    if (!dst) return 0u;
    do {
        uint8_t b;
        if (n >= 5u) return 0u;
        b = (uint8_t)(value & 0x7fu);
        value >>= 7;
        if (value != 0u) b = (uint8_t)(b | 0x80u);
        tmp[n++] = b;
    } while (value != 0u);
    if (n > cap) return 0u;
    for (i = 0; i < n; i++) dst[i] = tmp[i];
    return n;
}

size_t zcomp_varint_decode(const uint8_t *src, size_t src_n, uint32_t *value) {
    uint32_t acc = 0;
    uint32_t i;
    if (!src || !value || src_n == 0u) return 0u;
    for (i = 0; i < 5u && i < src_n; i++) {
        uint32_t bits = (uint32_t)(src[i] & 0x7fu);
        if (!varint_group(&acc, bits, i)) return 0u;
        if ((src[i] & 0x80u) != 0u) continue;
        *value = acc;
        return (size_t)i + 1u;
    }
    return 0u;
}

static int span_args(const void *in, size_t in_n, const void *out, size_t out_n,
                     const size_t *got) {
    if (!got) return ZCOMP_ERR_ARG;
    if (in_n && !in) return ZCOMP_ERR_ARG;
    if (out_n && !out) return ZCOMP_ERR_ARG;
    if (in_n > UINT32_MAX || out_n > UINT32_MAX) return ZCOMP_ERR_RANGE;
    return ZCOMP_OK;
}

static int residual_of(uint32_t index, uint32_t high, int32_t *delta) {
    int64_t d = (int64_t)index - (int64_t)high;
    if (d > (int64_t)INT32_MAX || d < (int64_t)INT32_MIN) return ZCOMP_ERR_RANGE;
    *delta = (int32_t)d;
    return ZCOMP_OK;
}

static int apply_residual(uint32_t high, int32_t delta, uint32_t *index,
                          uint32_t *next) {
    if (delta >= 0) {
        uint32_t ahead = (uint32_t)delta;
        if (ahead > UINT32_MAX - high) return ZCOMP_ERR_RANGE;
        *index = high + ahead;
        if (*index == UINT32_MAX) return ZCOMP_ERR_RANGE;
        *next = *index + 1u;
        return ZCOMP_OK;
    }
    {
        uint32_t back = (uint32_t)(-(int64_t)delta);
        if (back > high) return ZCOMP_ERR_FORMAT;
        *index = high - back;
        *next = high;
        return ZCOMP_OK;
    }
}

static int emit_u32(uint32_t code, uint8_t **wp, uint8_t *end) {
    size_t room;
    size_t n;
    if (*wp > end) return ZCOMP_ERR_NOSPACE;
    room = (size_t)(end - *wp);
    n = zcomp_varint_encode(code, *wp, room);
    if (n == 0u) return ZCOMP_ERR_NOSPACE;
    *wp += n;
    return ZCOMP_OK;
}

static int encode_one(uint32_t index, uint32_t *high, uint8_t **wp,
                      uint8_t *end) {
    int32_t delta = 0;
    uint32_t produced = 0;
    uint32_t next = *high;
    int rc = residual_of(index, *high, &delta);
    if (rc) return rc;
    rc = apply_residual(*high, delta, &produced, &next);
    if (rc) return rc;
    rc = emit_u32(zcomp_zigzag_encode(delta), wp, end);
    if (rc) return rc;
    *high = next;
    return ZCOMP_OK;
}

static int take_varint(const uint8_t **ip, const uint8_t *end, uint32_t *code) {
    size_t avail;
    size_t n;
    if (*ip > end) return ZCOMP_ERR_FORMAT;
    avail = (size_t)(end - *ip);
    n = zcomp_varint_decode(*ip, avail, code);
    if (n == 0u || n > avail) return ZCOMP_ERR_FORMAT;
    *ip += n;
    return ZCOMP_OK;
}

static int decode_one(const uint8_t **ip, const uint8_t *end, uint32_t *high,
                      uint32_t *index) {
    uint32_t code = 0;
    uint32_t next = 0;
    int rc = take_varint(ip, end, &code);
    if (rc) return rc;
    rc = apply_residual(*high, zcomp_zigzag_decode(code), index, &next);
    if (rc) return rc;
    *high = next;
    return ZCOMP_OK;
}

int zcomp_mesh_encode_indices(const uint32_t *indices, size_t count,
                              uint8_t *dst, size_t dst_cap, size_t *out_n) {
    uint8_t *wp;
    uint8_t *end;
    uint32_t high = 0;
    size_t i;
    int rc = span_args(indices, count, dst, dst_cap, out_n);
    if (rc) return rc;
    *out_n = 0;
    if (count == 0u) return ZCOMP_OK;
    if (!dst) return ZCOMP_ERR_NOSPACE;
    wp = dst;
    end = dst + dst_cap;
    for (i = 0; i < count; i++) {
        rc = encode_one(indices[i], &high, &wp, end);
        if (rc) return rc;
    }
    *out_n = (size_t)(wp - dst);
    return ZCOMP_OK;
}

int zcomp_mesh_decode_indices(const uint8_t *src, size_t src_n,
                              uint32_t *indices, size_t count, size_t *out_n) {
    const uint8_t *ip;
    const uint8_t *end;
    uint32_t high = 0;
    size_t i;
    int rc = span_args(src, src_n, indices, count, out_n);
    if (rc) return rc;
    *out_n = 0;
    if (src_n == 0u) return count == 0u ? ZCOMP_OK : ZCOMP_ERR_FORMAT;
    ip = src;
    end = src + src_n;
    for (i = 0; i < count; i++) {
        rc = decode_one(&ip, end, &high, &indices[i]);
        if (rc) return rc;
    }
    if (ip != end) return ZCOMP_ERR_FORMAT;
    *out_n = count;
    return ZCOMP_OK;
}

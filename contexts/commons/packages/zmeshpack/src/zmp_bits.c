/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmp_internal.h"

#include <string.h>

int zmp_f_finite(float value)
{
    uint32_t bits = 0;
    memcpy(&bits, &value, sizeof bits);
    return (bits & 0x7f800000u) != 0x7f800000u;
}

float zmp_absf(float value)
{
    if (value < 0.f) return -value;
    return value;
}

float zmp_sqrtf(float value)
{
    float guess;
    int i;
    if (!(value > 0.f)) return 0.f;
    guess = (value > 1.f) ? value : 1.f;
    for (i = 0; i < 6; i++) {
        float quot = value / guess;
        float sum = guess + quot;
        guess = sum * 0.5f;
    }
    return guess;
}

uint16_t zmp_unorm(float t)
{
    volatile double prod;
    double scaled;
    if (t <= 0.f) return 0;
    if (t >= 1.f) return 65535;
    prod = (double)t * 65535.0;
    scaled = prod + 0.5;
    if (scaled >= 65535.0) return 65535;
    return (uint16_t)scaled;
}

uint32_t zmp_zigzag(int32_t value)
{
    uint32_t bits = (uint32_t)value;
    return (bits << 1) ^ (0u - (bits >> 31));
}

int32_t zmp_unzigzag(uint32_t value)
{
    uint32_t sign = 0u - (value & 1u);
    return (int32_t)((value >> 1) ^ sign);
}

int zmp_ranges_overlap(const void *a, size_t a_n, const void *b, size_t b_n)
{
    uintptr_t aa;
    uintptr_t bb;
    if (a_n == 0 || b_n == 0) return 0;
    if (!a || !b) return 0;
    aa = (uintptr_t)a;
    bb = (uintptr_t)b;
    if (aa <= bb) {
        if (aa > UINTPTR_MAX - a_n) return 1;
        return bb < aa + a_n;
    }
    if (bb > UINTPTR_MAX - b_n) return 1;
    return aa < bb + b_n;
}

int zmp_reader_open(struct zmp_reader *r, const uint8_t *data, size_t size)
{
    if (!r) return ZMP_ERR_NULL;
    r->data = data;
    r->size = size;
    r->bit = 0;
    r->status = ZMP_OK;
    if (size > SIZE_MAX / 8u) {
        r->status = ZMP_ERR_OVERFLOW;
        return ZMP_ERR_OVERFLOW;
    }
    if (size && !data) {
        r->status = ZMP_ERR_NULL;
        return ZMP_ERR_NULL;
    }
    return ZMP_OK;
}

int zmp_read_bits(struct zmp_reader *r, unsigned width, uint32_t *out)
{
    unsigned i;
    uint32_t acc = 0;
    if (!r || !out) return ZMP_ERR_NULL;
    if (r->status != ZMP_OK) return r->status;
    if (width == 0u || width > 32u) {
        r->status = ZMP_ERR_RANGE;
        return ZMP_ERR_RANGE;
    }
    for (i = 0; i < width; i++) {
        size_t byte = r->bit >> 3;
        unsigned shift;
        uint32_t bit;
        if (byte >= r->size) {
            r->status = ZMP_ERR_FORMAT;
            return ZMP_ERR_FORMAT;
        }
        shift = (unsigned)(r->bit & 7u);
        bit = (uint32_t)((r->data[byte] >> shift) & 1u);
        acc |= bit << i;
        r->bit++;
    }
    *out = acc;
    return ZMP_OK;
}

int zmp_read_u16(struct zmp_reader *r, uint16_t *out)
{
    uint32_t value = 0;
    int rc;
    if (!out) return ZMP_ERR_NULL;
    rc = zmp_read_bits(r, 16u, &value);
    if (rc != ZMP_OK) return rc;
    *out = (uint16_t)value;
    return ZMP_OK;
}

int zmp_read_u32(struct zmp_reader *r, uint32_t *out)
{
    return zmp_read_bits(r, 32u, out);
}

int zmp_read_f32(struct zmp_reader *r, float *out)
{
    uint32_t bits = 0;
    float value;
    int rc;
    if (!out) return ZMP_ERR_NULL;
    rc = zmp_read_u32(r, &bits);
    if (rc != ZMP_OK) return rc;
    memcpy(&value, &bits, sizeof value);
    if (!zmp_f_finite(value)) {
        if (r) r->status = ZMP_ERR_RANGE;
        return ZMP_ERR_RANGE;
    }
    *out = value;
    return ZMP_OK;
}

static int varint_finish(struct zmp_reader *r, unsigned index, uint32_t low,
                         uint32_t acc, uint32_t *out)
{
    if (index > 0u && low == 0u) {
        r->status = ZMP_ERR_FORMAT;
        return ZMP_ERR_FORMAT;
    }
    *out = acc;
    return ZMP_OK;
}

int zmp_read_varint(struct zmp_reader *r, uint32_t *out)
{
    uint32_t acc = 0;
    unsigned i;
    if (!r || !out) return ZMP_ERR_NULL;
    if (r->status != ZMP_OK) return r->status;
    for (i = 0; i < 5u; i++) {
        uint32_t bits = 0;
        uint32_t low;
        int rc = zmp_read_bits(r, 8u, &bits);
        if (rc != ZMP_OK) return rc;
        low = bits & 0x7fu;
        if (i == 4u && low > 0x0fu) {
            r->status = ZMP_ERR_FORMAT;
            return ZMP_ERR_FORMAT;
        }
        acc |= low << (i * 7u);
        if ((bits & 0x80u) == 0u) return varint_finish(r, i, low, acc, out);
    }
    r->status = ZMP_ERR_FORMAT;
    return ZMP_ERR_FORMAT;
}

int zmp_reader_done(const struct zmp_reader *r)
{
    size_t end;
    if (!r) return ZMP_ERR_NULL;
    if (r->status != ZMP_OK) return r->status;
    if (r->size > SIZE_MAX / 8u) return ZMP_ERR_OVERFLOW;
    end = r->size * 8u;
    if (r->bit != end) return ZMP_ERR_FORMAT;
    return ZMP_OK;
}

int zmp_writer_open(struct zmp_writer *w, uint8_t *data, size_t cap)
{
    if (!w) return ZMP_ERR_NULL;
    w->data = data;
    w->cap = cap;
    w->bit = 0;
    w->status = ZMP_OK;
    if (cap > SIZE_MAX / 8u) {
        w->status = ZMP_ERR_OVERFLOW;
        return ZMP_ERR_OVERFLOW;
    }
    if (cap && !data) {
        w->status = ZMP_ERR_NULL;
        return ZMP_ERR_NULL;
    }
    return ZMP_OK;
}

int zmp_write_bits(struct zmp_writer *w, unsigned width, uint32_t value)
{
    unsigned i;
    if (!w) return ZMP_ERR_NULL;
    if (w->status != ZMP_OK) return w->status;
    if (width == 0u || width > 32u) {
        w->status = ZMP_ERR_RANGE;
        return ZMP_ERR_RANGE;
    }
    for (i = 0; i < width; i++) {
        size_t byte = w->bit >> 3;
        unsigned shift;
        if (byte >= w->cap) {
            w->status = ZMP_ERR_NOSPACE;
            return ZMP_ERR_NOSPACE;
        }
        shift = (unsigned)(w->bit & 7u);
        if (shift == 0u) w->data[byte] = 0;
        if (((value >> i) & 1u) != 0u) {
            uint8_t mask = (uint8_t)(1u << shift);
            w->data[byte] = (uint8_t)(w->data[byte] | mask);
        }
        w->bit++;
    }
    return ZMP_OK;
}

int zmp_write_u16(struct zmp_writer *w, uint16_t value)
{
    return zmp_write_bits(w, 16u, value);
}

int zmp_write_u32(struct zmp_writer *w, uint32_t value)
{
    return zmp_write_bits(w, 32u, value);
}

int zmp_write_f32(struct zmp_writer *w, float value)
{
    uint32_t bits = 0;
    memcpy(&bits, &value, sizeof bits);
    return zmp_write_u32(w, bits);
}

int zmp_write_varint(struct zmp_writer *w, uint32_t value)
{
    unsigned i;
    for (i = 0; i < 5u; i++) {
        uint32_t low = value & 0x7fu;
        int rc;
        value >>= 7;
        if (value != 0u) low |= 0x80u;
        rc = zmp_write_bits(w, 8u, low);
        if (rc != ZMP_OK) return rc;
        if (value == 0u) return ZMP_OK;
    }
    if (w) w->status = ZMP_ERR_RANGE;
    return ZMP_ERR_RANGE;
}

size_t zmp_writer_bytes(const struct zmp_writer *w)
{
    if (!w) return 0;
    return (w->bit + 7u) / 8u;
}

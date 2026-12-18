/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmp_internal.h"

int zmp_step(uint32_t high, int32_t delta, uint32_t *index, uint32_t *next)
{
    if (!index || !next) return ZMP_ERR_NULL;
    if (delta >= 0) {
        uint32_t ahead = (uint32_t)delta;
        uint32_t sum;
        if (ahead > UINT32_MAX - high) return ZMP_ERR_RANGE;
        sum = high + ahead;
        if (sum == UINT32_MAX) return ZMP_ERR_RANGE;
        *index = sum;
        *next = sum + 1u;
        return ZMP_OK;
    }
    {
        int64_t back = -(int64_t)delta;
        if (back > (int64_t)high) return ZMP_ERR_FORMAT;
        *index = high - (uint32_t)back;
        *next = high;
        return ZMP_OK;
    }
}

static int emit_one(struct zmp_writer *w, uint32_t index, uint32_t *high)
{
    int64_t gap = (int64_t)index - (int64_t)(*high);
    int32_t delta;
    uint32_t got = 0;
    uint32_t next = 0;
    int rc;
    if (gap > (int64_t)INT32_MAX || gap < (int64_t)INT32_MIN) return ZMP_ERR_RANGE;
    delta = (int32_t)gap;
    rc = zmp_step(*high, delta, &got, &next);
    if (rc != ZMP_OK) return rc;
    rc = zmp_write_varint(w, zmp_zigzag(delta));
    if (rc != ZMP_OK) return rc;
    *high = next;
    return ZMP_OK;
}

int zmp_index_walk(struct zmp_reader *r, uint32_t *idx, size_t count,
                   const uint32_t *limit)
{
    uint32_t high = 0;
    size_t i;
    if (!r) return ZMP_ERR_NULL;
    for (i = 0; i < count; i++) {
        uint32_t code = 0;
        uint32_t index = 0;
        uint32_t next = 0;
        int rc = zmp_read_varint(r, &code);
        if (rc != ZMP_OK) return rc;
        rc = zmp_step(high, zmp_unzigzag(code), &index, &next);
        if (rc != ZMP_OK) return rc;
        if (limit && index >= *limit) return ZMP_ERR_RANGE;
        if (idx) idx[i] = index;
        high = next;
    }
    return ZMP_OK;
}

static int index_args(const void *buf, size_t count, const size_t *out_n)
{
    if (!out_n) return ZMP_ERR_NULL;
    if (count > SIZE_MAX / sizeof(uint32_t)) return ZMP_ERR_OVERFLOW;
    if (count && !buf) return ZMP_ERR_NULL;
    return ZMP_OK;
}

int zmp_index_encode(const uint32_t *idx, size_t count,
                     uint8_t *dst, size_t cap, size_t *out_n)
{
    struct zmp_writer w;
    uint32_t high = 0;
    size_t i;
    int rc = index_args(idx, count, out_n);
    if (rc != ZMP_OK) return rc;
    *out_n = 0;
    if (count == 0) return ZMP_OK;
    if (!dst) return ZMP_ERR_NOSPACE;
    if (zmp_ranges_overlap(idx, count * sizeof *idx, dst, cap))
        return ZMP_ERR_ALIAS;
    rc = zmp_writer_open(&w, dst, cap);
    if (rc != ZMP_OK) return rc;
    for (i = 0; i < count; i++) {
        rc = emit_one(&w, idx[i], &high);
        if (rc != ZMP_OK) return rc;
    }
    *out_n = zmp_writer_bytes(&w);
    return ZMP_OK;
}

int zmp_index_decode(const uint8_t *src, size_t src_n,
                     uint32_t *idx, size_t count, size_t *out_n)
{
    struct zmp_reader r;
    int rc = index_args(idx, count, out_n);
    if (rc != ZMP_OK) return rc;
    *out_n = 0;
    if (src_n && !src) return ZMP_ERR_NULL;
    if (count && src && zmp_ranges_overlap(src, src_n, idx, count * sizeof *idx))
        return ZMP_ERR_ALIAS;
    rc = zmp_reader_open(&r, src, src_n);
    if (rc != ZMP_OK) return rc;
    rc = zmp_index_walk(&r, 0, count, 0);
    if (rc != ZMP_OK) return rc;
    rc = zmp_reader_done(&r);
    if (rc != ZMP_OK) return rc;
    rc = zmp_reader_open(&r, src, src_n);
    if (rc != ZMP_OK) return rc;
    rc = zmp_index_walk(&r, idx, count, 0);
    if (rc != ZMP_OK) return rc;
    *out_n = count;
    return ZMP_OK;
}

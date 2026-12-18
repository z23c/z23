/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

#include <string.h>

static int zf_si_bounds(const zflac_info *info)
{
    if (info->min_block < 16u || info->min_block > info->max_block)
        return ZFLAC_ERR_INFO;
    if (info->max_block > ZFLAC_MAX_BLOCK)
        return ZFLAC_ERR_INFO;
    if (info->sample_rate == 0u || info->sample_rate > 655350u)
        return ZFLAC_ERR_INFO;
    if (info->channels < 1u || info->channels > ZFLAC_MAX_CHANNELS)
        return ZFLAC_ERR_INFO;
    if (info->bits_per_sample < ZFLAC_MIN_BPS)
        return ZFLAC_ERR_INFO;
    if (info->bits_per_sample > ZFLAC_MAX_BPS)
        return ZFLAC_ERR_INFO;
    if (info->min_frame && info->max_frame && info->min_frame > info->max_frame)
        return ZFLAC_ERR_INFO;
    return ZFLAC_OK;
}

static int zf_si_load(const uint8_t *p, zflac_info *info)
{
    zf_rd r;
    uint32_t rate, chm1, bpsm1, hi, lo;

    zf_rd_init(&r, p, ZFLAC_STREAMINFO_BYTES, 0);
    info->min_block = zf_get(&r, 16);
    info->max_block = zf_get(&r, 16);
    info->min_frame = zf_get(&r, 24);
    info->max_frame = zf_get(&r, 24);
    rate = zf_get(&r, 20);
    chm1 = zf_get(&r, 3);
    bpsm1 = zf_get(&r, 5);
    hi = zf_get(&r, 4);
    lo = zf_get(&r, 32);
    if (r.err)
        return r.err;
    if (r.b != 0u || r.i != 18u)
        return ZFLAC_ERR_INFO;
    memcpy(info->md5, p + 18, 16);
    info->sample_rate = rate;
    info->channels = chm1 + 1u;
    info->bits_per_sample = bpsm1 + 1u;
    info->total_samples = ((uint64_t)hi << 32) | lo;
    return zf_si_bounds(info);
}

static int zf_meta_hdr(const uint8_t *src, size_t n, size_t off,
                       unsigned *last, unsigned *type, uint32_t *len)
{
    if (off + 4u > n)
        return ZFLAC_ERR_TRUNC;
    *last = src[off] >> 7;
    *type = src[off] & 0x7fu;
    *len = ((uint32_t)src[off + 1] << 16) | ((uint32_t)src[off + 2] << 8) |
           src[off + 3];
    if (off + 4u + (size_t)*len > n)
        return ZFLAC_ERR_TRUNC;
    return ZFLAC_OK;
}

static int zf_skip_rest(const uint8_t *src, size_t n, size_t *off, unsigned last)
{
    while (!last) {
        unsigned type;
        uint32_t len;
        int st = zf_meta_hdr(src, n, *off, &last, &type, &len);

        if (st)
            return st;
        if (type == 0u || type >= 7u)
            return ZFLAC_ERR_INFO;
        *off += 4u + (size_t)len;
    }
    return ZFLAC_OK;
}

int zf_stream(const uint8_t *src, size_t n, zflac_info *info, size_t *off)
{
    unsigned last, type;
    uint32_t len;
    int st;

    if (n < 4u)
        return ZFLAC_ERR_TRUNC;
    if (src[0] != 0x66u || src[1] != 0x4cu || src[2] != 0x61u || src[3] != 0x43u)
        return ZFLAC_ERR_MAGIC;
    st = zf_meta_hdr(src, n, 4, &last, &type, &len);
    if (st)
        return st;
    if (type != 0u || len != ZFLAC_STREAMINFO_BYTES)
        return ZFLAC_ERR_INFO;
    st = zf_si_load(src + 8, info);
    if (st)
        return st;
    *off = 4u + 4u + ZFLAC_STREAMINFO_BYTES;
    if (last)
        return ZFLAC_OK;
    return zf_skip_rest(src, n, off, 0);
}

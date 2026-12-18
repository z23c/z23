/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

#include <limits.h>

static int zf_store_i32(int32_t *slot, int64_t v)
{
    if (v > INT32_MAX || v < INT32_MIN)
        return ZFLAC_ERR_OVERFLOW;
    *slot = (int32_t)v;
    return ZFLAC_OK;
}

static int zf_left_side(int32_t *base, uint32_t block, unsigned stride)
{
    uint32_t i;

    for (i = 0; i < block; i++) {
        int64_t left = base[i * stride];
        int64_t side = base[i * stride + 1u];

        if (zf_store_i32(&base[i * stride + 1u], left - side))
            return ZFLAC_ERR_OVERFLOW;
    }
    return ZFLAC_OK;
}

static int zf_right_side(int32_t *base, uint32_t block, unsigned stride)
{
    uint32_t i;

    for (i = 0; i < block; i++) {
        int64_t side = base[i * stride];
        int64_t right = base[i * stride + 1u];

        if (zf_store_i32(&base[i * stride], right + side))
            return ZFLAC_ERR_OVERFLOW;
    }
    return ZFLAC_OK;
}

static int zf_mid_pair(int64_t mid, int64_t side, int32_t *left, int32_t *right)
{
    int64_t mid2 = mid * 2;
    int64_t sum, diff;

    if (side & 1)
        mid2 += 1;
    sum = mid2 + side;
    diff = mid2 - side;
    if ((sum & 1) || (diff & 1))
        return ZFLAC_ERR_SUBFRAME;
    return zf_store_i32(left, sum / 2) | zf_store_i32(right, diff / 2);
}

static int zf_mid_side(int32_t *base, uint32_t block, unsigned stride)
{
    uint32_t i;

    for (i = 0; i < block; i++) {
        int32_t *l = &base[i * stride];
        int32_t *r = &base[i * stride + 1u];
        int st = zf_mid_pair(*l, *r, l, r);

        if (st)
            return st;
    }
    return ZFLAC_OK;
}

int zf_decor(int32_t *base, uint32_t block, unsigned channels, unsigned assign)
{
    if (assign < 8u)
        return ZFLAC_OK;
    if (channels != 2u)
        return ZFLAC_ERR_HEADER;
    if (assign == ZFLAC_LEFT_SIDE)
        return zf_left_side(base, block, channels);
    if (assign == ZFLAC_RIGHT_SIDE)
        return zf_right_side(base, block, channels);
    return zf_mid_side(base, block, channels);
}

int zf_crc16_check(zf_rd *r, const uint8_t *src, size_t frame_off)
{
    size_t pos;
    uint32_t got;
    uint16_t expect;

    if (!zf_align(r))
        return r->err ? r->err : ZFLAC_ERR_HEADER;
    pos = r->i;
    got = zf_get(r, 16);
    if (r->err)
        return r->err;
    expect = zf_crc16(src + frame_off, pos - frame_off);
    if (got != expect)
        return ZFLAC_ERR_CRC;
    return ZFLAC_OK;
}

static int zf_block_ok(const zflac_info *info, uint32_t block, uint64_t done)
{
    uint64_t remain;

    if (block == 0u || block > info->max_block)
        return ZFLAC_ERR_HEADER;
    if (info->total_samples == 0u)
        return ZFLAC_OK; /* Finality is known only after the frame CRC. */
    if (done > info->total_samples)
        return ZFLAC_ERR_RANGE;
    remain = info->total_samples - done;
    if ((uint64_t)block > remain)
        return ZFLAC_ERR_RANGE;
    if (block < info->min_block && (uint64_t)block != remain)
        return ZFLAC_ERR_HEADER;
    return ZFLAC_OK;
}

static int zf_room(uint64_t done, uint32_t block, unsigned channels, size_t cap)
{
    uint64_t samples;
    uint64_t need;

    if (channels == 0u)
        return ZFLAC_ERR_HEADER;
    samples = done + block;
    if (samples < done)
        return ZFLAC_ERR_RANGE;
    need = samples * channels;
    if (need / channels != samples)
        return ZFLAC_ERR_RANGE;
    if (need > cap)
        return ZFLAC_ERR_CAPACITY;
    return ZFLAC_OK;
}

static int zf_channels(zf_rd *r, int32_t *base, const zf_hdr *h)
{
    unsigned ch;

    for (ch = 0; ch < h->channels; ch++) {
        unsigned bps = zf_ch_bps(h->bps, h->assign, ch);
        int st = zf_subframe(r, base, h->block, bps, h->channels, ch);

        if (st)
            return st;
    }
    return zf_decor(base, h->block, h->channels, h->assign);
}

int zf_one_frame(const uint8_t *src, size_t n, size_t off,
                 const zflac_info *info, int32_t *pcm, size_t cap,
                 uint64_t done, uint32_t *got, size_t *used)
{
    zf_rd r;
    zf_hdr h;
    int st;

    zf_rd_init(&r, src, n, off);
    st = zf_frame_header(&r, src, off, info, &h);
    if (st)
        return st;
    st = zf_block_ok(info, h.block, done);
    if (st)
        return st;
    st = zf_room(done, h.block, h.channels, cap);
    if (st)
        return st;
    st = zf_channels(&r, pcm + (size_t)done * h.channels, &h);
    if (st)
        return st;
    st = zf_crc16_check(&r, src, off);
    if (st)
        return st;
    if (info->total_samples == 0u && h.block < info->min_block && r.i != n)
        return ZFLAC_ERR_HEADER;
    *got = h.block;
    *used = r.i - off;
    return ZFLAC_OK;
}

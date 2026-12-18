/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

static int zf_take_block(zf_rd *r, unsigned code, uint32_t *block)
{
    static const uint16_t k[16] = {
        0, 192, 576, 1152, 2304, 4608, 0, 0,
        256, 512, 1024, 2048, 4096, 8192, 16384, 32768
    };
    uint32_t v;

    if (code == 0u)
        return ZFLAC_ERR_HEADER;
    if (code == 6u) {
        v = zf_get(r, 8);
        if (r->err)
            return r->err;
        *block = v + 1u;
    } else if (code == 7u) {
        v = zf_get(r, 16);
        if (r->err)
            return r->err;
        *block = v + 1u;
    } else {
        *block = k[code];
    }
    if (*block == 0u || *block > ZFLAC_MAX_BLOCK)
        return ZFLAC_ERR_HEADER;
    return ZFLAC_OK;
}

static uint32_t zf_rate_extra(zf_rd *r, unsigned code, int *err)
{
    uint32_t v;

    if (code == 15u) {
        *err = ZFLAC_ERR_HEADER;
        return 0;
    }
    if (code == 12u) {
        v = zf_get(r, 8);
        if (r->err) {
            *err = r->err;
            return 0;
        }
        return v * 1000u;
    }
    v = zf_get(r, 16);
    if (r->err) {
        *err = r->err;
        return 0;
    }
    if (code == 14u)
        return v * 10u;
    return v;
}

static int zf_take_rate(zf_rd *r, unsigned code, uint32_t stream_rate, uint32_t *rate)
{
    static const uint32_t k[12] = {
        0, 88200, 176400, 192000, 8000, 16000, 22050, 24000,
        32000, 44100, 48000, 96000
    };
    int err = 0;
    uint32_t v;

    if (code < 12u)
        v = k[code];
    else
        v = zf_rate_extra(r, code, &err);
    if (err)
        return err;
    if (code == 0u)
        v = stream_rate;
    if (v == 0u || v != stream_rate)
        return ZFLAC_ERR_HEADER;
    *rate = v;
    return ZFLAC_OK;
}

static int zf_take_bps(unsigned code, unsigned stream_bps, unsigned *bps)
{
    static const unsigned k[8] = {0, 8, 12, 0, 16, 20, 24, 32};
    unsigned v;

    if (code > 7u)
        return ZFLAC_ERR_HEADER;
    v = k[code];
    if (code == 0u)
        v = stream_bps;
    if (v < ZFLAC_MIN_BPS || v > ZFLAC_MAX_BPS)
        return ZFLAC_ERR_HEADER;
    if (v != stream_bps)
        return ZFLAC_ERR_HEADER;
    *bps = v;
    return ZFLAC_OK;
}

static int zf_take_assign(unsigned assign, unsigned expect, zf_hdr *h)
{
    unsigned n;

    if (assign < 8u)
        n = assign + 1u;
    else if (assign < 11u)
        n = 2u;
    else
        return ZFLAC_ERR_HEADER;
    if (n != expect)
        return ZFLAC_ERR_HEADER;
    h->channels = n;
    h->assign = assign;
    return ZFLAC_OK;
}

static int zf_hdr_sync(unsigned sync, unsigned reserved, unsigned reserved2)
{
    if (sync != 0x3ffeu || reserved != 0u)
        return ZFLAC_ERR_SYNC;
    if (reserved2 != 0u)
        return ZFLAC_ERR_HEADER;
    return ZFLAC_OK;
}

static int zf_hdr_crc(zf_rd *r, const uint8_t *src, size_t frame_off)
{
    size_t pos;
    uint32_t got;
    uint8_t expect;

    if (r->b != 0u)
        return ZFLAC_ERR_HEADER;
    pos = r->i;
    got = zf_get(r, 8);
    if (r->err)
        return r->err;
    expect = zf_crc8(src + frame_off, pos - frame_off);
    if (got != expect)
        return ZFLAC_ERR_CRC;
    return ZFLAC_OK;
}

static int zf_hdr_tail(zf_rd *r, const zflac_info *info, unsigned bcode,
                       unsigned rcode, unsigned assign, unsigned scode, zf_hdr *h)
{
    int st = zf_take_block(r, bcode, &h->block);

    if (st)
        return st;
    st = zf_take_rate(r, rcode, info->sample_rate, &h->rate);
    if (st)
        return st;
    st = zf_take_bps(scode, info->bits_per_sample, &h->bps);
    if (st)
        return st;
    return zf_take_assign(assign, info->channels, h);
}

int zf_frame_header(zf_rd *r, const uint8_t *src, size_t frame_off,
                    const zflac_info *info, zf_hdr *h)
{
    unsigned sync, reserved, strategy, bcode, rcode, assign, scode, reserved2;
    int st;

    sync = zf_get(r, 14);
    reserved = zf_get(r, 1);
    strategy = zf_get(r, 1);
    bcode = zf_get(r, 4);
    rcode = zf_get(r, 4);
    assign = zf_get(r, 4);
    scode = zf_get(r, 3);
    reserved2 = zf_get(r, 1);
    if (r->err)
        return r->err;
    st = zf_hdr_sync(sync, reserved, reserved2);
    if (st)
        return st;
    if (!zf_utf8(r, &h->number))
        return r->err;
    h->variable = strategy ? 1 : 0;
    st = zf_hdr_tail(r, info, bcode, rcode, assign, scode, h);
    if (st)
        return st;
    return zf_hdr_crc(r, src, frame_off);
}

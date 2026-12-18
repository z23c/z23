/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztexcook/ztexcook.h"

#include <string.h>

static void ztc_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t ztc_get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void ztc_put_u64(uint8_t *p, uint64_t v)
{
    uint32_t i;

    for (i = 0; i < 8u; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static uint64_t ztc_get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    uint32_t i;

    for (i = 0; i < 8u; i++)
        v |= (uint64_t)p[i] << (8u * i);
    return v;
}

uint64_t ztc_fnv1a64(const void *data, size_t n)
{
    const uint8_t *p = data;
    uint64_t h = 14695981039346656037ull;
    size_t i;

    if (!data && n > 0)
        return 0;
    if (!data)
        p = (const uint8_t *)"";
    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

uint32_t ztc_format_channels(int format)
{
    if (format == ZTC_BC1 || format == ZTC_BC7)
        return 4u;
    if (format == ZTC_BC4)
        return 1u;
    if (format == ZTC_BC5)
        return 2u;
    return 0;
}

size_t ztc_compressed_bytes(int format, uint32_t width, uint32_t height)
{
    uint32_t bw;
    uint32_t bh;
    uint32_t block;

    if (width == 0 || height == 0 || width > ZTC_MAX_EDGE || height > ZTC_MAX_EDGE)
        return 0;
    if (ztc_format_channels(format) == 0)
        return 0;
    bw = (width + 3u) / 4u;
    bh = (height + 3u) / 4u;
    block = (format == ZTC_BC1 || format == ZTC_BC4) ? 8u : 16u;
    return (size_t)bw * (size_t)bh * (size_t)block;
}

static size_t ztc_payload_bytes(int format, uint32_t width, uint32_t height,
                                uint32_t mips)
{
    size_t sum = 0;
    uint32_t i;

    for (i = 0; i < mips; i++) {
        uint32_t lw = 0;
        uint32_t lh = 0;
        size_t n;
        if (ztc_mip_dim(width, height, i, &lw, &lh) != ZTC_OK)
            return 0;
        n = ztc_compressed_bytes(format, lw, lh);
        if (n == 0)
            return 0;
        sum += n;
    }
    return sum;
}

size_t ztc_cooked_bytes(int format, uint32_t width, uint32_t height,
                        uint32_t mip_count)
{
    size_t payload;

    if (ztc_format_channels(format) == 0 || width == 0 || height == 0)
        return 0;
    if (mip_count == 0 || mip_count > ztc_mip_count(width, height))
        return 0;
    payload = ztc_payload_bytes(format, width, height, mip_count);
    if (payload == 0)
        return 0;
    return ZTC_HEADER_BYTES + payload;
}

size_t ztc_cook_scratch_bytes(uint32_t width, uint32_t height, uint32_t channels)
{
    uint32_t mw;
    uint32_t mh;

    if (width == 0 || height == 0 || channels == 0 || channels > 4u)
        return 0;
    if (width > ZTC_MAX_EDGE || height > ZTC_MAX_EDGE)
        return 0;
    if (width == 1u && height == 1u)
        return 0;
    mw = width > 1u ? width / 2u : 1u;
    mh = height > 1u ? height / 2u : 1u;
    return (size_t)mw * (size_t)mh * (size_t)channels * 2u;
}

static uint32_t ztc_make_flags(int space, int filter)
{
    uint32_t flags = 0;

    if (space == ZTC_SPACE_SRGB)
        flags |= ZTC_FLAG_SRGB;
    else if (space == ZTC_SPACE_NORMAL)
        flags |= ZTC_FLAG_NORMAL;
    else
        flags |= ZTC_FLAG_LINEAR;
    if (filter == ZTC_FILTER_TRIANGLE)
        flags |= ZTC_FLAG_TRIANGLE;
    else
        flags |= ZTC_FLAG_BOX;
    return flags;
}

static int ztc_space_ok(int space)
{
    if (space == ZTC_SPACE_LINEAR || space == ZTC_SPACE_SRGB ||
        space == ZTC_SPACE_NORMAL)
        return 1;
    return 0;
}

static int ztc_encode_level(int format, const uint8_t *src, uint32_t w,
                            uint32_t h, uint8_t *dst, size_t dst_len)
{
    if (format == ZTC_BC1)
        return ztc_bc1_encode(src, w, h, dst, dst_len);
    if (format == ZTC_BC4)
        return ztc_bc4_encode(src, w, h, dst, dst_len);
    if (format == ZTC_BC5)
        return ztc_bc5_encode(src, w, h, dst, dst_len);
    if (format == ZTC_BC7)
        return ztc_bc7_encode(src, w, h, dst, dst_len);
    return ZTC_ERR_FORMAT;
}

static int ztc_cook_levels(int format, const uint8_t *src, uint32_t width,
                           uint32_t height, int space, int filter,
                           uint32_t channels, uint8_t *payload, size_t payload_len,
                           uint8_t *scratch)
{
    uint32_t mips = ztc_mip_count(width, height);
    uint32_t level;
    uint32_t cw = width;
    uint32_t ch = height;
    const uint8_t *cur = src;
    size_t plane = ztc_cook_scratch_bytes(width, height, channels) / 2u;
    uint8_t *buf_a = scratch;
    uint8_t *buf_b = scratch;
    if (plane > 0)
        buf_b = scratch + plane;
    uint8_t *next = buf_a;
    size_t used = 0;

    for (level = 0; level < mips; level++) {
        size_t n = ztc_compressed_bytes(format, cw, ch);
        int rc = ztc_encode_level(format, cur, cw, ch, payload + used, payload_len - used);
        uint32_t nw = 0;
        uint32_t nh = 0;
        if (rc != ZTC_OK)
            return rc;
        used += n;
        if (level + 1u >= mips)
            break;
        rc = ztc_mip_down(cur, cw, ch, next, plane, space, filter, channels, &nw, &nh);
        if (rc != ZTC_OK)
            return rc;
        cur = next;
        cw = nw;
        ch = nh;
        next = next == buf_a ? buf_b : buf_a;
    }
    return ZTC_OK;
}

static int ztc_cook_fit(size_t dst_cap, size_t need, const uint8_t *scratch,
                        size_t scratch_len, size_t scratch_need)
{
    if (need == 0)
        return ZTC_ERR_RANGE;
    if (dst_cap < need)
        return ZTC_ERR_SMALL;
    if (scratch_need == 0)
        return ZTC_OK;
    if (!scratch || scratch_len < scratch_need)
        return ZTC_ERR_SMALL;
    return ZTC_OK;
}

static int ztc_cook_pre(int format, const uint8_t *src, size_t src_len,
                        uint32_t width, uint32_t height, int space, int filter,
                        uint8_t *dst, size_t dst_cap, size_t *out_bytes,
                        const uint8_t *scratch, size_t scratch_len,
                        uint32_t *channels, size_t *need, size_t *scratch_need)
{
    if (!src || !dst || !out_bytes)
        return ZTC_ERR_NULL;
    *channels = ztc_format_channels(format);
    if (*channels == 0 || !ztc_space_ok(space))
        return ZTC_ERR_FORMAT;
    if (filter != ZTC_FILTER_BOX && filter != ZTC_FILTER_TRIANGLE)
        return ZTC_ERR_FORMAT;
    if (width == 0 || height == 0 || width > ZTC_MAX_EDGE || height > ZTC_MAX_EDGE)
        return ZTC_ERR_RANGE;
    if (src_len < (size_t)width * (size_t)height * (size_t)(*channels))
        return ZTC_ERR_TRUNC;
    *need = ztc_cooked_bytes(format, width, height, ztc_mip_count(width, height));
    *scratch_need = ztc_cook_scratch_bytes(width, height, *channels);
    return ztc_cook_fit(dst_cap, *need, scratch, scratch_len, *scratch_need);
}

int ztc_cook_texture(int format, const uint8_t *src, size_t src_len,
                     uint32_t width, uint32_t height, int space, int filter,
                     uint8_t *dst, size_t dst_cap, size_t *out_bytes,
                     uint8_t *scratch, size_t scratch_len)
{
    uint32_t channels = 0;
    size_t need = 0;
    size_t scratch_need = 0;
    size_t payload;
    uint32_t flags;
    int rc = ztc_cook_pre(format, src, src_len, width, height, space, filter,
                          dst, dst_cap, out_bytes, scratch, scratch_len,
                          &channels, &need, &scratch_need);

    if (rc != ZTC_OK)
        return rc;
    payload = need - ZTC_HEADER_BYTES;
    flags = ztc_make_flags(space, filter);
    dst[0] = (uint8_t)'Z';
    dst[1] = (uint8_t)'T';
    dst[2] = (uint8_t)'C';
    dst[3] = (uint8_t)'1';
    ztc_put_u32(dst + 4, (uint32_t)format);
    ztc_put_u32(dst + 8, width);
    ztc_put_u32(dst + 12, height);
    ztc_put_u32(dst + 16, ztc_mip_count(width, height));
    ztc_put_u32(dst + 20, flags);
    ztc_put_u64(dst + 24, 0);
    rc = ztc_cook_levels(format, src, width, height, space, filter, channels,
                         dst + ZTC_HEADER_BYTES, payload, scratch);
    if (rc != ZTC_OK)
        return rc;
    ztc_put_u64(dst + 24, ztc_fnv1a64(dst + ZTC_HEADER_BYTES, payload));
    *out_bytes = need;
    return ZTC_OK;
}

static int ztc_flags_ok(uint32_t flags)
{
    uint32_t known = ZTC_FLAG_SRGB | ZTC_FLAG_NORMAL | ZTC_FLAG_LINEAR |
                     ZTC_FLAG_BOX | ZTC_FLAG_TRIANGLE;
    uint32_t space = flags & (ZTC_FLAG_SRGB | ZTC_FLAG_NORMAL | ZTC_FLAG_LINEAR);
    uint32_t filt = flags & (ZTC_FLAG_BOX | ZTC_FLAG_TRIANGLE);

    if ((flags & ~known) != 0)
        return 0;
    if (space != ZTC_FLAG_SRGB && space != ZTC_FLAG_NORMAL &&
        space != ZTC_FLAG_LINEAR)
        return 0;
    if (filt != ZTC_FLAG_BOX && filt != ZTC_FLAG_TRIANGLE)
        return 0;
    return 1;
}

static int ztc_header_fields(const uint8_t *buf, size_t len, struct ztc_header *h,
                             size_t *payload)
{
    if (len < ZTC_HEADER_BYTES)
        return ZTC_ERR_TRUNC;
    if (buf[0] != (uint8_t)'Z' || buf[1] != (uint8_t)'T' ||
        buf[2] != (uint8_t)'C' || buf[3] != (uint8_t)'1')
        return ZTC_ERR_FORMAT;
    h->format = ztc_get_u32(buf + 4);
    h->width = ztc_get_u32(buf + 8);
    h->height = ztc_get_u32(buf + 12);
    h->mip_count = ztc_get_u32(buf + 16);
    h->flags = ztc_get_u32(buf + 20);
    h->content_hash = ztc_get_u64(buf + 24);
    if (ztc_format_channels((int)h->format) == 0 || !ztc_flags_ok(h->flags))
        return ZTC_ERR_FORMAT;
    if (h->width == 0 || h->height == 0 || h->width > ZTC_MAX_EDGE ||
        h->height > ZTC_MAX_EDGE)
        return ZTC_ERR_RANGE;
    *payload = ztc_cooked_bytes((int)h->format, h->width, h->height, h->mip_count);
    if (*payload < ZTC_HEADER_BYTES)
        return ZTC_ERR_RANGE;
    *payload -= ZTC_HEADER_BYTES;
    return ZTC_OK;
}

int ztc_parse_header(const uint8_t *buf, size_t len, struct ztc_header *out)
{
    struct ztc_header h;
    size_t payload = 0;
    uint64_t hash;
    int rc;

    if (!buf || !out)
        return ZTC_ERR_NULL;
    memset(&h, 0, sizeof h);
    rc = ztc_header_fields(buf, len, &h, &payload);
    if (rc != ZTC_OK)
        return rc;
    if (len < ZTC_HEADER_BYTES + payload)
        return ZTC_ERR_TRUNC;
    if (len != ZTC_HEADER_BYTES + payload)
        return ZTC_ERR_TAMPER;
    hash = ztc_fnv1a64(buf + ZTC_HEADER_BYTES, payload);
    if (hash != h.content_hash)
        return ZTC_ERR_TAMPER;
    *out = h;
    return ZTC_OK;
}

const char *ztc_status_str(int status)
{
    switch (status) {
    case ZTC_OK:
        return "ok";
    case ZTC_ERR_NULL:
        return "null";
    case ZTC_ERR_RANGE:
        return "range";
    case ZTC_ERR_SMALL:
        return "small";
    case ZTC_ERR_FORMAT:
        return "format";
    case ZTC_ERR_TRUNC:
        return "trunc";
    case ZTC_ERR_TAMPER:
        return "tamper";
    default:
        return "unknown";
    }
}

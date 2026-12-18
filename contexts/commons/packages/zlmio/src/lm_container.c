// SPDX-License-Identifier: Apache-2.0
#include "zlmi_internal.h"

static uint64_t get(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    while (n)
        v = (v << 8) | p[--n];
    return v;
}

static unsigned stride(uint32_t fmt)
{
    return fmt == ZLMI_RGB9E5 ? 4 : fmt == ZLMI_FP16 ? 6 : 12;
}

size_t zlmi_size(const zlmi_tile *t)
{
    if (!t || t->format < ZLMI_RGB9E5 || t->format > ZLMI_FP32 ||
        !t->sample_count || !t->tile_w || !t->tile_h)
        return 0;
    if (t->tile_w > t->atlas_w || t->tile_x > t->atlas_w-t->tile_w ||
        t->tile_h > t->atlas_h || t->tile_y > t->atlas_h-t->tile_h)
        return 0;
    uint64_t pixels = (uint64_t)t->tile_w * t->tile_h;
    if (pixels > (SIZE_MAX-ZLMI_HEADER)/12)
        return 0;
    return ZLMI_HEADER + (size_t)pixels * stride(t->format);
}

static bool valid(float v, unsigned fmt)
{
    float limit = fmt == ZLMI_FP32 ? FLT_MAX : fmt == ZLMI_FP16 ? 65504 : 65408;
    return v >= 0 && v <= limit;
}

static void write_header(const zlmi_tile *t, uint8_t *p, size_t bytes)
{
    memcpy(p, "ZLM1", 4);
    zlmi_put(p+4, 1, 2);
    zlmi_put(p+6, t->format, 2);
    uint32_t fields[] = {t->atlas_w, t->atlas_h, t->tile_x, t->tile_y,
                         t->tile_w, t->tile_h, t->sample_count};
    for (unsigned i = 0; i < 7; ++i)
        zlmi_put(p+8+i*4, fields[i], 4);
    memcpy(p+36, t->world_root, 32);
    zlmi_put(p+68, bytes-ZLMI_HEADER, 8);
}

size_t zlmi_encode(const zlmi_tile *t, const float *rgb, size_t count,
                   uint8_t *dst, size_t capacity)
{
    size_t bytes = zlmi_size(t);
    if (!bytes || !rgb || !dst || bytes > capacity ||
        count != (size_t)t->tile_w*t->tile_h*3)
        return 0;
    for (size_t i = 0; i < count; ++i)
        if (!valid(rgb[i], t->format))
            return 0;
    write_header(t, dst, bytes);
    uint8_t *p = dst + ZLMI_HEADER;
    unsigned step = stride(t->format);
    for (size_t i = 0; i < count; i += 3, p += step) {
        if (step == 4)
            zlmi_put(p, zlmi_pack(rgb+i), 4);
        else for (unsigned j = 0; j < 3; ++j) {
            float f = rgb[i+j];
            zlmi_put(p+j*(step/3), step == 6 ? zlmi_half(f) : zlmi_bits(f), step/3);
        }
    }
    zlmi_checksum(dst, bytes, dst+76);
    return bytes;
}

static bool payload(const uint8_t *p, size_t count, unsigned fmt, float *out)
{
    unsigned step = stride(fmt);
    for (size_t i = 0; i < count; i += 3, p += step) {
        if (step == 4) {
            if (out)
                zlmi_unpack(get(p, 4), out+i);
            continue;
        }
        for (unsigned j = 0; j < 3; ++j) {
            uint32_t bits = get(p+j*(step/3), step/3);
            float v = step == 6 ? zlmi_float(bits) : zlmi_value(bits);
            if (!valid(v, fmt))
                return false;
            if (out)
                out[i+j] = v;
        }
    }
    return true;
}

bool zlmi_decode(const uint8_t *src, size_t bytes, zlmi_tile *tile,
                 float *rgb, size_t capacity)
{
    if (!src || !tile || !rgb || bytes < ZLMI_HEADER ||
        memcmp(src, "ZLM1", 4) || get(src+4, 2) != 1)
        return false;
    zlmi_tile t = {get(src+6, 2), get(src+8, 4), get(src+12, 4),
                   get(src+16, 4), get(src+20, 4), get(src+24, 4),
                   get(src+28, 4), get(src+32, 4), {0}};
    if (zlmi_size(&t) != bytes || get(src+68, 8) != bytes-ZLMI_HEADER)
        return false;
    size_t count = (size_t)t.tile_w*t.tile_h*3;
    uint8_t hash[32];
    zlmi_checksum(src, bytes, hash);
    if (count > capacity || memcmp(hash, src+76, 32) ||
        !payload(src+ZLMI_HEADER, count, t.format, NULL))
        return false;
    memcpy(t.world_root, src+36, 32);
    *tile = t;
    return payload(src+ZLMI_HEADER, count, t.format, rgb);
}

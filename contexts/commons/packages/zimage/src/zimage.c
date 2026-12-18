/* Pixel checks, digest, and caller-owned byte writers. */
#include "zimg_internal.h"

#include <math.h>
#include <string.h>

int zimg_span(uint32_t w, uint32_t h, uint32_t ch, size_t *npx, size_t *nbytes)
{
    uint64_t px;
    if (!npx || !nbytes) return ZIMG_ERR_NULL;
    if (w == 0u || h == 0u) return ZIMG_ERR_RANGE;
    if (ch != 3u && ch != 4u) return ZIMG_ERR_RANGE;
    if ((uint64_t)w > UINT64_MAX / (uint64_t)h) return ZIMG_ERR_OVERFLOW;
    px = (uint64_t)w * (uint64_t)h;
    if (px > SIZE_MAX / 4u) return ZIMG_ERR_OVERFLOW;
    if (px > SIZE_MAX / (uint64_t)ch) return ZIMG_ERR_OVERFLOW;
    *npx = (size_t)px;
    *nbytes = (size_t)px * (size_t)ch;
    return ZIMG_OK;
}

int zimg_wu8(uint8_t *o, size_t cap, size_t *p, uint8_t v)
{
    if (!o || !p) return ZIMG_ERR_NULL;
    if (*p >= cap) return ZIMG_ERR_SMALL;
    o[(*p)++] = v;
    return ZIMG_OK;
}

int zimg_wbytes(uint8_t *o, size_t cap, size_t *p, const uint8_t *s, size_t n)
{
    if (!o || !p || (!s && n)) return ZIMG_ERR_NULL;
    if (*p > cap || n > cap - *p) return ZIMG_ERR_SMALL;
    if (n) memcpy(o + *p, s, n);
    *p += n;
    return ZIMG_OK;
}

void zimg_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

uint32_t zimg_get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void zimg_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

uint16_t zimg_get_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

void zimg_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

uint32_t zimg_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

const char *zimg_err_str(int err)
{
    switch (err) {
    case ZIMG_OK: return "ok";
    case ZIMG_ERR_NULL: return "null";
    case ZIMG_ERR_RANGE: return "range";
    case ZIMG_ERR_FORMAT: return "format";
    case ZIMG_ERR_TRUNC: return "truncated";
    case ZIMG_ERR_OVERFLOW: return "overflow";
    case ZIMG_ERR_SMALL: return "small";
    default: return "error";
    }
}

static uint8_t mul_div255(uint8_t c, uint8_t a)
{
    return (uint8_t)(((unsigned)c * (unsigned)a + 127u) / 255u);
}

static uint8_t unmul_div255(uint8_t c, uint8_t a)
{
    unsigned v;
    if (a == 0u) return 0u;
    v = ((unsigned)c * 255u + (unsigned)(a / 2u)) / (unsigned)a;
    if (v > 255u) v = 255u;
    return (uint8_t)v;
}

int zimg_premultiply(const uint8_t *src, uint8_t *dst, size_t n_pixels)
{
    size_t i;
    if (!src || !dst) return ZIMG_ERR_NULL;
    for (i = 0; i < n_pixels; i++) {
        const uint8_t *s = src + i * 4u;
        uint8_t *d = dst + i * 4u;
        uint8_t a = s[3];
        d[0] = mul_div255(s[0], a);
        d[1] = mul_div255(s[1], a);
        d[2] = mul_div255(s[2], a);
        d[3] = a;
    }
    return ZIMG_OK;
}

int zimg_unpremultiply(const uint8_t *src, uint8_t *dst, size_t n_pixels)
{
    size_t i;
    if (!src || !dst) return ZIMG_ERR_NULL;
    for (i = 0; i < n_pixels; i++) {
        const uint8_t *s = src + i * 4u;
        uint8_t *d = dst + i * 4u;
        uint8_t a = s[3];
        d[0] = unmul_div255(s[0], a);
        d[1] = unmul_div255(s[1], a);
        d[2] = unmul_div255(s[2], a);
        d[3] = a;
    }
    return ZIMG_OK;
}

static float linear_chan(float c)
{
    if (c <= 0.04045f) return c / 12.92f;
    return powf((c + 0.055f) / 1.055f, 2.4f);
}

static float srgb_chan(float x)
{
    if (x <= 0.f) return 0.f;
    if (x >= 1.f) return 1.f;
    if (x <= 0.0031308f) return 12.92f * x;
    return 1.055f * powf(x, 1.f / 2.4f) - 0.055f;
}

static uint8_t unit_to_u8(float u)
{
    float s;
    if (!(u > 0.f)) return 0u;
    if (u >= 1.f) return 255u;
    s = u * 255.f + 0.5f;
    if (s >= 255.f) return 255u;
    return (uint8_t)s;
}

int zimg_rgba8_to_linear(const uint8_t *src, float *dst, size_t n_pixels)
{
    size_t i;
    if (!dst || (!src && n_pixels)) return ZIMG_ERR_NULL;
    for (i = 0; i < n_pixels; i++) {
        const uint8_t *s = src + i * 4u;
        float *d = dst + i * 4u;
        d[0] = linear_chan((float)s[0] / 255.f);
        d[1] = linear_chan((float)s[1] / 255.f);
        d[2] = linear_chan((float)s[2] / 255.f);
        d[3] = (float)s[3] / 255.f;
    }
    return ZIMG_OK;
}

int zimg_linear_to_rgba8(const float *src, uint8_t *dst, size_t n_pixels)
{
    size_t i;
    if (!dst || (!src && n_pixels)) return ZIMG_ERR_NULL;
    for (i = 0; i < n_pixels; i++) {
        const float *s = src + i * 4u;
        uint8_t *d = dst + i * 4u;
        d[0] = unit_to_u8(srgb_chan(s[0]));
        d[1] = unit_to_u8(srgb_chan(s[1]));
        d[2] = unit_to_u8(srgb_chan(s[2]));
        d[3] = unit_to_u8(s[3]);
    }
    return ZIMG_OK;
}

int zimg_compare(const uint8_t *a, const uint8_t *b, size_t n_pixels,
                 int channels, struct zimg_diff *out)
{
    size_t n, i;
    uint64_t acc = 0;
    if (!a || !b || !out) return ZIMG_ERR_NULL;
    if (n_pixels == 0u || (channels != 3 && channels != 4)) return ZIMG_ERR_RANGE;
    if (n_pixels > SIZE_MAX / (size_t)channels) return ZIMG_ERR_OVERFLOW;
    n = n_pixels * (size_t)channels;
    for (i = 0; i < n; i++) {
        int d = (int)a[i] - (int)b[i];
        acc += (uint64_t)d * (uint64_t)d;
    }
    out->mse = (double)acc / (double)n;
    if (acc == 0u) out->psnr = INFINITY;
    else out->psnr = 10.0 * log10((255.0 * 255.0) / out->mse);
    return ZIMG_OK;
}

uint64_t zimg_digest(const uint8_t *data, size_t n)
{
    uint64_t h = 14695981039346656037ull;
    size_t i;
    if (!data) return n ? 0ull : h;
    for (i = 0; i < n; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ull;
    }
    return h;
}

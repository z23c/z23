/* TGA type 2/10 and 24/32-bit BMP codecs. Caller-owned buffers. */
#include "zimg_internal.h"

#include <string.h>

static size_t img_pix(uint32_t i, uint32_t w, uint32_t h, int top) {
    uint32_t y = i / w, x = i - y * w;
    return (size_t)(top ? y : h - 1u - y) * w + x;
}
static void pack_bgra(const uint8_t *rgba, size_t pix, int depth, uint8_t *d) {
    const uint8_t *p = rgba + pix * 4u;
    d[0] = p[2]; d[1] = p[1]; d[2] = p[0];
    if (depth == 32) d[3] = p[3];
}
static void unpack_bgra(const uint8_t *s, int depth, uint8_t *dst) {
    dst[0] = s[2]; dst[1] = s[1]; dst[2] = s[0]; dst[3] = (uint8_t)(depth == 32 ? s[3] : 255u);
}
static uint32_t tga_run(const uint8_t *rgba, uint32_t i, uint32_t n,
                        uint32_t w, uint32_t h, int top, int depth) {
    uint8_t a[4] = {0}, b[4] = {0};
    uint32_t k = 1;
    int bpp = depth / 8;
    pack_bgra(rgba, img_pix(i, w, h, top), depth, a);
    while (k < 128u && i + k < n) {
        pack_bgra(rgba, img_pix(i + k, w, h, top), depth, b);
        if (memcmp(a, b, (size_t)bpp) != 0) break;
        k++;
    }
    return k;
}
static uint32_t tga_raw(const uint8_t *rgba, uint32_t i, uint32_t n,
                        uint32_t w, uint32_t h, int top, int depth) {
    uint32_t k = 1;
    while (k < 128u && i + k < n && tga_run(rgba, i + k, n, w, h, top, depth) < 2u)
        k++;
    return k;
}
static void tga_put_hdr(uint8_t *o, uint32_t w, uint32_t h, int depth,
                        int typ, int orient) {
    uint8_t desc = (uint8_t)((depth == 32 ? 8u : 0u) |
                             (orient == ZIMG_TOP_DOWN ? 0x20u : 0u));
    memset(o, 0, 18);
    o[2] = (uint8_t)typ; o[16] = (uint8_t)depth; o[17] = desc;
    zimg_put_le16(o + 12, (uint16_t)w);
    zimg_put_le16(o + 14, (uint16_t)h);
}
static int tga_enc_raw(uint8_t *out, size_t cap, size_t *p, const uint8_t *rgba,
                       uint32_t npx, uint32_t w, uint32_t h, int top, int depth) {
    uint32_t i;
    int bpp = depth / 8;
    for (i = 0; i < npx; i++) {
        uint8_t pix[4] = {0};
        pack_bgra(rgba, img_pix(i, w, h, top), depth, pix);
        if (zimg_wbytes(out, cap, p, pix, (size_t)bpp)) return ZIMG_ERR_SMALL;
    }
    return ZIMG_OK;
}
static int tga_enc_rle(uint8_t *out, size_t cap, size_t *p, const uint8_t *rgba,
                       uint32_t npx, uint32_t w, uint32_t h, int top, int depth) {
    uint32_t i = 0;
    int bpp = depth / 8;
    while (i < npx) {
        uint32_t run = tga_run(rgba, i, npx, w, h, top, depth), use, k;
        uint8_t pix[4] = {0};
        if (run >= 2u) {
            use = run > 128u ? 128u : run;
            pack_bgra(rgba, img_pix(i, w, h, top), depth, pix);
            if (zimg_wu8(out, cap, p, (uint8_t)(0x80u | (use - 1u))))
                return ZIMG_ERR_SMALL;
            if (zimg_wbytes(out, cap, p, pix, (size_t)bpp)) return ZIMG_ERR_SMALL;
        } else {
            use = tga_raw(rgba, i, npx, w, h, top, depth);
            if (zimg_wu8(out, cap, p, (uint8_t)(use - 1u))) return ZIMG_ERR_SMALL;
            for (k = 0; k < use; k++) {
                pack_bgra(rgba, img_pix(i + k, w, h, top), depth, pix);
                if (zimg_wbytes(out, cap, p, pix, (size_t)bpp)) return ZIMG_ERR_SMALL;
            }
        }
        i += use;
    }
    return ZIMG_OK;
}
static int tga_args(uint32_t w, uint32_t h, int depth, int rle, int orient,
                    size_t *npx) {
    size_t bytes = 0;
    if (depth != 24 && depth != 32) return ZIMG_ERR_RANGE;
    if (rle != 0 && rle != 1) return ZIMG_ERR_RANGE;
    if (orient != ZIMG_BOTTOM_UP && orient != ZIMG_TOP_DOWN) return ZIMG_ERR_RANGE;
    if (w > 65535u || h > 65535u) return ZIMG_ERR_RANGE;
    return zimg_span(w, h, 4u, npx, &bytes);
}
int zimg_tga_encode(const uint8_t *rgba, uint32_t w, uint32_t h,
                    int depth, int rle, int orient,
                    uint8_t *out, size_t cap, size_t *out_len) {
    size_t npx = 0, p = 18;
    int rc, top;
    if (!rgba || !out || !out_len) return ZIMG_ERR_NULL;
    rc = tga_args(w, h, depth, rle, orient, &npx);
    if (rc) return rc;
    if (cap < 18u) return ZIMG_ERR_SMALL;
    top = orient == ZIMG_TOP_DOWN;
    tga_put_hdr(out, w, h, depth, rle ? 10 : 2, orient);
    rc = rle ? tga_enc_rle(out, cap, &p, rgba, (uint32_t)npx, w, h, top, depth)
             : tga_enc_raw(out, cap, &p, rgba, (uint32_t)npx, w, h, top, depth);
    if (rc) return rc;
    *out_len = p;
    return ZIMG_OK;
}
static int tga_desc_ok(uint8_t desc, int depth, int *top) {
    if ((desc & 0xc0u) != 0u || (desc & 0x10u) != 0u) return ZIMG_ERR_FORMAT;
    if (depth == 24 && (desc & 0x0fu) != 0u) return ZIMG_ERR_FORMAT;
    if (depth == 32 && (desc & 0x0fu) != 8u) return ZIMG_ERR_FORMAT;
    *top = (desc & 0x20u) ? 1 : 0;
    return ZIMG_OK;
}
static int tga_hdr(const uint8_t *in, size_t n, struct zimg_info *info,
                   size_t *pix_off, int *typ, int *top) {
    uint16_t w, h;
    int depth, rc;
    if (n < 18u) return ZIMG_ERR_TRUNC;
    if (in[1] != 0u) return ZIMG_ERR_FORMAT;
    if (in[2] != 2u && in[2] != 10u) return ZIMG_ERR_FORMAT;
    depth = (int)in[16];
    if (depth != 24 && depth != 32) return ZIMG_ERR_FORMAT;
    w = zimg_get_le16(in + 12);
    h = zimg_get_le16(in + 14);
    if (w == 0u || h == 0u) return ZIMG_ERR_RANGE;
    rc = tga_desc_ok(in[17], depth, top);
    if (rc) return rc;
    if ((size_t)in[0] > n - 18u) return ZIMG_ERR_TRUNC;
    *pix_off = 18u + (size_t)in[0];
    *typ = (int)in[2];
    info->width = w; info->height = h; info->channels = 4u;
    info->colorspace = 0u; info->depth = (uint8_t)depth;
    info->orient = (uint8_t)(*top ? ZIMG_TOP_DOWN : ZIMG_BOTTOM_UP);
    return ZIMG_OK;
}
static void tga_put_pix(uint8_t *rgba, uint32_t i, uint32_t w, uint32_t h,
                        int top, int depth, const uint8_t *src) {
    unpack_bgra(src, depth, rgba + img_pix(i, w, h, top) * 4u);
}
static int tga_dec_raw(const uint8_t *in, size_t n, size_t off, uint8_t *rgba,
                       uint32_t npx, uint32_t w, uint32_t h, int top, int depth) {
    int bpp = depth / 8;
    size_t need = (size_t)npx * (size_t)bpp;
    uint32_t i;
    if (off > n || need > n - off) return ZIMG_ERR_TRUNC;
    for (i = 0; i < npx; i++)
        tga_put_pix(rgba, i, w, h, top, depth, in + off + (size_t)i * (size_t)bpp);
    return ZIMG_OK;
}
static int tga_dec_rle(const uint8_t *in, size_t n, size_t off, uint8_t *rgba,
                       uint32_t npx, uint32_t w, uint32_t h, int top, int depth) {
    int bpp = depth / 8;
    uint32_t done = 0;
    size_t p = off;
    while (done < npx) {
        uint8_t head, pix[4] = {0};
        uint32_t cnt, k;
        if (p >= n) return ZIMG_ERR_TRUNC;
        head = in[p++];
        cnt = (uint32_t)(head & 0x7fu) + 1u;
        if (cnt > npx - done) return ZIMG_ERR_FORMAT;
        if (head & 0x80u) {
            if (p > n || (size_t)bpp > n - p) return ZIMG_ERR_TRUNC;
            memcpy(pix, in + p, (size_t)bpp);
            p += (size_t)bpp;
            for (k = 0; k < cnt; k++)
                tga_put_pix(rgba, done + k, w, h, top, depth, pix);
        } else {
            size_t bytes = (size_t)cnt * (size_t)bpp;
            if (p > n || bytes > n - p) return ZIMG_ERR_TRUNC;
            for (k = 0; k < cnt; k++)
                tga_put_pix(rgba, done + k, w, h, top, depth,
                            in + p + (size_t)k * (size_t)bpp);
            p += bytes;
        }
        done += cnt;
    }
    return ZIMG_OK;
}
int zimg_tga_decode(const uint8_t *in, size_t in_len, uint8_t *rgba, size_t cap,
                    struct zimg_info *info) {
    size_t off = 0, npx = 0, bytes = 0;
    int typ = 0, top = 0, rc;
    if (!in || !rgba || !info) return ZIMG_ERR_NULL;
    rc = tga_hdr(in, in_len, info, &off, &typ, &top);
    if (rc) return rc;
    rc = zimg_span(info->width, info->height, 4u, &npx, &bytes);
    if (rc || cap < bytes) return rc ? rc : ZIMG_ERR_SMALL;
    if (typ == 2)
        return tga_dec_raw(in, in_len, off, rgba, (uint32_t)npx,
                           info->width, info->height, top, (int)info->depth);
    return tga_dec_rle(in, in_len, off, rgba, (uint32_t)npx,
                       info->width, info->height, top, (int)info->depth);
}
static int bmp_stride(uint32_t w, int depth, size_t *stride) {
    uint64_t bpp = (depth == 32) ? 4ull : 3ull, row, st;
    if ((uint64_t)w > UINT64_MAX / bpp) return ZIMG_ERR_OVERFLOW;
    row = (uint64_t)w * bpp;
    if (row > UINT64_MAX - 3ull) return ZIMG_ERR_OVERFLOW;
    st = (row + 3ull) & ~3ull;
    if (st > SIZE_MAX) return ZIMG_ERR_OVERFLOW;
    *stride = (size_t)st;
    return ZIMG_OK;
}
static int bmp_fit(uint32_t w, uint32_t h, int depth, size_t *stride, size_t *total) {
    size_t st = 0;
    uint64_t bytes;
    int rc = bmp_stride(w, depth, &st);
    if (rc) return rc;
    if ((uint64_t)h > UINT64_MAX / st) return ZIMG_ERR_OVERFLOW;
    bytes = (uint64_t)st * h;
    if (bytes > SIZE_MAX - 54u || bytes + 54u > UINT32_MAX) return ZIMG_ERR_OVERFLOW;
    *stride = st;
    *total = (size_t)bytes + 54u;
    return ZIMG_OK;
}
static void bmp_put_hdr(uint8_t *o, uint32_t w, uint32_t h, int depth,
                        uint32_t total, uint32_t image) {
    memset(o, 0, 54);
    o[0] = 'B'; o[1] = 'M';
    zimg_put_le32(o + 2, total); zimg_put_le32(o + 10, 54u);
    zimg_put_le32(o + 14, 40u); zimg_put_le32(o + 18, w); zimg_put_le32(o + 22, h);
    zimg_put_le16(o + 26, 1u); zimg_put_le16(o + 28, (uint16_t)depth);
    zimg_put_le32(o + 34, image);
}
static void bmp_put_rows(uint8_t *dst, const uint8_t *rgba, uint32_t w, uint32_t h,
                         size_t stride, int depth) {
    uint32_t y, x;
    int bpp = depth / 8;
    for (y = 0; y < h; y++) {
        uint8_t *row = dst + (size_t)y * stride;
        uint32_t src_row = h - 1u - y;
        for (x = 0; x < w; x++)
            pack_bgra(rgba, (size_t)src_row * w + x, depth, row + (size_t)x * (size_t)bpp);
    }
}
int zimg_bmp_encode(const uint8_t *rgba, uint32_t w, uint32_t h, int depth,
                    uint8_t *out, size_t cap, size_t *out_len) {
    size_t stride = 0, total = 0, npx = 0, bytes = 0;
    int rc;
    if (!rgba || !out || !out_len) return ZIMG_ERR_NULL;
    if (depth != 24 && depth != 32) return ZIMG_ERR_RANGE;
    if (w > 0x7fffffffu || h > 0x7fffffffu) return ZIMG_ERR_RANGE;
    rc = zimg_span(w, h, 4u, &npx, &bytes);
    if (rc) return rc;
    rc = bmp_fit(w, h, depth, &stride, &total);
    if (rc || cap < total) return rc ? rc : ZIMG_ERR_SMALL;
    memset(out, 0, total);
    bmp_put_hdr(out, w, h, depth, (uint32_t)total, (uint32_t)(total - 54u));
    bmp_put_rows(out + 54, rgba, w, h, stride, depth);
    *out_len = total;
    return ZIMG_OK;
}
static int bmp_sig(const uint8_t *in, size_t n) {
    if (n < 54u) return ZIMG_ERR_TRUNC;
    if (in[0] != 'B' || in[1] != 'M') return ZIMG_ERR_FORMAT;
    if (zimg_get_le16(in + 6) | zimg_get_le16(in + 8)) return ZIMG_ERR_FORMAT;
    if (zimg_get_le32(in + 14) != 40u || zimg_get_le32(in + 10) != 54u)
        return ZIMG_ERR_FORMAT;
    if (zimg_get_le32(in + 46) | zimg_get_le32(in + 50)) return ZIMG_ERR_FORMAT;
    return ZIMG_OK;
}
static int bmp_geom(const uint8_t *in, uint32_t *w, uint32_t *h, int *depth, int *top) {
    uint32_t rawh = zimg_get_le32(in + 22);
    uint16_t bits = zimg_get_le16(in + 28);
    if (zimg_get_le16(in + 26) != 1u || zimg_get_le32(in + 30) != 0u)
        return ZIMG_ERR_FORMAT;
    if (bits != 24u && bits != 32u) return ZIMG_ERR_FORMAT;
    *w = zimg_get_le32(in + 18);
    if (*w == 0u || *w > 0x7fffffffu) return ZIMG_ERR_RANGE;
    if (rawh == 0u || rawh == 0x80000000u) return ZIMG_ERR_RANGE;
    *top = (rawh & 0x80000000u) ? 1 : 0;
    if (*top) rawh = ~rawh + 1u;
    *h = rawh;
    *depth = (int)bits;
    return ZIMG_OK;
}
static int bmp_sizes(const uint8_t *in, size_t in_len, size_t total) {
    uint32_t sim = zimg_get_le32(in + 34), declared = zimg_get_le32(in + 2);
    if (sim != 0u && (size_t)sim != total - 54u) return ZIMG_ERR_FORMAT;
    if ((size_t)declared != total) return ZIMG_ERR_FORMAT;
    if (in_len < total) return ZIMG_ERR_TRUNC;
    return in_len == total ? ZIMG_OK : ZIMG_ERR_FORMAT;
}
static void bmp_rows(const uint8_t *src, uint8_t *rgba, uint32_t w, uint32_t h,
                     size_t stride, int depth, int top) {
    uint32_t y, x;
    int bpp = depth / 8;
    for (y = 0; y < h; y++) {
        uint32_t dst_row = top ? y : h - 1u - y;
        const uint8_t *row = src + (size_t)y * stride;
        for (x = 0; x < w; x++)
            unpack_bgra(row + (size_t)x * (size_t)bpp, depth,
                        rgba + ((size_t)dst_row * w + x) * 4u);
    }
}
int zimg_bmp_decode(const uint8_t *in, size_t in_len, uint8_t *rgba, size_t cap,
                    struct zimg_info *info) {
    uint32_t w = 0, h = 0;
    size_t stride = 0, total = 0, npx = 0, bytes = 0;
    int depth = 0, top = 0, rc;
    if (!in || !rgba || !info) return ZIMG_ERR_NULL;
    rc = bmp_sig(in, in_len);
    if (rc) return rc;
    rc = bmp_geom(in, &w, &h, &depth, &top);
    if (rc) return rc;
    rc = zimg_span(w, h, 4u, &npx, &bytes);
    if (rc) return rc;
    rc = bmp_fit(w, h, depth, &stride, &total);
    if (rc) return rc;
    rc = bmp_sizes(in, in_len, total);
    if (rc || cap < bytes) return rc ? rc : ZIMG_ERR_SMALL;
    bmp_rows(in + 54, rgba, w, h, stride, depth, top);
    info->width = w; info->height = h; info->channels = 4u;
    info->colorspace = 0u; info->depth = (uint8_t)depth;
    info->orient = (uint8_t)(top ? ZIMG_TOP_DOWN : ZIMG_BOTTOM_UP);
    return ZIMG_OK;
}

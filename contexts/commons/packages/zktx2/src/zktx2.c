/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zktx2/zktx2.h"

#include <string.h>

enum { ZKTX2_LEVEL_CAP = 32 };

struct head {
    uint32_t format_id, type_size, width, height, depth;
    uint32_t layers, faces, levels, scheme;
    uint32_t dfd_off, dfd_len, kvd_off, kvd_len;
    uint64_t sgd_off, sgd_len;
};

struct lvl {
    uint64_t off, packed, unpacked;
};

static uint32_t ru32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t ru64(const uint8_t *p)
{
    return (uint64_t)ru32(p) | ((uint64_t)ru32(p + 4) << 32);
}

static uint16_t ru16(const uint8_t *p)
{
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static int ident_ok(const uint8_t *p)
{
    static const uint8_t id[ZKTX2_IDENT_BYTES] = {
        0xAB, 0x4B, 0x54, 0x58, 0x20, 0x32, 0x30, 0xBB, 0x0D, 0x0A, 0x1A, 0x0A
    };
    return memcmp(p, id, ZKTX2_IDENT_BYTES) == 0;
}

static int span_ok(uint64_t off, uint64_t n, uint64_t len)
{
    if (n == 0 || off > len) return 0;
    return n <= len - off;
}

static int ranges_overlap(uint64_t a, uint64_t an, uint64_t b, uint64_t bn)
{
    if (an == 0 || bn == 0) return 0;
    if (a <= b) return an > b - a;
    return bn > a - b;
}

static uint32_t mip_limit(uint32_t w, uint32_t h, uint32_t d)
{
    uint32_t m = w;
    uint32_t n = 1;
    if (h > m) m = h;
    if (d > m) m = d;
    while (m > 1) {
        m >>= 1;
        n++;
    }
    return n;
}

static int dims_ok(uint32_t w, uint32_t h, uint32_t d, uint32_t faces)
{
    if (w == 0) return 0;
    if (faces != 1 && faces != 6) return 0;
    if (d != 0 && h == 0) return 0;
    if (faces == 6 && (h != w || d != 0)) return 0;
    return 1;
}

static int type_ok(uint32_t format_id, uint32_t type_size)
{
    if (format_id == 0) return type_size == 1u;
    return type_size == 1u || type_size == 2u || type_size == 4u;
}

static int head_ok(const struct head *h)
{
    if (!dims_ok(h->width, h->height, h->depth, h->faces)) return 0;
    if (!type_ok(h->format_id, h->type_size)) return 0;
    if (h->scheme > 3u) return 0;
    if (h->levels > mip_limit(h->width, h->height, h->depth)) return 0;
    return 1;
}

static void load_head(const uint8_t *b, struct head *h)
{
    h->format_id = ru32(b + 12);
    h->type_size = ru32(b + 16);
    h->width = ru32(b + 20);
    h->height = ru32(b + 24);
    h->depth = ru32(b + 28);
    h->layers = ru32(b + 32);
    h->faces = ru32(b + 36);
    h->levels = ru32(b + 40);
    h->scheme = ru32(b + 44);
    h->dfd_off = ru32(b + 48);
    h->dfd_len = ru32(b + 52);
    h->kvd_off = ru32(b + 56);
    h->kvd_len = ru32(b + 60);
    h->sgd_off = ru64(b + 64);
    h->sgd_len = ru64(b + 72);
}

static int prologue_end(uint32_t stored, uint64_t len, uint64_t *end)
{
    uint64_t e;
    if (stored == 0 || stored > ZKTX2_LEVEL_CAP) return 0;
    e = 80ull + (uint64_t)stored * 24ull;
    if (e > len) return 0;
    *end = e;
    return 1;
}

static int region_ok(uint64_t off, uint64_t n, uint64_t len, uint64_t end,
                     uint64_t align)
{
    if (n == 0) return off == 0;
    if ((off & (align - 1ull)) != 0 || off < end) return 0;
    return span_ok(off, n, len);
}

static int one_level(const struct lvl *L, const struct head *h, uint64_t len,
                     uint64_t end)
{
    uint64_t div = (uint64_t)h->faces * (h->layers == 0 ? 1ull : (uint64_t)h->layers);
    if (L->packed == 0 || L->off < end) return 0;
    if (h->scheme == 0 && ((L->off & 3ull) != 0 || L->packed != L->unpacked))
        return 0;
    if (h->scheme == 1 && L->unpacked != 0) return 0;
    if ((h->scheme == 2 || h->scheme == 3) && L->unpacked == 0) return 0;
    if (h->scheme != 1 && (L->unpacked % div) != 0) return 0;
    return span_ok(L->off, L->packed, len);
}

static int fill_levels(const uint8_t *b, uint32_t stored, struct lvl *lv,
                       const struct head *h, uint64_t len, uint64_t end)
{
    uint32_t i;
    for (i = 0; i < stored; i++) {
        const uint8_t *p = b + 80u + (size_t)i * 24u;
        lv[i].off = ru64(p);
        lv[i].packed = ru64(p + 8);
        lv[i].unpacked = ru64(p + 16);
        if (!one_level(&lv[i], h, len, end)) return 0;
    }
    return 1;
}

static int levels_disjoint(const struct lvl *lv, uint32_t n)
{
    uint32_t i, j;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (ranges_overlap(lv[i].off, lv[i].packed, lv[j].off, lv[j].packed))
                return 0;
        }
    }
    return 1;
}

static int clear_of(const struct lvl *lv, uint32_t n, uint64_t off, uint64_t len)
{
    uint32_t i;
    if (len == 0) return 1;
    for (i = 0; i < n; i++) {
        if (ranges_overlap(lv[i].off, lv[i].packed, off, len)) return 0;
    }
    return 1;
}

static int meta_place(const struct head *h, uint64_t len, uint64_t end)
{
    if (!region_ok(h->kvd_off, h->kvd_len, len, end, 4ull)) return 0;
    if (h->scheme == 1) {
        if (h->sgd_len == 0) return 0;
        return region_ok(h->sgd_off, h->sgd_len, len, end, 8ull);
    }
    return h->sgd_len == 0 && h->sgd_off == 0;
}

static int separated(const struct lvl *lv, uint32_t n, const struct head *h)
{
    if (!clear_of(lv, n, h->dfd_off, h->dfd_len)) return 0;
    if (!clear_of(lv, n, h->kvd_off, h->kvd_len)) return 0;
    if (!clear_of(lv, n, h->sgd_off, h->sgd_len)) return 0;
    if (ranges_overlap(h->dfd_off, h->dfd_len, h->kvd_off, h->kvd_len)) return 0;
    if (ranges_overlap(h->dfd_off, h->dfd_len, h->sgd_off, h->sgd_len)) return 0;
    if (ranges_overlap(h->kvd_off, h->kvd_len, h->sgd_off, h->sgd_len)) return 0;
    return 1;
}

static int dfd_place(uint32_t off, uint32_t n, uint64_t len, uint64_t end)
{
    if (n < 44u || (off & 3u) != 0 || (uint64_t)off < end) return 0;
    return span_ok(off, n, len);
}

static int dfd_read(const uint8_t *b, uint32_t off, uint32_t n, zktx2_dfd *out)
{
    const uint8_t *d = b + off;
    uint32_t total = ru32(d);
    uint32_t word = ru32(d + 4);
    uint16_t ver = ru16(d + 8);
    uint16_t bsz = ru16(d + 10);
    uint32_t samples;
    uint32_t i;
    if (total != n || ver != 2 || bsz < 24 || (bsz & 3u) ||
        (uint32_t)bsz + 4u != n)
        return 0;
    if ((word & 0x1ffffu) != 0 || (word >> 17) != 0) return 0;
    samples = ((uint32_t)bsz - 24u) / 16u;
    if (((uint32_t)bsz - 24u) % 16u != 0 || samples == 0 ||
        samples > ZKTX2_MAX_CHANNELS)
        return 0;
    memset(out, 0, sizeof *out);
    out->color_model = d[12];
    out->primaries = d[13];
    out->transfer = d[14];
    out->flags = d[15];
    out->channel_count = (uint8_t)samples;
    for (i = 0; i < samples; i++) {
        const uint8_t *s = d + 28u + i * 16u;
        out->channels[i].bit_offset = ru16(s);
        out->channels[i].bit_count = (uint16_t)(s[2] + 1u);
        out->channels[i].sample_type = s[3];
    }
    return 1;
}

static int layout(const uint8_t *b, uint64_t len, const struct head *h,
                  uint32_t stored, uint64_t end)
{
    struct lvl lv[ZKTX2_LEVEL_CAP];
    if (!fill_levels(b, stored, lv, h, len, end)) return ZKTX2_ERR_LEVEL;
    if (!levels_disjoint(lv, stored)) return ZKTX2_ERR_LEVEL;
    if (!meta_place(h, len, end)) return ZKTX2_ERR_HEADER;
    if (!separated(lv, stored, h)) return ZKTX2_ERR_LEVEL;
    return ZKTX2_OK;
}

static void publish(zktx2_image *image, const uint8_t *bytes, size_t size,
                    const struct head *h, uint32_t stored, const zktx2_dfd *dfd)
{
    image->bytes = bytes;
    image->size = size;
    image->format_id = h->format_id;
    image->type_size = h->type_size;
    image->width = h->width;
    image->height = h->height;
    image->depth = h->depth;
    image->layers = h->layers;
    image->faces = h->faces;
    image->level_count = stored;
    image->scheme = h->scheme;
    image->global_offset = h->sgd_off;
    image->global_size = h->sgd_len;
    image->dfd = *dfd;
}

unsigned zktx2_value(unsigned x)
{
    return x;
}

int zktx2_scheme_compressed(uint32_t scheme)
{
    return scheme >= 1u && scheme <= 3u;
}

int zktx2_read(const uint8_t *bytes, size_t size, zktx2_image *image)
{
    struct head h;
    zktx2_dfd dfd;
    uint32_t stored;
    uint64_t end = 0;
    int lay;
    if (!image) return ZKTX2_ERR_ARG;
    memset(image, 0, sizeof *image);
    if (!bytes || size < ZKTX2_HEADER_BYTES) return ZKTX2_ERR_TRUNC;
    if (!ident_ok(bytes)) return ZKTX2_ERR_IDENT;
    load_head(bytes, &h);
    if (!head_ok(&h)) return ZKTX2_ERR_HEADER;
    stored = h.levels == 0 ? 1u : h.levels;
    if (!prologue_end(stored, size, &end)) return ZKTX2_ERR_LEVEL;
    if (!dfd_place(h.dfd_off, h.dfd_len, size, end)) return ZKTX2_ERR_DFD;
    lay = layout(bytes, size, &h, stored, end);
    if (lay != ZKTX2_OK) return lay;
    if (!dfd_read(bytes, h.dfd_off, h.dfd_len, &dfd)) return ZKTX2_ERR_DFD;
    if (h.levels == 0 && dfd.color_model >= 128) return ZKTX2_ERR_HEADER;
    publish(image, bytes, size, &h, stored, &dfd);
    return ZKTX2_OK;
}

int zktx2_mip(const zktx2_image *image, uint32_t level, zktx2_slice *slice)
{
    uint64_t rec, off, n, unpacked, len;
    const uint8_t *p;
    if (!slice) return ZKTX2_ERR_ARG;
    memset(slice, 0, sizeof *slice);
    if (!image || !image->bytes || level >= image->level_count)
        return ZKTX2_ERR_ARG;
    len = image->size;
    rec = 80ull + (uint64_t)level * 24ull;
    if (rec > len || len - rec < 24ull) return ZKTX2_ERR_LEVEL;
    p = image->bytes + (size_t)rec;
    off = ru64(p);
    n = ru64(p + 8);
    unpacked = ru64(p + 16);
    if (!span_ok(off, n, len) || off < 80ull) return ZKTX2_ERR_LEVEL;
    slice->data = image->bytes + (size_t)off;
    slice->size = (size_t)n;
    slice->unpacked_size = unpacked;
    return ZKTX2_OK;
}

const char *zktx2_status_text(int status)
{
    switch (status) {
    case ZKTX2_OK: return "ok";
    case ZKTX2_ERR_ARG: return "bad argument";
    case ZKTX2_ERR_TRUNC: return "truncated";
    case ZKTX2_ERR_IDENT: return "bad identifier";
    case ZKTX2_ERR_HEADER: return "bad header";
    case ZKTX2_ERR_LEVEL: return "bad level index";
    case ZKTX2_ERR_DFD: return "bad descriptor";
    default: return "unknown";
    }
}

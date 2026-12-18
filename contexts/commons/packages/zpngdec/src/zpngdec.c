/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpngdec/zpngdec.h"
#include <stdbool.h>
#include <string.h>

typedef struct {
    uint32_t width, height; uint8_t color; bool saw_idat, idat_closed;
    const uint8_t *plte, *trns, *idat; /* idat: first of the consecutive IDAT chunks */
    size_t plte_count, trns_len, idat_len;
} png_meta;
typedef struct {
    const uint8_t *in; size_t in_len, in_pos; uint8_t *out; size_t out_len, out_pos, window;
    uint32_t bit_buf; unsigned bit_count; bool overrun;
} inflater;
typedef struct { uint16_t count[16], symbol[288]; } huffman;

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static unsigned channels_of(uint8_t color) /* 0 means not a color type */
{
    return color < 7 ? (unsigned)"\1\0\3\1\2\0\4"[color] : 0;
}

static uint32_t crc32_of(const uint8_t *p, size_t n)
{
    static const uint32_t nibble[16] = {
        0x00000000u, 0x1db71064u, 0x3b6e20c8u, 0x26d930acu, 0x76dc4190u, 0x6b6b51f4u,
        0x4db26158u, 0x5005713cu, 0xedb88320u, 0xf00f9344u, 0xd6d6a3e8u, 0xcb61b38cu,
        0x9b64c2b0u, 0x86d3d2d4u, 0xa00ae278u, 0xbdbdf21cu};
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i]; c = (c >> 4) ^ nibble[c & 15u]; c = (c >> 4) ^ nibble[c & 15u];
    }
    return c ^ 0xffffffffu;
}
static uint32_t adler32_of(const uint8_t *p, size_t n)
{
    uint32_t a = 1, b = 0;
    while (n > 0) {
        size_t run = n < 5552 ? n : 5552; /* largest run without overflow */
        n -= run;
        while (run--) { a += *p++; b += a; }
        a %= 65521u; b %= 65521u;
    }
    return (b << 16) | a;
}

static zpng_status read_ihdr(const uint8_t *d, size_t n, png_meta *m)
{
    if (n != 13) return ZPNG_ERR_HEADER;
    m->width = be32(d); m->height = be32(d + 4); m->color = d[9];
    if (m->width == 0 || m->height == 0 || m->width > ZPNG_MAX_DIM || m->height > ZPNG_MAX_DIM)
        return ZPNG_ERR_DIMENSION;
    if (d[10] != 0 || d[11] != 0) return ZPNG_ERR_HEADER;
    if (d[8] != 8 || d[12] != 0 || channels_of(m->color) == 0) return ZPNG_ERR_UNSUPPORTED;
    return ZPNG_OK;
}
static zpng_status read_plte(const uint8_t *d, size_t n, png_meta *m)
{
    if (m->plte || m->trns || m->saw_idat || m->color == 0 || m->color == 4 ||
        n == 0 || n > 768 || n % 3 != 0)
        return ZPNG_ERR_PALETTE;
    m->plte = d; m->plte_count = n / 3;
    return ZPNG_OK;
}
static zpng_status read_trns(const uint8_t *d, size_t n, png_meta *m)
{
    bool fits = (m->color == 0 && n == 2) || (m->color == 2 && n == 6) ||
                (m->color == 3 && m->plte && n <= m->plte_count);
    if (!fits || m->trns || m->saw_idat) return ZPNG_ERR_CHUNK;
    if (m->color != 3)
        for (size_t i = 0; i < n; i += 2)
            if (d[i] != 0) return ZPNG_ERR_CHUNK;
    m->trns = d; m->trns_len = n;
    return ZPNG_OK;
}
static zpng_status read_chunk(const uint8_t *type, size_t n, png_meta *m)
{
    if (memcmp(type, "IDAT", 4) == 0) {
        if (m->idat_closed) return ZPNG_ERR_CHUNK;
        if (!m->saw_idat) m->idat = type - 4;
        m->saw_idat = true;
        m->idat_len += n; /* bounded by the input length */
        return ZPNG_OK;
    }
    m->idat_closed = m->saw_idat;
    if (memcmp(type, "PLTE", 4) == 0) return read_plte(type + 4, n, m);
    if (memcmp(type, "tRNS", 4) == 0) return read_trns(type + 4, n, m);
    if (memcmp(type, "IHDR", 4) == 0) return ZPNG_ERR_CHUNK;
    /* bit 5 of the first letter marks a chunk as safe to ignore */
    return (type[0] & 0x20u) ? ZPNG_OK : ZPNG_ERR_UNSUPPORTED;
}

static zpng_status read_iend(size_t n, const png_meta *m)
{
    if (n != 0 || !m->saw_idat) return ZPNG_ERR_CHUNK;
    return m->color == 3 && !m->plte ? ZPNG_ERR_PALETTE : ZPNG_OK;
}

static zpng_status parse_png(const uint8_t *png, size_t len, png_meta *m)
{
    static const uint8_t signature[8] = {137, 'P', 'N', 'G', 13, 10, 26, 10};
    if (len < 8 || memcmp(png, signature, 8) != 0) return ZPNG_ERR_SIGNATURE;
    size_t off = 8;
    for (bool first = true;; first = false) {
        if (len - off < 12) return ZPNG_ERR_CHUNK;
        uint32_t n = be32(png + off);
        if (n > INT32_MAX || n > len - off - 12) return ZPNG_ERR_CHUNK;
        const uint8_t *type = png + off + 4;
        if (crc32_of(type, n + 4) != be32(type + 4 + n)) return ZPNG_ERR_CRC;
        zpng_status st;
        if (first) {
            if (memcmp(type, "IHDR", 4) != 0) return ZPNG_ERR_CHUNK;
            st = read_ihdr(type + 4, n, m);
        } else if (memcmp(type, "IEND", 4) == 0) {
            return read_iend(n, m);
        } else {
            st = read_chunk(type, n, m);
        }
        if (st != ZPNG_OK) return st;
        off += n + 12;
    }
}
static zpng_status describe(const uint8_t *png, size_t len, png_meta *m, zpng_info *info)
{
    zpng_status st = parse_png(png, len, m);
    if (st != ZPNG_OK) return st;
    uint64_t row = (uint64_t)m->width * channels_of(m->color) + 1;
    uint64_t raw = row * m->height;
    uint64_t rgba = (uint64_t)m->width * m->height * 4;
    if (raw > SIZE_MAX - m->idat_len || rgba > SIZE_MAX) return ZPNG_ERR_DIMENSION;
    *info = (zpng_info){m->width, m->height, m->color, (size_t)raw + m->idat_len, (size_t)rgba};
    return ZPNG_OK;
}
/* Only called on a stream that parse_png accepted: IDAT chunks are adjacent. */
static void gather_idat(const uint8_t *chunk, uint8_t *dst)
{
    for (; memcmp(chunk + 4, "IDAT", 4) == 0; chunk += be32(chunk) + (size_t)12) {
        memcpy(dst, chunk + 8, be32(chunk)); dst += be32(chunk);
    }
}

static uint32_t take(inflater *z, unsigned n) /* n <= 16 */
{
    while (z->bit_count < n) {
        if (z->in_pos >= z->in_len) { z->overrun = true; return 0; }
        z->bit_buf |= (uint32_t)z->in[z->in_pos++] << z->bit_count; z->bit_count += 8;
    }
    uint32_t v = z->bit_buf & (((uint32_t)1 << n) - 1u); z->bit_buf >>= n; z->bit_count -= n;
    return v;
}

/* Canonical code from lengths. An incomplete code is accepted only where the
 * format allows it: no codes at all, or a single one-bit code. */
static bool huff_build(huffman *h, const uint8_t *lens, unsigned n, bool may_be_sparse)
{
    uint16_t next[16] = {0};
    memset(h->count, 0, sizeof h->count);
    for (unsigned i = 0; i < n; ++i) h->count[lens[i]]++;
    int32_t left = 1;
    for (unsigned len = 1; len < 16; ++len) {
        left = left * 2 - h->count[len];
        if (left < 0) return false;
    }
    unsigned used = n - h->count[0];
    if (left > 0 && !(may_be_sparse && used == h->count[1] && used <= 1)) return false;
    for (unsigned len = 2; len < 16; ++len)
        next[len] = (uint16_t)(next[len - 1] + h->count[len - 1]);
    for (unsigned i = 0; i < n; ++i)
        if (lens[i]) h->symbol[next[lens[i]]++] = (uint16_t)i;
    return true;
}
static int huff_decode(inflater *z, const huffman *h)
{
    uint32_t code = 0, first = 0, index = 0;
    for (unsigned len = 1; len < 16; ++len) {
        code |= take(z, 1);
        if (z->overrun) return -1;
        uint32_t count = h->count[len];
        if (code - first < count) return h->symbol[index + code - first];
        index += count; first = (first + count) * 2; code *= 2;
    }
    return -1;
}

static zpng_status copy_match(inflater *z, int sym, const huffman *dist)
{
    static const uint16_t len_base[29] = {
        3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
        31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
        1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    if (sym >= 29) return ZPNG_ERR_HUFFMAN;
    unsigned lextra = sym < 8 || sym == 28 ? 0u : (unsigned)sym / 4u - 1u;
    size_t length = len_base[sym] + take(z, lextra); int code = huff_decode(z, dist);
    if (code < 0 || code >= 30) return ZPNG_ERR_HUFFMAN;
    unsigned dextra = code < 4 ? 0u : (unsigned)code / 2u - 1u;
    size_t back = dist_base[code] + take(z, dextra);
    if (z->overrun || back > z->out_pos || back > z->window || length > z->out_len - z->out_pos)
        return ZPNG_ERR_STREAM;
    for (; length > 0; --length, ++z->out_pos) z->out[z->out_pos] = z->out[z->out_pos - back];
    return ZPNG_OK;
}
static zpng_status inflate_codes(inflater *z, const huffman *lit, const huffman *dist)
{
    for (;;) {
        int sym = huff_decode(z, lit);
        if (sym < 0) return ZPNG_ERR_HUFFMAN;
        if (sym == 256) return ZPNG_OK;
        if (sym < 256) {
            if (z->out_pos >= z->out_len) return ZPNG_ERR_STREAM;
            z->out[z->out_pos++] = (uint8_t)sym;
        } else {
            zpng_status st = copy_match(z, sym - 257, dist);
            if (st != ZPNG_OK) return st;
        }
    }
}
static zpng_status inflate_stored(inflater *z)
{
    z->bit_buf = 0; /* drop the rest of the header byte */
    z->bit_count = 0; uint32_t n = take(z, 16); uint32_t inverse = take(z, 16);
    if (z->overrun || (n ^ 0xffffu) != inverse || n > z->in_len - z->in_pos ||
        n > z->out_len - z->out_pos)
        return ZPNG_ERR_STREAM;
    memcpy(z->out + z->out_pos, z->in + z->in_pos, n); z->in_pos += n; z->out_pos += n;
    return ZPNG_OK;
}
static zpng_status inflate_fixed(inflater *z)
{
    huffman lit, dist; uint8_t lens[288];
    for (unsigned i = 0; i < 288; ++i) lens[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
    if (!huff_build(&lit, lens, 288, false)) return ZPNG_ERR_HUFFMAN;
    memset(lens, 5, 32);
    if (!huff_build(&dist, lens, 32, false)) return ZPNG_ERR_HUFFMAN;
    return inflate_codes(z, &lit, &dist);
}
/* Run-length coded literal/length and distance code lengths. */
static bool read_lengths(inflater *z, const huffman *cl, uint8_t *lens, unsigned total)
{
    for (unsigned i = 0; i < total;) {
        int sym = huff_decode(z, cl);
        if (sym < 0 || (sym == 16 && i == 0)) return false;
        if (sym < 16) { lens[i++] = (uint8_t)sym; continue; }
        uint8_t value = sym == 16 ? lens[i - 1] : 0;
        unsigned run = sym == 16   ? 3 + take(z, 2)
                       : sym == 17 ? 3 + take(z, 3)
                                   : 11 + take(z, 7);
        if (z->overrun || run > total - i) return false;
        memset(lens + i, value, run); i += run;
    }
    return true;
}
static zpng_status inflate_dynamic(inflater *z)
{
    static const uint8_t order[19] = {16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                      11, 4,  12, 3, 13, 2, 14, 1, 15};
    huffman lit, dist;
    uint8_t lens[286 + 32] = {0};
    unsigned nlit = 257 + take(z, 5); unsigned ndist = 1 + take(z, 5);
    unsigned ncode = 4 + take(z, 4);
    if (nlit > 286) return ZPNG_ERR_HUFFMAN;
    for (unsigned i = 0; i < ncode; ++i) lens[order[i]] = (uint8_t)take(z, 3);
    if (z->overrun) return ZPNG_ERR_STREAM;
    if (!huff_build(&lit, lens, 19, false) || !read_lengths(z, &lit, lens, nlit + ndist) ||
        lens[256] == 0 || !huff_build(&dist, lens + nlit, ndist, true) ||
        !huff_build(&lit, lens, nlit, true))
        return ZPNG_ERR_HUFFMAN;
    return inflate_codes(z, &lit, &dist);
}

/* RFC 1950 wrapper around RFC 1951 blocks; fills exactly out_len bytes. */
static zpng_status inflate_stream(const uint8_t *in, size_t n, uint8_t *out, size_t out_len)
{
    if (n < 6 || (in[0] & 0x0fu) != 8 || (in[0] >> 4) > 7 ||
        ((unsigned)in[0] * 256u + in[1]) % 31u != 0 || (in[1] & 0x20u))
        return ZPNG_ERR_STREAM;
    inflater z = {.in = in + 2, .in_len = n - 6, .out = out, .out_len = out_len,
                  .window = (size_t)256 << (in[0] >> 4)};
    for (uint32_t last = 0; !last;) {
        last = take(&z, 1); uint32_t type = take(&z, 2);
        if (type == 3) return ZPNG_ERR_STREAM; /* overrun reads as a stored block */
        zpng_status st = type == 0   ? inflate_stored(&z)
                         : type == 1 ? inflate_fixed(&z)
                                     : inflate_dynamic(&z);
        if (z.overrun) return ZPNG_ERR_STREAM;
        if (st != ZPNG_OK) return st;
    }
    if (z.out_pos != z.out_len || z.in_pos != z.in_len) return ZPNG_ERR_STREAM;
    return adler32_of(out, out_len) == be32(in + n - 4) ? ZPNG_OK : ZPNG_ERR_ADLER;
}

static unsigned paeth(unsigned a, unsigned b, unsigned c)
{
    int pa = (int)b - (int)c, pb = (int)a - (int)c, pc = pa + pb;
    pa = pa < 0 ? -pa : pa; pb = pb < 0 ? -pb : pb; pc = pc < 0 ? -pc : pc;
    if (pa <= pb && pa <= pc) return a;
    return pb <= pc ? b : c;
}
static void unfilter_row(uint8_t *row, const uint8_t *prev, size_t n, size_t bpp, uint8_t filter)
{
    for (size_t x = 0; x < n; ++x) {
        unsigned a = x >= bpp ? row[x - bpp] : 0, b = prev ? prev[x] : 0;
        unsigned c = prev && x >= bpp ? prev[x - bpp] : 0;
        unsigned add = filter == 1   ? a
                       : filter == 2 ? b
                       : filter == 3 ? (a + b) / 2
                       : filter == 4 ? paeth(a, b, c)
                                     : 0;
        row[x] = (uint8_t)(row[x] + add);
    }
}
/* Gray and RGB transparency is one 16-bit key sample per channel. */
static bool keyed_out(const png_meta *m, const uint8_t *src)
{
    if (!m->trns) return false;
    for (size_t i = 0; i < m->trns_len / 2; ++i)
        if (m->trns[2 * i + 1] != src[i]) return false;
    return true;
}
static bool expand_pixel(const png_meta *m, const uint8_t *s, uint8_t *d)
{
    if (m->color == 3) {
        if (s[0] >= m->plte_count) return false;
        memcpy(d, m->plte + 3 * (size_t)s[0], 3);
        d[3] = s[0] < m->trns_len ? m->trns[s[0]] : 255;
        return true;
    }
    bool gray = m->color == 0 || m->color == 4; d[0] = s[0];
    d[1] = gray ? s[0] : s[1];
    d[2] = gray ? s[0] : s[2];
    if (m->color == 4) d[3] = s[1];
    else if (m->color == 6) d[3] = s[3];
    else d[3] = keyed_out(m, s) ? 0 : 255;
    return true;
}
static zpng_status expand_rows(const png_meta *m, uint8_t *raw, uint8_t *rgba)
{
    size_t bpp = channels_of(m->color); size_t stride = (size_t)m->width * bpp;
    const uint8_t *prev = NULL;
    for (uint32_t y = 0; y < m->height; ++y) {
        uint8_t *row = raw + (size_t)y * (stride + 1); uint8_t filter = *row++;
        if (filter > 4) return ZPNG_ERR_FILTER;
        unfilter_row(row, prev, stride, bpp, filter);
        for (uint32_t x = 0; x < m->width; ++x, rgba += 4)
            if (!expand_pixel(m, row + (size_t)x * bpp, rgba)) return ZPNG_ERR_PALETTE;
        prev = row;
    }
    return ZPNG_OK;
}

/* Unrelated objects have no portable address ordering. For intersecting
 * byte ranges, at least one start must equal a byte in the other range. */
static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    if (!n || !m) return false;
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; ++i)
        if (x + i == y) return true;
    for (size_t i = 0; i < m; ++i)
        if (y + i == x) return true;
    return false;
}

zpng_status zpng_probe(const uint8_t *png, size_t png_len, zpng_info *info)
{
    if (!info) return ZPNG_ERR_ARGUMENT;
    png_meta m = {0};
    zpng_status st = ZPNG_ERR_ARGUMENT;
    if (png && !overlaps(png, png_len, info, sizeof *info))
        st = describe(png, png_len, &m, info);
    if (st != ZPNG_OK) memset(info, 0, sizeof *info);
    return st;
}
static zpng_status decode(const uint8_t *png, size_t png_len, uint8_t *scratch,
                          size_t scratch_cap, uint8_t *rgba, size_t rgba_cap, zpng_info *info)
{
    png_meta m = {0};
    zpng_status st = describe(png, png_len, &m, info);
    if (st != ZPNG_OK) return st;
    if (scratch_cap < info->scratch_size) return ZPNG_ERR_SCRATCH;
    if (rgba_cap < info->rgba_size) return ZPNG_ERR_OUTPUT;
    uint8_t *raw = scratch + m.idat_len;
    gather_idat(m.idat, scratch);
    st = inflate_stream(scratch, m.idat_len, raw, info->scratch_size - m.idat_len);
    return st == ZPNG_OK ? expand_rows(&m, raw, rgba) : st;
}
zpng_status zpng_decode_rgba8(const uint8_t *png, size_t png_len, uint8_t *scratch,
                              size_t scratch_cap, uint8_t *rgba, size_t rgba_cap, zpng_info *info)
{
    zpng_status st = ZPNG_ERR_ARGUMENT;
    if (png && scratch && rgba && info &&
        !overlaps(png, png_len, scratch, scratch_cap) &&
        !overlaps(png, png_len, rgba, rgba_cap) &&
        !overlaps(scratch, scratch_cap, rgba, rgba_cap) &&
        !overlaps(info, sizeof *info, png, png_len) &&
        !overlaps(info, sizeof *info, scratch, scratch_cap) &&
        !overlaps(info, sizeof *info, rgba, rgba_cap))
        st = decode(png, png_len, scratch, scratch_cap, rgba, rgba_cap, info);
    if (st != ZPNG_OK) {
        if (info) memset(info, 0, sizeof *info);
        if (scratch) memset(scratch, 0, scratch_cap);
        if (rgba) memset(rgba, 0, rgba_cap);
    }
    return st;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"
#include "sha3/sha3.h"
#include <external/glad.h>
#include <ctype.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

static uint32_t read_le(const uint8_t *p, unsigned n)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (uint32_t)p[i] << (8 * i);
    return value;
}

static uint32_t read_be(const uint8_t *p, unsigned n)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < n; ++i) value = (value << 8) | p[i];
    return value;
}

static bool within(size_t offset, size_t length, size_t size)
{
    return offset <= size && length <= size - offset;
}

/* DEFLATE sends the first (most significant) Huffman code bit first. */
struct bit_reader { // hardening-ok: DEFLATE consumes bit fields from a bounded memory span.
    const uint8_t *next, *end;
    uint32_t word;
    unsigned count;
    bool failed;
};

struct huffman {
    unsigned count[16];
    uint16_t symbols[288];
};

static unsigned bits(struct bit_reader *b, unsigned n)
{
    while (b->count < n) {
        if (b->next == b->end) {
            b->failed = true;
            return 0;
        }
        b->word |= (uint32_t)*b->next++ << b->count;
        b->count += 8;
    }
    unsigned value = b->word & ((1u << n) - 1);
    b->word >>= n;
    b->count -= n;
    return value;
}

static bool huffman_build(struct huffman *h, const uint8_t *lengths, unsigned n,
                          bool code_lengths)
{
    unsigned offset[16] = {0};
    memset(h, 0, sizeof *h);
    for (unsigned i = 0; i < n; ++i) ++h->count[lengths[i]];
    int available = 1;
    for (unsigned i = 1; i <= 15; ++i) {
        available = available * 2 - (int)h->count[i];
        if (available < 0) return false;
        offset[i] = offset[i - 1] + (i > 1 ? h->count[i - 1] : 0);
    }
    if (available && (code_lengths || h->count[0] + h->count[1] != n))
        return false;
    for (unsigned i = 0; i < n; ++i)
        if (lengths[i]) h->symbols[offset[lengths[i]]++] = (uint16_t)i;
    return true;
}

static int huffman_read(struct bit_reader *b, const struct huffman *h)
{
    unsigned first = 0, code = 0, offset = 0;
    for (unsigned n = 1; n <= 15; ++n) {
        code = (code << 1) | bits(b, 1);
        if (b->failed) break;
        unsigned count = h->count[n];
        if (code - first < count) return h->symbols[offset + code - first];
        offset += count;
        first = (first + count) << 1;
    }
    return -1;
}

static void fixed_tables(struct huffman *lit, struct huffman *dist)
{
    uint8_t lengths[288];
    memset(lengths, 8, 144);
    memset(lengths + 144, 9, 112);
    memset(lengths + 256, 7, 24);
    memset(lengths + 280, 8, 8);
    huffman_build(lit, lengths, 288, false);
    memset(lengths, 5, 32);
    huffman_build(dist, lengths, 32, false);
}

static bool dynamic_lengths(struct bit_reader *b, const struct huffman *codes,
                            uint8_t *lengths, unsigned n)
{
    for (unsigned i = 0; i < n;) {
        int code = huffman_read(b, codes);
        if (code < 0) return false;
        if (code < 16) {
            lengths[i++] = (uint8_t)code;
            continue;
        }
        if (code == 16 && i == 0) return false;
        unsigned repeat = code == 16 ? bits(b, 2) + 3 :
                          code == 17 ? bits(b, 3) + 3 : bits(b, 7) + 11;
        if (b->failed || repeat > n - i) return false;
        memset(lengths + i, code == 16 ? lengths[i - 1] : 0, repeat);
        i += repeat;
    }
    return true;
}

static bool dynamic_tables(struct bit_reader *b, struct huffman *lit,
                           struct huffman *dist)
{
    static const uint8_t order[] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    unsigned nl = bits(b, 5) + 257, nd = bits(b, 5) + 1, nc = bits(b, 4) + 4;
    uint8_t cl[19] = {0}, lengths[286 + 32] = {0};
    struct huffman codes;
    for (unsigned i = 0; i < nc; ++i) cl[order[i]] = (uint8_t)bits(b, 3);
    return !b->failed && nl <= 286 && huffman_build(&codes, cl, 19, true) &&
           dynamic_lengths(b, &codes, lengths, nl + nd) && lengths[256] &&
           huffman_build(lit, lengths, nl, false) &&
           huffman_build(dist, lengths + nl, nd, false);
}

struct inflation {
    uint8_t *out;
    size_t used, size, window;
};

static bool copy_match(struct bit_reader *b, struct inflation *z,
                       const struct huffman *dist, int code)
{
    static const uint16_t base[] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,
        99,115,131,163,195,227,258
    };
    if (code > 285) return false;
    unsigned i = (unsigned)code - 257;
    unsigned extra = i < 8 || i == 28 ? 0 : (i >> 2) - 1;
    unsigned length = base[i] + bits(b, extra);
    int d = huffman_read(b, dist);
    if (d < 0 || d >= 30) return false;
    extra = d < 4 ? 0 : ((unsigned)d >> 1) - 1;
    unsigned offset = d < 4 ? (unsigned)d + 1 :
                      (((2u + ((unsigned)d & 1)) << extra) + 1 + bits(b, extra));
    if (b->failed || offset > z->used || offset > z->window ||
        length > z->size - z->used) return false;
    for (unsigned j = 0; j < length; ++j) {
        z->out[z->used] = z->out[z->used - offset];
        ++z->used;
    }
    return true;
}

static bool compressed_block(struct bit_reader *b, struct inflation *z, unsigned type)
{
    struct huffman lit, dist;
    if (type == 1) fixed_tables(&lit, &dist);
    else if (type != 2 || !dynamic_tables(b, &lit, &dist)) return false;
    for (;;) {
        int code = huffman_read(b, &lit);
        if (code < 0) return false;
        if (code == 256) return true;
        if (code > 256) {
            if (!copy_match(b, z, &dist, code)) return false;
        } else {
            if (z->used == z->size) return false;
            z->out[z->used++] = (uint8_t)code;
        }
    }
}

static bool stored_block(struct bit_reader *b, struct inflation *z)
{
    bits(b, b->count % 8);
    unsigned n = bits(b, 16), complement = bits(b, 16);
    if (b->failed || (n ^ complement) != 65535 ||
        n > z->size - z->used || n > (size_t)(b->end - b->next)) return false;
    memcpy(z->out + z->used, b->next, n);
    b->next += n;
    z->used += n;
    return true;
}

static uint32_t adler32(const uint8_t *p, size_t n)
{
    uint32_t s1 = 1, s2 = 0;
    while (n) {
        size_t part = n > 5552 ? 5552 : n;
        n -= part;
        while (part--) {
            s1 += *p++;
            s2 += s1;
        }
        s1 %= 65521;
        s2 %= 65521;
    }
    return (s2 << 16) | s1;
}

static bool inflate_zlib(const uint8_t *p, size_t n, uint8_t *out, size_t size)
{
    if (n < 6 || (p[0] & 15) != 8 || (p[0] >> 4) > 7 ||
        (p[1] & 32) || read_be(p, 2) % 31) return false;
    struct bit_reader b = {.next = p + 2, .end = p + n - 4};
    struct inflation z = {.out = out, .size = size, .window = 256u << (p[0] >> 4)};
    unsigned final;
    do {
        final = bits(&b, 1);
        unsigned type = bits(&b, 2);
        if (b.failed) return false;
        if (!(type == 0 ? stored_block(&b, &z) : compressed_block(&b, &z, type)))
            return false;
    } while (!final);
    return z.used == size && b.next == b.end && adler32(out, size) == read_be(b.end, 4);
}

struct png_info {
    uint32_t w, h;
    unsigned depth, type, channels, interlace, colors;
    uint8_t palette[256][4];
    uint16_t transparent[3];
    uint8_t *idat;
    size_t compressed;
    bool have_transparency, after_data;
};

static uint32_t png_crc(const uint8_t *p, size_t n)
{
    static const uint32_t table[16] = {
        0,0x1db71064,0x3b6e20c8,0x26d930ac,0x76dc4190,0x6b6b51f4,0x4db26158,0x5005713c,
        0xedb88320,0xf00f9344,0xd6d6a3e8,0xcb61b38c,0x9b64c2b0,0x86d3d2d4,0xa00ae278,0xbdbdf21c
    };
    uint32_t crc = UINT32_MAX;
    while (n--) {
        crc ^= *p++;
        crc = (crc >> 4) ^ table[crc & 15];
        crc = (crc >> 4) ^ table[crc & 15];
    }
    return ~crc;
}

static bool png_depth(unsigned type, unsigned depth)
{
    if (depth == 8) return true;
    if (depth == 16) return type != 3;
    return (type == 0 || type == 3) && (depth == 1 || depth == 2 || depth == 4);
}

static bool png_header(struct png_info *p, const uint8_t *d)
{
    static const unsigned channels[] = {1,0,3,1,2,0,4};
    if (d[9] > 6 || d[10] || d[11] || d[12] > 1) return false;
    p->w = read_be(d, 4);
    p->h = read_be(d + 4, 4);
    p->depth = d[8];
    p->type = d[9];
    p->channels = channels[p->type];
    p->interlace = d[12];
    return p->w && p->h && p->w <= INT_MAX && p->h <= INT_MAX &&
           p->channels && png_depth(p->type,p->depth);
}

static bool png_palette(struct png_info *p, const uint8_t *d, size_t n)
{
    if (p->colors || p->compressed || !n || n % 3 || n > 768 ||
        p->type == 0 || p->type == 4) return false;
    p->colors = (unsigned)(n / 3);
    if (p->type == 3 && p->colors > (1u << p->depth)) return false;
    for (unsigned i = 0; i < p->colors; ++i) {
        memcpy(p->palette[i], d + i * 3, 3);
        p->palette[i][3] = 255;
    }
    return true;
}

static bool png_transparency(struct png_info *p, const uint8_t *d, size_t n)
{
    if (p->have_transparency || p->compressed) return false;
    p->have_transparency = true;
    if (p->type == 3) {
        if (!p->colors || n > p->colors) return false;
        for (size_t i = 0; i < n; ++i) p->palette[i][3] = d[i];
        return true;
    }
    if ((p->type != 0 && p->type != 2) || n != 2 * p->channels) return false;
    for (unsigned i = 0; i < p->channels; ++i)
        p->transparent[i] = (uint16_t)read_be(d + i * 2, 2);
    return true;
}

static bool png_chunk(struct png_info *p, const uint8_t *tag, size_t n)
{
    const uint8_t *d = tag + 4;
    if (!memcmp(tag, "IDAT", 4)) {
        if (p->after_data || (p->type == 3 && !p->colors)) return false;
        memcpy(p->idat + p->compressed, d, n);
        p->compressed += n;
        return true;
    }
    if (p->compressed) p->after_data = true;
    if (!memcmp(tag, "PLTE", 4)) return png_palette(p, d, n);
    if (!memcmp(tag, "tRNS", 4)) return png_transparency(p, d, n);
    return (tag[0] & 32) != 0;
}

static bool png_signature(struct png_info *p, const uint8_t *png, size_t len)
{
    return len >= 33 && !memcmp(png, "\x89PNG\r\n\x1a\n", 8) &&
           read_be(png + 8, 4) == 13 && !memcmp(png + 12, "IHDR", 4) &&
           png_header(p, png + 16) && png_crc(png + 12, 17) == read_be(png + 29, 4);
}

static bool png_read(struct png_info *p, const uint8_t *png, size_t len)
{
    if (!png_signature(p, png, len)) return false;
    p->idat = malloc(len - 33);
    if (!p->idat) return false;
    for (size_t off = 33; within(off, 12, len);) {
        size_t n = read_be(png + off, 4);
        const uint8_t *tag = png + off + 4;
        if (n > INT_MAX || !within(off + 12, n, len) ||
            png_crc(tag, n + 4) != read_be(tag + 4 + n, 4)) return false;
        off += 12 + n;
        if (!memcmp(tag, "IEND", 4)) return n == 0 && p->compressed && off == len;
        if (!png_chunk(p, tag, n)) return false;
    }
    return false;
}

struct png_pass {
    unsigned x, y, dx, dy;
    size_t w, h, row;
};

static size_t pass_dim(uint32_t full, unsigned start, unsigned step)
{
    return full > start ? 1 + (full - start - 1) / step : 0;
}

static bool png_passes(const struct png_info *p, struct png_pass *pass, size_t *size)
{
    static const unsigned adam7[][4] = {
        {0,0,8,8},{4,0,8,8},{0,4,4,8},{2,0,4,4},{0,2,2,4},{1,0,2,2},{0,1,1,2}
    };
    unsigned count = p->interlace ? 7 : 1;
    for (unsigned i = 0; i < count; ++i) {
        struct png_pass a = {0,0,1,1,0,0,0};
        if (p->interlace)
            a = (struct png_pass){adam7[i][0],adam7[i][1],adam7[i][2],adam7[i][3],0,0,0};
        a.w = pass_dim(p->w, a.x, a.dx);
        a.h = pass_dim(p->h, a.y, a.dy);
        if (!a.w || !a.h) continue;
        if (a.w > (SIZE_MAX - 7) / p->depth / p->channels) return false;
        a.row = (a.w * p->depth * p->channels + 7) / 8;
        if (a.h > (SIZE_MAX - *size) / (a.row + 1)) return false;
        *size += (a.row + 1) * a.h;
        pass[i] = a;
    }
    return true;
}

static unsigned paeth(unsigned a, unsigned b, unsigned c)
{
    int p = (int)a + (int)b - (int)c;
    int da = abs(p - (int)a), db = abs(p - (int)b), dc = abs(p - (int)c);
    if (da <= db && da <= dc) return a;
    return db <= dc ? b : c;
}

static void png_unfilter(uint8_t *row, const uint8_t *prev, size_t n, unsigned bpp,
                         unsigned filter)
{
    for (size_t i = 0; i < n; ++i) {
        unsigned a = i >= bpp ? row[i - bpp] : 0;
        unsigned b = prev ? prev[i] : 0, c = prev && i >= bpp ? prev[i - bpp] : 0;
        switch (filter) {
            case 1: row[i] = (uint8_t)(row[i] + a); break;
            case 2: row[i] = (uint8_t)(row[i] + b); break;
            case 3: row[i] = (uint8_t)(row[i] + (a + b) / 2); break;
            case 4: row[i] = (uint8_t)(row[i] + paeth(a, b, c)); break;
            default: break;
        }
    }
}

static void png_pixel_16(const struct png_info *p, const uint8_t *s, uint8_t *d)
{
    if (p->type == 0 || p->type == 4) {
        d[0] = d[1] = d[2] = s[0];
        if (p->type == 4) d[3] = s[2];
        else if (p->have_transparency && read_be(s,2) == p->transparent[0]) d[3] = 0;
    } else {
        d[0] = s[0]; d[1] = s[2]; d[2] = s[4];
        if (p->type == 6) d[3] = s[6];
        else if (p->have_transparency && read_be(s,2) == p->transparent[0] &&
                 read_be(s+2,2) == p->transparent[1] &&
                 read_be(s+4,2) == p->transparent[2]) d[3] = 0;
    }
}

static bool png_pixel(const struct png_info *p, const uint8_t *row, size_t x, uint8_t *d)
{
    const uint8_t *s = row + x * p->depth * p->channels / 8;
    d[3] = 255;
    if (p->depth == 16) {
        png_pixel_16(p,s,d);
        return true;
    }
    unsigned mask = (1u << p->depth) - 1, shift = (unsigned)(x * p->depth % 8);
    unsigned value = (*s >> (8 - p->depth - shift)) & mask;
    switch (p->type) {
        case 3:
            if (value >= p->colors) return false;
            memcpy(d, p->palette[value], 4);
            break;
        case 0:
        case 4:
            d[0] = d[1] = d[2] = (uint8_t)(value * 255 / mask);
            if (p->type == 4) d[3] = s[1];
            else if (p->have_transparency && value == p->transparent[0]) d[3] = 0;
            break;
        default:
            memcpy(d, s, p->channels);
            if (p->have_transparency && s[0] == p->transparent[0] &&
                s[1] == p->transparent[1] && s[2] == p->transparent[2]) d[3] = 0;
            break;
    }
    return true;
}

static bool png_reconstruct(const struct png_info *p, const struct png_pass *passes,
                            uint8_t *raw, uint8_t *rgba)
{
    unsigned bpp = (p->depth * p->channels + 7) / 8;
    for (unsigned i = 0; i < (p->interlace ? 7u : 1u); ++i) {
        const struct png_pass *a = &passes[i];
        const uint8_t *prev = NULL;
        for (size_t y = 0; y < a->h; ++y) {
            unsigned filter = *raw++;
            if (filter > 4) return false;
            png_unfilter(raw, prev, a->row, bpp, filter);
            uint8_t *target = rgba + ((y * a->dy + a->y) * p->w + a->x) * 4;
            for (size_t x = 0; x < a->w; ++x)
                if (!png_pixel(p, raw, x, target + x * a->dx * 4)) return false;
            prev = raw;
            raw += a->row;
        }
    }
    return true;
}

bool rs_png_decode_rgba(const uint8_t *png, size_t len, uint8_t **rgba_out,
                        int *w_out, int *h_out)
{
    struct png_info p = {0};
    struct png_pass passes[7] = {0};
    size_t size = 0;
    if (!rgba_out || !w_out || !h_out) return false;
    *rgba_out = NULL;
    *w_out = *h_out = 0;
    bool ok = png && png_read(&p, png, len) &&
              p.h <= SIZE_MAX / 4 / p.w && png_passes(&p, passes, &size);
    uint8_t *raw = ok ? malloc(size) : NULL;
    uint8_t *rgba = ok ? malloc((size_t)p.w * p.h * 4) : NULL;
    ok = raw && rgba && inflate_zlib(p.idat, p.compressed, raw, size) &&
         png_reconstruct(&p, passes, raw, rgba);
    free(p.idat);
    free(raw);
    if (!ok) {
        free(rgba);
        return false;
    }
    *rgba_out = rgba;
    *w_out = (int)p.w;
    *h_out = (int)p.h;
    return true;
}

/* Each token points past its subtree, allowing direct skips over unknown fields. */
struct json_token {
    const char *start, *end;
    int next, count;
    char kind;
};

struct json {
    const char *p, *end;
    struct json_token *token;
    int count, capacity;
};

static void json_space(struct json *j)
{
    while (j->p != j->end && *j->p && strchr(" \t\r\n", *j->p)) ++j->p;
}

static bool json_take(struct json *j, char c)
{
    if (j->p == j->end || *j->p != c) return false;
    ++j->p;
    return true;
}

static int json_hex(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = (unsigned char)(c | 32);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool json_escape(struct json *j)
{
    if (j->p == j->end) return false;
    char c = *j->p++;
    if (c != 'u') return c && strchr("\"\\/bfnrt", c);
    for (int i = 0; i < 4; ++i)
        if (j->p == j->end || json_hex((unsigned char)*j->p++) < 0) return false;
    return true;
}

static bool json_string(struct json *j)
{
    while (j->p != j->end) {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '"') return true;
        if (c < 32 || (c == '\\' && !json_escape(j))) return false;
    }
    return false;
}

static bool json_digits(struct json *j)
{
    const char *start = j->p;
    while (j->p != j->end && isdigit((unsigned char)*j->p)) ++j->p;
    return j->p != start;
}

static bool json_number(struct json *j)
{
    json_take(j, '-');
    if (!json_take(j, '0') && !json_digits(j)) return false;
    if (json_take(j, '.') && !json_digits(j)) return false;
    if (!json_take(j, 'e') && !json_take(j, 'E')) return true;
    if (!json_take(j, '+')) json_take(j, '-');
    return json_digits(j);
}

static bool json_word(struct json *j, const char *word, size_t n)
{
    if ((size_t)(j->end - j->p) < n || memcmp(j->p, word, n)) return false;
    j->p += n;
    return true;
}

static int json_value(struct json *j, unsigned depth);

static bool json_children(struct json *j, int i, unsigned depth, char kind)
{
    char close = kind == '{' ? '}' : ']';
    json_space(j);
    if (json_take(j, close)) return true;
    do {
        if (kind == '{') {
            if (j->p == j->end || *j->p != '"' || json_value(j, depth + 1) < 0)
                return false;
            json_space(j);
            if (!json_take(j, ':')) return false;
        }
        if (json_value(j, depth + 1) < 0) return false;
        ++j->token[i].count;
        json_space(j);
        if (json_take(j, close)) return true;
        if (!json_take(j, ',')) return false;
        json_space(j);
    } while (j->p != j->end);
    return false;
}

static bool json_body(struct json *j, int i, unsigned depth, char kind)
{
    if (kind == '{' || kind == '[') return json_children(j, i, depth, kind);
    if (kind == '"') return json_string(j);
    if (kind == 't') return json_word(j, "rue", 3);
    if (kind == 'f') return json_word(j, "alse", 4);
    if (kind == 'n') return json_word(j, "ull", 3);
    --j->p;
    return json_number(j);
}

static int json_value(struct json *j, unsigned depth)
{
    json_space(j);
    if (depth > 64 || j->p == j->end) return -1;
    if (j->count == j->capacity) {
        if (j->capacity >= 1048576) return -1;
        int capacity = j->capacity ? j->capacity * 2 : 256;
        struct json_token *t = realloc(j->token, (size_t)capacity * sizeof *t);
        if (!t) return -1;
        j->token = t;
        j->capacity = capacity;
    }
    int i = j->count++;
    const char *start = j->p++;
    char kind = *start;
    j->token[i] = (struct json_token){.start = start, .kind = kind};
    if (!json_body(j, i, depth, kind)) return -1;
    j->token[i].end = j->p;
    j->token[i].next = j->count;
    return i;
}

static unsigned json_character(const char **cursor)
{
    const char *p = *cursor;
    unsigned c = (unsigned char)*p++;
    if (c == '\\') {
        c = (unsigned char)*p++;
        if (c == 'u') {
            c = 0;
            for (unsigned k = 0; k < 4; ++k)
                c = c * 16 + (unsigned)json_hex((unsigned char)*p++);
        } else {
            static const char escapes[] = "bfnrt", decoded[] = "\b\f\n\r\t";
            const char *e = strchr(escapes, (int)c);
            if (e) c = (unsigned char)decoded[e - escapes];
        }
    }
    *cursor = p;
    return c;
}

static unsigned json_codepoint(const char **cursor, const char *end)
{
    unsigned high = json_character(cursor);
    const char *p = *cursor;
    if (high < 0xd800 || high > 0xdbff || end - p < 6 || p[0] != '\\' || p[1] != 'u')
        return high;
    unsigned low = json_character(&p);
    if (low < 0xdc00 || low > 0xdfff) return high;
    *cursor = p;
    return 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
}

static bool json_match_utf8(unsigned c, const char **word)
{
    const unsigned bytes = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    static const unsigned prefix[] = {0, 0, 0xc0, 0xe0, 0xf0};
    unsigned first = prefix[bytes] | (c >> (6 * (bytes - 1)));
    if (!**word || (unsigned char)*(*word)++ != first) return false;
    for (unsigned i = bytes - 1; i > 0; --i) {
        unsigned next = 0x80 | ((c >> (6 * (i - 1))) & 0x3f);
        if ((unsigned char)*(*word)++ != next) return false;
    }
    return true;
}

static bool json_is(const struct json *j, int i, const char *word)
{
    if (i < 0 || j->token[i].kind != '"') return false;
    const struct json_token *t = &j->token[i];
    const char *p = t->start + 1;
    while (p < t->end - 1) {
        if (*p == '\\') {
            if (!json_match_utf8(json_codepoint(&p, t->end - 1), &word)) return false;
        } else if (!*word || (unsigned char)*p++ != (unsigned char)*word++) return false;
    }
    return !*word;
}

static void json_name(const struct json *j, int i, char *out, size_t n)
{
    size_t k = 0;
    if (i >= 0 && j->token[i].kind == '"') {
        const char *p = j->token[i].start + 1;
        while (p < j->token[i].end - 1 && k + 1 < n) {
            unsigned c = json_character(&p);
            out[k++] = c && c <= 255 ? (char)c : '?';
        }
    }
    out[k] = 0;
}

static int json_key(const struct json *j, int object, const char *key)
{
    if (object < 0 || j->token[object].kind != '{') return -1;
    for (int k = object + 1; k < j->token[object].next; k = j->token[k + 1].next)
        if (json_is(j, k, key)) return k + 1;
    return -1;
}

static int json_count(const struct json *j, int array)
{
    if (array < 0) return 0;
    return j->token[array].kind == '[' ? j->token[array].count : -1;
}

static int json_item(const struct json *j, int array, int index)
{
    if (index < 0 || index >= json_count(j, array)) return -1;
    int item = array + 1;
    for (int i = 0; i < index; ++i) item = j->token[item].next;
    return item;
}

static bool json_uint(const struct json *j, int i, uint32_t *out)
{
    if (i < 0) return false;
    const char *p = j->token[i].start;
    uint32_t value = 0;
    for (; p != j->token[i].end; ++p) {
        if (*p < '0' || *p > '9') return false;
        unsigned digit = (unsigned)(*p - '0');
        if (value > (UINT32_MAX - digit) / 10) return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static int json_index(const struct json *j, int i, int count)
{
    uint32_t value;
    if (i < 0) return -1;
    return json_uint(j, i, &value) && count >= 0 && value < (unsigned)count ?
           (int)value : -2;
}

static bool json_float(const struct json *j, int i, float *out)
{
    if (i < 0) return false;
    const struct json_token *t = &j->token[i];
    size_t n = (size_t)(t->end - t->start);
    char number[96], *end;
    if (n >= sizeof number) return false;
    memcpy(number, t->start, n);
    number[n] = 0;
    float value = strtof(number, &end);
    if (end == number || *end || !isfinite(value)) return false;
    *out = value;
    return true;
}

static bool json_vector(const struct json *j, int i, float *v, int n)
{
    if (i < 0) return true;
    if (json_count(j, i) != n) return false;
    for (int k = 0; k < n; ++k)
        if (!json_float(j, i + k + 1, &v[k])) return false;
    return true;
}

static bool json_optional_uint(const struct json *j, int object, const char *key,
                               uint32_t *out)
{
    int i = json_key(j, object, key);
    return i < 0 || json_uint(j, i, out);
}

static bool json_optional_float(const struct json *j, int object, const char *key,
                                float *out)
{
    int i = json_key(j, object, key);
    return i < 0 || json_float(j, i, out);
}

typedef struct rs_vec3 vec;
typedef struct { float a[16]; } mat;

static vec add(vec a, vec b) { return (vec){a.x+b.x, a.y+b.y, a.z+b.z}; }
static vec sub(vec a, vec b) { return (vec){a.x-b.x, a.y-b.y, a.z-b.z}; }
static vec scale(vec a, float s) { return (vec){a.x*s, a.y*s, a.z*s}; }
static float dot(vec a, vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static vec vec_at(const float *a) { return (vec){a[0],a[1],a[2]}; }
static void vec_store(float *a, vec v) { a[0] = v.x; a[1] = v.y; a[2] = v.z; }
static float clamp(float a, float lo, float hi) { return fminf(hi, fmaxf(lo, a)); }
static float length(vec v) { return sqrtf(dot(v,v)); }
static vec unit(vec v)
{
    float len = length(v);
    return len > FLT_MIN && isfinite(len) ? scale(v, 1.0f / len) : (vec){0,0,0};
}

static const mat identity = {{1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1}};

static mat mul_mat(mat a, mat b)
{
    mat r = {{0}};
    for (int c = 0; c < 16; c += 4)
        for (int k = 0; k < 4; ++k)
            for (int i = 0; i < 4; ++i)
                r.a[c+i] += a.a[k*4+i] * b.a[c+k];
    return r;
}

static vec direction(mat m, vec v)
{
    return add(add(scale(vec_at(m.a), v.x), scale(vec_at(m.a+4), v.y)),
               scale(vec_at(m.a+8), v.z));
}

static vec point(mat m, vec v) { return add(direction(m, v), vec_at(m.a+12)); }

static float determinant(mat m)
{
    return dot(vec_at(m.a), cross(vec_at(m.a+4), vec_at(m.a+8)));
}

static mat normal_matrix(mat m)
{
    vec a = vec_at(m.a), b = vec_at(m.a+4), c = vec_at(m.a+8);
    vec ab = cross(a,b), bc = cross(b,c), ca = cross(c,a);
    float det = dot(a,bc);
    if (fabsf(det) <= FLT_MIN) return m;
    mat n = identity;
    vec_store(n.a, scale(bc, 1/det));
    vec_store(n.a+4, scale(ca, 1/det));
    vec_store(n.a+8, scale(ab, 1/det));
    return n;
}

static mat trs(const float *t, const float *q, const float *s)
{
    float x=q[0], y=q[1], z=q[2], w=q[3];
    mat m = {{
        1-2*(y*y+z*z), 2*(x*y+z*w), 2*(x*z-y*w), 0,
        2*(x*y-z*w), 1-2*(x*x+z*z), 2*(y*z+x*w), 0,
        2*(x*z+y*w), 2*(y*z-x*w), 1-2*(x*x+y*y), 0,
        t[0],t[1],t[2],1
    }};
    for (int c = 0; c < 3; ++c)
        for (int i = 0; i < 3; ++i) m.a[4*c+i] *= s[c];
    return m;
}

static void matrix_quaternion(mat m, float q[4])
{
    float d[4] = {m.a[0],m.a[5],m.a[10],0};
    int k = 3;
    if (d[0]+d[1]+d[2] < 0) {
        k = d[0] > d[1] ? 0 : 1;
        if (d[2] > d[k]) k = 2;
    }
    if (k == 3) {
        float f = 2 * sqrtf(1+d[0]+d[1]+d[2]);
        q[3]=f/4; q[0]=(m.a[6]-m.a[9])/f;
        q[1]=(m.a[8]-m.a[2])/f; q[2]=(m.a[1]-m.a[4])/f;
    } else {
        int i=(k+1)%3, j=(k+2)%3;
        float f=2*sqrtf(1+d[k]-d[i]-d[j]);
        q[k]=f/4; q[3]=(m.a[i*4+j]-m.a[j*4+i])/f;
        q[i]=(m.a[k*4+i]+m.a[i*4+k])/f;
        q[j]=(m.a[k*4+j]+m.a[j*4+k])/f;
    }
}

static bool joint_transform(struct rs_joint_cpu *j, mat m)
{
    memcpy(j->rest_t, m.a+12, sizeof j->rest_t);
    for (int k = 0; k < 3; ++k) j->rest_s[k] = length(vec_at(m.a+4*k));
    if (determinant(m) < 0) j->rest_s[0] *= -1;
    for (int k = 0; k < 3; ++k) {
        if (!isfinite(j->rest_s[k]) || fabsf(j->rest_s[k]) < FLT_MIN) return false;
        vec_store(m.a+4*k, scale(vec_at(m.a+4*k), 1/j->rest_s[k]));
    }
    matrix_quaternion(m, j->rest_r);
    return true;
}

enum { MAX_VIEWS = 512, MAX_ACCESSORS = 512, MAX_NODES = 64, MAX_MATERIALS = 32 };

struct buffer_view { uint32_t offset, size, stride; };
struct accessor {
    const uint8_t *data;
    uint32_t count, stride, bytes, type;
    int lanes;
    bool normalized, matrix;
};
struct glb_node {
    mat local, world;
    char name[48];
    int parent, mesh, skin, state;
    bool active;
};
struct glb {
    struct json json;
    const uint8_t *bin;
    size_t bin_size;
    struct buffer_view view[MAX_VIEWS];
    struct accessor acc[MAX_ACCESSORS];
    struct glb_node node[MAX_NODES];
    mat bind_pose[RS_MAX_JOINTS];
    int views, accessors, nodes, meshes, skins;
    int meshes_token, skins_token, materials, textures;
    int texture_image[RS_MAX_TEXTURES];
    int skin_used, skin_joints;
    bool vault_materials;
};

static bool count_limit(const struct json *j, const char *key, int limit, int *count)
{
    *count = json_count(j, json_key(j, 0, key));
    return *count >= 0 && *count <= limit;
}

static bool glb_chunks(struct glb *g, const uint8_t *data, size_t len)
{
    if (len < 20 || memcmp(data, "glTF", 4) || read_le(data+4,4) != 2 ||
        read_le(data+8,4) != len || memcmp(data+16,"JSON",4)) return false;
    size_t json_len = read_le(data+12,4);
    if (json_len % 4 || !within(20,json_len,len)) return false;
    g->json.p = (const char *)data+20;
    g->json.end = g->json.p+json_len;
    for (size_t off = 20+json_len; off < len;) {
        if (!within(off,8,len)) return false;
        size_t n = read_le(data+off,4);
        if (n % 4 || !within(off+8,n,len)) return false;
        if (!memcmp(data+off+4,"BIN\0",4)) {
            if (off != 20+json_len) return false;
            g->bin = data+off+8;
            g->bin_size = n;
        }
        off += 8+n;
    }
    return g->bin != NULL;
}

static bool glb_view(struct glb *g, int index, int object)
{
    const struct json *j = &g->json;
    struct buffer_view *v = &g->view[index];
    uint32_t buffer;
    return json_uint(j,json_key(j,object,"buffer"),&buffer) && buffer == 0 &&
           json_uint(j,json_key(j,object,"byteLength"),&v->size) &&
           json_optional_uint(j,object,"byteOffset",&v->offset) &&
           json_optional_uint(j,object,"byteStride",&v->stride) &&
           within(v->offset,v->size,g->bin_size);
}

static int accessor_lanes(const struct json *j, int object, bool *matrix)
{
    static const char *const names[] = {"SCALAR","VEC2","VEC3","VEC4","MAT2","MAT3","MAT4"};
    static const int lanes[] = {1,2,3,4,4,9,16};
    int type = json_key(j,object,"type");
    for (unsigned i = 0; i < sizeof lanes / sizeof lanes[0]; ++i) {
        if (json_is(j,type,names[i])) {
            *matrix = names[i][0] == 'M';
            return lanes[i];
        }
    }
    return 0;
}

static unsigned component_bytes(uint32_t type)
{
    switch (type) {
        case 5120: case 5121: return 1;
        case 5122: case 5123: return 2;
        case 5125: case 5126: return 4;
        default: return 0;
    }
}

static bool glb_accessor_range(struct glb *g, struct accessor *a, int object)
{
    const struct json *j = &g->json;
    int view = json_index(j,json_key(j,object,"bufferView"),g->views);
    if (view == -1) return true; /* Unused zero-initialized or sparse accessor. */
    if (view < 0) return false;
    struct buffer_view v = g->view[view];
    uint32_t offset = 0;
    if (!json_optional_uint(j,object,"byteOffset",&offset)) return false;
    unsigned element = (unsigned)a->lanes * a->bytes;
    a->stride = v.stride ? v.stride : element;
    if (a->stride < element || !within(offset,element,v.size) ||
        a->count-1 > (v.size-offset-element)/a->stride) return false;
    if (json_key(j,object,"sparse") < 0) a->data = g->bin+v.offset+offset;
    return true;
}

static bool glb_accessor(struct glb *g, int index, int object)
{
    const struct json *j = &g->json;
    struct accessor *a = &g->acc[index];
    a->lanes = accessor_lanes(j,object,&a->matrix);
    int normalized = json_key(j,object,"normalized");
    a->normalized = normalized >= 0 && j->token[normalized].kind == 't';
    return a->lanes && json_uint(j,json_key(j,object,"count"),&a->count) && a->count &&
           json_uint(j,json_key(j,object,"componentType"),&a->type) &&
           (a->bytes = component_bytes(a->type)) != 0 && glb_accessor_range(g,a,object);
}

static bool glb_tables(struct glb *g, struct rs_model_cpu *m)
{
    const struct json *j = &g->json;
    int buffers = json_key(j,0,"buffers");
    int buffer = json_item(j,buffers,0);
    uint32_t length_bytes;
    if (json_count(j,buffers) != 1 || json_key(j,buffer,"uri") >= 0 ||
        !json_uint(j,json_key(j,buffer,"byteLength"),&length_bytes) ||
        length_bytes > g->bin_size || g->bin_size-length_bytes > 3) return false;
    g->bin_size = length_bytes;
    if (!count_limit(j,"bufferViews",MAX_VIEWS,&g->views) ||
        !count_limit(j,"accessors",MAX_ACCESSORS,&g->accessors)) return false;
    int k = json_key(j,0,"bufferViews")+1;
    for (int i = 0; i < g->views; ++i, k = j->token[k].next)
        if (!glb_view(g,i,k)) return false;
    k = json_key(j,0,"accessors")+1;
    for (int i = 0; i < g->accessors; ++i, k = j->token[k].next)
        if (!glb_accessor(g,i,k)) return false;
    m->buffer_view_count = (uint32_t)g->views;
    return true;
}

static float component_float(const uint8_t *p, uint32_t type)
{
    if (type == 5126) {
        uint32_t bits32 = read_le(p,4);
        float value;
        memcpy(&value,&bits32,sizeof value);
        return value;
    }
    return type == 5121 ? *p / 255.0f : read_le(p,2) / 65535.0f;
}

static bool accessor_floats(const struct accessor *a, uint32_t index, float *to)
{
    const uint8_t *p = a->data+(size_t)index*a->stride;
    for (int i = 0; i < a->lanes; ++i) {
        to[i] = component_float(p+i*a->bytes,a->type);
        if (!isfinite(to[i])) return false;
    }
    return true;
}

static const struct accessor *find_accessor(const struct glb *g, int index, int lanes)
{
    if (index < 0 || index >= g->accessors) return NULL;
    const struct accessor *a = &g->acc[index];
    return a->data && a->lanes == lanes ? a : NULL;
}

static bool node_local(const struct json *j, int o, mat *m)
{
    int matrix = json_key(j,o,"matrix");
    if (matrix >= 0)
        return json_vector(j,matrix,m->a,16) && !m->a[3] && !m->a[7] &&
               !m->a[11] && m->a[15] == 1;
    float t[3] = {0}, q[4] = {0,0,0,1}, s[3] = {1,1,1};
    if (!json_vector(j,json_key(j,o,"translation"),t,3) ||
        !json_vector(j,json_key(j,o,"rotation"),q,4) ||
        !json_vector(j,json_key(j,o,"scale"),s,3)) return false;
    float qlen = hypotf(hypotf(q[0],q[1]),hypotf(q[2],q[3]));
    if (qlen <= FLT_MIN || !isfinite(qlen)) return false;
    for (int k = 0; k < 4; ++k) q[k] /= qlen;
    *m = trs(t,q,s);
    return true;
}

static bool glb_node(struct glb *g, int index, int o)
{
    const struct json *j = &g->json;
    struct glb_node *n = &g->node[index];
    json_name(j,json_key(j,o,"name"),n->name,sizeof n->name);
    n->mesh = json_index(j,json_key(j,o,"mesh"),g->meshes);
    n->skin = json_index(j,json_key(j,o,"skin"),g->skins);
    if (n->mesh < -1 || n->skin < -1 || !node_local(j,o,&n->local)) return false;
    int children = json_key(j,o,"children"), count = json_count(j,children);
    if (count < 0 || count > g->nodes) return false;
    for (int i = 0; i < count; ++i) {
        int k = json_index(j,json_item(j,children,i),g->nodes);
        if (k < 0 || g->node[k].parent >= 0) return false;
        g->node[k].parent = index;
    }
    return true;
}

static bool node_world(struct glb *g, int i)
{
    struct glb_node *n = &g->node[i];
    if (n->state) return n->state == 2;
    n->state = 1;
    n->world = n->local;
    if (n->parent >= 0) {
        if (!node_world(g,n->parent)) return false;
        n->world = mul_mat(g->node[n->parent].world,n->local);
    }
    n->state = 2;
    return true;
}

static bool glb_scene(struct glb *g)
{
    const struct json *j = &g->json;
    int scenes = json_key(j,0,"scenes");
    int count = json_count(j,scenes);
    int s = json_index(j,json_key(j,0,"scene"),count);
    if (s < -1 || count < 0) return false;
    if (!count) {
        for (int i = 0; i < g->nodes; ++i) g->node[i].active = true;
        return true;
    }
    int roots = json_key(j,json_item(j,scenes,s < 0 ? 0 : s),"nodes");
    count = json_count(j,roots);
    if (count < 0 || count > g->nodes) return false;
    bool active_roots[MAX_NODES] = {0};
    for (int i = 0; i < count; ++i) {
        int n = json_index(j,json_item(j,roots,i),g->nodes);
        if (n < 0 || g->node[n].parent >= 0) return false;
        active_roots[n] = true;
    }
    for (int i = 0; i < g->nodes; ++i) {
        int root = i;
        while (g->node[root].parent >= 0) root = g->node[root].parent;
        g->node[i].active = active_roots[root];
    }
    return true;
}

static bool glb_nodes(struct glb *g)
{
    const struct json *j = &g->json;
    g->meshes_token = json_key(j,0,"meshes");
    g->skins_token = json_key(j,0,"skins");
    g->meshes = json_count(j,g->meshes_token);
    g->skins = json_count(j,g->skins_token);
    if (g->meshes <= 0 || g->skins < 0 || !count_limit(j,"nodes",MAX_NODES,&g->nodes))
        return false;
    for (int i = 0; i < g->nodes; ++i) g->node[i].parent = -1;
    int k = json_key(j,0,"nodes")+1;
    for (int i = 0; i < g->nodes; ++i, k = j->token[k].next)
        if (!glb_node(g,i,k)) return false;
    for (int i = 0; i < g->nodes; ++i)
        if (!node_world(g,i)) return false;
    return glb_scene(g);
}

static bool glb_joint(struct glb *g, struct rs_joint_cpu *joint, int node,
                      const int *lookup, const struct accessor *ibm, int index)
{
    const struct glb_node *n = &g->node[node];
    memcpy(joint->name,n->name,sizeof joint->name);
    mat local = n->local, bind = identity;
    int parent = n->parent;
    while (parent >= 0 && lookup[parent] < 0) {
        local = mul_mat(g->node[parent].local,local);
        parent = g->node[parent].parent;
    }
    joint->parent = parent < 0 ? -1 : lookup[parent];
    if (ibm && !accessor_floats(ibm,(uint32_t)index,bind.a)) return false;
    g->bind_pose[index] = mul_mat(n->world,bind);
    memcpy(joint->inv_bind,bind.a,sizeof joint->inv_bind);
    return joint_transform(joint,local);
}

static bool skin_nodes(const struct glb *g, int list, int n, int *nodes, int *lookup)
{
    for (int i = 0; i < MAX_NODES; ++i) lookup[i] = -1;
    for (int i = 0; i < n; ++i) {
        int k = json_index(&g->json,json_item(&g->json,list,i),g->nodes);
        if (k < 0 || lookup[k] >= 0) return false;
        lookup[k] = i;
        nodes[i] = k;
    }
    return true;
}

static int skin_ancestors(const struct glb *g, int count, int *nodes, int *lookup)
{
    /* Keep non-identity ancestors as separate transforms. Multiplying a
     * nonuniform scale and its rotated child here could introduce shear. */
    for (int i = 0; i < count; ++i) {
        int p = g->node[nodes[i]].parent;
        while (p >= 0 && lookup[p] < 0) {
            if (memcmp(g->node[p].local.a,identity.a,sizeof identity.a)) {
                if (count == RS_MAX_JOINTS) return -1;
                lookup[p] = count;
                nodes[count++] = p;
                break;
            }
            p = g->node[p].parent;
        }
    }
    return count;
}

static bool glb_skin(struct glb *g, struct rs_model_cpu *m, int index)
{
    if (g->skin_used >= 0) return index == g->skin_used;
    const struct json *j = &g->json;
    int o = json_item(j,g->skins_token,index);
    int list = json_key(j,o,"joints"), n = json_count(j,list);
    if (n <= 0 || n > RS_MAX_JOINTS) return false;
    int inverse = json_index(j,json_key(j,o,"inverseBindMatrices"),g->accessors);
    const struct accessor *ibm = find_accessor(g,inverse,16);
    if (inverse != -1 && (!ibm || ibm->type != 5126 || ibm->count < (unsigned)n))
        return false;
    int nodes[RS_MAX_JOINTS], lookup[MAX_NODES];
    if (!skin_nodes(g,list,n,nodes,lookup)) return false;
    int count = skin_ancestors(g,n,nodes,lookup);
    if (count < 0) return false;
    for (int i = 0; i < count; ++i)
        if (!glb_joint(g,&m->joints[i],nodes[i],lookup,i < n ? ibm : NULL,i))
            return false;
    g->skin_used = index;
    g->skin_joints = n;
    m->joint_count = count;
    m->has_skin = true;
    return true;
}

static bool str_has(const char *s, const char *key)
{
    for (; *s; ++s) {
        size_t i = 0;
        while (key[i] && tolower((unsigned char)s[i]) == tolower((unsigned char)key[i]))
            ++i;
        if (!key[i]) return true;
    }
    return false;
}

static bool glb_image(struct glb *g, int image, struct rs_tex_cpu *tex)
{
    const struct json *j = &g->json;
    int i = json_item(j,json_key(j,0,"images"),image);
    int view = json_index(j,json_key(j,i,"bufferView"),g->views);
    if (view < 0 || !json_is(j,json_key(j,i,"mimeType"),"image/png")) return false;
    struct buffer_view b = g->view[view];
    return rs_png_decode_rgba(g->bin+b.offset,b.size,&tex->rgba,&tex->width,&tex->height);
}

static bool glb_textures(struct glb *g, struct rs_model_cpu *m)
{
    const struct json *j = &g->json;
    int images, image_to_texture[RS_MAX_TEXTURES];
    if (!count_limit(j,"images",RS_MAX_TEXTURES,&images) ||
        !count_limit(j,"textures",RS_MAX_TEXTURES,&g->textures)) return false;
    for (int i = 0; i < images; ++i) image_to_texture[i] = -1;
    int tex = json_key(j,0,"textures")+1;
    for (int k = 0; k < g->textures; ++k, tex = j->token[tex].next) {
        int image = json_index(j,json_key(j,tex,"source"),images);
        if (image < 0) return false;
        if (image_to_texture[image] < 0) {
            if (!glb_image(g,image,&m->textures[m->tex_count])) return false;
            image_to_texture[image] = m->tex_count++;
        }
        g->texture_image[k] = image_to_texture[image];
    }
    return true;
}

static int material_texture(const struct glb *g, int o, const char *key)
{
    const struct json *j = &g->json;
    int token = json_key(j,o,key);
    if (token < 0) return -1;
    int i = json_index(j,json_key(j,token,"index"),g->textures);
    return i < 0 ? -2 : g->texture_image[i];
}

static void blank_material(struct rs_prim_cpu *p)
{
    for (int c = 0; c < 4; ++c) p->base_color[c] = 1;
    p->metallic = 1;
    p->roughness = 1;
    p->base_tex = p->mr_tex = p->norm_tex = -1;
}

static bool glb_material(const struct glb *g, int index, struct rs_prim_cpu *p,
                         char *name, size_t cap)
{
    const struct json *j = &g->json;
    blank_material(p);
    int o = json_item(j,json_key(j,0,"materials"),index);
    int pbr = json_key(j,o,"pbrMetallicRoughness");
    json_name(j,json_key(j,o,"name"),name,cap);
    p->base_tex = material_texture(g,pbr,"baseColorTexture");
    p->mr_tex = material_texture(g,pbr,"metallicRoughnessTexture");
    p->norm_tex = material_texture(g,o,"normalTexture");
    return p->base_tex >= -1 && p->mr_tex >= -1 && p->norm_tex >= -1 &&
           json_vector(j,json_key(j,pbr,"baseColorFactor"),p->base_color,4) &&
           json_optional_float(j,pbr,"metallicFactor",&p->metallic) &&
           json_optional_float(j,pbr,"roughnessFactor",&p->roughness);
}

static void bounds_reset(struct rs_model_cpu *m)
{
    for (int k = 0; k < 3; ++k) {
        m->bounds_min[k] = FLT_MAX;
        m->bounds_max[k] = -FLT_MAX;
    }
}

static bool bounds_add(float *lo, float *hi, vec v)
{
    float xyz[3];
    vec_store(xyz,v);
    for (int i = 0; i < 3; ++i) {
        if (!isfinite(xyz[i])) return false;
        lo[i] = fminf(lo[i],xyz[i]);
        hi[i] = fmaxf(hi[i],xyz[i]);
    }
    return true;
}

static int named_material(const char *name)
{
    static const struct { const char *name; int material; } named[] = {
        {"prop_blur",RS_MAT_PROP_BLUR}, {"prop blur",RS_MAT_PROP_BLUR},
        {"propblur",RS_MAT_PROP_BLUR}, {"prop-blur",RS_MAT_PROP_BLUR},
        {"ring_gate",RS_MAT_RING_GATE}, {"ring-gate",RS_MAT_RING_GATE},
        {"ring gate",RS_MAT_RING_GATE}, {"ringgate",RS_MAT_RING_GATE},
        {"glass",RS_MAT_GLASS}, {"glazing",RS_MAT_GLASS},
        {"foliage",RS_MAT_FOLIAGE}, {"leaves",RS_MAT_FOLIAGE}, {"needles",RS_MAT_FOLIAGE},
        {"stone",RS_MAT_STONE}, {"masonry",RS_MAT_STONE}, {"brick",RS_MAT_STONE},
        {"bark",RS_MAT_WOOD}, {"timber",RS_MAT_WOOD}, {"brass",RS_MAT_METAL_BRASS},
        {"emissive",RS_MAT_EMISSIVE}, {"emission",RS_MAT_EMISSIVE},
        {"solar",RS_MAT_SOLAR_VISOR}, {"skin",RS_MAT_SKIN}, {"portrait",RS_MAT_SKIN},
        {"bare",RS_MAT_SKIN}, {"leather",RS_MAT_LEATHER}, {"grain",RS_MAT_LEATHER},
        {"textile",RS_MAT_TEXTILE}, {"weave",RS_MAT_TEXTILE}, {"wood",RS_MAT_WOOD}
    };
    for (unsigned i = 0; i < sizeof named/sizeof named[0]; ++i)
        if (str_has(name,named[i].name)) return named[i].material;
    return RS_MAT_PAINT;
}

static int surface_class(const struct rs_prim_cpu *p, const char *name, const char *mesh)
{
    int material = named_material(name);
    if (material != RS_MAT_PAINT) return material;
    float r = p->base_color[0], g = p->base_color[1], b = p->base_color[2];
    bool gold = r > 0.35f && g > r*0.33f && g < r*0.9f && b < g*0.55f;
    if (p->metallic >= 0.65f && gold) return RS_MAT_SOLAR_VISOR;
    if (str_has(mesh,"propeller") && !gold && p->metallic < 0.5f) return RS_MAT_WOOD;
    if (p->metallic >= 0.5f || gold) return RS_MAT_METAL_BRASS;
    return RS_MAT_PAINT;
}

static bool wing_color(float r, float g, float b)
{
    return r > 2*g || b > 1.2f*r || (r > 0.4f && g > 0.35f && b > 0.25f);
}

static int aircraft_class(const struct rs_prim_cpu *p, const char *name,
                          const char *mesh, vec span, float flat)
{
    int material = surface_class(p,name,mesh);
    if (material != RS_MAT_PAINT) return material;
    if (str_has(name,"wing") || str_has(name,"canvas")) return RS_MAT_CANVAS_WING;
    if (str_has(name,"fuselage")) return RS_MAT_PAINT;
    float r = p->base_color[0], g = p->base_color[1], b = p->base_color[2];
    if (fmaxf(r,fmaxf(g,b)) < 0.075f || str_has(name,"wire") || str_has(name,"strut"))
        return RS_MAT_WIRE_DARK;
    if (span.x > 1.1f && ((flat > 0.58f && wing_color(r,g,b)) || span.x > 4*span.y))
        return RS_MAT_CANVAS_WING;
    return RS_MAT_PAINT;
}

static void prim_free(struct rs_prim_cpu *p)
{
    free(p->pos);
    free(p->norm);
    free(p->uv);
    free(p->color);
    free(p->joints);
    free(p->weights);
    free(p->indices);
}

void rs_glb_free_cpu(struct rs_model_cpu *m)
{
    if (!m) return;
    for (int i = 0; i < RS_MAX_PRIMS; ++i) prim_free(&m->prims[i]);
    for (int i = 0; i < RS_MAX_TEXTURES; ++i) free(m->textures[i].rgba);
    *m = (struct rs_model_cpu){0};
}

static bool prim_allocate(struct rs_prim_cpu *p, uint32_t n, bool skin, bool color)
{
    p->vert_count = n;
    p->pos = calloc(n,3*sizeof(float));
    p->norm = calloc(n,3*sizeof(float));
    p->uv = calloc(n,2*sizeof(float));
    p->color = color ? calloc(n,4*sizeof(float)) : NULL;
    if (skin) {
        p->joints = calloc(n,4*sizeof(uint16_t));
        p->weights = calloc(n,4*sizeof(float));
    }
    return p->pos && p->norm && p->uv && (!color || p->color) &&
           (!skin || (p->joints && p->weights));
}

struct vertex_access {
    const struct accessor *pos, *norm, *uv, *color, *joints, *weights, *index;
};

static bool float_attribute(const struct accessor *a, uint32_t count, bool integer)
{
    return a && a->count == count &&
           (a->type == 5126 || (integer && a->normalized &&
                               (a->type == 5121 || a->type == 5123)));
}

static bool glb_attribute_fields(const struct glb *g, int o, struct vertex_access *v)
{
    const struct json *j = &g->json;
    int attr = json_key(j,o,"attributes");
    static const char *const keys[] = {"POSITION","NORMAL","TEXCOORD_0","JOINTS_0","WEIGHTS_0"};
    static const int lanes[] = {3,3,2,4,4};
    const struct accessor **slot[] = {&v->pos,&v->norm,&v->uv,&v->joints,&v->weights};
    for (unsigned i = 0; i < sizeof lanes / sizeof lanes[0]; ++i) {
        int token = json_key(j,attr,keys[i]);
        int index = json_index(j,token,g->accessors);
        *slot[i] = find_accessor(g,index,lanes[i]);
        if (token >= 0 && !*slot[i]) return false;
    }
    int color = json_key(j,attr,"COLOR_0");
    int color_index = json_index(j,color,g->accessors);
    v->color = find_accessor(g,color_index,3);
    if (!v->color) v->color = find_accessor(g,color_index,4);
    if (color >= 0 && (!v->color || v->color->matrix)) return false;
    int index = json_index(j,json_key(j,o,"indices"),g->accessors);
    v->index = find_accessor(g,index,1);
    return index == -1 || v->index;
}

static bool glb_attributes(const struct glb *g, int o, bool skinned,
                           struct vertex_access *v)
{
    if (!glb_attribute_fields(g,o,v)) return false;
    if (!v->pos || v->pos->type != 5126) return false;
    if (v->norm && !float_attribute(v->norm,v->pos->count,false)) return false;
    if (v->uv && !float_attribute(v->uv,v->pos->count,true)) return false;
    if (v->color && !float_attribute(v->color,v->pos->count,true)) return false;
    if (!skinned) return true;
    return v->joints && (v->joints->type == 5121 || v->joints->type == 5123) &&
           v->joints->count == v->pos->count && float_attribute(v->weights,v->pos->count,true);
}

static void reverse_winding(struct rs_prim_cpu *p)
{
    for (uint32_t i = 0; i < p->index_count; i += 3) {
        uint32_t tmp = p->indices[i+1];
        p->indices[i+1] = p->indices[i+2];
        p->indices[i+2] = tmp;
    }
}

static bool prim_indices(struct rs_prim_cpu *p, const struct accessor *a, bool mirror)
{
    if (!a && !mirror) return p->vert_count % 3 == 0;
    if (a && a->type != 5121 && a->type != 5123 && a->type != 5125) return false;
    p->index_count = a ? a->count : p->vert_count;
    if (p->index_count % 3 || p->index_count > INT_MAX) return false;
    p->indices = calloc(p->index_count,sizeof *p->indices);
    if (!p->indices) return false;
    for (uint32_t i = 0; i < p->index_count; ++i) {
        uint32_t k = a ? read_le(a->data+(size_t)i*a->stride,a->bytes) : i;
        if (k >= p->vert_count) return false;
        p->indices[i] = k;
    }
    if (mirror) reverse_winding(p);
    return true;
}

static bool vertex_weights(struct rs_prim_cpu *p, const struct vertex_access *v,
                           uint32_t i, int joints)
{
    const uint8_t *data = v->joints->data+(size_t)i*v->joints->stride;
    uint16_t *out = p->joints+(size_t)i*4;
    float *weights = p->weights+(size_t)i*4, sum = 0;
    if (!accessor_floats(v->weights,i,weights)) return false;
    for (unsigned k = 0; k < 4; ++k) {
        unsigned joint = read_le(data+k*v->joints->bytes,v->joints->bytes);
        if (joint >= (unsigned)joints || weights[k] < 0 || weights[k] > 1) return false;
        out[k] = (uint16_t)joint;
        sum += weights[k];
    }
    if (sum > FLT_MIN)
        for (int k = 0; k < 4; ++k) weights[k] /= sum;
    return true;
}

static bool vertex_color(float *out, const struct accessor *color, uint32_t index)
{
    out[3] = 1;
    if (!accessor_floats(color,index,out)) return false;
    for (int i = 0; i < color->lanes; ++i) out[i] = clamp(out[i],0,1);
    return true;
}

static bool prim_vertices(struct rs_prim_cpu *p, const struct vertex_access *v,
                          mat transform, int joints)
{
    mat normal = normal_matrix(transform);
    for (uint32_t i = 0; i < p->vert_count; ++i) {
        float *pos = p->pos+(size_t)i*3, *norm = p->norm+(size_t)i*3;
        if (!accessor_floats(v->pos,i,pos) ||
            (v->norm && !accessor_floats(v->norm,i,norm)) ||
            (v->uv && !accessor_floats(v->uv,i,p->uv+(size_t)i*2)) ||
            (v->color && !vertex_color(p->color+(size_t)i*4,v->color,i))) return false;
        if (joints) {
            if (!vertex_weights(p,v,i,joints)) return false;
        } else {
            vec_store(pos,point(transform,vec_at(pos)));
            vec_store(norm,unit(direction(normal,vec_at(norm))));
        }
    }
    return true;
}

static void copy_vertex(struct rs_prim_cpu *dest, const struct rs_prim_cpu *src,
                        size_t i, size_t k)
{
    memcpy(dest->pos+i*3,src->pos+k*3,3*sizeof(float));
    memcpy(dest->uv+i*2,src->uv+k*2,2*sizeof(float));
    if (src->color) memcpy(dest->color+i*4,src->color+k*4,4*sizeof(float));
    if (src->joints) {
        memcpy(dest->joints+i*4,src->joints+k*4,4*sizeof(uint16_t));
        memcpy(dest->weights+i*4,src->weights+k*4,4*sizeof(float));
    }
}

static bool prim_flat_normals(struct rs_prim_cpu *p)
{
    if (p->indices) {
        struct rs_prim_cpu split = *p;
        split.indices = NULL;
        split.joints = NULL;
        split.weights = NULL;
        if (!prim_allocate(&split,p->index_count,p->joints != NULL,p->color != NULL)) {
            prim_free(&split);
            return false;
        }
        for (uint32_t i = 0; i < p->index_count; ++i) {
            copy_vertex(&split,p,i,p->indices[i]);
            p->indices[i] = i;
        }
        split.indices = p->indices;
        p->indices = NULL;
        prim_free(p);
        *p = split;
    }
    for (uint32_t i = 0; i < p->vert_count; i += 3) {
        size_t k = (size_t)i*3;
        vec a = vec_at(p->pos+k), b = vec_at(p->pos+k+3), c = vec_at(p->pos+k+6);
        vec f = unit(cross(sub(b,a),sub(c,a)));
        for (unsigned j = 0; j < 3; ++j) vec_store(p->norm+k+3*j,f);
    }
    return true;
}

static vec blend_vertex(const mat *palette, const uint16_t *joints, const float *weights,
                        vec v, bool position)
{
    vec out = {0,0,0};
    float sum = 0;
    for (int k = 0; k < 4; ++k) {
        if (weights[k] <= 0) continue;
        vec q = position ? point(palette[joints[k]],v) : direction(palette[joints[k]],v);
        out = add(out,scale(q,weights[k]));
        sum += weights[k];
    }
    return sum > 0 ? out : v;
}

static bool prim_bounds(struct rs_model_cpu *m, const struct rs_prim_cpu *p, const mat *bind,
                        vec *span, float *flat)
{
    float lo[3] = {FLT_MAX,FLT_MAX,FLT_MAX}, hi[3] = {-FLT_MAX,-FLT_MAX,-FLT_MAX};
    unsigned horizontal = 0;
    for (uint32_t i = 0; i < p->vert_count; ++i) {
        vec v = vec_at(p->pos+(size_t)i*3);
        if (p->weights)
            v = blend_vertex(bind,p->joints+(size_t)i*4,p->weights+(size_t)i*4,v,true);
        if (!bounds_add(lo,hi,v)) return false;
        if (fabsf(p->norm[(size_t)i*3+1]) > 0.75f) ++horizontal;
    }
    bounds_add(m->bounds_min,m->bounds_max,vec_at(lo));
    bounds_add(m->bounds_min,m->bounds_max,vec_at(hi));
    *span = sub(vec_at(hi),vec_at(lo));
    *flat = (float)horizontal/(float)p->vert_count;
    return true;
}

static bool glb_primitive_data(const struct glb *g, struct rs_prim_cpu *p,
                               const struct glb_node *node, int o, int joints)
{
    const struct json *j = &g->json;
    struct vertex_access v = {0};
    uint32_t mode = 4;
    if (!json_optional_uint(j,o,"mode",&mode) || mode != 4 ||
        !glb_attributes(g,o,joints != 0,&v) || v.pos->count > INT_MAX)
        return false;
    bool mirror = !joints && determinant(node->world) < 0;
    if (!prim_allocate(p,v.pos->count,joints != 0,v.color != NULL) ||
        !prim_indices(p,v.index,mirror) || !prim_vertices(p,&v,node->world,joints))
        return false;
    return v.norm || prim_flat_normals(p);
}

static int primitive_class(const struct glb *g, const struct rs_prim_cpu *p,
                           const char *name, const struct glb_node *node, vec span, float flat)
{
    if (g->vault_materials) {
        int kind = named_material(name);
        return kind == RS_MAT_PAINT ? named_material(node->name) : kind;
    }
    return node->skin >= 0 ? surface_class(p,name,node->name) :
                            aircraft_class(p,name,node->name,span,flat);
}

static bool glb_primitive(const struct glb *g, struct rs_model_cpu *m,
                          const struct glb_node *node, int o)
{
    const struct json *j = &g->json;
    int material = json_index(j,json_key(j,o,"material"),g->materials);
    char name[96];
    struct rs_prim_cpu *p = &m->prims[m->prim_count];
    bool skinned = node->skin >= 0;
    if (material < -1 || !glb_material(g,material,p,name,sizeof name) ||
        !glb_primitive_data(g,p,node,o,skinned ? g->skin_joints : 0)) return false;
    vec span;
    float flat;
    if (!prim_bounds(m,p,g->bind_pose,&span,&flat)) return false;
    p->mat_class = primitive_class(g,p,name,node,span,flat);
    uint32_t tris = (p->indices ? p->index_count : p->vert_count)/3;
    if (tris > UINT32_MAX-m->total_triangles) return false;
    m->total_triangles += tris;
    ++m->prim_count;
    return true;
}

static bool glb_mesh(struct glb *g, struct rs_model_cpu *m, const struct glb_node *node)
{
    const struct json *j = &g->json;
    if (node->skin >= 0 && !glb_skin(g,m,node->skin)) return false;
    int mesh = json_item(j,g->meshes_token,node->mesh);
    int prims = json_key(j,mesh,"primitives");
    int count = json_count(j,prims), o = prims+1;
    if (count <= 0 || count > RS_MAX_PRIMS-m->prim_count) return false;
    for (int i = 0; i < count; ++i, o = j->token[o].next)
        if (!glb_primitive(g,m,node,o)) return false;
    return true;
}

static bool glb_parse(struct glb *g, struct rs_model_cpu *m, const uint8_t *data, size_t len)
{
    if (!glb_chunks(g,data,len) || json_value(&g->json,0) != 0) return false;
    struct json *j = &g->json;
    json_space(j);
    int asset = json_key(j,0,"asset");
    if (j->p != j->end || !json_is(j,json_key(j,asset,"version"),"2.0") ||
        json_count(j,json_key(j,0,"extensionsRequired")) != 0 ||
        !glb_tables(g,m) || !glb_nodes(g) ||
        !count_limit(j,"materials",MAX_MATERIALS,&g->materials) ||
        !glb_textures(g,m)) return false;
    g->skin_used = -1;
    bounds_reset(m);
    for (int i = 0; i < g->nodes; ++i) {
        const struct glb_node *node = &g->node[i];
        if (node->active && node->mesh >= 0 && !glb_mesh(g,m,node)) return false;
    }
    return m->prim_count > 0;
}

static uint8_t *asset_file(const char *path, size_t *len)
{
    FILE *file = fopen(path,"rb");
    if (!file) return NULL;
    uint8_t *data = NULL;
    if (!fseek(file,0,SEEK_END)) {
        long size = ftell(file);
        if (size > 0 && (uintmax_t)size <= UINT32_MAX && !fseek(file,0,SEEK_SET)) {
            *len = (size_t)size;
            data = malloc(*len);
            if (data && fread(data,1,*len,file) != *len) {
                free(data);
                data = NULL;
            }
        }
    }
    fclose(file);
    return data;
}

static uint8_t *verified_asset(const char *path, const char *digest, size_t *len)
{
    uint8_t *data = asset_file(path,len);
    if (data && digest) {
        static const char hex[] = "0123456789abcdef";
        unsigned char hash[SHA3_256_OUTPUT_SIZE];
        char actual[2 * SHA3_256_OUTPUT_SIZE + 1] = {0};
        sha3_256(data, *len, hash);
        for (size_t i = 0; i < sizeof hash; ++i) {
            actual[2*i] = hex[hash[i] >> 4];
            actual[2*i+1] = hex[hash[i] & 15];
        }
        if (strcmp(digest, actual)) {
            fprintf(stderr, "Redshift: rejecting CAS asset with mismatched SHA3-256: %s\n", path);
            free(data);
            return NULL;
        }
    }
    return data;
}

static bool load_glb(const char *path, const char *digest, bool vault, struct rs_model_cpu *out)
{
    if (!out) return false;
    *out = (struct rs_model_cpu){0};
    if (!path) return false;
    size_t len = 0;
    uint8_t *data = verified_asset(path,digest,&len);
    struct glb *g = data ? calloc(1,sizeof *g) : NULL;
    if (g) g->vault_materials = vault;
    bool ok = g && glb_parse(g,out,data,len);
    if (g) free(g->json.token);
    free(g);
    free(data);
    if (!ok) rs_glb_free_cpu(out);
    else out->loaded = true;
    return ok;
}

bool rs_glb_load_cpu(const char *path, struct rs_model_cpu *out)
{
    return load_glb(path, NULL, false, out);
}

bool rs_cas_load_glb(const char *root, const char *sha3_hex, struct rs_model_cpu *out)
{
    if (!root || !*root || !sha3_hex || strlen(sha3_hex) != 64 ||
        strspn(sha3_hex, "0123456789abcdef") != 64) return false;
    char path[4096];
    int n = snprintf(path, sizeof path, "%s/cas/sha3/%.2s/%s", root, sha3_hex, sha3_hex);
    return n > 0 && (size_t)n < sizeof path && load_glb(path, sha3_hex, false, out);
}

enum { VAULT_PATH_CAP = 4096, VAULT_DIGEST_LEN = 2 * SHA3_256_OUTPUT_SIZE };

static bool path_fits(int n, size_t cap)
{
    return n > 0 && (size_t)n < cap;
}

static bool vault_directory(const char *root, const char *leaf)
{
    char path[VAULT_PATH_CAP];
    if (!path_fits(snprintf(path, sizeof path, "%s/%s", root, leaf), sizeof path))
        return false;
#ifdef _WIN32
    struct _stat info;
    return _stat(path, &info) == 0 && (info.st_mode & _S_IFMT) == _S_IFDIR &&
           _access(path, 4) == 0;
#else
    struct stat info;
    return stat(path, &info) == 0 && S_ISDIR(info.st_mode) &&
           access(path, R_OK | X_OK) == 0;
#endif
}

static bool vault_root(const char *path, char *out, size_t cap)
{
    if (!path || !*path) return false;
    size_t len = strlen(path);
    if (len >= cap ||
        !vault_directory(path, "manifests") || !vault_directory(path, "blobs")) return false;
    memcpy(out, path, len + 1);
    return true;
}

static bool vault_exe_assets(char *out, size_t cap)
{
    char exe[VAULT_PATH_CAP];
#ifdef _WIN32
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    if (n == 0 || n >= sizeof exe) return false;
#else
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n <= 0) return false;
    exe[n] = '\0';
#endif
    char *sep = strrchr(exe, '/');
    char *sep2 = strrchr(exe, '\\');
    if (sep2 && (!sep || sep2 > sep)) sep = sep2;
    if (!sep) return false;
    *sep = '\0';
    char dir[VAULT_PATH_CAP];
    return path_fits(snprintf(dir, sizeof dir, "%s/assets", exe), sizeof dir) &&
           vault_root(dir, out, cap);
}

bool rs_vault_find_root(char *out, size_t cap)
{
    if (!out || !cap) return false;
    *out = '\0';
    if (vault_root(getenv("ZCL_ASSET_VAULT_DIR"), out, cap)) return true;
    if (vault_root("assets", out, cap)) return true;
    if (vault_exe_assets(out, cap)) return true;
#ifdef _WIN32
    const char *home = getenv("USERPROFILE");
    const char *suffix = "\\.z23\\assets";
#else
    const char *home = getenv("HOME");
    const char *suffix = "/.z23/assets";
#endif
    char path[VAULT_PATH_CAP];
    return home && *home &&
           path_fits(snprintf(path, sizeof path, "%s%s", home, suffix), sizeof path) &&
           vault_root(path, out, cap);
}

static bool vault_digest(const struct json *j, int token, char *digest)
{
    if (token < 0 || j->token[token].kind != '"') return false;
    const struct json_token *t = &j->token[token];
    const char *p = t->start + 1, *end = t->end - 1;
    for (size_t i = 0; i < VAULT_DIGEST_LEN; ++i) {
        if (p == end) return false;
        unsigned c = json_character(&p);
        int nibble = c <= UCHAR_MAX ? json_hex((unsigned char)c) : -1;
        if (nibble < 0) return false;
        digest[i] = "0123456789abcdef"[nibble];
    }
    digest[VAULT_DIGEST_LEN] = '\0';
    return p == end;
}

static bool vault_manifest_entry(struct json *j, const char *asset_path, char *digest)
{
    if (json_value(j, 0) != 0) return false;
    json_space(j);
    if (j->p != j->end) return false;
    int files = json_key(j, 0, "files");
    if (json_count(j, files) <= 0) return false;
    for (int item = files + 1; item < j->token[files].next; item = j->token[item].next) {
        if (json_is(j, json_key(j, item, "path"), asset_path))
            return vault_digest(j, json_key(j, item, "sha3"), digest);
    }
    return false;
}

static bool vault_lookup(const char *collection, const char *asset_path,
                         char path[VAULT_PATH_CAP], char *digest)
{
    if (!collection || !*collection || strpbrk(collection, "/\\:") ||
        !asset_path || !*asset_path) return false;
    char root[VAULT_PATH_CAP];
    if (!rs_vault_find_root(root, sizeof root) ||
        !path_fits(snprintf(path, VAULT_PATH_CAP, "%s/manifests/%s.json", root, collection),
                   VAULT_PATH_CAP)) return false;
    size_t len = 0;
    uint8_t *data = asset_file(path, &len);
    if (!data) return false;
    struct json j = {.p = (const char *)data, .end = (const char *)data + len};
    bool found = vault_manifest_entry(&j, asset_path, digest);
    free(j.token);
    free(data);
    return found &&
           path_fits(snprintf(path, VAULT_PATH_CAP, "%s/blobs/%.2s/%s", root, digest, digest),
                     VAULT_PATH_CAP);
}

static bool valid_sha3_hex(const char *hex)
{
    return hex && strlen(hex) == VAULT_DIGEST_LEN &&
           strspn(hex, "0123456789abcdef") == VAULT_DIGEST_LEN;
}

/* Prototype for openworld_redshift.h integration. */
bool rs_vault_load_glb_sha3(const char *collection, const char *asset_path,
                            const char *expected_sha3, struct rs_model_cpu *out);

bool rs_vault_load_glb_sha3(const char *collection, const char *asset_path,
                            const char *expected_sha3, struct rs_model_cpu *out)
{
    if (!out) return false;
    *out = (struct rs_model_cpu){0};
    bool pin = expected_sha3 && expected_sha3[0];
    if (pin && !valid_sha3_hex(expected_sha3)) return false;
    char path[VAULT_PATH_CAP], digest[VAULT_DIGEST_LEN + 1];
    if (!vault_lookup(collection, asset_path, path, digest)) return false;
    if (pin && strcmp(digest, expected_sha3) != 0) {
        fprintf(stderr, "Redshift: rejecting vault asset %s/%s with unexpected SHA3-256\n",
                collection, asset_path);
        return false;
    }
    return load_glb(path, digest, true, out);
}

bool rs_vault_load_glb(const char *collection, const char *asset_path, struct rs_model_cpu *out)
{
    return rs_vault_load_glb_sha3(collection, asset_path, NULL, out);
}

struct wav_pcm {
    const uint8_t *samples;
    unsigned channels, sample_bytes, stride;
    uint32_t rate, sample_size;
};

static unsigned wav_format_tag(const uint8_t *fmt, uint32_t size, unsigned bits)
{
    unsigned tag = read_le(fmt, 2);
    if (tag != 0xfffe) return tag;
    static const uint8_t guid_tail[] = {0,0,0,0,0x10,0,0x80,0,0,0xaa,0,0x38,0x9b,0x71};
    if (size < 40 || read_le(fmt + 16, 2) < 22 || read_le(fmt + 16, 2) > size - 18 ||
        read_le(fmt + 18, 2) != bits || memcmp(fmt + 26, guid_tail, sizeof guid_tail)) return 0;
    return read_le(fmt + 24, 2);
}

static bool wav_format(struct wav_pcm *wav, const uint8_t *fmt, uint32_t size)
{
    if (size < 16) return false;
    unsigned bits = read_le(fmt + 14, 2);
    unsigned format = wav_format_tag(fmt, size, bits);
    if (!((format == 1 && bits == 16) || (format == 3 && bits == 32))) return false;
    wav->channels = read_le(fmt + 2, 2);
    wav->rate = read_le(fmt + 4, 4);
    wav->stride = read_le(fmt + 12, 2);
    wav->sample_bytes = bits / 8;
    return wav->channels >= 1 && wav->channels <= 2 &&
           wav->stride == wav->channels * wav->sample_bytes &&
           wav->rate > 0 && wav->rate <= INT_MAX &&
           (uint64_t)wav->rate * wav->stride == read_le(fmt + 8, 4);
}

static bool wav_chunk(struct wav_pcm *wav, const uint8_t *p, uint32_t size)
{
    if (!memcmp(p, "fmt ", 4)) return !wav->stride && wav_format(wav, p + 8, size);
    if (!memcmp(p, "data", 4)) {
        if (wav->samples) return false;
        wav->samples = p + 8;
        wav->sample_size = size;
    }
    return true;
}

static bool wav_chunks(const uint8_t *data, size_t len, struct wav_pcm *wav)
{
    if (len < 12 || memcmp(data, "RIFF", 4) || memcmp(data + 8, "WAVE", 4)) return false;
    uint32_t size = read_le(data + 4, 4);
    if (size < 4 || size > len - 8) return false;
    const uint8_t *p = data + 12, *end = data + 8 + size;
    while ((size_t)(end - p) >= 8) {
        uint32_t chunk_size = read_le(p + 4, 4);
        if ((uint64_t)chunk_size + (chunk_size & 1u) > (size_t)(end - p - 8))
            return false;
        if (!wav_chunk(wav, p, chunk_size)) return false;
        p += 8 + (size_t)chunk_size + (chunk_size & 1u);
    }
    return p == end && wav->stride && wav->samples && wav->sample_size % wav->stride == 0;
}

static float wav_sample(const uint8_t *p, unsigned bytes)
{
    uint32_t bits = read_le(p, bytes);
    if (bytes == 2) return ((int32_t)bits - (bits >= 32768 ? 65536 : 0)) / 32768.0f;
    float sample;
    memcpy(&sample, &bits, sizeof sample);
    return isnan(sample) ? 0 : fmaxf(-1, fminf(1, sample));
}

static float *wav_stereo(const struct wav_pcm *wav, size_t frames)
{
    if (!frames || frames > INT_MAX || frames > SIZE_MAX / (2 * sizeof(float))) return NULL;
    float *out = malloc(frames * 2 * sizeof *out);
    if (!out) return NULL;
    size_t right = (wav->channels - 1) * wav->sample_bytes;
    for (size_t i = 0; i < frames; ++i) {
        const uint8_t *frame = wav->samples + i * wav->stride;
        out[2 * i] = wav_sample(frame, wav->sample_bytes);
        out[2 * i + 1] = wav_sample(frame + right, wav->sample_bytes);
    }
    return out;
}

bool rs_vault_load_wav_pcm(const char *collection, const char *asset_path,
                          float **stereo_out, int *frames_out, int *sample_rate_out)
{
    if (!stereo_out || !frames_out || !sample_rate_out) return false;
    *stereo_out = NULL;
    *frames_out = *sample_rate_out = 0;
    char path[VAULT_PATH_CAP], digest[VAULT_DIGEST_LEN + 1];
    if (!vault_lookup(collection, asset_path, path, digest)) return false;
    size_t len = 0;
    uint8_t *data = verified_asset(path, digest, &len);
    if (!data) return false;
    struct wav_pcm wav = {0};
    size_t frames = wav_chunks(data, len, &wav) ? wav.sample_size / wav.stride : 0;
    float *stereo = wav_stereo(&wav, frames);
    free(data);
    if (!stereo) return false;
    *stereo_out = stereo;
    *frames_out = (int)frames;
    *sample_rate_out = (int)wav.rate;
    return true;
}

static const float pi = 3.14159265358979323846f;
static const vec up = {0,1,0};
static const vec forward = {0,0,1};

struct vertex { vec p, n; float u, v; };

struct geometry {
    float *interleaved;
    struct rs_prim_cpu *split;
    int count, limit;
};

static void emit_vertex(struct geometry *g, struct vertex a)
{
    size_t i = (size_t)g->count++;
    if (g->split) {
        vec_store(g->split->pos+i*3,a.p);
        vec_store(g->split->norm+i*3,a.n);
        g->split->uv[i*2] = a.u;
        g->split->uv[i*2+1] = a.v;
    } else {
        float *d = g->interleaved+i*8;
        vec_store(d,a.p);
        vec_store(d+3,a.n);
        d[6] = a.u;
        d[7] = a.v;
    }
}

static void triangle(struct geometry *g, struct vertex a, struct vertex b, struct vertex c)
{
    if (g->limit-g->count < 3) return;
    emit_vertex(g,a);
    emit_vertex(g,b);
    emit_vertex(g,c);
}

static void quad(struct geometry *g, struct vertex a, struct vertex b,
                 struct vertex c, struct vertex d)
{
    if (g->limit-g->count < 6) return;
    triangle(g,a,b,c);
    triangle(g,a,c,d);
}

struct patch {
    vec center, radius;
    float lon0, lon1, lat0, lat1;
    int slices, rings;
};

static struct vertex sphere_sample(struct patch s, int j, int k)
{
    float u = (float)j/(float)s.slices, v = (float)k/(float)s.rings;
    float lon = s.lon0+(s.lon1-s.lon0)*u, lat = s.lat0+(s.lat1-s.lat0)*v;
    vec n = {cosf(lon)*cosf(lat),sinf(lat),sinf(lon)*cosf(lat)};
    vec r = s.radius;
    vec p = add(s.center,(vec){r.x*n.x,r.y*n.y,r.z*n.z});
    return (struct vertex){p,unit((vec){n.x/r.x,n.y/r.y,n.z/r.z}),u,v};
}

static void sphere_patch(struct geometry *g, struct patch p)
{
    for (int k = 0; k < p.rings; ++k) {
        for (int j = 0; j < p.slices; ++j) {
            struct vertex a = sphere_sample(p,j,k), b = sphere_sample(p,j,k+1);
            struct vertex c = sphere_sample(p,j+1,k+1), d = sphere_sample(p,j+1,k);
            quad(g,a,b,c,d);
        }
    }
}

#define ELLIPSOID(x,y,z,a,b,c) {{x,y,z},{a,b,c},0,2*pi,-pi/2,pi/2,24,12}

static const struct {
    struct patch shape;
    float color[3], metallic, roughness;
    int material;
} fallback_parts[] = {
    {ELLIPSOID(0,.17f,-.025f,.25f,.22f,.16f),{.18f,.072f,.032f},.04f,.75f,RS_MAT_LEATHER},
    {ELLIPSOID(-.17f,.19f,.12f,.085f,.076f,.23f),{.18f,.072f,.032f},.04f,.75f,RS_MAT_LEATHER},
    {ELLIPSOID(.17f,.19f,.12f,.085f,.076f,.23f),{.18f,.072f,.032f},.04f,.75f,RS_MAT_LEATHER},
    {ELLIPSOID(0,.393f,0,.078f,.115f,.076f),{.58f,.32f,.20f},0,.66f,RS_MAT_SKIN},
    {ELLIPSOID(0,.533f,.017f,.121f,.154f,.113f),{.58f,.32f,.20f},0,.66f,RS_MAT_SKIN},
    {{{0,.546f,.002f},{.139f,.165f,.13f},0,2*pi,.06f,pi/2,32,12},
        {.105f,.051f,.026f},.03f,.58f,RS_MAT_LEATHER},
    {{{0,.566f,.012f},{.144f,.164f,.134f},.33f,pi-.33f,.14f,.58f,32,8},
        {.91f,.55f,.10f},.88f,.16f,RS_MAT_SOLAR_VISOR},
    {ELLIPSOID(-.139f,.537f,.003f,.024f,.056f,.047f),
        {.036f,.028f,.023f},.25f,.46f,RS_MAT_WIRE_DARK},
    {ELLIPSOID(.139f,.537f,.003f,.024f,.056f,.047f),
        {.036f,.028f,.023f},.25f,.46f,RS_MAT_WIRE_DARK},
    {ELLIPSOID(.116f,.508f,.060f,.012f,.013f,.059f),
        {.036f,.028f,.023f},.25f,.46f,RS_MAT_WIRE_DARK},
    {ELLIPSOID(.104f,.498f,.113f,.022f,.015f,.017f),
        {.036f,.028f,.023f},.25f,.46f,RS_MAT_WIRE_DARK}
};

#undef ELLIPSOID

static bool fallback_part(struct rs_model_cpu *m, unsigned i)
{
    struct rs_prim_cpu *p = &m->prims[i];
    struct patch shape = fallback_parts[i].shape;
    int n = shape.slices*shape.rings*6;
    blank_material(p);
    memcpy(p->base_color,fallback_parts[i].color,sizeof fallback_parts[i].color);
    p->metallic = fallback_parts[i].metallic;
    p->roughness = fallback_parts[i].roughness;
    p->mat_class = fallback_parts[i].material;
    if (!prim_allocate(p,(uint32_t)n,false,false)) return false;
    struct geometry g = {.split = p,.limit = n};
    sphere_patch(&g,shape);
    vec span;
    float flat;
    if (!prim_bounds(m,p,NULL,&span,&flat)) return false;
    m->total_triangles += (uint32_t)g.count/3;
    ++m->prim_count;
    return true;
}

bool rs_build_fallback_pilot_cpu(struct rs_model_cpu *out)
{
    if (!out) return false;
    *out = (struct rs_model_cpu){0};
    bounds_reset(out);
    for (unsigned i = 0; i < sizeof fallback_parts/sizeof fallback_parts[0]; ++i) {
        if (!fallback_part(out,i)) {
            rs_glb_free_cpu(out);
            return false;
        }
    }
    out->loaded = true;
    return true;
}

static struct vertex scarf_sample(float t, float flow, float u, float v)
{
    float phase = (9+14*flow)*t-11*u, flutter = (13+17*flow)*t-21*u;
    float width = .089f*(1-.14f*u-.68f*u*u*u*u*u*u);
    vec center = {
        .19f*u+.075f*u*sinf(phase),
        .58f+(.18f*flow-.22f*(1-flow))*u+.085f*u*sinf(flutter),
        -.40f-(.48f+1.05f*flow)*u
    };
    vec tangent = {
        .19f+.075f*(sinf(phase)-11*u*cosf(phase)),
        .40f*flow-.22f+.085f*(sinf(flutter)-21*u*cosf(flutter)),
        -(.48f+1.05f*flow)
    };
    vec across = unit((vec){.4f*u*cosf(flutter),1,.25f*u*sinf(phase)});
    return (struct vertex){
        add(center,scale(across,width*(v-.5f))),unit(cross(tangent,across)),u,v
    };
}

int rs_build_scarf_verts(float t, float airspeed, float *verts_out, int max_verts)
{
    if (!verts_out || max_verts < 6) return 0;
    struct geometry g = {.interleaved=verts_out,.limit=max_verts};
    float flow = clamp(airspeed/65,0,1);
    if (!isfinite(t)) t = 0;
    t = fmodf(t,4096);
    for (int i = 0; i < 48 && g.limit-g.count >= 6; ++i) {
        float u = (float)i/48, next = (float)(i+1)/48;
        quad(&g,scarf_sample(t,flow,u,0),scarf_sample(t,flow,next,0),
             scarf_sample(t,flow,next,1),scarf_sample(t,flow,u,1));
    }
    return g.count;
}

/* The cockpit's atlas rows distinguish surfaces in a single vertex stream. */
enum { COCKPIT_LEATHER, COCKPIT_BRASS, COCKPIT_FACE, COCKPIT_TICK, COCKPIT_NEEDLE };

static float cockpit_v(unsigned surface, float v) { return (surface+.1f+.8f*v)/5; }

static void plate(struct geometry *g, vec o, vec x, vec y, unsigned surface)
{
    vec n = unit(cross(x,y));
    float lo = cockpit_v(surface,0), hi = cockpit_v(surface,1);
    quad(g,(struct vertex){sub(sub(o,x),y),n,0,lo},
           (struct vertex){sub(add(o,x),y),n,1,lo},
           (struct vertex){add(add(o,x),y),n,1,hi},
           (struct vertex){add(sub(o,x),y),n,0,hi});
}

static struct vertex dial_sample(vec o, float r, float angle, unsigned surface, float v)
{
    return (struct vertex){{o.x+r*cosf(angle),o.y+r*sinf(angle),o.z},
                            {0,0,-1},angle/(2*pi),cockpit_v(surface,v)};
}

static void dial_ring(struct geometry *g, vec o, float inner, float outer, unsigned surface)
{
    for (int k = 0; k < 32; ++k) {
        float a = 2*pi*k/32, b = 2*pi*(k+1)/32;
        struct vertex p = dial_sample(o,outer,a,surface,1);
        struct vertex q = dial_sample(o,inner,a,surface,0);
        struct vertex r = dial_sample(o,outer,b,surface,1);
        if (inner > 0) quad(g,p,q,dial_sample(o,inner,b,surface,0),r);
        else triangle(g,p,q,r);
    }
}

static void cockpit_dial(struct geometry *g, vec o, float r, float reading)
{
    dial_ring(g,o,r*.87f,r,COCKPIT_BRASS);
    o.z += .002f;
    dial_ring(g,o,0,r*.88f,COCKPIT_FACE);
    o.z -= .004f;
    for (int k = 0; k <= 12; ++k) {
        float a = -pi*.76f+pi*1.52f*k/12;
        vec radial = {sinf(a),cosf(a),0}, across = {radial.y,-radial.x,0};
        float tick = k % 3 ? .052f : .085f;
        plate(g,add(o,scale(radial,.74f*r)),scale(radial,tick*r),
              scale(across,.016f*r),COCKPIT_TICK);
    }
    o.z -= .003f;
    float angle = -pi*.76f+pi*1.52f*reading;
    vec n = {0,0,-1}, v = {sinf(angle),cosf(angle),0}, x = {v.y,-v.x,0};
    float uv = cockpit_v(COCKPIT_NEEDLE,.5f);
    vec base = sub(o,scale(v,.20f*r)), tip = add(o,scale(v,.78f*r));
    triangle(g,(struct vertex){add(base,scale(x,.06f*r)),n,0,uv},
               (struct vertex){sub(base,scale(x,.06f*r)),n,1,uv},
               (struct vertex){tip,n,.5f,uv});
    o.z -= .002f;
    dial_ring(g,o,0,.08f*r,COCKPIT_BRASS);
}

static vec stick_tip(float x, float y)
{
    return (vec){.095f*clamp(x,-1,1),.27f,-.124f+.095f*clamp(y,-1,1)};
}

static void tube(struct geometry *g, vec from, vec to, float r, unsigned surface)
{
    vec z = unit(sub(to,from));
    vec x = unit(cross(fabsf(z.y) > .9f ? forward : up,z)), y = cross(z,x);
    for (int k = 0; k < 12; ++k) {
        float a = 2*pi*k/12, b = 2*pi*(k+1)/12;
        vec m = add(scale(x,cosf(a)),scale(y,sinf(a)));
        vec n = add(scale(x,cosf(b)),scale(y,sinf(b)));
        float u = (float)k/12, v = (float)(k+1)/12;
        float lo = cockpit_v(surface,0), hi = cockpit_v(surface,1);
        quad(g,(struct vertex){add(from,scale(m,r)),m,u,lo},
               (struct vertex){add(from,scale(n,r)),n,v,lo},
               (struct vertex){add(to,scale(n,r)),n,v,hi},
               (struct vertex){add(to,scale(m,r)),m,u,hi});
    }
}

int rs_build_cockpit_verts(float speed, float alt, float rpm,
                           float stick_x, float stick_y, float *verts_out, int max_verts)
{
    if (!verts_out || max_verts < 6) return 0;
    struct geometry g = {.interleaved=verts_out,.limit=max_verts};
    plate(&g,(vec){0,.164f,.284f},(vec){.415f,0,0},(vec){0,-.174f,0},COCKPIT_LEATHER);
    cockpit_dial(&g,(vec){0,.207f,.272f},.105f,clamp((speed-15)/65,0,1));
    cockpit_dial(&g,(vec){-.228f,.220f,.272f},.081f,clamp(alt/180,0,1));
    cockpit_dial(&g,(vec){.228f,.220f,.272f},.081f,clamp(rpm > 1 ? rpm/3200 : rpm,0,1));
    cockpit_dial(&g,(vec){-.157f,.069f,.272f},.057f,.34f);
    cockpit_dial(&g,(vec){.157f,.069f,.272f},.057f,.61f);
    for (int i = 0; i < 11; ++i)
        dial_ring(&g,(vec){-.36f+.072f*i,.325f,.270f},0,.005f,COCKPIT_BRASS);
    vec grip = stick_tip(stick_x,stick_y), base = {0,-.26f,-.083f};
    tube(&g,base,grip,.018f,COCKPIT_BRASS);
    vec wrist = sub(grip,scale(unit(sub(grip,base)),.102f));
    tube(&g,wrist,add(grip,(vec){0,.032f,0}),.028f,COCKPIT_LEATHER);
    tube(&g,add(grip,(vec){-.048f,.022f,0}),add(grip,(vec){.048f,.022f,0}),
         .023f,COCKPIT_LEATHER);
    return g.count;
}

/* Pilot animation runs in model space. The renderer places the resulting
 * vertices at the aircraft-local seat (0, .27, -.328). */
struct pilot_rig {
    int hips, spine, neck, head;
    int shoulder[2], upper[2], lower[2], hand[2];
    int thigh[2], shin[2], foot[2];
    float size;
    vec shift;
};

struct deformation {
    mat position[RS_MAX_JOINTS], normal[RS_MAX_JOINTS];
    float size;
    vec shift;
    mat head;
    float neck_y;
    bool fallback;
};

static int find_joint(const struct rs_model_cpu *m, const char *name)
{
    for (int i = 0; i < m->joint_count; ++i)
        if (str_has(m->joints[i].name,name)) return i;
    return -1;
}

static bool joint_world(const struct rs_model_cpu *m, mat *world, int *visited, int i)
{
    if (visited[i]) return visited[i] == 2;
    visited[i] = 1;
    const struct rs_joint_cpu *j = &m->joints[i];
    if (j->parent < -1 || j->parent >= m->joint_count) return false;
    world[i] = trs(j->rest_t,j->rest_r,j->rest_s);
    if (j->parent >= 0) {
        if (!joint_world(m,world,visited,j->parent)) return false;
        world[i] = mul_mat(world[j->parent],world[i]);
    }
    visited[i] = 2;
    return true;
}

static bool rest_pose(const struct rs_model_cpu *m, mat *world)
{
    int visited[RS_MAX_JOINTS] = {0};
    for (int i = 0; i < m->joint_count; ++i)
        if (!joint_world(m,world,visited,i)) return false;
    return true;
}

static struct pilot_rig pilot_rig(const struct rs_model_cpu *m, const mat *world)
{
    struct pilot_rig rig = {
        .hips=find_joint(m,"Hips"),.spine=find_joint(m,"Spine"),
        .neck=find_joint(m,"Neck"),.head=find_joint(m,"Head"),.size=1
    };
    static const char *const names[2][7] = {
        {"Shoulder.R","UpperArm.R","LowerArm.R","Hand.R","UpperLeg.R","LowerLeg.R","Foot.R"},
        {"Shoulder.L","UpperArm.L","LowerArm.L","Hand.L","UpperLeg.L","LowerLeg.L","Foot.L"}
    };
    for (int i = 0; i < 2; ++i) {
        int *out[] = {&rig.shoulder[i],&rig.upper[i],&rig.lower[i],&rig.hand[i],
                      &rig.thigh[i],&rig.shin[i],&rig.foot[i]};
        for (unsigned k = 0; k < sizeof out/sizeof out[0]; ++k)
            *out[k] = find_joint(m,names[i][k]);
    }
    float height = m->bounds_max[1]-m->bounds_min[1];
    if (height > .01f) rig.size = clamp(1.60f/height,.01f,100);
    float eye = m->bounds_max[1]-.075f/rig.size;
    if (rig.head >= 0) {
        float y = world[rig.head].a[13];
        eye = y+clamp((m->bounds_max[1]-y)*.59f,.025f/rig.size,.14f/rig.size);
    }
    if (rig.hips >= 0) rig.shift = scale(vec_at(world[rig.hips].a+12),-rig.size);
    rig.shift.y = .63f-eye*rig.size;
    return rig;
}

static mat rotation(vec axis, float angle)
{
    float h = angle*.5f, s = sinf(h);
    float q[4] = {axis.x*s,axis.y*s,axis.z*s,cosf(h)};
    return trs((float[3]){0,0,0},q,(float[3]){1,1,1});
}

static mat aim_rotation(vec from, vec to)
{
    from = unit(from);
    to = unit(to);
    float cos_angle = clamp(dot(from,to),-1,1);
    vec axis = cross(from,to);
    float sin_angle = length(axis);
    if (sin_angle > 1e-6f) return rotation(scale(axis,1/sin_angle),atan2f(sin_angle,cos_angle));
    if (cos_angle > 0 || !length(from) || !length(to)) return identity;
    return rotation(unit(cross(from,fabsf(from.y) > .9f ? forward : up)),pi);
}

static bool beneath(const struct rs_model_cpu *m, int i, int ancestor)
{
    while (i >= 0) {
        if (i == ancestor) return true;
        i = m->joints[i].parent;
    }
    return false;
}

static void rotate_branch(const struct rs_model_cpu *m, mat *world, int i, mat turn)
{
    if (i < 0) return;
    vec pivot = vec_at(world[i].a+12);
    vec_store(turn.a+12,sub(pivot,direction(turn,pivot)));
    for (int k = 0; k < m->joint_count; ++k)
        if (beneath(m,k,i)) world[k] = mul_mat(turn,world[k]);
}

static void aim_bone(const struct rs_model_cpu *m, mat *world, int i, int next, vec target)
{
    if (i < 0 || next < 0) return;
    vec bone = sub(vec_at(world[next].a+12),vec_at(world[i].a+12));
    rotate_branch(m,world,i,aim_rotation(bone,target));
}

static vec arm_elbow(vec delta, vec pole, float upper, float lower)
{
    vec axis = unit(delta);
    float reach = clamp(length(delta),fabsf(upper-lower)+1e-5f,upper+lower-1e-5f);
    float along = (upper*upper+reach*reach-lower*lower)/(2*reach);
    vec bend = unit(sub(pole,scale(axis,dot(pole,axis))));
    return add(scale(axis,along),scale(bend,sqrtf(fmaxf(0,upper*upper-along*along))));
}

static void arm_pose(const struct rs_model_cpu *m, mat *world, const struct pilot_rig *r,
                     int side, vec hand_target)
{
    int shoulder = r->shoulder[side], a = r->upper[side];
    int b = r->lower[side], c = r->hand[side];
    if (a < 0 || b < 0 || c < 0) return;
    if (shoulder >= 0)
        rotate_branch(m,world,shoulder,rotation(up,side == 0 ? .08f : -.08f));
    vec origin = vec_at(world[a].a+12);
    vec elbow = vec_at(world[b].a+12), hand = vec_at(world[c].a+12);
    float upper = length(sub(elbow,origin)), lower = length(sub(hand,elbow));
    if (upper < .001f || lower < .001f) return;
    vec target = scale(sub(hand_target,r->shift),1/r->size);
    vec delta = sub(target,origin);
    if (length(delta) < .001f) return;
    vec pole = {copysignf(.25f,origin.x-r->shift.x),-1,-.15f};
    aim_bone(m,world,a,b,arm_elbow(delta,pole,upper,lower));
    aim_bone(m,world,b,c,sub(target,vec_at(world[b].a+12)));
    vec fingers = vec_at(world[c].a+4);
    rotate_branch(m,world,c,aim_rotation(fingers,(vec){side ? -.30f : .16f,-.46f,.85f}));
}

static void seated_pose(const struct rs_model_cpu *m, mat *world, const struct pilot_rig *r,
                        float yaw, float pitch, float x, float y, float power)
{
    const vec right = {1,0,0};
    rotate_branch(m,world,r->hips,rotation(right,.13f));
    rotate_branch(m,world,r->spine,rotation(right,-.19f));
    for (int k = 0; k < 2; ++k) {
        float lateral = k ? .15f : -.15f;
        aim_bone(m,world,r->thigh[k],r->shin[k],(vec){lateral,-.28f,1});
        aim_bone(m,world,r->shin[k],r->foot[k],(vec){lateral,-.92f,.39f});
    }
    mat neck = mul_mat(rotation(up,.35f*yaw),rotation(right,.35f*pitch));
    mat head = mul_mat(rotation(up,.65f*yaw),rotation(right,.65f*pitch));
    rotate_branch(m,world,r->neck,neck);
    rotate_branch(m,world,r->head,head);
    vec grip = sub(stick_tip(x,y),(vec){0,.27f,-.328f});
    arm_pose(m,world,r,0,add(grip,(vec){-.025f,.020f,0}));
    float left = r->upper[1] < 0 ? 1 :
                 world[r->upper[1]].a[12]*r->size+r->shift.x;
    arm_pose(m,world,r,1,(vec){copysignf(.245f,left),.085f,.115f+.15f*clamp(power,0,1)});
}

static void skin_palette(const struct rs_model_cpu *m, const mat *world, struct deformation *d)
{
    for (int j = 0; j < m->joint_count; ++j) {
        mat ibm;
        memcpy(ibm.a,m->joints[j].inv_bind,sizeof ibm.a);
        d->position[j] = mul_mat(world[j],ibm);
        d->normal[j] = normal_matrix(d->position[j]);
    }
}

static bool make_deformation(const struct rs_model_cpu *m, struct deformation *d,
                             bool pose, float yaw, float pitch, float x, float y, float power)
{
    d->size = 1;
    yaw = clamp(yaw,-1.4f,1.4f);
    pitch = clamp(pitch,-.9f,.9f);
    if (m->has_skin) {
        mat world[RS_MAX_JOINTS];
        if (!rest_pose(m,world)) return false;
        if (pose) {
            struct pilot_rig r = pilot_rig(m,world);
            seated_pose(m,world,&r,yaw,pitch,x,y,power);
            d->size = r.size;
            d->shift = r.shift;
        }
        skin_palette(m,world,d);
    } else if (pose) {
        d->neck_y = .416f;
        d->fallback = true;
        d->head = mul_mat(rotation(up,yaw),rotation((vec){1,0,0},pitch));
    }
    return true;
}

static void pack_vertex(float *d, const struct rs_prim_cpu *p, uint32_t i,
                        const struct deformation *pose)
{
    vec pos = vec_at(p->pos+(size_t)i*3), normal = vec_at(p->norm+(size_t)i*3);
    if (p->weights) {
        const uint16_t *joints = p->joints+(size_t)i*4;
        const float *weights = p->weights+(size_t)i*4;
        pos = blend_vertex(pose->position,joints,weights,pos,true);
        normal = unit(blend_vertex(pose->normal,joints,weights,normal,false));
    } else if (pose->fallback && pos.y > pose->neck_y) {
        vec pivot = {0,pose->neck_y,0};
        float f = clamp((pos.y-pose->neck_y)/.044f,0,1);
        f = f*f*(3-2*f);
        vec turned = add(pivot,direction(pose->head,sub(pos,pivot)));
        pos = add(pos,scale(sub(turned,pos),f));
        normal = unit(add(normal,scale(sub(direction(pose->head,normal),normal),f)));
    }
    vec_store(d,add(pose->shift,scale(pos,pose->size)));
    vec_store(d+3,normal);
    d[6] = p->uv ? p->uv[(size_t)i*2] : 0;
    d[7] = p->uv ? p->uv[(size_t)i*2+1] : 0;
}

static unsigned packed_vertex_floats(const struct rs_prim_cpu *p)
{
    return p->color ? 12 : 8;
}

static void pack_vertices(float *d, const struct rs_prim_cpu *p, const struct deformation *pose)
{
    unsigned stride = packed_vertex_floats(p);
    for (uint32_t i = 0; i < p->vert_count; ++i, d += stride) {
        pack_vertex(d,p,i,pose);
        if (p->color) memcpy(d+8,p->color+(size_t)i*4,4*sizeof(float));
    }
}

/* The public skin_src points at this first member. The staging buffer is
 * shared across the primitives so frame updates allocate no memory. */
struct animated_model {
    struct rs_model_cpu model;
    float vertices[];
};

static bool retain_array(void **target, const void *src, size_t bytes)
{
    *target = NULL;
    if (!src) return true;
    void *data = malloc(bytes);
    if (!data) return false;
    memcpy(data,src,bytes);
    *target = data;
    return true;
}

static bool retain_primitive(struct rs_prim_cpu *d, const struct rs_prim_cpu *s)
{
    size_t n = s->vert_count;
    d->vert_count = s->vert_count;
    void *copy;
    if (!retain_array(&copy,s->pos,n*3*sizeof(float))) return false;
    d->pos = copy;
    if (!retain_array(&copy,s->norm,n*3*sizeof(float))) return false;
    d->norm = copy;
    if (!retain_array(&copy,s->uv,n*2*sizeof(float))) return false;
    d->uv = copy;
    if (!retain_array(&copy,s->color,n*4*sizeof(float))) return false;
    d->color = copy;
    if (!retain_array(&copy,s->joints,n*4*sizeof(uint16_t))) return false;
    d->joints = copy;
    if (!retain_array(&copy,s->weights,n*4*sizeof(float))) return false;
    d->weights = copy;
    return true;
}

static struct animated_model *retain_model(const struct rs_model_cpu *src, size_t bytes)
{
    struct animated_model *a = calloc(1,sizeof *a+bytes);
    if (!a) return NULL;
    struct rs_model_cpu *m = &a->model;
    m->prim_count = src->prim_count;
    m->joint_count = src->joint_count;
    m->has_skin = src->has_skin;
    memcpy(m->joints,src->joints,sizeof m->joints);
    memcpy(m->bounds_min,src->bounds_min,sizeof m->bounds_min);
    memcpy(m->bounds_max,src->bounds_max,sizeof m->bounds_max);
    for (int i = 0; i < m->prim_count; ++i) {
        if (!retain_primitive(&m->prims[i],&src->prims[i])) {
            rs_glb_free_cpu(m);
            free(a);
            return NULL;
        }
    }
    return a;
}

static bool gpu_primitive(const struct rs_prim_cpu *p, struct rs_prim_gpu *g,
                          const float *vertices, bool animate)
{
    g->indexed = p->indices != NULL;
    g->vert_count = p->vert_count;
    g->draw_count = g->indexed ? p->index_count : p->vert_count;
    memcpy(g->base_color,p->base_color,sizeof g->base_color);
    g->metallic = p->metallic;
    g->roughness = p->roughness;
    g->base_tex = p->base_tex;
    g->mr_tex = p->mr_tex;
    g->norm_tex = p->norm_tex;
    g->mat_class = p->mat_class;
    glGenVertexArrays(1,&g->vao);
    glGenBuffers(1,&g->vbo);
    if (!g->vao || !g->vbo) return false;
    glBindVertexArray(g->vao);
    glBindBuffer(GL_ARRAY_BUFFER,g->vbo);
    GLsizei stride = (GLsizei)(packed_vertex_floats(p)*sizeof(float));
    glBufferData(GL_ARRAY_BUFFER,(GLsizeiptr)((size_t)p->vert_count*(size_t)stride),
                 vertices,animate ? GL_DYNAMIC_DRAW : GL_STATIC_DRAW);
    if (g->indexed) {
        glGenBuffers(1,&g->ebo);
        if (!g->ebo) return false;
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER,g->ebo);
        glBufferData(GL_ELEMENT_ARRAY_BUFFER,(GLsizeiptr)((size_t)p->index_count*sizeof(uint32_t)),
                     p->indices,GL_STATIC_DRAW);
    }
    static const unsigned offsets[] = {0,3*sizeof(float),6*sizeof(float)};
    for (unsigned loc = 0; loc < 3; ++loc) {
        glEnableVertexAttribArray(loc);
        glVertexAttribPointer(loc,loc == 2 ? 2 : 3,GL_FLOAT,GL_FALSE,stride,
                              (const void *)(uintptr_t)offsets[loc]);
    }
    if (p->color) {
        glEnableVertexAttribArray(7);
        glVertexAttribPointer(7,4,GL_FLOAT,GL_FALSE,stride,(const void *)(uintptr_t)(8*sizeof(float)));
    } else {
        glDisableVertexAttribArray(7);
    }
    return glGetError() == GL_NO_ERROR;
}

static float available_anisotropy(void)
{
    GLint n = 0;
    glGetIntegerv(GL_NUM_EXTENSIONS,&n);
    for (GLint i = 0; i < n; ++i) {
        const char *str = (const char *)glGetStringi(GL_EXTENSIONS,(GLuint)i);
        if (str && (!strcmp(str,"GL_EXT_texture_filter_anisotropic") ||
                    !strcmp(str,"GL_ARB_texture_filter_anisotropic"))) {
            GLfloat supported = 1;
            glGetFloatv(GL_MAX_TEXTURE_MAX_ANISOTROPY_EXT,&supported);
            return supported;
        }
    }
    return 1;
}

static bool gpu_texture(const struct rs_tex_cpu *t, GLuint *id, float anisotropy)
{
    glGenTextures(1,id);
    if (!*id) return false;
    glBindTexture(GL_TEXTURE_2D,*id);
    glTexImage2D(GL_TEXTURE_2D,0,GL_RGBA8,t->width,t->height,0,GL_RGBA,GL_UNSIGNED_BYTE,t->rgba);
    glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MIN_FILTER,GL_LINEAR_MIPMAP_LINEAR);
    glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MAG_FILTER,GL_LINEAR);
    if (anisotropy > 1) glTexParameterf(GL_TEXTURE_2D,GL_TEXTURE_MAX_ANISOTROPY_EXT,anisotropy);
    glGenerateMipmap(GL_TEXTURE_2D);
    return glGetError() == GL_NO_ERROR;
}

void rs_model_free_gpu(struct rs_model_gpu *gpu)
{
    if (!gpu) return;
    for (int i = 0; i < gpu->prim_count; ++i) {
        struct rs_prim_gpu *p = &gpu->prims[i];
        if (p->vao) glDeleteVertexArrays(1,&p->vao);
        if (p->vbo) glDeleteBuffers(1,&p->vbo);
        if (p->ebo) glDeleteBuffers(1,&p->ebo);
    }
    if (gpu->tex_count) glDeleteTextures(gpu->tex_count,gpu->textures);
    if (gpu->skin_src) {
        struct animated_model *a = (struct animated_model *)gpu->skin_src;
        rs_glb_free_cpu(&a->model);
        free(a);
    }
    *gpu = (struct rs_model_gpu){0};
}

static bool gpu_model_counts(const struct rs_model_cpu *m)
{
    return m && m->loaded && m->prim_count > 0 && m->prim_count <= RS_MAX_PRIMS &&
           m->tex_count >= 0 && m->tex_count <= RS_MAX_TEXTURES &&
           m->joint_count >= 0 && m->joint_count <= RS_MAX_JOINTS;
}

static bool gpu_sizes(const struct rs_model_cpu *m, size_t *bytes)
{
    if (!gpu_model_counts(m)) return false;
    for (int i = 0; i < m->prim_count; ++i) {
        const struct rs_prim_cpu *p = &m->prims[i];
        uintmax_t vertex_bytes = (uintmax_t)p->vert_count*packed_vertex_floats(p)*sizeof(float);
        if (!p->pos || !p->norm || !p->vert_count || p->vert_count > INT_MAX ||
            p->index_count > INT_MAX ||
            vertex_bytes > PTRDIFF_MAX ||
            (uintmax_t)p->index_count*sizeof(uint32_t) > PTRDIFF_MAX) return false;
        size_t n = (size_t)vertex_bytes;
        if (n > *bytes) *bytes = n;
    }
    return true;
}

static bool gpu_available(void)
{
    return glGetString && glGetString(GL_VERSION) && glGenVertexArrays;
}

static bool gpu_cpu_data(const struct rs_model_cpu *m)
{
    for (int i = 0; i < m->tex_count; ++i) {
        const struct rs_tex_cpu *t = &m->textures[i];
        if (!t->rgba || t->width <= 0 || t->height <= 0) return false;
    }
    for (int i = 0; i < m->prim_count; ++i) {
        const struct rs_prim_cpu *p = &m->prims[i];
        if (!p->weights) continue;
        if (!m->has_skin || !p->joints) return false;
        for (size_t k = 0; k < (size_t)p->vert_count*4; ++k)
            if (p->joints[k] >= m->joint_count) return false;
    }
    return true;
}

static bool gpu_textures(const struct rs_model_cpu *cpu, struct rs_model_gpu *gpu)
{
    if (!cpu->tex_count) return true;
    static const GLenum params[] = {GL_UNPACK_ALIGNMENT,GL_UNPACK_ROW_LENGTH,
                                   GL_UNPACK_SKIP_ROWS,GL_UNPACK_SKIP_PIXELS};
    GLint previous[4], pbo, texture;
    glGetIntegerv(GL_PIXEL_UNPACK_BUFFER_BINDING,&pbo);
    glGetIntegerv(GL_TEXTURE_BINDING_2D,&texture);
    glBindBuffer(GL_PIXEL_UNPACK_BUFFER,0);
    for (unsigned k = 0; k < 4; ++k) {
        glGetIntegerv(params[k],&previous[k]);
        glPixelStorei(params[k],k == 0 ? 1 : 0);
    }
    float anisotropy = available_anisotropy();
    bool ok = true;
    for (int i = 0; i < cpu->tex_count && ok; ++i) {
        gpu->tex_count = i+1;
        ok = gpu_texture(&cpu->textures[i],&gpu->textures[i],anisotropy);
    }
    for (unsigned k = 0; k < 4; ++k) glPixelStorei(params[k],previous[k]);
    glBindBuffer(GL_PIXEL_UNPACK_BUFFER,(GLuint)pbo);
    glBindTexture(GL_TEXTURE_2D,(GLuint)texture);
    return ok;
}

static bool gpu_primitives(const struct rs_model_cpu *cpu, struct rs_model_gpu *gpu,
                           float *vertices, const struct deformation *pose, bool animate)
{
    GLint vao, vbo;
    glGetIntegerv(GL_VERTEX_ARRAY_BINDING,&vao);
    glGetIntegerv(GL_ARRAY_BUFFER_BINDING,&vbo);
    bool ok = true;
    for (int i = 0; i < cpu->prim_count && ok; ++i) {
        const struct rs_prim_cpu *p = &cpu->prims[i];
        gpu->prim_count = i+1;
        pack_vertices(vertices,p,pose);
        ok = gpu_primitive(p,&gpu->prims[i],vertices,animate);
    }
    glBindVertexArray((GLuint)vao);
    glBindBuffer(GL_ARRAY_BUFFER,(GLuint)vbo);
    return ok;
}

bool rs_model_upload_gpu(const struct rs_model_cpu *cpu, struct rs_model_gpu *gpu,
                         bool keep_skin_src)
{
    if (!gpu) return false;
    *gpu = (struct rs_model_gpu){0};
    size_t bytes = 0;
    if (!gpu_available() || !gpu_sizes(cpu,&bytes) || !gpu_cpu_data(cpu) ||
        bytes > SIZE_MAX-sizeof(struct animated_model)) return false;
    struct deformation pose = {0};
    if (!make_deformation(cpu,&pose,keep_skin_src,0,0,0,0,.5f)) return false;
    struct animated_model *a = keep_skin_src ? retain_model(cpu,bytes) : NULL;
    float *vertices = keep_skin_src ? (a ? a->vertices : NULL) : malloc(bytes);
    if (!vertices) return false;
    if (a) gpu->skin_src = &a->model;
    bool ok = gpu_primitives(cpu,gpu,vertices,&pose,keep_skin_src) && gpu_textures(cpu,gpu);
    if (!keep_skin_src) free(vertices);
    if (!ok) {
        rs_model_free_gpu(gpu);
        return false;
    }
    gpu->total_triangles = cpu->total_triangles;
    gpu->uploaded = true;
    return true;
}

void rs_pilot_update_skin_gpu(struct rs_model_gpu *pilot_gpu, float head_yaw,
                              float head_pitch, float stick_x, float stick_y, float throttle)
{
    if (!pilot_gpu || !pilot_gpu->uploaded || !pilot_gpu->skin_src) return;
    struct animated_model *a = (struct animated_model *)pilot_gpu->skin_src;
    struct deformation pose = {0};
    if (!make_deformation(&a->model,&pose,true,head_yaw,head_pitch,stick_x,stick_y,throttle))
        return;
    GLint vbo;
    glGetIntegerv(GL_ARRAY_BUFFER_BINDING,&vbo);
    for (int i = 0; i < a->model.prim_count; ++i) {
        const struct rs_prim_cpu *p = &a->model.prims[i];
        pack_vertices(a->vertices,p,&pose);
        glBindBuffer(GL_ARRAY_BUFFER,pilot_gpu->prims[i].vbo);
        glBufferSubData(GL_ARRAY_BUFFER,0,
                        (GLsizeiptr)((size_t)p->vert_count*packed_vertex_floats(p)*sizeof(float)),
                        a->vertices);
    }
    glBindBuffer(GL_ARRAY_BUFFER,(GLuint)vbo);
}

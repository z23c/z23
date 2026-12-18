/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkcomp/zchunkcomp.h"

#include <string.h>

static bool fail(uint8_t *out, size_t cap, size_t *written)
{
    if (out) memset(out, 0, cap);
    if (written) *written = 0;
    return false;
}

static void put32(uint8_t *p, uint32_t n)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(n >> (8 * i));
}

static uint32_t get32(const uint8_t *p)
{
    uint32_t n = 0;
    for (unsigned i = 0; i < 4; ++i) n |= (uint32_t)p[i] << (8 * i);
    return n;
}

static bool allowed(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

static bool valid_path(const char *s, const char *prev)
{
    if (!s || strstr(s, "..") || (prev && strcmp(prev, s) >= 0)) return false;
    size_t start = 0;
    for (size_t i = 0; i <= ZCCMP_MAX_PATH; ++i) {
        if (allowed(s[i])) continue;
        if (i == start || (i == start + 1 && s[start] == '.')) return false;
        if (!s[i]) return true;
        if (s[i] != '/') return false;
        start = i + 1;
    }
    return false;
}

bool zccmp_pack_files(const zccmp_file *files, size_t count,
                      uint8_t *out, size_t cap, size_t *written)
{
    if (!files || !out || !written || !count || count > ZCCMP_MAX_FILES || cap < 5)
        return fail(out, cap, written);
    memcpy(out, "ZPA1", 4);
    out[4] = (uint8_t)count;
    size_t pos = 5;
    const char *prev = NULL;
    for (size_t i = 0; i < count; ++i) {
        const zccmp_file *f = files + i;
        if (!f->bytes || !valid_path(f->path, prev) || f->len > UINT32_MAX)
            return fail(out, cap, written);
        size_t n = strlen(f->path) + 1;
        if (cap - pos < n + 4 || cap - pos - n - 4 < f->len)
            return fail(out, cap, written);
        memcpy(out + pos, f->path, n);
        pos += n;
        put32(out + pos, (uint32_t)f->len);
        pos += 4;
        memcpy(out + pos, f->bytes, f->len);
        pos += f->len;
        prev = f->path;
    }
    *written = pos;
    return true;
}

static bool parse_files(const uint8_t *src, size_t len, zccmp_file *files)
{
    size_t pos = 5;
    const char *prev = NULL;
    for (size_t i = 0; i < src[4]; ++i) {
        size_t n = 0;
        while (n < len - pos && n <= ZCCMP_MAX_PATH && src[pos + n]) ++n;
        if (n > ZCCMP_MAX_PATH || len - pos < n + 5) return false;
        const char *path = (const char *)(src + pos);
        if (!valid_path(path, prev)) return false;
        pos += n + 1;
        uint32_t size = get32(src + pos);
        pos += 4;
        if (size > len - pos) return false;
        files[i] = (zccmp_file){path, src + pos, size};
        pos += size;
        prev = path;
    }
    return pos == len;
}

bool zccmp_unpack_files(const uint8_t *archive, size_t len,
                        zccmp_file *files, size_t slots, size_t *count)
{
    if (count) *count = 0;
    if (!files) return false;
    if (archive && count && len >= 5 && !memcmp(archive, "ZPA1", 4) &&
        archive[4] && archive[4] <= ZCCMP_MAX_FILES && archive[4] <= slots &&
        parse_files(archive, len, files)) {
        *count = archive[4];
        return true;
    }
    for (size_t i = 0; i < slots; ++i) files[i] = (zccmp_file){0};
    return false;
}

/* One candidate per hash. A collision only loses a compression opportunity. */
enum { WINDOW = 4096, LONGEST = 18 };

static size_t match(const uint8_t *src, size_t pos, size_t left,
                    uint32_t *last, size_t *distance)
{
    if (left < 3) return 0;
    const uint8_t *p = src + pos;
    unsigned hash = (p[0] * 251u + p[1] * 31u + p[2]) % WINDOW;
    size_t prior = last[hash];
    last[hash] = (uint32_t)(pos + 1);
    if (!prior) return 0;
    *distance = pos - (prior - 1);
    if (*distance > WINDOW) return 0;
    size_t n = 0;
    while (n < left && n < LONGEST && p[n] == src[prior - 1 + n]) ++n;
    return n;
}

/* A set flag selects a little-endian pair (length-3, distance-1).
 * Stop as soon as the encoded body cannot beat the raw representation. */
static size_t encode(const uint8_t *src, size_t len, uint8_t *out, size_t limit)
{
    uint32_t last[WINDOW] = {0};
    size_t pos = 0, used = 0;
    while (pos < len) {
        if (used == limit) return 0;
        size_t flags = used++;
        out[flags] = 0;
        for (unsigned bit = 0; bit < 8 && pos < len; ++bit) {
            size_t distance = 0;
            size_t n = match(src, pos, len - pos, last, &distance);
            if (used == limit) return 0;
            if (n < 3) {
                out[used++] = src[pos++];
                continue;
            }
            if (limit - used < 2) return 0;
            out[flags] |= (uint8_t)(1u << bit);
            size_t pair = ((n - 3) << 12) | (distance - 1);
            out[used++] = (uint8_t)pair;
            out[used++] = (uint8_t)(pair >> 8);
            pos += n;
        }
    }
    return used;
}

static uint64_t checksum(const uint8_t *p, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i)
        h = (h ^ p[i]) * UINT64_C(1099511628211);
    return h;
}

bool zccmp_compress(const uint8_t *src, size_t len,
                    uint8_t *out, size_t cap, size_t *written)
{
    if (!src || !out || !written || len > UINT32_MAX || cap < ZCCMP_HEADER)
        return fail(out, cap, written);
    size_t room = cap - ZCCMP_HEADER;
    uint8_t *body = out + ZCCMP_HEADER;
    size_t n = encode(src, len, body, room < len ? room : len);
    memcpy(out, "ZC1", 3);
    out[3] = 0;
    if (!n || n >= len) {
        if (room < len) return fail(out, cap, written);
        memcpy(body, src, len);
        out[3] = ZCCMP_RAW;
        n = len;
    }
    put32(out + 4, (uint32_t)len);
    uint64_t h = checksum(body, n);
    put32(out + 8, (uint32_t)h);
    put32(out + 12, (uint32_t)(h >> 32));
    *written = ZCCMP_HEADER + n;
    return true;
}

static bool decode(const uint8_t *src, size_t len, uint8_t *out, size_t size)
{
    size_t pos = 0, used = 0;
    while (used < size) {
        if (pos == len) return false;
        unsigned flags = src[pos++];
        for (unsigned i = 0; i < 8 && used < size; ++i, flags >>= 1) {
            if (pos == len) return false;
            if (!(flags & 1)) {
                out[used++] = src[pos++];
                continue;
            }
            if (len - pos < 2) return false;
            unsigned pair = src[pos] | ((unsigned)src[pos + 1] << 8);
            pos += 2;
            size_t distance = (pair & 4095u) + 1;
            size_t n = (pair >> 12) + 3;
            if (distance > used || n > size - used) return false;
            for (size_t j = 0; j < n; ++j) {
                out[used] = out[used - distance];
                ++used;
            }
        }
        if (flags) return false;
    }
    return pos == len;
}

bool zccmp_decompress(const uint8_t *src, size_t len,
                      uint8_t *out, size_t cap, size_t *written)
{
    if (!src || !out || !written || len < ZCCMP_HEADER || memcmp(src, "ZC1", 3))
        return fail(out, cap, written);
    uint32_t size = get32(src + 4);
    const uint8_t *body = src + ZCCMP_HEADER;
    size_t n = len - ZCCMP_HEADER;
    uint64_t expected = get32(src + 8) | ((uint64_t)get32(src + 12) << 32);
    if (size > cap || n > size || checksum(body, n) != expected)
        return fail(out, cap, written);
    if (src[3] == ZCCMP_RAW && n == size)
        memcpy(out, body, n);
    else if (src[3] || n == size || !decode(body, n, out, size))
        return fail(out, cap, written);
    *written = size;
    return true;
}

bool zccmp_slice_buckets(const uint8_t *src, size_t len, size_t width,
                         uint8_t *out, size_t cap, zccmp_buckets *stats)
{
    if (stats) *stats = (zccmp_buckets){0};
    if (!src || !out || !stats || (width != ZCCMP_SMALL && width != ZCCMP_BULK))
        return fail(out, cap, NULL);
    size_t count = len / width + (len % width != 0);
    if (count > cap / width) return fail(out, cap, NULL);
    size_t padded = count * width;
    memcpy(out, src, len);
    memset(out + len, 0, padded - len);
    *stats = (zccmp_buckets){count, len, padded};
    return true;
}

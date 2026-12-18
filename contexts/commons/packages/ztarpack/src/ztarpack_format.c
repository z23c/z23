/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztarpack/ztarpack.h"

#include <stdint.h>
#include <string.h>

static int region_alias(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x, y;
    if (!a || !b || !an || !bn) return 0;
    x = (uintptr_t)a;
    y = (uintptr_t)b;
    if (an > SIZE_MAX - x || bn > SIZE_MAX - y) return 1;
    return x < y + bn && y < x + an;
}

static int fits(uint64_t v, unsigned digits)
{
    unsigned i;
    for (i = 0; i < digits; i++) v >>= 3;
    return v == 0;
}

static void put_octal(uint8_t *p, unsigned digits, uint64_t v)
{
    unsigned i = digits;
    p[digits] = 0;
    while (i) {
        i--;
        p[i] = (uint8_t)('0' + (v & 7u));
        v >>= 3;
    }
}

static int octal_body(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    if (*i >= n || p[*i] < '0' || p[*i] > '7') return ZTARPACK_ERR_FORMAT;
    while (*i < n && p[*i] >= '0' && p[*i] <= '7') {
        unsigned d = (unsigned)(p[*i] - '0');
        if (*v > (UINT64_MAX - d) / 8u) return ZTARPACK_ERR_RANGE;
        *v = *v * 8u + d;
        (*i)++;
    }
    return ZTARPACK_OK;
}

static int octal_tail(const uint8_t *p, size_t n, size_t i)
{
    while (i < n) {
        if (p[i] != 0 && p[i] != ' ') return ZTARPACK_ERR_FORMAT;
        i++;
    }
    return ZTARPACK_OK;
}

static int octal_parse(const uint8_t *p, size_t n, uint64_t *out)
{
    size_t i = 0;
    uint64_t v = 0;
    int err;
    while (i < n && p[i] == ' ') i++;
    err = octal_body(p, n, &i, &v);
    if (err) return err;
    err = octal_tail(p, n, i);
    if (err) return err;
    *out = v;
    return ZTARPACK_OK;
}

static int bad_byte(unsigned char c)
{
    return c < 32u || c == 127u || c == '\\' || c == ':';
}

static int bad_seg(const char *s, size_t n)
{
    if (n == 0) return 1;
    if (n == 1 && s[0] == '.') return 1;
    if (n == 2 && s[0] == '.' && s[1] == '.') return 1;
    return 0;
}

int ztarpack_path_check(const char *path, size_t len)
{
    size_t i = 0, start = 0;
    if (!path) return ZTARPACK_ERR_ARG;
    if (len == 0 || len > ZTARPACK_PATH_MAX || path[0] == '/') return ZTARPACK_ERR_PATH;
    while (i < len) {
        unsigned char c = (unsigned char)path[i];
        if (bad_byte(c)) return ZTARPACK_ERR_PATH;
        if (c == '/') {
            if (bad_seg(path + start, i - start)) return ZTARPACK_ERR_PATH;
            start = i + 1;
        }
        i++;
    }
    if (bad_seg(path + start, len - start)) return ZTARPACK_ERR_PATH;
    return ZTARPACK_OK;
}

uint32_t ztarpack_checksum(const uint8_t block[ZTARPACK_BLOCK])
{
    uint32_t sum = 0;
    size_t i;
    if (!block) return 0;
    for (i = 0; i < ZTARPACK_BLOCK; i++)
        sum += (i >= 148 && i < 156) ? 32u : block[i];
    return sum;
}

static int find_cut(const char *path, size_t len, size_t *cut)
{
    size_t i;
    *cut = 0;
    if (len <= ZTARPACK_NAME_MAX) return ZTARPACK_OK;
    if (len > ZTARPACK_PATH_MAX) return ZTARPACK_ERR_RANGE;
    for (i = 1; i < len; i++) {
        size_t name;
        if (path[i] != '/') continue;
        if (i > ZTARPACK_PREFIX_MAX) break;
        name = len - i - 1;
        if (name >= 1 && name <= ZTARPACK_NAME_MAX) *cut = i;
    }
    if (*cut == 0) return ZTARPACK_ERR_RANGE;
    return ZTARPACK_OK;
}

static void place_name(uint8_t *block, const char *path, size_t len, size_t cut)
{
    size_t off = cut ? cut + 1 : 0;
    memcpy(block, path + off, len - off);
    if (cut) memcpy(block + 345, path, cut);
}

static int write_alias(const ztarpack_file *file, size_t len, const uint8_t *out)
{
    if (region_alias(out, ZTARPACK_BLOCK, file, sizeof *file)) return 1;
    if (len && region_alias(out, ZTARPACK_BLOCK, file->path, len)) return 1;
    if (file->size && region_alias(out, ZTARPACK_BLOCK, file->data, file->size)) return 1;
    return 0;
}

static int meta_ok(const ztarpack_file *file, uint32_t flags,
                   uint64_t *uid, uint64_t *gid, uint64_t *mtime)
{
    if (!fits(file->size, 11) || !fits(file->mode, 7)) return ZTARPACK_ERR_RANGE;
    *uid = (flags & ZTARPACK_CANON) ? 0 : file->uid;
    *gid = (flags & ZTARPACK_CANON) ? 0 : file->gid;
    *mtime = (flags & ZTARPACK_CANON) ? 0 : file->mtime;
    if (!fits(*uid, 7) || !fits(*gid, 7) || !fits(*mtime, 11)) return ZTARPACK_ERR_RANGE;
    return ZTARPACK_OK;
}

static void stamp_sum(uint8_t *out)
{
    put_octal(out + 148, 6, ztarpack_checksum(out));
    out[155] = ' ';
}

static void write_fields(uint8_t *out, const ztarpack_file *file,
                         uint64_t uid, uint64_t gid, uint64_t mtime)
{
    put_octal(out + 100, 7, file->mode);
    put_octal(out + 108, 7, uid);
    put_octal(out + 116, 7, gid);
    put_octal(out + 124, 11, file->size);
    put_octal(out + 136, 11, mtime);
    out[156] = '0';
    memcpy(out + 257, "ustar", 5);
    out[263] = '0';
    out[264] = '0';
    put_octal(out + 329, 7, 0);
    put_octal(out + 337, 7, 0);
    stamp_sum(out);
}

int ztarpack_header_write(const ztarpack_file *file, uint32_t flags,
                          uint8_t out[ZTARPACK_BLOCK])
{
    size_t len, cut = 0;
    uint64_t uid, gid, mtime;
    int err;
    if (!file || !out) return ZTARPACK_ERR_ARG;
    if (!file->path) return ZTARPACK_ERR_ARG;
    if (file->size && !file->data) return ZTARPACK_ERR_ARG;
    len = strlen(file->path);
    err = ztarpack_path_check(file->path, len);
    if (err) return err;
    err = find_cut(file->path, len, &cut);
    if (err) return err;
    err = meta_ok(file, flags, &uid, &gid, &mtime);
    if (err) return err;
    if (write_alias(file, len, out)) return ZTARPACK_ERR_ALIAS;
    memset(out, 0, ZTARPACK_BLOCK);
    place_name(out, file->path, len, cut);
    write_fields(out, file, uid, gid, mtime);
    return ZTARPACK_OK;
}

static void field_len(const uint8_t *p, size_t cap, size_t *out)
{
    size_t i;
    for (i = 0; i < cap; i++) if (p[i] == 0) break;
    *out = i;
}

static int load_num(const uint8_t *p, size_t n, unsigned digits, uint64_t cap, uint64_t *out)
{
    uint64_t v = 0;
    int err = octal_parse(p, n, &v);
    if (err) return err;
    if (!fits(v, digits) || v > cap) return ZTARPACK_ERR_RANGE;
    *out = v;
    return ZTARPACK_OK;
}

static int load_meta(const uint8_t *block, ztarpack_entry *e)
{
    uint64_t mode = 0, uid = 0, gid = 0;
    int err = load_num(block + 100, 8, 7, UINT32_MAX, &mode);
    if (err) return err;
    err = load_num(block + 108, 8, 7, UINT32_MAX, &uid);
    if (err) return err;
    err = load_num(block + 116, 8, 7, UINT32_MAX, &gid);
    if (err) return err;
    e->mode = (uint32_t)mode;
    e->uid = (uint32_t)uid;
    e->gid = (uint32_t)gid;
    err = load_num(block + 124, 12, 11, UINT64_MAX, &e->size);
    if (err) return err;
    return load_num(block + 136, 12, 11, UINT64_MAX, &e->mtime);
}

static int join_path(char *dst, size_t pre, size_t name, const uint8_t *block, size_t *len)
{
    if (pre + 1 + name > ZTARPACK_PATH_MAX) return ZTARPACK_ERR_RANGE;
    memcpy(dst, block + 345, pre);
    dst[pre] = '/';
    memcpy(dst + pre + 1, block, name);
    *len = pre + 1 + name;
    return ZTARPACK_OK;
}

static int load_path(const uint8_t *block, ztarpack_entry *e)
{
    size_t pre = 0, name = 0;
    int err;
    field_len(block + 345, ZTARPACK_PREFIX_MAX, &pre);
    field_len(block, ZTARPACK_NAME_MAX, &name);
    if (!name) return ZTARPACK_ERR_PATH;
    if (pre) err = join_path(e->path, pre, name, block, &e->path_len);
    else {
        memcpy(e->path, block, name);
        e->path_len = name;
        err = ZTARPACK_OK;
    }
    if (err) return err;
    e->path[e->path_len] = 0;
    return ztarpack_path_check(e->path, e->path_len);
}

static int clear_entry(ztarpack_entry *out, int err)
{
    memset(out, 0, sizeof *out);
    return err;
}

static int check_sum(const uint8_t *block)
{
    uint64_t stored = 0;
    int err = octal_parse(block + 148, 8, &stored);
    if (err || stored != ztarpack_checksum(block)) return ZTARPACK_ERR_CHECKSUM;
    return ZTARPACK_OK;
}

static int check_magic(const uint8_t *block)
{
    static const uint8_t mag[8] = {'u', 's', 't', 'a', 'r', 0, '0', '0'};
    if (memcmp(block + 257, mag, 8) != 0) return ZTARPACK_ERR_FORMAT;
    return ZTARPACK_OK;
}

int ztarpack_header_read(const uint8_t block[ZTARPACK_BLOCK], ztarpack_entry *out)
{
    int err;
    if (!out) return ZTARPACK_ERR_ARG;
    if (!block) return ZTARPACK_ERR_ARG;
    if (region_alias(block, ZTARPACK_BLOCK, out, sizeof *out)) return ZTARPACK_ERR_ALIAS;
    memset(out, 0, sizeof *out);
    err = check_magic(block);
    if (err) return err;
    err = check_sum(block);
    if (err) return err;
    err = load_meta(block, out);
    if (err) return clear_entry(out, err);
    err = load_path(block, out);
    if (err) return clear_entry(out, err);
    if (block[156] != '0' && block[156] != 0) return clear_entry(out, ZTARPACK_ERR_FORMAT);
    return ZTARPACK_OK;
}


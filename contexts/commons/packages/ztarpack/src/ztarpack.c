/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztarpack/ztarpack.h"

#include <stdint.h>
#include <string.h>

unsigned ztarpack_value(unsigned x)
{
    return x;
}

static int region_alias(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x, y;
    if (!a || !b || !an || !bn) return 0;
    x = (uintptr_t)a;
    y = (uintptr_t)b;
    if (an > SIZE_MAX - x || bn > SIZE_MAX - y) return 1;
    return x < y + bn && y < x + an;
}

static int all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static int padded(uint64_t n, size_t *out)
{
    uint64_t rem, pad;
    if (n > SIZE_MAX) return ZTARPACK_ERR_RANGE;
    rem = n & 511u;
    pad = rem ? n + 512u - rem : n;
    if (pad < n) return ZTARPACK_ERR_RANGE;
    *out = (size_t)pad;
    return ZTARPACK_OK;
}

static int vet_one(const ztarpack_file *file, uint32_t flags)
{
    uint8_t block[ZTARPACK_BLOCK];
    if (!file->path) return ZTARPACK_ERR_ARG;
    if (file->size && !file->data) return ZTARPACK_ERR_ARG;
    return ztarpack_header_write(file, flags, block);
}

static int vet_files(const ztarpack_file *files, size_t n, uint32_t flags)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int err = vet_one(&files[i], flags);
        if (err) return err;
    }
    return ZTARPACK_OK;
}

static void sort_idx(size_t *idx, size_t n, const ztarpack_file *files)
{
    size_t i;
    for (i = 1; i < n; i++) {
        size_t key = idx[i];
        size_t j = i;
        while (j > 0 && strcmp(files[idx[j - 1]].path, files[key].path) > 0) {
            idx[j] = idx[j - 1];
            j--;
        }
        idx[j] = key;
    }
}

static int has_dup(const ztarpack_file *files, const size_t *idx, size_t n)
{
    size_t i;
    for (i = 1; i < n; i++)
        if (strcmp(files[idx[i - 1]].path, files[idx[i]].path) == 0) return 1;
    return 0;
}

static int measure(const ztarpack_file *files, const size_t *idx, size_t n, size_t *out)
{
    size_t i, total = ZTARPACK_TRAILER;
    for (i = 0; i < n; i++) {
        size_t pad = 0;
        int err = padded(files[idx[i]].size, &pad);
        if (err) return err;
        if (total > SIZE_MAX - ZTARPACK_BLOCK - pad) return ZTARPACK_ERR_RANGE;
        total += ZTARPACK_BLOCK + pad;
    }
    *out = total;
    return ZTARPACK_OK;
}

static int out_alias(const ztarpack_file *files, size_t n,
                     const uint8_t *out, size_t cap, const size_t *out_len)
{
    size_t i;
    if (n && region_alias(out, cap, files, n * sizeof *files)) return 1;
    if (region_alias(out, cap, out_len, sizeof *out_len)) return 1;
    for (i = 0; i < n; i++) {
        const ztarpack_file *f = &files[i];
        if (region_alias(out, cap, f->path, strlen(f->path))) return 1;
        if (f->size && region_alias(out, cap, f->data, f->size)) return 1;
    }
    return 0;
}

static int write_member(uint8_t *dst, const ztarpack_file *file, uint32_t flags)
{
    size_t pad = 0;
    int err = ztarpack_header_write(file, flags, dst);
    if (err) return err;
    err = padded(file->size, &pad);
    if (err) return err;
    if (file->size) memcpy(dst + ZTARPACK_BLOCK, file->data, file->size);
    if (pad > file->size) memset(dst + ZTARPACK_BLOCK + file->size, 0, pad - file->size);
    return ZTARPACK_OK;
}

static size_t member_bytes(const ztarpack_file *file)
{
    size_t pad = 0;
    (void)padded(file->size, &pad);
    return ZTARPACK_BLOCK + pad;
}

int ztarpack_pack(const ztarpack_file *files, size_t count, uint32_t flags,
                  uint8_t *out, size_t cap, size_t *out_len)
{
    size_t idx[ZTARPACK_ENTRY_MAX];
    size_t i, total = 0;
    uint8_t *dst;
    int err;
    if (!out || !out_len) return ZTARPACK_ERR_ARG;
    if (count && !files) return ZTARPACK_ERR_ARG;
    if (count > ZTARPACK_ENTRY_MAX) return ZTARPACK_ERR_NOSPACE;
    err = vet_files(files, count, flags);
    if (err) return err;
    if (out_alias(files, count, out, cap, out_len)) return ZTARPACK_ERR_ALIAS;
    for (i = 0; i < count; i++) idx[i] = i;
    sort_idx(idx, count, files);
    if (has_dup(files, idx, count)) return ZTARPACK_ERR_DUP;
    err = measure(files, idx, count, &total);
    if (err) return err;
    if (total > cap) return ZTARPACK_ERR_NOSPACE;
    memset(out, 0, total);
    dst = out;
    for (i = 0; i < count; i++) {
        err = write_member(dst, &files[idx[i]], flags);
        if (err) return err;
        dst += member_bytes(&files[idx[i]]);
    }
    *out_len = total;
    return ZTARPACK_OK;
}

static int seen(const ztarpack_table *index, const char *path)
{
    size_t i;
    for (i = 0; i < index->count; i++)
        if (strcmp(index->entries[i].path, path) == 0) return 1;
    return 0;
}

static int take_file(const uint8_t *bytes, size_t size, size_t *off, ztarpack_table *index)
{
    ztarpack_entry ent;
    size_t pad = 0;
    int err = ztarpack_header_read(bytes + *off, &ent);
    if (err) return err;
    if (index->count == ZTARPACK_ENTRY_MAX) return ZTARPACK_ERR_NOSPACE;
    if (seen(index, ent.path)) return ZTARPACK_ERR_DUP;
    *off += ZTARPACK_BLOCK;
    err = padded(ent.size, &pad);
    if (err) return err;
    if (*off > size || pad > size - *off) return ZTARPACK_ERR_TRUNC;
    if (!all_zero(bytes + *off + (size_t)ent.size, pad - (size_t)ent.size))
        return ZTARPACK_ERR_FORMAT;
    ent.payload = bytes + *off;
    index->entries[index->count++] = ent;
    *off += pad;
    return ZTARPACK_OK;
}

static int end_archive(const uint8_t *bytes, size_t size, size_t off, ztarpack_table *index)
{
    int err = ZTARPACK_OK;
    if (off > size || ZTARPACK_TRAILER > size - off) err = ZTARPACK_ERR_TRUNC;
    else if (!all_zero(bytes + off + ZTARPACK_BLOCK, ZTARPACK_BLOCK)) err = ZTARPACK_ERR_FORMAT;
    else if (off + ZTARPACK_TRAILER != size) err = ZTARPACK_ERR_FORMAT;
    if (err) index->count = 0;
    return err;
}

int ztarpack_index(const uint8_t *bytes, size_t size, ztarpack_table *index)
{
    size_t off = 0;
    int err;
    if (!bytes || !index) return ZTARPACK_ERR_ARG;
    if (region_alias(bytes, size, index, sizeof *index)) return ZTARPACK_ERR_ALIAS;
    memset(index, 0, sizeof *index);
    index->bytes = bytes;
    index->size = size;
    while (off + ZTARPACK_BLOCK <= size) {
        if (all_zero(bytes + off, ZTARPACK_BLOCK))
            return end_archive(bytes, size, off, index);
        err = take_file(bytes, size, &off, index);
        if (err) {
            index->count = 0;
            return err;
        }
    }
    index->count = 0;
    return ZTARPACK_ERR_TRUNC;
}

int ztarpack_extract(const ztarpack_table *index, const char *path,
                     const uint8_t **data, size_t *size)
{
    size_t i;
    if (!index || !path || !data || !size) return ZTARPACK_ERR_ARG;
    if (region_alias(data, sizeof *data, index, sizeof *index)) return ZTARPACK_ERR_ALIAS;
    if (region_alias(size, sizeof *size, index, sizeof *index)) return ZTARPACK_ERR_ALIAS;
    for (i = 0; i < index->count; i++) {
        if (strcmp(index->entries[i].path, path) != 0) continue;
        if (index->entries[i].size > SIZE_MAX) return ZTARPACK_ERR_RANGE;
        *data = index->entries[i].payload;
        *size = (size_t)index->entries[i].size;
        return ZTARPACK_OK;
    }
    return ZTARPACK_ERR_PATH;
}

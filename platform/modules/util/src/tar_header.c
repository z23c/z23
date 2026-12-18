/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Deterministic zero-allocation ustar codec with fail-closed paths. */
#include "util/tar_header.h"
#include <string.h>

#define TAR_OCTAL_MAX UINT64_C(077777777777)

bool zcl_tar_is_zero_block(const uint8_t block[512])
{
    if (!block) return false;
    for (size_t i = 0; i < 512; ++i)
        if (block[i]) return false;
    return true;
}

uint32_t zcl_tar_checksum(const uint8_t block[512])
{
    if (!block) return 0;
    uint32_t sum = 0;
    for (size_t i = 0; i < 512; ++i)
        sum += (i >= 148 && i < 156) ? 32u : block[i];
    return sum;
}

static bool tar_bad_byte(unsigned char c)
{
    return c < 32 || c == 127 || c == '\\' || c == ':';
}

static bool tar_bad_segment(const char *p, size_t n)
{
    if (!n) return true;
    if (p[0] != '.') return false;
    return n == 1 || (n == 2 && p[1] == '.');
}

zcl_tar_err_t zcl_tar_validate_path(const char *path, size_t len)
{
    if (!path) return ZCL_TAR_ERR_INVALID;
    if (!len || len > ZCL_TAR_PATH_MAX) return ZCL_TAR_ERR_UNSAFE_PATH;
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) {
        if (tar_bad_byte((unsigned char)path[i])) return ZCL_TAR_ERR_UNSAFE_PATH;
        if (path[i] != '/') continue;
        if (tar_bad_segment(path + start, i - start)) return ZCL_TAR_ERR_UNSAFE_PATH;
        start = i + 1;
    }
    return tar_bad_segment(path + start, len - start) ? ZCL_TAR_ERR_UNSAFE_PATH : ZCL_TAR_OK;
}

static void tar_octal(uint8_t *p, size_t digits, uint64_t value)
{
    p[digits] = 0;
    while (digits) {
        p[--digits] = (uint8_t)('0' + (value & 7u));
        value >>= 3;
    }
}

static zcl_tar_err_t tar_split(const zcl_tar_entry_t *entry, size_t *split)
{
    *split = 0;
    if (entry->path_len <= 100) return ZCL_TAR_OK;
    for (size_t i = 1; i < entry->path_len; ++i) {
        if (entry->path[i] != '/') continue;
        if (i > 155) break;
        if (entry->path_len - i - 1 <= 100) *split = i;
    }
    return *split ? ZCL_TAR_OK : ZCL_TAR_ERR_RANGE;
}

static zcl_tar_err_t tar_entry_check(const zcl_tar_entry_t *entry)
{
    if (entry->type != ZCL_TAR_TYPE_FILE && entry->type != ZCL_TAR_TYPE_DIR)
        return ZCL_TAR_ERR_UNSUPPORTED;
    if (entry->type == ZCL_TAR_TYPE_DIR && entry->size) return ZCL_TAR_ERR_INVALID;
    if (entry->mode > 07777u) return ZCL_TAR_ERR_RANGE;
    if (entry->size > TAR_OCTAL_MAX || entry->mtime > TAR_OCTAL_MAX) return ZCL_TAR_ERR_RANGE;
    return zcl_tar_validate_path(entry->path, entry->path_len);
}

static void tar_write_fields(const zcl_tar_entry_t *entry, uint8_t *block)
{
    tar_octal(block + 100, 7, entry->mode);
    tar_octal(block + 108, 7, 0);
    tar_octal(block + 116, 7, 0);
    tar_octal(block + 124, 11, entry->size);
    tar_octal(block + 136, 11, entry->mtime);
    block[156] = (uint8_t)entry->type;
    memcpy(block + 257, "ustar\0" "00", 8);
    tar_octal(block + 329, 7, 0);
    tar_octal(block + 337, 7, 0);
    tar_octal(block + 148, 6, zcl_tar_checksum(block));
    block[155] = ' ';
}

zcl_tar_err_t zcl_tar_encode_header(const zcl_tar_entry_t *entry, uint8_t out_block[512])
{
    if (!entry || !out_block) return ZCL_TAR_ERR_INVALID;
    zcl_tar_err_t err = tar_entry_check(entry);
    if (err != ZCL_TAR_OK) return err;
    size_t split;
    err = tar_split(entry, &split);
    if (err != ZCL_TAR_OK) return err;
    memset(out_block, 0, 512);
    size_t name_start = split ? split + 1 : 0;
    memcpy(out_block, entry->path + name_start, entry->path_len - name_start);
    if (split) memcpy(out_block + 345, entry->path, split);
    tar_write_fields(entry, out_block);
    return ZCL_TAR_OK;
}

static bool tar_octal_digit(uint8_t c)
{
    return c >= '0' && c <= '7';
}

static zcl_tar_err_t tar_octal_tail(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (p[i] != 0 && p[i] != ' ') return ZCL_TAR_ERR_SYNTAX;
    return ZCL_TAR_OK;
}

static zcl_tar_err_t tar_parse_octal(const uint8_t *p, size_t n, uint64_t *out)
{
    size_t i = 0;
    uint64_t value = 0;
    while (i < n && p[i] == ' ') ++i;
    size_t first = i;
    while (i < n && tar_octal_digit(p[i])) {
        if (value > (UINT64_MAX - (p[i] - '0')) / 8) return ZCL_TAR_ERR_RANGE;
        value = value * 8 + (p[i++] - '0');
    }
    if (i == first) return ZCL_TAR_ERR_SYNTAX;
    zcl_tar_err_t err = tar_octal_tail(p + i, n - i);
    if (err != ZCL_TAR_OK) return err;
    *out = value;
    return ZCL_TAR_OK;
}

static zcl_tar_err_t tar_check_header(const uint8_t *block)
{
    if (memcmp(block + 257, "ustar\0" "00", 8)) return ZCL_TAR_ERR_SYNTAX;
    uint64_t sum;
    if (tar_parse_octal(block + 148, 8, &sum) != ZCL_TAR_OK) return ZCL_TAR_ERR_CHECKSUM;
    if (sum != zcl_tar_checksum(block)) return ZCL_TAR_ERR_CHECKSUM;
    return ZCL_TAR_OK;
}

static zcl_tar_err_t tar_read_numbers(const uint8_t *block, zcl_tar_entry_t *entry)
{
    uint64_t mode;
    zcl_tar_err_t err = tar_parse_octal(block + 100, 8, &mode);
    if (err != ZCL_TAR_OK) return err;
    if (mode > 07777u) return ZCL_TAR_ERR_RANGE;
    entry->mode = (uint32_t)mode;
    err = tar_parse_octal(block + 124, 12, &entry->size);
    if (err != ZCL_TAR_OK) return err;
    err = tar_parse_octal(block + 136, 12, &entry->mtime);
    if (err != ZCL_TAR_OK) return err;
    if (entry->size > TAR_OCTAL_MAX || entry->mtime > TAR_OCTAL_MAX) return ZCL_TAR_ERR_RANGE;
    return ZCL_TAR_OK;
}

static zcl_tar_err_t tar_read_type(uint8_t flag, zcl_tar_entry_t *entry)
{
    if (flag == 0 || flag == '0') entry->type = ZCL_TAR_TYPE_FILE;
    else if (flag == '5') entry->type = ZCL_TAR_TYPE_DIR;
    else return ZCL_TAR_ERR_UNSUPPORTED;
    if (entry->type == ZCL_TAR_TYPE_DIR && entry->size) return ZCL_TAR_ERR_SYNTAX;
    return ZCL_TAR_OK;
}

static size_t tar_field_len(const uint8_t *field, size_t capacity)
{
    size_t n = 0;
    while (n < capacity && field[n]) ++n;
    return n;
}

static zcl_tar_err_t tar_read_path(const uint8_t *block, zcl_tar_entry_t *entry)
{
    size_t prefix = tar_field_len(block + 345, 155);
    size_t name = tar_field_len(block, 100);
    if (!name) return ZCL_TAR_ERR_UNSAFE_PATH;
    size_t offset = 0;
    if (prefix) {
        memcpy(entry->path, block + 345, prefix);
        entry->path[prefix] = '/';
        offset = prefix + 1;
    }
    memcpy(entry->path + offset, block, name);
    entry->path_len = offset + name;
    if (entry->type == ZCL_TAR_TYPE_DIR && entry->path[entry->path_len - 1] == '/')
        --entry->path_len;
    entry->path[entry->path_len] = 0;
    return zcl_tar_validate_path(entry->path, entry->path_len);
}

static zcl_tar_err_t tar_decode(const uint8_t *block, zcl_tar_entry_t *entry)
{
    zcl_tar_err_t err = tar_check_header(block);
    if (err != ZCL_TAR_OK) return err;
    err = tar_read_numbers(block, entry);
    if (err != ZCL_TAR_OK) return err;
    err = tar_read_type(block[156], entry);
    if (err != ZCL_TAR_OK) return err;
    return tar_read_path(block, entry);
}

zcl_tar_err_t zcl_tar_decode_header(const uint8_t block[512], zcl_tar_entry_t *out)
{
    if (!out) return ZCL_TAR_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    if (!block) return ZCL_TAR_ERR_INVALID;
    if (zcl_tar_is_zero_block(block)) return ZCL_TAR_EOF;
    zcl_tar_entry_t entry = {0};
    zcl_tar_err_t err = tar_decode(block, &entry);
    if (err == ZCL_TAR_OK) *out = entry;
    return err;
}

zcl_tar_err_t zcl_tar_padded_size(uint64_t payload_size, uint64_t *padded_out)
{
    if (!padded_out) return ZCL_TAR_ERR_INVALID;
    *padded_out = 0;
    if (payload_size > UINT64_MAX - 511) return ZCL_TAR_ERR_RANGE;
    *padded_out = (payload_size + 511) & ~UINT64_C(511);
    return ZCL_TAR_OK;
}

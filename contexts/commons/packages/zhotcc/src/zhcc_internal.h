/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHCC_INTERNAL_H
#define ZHCC_INTERNAL_H

#include "zhotcc/zhotcc.h"
#include <string.h>

static inline bool zhcc_target_valid(enum zhcc_target target)
{
    return target == ZHCC_TARGET_LINUX_X64_SO ||
           target == ZHCC_TARGET_WIN64_DLL ||
           target == ZHCC_TARGET_MACOS_DYLIB;
}

static inline bool zhcc_opt_valid(enum zhcc_opt_level opt)
{
    return opt == ZHCC_OPT_O0 || opt == ZHCC_OPT_O1 || opt == ZHCC_OPT_O2;
}

static inline bool zhcc_digest_is_zero(const uint8_t d[ZHCC_DIGEST_LEN])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < ZHCC_DIGEST_LEN; ++i)
        acc |= d[i];
    return acc == 0;
}

static inline void zhcc_put_u16_le(uint8_t *dst, uint16_t v)
{
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void zhcc_put_u32_le(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void zhcc_put_u64_le(uint8_t *dst, uint64_t v)
{
    for (unsigned i = 0; i < 8u; ++i)
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
}

static inline uint16_t zhcc_get_u16_le(const uint8_t *src)
{
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

static inline uint32_t zhcc_get_u32_le(const uint8_t *src)
{
    return (uint32_t)src[0] |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static inline uint64_t zhcc_get_u64_le(const uint8_t *src)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8u; ++i)
        v |= (uint64_t)src[i] << (i * 8u);
    return v;
}

static inline bool zhcc_add_u64(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a > UINT64_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static inline bool zhcc_is_name_char(unsigned char c)
{
    if (c >= 'a' && c <= 'z')
        return true;
    if (c >= 'A' && c <= 'Z')
        return true;
    if (c >= '0' && c <= '9')
        return true;
    return c == '_' || c == '-' || c == '.';
}

static inline bool zhcc_trailing_zero(const char name[ZHCC_MODULE_NAME_MAX],
                                      size_t from)
{
    for (size_t i = from; i < ZHCC_MODULE_NAME_MAX; ++i) {
        if (name[i] != '\0')
            return false;
    }
    return true;
}

static inline bool zhcc_module_name_valid(const char name[ZHCC_MODULE_NAME_MAX])
{
    size_t len = 0;
    while (len < ZHCC_MODULE_NAME_MAX && name[len] != '\0') {
        if (!zhcc_is_name_char((unsigned char)name[len]))
            return false;
        if (len > 0 && name[len - 1u] == '.' && name[len] == '.')
            return false;
        len++;
    }
    if (len == 0 || len == ZHCC_MODULE_NAME_MAX)
        return false;
    if (len == 1u && name[0] == '.')
        return false;
    /* Canonical wire rule: every trailing byte after NUL must be zero. */
    return zhcc_trailing_zero(name, len);
}

static inline void zhcc_fold_u64(struct zcontract_digest *d, uint64_t v)
{
    uint8_t buf[8];
    zhcc_put_u64_le(buf, v);
    (void)zcontract_digest_update(d, buf, sizeof(buf));
}

#endif

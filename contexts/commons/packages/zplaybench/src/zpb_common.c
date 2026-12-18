/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpb_internal.h"

#include <string.h>

static bool name_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

bool zpb_stored_name_ok(const char name[ZPLAYBENCH_NAME_CAP])
{
    if (!name || !name[0])
        return false;
    for (size_t i = 0; i < ZPLAYBENCH_NAME_CAP; ++i) {
        if (!name[i])
            return i != 0;
        if (!name_char(name[i]))
            return false;
    }
    return false;
}

bool zpb_name_copy(char dst[ZPLAYBENCH_NAME_CAP], const char *src)
{
    if (!dst || !zpb_stored_name_ok(src))
        return false;
    size_t n = strlen(src);
    memcpy(dst, src, n + 1);
    if (n + 1 < ZPLAYBENCH_NAME_CAP)
        memset(dst + n + 1, 0, ZPLAYBENCH_NAME_CAP - n - 1);
    return true;
}

bool zpb_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    if (!a || !b || !a_size || !b_size)
        return false;
    uintptr_t ap = (uintptr_t)a;
    uintptr_t bp = (uintptr_t)b;
    return ap <= bp ? bp - ap < (uintptr_t)a_size
                    : ap - bp < (uintptr_t)b_size;
}

uint64_t zpb_hash_bytes(uint64_t state, const void *bytes, size_t size)
{
    const unsigned char *p = bytes;
    if (!p && size)
        return 0;
    for (size_t i = 0; i < size; ++i) {
        state ^= p[i];
        state *= UINT64_C(1099511628211);
    }
    return state;
}

uint64_t zpb_hash_u64(uint64_t state, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        state ^= (unsigned char)(value >> (8 * i));
        state *= UINT64_C(1099511628211);
    }
    return state;
}

uint64_t zpb_hash_name(uint64_t state, const char *name)
{
    size_t n = strlen(name);
    state = zpb_hash_u64(state, n);
    return zpb_hash_bytes(state, name, n);
}

bool zplaybench_profile_hz(struct zpb_profile *out, const char *name,
                           uint32_t refresh_hz)
{
    if (!out || !refresh_hz)
        return false;
    struct zpb_profile result = {0};
    uint64_t rounded = (UINT64_C(100000) + refresh_hz / 2u) / refresh_hz;
    result.budget_us = rounded * 10u;
    if (!result.budget_us || !zpb_name_copy(result.name, name))
        return false;
    *out = result;
    return true;
}

bool zplaybench_duration_us(double value, uint64_t *out)
{
    if (!out || !(value >= 0.0) || !(value < 0x1p64))
        return false;
    *out = (uint64_t)value;
    return true;
}

const char *zplaybench_verdict_name(enum zpb_verdict_level level)
{
    static const char *const names[] = {"PASS", "WARN", "FAIL"};
    return level >= ZPB_PASS && level <= ZPB_FAIL ? names[level] : "INVALID";
}

const char *zplaybench_reason_name(enum zpb_reason_code code)
{
    static const char *const names[] = {
        "none", "profile_mismatch", "scenario_mismatch", "p95_budget",
        "p95_regression", "vram_ceiling", "vram_regression",
        "streaming_stalls", "hitch_regression", "state_digest",
        "ram_regression"
    };
    unsigned count = (unsigned)(sizeof names / sizeof names[0]);
    return (unsigned)code < count ? names[code] : "unknown";
}

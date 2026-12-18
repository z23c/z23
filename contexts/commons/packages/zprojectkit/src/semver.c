/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

typedef struct zpk_version {
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
} zpk_version;

static bool component(const char **cursor, uint32_t *out)
{
    const char *p = *cursor;
    if (*p < '0' || *p > '9' || (p[0] == '0' && p[1] >= '0' && p[1] <= '9'))
        return false;
    uint32_t value = 0;
    while (*p >= '0' && *p <= '9') {
        unsigned digit = (unsigned)(*p - '0');
        if (value > (UINT32_MAX - digit) / 10u)
            return false;
        value = value * 10u + digit;
        ++p;
    }
    *cursor = p;
    *out = value;
    return true;
}

static bool version(const char **cursor, zpk_version *out)
{
    return component(cursor, &out->major) && *(*cursor)++ == '.' &&
           component(cursor, &out->minor) && *(*cursor)++ == '.' &&
           component(cursor, &out->patch);
}

static int compare(zpk_version a, zpk_version b)
{
    if (a.major != b.major)
        return a.major < b.major ? -1 : 1;
    if (a.minor != b.minor)
        return a.minor < b.minor ? -1 : 1;
    if (a.patch != b.patch)
        return a.patch < b.patch ? -1 : 1;
    return 0;
}

static bool bounded_range(const char *cursor)
{
    zpk_version lower, upper;
    if (!version(&cursor, &lower) || cursor[0] != ' ' || cursor[1] != '<')
        return false;
    cursor += 2;
    return version(&cursor, &upper) && !*cursor && compare(lower, upper) < 0;
}

bool zpk_semver_range_valid(const char *range)
{
    if (!zpk_text_valid(range, ZPK_SEMVER_BYTES, false))
        return false;
    const char *cursor = range;
    zpk_version parsed;
    if (*cursor == '^' || *cursor == '~') {
        ++cursor;
        return version(&cursor, &parsed) && !*cursor;
    }
    if (cursor[0] == '>' && cursor[1] == '=')
        return bounded_range(cursor + 2);
    return version(&cursor, &parsed) && !*cursor;
}

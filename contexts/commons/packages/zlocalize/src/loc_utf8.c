/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zlocalize: strict RFC 3629 decoding and approximate text measurement.
 */
#include "zloc_internal.h"

typedef struct {
    uint32_t lo;
    uint32_t hi;
} zloc_range;

/* Sequence length for a lead byte and the legal range of the second byte
 * (Unicode table 3-7). The narrowed ranges reject overlong forms,
 * surrogates, and values above U+10FFFF. Returns 0 for an illegal lead. */
static size_t lead_info(unsigned char lead, zloc_range *second)
{
    *second = (zloc_range){0x80, 0xBF};
    if (lead < 0x80)
        return 1;
    if (lead < 0xC2 || lead > 0xF4)
        return 0;
    if (lead < 0xE0)
        return 2;
    if (lead < 0xF0) {
        if (lead == 0xE0)
            second->lo = 0xA0;
        if (lead == 0xED)
            second->hi = 0x9F;
        return 3;
    }
    if (lead == 0xF0)
        second->lo = 0x90;
    if (lead == 0xF4)
        second->hi = 0x8F;
    return 4;
}

zloc_status zloc_utf8_next(const char *s, size_t len, size_t *pos,
                           uint32_t *codepoint)
{
    if (!s || !pos || !codepoint || *pos >= len)
        return ZLOC_E_ARG;
    const unsigned char *p = (const unsigned char *)s + *pos;
    zloc_range range;
    size_t n = lead_info(p[0], &range);
    if (n == 0 || n > len - *pos)
        return ZLOC_E_UTF8;
    uint32_t cp = n == 1 ? p[0] : (uint32_t)p[0] & (0x7Fu >> n);
    for (size_t i = 1; i < n; i++) {
        if (p[i] < range.lo || p[i] > range.hi)
            return ZLOC_E_UTF8;
        cp = (cp << 6) | (p[i] & 0x3Fu);
        range = (zloc_range){0x80, 0xBF};
    }
    *codepoint = cp;
    *pos += n;
    return ZLOC_OK;
}

zloc_status zloc_utf8_validate(const char *s, size_t len)
{
    if (!s)
        return len == 0 ? ZLOC_OK : ZLOC_E_ARG;
    size_t pos = 0;
    uint32_t cp;
    while (pos < len) {
        zloc_status st = zloc_utf8_next(s, len, &pos, &cp);
        if (st != ZLOC_OK)
            return st;
    }
    return ZLOC_OK;
}

static bool in_ranges(uint32_t cp, const zloc_range *r, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (cp >= r[i].lo && cp <= r[i].hi)
            return true;
    return false;
}

/* Marks and joiners that extend the preceding cluster. */
static bool is_extend(uint32_t cp)
{
    static const zloc_range r[] = {
        {0x0300, 0x036F}, {0x0483, 0x0489}, {0x0591, 0x05BD},
        {0x0610, 0x061A}, {0x064B, 0x065F}, {0x0900, 0x0902},
        {0x093C, 0x093C}, {0x0941, 0x0948}, {0x094D, 0x094D},
        {0x0E31, 0x0E31}, {0x0E34, 0x0E3A}, {0x0E47, 0x0E4E},
        {0x1AB0, 0x1AFF}, {0x1DC0, 0x1DFF}, {0x200C, 0x200D},
        {0x20D0, 0x20FF}, {0x3099, 0x309A}, {0xFE00, 0xFE0F},
        {0xFE20, 0xFE2F}, {0x1F3FB, 0x1F3FF}, {0xE0020, 0xE007F},
        {0xE0100, 0xE01EF}
    };
    return in_ranges(cp, r, sizeof r / sizeof r[0]);
}

static bool is_wide(uint32_t cp)
{
    static const zloc_range r[] = {
        {0x1100, 0x115F}, {0x2E80, 0x303E}, {0x3041, 0x33FF},
        {0x3400, 0x4DBF}, {0x4E00, 0x9FFF}, {0xA000, 0xA4CF},
        {0xAC00, 0xD7A3}, {0xF900, 0xFAFF}, {0xFE30, 0xFE4F},
        {0xFF00, 0xFF60}, {0xFFE0, 0xFFE6}, {0x1F1E6, 0x1F1FF},
        {0x1F300, 0x1F64F}, {0x1F680, 0x1F6FF}, {0x1F900, 0x1F9FF},
        {0x1FA70, 0x1FAFF}, {0x20000, 0x3FFFD}
    };
    return in_ranges(cp, r, sizeof r / sizeof r[0]);
}

static bool is_control(uint32_t cp)
{
    return cp < 0x20 || (cp >= 0x7F && cp < 0xA0);
}

typedef struct {
    uint32_t prev;
    size_t indicators; /* regional indicators in the current run */
    bool started;
} zloc_cluster;

/* True when cp continues the cluster that ended with state->prev. */
static bool joins(const zloc_cluster *state, uint32_t cp)
{
    if (!state->started)
        return false;
    if (state->prev == '\r' && cp == '\n')
        return true;
    if (is_control(state->prev) || is_control(cp))
        return false;
    if (is_extend(cp) || state->prev == 0x200D)
        return true;
    bool indicator = cp >= 0x1F1E6 && cp <= 0x1F1FF;
    return indicator && state->indicators % 2 == 1;
}

static void measure_one(zloc_cluster *state, uint32_t cp, zloc_measure *m)
{
    m->codepoints++;
    if (!joins(state, cp)) {
        m->graphemes++;
        if (!is_control(cp) && !is_extend(cp))
            m->columns += is_wide(cp) ? 2u : 1u;
    }
    bool indicator = cp >= 0x1F1E6 && cp <= 0x1F1FF;
    state->indicators = indicator ? state->indicators + 1 : 0;
    state->prev = cp;
    state->started = true;
}

zloc_status zloc_utf8_measure(const char *s, size_t len, zloc_measure *out)
{
    if (!out || (!s && len != 0))
        return ZLOC_E_ARG;
    zloc_measure m = {0};
    zloc_cluster state = {0};
    size_t pos = 0;
    while (pos < len) {
        uint32_t cp;
        zloc_status st = zloc_utf8_next(s, len, &pos, &cp);
        if (st != ZLOC_OK)
            return st;
        measure_one(&state, cp, &m);
    }
    *out = m;
    return ZLOC_OK;
}

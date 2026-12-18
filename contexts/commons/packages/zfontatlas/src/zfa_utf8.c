/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfontatlas/zfontatlas.h"

static int bytes_ok(const uint8_t *s, uint32_t n, uint32_t i, uint32_t need)
{
    if (need < 2 || i > n || need > n - i)
        return 0;
    for (uint32_t k = 1; k < need; k++) {
        if ((s[i + k] & 0xC0u) != 0x80u)
            return 0;
    }
    return 1;
}

static int lead3(uint8_t a, uint8_t b)
{
    if (a == 0xE0u)
        return b >= 0xA0u && b <= 0xBFu;
    if (a == 0xEDu)
        return b >= 0x80u && b <= 0x9Fu;
    return a >= 0xE1u && a <= 0xEFu && (b & 0xC0u) == 0x80u;
}

static int lead4(uint8_t a, uint8_t b)
{
    if (a == 0xF0u)
        return b >= 0x90u && b <= 0xBFu;
    if (a == 0xF4u)
        return b >= 0x80u && b <= 0x8Fu;
    return a >= 0xF1u && a <= 0xF3u && (b & 0xC0u) == 0x80u;
}

static int lead_ok(const uint8_t *s, uint32_t need)
{
    uint8_t a = s[0];
    uint8_t b = s[1];
    if (need == 2)
        return a >= 0xC2u && a <= 0xDFu;
    if (need == 3)
        return lead3(a, b);
    if (need == 4)
        return lead4(a, b);
    return 0;
}

static uint32_t assemble(const uint8_t *s, uint32_t need)
{
    uint32_t cp = s[0] & (need == 2 ? 0x1Fu : (need == 3 ? 0x0Fu : 0x07u));
    for (uint32_t k = 1; k < need; k++)
        cp = (cp << 6) | (uint32_t)(s[k] & 0x3Fu);
    return cp;
}

static uint32_t need_of(uint8_t a)
{
    if (a >= 0xC2u && a <= 0xDFu)
        return 2;
    if (a >= 0xE0u && a <= 0xEFu)
        return 3;
    if (a >= 0xF0u && a <= 0xF4u)
        return 4;
    return 0;
}

static void put_bad(uint32_t *cp, uint32_t *adv)
{
    *cp = ZFA_REPLACEMENT_CP;
    *adv = 1;
}

int zfa_utf8_next(const uint8_t *s, uint32_t n, uint32_t index,
                  uint32_t *cp, uint32_t *adv)
{
    uint8_t a;
    uint32_t need;
    if (!s || !cp || !adv)
        return ZFA_ERR_NULL;
    if (index > n)
        return ZFA_ERR_RANGE;
    if (index == n) {
        *cp = 0;
        *adv = 0;
        return ZFA_OK;
    }
    a = s[index];
    if (a < 0x80u) {
        *cp = a;
        *adv = 1;
        return ZFA_OK;
    }
    need = need_of(a);
    if (need == 0 || !bytes_ok(s, n, index, need) || !lead_ok(s + index, need)) {
        put_bad(cp, adv);
        return ZFA_OK;
    }
    *cp = assemble(s + index, need);
    *adv = need;
    return ZFA_OK;
}

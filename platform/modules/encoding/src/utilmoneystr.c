/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "encoding/utilmoneystr.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void FormatMoney(CAmount n, char *out, size_t out_size)
{
    if (!out || out_size == 0) return;
    uint64_t n_abs = n < 0 ? (uint64_t)(-(n + 1)) + 1 : (uint64_t)n;
    uint64_t quotient = n_abs / COIN;
    uint64_t remainder = n_abs % COIN;

    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%llu.%08llu",
                       (unsigned long long)quotient, (unsigned long long)remainder);
    if (len < 0 || (size_t)len >= sizeof(buf)) { out[0] = '\0'; return; }

    while (len > 1 && buf[len - 1] == '0' && buf[len - 2] != '.')
        len--;
    buf[len] = '\0';

    int written = snprintf(out, out_size, n < 0 ? "-%s" : "%s", buf);
    if (written < 0) out[0] = '\0';
    else if ((size_t)written >= out_size) out[out_size - 1] = '\0';
}

static int64_t parse_money_fraction(const char **cursor)
{
    int64_t units = 0, mult = CENT * 10;
    while (isdigit((unsigned char)**cursor) && mult > 0) {
        units += mult * (*(*cursor)++ - '0');
        mult /= 10;
    }
    return units;
}

static bool money_trailing_space(const char *p)
{
    for (; *p; p++)
        if (!isspace((unsigned char)*p)) return false;
    return true;
}

bool ParseMoney(const char *pszIn, CAmount *nRet)
{
    if (!pszIn || !nRet) return false;
    int64_t nUnits = 0;
    const char *p = pszIn;
    while (isspace((unsigned char)*p))
        p++;

    char whole[32];
    int whole_len = 0;
    for (; *p; p++) {
        if (*p == '.') {
            p++;
            nUnits = parse_money_fraction(&p);
            break;
        }
        if (isspace((unsigned char)*p))
            break;
        if (!isdigit((unsigned char)*p))
            return false;
        if (whole_len < 31)
            whole[whole_len++] = *p;
    }
    whole[whole_len] = '\0';

    if (!money_trailing_space(p)) return false;
    if (whole_len > 10)
        return false;
    int64_t nWhole = strtoll(whole, NULL, 10);
    *nRet = nWhole * COIN + nUnits;
    return true;
}

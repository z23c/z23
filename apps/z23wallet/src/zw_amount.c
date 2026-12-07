/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exact integer-zatoshi amounts. Decimal text is parsed exactly;
 * JSON reals are converted once with llround after a MAX_MONEY bound check
 * (exact because 21e14 < 2^53). Doubles never reach display or decisions. */
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zw.h"
#include "zw_node_tiles.h"
#include "zw_send.h"
#include "../../z23android/payment_code.h"

/* Digits at s[*i..]: accumulate into *v (bounded by max) and return the count,
 * or -1 on overflow or when more than maxn digits (maxn < 0: unlimited). */
static int take_digits(const char *s, size_t len, size_t *i, int64_t *v, int64_t max, int maxn)
{
    int n = 0;
    while (*i < len && s[*i] >= '0' && s[*i] <= '9') {
        if (maxn >= 0 && n >= maxn) return -1;
        *v = *v * 10 + (s[*i] - '0');
        if (*v > max) return -1;
        n++;
        (*i)++;
    }
    return n;
}

static bool parse_amount(const char *s, size_t len, int64_t *zat, bool form)
{
    if (!s || !len || len > 32) return false;
    int64_t whole = 0, frac = 0;
    size_t i = 0;
    int nw = take_digits(s, len, &i, &whole, ZW_MAX_MONEY / 100000000, form ? 8 : -1), nf = 0;
    if (nw < 0) return false;
    if (i < len && s[i] == '.') {
        i++;
        nf = take_digits(s, len, &i, &frac, INT64_MAX, 8);
        if (nf < 0) return false;
    }
    if (i != len || (!form && nw == 0 && nf == 0)) return false;
    for (int k = nf; k < 8; k++) frac *= 10;
    int64_t v = whole * 100000000 + frac;
    if (v > ZW_MAX_MONEY) return false;
    *zat = v;
    return true;
}

bool zw_amount_parse(const char *s, size_t len, int64_t *zat)
{
    return parse_amount(s, len, zat, false);
}

enum zw_amt zw_amount_text(const char *s, int64_t *zat)
{
    const char *text;
    size_t len = zw_trimmed(s, &text);
    *zat = 0;
    if (!len) return ZW_AMT_EMPTY;
    if (!parse_amount(text, len, zat, true)) return ZW_AMT_BAD;
    return *zat ? ZW_AMT_OK : ZW_AMT_ZERO;
}

bool zw_amount_from_json(const struct json_value *v, int64_t *zat)
{
    if (!v || !zat) return false;
    if (v->type == JSON_INT) {
        if (v->val.i < 0 || v->val.i > ZW_MAX_MONEY) return false;
        *zat = v->val.i;
        return true;
    }
    if (v->type == JSON_REAL) {
        double d = v->val.d;
        if (!(d >= 0.0) || d > 21000000.0) return false;
        *zat = (int64_t)llround(d * 1e8);
        return *zat <= ZW_MAX_MONEY;
    }
    if (v->type == JSON_STR && v->val.s) return zw_amount_parse(v->val.s, strlen(v->val.s), zat);
    return false;
}

/* Settings::getDecimalString + getZCLDisplayFormat: 8 decimals with trailing
 * zeros (and then a trailing ".") stripped, no grouping, "-0" is "0". */
static size_t amount_format(int64_t zat, char *buf, size_t cap, const char *unit)
{
    if (!cap) return 0;
    bool neg = zat < 0;
    uint64_t u = neg ? (uint64_t)(-(zat + 1)) + 1u : (uint64_t)zat;
    char amount[32];
    if (!zapp_zat_format(u, amount, sizeof(amount))) return 0;
    int n = snprintf(buf, cap, "%s%s%s", neg ? "-" : "", amount, unit);
    return n < 0 ? 0 : (size_t)n;
}

size_t zw_amount_format_net(int64_t zat, char *buf, size_t cap, bool testnet)
{
    return amount_format(zat, buf, cap, testnet ? " ZCT" : " ZCL");
}

void zw_decimal(int64_t zat, char *buf, size_t cap)
{
    (void)amount_format(zat, buf, cap, "");
}

void zw_money(int64_t zat, bool testnet, char *buf, size_t cap)
{
    (void)zw_amount_format_net(zat, buf, cap, testnet);
}

size_t zw_amount_format(int64_t zat, char *buf, size_t cap, bool unit)
{
    size_t n = zw_amount_format_net(zat, buf, cap, false);
    if (!unit && n >= 4 && n < cap) {
        buf[n - 4] = 0;
        n -= 4;
    }
    return n;
}

void zw_fmt_int(int64_t v, char *buf, size_t cap)
{
    char out[32];
    char *p = out + sizeof(out) - 1;
    *p = 0;
    uint64_t u = v < 0 ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
    unsigned group = 0;
    do {
        *--p = (char)('0' + u % 10u);
        u /= 10u;
        if (++group == 3 && u) { *--p = ','; group = 0; }
    } while (u);
    if (v < 0) *--p = '-';
    zw_copy(buf, cap, p);
}

/* SyncState::formatAge. */
static void format_age(int64_t seconds, char *buf, size_t cap, bool node)
{
    if (seconds < 0) seconds = 0;
    if (!node && seconds >= 400 * 86400) {
        const int year = 365 * 86400;
        int64_t tenths = (seconds / year) * 10 + (seconds % year * 10 + year / 2) / year;
        snprintf(buf, cap, "%lld.%lld years", (long long)(tenths / 10), (long long)(tenths % 10));
        return;
    }
    int64_t unit = 1;
    const char *label = "s";
    if (seconds >= (node ? 48 : 36) * 3600) { unit = 86400; label = "days"; }
    else if (seconds >= 5400) { unit = 3600; label = "h"; }
    else if (seconds >= 90) { unit = 60; label = "min"; }
    int64_t rounded = seconds / unit + (seconds % unit > (unit - 1) / 2);
    snprintf(buf, cap, "%lld %s%s", (long long)rounded, label, node ? " ago" : "");
}

void zw_fmt_age(int64_t seconds, char *buf, size_t cap) { format_age(seconds, buf, cap, false); }
void zw_node_format_age(int64_t seconds, char *buf, size_t cap) { format_age(seconds, buf, cap, true); }

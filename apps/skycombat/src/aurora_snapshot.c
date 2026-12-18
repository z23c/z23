/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/aurora_snapshot.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A closed grammar: no recursive skip, unknown keys or duplicate members.
 * All accepted strings (including decoded escapes) are printable ASCII. */
typedef struct { const char *p, *end; } cursor;

static void whitespace(cursor *c)
{
    while (c->p < c->end && *c->p && strchr(" \t\r\n", *c->p)) ++c->p;
}

static bool take(cursor *c, char ch)
{
    whitespace(c);
    if (c->p == c->end || *c->p != ch) return false;
    ++c->p;
    return true;
}

static bool literal(cursor *c, const char *word)
{
    size_t n = strlen(word);
    if ((size_t)(c->end - c->p) < n || memcmp(c->p, word, n)) return false;
    c->p += n;
    return true;
}

static bool string(cursor *c, char out[static 33])
{
    if (!take(c, '"')) return false;
    size_t n = 0;
    while (c->p < c->end) {
        int ch = *c->p++;
        if (ch == '"') {
            out[n] = 0;
            return true;
        }
        if (ch == '\\') {
            if (!literal(c, "u") || c->end - c->p < 4) return false;
            ch = 0;
            for (int i = 0; i < 4; ++i) {
                int a = *c->p++;
                if (a >= 'a' && a <= 'f') a -= 32;
                const char *hex = "0123456789ABCDEF";
                const char *digit = a ? strchr(hex, a) : NULL;
                if (!digit) return false;
                ch = ch * 16 + (int)(digit - hex);
            }
        }
        if (n == 32 || ch < 32 || ch > 126) return false;
        out[n++] = (char)ch;
    }
    return false;
}

static bool digit(cursor *c)
{
    return c->p < c->end && *c->p >= '0' && *c->p <= '9';
}

/* Normalize to integer digits and a decimal exponent. This also makes
 * conversion independent of LC_NUMERIC and checks bounds before rounding. */
static bool mantissa(cursor *c, char *digits, int *length, int *power)
{
    int n = 0, scale = 0;
    if (!digit(c)) return false;
    bool zero = *c->p == '0';
    do {
        if (n == 64) return false;
        digits[n++] = *c->p++;
    } while (!zero && digit(c));
    if (literal(c, ".")) {
        if (!digit(c)) return false;
        do {
            if (n == 64) return false;
            digits[n++] = *c->p++;
            --scale;
        } while (digit(c));
    }
    *length = n;
    *power = scale;
    return true;
}

static bool read_exponent(cursor *c, int *scale)
{
    int exponent = 0;
    if (literal(c, "e") || literal(c, "E")) {
        bool negative = literal(c, "-");
        if (!negative) literal(c, "+");
        if (!digit(c)) return false;
        do {
            if (exponent > 1000) return false;
            exponent = exponent * 10 + *c->p++ - '0';
        } while (digit(c));
        *scale += negative ? -exponent : exponent;
    }
    return true;
}

static bool number(cursor *c, bool whole, bool pct, double *out)
{
    char digits[80];
    int n, scale;
    if (!mantissa(c, digits, &n, &scale) || !read_exponent(c, &scale)) return false;
    while (n && digits[n-1] == '0') { --n; ++scale; }
    if (!n) { *out = 0; return true; }
    int first = 0;
    while (digits[first] == '0') ++first;
    int positions = n - first + scale, limit = pct ? 3 : 13;
    if ((whole && scale < 0) || positions > limit ||
        (positions == limit && (n - first != 1 || digits[first] != '1'))) return false;
    snprintf(digits + n, sizeof digits - (size_t)n, "e%d", scale);
    *out = strtod(digits, NULL);
    return *out > 0 && isfinite(*out);
}

static bool utc_shape(const char *t)
{
    const char *fmt = "0000-00-00T00:00:00";
    if (strlen(t) < 20) return false;
    for (int i = 0; i < 19; ++i)
        if (fmt[i] == '0' ? (t[i] < '0' || t[i] > '9') : t[i] != fmt[i]) return false;
    const char *end = t + 19;
    if (*end == '.') {
        ++end;
        size_t len = strspn(end, "0123456789");
        if (!len) return false;
        end += len;
    }
    return !strcmp(end, "Z");
}

static bool timestamp(aurora_snapshot *s, const char *t)
{
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (!utc_shape(t)) return false;
    int year = atoi(t), month = atoi(t+5), day = atoi(t+8);
    int h = atoi(t+11), m = atoi(t+14), sec = atoi(t+17);
    bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if (!year || !month || month > 12 || !day ||
        day > days[month-1] + (month == 2 && leap) || h > 23 || m > 59 || sec > 59)
        return false;
    int y = year - 1;
    int64_t d = 365*y + y/4 - y/100 + y/400 - 719162 + day - 1;
    for (int i = 1; i < month; ++i) d += days[i-1] + (i == 2 && leap);
    s->observed_sec = d*86400 + h*3600 + m*60 + sec;
    s->timestamped = true;
    return true;
}

enum group { ROOT, CHAIN, NETWORK, FLEET, DEV, HOST };
static const char *const keys[][6] = {
    [ROOT] = {"mode","observedAt","zclassic","network","fleet","dev"},
    [CHAIN] = {"height","tipAgeSeconds","synced"},
    [NETWORK] = {"inbound","outbound","p95ms","rxMiBps"},
    [DEV] = {"landed","ci","waiting","firstPassPct"},
    [HOST] = {"label","online","cpuPct"}
};

static bool metric(cursor *c, aurora_reading *r, bool boolean, bool whole, bool pct)
{
    if (literal(c, "null")) return true;
    r->source = AURORA_IMPORTED; /* resolved after mode, independent of key order */
    if (!boolean) return number(c, whole, pct, &r->value);
    if (literal(c, "true")) { r->value = 1; return true; }
    return literal(c, "false");
}

static bool object(cursor *c, aurora_snapshot *s, enum group g, int host);

static bool fleet(cursor *c, aurora_snapshot *s)
{
    if (!take(c, '[')) return false;
    int n = 0;
    if (!take(c, ']')) {
        do {
            if (n == 4 || !object(c, s, HOST, n++)) return false;
        } while (take(c, ','));
        if (!take(c, ']')) return false;
    }
    s->fields[AU_TOTAL] = (aurora_reading){n, AURORA_IMPORTED};
    aurora_reading *online = &s->fields[AU_ONLINE];
    online->source = AURORA_IMPORTED;
    for (int i = 0; i < n; ++i) {
        if (!s->fleet[i].online.source) online->source = AURORA_UNAVAILABLE;
        online->value += s->fleet[i].online.value;
    }
    return true;
}

static bool root_member(cursor *c, aurora_snapshot *s, int k)
{
    char str[33];
    static const enum group groups[] = {ROOT,ROOT,CHAIN,NETWORK,FLEET,DEV};
    if (k == 1 && literal(c, "null")) return true;
    if (k >= 2) return groups[k] == FLEET ? fleet(c, s) : object(c, s, groups[k], 0);
    if (!string(c, str)) return false;
    if (k == 1) return timestamp(s, str);
    if (!strcmp(str, "simulation")) s->mode = AURORA_SIMULATION;
    else if (!strcmp(str, "snapshot")) s->mode = AURORA_IMPORTED;
    else return false;
    return true;
}

static bool member(cursor *c, aurora_snapshot *s, enum group g, int host, int k)
{
    if (g == ROOT) return root_member(c, s, k);
    if (g == HOST) {
        aurora_host *h = &s->fleet[host];
        if (k) return metric(c, k == 1 ? &h->online : &h->cpu_pct, k == 1, false, k == 2);
        return string(c, h->label) && h->label[0] &&
            !h->label[strspn(h->label, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ._-")];
    }
    int f = (g == CHAIN ? AU_HEIGHT : g == NETWORK ? AU_IN : AU_LANDED) + k;
    return metric(c, &s->fields[f], f == AU_SYNCED,
                  f == AU_HEIGHT || f == AU_IN || f == AU_OUT ||
                  (f >= AU_LANDED && f <= AU_WAITING), f == AU_PASS_PCT);
}

static bool object(cursor *c, aurora_snapshot *s, enum group g, int host)
{
    if (!take(c, '{')) return false;
    unsigned seen = 0;
    int count = 0;
    while (count < 6 && keys[g][count]) ++count;
    for (int i = 0; i < count; ++i) {
        char key[33];
        if ((i && !take(c, ',')) || !string(c, key) || !take(c, ':')) return false;
        int k = 0;
        while (k < count && strcmp(keys[g][k], key)) ++k;
        if (k == count || (seen & (1u << k))) return false;
        seen |= 1u << k;
        whitespace(c);
        if (!member(c, s, g, host, k)) return false;
    }
    return take(c, '}');
}

static void resolve_sources(aurora_snapshot *s)
{
    aurora_reading *f = s->fields;
    if (f[AU_IN].source && f[AU_OUT].source)
        f[AU_PEERS] = (aurora_reading){f[AU_IN].value + f[AU_OUT].value, s->mode};
    for (int i = 0; i < AU_FIELD_COUNT; ++i)
        if (f[i].source) f[i].source = s->mode;
    for (int i = 0; i < 4; ++i) {
        aurora_host *h = &s->fleet[i];
        if (h->online.source) h->online.source = s->mode;
        if (h->cpu_pct.source) h->cpu_pct.source = s->mode;
    }
}

bool aurora_snapshot_accept(aurora_snapshot *state, const char *json, size_t len)
{
    if (!state || !json || !len || len > 65536) return false;
    cursor c = {json, json + len};
    aurora_snapshot next = {0};
    if (!object(&c, &next, ROOT, 0) || (next.mode == AURORA_IMPORTED && !next.timestamped))
        return false;
    whitespace(&c);
    if (c.p != c.end) return false;
    resolve_sources(&next);
    next.generation = state->generation;
    if (!aurora_snapshot_equal(state, &next)) {
        ++next.generation;
        *state = next;
    }
    return true;
}

aurora_snapshot aurora_snapshot_default_sim(void)
{
    static const char sample[] =
        "{\"mode\":\"simulation\",\"observedAt\":null,"
        "\"zclassic\":{\"height\":3326144,\"tipAgeSeconds\":14,\"synced\":true},"
        "\"network\":{\"inbound\":92,\"outbound\":36,\"p95ms\":42,\"rxMiBps\":18},"
        "\"fleet\":[{\"label\":\"R1\",\"online\":true,\"cpuPct\":54},"
        "{\"label\":\"R2\",\"online\":true,\"cpuPct\":73},"
        "{\"label\":\"MAC\",\"online\":true,\"cpuPct\":32},"
        "{\"label\":\"WINDOWS\",\"online\":true,\"cpuPct\":45}],"
        "\"dev\":{\"landed\":24,\"ci\":8,\"waiting\":12,\"firstPassPct\":94}}";
    aurora_snapshot s = {0};
    aurora_snapshot_accept(&s, sample, sizeof sample - 1);
    return s;
}

aurora_status aurora_snapshot_status(const aurora_snapshot *s, int64_t now)
{
    uint64_t age = s->timestamped && now > s->observed_sec ?
        (uint64_t)now - (uint64_t)s->observed_sec : 0;
    return (aurora_status){age > 60, age, age > 60 ? "STALE SNAPSHOT" :
        s->mode == AURORA_SIMULATION ? "SIMULATION" : "LIVE SNAPSHOT"};
}

void aurora_format(aurora_reading r, char out[static 32])
{
    if (!r.source) { memcpy(out, "unavailable", sizeof "unavailable"); return; }
    char raw[32];
    snprintf(raw, sizeof raw, "%.14g", r.value);
    size_t whole = strspn(raw, "0123456789");
    for (size_t i = 0; raw[i]; ++i) {
        if (i && i < whole && (whole-i)%3 == 0) *out++ = ',';
        *out++ = raw[i];
    }
    *out = 0;
}

static bool same(aurora_reading a, aurora_reading b)
{
    return a.source == b.source && a.value == b.value;
}

/* Compare values, independent of generation and compiler padding. */
bool aurora_snapshot_equal(const aurora_snapshot *a, const aurora_snapshot *b)
{
    if (a->mode != b->mode || a->timestamped != b->timestamped ||
        a->observed_sec != b->observed_sec) return false;
    for (int i = 0; i < AU_FIELD_COUNT; ++i)
        if (!same(a->fields[i], b->fields[i])) return false;
    for (int i = 0; i < 4; ++i) {
        const aurora_host *u = &a->fleet[i], *v = &b->fleet[i];
        if (strcmp(u->label, v->label) || !same(u->online, v->online) ||
            !same(u->cpu_pct, v->cpu_pct)) return false;
    }
    return true;
}

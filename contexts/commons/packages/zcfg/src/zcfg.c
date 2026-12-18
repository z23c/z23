/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcfg/zcfg.h"

#include <errno.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <locale.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool ready(const struct zcg_store *s)
{
    return s && s->entries && s->cap && s->count <= s->cap;
}

bool zcg_store_init(struct zcg_store *s, struct zcg_entry *entries, uint32_t cap)
{
    if (!s) return false;
    *s = (struct zcg_store){0};
    if (!entries || !cap || SIZE_MAX / cap < sizeof *entries) return false;
    *s = (struct zcg_store){.entries = entries, .cap = cap};
    return true;
}

static bool digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool key_ok(const char *key)
{
    if (!key || !*key) return false;
    for (size_t i = 0; i < 32; ++i) {
        char c = key[i];
        if (!c) return true;
        if (!(c >= 'a' && c <= 'z') && !digit(c) && c != '_' && c != '.' && c != '-')
            return false;
    }
    return false;
}

static bool string_ok(const char *v)
{
    if (!v) return false;
    for (size_t i = 0; i < 64; ++i) {
        unsigned char c = (unsigned char)v[i];
        if (!c) return true;
        if (c < 32 || c == 127) return false;
    }
    return false;
}

static struct zcg_entry *lookup(const struct zcg_store *s, const char *key)
{
    if (!ready(s) || !key_ok(key)) return NULL;
    for (uint32_t i = 0; i < s->count; ++i)
        if (!strcmp(key, s->entries[i].key)) return &s->entries[i];
    return NULL;
}

static bool insert(struct zcg_store *s, const char *key, struct zcg_entry entry)
{
    if (!ready(s) || s->count == s->cap || !key_ok(key) || lookup(s, key)) return false;
    memcpy(entry.key, key, strlen(key) + 1);
    s->entries[s->count++] = entry;
    return true;
}

bool zcg_reg_int64(struct zcg_store *s, const char *key, int64_t def, int64_t min_v, int64_t max_v)
{
    if (def < min_v || def > max_v) return false;
    return insert(s, key, (struct zcg_entry){.type = ZCG_INT64, .i_def = def, .i_val = def,
                                           .i_min = min_v, .i_max = max_v});
}

bool zcg_reg_double(struct zcg_store *s, const char *key, double def, double min_v, double max_v)
{
    if (!isfinite(def) || !isfinite(min_v) || !isfinite(max_v) || def < min_v || def > max_v)
        return false;
    return insert(s, key, (struct zcg_entry){.type = ZCG_DOUBLE, .d_def = def, .d_val = def,
                                           .d_min = min_v, .d_max = max_v});
}

bool zcg_reg_bool(struct zcg_store *s, const char *key, bool def)
{
    return insert(s, key, (struct zcg_entry){.type = ZCG_BOOL, .b_val = def, .b_def = def});
}

bool zcg_reg_str(struct zcg_store *s, const char *key, const char *def)
{
    if (!string_ok(def)) return false;
    struct zcg_entry e = {.type = ZCG_STR};
    memcpy(e.s_def, def, strlen(def) + 1);
    memcpy(e.s_val, e.s_def, sizeof e.s_val);
    return insert(s, key, e);
}

static void changed(struct zcg_store *s, struct zcg_entry *e)
{
    e->dirty = true;
    ++e->revision;
    ++s->global_rev;
}

static bool update_int64(struct zcg_store *s, struct zcg_entry *e, int64_t v, bool apply)
{
    if (!e || e->type != ZCG_INT64 || v < e->i_min || v > e->i_max) return false;
    if (apply && e->i_val != v) {
        e->i_val = v;
        changed(s, e);
    }
    return true;
}

bool zcg_set_int64(struct zcg_store *s, const char *key, int64_t v)
{
    return update_int64(s, lookup(s, key), v, true);
}

bool zcg_get_int64(const struct zcg_store *s, const char *key, int64_t *out)
{
    if (!out) return false;
    const struct zcg_entry *e = lookup(s, key);
    bool ok = e && e->type == ZCG_INT64;
    *out = ok ? e->i_val : 0;
    return ok;
}

static bool update_double(struct zcg_store *s, struct zcg_entry *e, double v, bool apply)
{
    if (!e || e->type != ZCG_DOUBLE || !isfinite(v) || v < e->d_min || v > e->d_max) return false;
    if (apply && (e->d_val != v || signbit(e->d_val) != signbit(v))) {
        e->d_val = v;
        changed(s, e);
    }
    return true;
}

bool zcg_set_double(struct zcg_store *s, const char *key, double v)
{
    return update_double(s, lookup(s, key), v, true);
}

bool zcg_get_double(const struct zcg_store *s, const char *key, double *out)
{
    if (!out) return false;
    const struct zcg_entry *e = lookup(s, key);
    bool ok = e && e->type == ZCG_DOUBLE;
    *out = ok ? e->d_val : 0;
    return ok;
}

static bool update_bool(struct zcg_store *s, struct zcg_entry *e, bool v, bool apply)
{
    if (!e || e->type != ZCG_BOOL) return false;
    if (apply && e->b_val != v) {
        e->b_val = v;
        changed(s, e);
    }
    return true;
}

bool zcg_set_bool(struct zcg_store *s, const char *key, bool v)
{
    return update_bool(s, lookup(s, key), v, true);
}

bool zcg_get_bool(const struct zcg_store *s, const char *key, bool *out)
{
    if (!out) return false;
    const struct zcg_entry *e = lookup(s, key);
    bool ok = e && e->type == ZCG_BOOL;
    *out = ok ? e->b_val : 0;
    return ok;
}

static bool update_str(struct zcg_store *s, struct zcg_entry *e, const char *v, bool apply)
{
    if (!e || e->type != ZCG_STR || !string_ok(v)) return false;
    if (apply && strcmp(e->s_val, v)) {
        memmove(e->s_val, v, strlen(v) + 1);
        changed(s, e);
    }
    return true;
}

bool zcg_set_str(struct zcg_store *s, const char *key, const char *v)
{
    return update_str(s, lookup(s, key), v, true);
}

bool zcg_get_str(const struct zcg_store *s, const char *key, char *out, size_t cap)
{
    if (!out || !cap) return false;
    const struct zcg_entry *e = lookup(s, key);
    if (!e || e->type != ZCG_STR || strlen(e->s_val) >= cap) {
        memset(out, 0, cap);
        return false;
    }
    memmove(out, e->s_val, strlen(e->s_val) + 1);
    return true;
}

bool zcg_reset_all(struct zcg_store *s)
{
    if (!ready(s)) return false;
    for (uint32_t i = 0; i < s->count; ++i) {
        struct zcg_entry *e = &s->entries[i];
        switch (e->type) {
        case ZCG_INT64: update_int64(s, e, e->i_def, true); break;
        case ZCG_DOUBLE: update_double(s, e, e->d_def, true); break;
        case ZCG_BOOL: update_bool(s, e, e->b_def, true); break;
        case ZCG_STR: update_str(s, e, e->s_def, true); break;
        default: return false;
        }
    }
    return true;
}

enum { value_cap = 128 };

static bool replace_point(char *buf, size_t cap, const char *from, const char *to)
{
    char *p = strstr(buf, from);
    if (!p) return true;
    size_t a = strlen(from), b = strlen(to);
    if (b >= cap - (strlen(buf) - a)) return false;
    memmove(p + b, p + a, strlen(p + a) + 1);
    memcpy(p, to, b);
    return true;
}

static const char *format_value(const struct zcg_entry *e, char *buf)
{
    int n;
    switch (e->type) {
    case ZCG_INT64: n = snprintf(buf, value_cap, "%" PRId64, e->i_val); break;
    case ZCG_DOUBLE:
        n = snprintf(buf, value_cap, "%.*g", DBL_DECIMAL_DIG, e->d_val);
        if (n <= 0 || n >= value_cap || !replace_point(buf, value_cap, localeconv()->decimal_point, "."))
            return NULL;
        break;
    case ZCG_BOOL: return e->b_val ? "true" : "false";
    case ZCG_STR: return e->s_val;
    default: return NULL;
    }
    return n > 0 && n < value_cap ? buf : NULL;
}

static const struct zcg_entry *successor(const struct zcg_store *s, const char *last)
{
    const struct zcg_entry *next = NULL;
    for (uint32_t i = 0; i < s->count; ++i) {
        const struct zcg_entry *e = &s->entries[i];
        if (strcmp(e->key, last) > 0 && (!next || strcmp(e->key, next->key) < 0))
            next = e;
    }
    return next;
}

bool zcg_serialize(const struct zcg_store *s, char *out_buf, size_t out_cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (out_buf && out_cap) memset(out_buf, 0, out_cap);
    if (!ready(s) || !out_buf || !out_cap || !out_len) return false;
    size_t used = 0;
    const char *last = "";
    for (uint32_t i = 0; i < s->count; ++i) {
        const struct zcg_entry *e = successor(s, last);
        char buf[value_cap];
        const char *v = e ? format_value(e, buf) : NULL;
        if (!v || strlen(e->key) + strlen(v) + 2 >= out_cap - used) {
            memset(out_buf, 0, used);
            return false;
        }
        last = e->key;
        size_t k = strlen(last), n = strlen(v);
        memcpy(out_buf + used, last, k);
        used += k;
        out_buf[used++] = '=';
        memcpy(out_buf + used, v, n);
        used += n;
        out_buf[used++] = '\n';
    }
    *out_len = used;
    return true;
}

static bool decimal(const char *v)
{
    if (*v == '-') ++v;
    if (!digit(*v)) return false;
    while (digit(*v)) ++v;
    if (*v == '.') {
        ++v;
        if (!digit(*v)) return false;
        while (digit(*v)) ++v;
    }
    if (*v == 'e' || *v == 'E') {
        ++v;
        if (*v == '+' || *v == '-') ++v;
        if (!digit(*v)) return false;
        while (digit(*v)) ++v;
    }
    return !*v;
}

static bool parse_int(const char *v, int64_t *out)
{
    const char *p = v + (*v == '-');
    if (!digit(*p)) return false;
    while (digit(*p)) ++p;
    if (*p) return false;
    errno = 0;
    intmax_t n = strtoimax(v, NULL, 10);
    if (errno || n < INT64_MIN || n > INT64_MAX) return false;
    *out = (int64_t)n;
    return true;
}

static bool parse_double(const char *v, double *out)
{
    if (!decimal(v)) return false;
    char local[value_cap + MB_LEN_MAX];
    memcpy(local, v, strlen(v) + 1);
    if (!replace_point(local, sizeof local, ".", localeconv()->decimal_point)) return false;
    char *end;
    errno = 0;
    *out = strtod(local, &end);
    // A representable subnormal can also set ERANGE.
    return !*end && isfinite(*out) && (!errno || (errno == ERANGE && *out != 0 && fabs(*out) <= DBL_MIN));
}

static bool assign(struct zcg_store *s, struct zcg_entry *e, const char *v, bool apply)
{
    int64_t i;
    double d;
    switch (e->type) {
    case ZCG_INT64: return parse_int(v, &i) && update_int64(s, e, i, apply);
    case ZCG_DOUBLE: return parse_double(v, &d) && update_double(s, e, d, apply);
    case ZCG_BOOL:
        if (strcmp(v, "true") && strcmp(v, "false")) return false;
        return update_bool(s, e, *v == 't', apply);
    case ZCG_STR: return update_str(s, e, v, apply);
    default: return false;
    }
}

static bool line(struct zcg_store *s, const char *p, size_t n, bool apply)
{
    if (!n || *p == '#') return true;
    const char *eq = memchr(p, '=', n);
    if (!eq) return false;
    char key[32] = {0}, value[value_cap] = {0};
    size_t k = (size_t)(eq - p), len = n - k - 1;
    if (k >= sizeof key || len >= sizeof value) return false;
    memcpy(key, p, k);
    memcpy(value, eq + 1, len);
    struct zcg_entry *e = lookup(s, key);
    return e && assign(s, e, value, apply);
}

static bool scan(struct zcg_store *s, const char *text, size_t len, bool apply)
{
    while (len) {
        const char *lf = memchr(text, '\n', len);
        size_t n = lf ? (size_t)(lf - text) : len;
        if (!line(s, text, n, apply)) return false;
        if (!lf) break;
        text = lf + 1;
        len -= n + 1;
    }
    return true;
}

bool zcg_apply_text(struct zcg_store *s, const char *text, size_t text_len)
{
    if (!ready(s) || !text || memchr(text, 0, text_len)) return false;
    // Bounds and types are fixed, so validation is independent of earlier writes.
    return scan(s, text, text_len, false) && scan(s, text, text_len, true);
}

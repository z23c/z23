/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private helpers for volunteer contribution JSON schemas. */
#ifndef ZCL_NATIVE_CONTRIB_SCHEMA_PRIV_H
#define ZCL_NATIVE_CONTRIB_SCHEMA_PRIV_H

#include "command/native_contrib_schema.h"
#include "base/hex.h"
#include "json/json.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

static const char k_token[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";

static const char *const k_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};
static const char *const k_diff[] = { "S", "M", "L" };
static const char *const k_exec[] = { "patch-only-offload", "full-local" };
static const char *const k_status[] = { "needs_repair", "rejected", "landed" };
static const char *const k_review[] = { "approve", "reject", "skipped" };

static_assert(sizeof k_token > 1, "token alphabet");
static_assert(sizeof k_areas / sizeof k_areas[0] == ZCL_CONTRIB_AREA_COUNT,
              "area table");
static_assert(sizeof k_diff / sizeof k_diff[0] == ZCL_CONTRIB_DIFF_COUNT,
              "difficulty table");
static_assert(sizeof k_exec / sizeof k_exec[0] == ZCL_CONTRIB_EXEC_COUNT,
              "exec table");
static_assert(sizeof k_status / sizeof k_status[0] == ZCL_CONTRIB_STATUS_COUNT,
              "status table");
static_assert(sizeof k_review / sizeof k_review[0] == ZCL_CONTRIB_REVIEW_COUNT,
              "review table");

static inline bool cs_fail(char *err, size_t cap, const char *why)
{
    size_t n;
    if (!err || !cap) return false;
    n = strlen(why);
    if (n >= cap) n = cap - 1;
    memcpy(err, why, n);
    err[n] = '\0';
    return false;
}

static inline const char *cs_name(int v, const char *const *names, int n)
{
    if (v < 0 || v >= n) return NULL;
    return names[v];
}

static inline bool cs_span(const char *s, size_t min_n, size_t max_n)
{
    size_t n = s ? strlen(s) : 0;
    size_t i;
    if (!s || n < min_n || n > max_n) return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return false;
    }
    return true;
}

static inline bool path_component(const char *s, size_t n)
{
    size_t i;
    if (n == 0) return false;
    if (n == 1 && s[0] == '.') return false;
    if (n == 2 && s[0] == '.' && s[1] == '.') return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return false;
    }
    return true;
}

static inline size_t path_span(const char *path, size_t i, size_t n)
{
    while (i < n && path[i] != '/' && path[i] != '\\') i++;
    return i;
}

static inline bool path_shape(const char *path)
{
    size_t n = strlen(path);
    size_t i = 0;
    if (n == 0 || n > ZCL_CONTRIB_PATH_MAX) return false;
    if (path[0] == '/' || path[0] == '\\') return false;
    while (i < n) {
        size_t end = path_span(path, i, n);
        if (!path_component(path + i, end - i)) return false;
        if (end < n && path[end] == '\\') return false;
        i = end;
        if (i < n) {
            i++;
            if (i == n) return false;
        }
    }
    return true;
}

/* Intake does not name the reducer or the wallet. Job cards still refuse
 * both, without copying the intake prefix table. */
static inline bool path_dir(const char *path, const char *dir)
{
    size_t n = strlen(dir);
    if (strncmp(path, dir, n) == 0) return true;
    if (n && dir[n - 1] == '/' && strlen(path) == n - 1 &&
        strncmp(path, dir, n - 1) == 0)
        return true;
    return false;
}

static inline bool path_custody(const char *path)
{
    if (path_dir(path, "engine/reducer/")) return true;
    if (path_dir(path, "contexts/wallet/")) return true;
    return false;
}

static inline bool focus_ok(const char *s)
{
    return cs_span(s, 1, ZCL_CONTRIB_FOCUS_LEN);
}

static inline bool cs_known(const char *key, const char *const *names, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(key, names[i]) == 0) return true;
    return false;
}

static inline bool cs_dup(const struct json_value *obj)
{
    size_t i, j;
    if (!obj->num_children) return false;
    if (!obj->keys) return true;
    for (i = 0; i < obj->num_children; i++) {
        if (!obj->keys[i]) return true;
        for (j = i + 1; j < obj->num_children; j++)
            if (obj->keys[j] && strcmp(obj->keys[i], obj->keys[j]) == 0)
                return true;
    }
    return false;
}

static inline bool cs_keys(const struct json_value *obj, const char *const *names,
                    size_t n, char *err, size_t cap)
{
    size_t i;
    if (!obj || obj->type != JSON_OBJ) return cs_fail(err, cap, "not_object");
    if (cs_dup(obj)) return cs_fail(err, cap, "duplicate_field");
    for (i = 0; i < obj->num_children; i++) {
        if (!obj->keys || !obj->keys[i] || !cs_known(obj->keys[i], names, n))
            return cs_fail(err, cap, "unknown_field");
    }
    return true;
}

static inline bool cs_hex(const struct json_value *obj, const char *key, char *dst,
                   size_t hex_chars, char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    uint8_t raw[32];
    const char *s;
    if (!v || v->type != JSON_STR || !v->val.s) return cs_fail(err, cap, why);
    s = v->val.s;
    if (hex_chars > 64 || strlen(s) != hex_chars) return cs_fail(err, cap, why);
    if (!zcl_hex_decode_lower(s, raw, hex_chars / 2))
        return cs_fail(err, cap, why);
    memcpy(dst, s, hex_chars + 1);
    return true;
}

static inline bool cs_opt_pub(const struct json_value *obj, const char *key, char *dst,
                       char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    uint8_t raw[32];
    dst[0] = '\0';
    if (!v) return true;
    if (v->type != JSON_STR || !v->val.s) return cs_fail(err, cap, why);
    if (!v->val.s[0]) return true;
    if (!zcl_hex_decode_lower(v->val.s, raw, 32)) return cs_fail(err, cap, why);
    memcpy(dst, v->val.s, 65);
    return true;
}

static inline bool cs_token(const struct json_value *obj, const char *key, char *dst,
                     size_t dst_cap, size_t min_n, size_t max_n,
                     const char *alpha, char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    const char *s;
    size_t n, i;
    if (!v || v->type != JSON_STR || !v->val.s) return cs_fail(err, cap, why);
    s = v->val.s;
    n = strlen(s);
    if (n < min_n || n > max_n || n >= dst_cap) return cs_fail(err, cap, why);
    for (i = 0; i < n; i++)
        if (!strchr(alpha, s[i])) return cs_fail(err, cap, why);
    memcpy(dst, s, n + 1);
    return true;
}

static inline bool cs_enum(const struct json_value *obj, const char *key,
                    const char *const *names, size_t n, int *out,
                    char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    const char *s;
    size_t i;
    if (!v || v->type != JSON_STR || !v->val.s) return cs_fail(err, cap, why);
    s = v->val.s;
    for (i = 0; i < n; i++) {
        if (strcmp(s, names[i]) == 0) {
            *out = (int)i;
            return true;
        }
    }
    return cs_fail(err, cap, why);
}

static inline bool cs_i64(const struct json_value *obj, const char *key,
                   int64_t lo, int64_t hi, int64_t *out,
                   char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_INT) return cs_fail(err, cap, why);
    if (v->val.i < lo || v->val.i > hi) return cs_fail(err, cap, why);
    *out = v->val.i;
    return true;
}

static inline bool cs_int(const struct json_value *obj, const char *key, int *out,
                   int64_t lo, int64_t hi, char *err, size_t cap,
                   const char *why)
{
    int64_t n = 0;
    if (!cs_i64(obj, key, lo, hi, &n, err, cap, why)) return false;
    *out = (int)n;
    return true;
}

static inline bool cs_bool(const struct json_value *obj, const char *key, bool *out,
                    char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_BOOL) return cs_fail(err, cap, why);
    *out = v->val.b;
    return true;
}

static inline bool cs_strs(const struct json_value *obj, const char *key, char *dst,
                    size_t stride, size_t min_n, size_t max_n, size_t *out_n,
                    bool (*ok)(const char *), char *err, size_t cap,
                    const char *why)
{
    const struct json_value *v = json_get(obj, key);
    size_t i;
    if (!v || v->type != JSON_ARR) return cs_fail(err, cap, why);
    if (v->num_children < min_n || v->num_children > max_n)
        return cs_fail(err, cap, why);
    for (i = 0; i < v->num_children; i++) {
        const struct json_value *c = &v->children[i];
        size_t n;
        if (!c || c->type != JSON_STR || !c->val.s || !ok(c->val.s))
            return cs_fail(err, cap, why);
        n = strlen(c->val.s);
        if (n >= stride) return cs_fail(err, cap, why);
        memcpy(dst + i * stride, c->val.s, n + 1);
    }
    *out_n = v->num_children;
    return true;
}

static inline bool cs_areas(const struct json_value *obj, const char *key,
                     enum zcl_contrib_area *dst, size_t min_n, size_t max_n,
                     size_t *out_n, char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    size_t i, j;
    if (!v || v->type != JSON_ARR) return cs_fail(err, cap, why);
    if (v->num_children < min_n || v->num_children > max_n)
        return cs_fail(err, cap, why);
    for (i = 0; i < v->num_children; i++) {
        const struct json_value *c = &v->children[i];
        int area = -1;
        if (!c || c->type != JSON_STR || !c->val.s) return cs_fail(err, cap, why);
        for (j = 0; j < ZCL_CONTRIB_AREA_COUNT; j++)
            if (strcmp(c->val.s, k_areas[j]) == 0) area = (int)j;
        if (area < 0) return cs_fail(err, cap, why);
        for (j = 0; j < i; j++)
            if (dst[j] == (enum zcl_contrib_area)area)
                return cs_fail(err, cap, "duplicate_area");
        dst[i] = (enum zcl_contrib_area)area;
    }
    *out_n = v->num_children;
    return true;
}

static inline bool cs_pubs(const struct json_value *obj, const char *key,
                    char dst[][65], size_t min_n, size_t max_n, size_t *out_n,
                    char *err, size_t cap, const char *why)
{
    const struct json_value *v = json_get(obj, key);
    size_t i, j;
    if (!v || v->type != JSON_ARR) return cs_fail(err, cap, why);
    if (v->num_children < min_n || v->num_children > max_n)
        return cs_fail(err, cap, why);
    for (i = 0; i < v->num_children; i++) {
        const struct json_value *c = &v->children[i];
        uint8_t raw[32];
        if (!c || c->type != JSON_STR || !c->val.s) return cs_fail(err, cap, why);
        if (!zcl_hex_decode_lower(c->val.s, raw, 32)) return cs_fail(err, cap, why);
        for (j = 0; j < i; j++)
            if (strcmp(dst[j], c->val.s) == 0)
                return cs_fail(err, cap, "duplicate_maintainer");
        memcpy(dst[i], c->val.s, 65);
    }
    *out_n = v->num_children;
    return true;
}

static inline bool emit_fail(struct json_value *out)
{
    json_free(out);
    json_init(out);
    return false;
}

static inline bool put_list(struct json_value *obj, const char *key, const char *base,
                     size_t stride, size_t n)
{
    struct json_value arr;
    size_t i;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < n; i++) {
        struct json_value item;
        json_init(&item);
        json_set_str(&item, base + i * stride);
        if (item.type != JSON_STR || !json_push_back(&arr, &item)) {
            json_free(&item);
            json_free(&arr);
            return false;
        }
        json_free(&item);
    }
    if (!json_push_kv(obj, key, &arr)) {
        json_free(&arr);
        return false;
    }
    json_free(&arr);
    return true;
}

static inline bool put_names(struct json_value *obj, const char *key,
                      const int *vals, size_t n, const char *const *names,
                      int nnames)
{
    struct json_value arr;
    size_t i;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < n; i++) {
        struct json_value item;
        const char *name = cs_name(vals[i], names, nnames);
        json_init(&item);
        if (!name) {
            json_free(&arr);
            return false;
        }
        json_set_str(&item, name);
        if (item.type != JSON_STR || !json_push_back(&arr, &item)) {
            json_free(&item);
            json_free(&arr);
            return false;
        }
        json_free(&item);
    }
    if (!json_push_kv(obj, key, &arr)) {
        json_free(&arr);
        return false;
    }
    json_free(&arr);
    return true;
}

static inline int cs_area_index(const char *name, size_t n)
{
    size_t i;
    if (!name) return -1;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        if (strlen(k_areas[i]) == n && memcmp(name, k_areas[i], n) == 0)
            return (int)i;
    }
    return -1;
}

#endif

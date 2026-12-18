/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared JSON helpers for the backlog and board loaders. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_FEEDER_PARSE_H
#define ZCL_NATIVE_DEV_CONTRIB_FEEDER_PARSE_H

#include "command/native_dev_contrib_feeder_priv.h"

#include "base/hex.h"

static const char *const k_feed_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static_assert(sizeof k_feed_areas / sizeof k_feed_areas[0] == ZCL_CONTRIB_AREA_COUNT,
              "area table");

static inline bool feed_dup_keys(const struct json_value *obj)
{
    size_t i, j;
    if (!obj->keys) return obj->num_children > 0;
    for (i = 0; i < obj->num_children; i++) {
        if (!obj->keys[i]) return true;
        for (j = i + 1; j < obj->num_children; j++)
            if (obj->keys[j] && strcmp(obj->keys[i], obj->keys[j]) == 0)
                return true;
    }
    return false;
}

static inline bool feed_known(const char *key, const char *const *names, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(key, names[i]) == 0) return true;
    return false;
}

static inline bool feed_keys_exact(const struct json_value *obj,
                                   const char *const *names, size_t n)
{
    size_t i;
    if (!obj || obj->type != JSON_OBJ || feed_dup_keys(obj)) return false;
    for (i = 0; i < obj->num_children; i++) {
        if (!obj->keys || !obj->keys[i]) return false;
        if (!feed_known(obj->keys[i], names, n)) return false;
    }
    return true;
}

static inline bool feed_parse(struct feed_mem *m, const char *text, size_t n)
{
    json_free(&m->doc);
    json_init(&m->doc);
    return json_read(&m->doc, text, n);
}

static inline bool feed_hex64(const char *s, char *dst)
{
    uint8_t raw[32];
    if (!s || strlen(s) != 64) return false;
    if (!zcl_hex_decode_lower(s, raw, 32)) return false;
    if (dst) memcpy(dst, s, 65);
    return true;
}

static inline bool feed_area_name(const char *area, int *out)
{
    int i;
    *out = -1;
    if (!area || !area[0]) return true;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        if (strcmp(area, k_feed_areas[i]) == 0) {
            *out = i;
            return true;
        }
    }
    return false;
}

static inline int feed_area_index(const char *s)
{
    int out = -1;
    if (!feed_area_name(s, &out)) return -1;
    return out;
}

#endif

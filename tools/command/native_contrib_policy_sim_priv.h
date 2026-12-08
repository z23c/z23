/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared pure helpers for the policy compiler and ranker. */
#ifndef ZCL_NATIVE_CONTRIB_POLICY_SIM_PRIV_H
#define ZCL_NATIVE_CONTRIB_POLICY_SIM_PRIV_H

#include "native_contrib_policy_sim.h"

#include "json/json.h"

#include <string.h>

static const char *const zcl_ps_areas[ZCL_CONTRIB_AREA_COUNT] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static inline bool zcl_ps_fail(char *err, size_t cap, const char *token)
{
    size_t n;
    if (!err || cap == 0) return false;
    n = strlen(token);
    if (n >= cap) n = cap - 1;
    memcpy(err, token, n);
    err[n] = '\0';
    return false;
}

static inline bool zcl_ps_store(char *dst, size_t cap, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    if (n + 1 > cap) return false;
    if (n) memcpy(dst, src, n);
    dst[n] = '\0';
    return true;
}

static inline int zcl_ps_area_n(const char *s, size_t n)
{
    size_t a;
    for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++) {
        if (strlen(zcl_ps_areas[a]) == n && memcmp(zcl_ps_areas[a], s, n) == 0)
            return (int)a;
    }
    return -1;
}

static inline bool zcl_ps_u32(const struct json_value *obj, const char *key,
                              uint32_t *out, uint32_t max)
{
    const struct json_value *v = json_get(obj, key);
    int64_t x;
    if (!v || v->type != JSON_INT) return false;
    x = json_get_int(v);
    if (x < 0 || (unsigned long long)x > max) return false;
    *out = (uint32_t)x;
    return true;
}

#endif

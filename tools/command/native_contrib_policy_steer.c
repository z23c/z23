/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse and emit optional volunteer area-steering policy fields. */
#include "command/native_contrib_policy_steer.h"
#include "command/native_contrib_schema_priv.h"

#include <string.h>

static void steer_defaults(struct zcl_contrib_worker_policy *p)
{
    p->denied_area_count = 0;
    p->area_weight_count = 0;
    p->allowed_difficulties = ZCL_CONTRIB_DIFF_BITS_ALL;
    p->quiet_hours_local[0] = '\0';
    p->allow_on_battery = false;
    p->max_host_load_pct = 70;
}

static int clock_hhmm(const char *s, int hour_max)
{
    int v;
    if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9') return -1;
    v = (s[0] - '0') * 10 + (s[1] - '0');
    if (v > hour_max) return -1;
    return v;
}

static int quiet_ok(const char *s)
{
    if (!s || !s[0]) return 1;
    if (strlen(s) != 11) return 0;
    if (clock_hhmm(s, 23) < 0 || s[2] != ':') return 0;
    if (clock_hhmm(s + 3, 59) < 0 || s[5] != '-') return 0;
    if (clock_hhmm(s + 6, 23) < 0 || s[8] != ':') return 0;
    if (clock_hhmm(s + 9, 59) < 0) return 0;
    return 1;
}

static int diff_from_str(const char *s, int *out)
{
    int mask = 0;
    if (!s || !s[0]) return 0;
    while (*s) {
        int bit = 0;
        if (*s == 'S') bit = ZCL_CONTRIB_DIFF_BIT_S;
        else if (*s == 'M') bit = ZCL_CONTRIB_DIFF_BIT_M;
        else if (*s == 'L') bit = ZCL_CONTRIB_DIFF_BIT_L;
        else return 0;
        if (mask & bit) return 0;
        mask |= bit;
        s++;
        if (*s == ',') {
            s++;
            if (!*s) return 0;
        } else if (*s) {
            return 0;
        }
    }
    if (!mask) return 0;
    *out = mask;
    return 1;
}

static int name_allowed(const struct zcl_contrib_worker_policy *p, const char *name)
{
    int area = cs_area_index(name, strlen(name));
    size_t i;
    if (area < 0) return 0;
    for (i = 0; i < p->allowed_area_count && i < ZCL_CONTRIB_AREAS_MAX; i++)
        if ((int)p->allowed_areas[i] == area) return 1;
    return 0;
}

static bool take_weight(const struct json_value *o, struct zcl_contrib_area_weight *w,
                        char *err, size_t cap)
{
    const struct json_value *area;
    const struct json_value *bps;
    const char *s;
    size_t n;
    if (!o || o->type != JSON_OBJ || cs_dup(o))
        return cs_fail(err, cap, "bad_area_weights");
    if (o->num_children != 2)
        return cs_fail(err, cap, "bad_area_weights");
    area = json_get(o, "area");
    bps = json_get(o, "weight_bps");
    if (!area || area->type != JSON_STR || !area->val.s)
        return cs_fail(err, cap, "bad_area_weights");
    if (!bps || bps->type != JSON_INT)
        return cs_fail(err, cap, "bad_area_weights");
    s = area->val.s;
    n = strlen(s);
    if (n == 0 || n >= sizeof w->area || cs_area_index(s, n) < 0)
        return cs_fail(err, cap, "bad_area_weights");
    if (bps->val.i < 1 || bps->val.i > 10000)
        return cs_fail(err, cap, "bad_area_weights");
    memset(w, 0, sizeof *w);
    memcpy(w->area, s, n + 1);
    w->weight_bps = (int)bps->val.i;
    return true;
}

static bool parse_denied(const struct json_value *obj,
                         struct zcl_contrib_worker_policy *p,
                         char *err, size_t cap)
{
    if (!json_get(obj, "denied_areas")) {
        p->denied_area_count = 0;
        return true;
    }
    return cs_areas(obj, "denied_areas", p->denied_areas, 0, ZCL_CONTRIB_AREAS_MAX,
                    &p->denied_area_count, err, cap, "bad_denied_areas");
}

static bool parse_weights(const struct json_value *obj,
                          struct zcl_contrib_worker_policy *p,
                          char *err, size_t cap)
{
    const struct json_value *v = json_get(obj, "area_weights");
    size_t i;
    if (!v) {
        p->area_weight_count = 0;
        return true;
    }
    if (v->type != JSON_ARR || v->num_children > ZCL_CONTRIB_AREAS_MAX)
        return cs_fail(err, cap, "bad_area_weights");
    for (i = 0; i < v->num_children; i++) {
        size_t j;
        if (!take_weight(&v->children[i], &p->area_weights[i], err, cap))
            return false;
        if (!name_allowed(p, p->area_weights[i].area))
            return cs_fail(err, cap, "bad_area_weights");
        for (j = 0; j < i; j++)
            if (strcmp(p->area_weights[j].area, p->area_weights[i].area) == 0)
                return cs_fail(err, cap, "duplicate_area");
    }
    p->area_weight_count = v->num_children;
    return true;
}

static bool parse_diff(const struct json_value *obj, int *out, char *err, size_t cap)
{
    const struct json_value *v = json_get(obj, "allowed_difficulties");
    if (!v) return true;
    if (v->type == JSON_INT) {
        if (v->val.i < 0 || v->val.i > ZCL_CONTRIB_DIFF_BITS_ALL)
            return cs_fail(err, cap, "bad_difficulties");
        *out = (int)v->val.i;
        return true;
    }
    if (v->type == JSON_STR && v->val.s && diff_from_str(v->val.s, out))
        return true;
    return cs_fail(err, cap, "bad_difficulties");
}

static bool parse_quiet(const struct json_value *obj, char *dst, size_t dst_cap,
                        char *err, size_t cap)
{
    const struct json_value *v = json_get(obj, "quiet_hours_local");
    size_t n;
    dst[0] = '\0';
    if (!v) return true;
    if (v->type != JSON_STR || !v->val.s || !quiet_ok(v->val.s))
        return cs_fail(err, cap, "bad_quiet_hours");
    n = strlen(v->val.s);
    if (n >= dst_cap) return cs_fail(err, cap, "bad_quiet_hours");
    memcpy(dst, v->val.s, n + 1);
    return true;
}

static bool parse_flag(const struct json_value *obj, const char *key, bool fallback,
                       bool *out, char *err, size_t cap, const char *why)
{
    if (!json_get(obj, key)) {
        *out = fallback;
        return true;
    }
    return cs_bool(obj, key, out, err, cap, why);
}

static bool parse_limit(const struct json_value *obj, const char *key, int fallback,
                        int *out, char *err, size_t cap, const char *why)
{
    if (!json_get(obj, key)) {
        *out = fallback;
        return true;
    }
    return cs_int(obj, key, out, 0, 100, err, cap, why);
}

bool zcl_contrib_policy_parse_steer(const struct json_value *obj,
                                    struct zcl_contrib_worker_policy *policy,
                                    char *err, size_t err_cap)
{
    if (!obj || !policy) return cs_fail(err, err_cap, "bad_args");
    steer_defaults(policy);
    if (!parse_denied(obj, policy, err, err_cap)) return false;
    if (!parse_weights(obj, policy, err, err_cap)) return false;
    if (!parse_diff(obj, &policy->allowed_difficulties, err, err_cap)) return false;
    if (!parse_quiet(obj, policy->quiet_hours_local, sizeof policy->quiet_hours_local,
                     err, err_cap))
        return false;
    if (!parse_flag(obj, "allow_on_battery", false, &policy->allow_on_battery,
                    err, err_cap, "bad_battery"))
        return false;
    return parse_limit(obj, "max_host_load_pct", 70, &policy->max_host_load_pct,
                       err, err_cap, "bad_host_load");
}

static bool emit_one_weight(struct json_value *arr,
                            const struct zcl_contrib_area_weight *w)
{
    struct json_value item;
    int ok;
    if (!w || cs_area_index(w->area, strlen(w->area)) < 0) return false;
    if (w->weight_bps < 1 || w->weight_bps > 10000) return false;
    json_init(&item);
    json_set_object(&item);
    ok = json_push_kv_str(&item, "area", w->area) &&
         json_push_kv_int(&item, "weight_bps", w->weight_bps) &&
         json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

static bool emit_weights(struct json_value *obj, const struct zcl_contrib_worker_policy *p)
{
    struct json_value arr;
    size_t i;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < p->area_weight_count; i++) {
        if (!emit_one_weight(&arr, &p->area_weights[i])) {
            json_free(&arr);
            return false;
        }
    }
    if (!json_push_kv(obj, "area_weights", &arr)) {
        json_free(&arr);
        return false;
    }
    json_free(&arr);
    return true;
}

bool zcl_contrib_policy_emit_area_list(struct json_value *obj, const char *key,
                                       const enum zcl_contrib_area *areas,
                                       size_t count)
{
    int vals[ZCL_CONTRIB_AREAS_MAX];
    size_t i;
    if (!obj || !key || (count > 0 && !areas)) return false;
    if (count > ZCL_CONTRIB_AREAS_MAX) return false;
    for (i = 0; i < count; i++) vals[i] = (int)areas[i];
    return put_names(obj, key, vals, count, k_areas, ZCL_CONTRIB_AREA_COUNT);
}

bool zcl_contrib_policy_emit_steer(struct json_value *obj,
                                   const struct zcl_contrib_worker_policy *p)
{
    if (!obj || !p) return false;
    if (p->allowed_difficulties < 0 ||
        p->allowed_difficulties > ZCL_CONTRIB_DIFF_BITS_ALL)
        return false;
    if (p->max_host_load_pct < 0 || p->max_host_load_pct > 100) return false;
    if (!quiet_ok(p->quiet_hours_local)) return false;
    if (p->area_weight_count > ZCL_CONTRIB_AREAS_MAX) return false;
    if (!zcl_contrib_policy_emit_area_list(obj, "denied_areas", p->denied_areas,
                                          p->denied_area_count) ||
        !emit_weights(obj, p))
        return false;
    if (!json_push_kv_int(obj, "allowed_difficulties", p->allowed_difficulties))
        return false;
    if (!json_push_kv_str(obj, "quiet_hours_local", p->quiet_hours_local))
        return false;
    if (!json_push_kv_bool(obj, "allow_on_battery", p->allow_on_battery))
        return false;
    return json_push_kv_int(obj, "max_host_load_pct", p->max_host_load_pct);
}

static int parse_pct(const char *s, size_t n, int *pct)
{
    size_t i;
    int v = 0;
    if (n == 0) return 0;
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (s[i] - '0');
        if (v > 100) return 0;
    }
    if (v < 1) return 0;
    *pct = v;
    return 1;
}

static int spec_item(const char *s, size_t n, int *area, int *pct)
{
    const char *colon;
    size_t alen;
    *pct = -1;
    if (n == 0) return 0;
    colon = memchr(s, ':', n);
    if (!colon) {
        *area = cs_area_index(s, n);
        return *area >= 0;
    }
    alen = (size_t)(colon - s);
    if (!parse_pct(colon + 1, n - alen - 1, pct)) return 0;
    *area = cs_area_index(s, alen);
    return *area >= 0;
}

static void copy_weight(struct zcl_contrib_area_weight *w, int area, int bps)
{
    const char *name = k_areas[area];
    size_t n = strlen(name);
    memset(w, 0, sizeof *w);
    memcpy(w->area, name, n + 1);
    w->weight_bps = bps;
}

static void fill_equal(struct zcl_contrib_worker_policy *p, size_t n)
{
    size_t i;
    int base = 10000 / (int)n;
    int rem = 10000 % (int)n;
    p->area_weight_count = n;
    for (i = 0; i < n; i++)
        copy_weight(&p->area_weights[i], (int)p->allowed_areas[i],
                    base + ((int)i < rem ? 1 : 0));
}

static int spec_push(struct zcl_contrib_worker_policy *tmp, int area, int pct,
                     int *mode)
{
    size_t i;
    int next = *mode;
    if (pct < 0) {
        if (*mode == 2) return 0;
        next = 1;
    } else {
        if (*mode == 1) return 0;
        next = 2;
    }
    if (tmp->allowed_area_count >= ZCL_CONTRIB_AREAS_MAX) return 0;
    for (i = 0; i < tmp->allowed_area_count; i++)
        if ((int)tmp->allowed_areas[i] == area) return 0;
    tmp->allowed_areas[tmp->allowed_area_count++] = (enum zcl_contrib_area)area;
    if (pct >= 0)
        copy_weight(&tmp->area_weights[tmp->area_weight_count++], area, pct * 100);
    *mode = next;
    return 1;
}

bool zcl_contrib_policy_parse_area_spec(const char *spec,
                                        struct zcl_contrib_worker_policy *policy,
                                        char *err, size_t err_cap)
{
    struct zcl_contrib_worker_policy tmp;
    const char *p;
    int mode = 0;
    if (!spec || !policy) return cs_fail(err, err_cap, "bad_args");
    memset(&tmp, 0, sizeof tmp);
    p = spec;
    if (!*p) return cs_fail(err, err_cap, "bad_area_spec");
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        int area = -1;
        int pct = -1;
        if (!spec_item(p, n, &area, &pct) || !spec_push(&tmp, area, pct, &mode))
            return cs_fail(err, err_cap, "bad_area_spec");
        p = comma ? comma + 1 : p + n;
        if (comma && !*p) return cs_fail(err, err_cap, "bad_area_spec");
    }
    if (tmp.allowed_area_count == 0) return cs_fail(err, err_cap, "bad_area_spec");
    if (mode == 1) fill_equal(&tmp, tmp.allowed_area_count);
    policy->allowed_area_count = tmp.allowed_area_count;
    policy->area_weight_count = tmp.area_weight_count;
    memcpy(policy->allowed_areas, tmp.allowed_areas, sizeof policy->allowed_areas);
    memcpy(policy->area_weights, tmp.area_weights, sizeof policy->area_weights);
    if (err && err_cap) err[0] = '\0';
    return true;
}

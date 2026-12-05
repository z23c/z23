/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Validate structured input and project public node status for fleet gateway reads. */
#include "fleet_gateway_internal.h"

#include <stdio.h>
#include <string.h>

enum { GW_LEAF_TEXT_MAX = 4096, GW_PLACE_VRAM_MAX_MB = 1048576 };

/* Each leaf's argument keys, stated once for scan, build and dispatch. */
const char *const gw_place_keys[5] = {
    "candidates", "required_arch", "require_gpu", "min_vram_mb", "include_local"
};
const char *const gw_route_keys[6] = {
    "policy", "scope", "paired", "join_in_progress", "now_ms", "samples"
};

/* The rank of one string in a name table, or -1. */
int gw_leaf_key_rank(const char *key, const char *const *allowed,
                            size_t nallowed)
{
    if (!key)
        return -1;
    for (size_t i = 0; i < nallowed; i++)
        if (strcmp(key, allowed[i]) == 0)
            return (int)i;
    return -1;
}

/* Mark one value-type refusal. */
static bool gw_leaf_type_refusal(struct gw_leaf_refusal *r)
{
    r->verdict = GW_LEAF_TYPE;
    return false;
}

/* One embedded-array argument: a JSON array, or JSON text (at most
 * text_max bytes) parsing to one, every element an object when objects_only. */
static bool gw_json_array_value(const struct json_value *v, size_t text_max,
                                 bool objects_only)
{
    const struct json_value *arr = v->type == JSON_ARR ? v : NULL;
    struct json_value parsed;
    bool ok = false;
    json_init(&parsed);
    if (v->type == JSON_STR) {
        const char *text = json_get_str(v);
        if (strlen(text) <= text_max &&
            json_read(&parsed, text, strlen(text)))
            arr = &parsed;
    }
    if (arr && arr->type == JSON_ARR) {
        ok = true;
        for (size_t i = 0; ok && i < arr->num_children; i++)
            ok = !objects_only || arr->children[i].type == JSON_OBJ;
    }
    json_free(&parsed);
    return ok;
}

/* One leaf's arguments: only the listed keys, each stated once, on one
 * JSON object. grant is never listed — gw_credential has already refused
 * a duplicate, empty or non-string grant — so this scan skips it. */
static bool gw_leaf_keys_clean(const struct json_value *args,
                               const char *const *allowed, size_t nallowed,
                               struct gw_leaf_refusal *r)
{
    bool seen[GW_LEAF_KEYS_MAX] = {false};
    if (!args || args->type != JSON_OBJ) {
        r->verdict = GW_LEAF_NOT_OBJECT;
        return false;
    }
    for (size_t i = 0; i < args->num_children; i++) {
        const char *key = args->keys[i];
        int rank;
        if (key && strcmp(key, "grant") == 0)
            continue;
        rank = gw_leaf_key_rank(key, allowed, nallowed);
        if (rank < 0 || seen[rank]) {
            r->verdict = rank < 0 ? GW_LEAF_UNKNOWN_KEY
                                  : GW_LEAF_DUPLICATE_KEY;
            snprintf(r->key, sizeof(r->key), "%s",
                     args->keys[i] ? args->keys[i] : "");
            return false;
        }
        seen[rank] = true;
    }
    return true;
}

/* Optional place booleans. A present value must already be JSON true or
 * false; a number or string is refused before any fork. */
static bool gw_place_bools_clean(const struct json_value *args,
                                 struct gw_leaf_refusal *r)
{
    static const char *const keys[] = {"require_gpu", "include_local"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const struct json_value *v = json_get(args, keys[i]);
        if (v && v->type != JSON_BOOL)
            return gw_leaf_type_refusal(r);
    }
    return true;
}

/* fleet_place, all before any fork: candidates is required (an array, JSON
 * text parsing to one, or the exact string "roster"); required_arch, when
 * present, one nonempty string; require_gpu and include_local booleans;
 * min_vram_mb 0..GW_PLACE_VRAM_MAX_MB. */
bool gw_place_args_clean(const struct json_value *args,
                                struct gw_leaf_refusal *r)
{
    const struct json_value *candidates, *arch, *v;
    if (!gw_leaf_keys_clean(args, gw_place_keys,
                            sizeof(gw_place_keys) / sizeof(gw_place_keys[0]), r))
        return false;
    candidates = json_get(args, "candidates");
    if (!candidates) {
        r->verdict = GW_LEAF_MISSING;
        return false;
    }
    if (!gw_json_array_value(candidates, GW_CAP_NODE_INPUT, false) &&
        !(candidates->type == JSON_STR && strcmp(json_get_str(candidates), "roster") == 0))
        return gw_leaf_type_refusal(r);
    arch = json_get(args, "required_arch");
    if (arch && (arch->type != JSON_STR || !json_get_str(arch)[0]))
        return gw_leaf_type_refusal(r);
    if (!gw_place_bools_clean(args, r))
        return false;
    v = json_get(args, "min_vram_mb");
    if (v && (v->type != JSON_INT || v->val.i < 0 || v->val.i > GW_PLACE_VRAM_MAX_MB))
        return gw_leaf_type_refusal(r);
    return true;
}

/* fleet_link_route's scalar values, refused before any fork: policy and
 * scope one of their two names, flags booleans, now_ms an int >= 1. */
static bool gw_route_values_clean(const struct json_value *args,
                                  struct gw_leaf_refusal *r)
{
    static const char *const policies[] = {"onion_only", "direct_allowed"};
    static const char *const scopes[] = {"intra_fleet", "inter_fleet"};
    static const char *const *const names[] = {policies, scopes};
    static const char *const keys[] = {"policy", "scope"};
    static const char *const flags[] = {"paired", "join_in_progress"};
    const struct json_value *v;
    for (size_t i = 0; i < 2; i++) {
        v = json_get(args, keys[i]);
        if (v && (v->type != JSON_STR ||
                  gw_leaf_key_rank(json_get_str(v), names[i], 2) < 0))
            return gw_leaf_type_refusal(r);
    }
    for (size_t i = 0; i < 2; i++) {
        v = json_get(args, flags[i]);
        if (v && v->type != JSON_BOOL)
            return gw_leaf_type_refusal(r);
    }
    v = json_get(args, "now_ms");
    if (v && (v->type != JSON_INT || v->val.i < 1))
        return gw_leaf_type_refusal(r);
    return true;
}

/* fleet_link_route: every key is optional; a present value's type is
 * refused before any fork. Rows, the 32-count and now_ms's ceiling
 * stay the leaf's own typed INVALID_INPUT. */
bool gw_route_args_clean(const struct json_value *args,
                                struct gw_leaf_refusal *r)
{
    const struct json_value *v;
    if (!gw_leaf_keys_clean(args, gw_route_keys, 6, r))
        return false;
    if (!gw_route_values_clean(args, r))
        return false;
    v = json_get(args, "samples");
    if (v && !gw_json_array_value(v, GW_LEAF_TEXT_MAX, true))
        return gw_leaf_type_refusal(r);
    return true;
}

const char *const gw_land_keys[3] = {"seq", "tip", "note"};

static bool gw_land_text_ok(const struct json_value *v, size_t min,
                            size_t max, bool hex)
{
    if (!v)
        return true;
    if (v->type != JSON_STR)
        return false;
    const char *s = json_get_str(v);
    size_t n = strlen(s);
    return n >= min && n <= max &&
           (!hex || strspn(s, "0123456789abcdef") == n);
}

bool gw_ops_args_clean(const struct json_value *args, bool land)
{
    struct gw_leaf_refusal refusal = {0};
    if (!args)
        return true;
    if (!gw_leaf_keys_clean(args, gw_land_keys, land ? 3u : 0u, &refusal))
        return false;
    if (!land)
        return true;
    const struct json_value *seq = json_get(args, "seq");
    return (!seq || (seq->type == JSON_INT && seq->val.i >= 1)) &&
           gw_land_text_ok(json_get(args, "tip"), 12, 64, true) &&
           gw_land_text_ok(json_get(args, "note"), 1, 128, false);
}

bool gw_node_status_project(struct json_value *data)
{
    static const char *const keys[] = {
        "hstar", "header_height", "gap", "peer_best", "sync_state",
        "serving", "healthy", "peer_count", "primary_blocker", "blocker_age_s",
        "active_blockers", "blocker_head", "overdue_transient_count",
        "active_conditions", "rss_mb", "swap_mb", "tip_advance_age_seconds",
        "tip_follow", "partial_result", "schema_skew"
    };
    struct json_value result = {0};
    if (!data || data->type != JSON_OBJ)
        return false;
    json_set_object(&result);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const struct json_value *v = json_get(data, keys[i]);
        if (v && !json_push_kv(&result, keys[i], v)) {
            json_free(&result);
            return false;
        }
    }
    json_free(data);
    *data = result;
    return true;
}

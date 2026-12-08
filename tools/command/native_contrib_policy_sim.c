/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compile a volunteer mission policy and codec policy.json.
 *          Caller memory only. */
#include "native_contrib_policy_sim_priv.h"

#include <stdio.h>

const char *zcl_contrib_policy_area_name(enum zcl_contrib_area area)
{
    if ((unsigned)area >= ZCL_CONTRIB_AREA_COUNT) return NULL;
    return zcl_ps_areas[area];
}

bool zcl_contrib_policy_parse_deny(const char *csv,
                                   uint8_t denied[ZCL_CONTRIB_AREA_COUNT],
                                   char *err, size_t err_cap)
{
    size_t i = 0, n;
    if (!denied) return zcl_ps_fail(err, err_cap, "bad_args");
    memset(denied, 0, ZCL_CONTRIB_AREA_COUNT);
    if (!csv || csv[0] == '\0') return true;
    n = strlen(csv);
    if (n > 159 || csv[n - 1] == ',') return zcl_ps_fail(err, err_cap, "bad_deny");
    while (i < n) {
        size_t j = i;
        int area;
        while (j < n && csv[j] != ',') j++;
        if (j == i) return zcl_ps_fail(err, err_cap, "bad_deny");
        area = zcl_ps_area_n(csv + i, j - i);
        if (area < 0) return zcl_ps_fail(err, err_cap, "unknown_area");
        if (denied[area]) return zcl_ps_fail(err, err_cap, "dup_area");
        denied[area] = 1;
        if (j >= n) return true;
        i = j + 1;
    }
    return true;
}

bool zcl_contrib_policy_role_tier(const char *tier, uint32_t *mask,
                                  uint32_t *budget, char *err, size_t err_cap)
{
    const char *name = tier && tier[0] ? tier : "all";
    if (!mask || !budget) return zcl_ps_fail(err, err_cap, "bad_args");
    if (strcmp(name, "cpu") == 0) {
        *mask = ZCL_CONTRIB_ROLE_MASK_PURE_CPU;
        *budget = 0;
        return true;
    }
    if (strcmp(name, "fast") == 0) {
        *mask = ZCL_CONTRIB_ROLE_MASK_PURE_CPU | ZCL_CONTRIB_ROLE_MASK_FAST_LLM;
        *budget = 80000;
        return true;
    }
    if (strcmp(name, "frontier") == 0) {
        *mask = ZCL_CONTRIB_ROLE_MASK_ALL;
        *budget = 500000;
        return true;
    }
    if (strcmp(name, "all") == 0) {
        *mask = ZCL_CONTRIB_ROLE_MASK_ALL;
        *budget = 150000;
        return true;
    }
    return zcl_ps_fail(err, err_cap, "bad_tier");
}

static bool ps_fill(struct zcl_contrib_policy_doc *out,
                    const struct zcl_contrib_compiled_mission_plan *plan,
                    uint32_t budget, const char *preset, const char *mission,
                    const char *deny, const char *tier)
{
    size_t i;
    memset(out, 0, sizeof *out);
    out->role_mask = plan->effective_role_mask;
    out->daily_token_budget = budget;
    out->difficulty_mask = plan->effective_difficulty_mask;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        out->weights[i] = plan->area_weights_bps[i];
    if (!zcl_ps_store(out->preset, sizeof out->preset, preset)) return false;
    if (!zcl_ps_store(out->mission, sizeof out->mission, mission)) return false;
    if (!zcl_ps_store(out->deny, sizeof out->deny, deny)) return false;
    return zcl_ps_store(out->role_tier, sizeof out->role_tier, tier);
}

bool zcl_contrib_policy_compile_preset(const char *preset, const char *deny,
                                       struct zcl_contrib_policy_doc *out,
                                       char *err, size_t err_cap)
{
    struct zcl_contrib_mission_spec specs[ZCL_CONTRIB_MISSION_SPEC_MAX];
    struct zcl_contrib_compiled_mission_plan plan;
    uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
    size_t n = 0;
    uint32_t mask = 0, budget = 0;
    memset(specs, 0, sizeof specs);
    memset(&plan, 0, sizeof plan);
    if (!out) return zcl_ps_fail(err, err_cap, "bad_args");
    if (!zcl_contrib_policy_parse_deny(deny, denied, err, err_cap)) return false;
    if (!zcl_contrib_preset_resolve(preset, specs, ZCL_CONTRIB_MISSION_SPEC_MAX,
                                    &n, &mask, &budget, err, err_cap))
        return false;
    if (!zcl_contrib_mission_compile(specs, n, mask, denied, &plan, err, err_cap))
        return false;
    if (!ps_fill(out, &plan, budget, preset, "", deny ? deny : "", ""))
        return zcl_ps_fail(err, err_cap, "bad_args");
    return true;
}

bool zcl_contrib_policy_compile_mission(const char *mission, const char *deny,
                                        const char *role_tier,
                                        struct zcl_contrib_policy_doc *out,
                                        char *err, size_t err_cap)
{
    struct zcl_contrib_mission_spec specs[ZCL_CONTRIB_MISSION_SPEC_MAX];
    struct zcl_contrib_compiled_mission_plan plan;
    uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
    size_t n = 0;
    uint32_t mask = 0, budget = 0;
    const char *tier = role_tier && role_tier[0] ? role_tier : "all";
    memset(specs, 0, sizeof specs);
    memset(&plan, 0, sizeof plan);
    if (!out || !mission) return zcl_ps_fail(err, err_cap, "bad_args");
    if (!zcl_contrib_policy_role_tier(tier, &mask, &budget, err, err_cap))
        return false;
    if (!zcl_contrib_policy_parse_deny(deny, denied, err, err_cap)) return false;
    if (!zcl_contrib_mission_parse_spec(mission, specs,
                                        ZCL_CONTRIB_MISSION_SPEC_MAX, &n, err,
                                        err_cap))
        return false;
    if (!zcl_contrib_mission_compile(specs, n, mask, denied, &plan, err, err_cap))
        return false;
    if (!ps_fill(out, &plan, budget, "", mission, deny ? deny : "", tier))
        return zcl_ps_fail(err, err_cap, "bad_args");
    return true;
}

bool zcl_contrib_policy_default_doc(struct zcl_contrib_policy_doc *out,
                                    char *err, size_t err_cap)
{
    return zcl_contrib_policy_compile_preset("balanced", "", out, err, err_cap);
}

static bool ps_app(char *buf, size_t cap, size_t *n, const char *s)
{
    size_t k = strlen(s);
    if (*n + k >= cap) return false;
    memcpy(buf + *n, s, k);
    *n += k;
    buf[*n] = '\0';
    return true;
}

static bool ps_num(char *buf, size_t cap, size_t *n, unsigned v)
{
    char tmp[16];
    int wr = snprintf(tmp, sizeof tmp, "%u", v);
    if (wr < 0 || (size_t)wr >= sizeof tmp) return false;
    return ps_app(buf, cap, n, tmp);
}

static bool ps_format_ids(const struct zcl_contrib_policy_doc *doc,
                          char *buf, size_t cap, size_t *n)
{
    if (!ps_app(buf, cap, n,
                "{\"schema\":\"zcl.contrib_policy_file.v1\",\"paused\":"))
        return false;
    if (!ps_app(buf, cap, n, doc->paused ? "true" : "false")) return false;
    if (!ps_app(buf, cap, n, ",\"preset\":\"") ||
        !ps_app(buf, cap, n, doc->preset) ||
        !ps_app(buf, cap, n, "\",\"mission\":\"") ||
        !ps_app(buf, cap, n, doc->mission))
        return false;
    return true;
}

static bool ps_format_nums(const struct zcl_contrib_policy_doc *doc,
                           char *buf, size_t cap, size_t *n)
{
    if (!ps_app(buf, cap, n, "\",\"deny\":\"") ||
        !ps_app(buf, cap, n, doc->deny) ||
        !ps_app(buf, cap, n, "\",\"role_tier\":\"") ||
        !ps_app(buf, cap, n, doc->role_tier))
        return false;
    if (!ps_app(buf, cap, n, "\",\"role_mask\":") ||
        !ps_num(buf, cap, n, doc->role_mask) ||
        !ps_app(buf, cap, n, ",\"daily_token_budget\":") ||
        !ps_num(buf, cap, n, doc->daily_token_budget))
        return false;
    if (!ps_app(buf, cap, n, ",\"difficulty_mask\":") ||
        !ps_num(buf, cap, n, doc->difficulty_mask) ||
        !ps_app(buf, cap, n, ",\"weights\":["))
        return false;
    return true;
}

bool zcl_contrib_policy_format_doc(const struct zcl_contrib_policy_doc *doc,
                                   char *buf, size_t cap, size_t *out_n)
{
    size_t n = 0, i;
    if (out_n) *out_n = 0;
    if (!doc || !buf || cap < 64) return false;
    buf[0] = '\0';
    if (!ps_format_ids(doc, buf, cap, &n)) return false;
    if (!ps_format_nums(doc, buf, cap, &n)) return false;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        if (i && !ps_app(buf, cap, &n, ",")) return false;
        if (!ps_num(buf, cap, &n, doc->weights[i])) return false;
    }
    if (!ps_app(buf, cap, &n, "]}\n")) return false;
    if (out_n) *out_n = n;
    return true;
}

static bool ps_str(const struct json_value *obj, const char *key, char *dst,
                   size_t cap)
{
    const struct json_value *v = json_get(obj, key);
    const char *s;
    if (!v || v->type != JSON_STR) return false;
    s = json_get_str(v);
    if (!s) return false;
    return zcl_ps_store(dst, cap, s);
}

static bool ps_weights(const struct json_value *obj, uint16_t *w)
{
    const struct json_value *arr = json_get(obj, "weights");
    size_t i;
    if (!arr || arr->type != JSON_ARR || arr->num_children != ZCL_CONTRIB_AREA_COUNT)
        return false;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        const struct json_value *v = json_at(arr, i);
        int64_t x;
        if (!v || v->type != JSON_INT) return false;
        x = json_get_int(v);
        if (x < 0 || x > 10000) return false;
        w[i] = (uint16_t)x;
    }
    return true;
}

static bool ps_doc_text(const struct json_value *root,
                        struct zcl_contrib_policy_doc *out)
{
    if (!ps_str(root, "preset", out->preset, sizeof out->preset)) return false;
    if (!ps_str(root, "mission", out->mission, sizeof out->mission)) return false;
    if (!ps_str(root, "deny", out->deny, sizeof out->deny)) return false;
    return ps_str(root, "role_tier", out->role_tier, sizeof out->role_tier);
}

static bool ps_doc_nums(const struct json_value *root,
                        struct zcl_contrib_policy_doc *out, uint32_t *diff)
{
    if (!zcl_ps_u32(root, "role_mask", &out->role_mask, 0xffffffffu)) return false;
    if (!zcl_ps_u32(root, "daily_token_budget", &out->daily_token_budget, 5000000u))
        return false;
    if (!zcl_ps_u32(root, "difficulty_mask", diff, 255u)) return false;
    return ps_weights(root, out->weights);
}

bool zcl_contrib_policy_parse_doc(const char *text, size_t n,
                                  struct zcl_contrib_policy_doc *out,
                                  char *err, size_t err_cap)
{
    struct json_value root;
    const struct json_value *paused, *schema;
    const char *schema_s;
    uint32_t diff = 0;
    int paused_bit = 0;
    bool ok = false;
    json_init(&root);
    if (!text || !out || !json_read(&root, text, n)) {
        json_free(&root);
        return zcl_ps_fail(err, err_cap, "bad_json");
    }
    memset(out, 0, sizeof *out);
    schema = json_get(&root, "schema");
    schema_s = schema ? json_get_str(schema) : NULL;
    paused = json_get(&root, "paused");
    if (schema_s && strcmp(schema_s, "zcl.contrib_policy_file.v1") == 0 &&
        paused && paused->type == JSON_BOOL &&
        ps_doc_text(&root, out) && ps_doc_nums(&root, out, &diff)) {
        paused_bit = json_get_bool(paused) ? 1 : 0;
        ok = true;
    }
    json_free(&root);
    if (!ok) return zcl_ps_fail(err, err_cap, "bad_json");
    out->paused = paused_bit;
    out->difficulty_mask = (uint8_t)diff;
    return true;
}

bool zcl_contrib_policy_doc_check(const struct zcl_contrib_policy_doc *doc,
                                  char *err, size_t err_cap)
{
    struct zcl_contrib_policy_doc fresh;
    size_t i;
    int paused;
    memset(&fresh, 0, sizeof fresh);
    if (!doc) return zcl_ps_fail(err, err_cap, "bad_args");
    if (doc->preset[0] && doc->mission[0])
        return zcl_ps_fail(err, err_cap, "exclusive");
    if (doc->preset[0]) {
        if (!zcl_contrib_policy_compile_preset(doc->preset, doc->deny, &fresh,
                                               err, err_cap))
            return false;
    } else if (doc->mission[0]) {
        if (!zcl_contrib_policy_compile_mission(doc->mission, doc->deny,
                                                doc->role_tier, &fresh, err,
                                                err_cap))
            return false;
    } else {
        return zcl_ps_fail(err, err_cap, "empty_policy");
    }
    if (fresh.role_mask != doc->role_mask ||
        fresh.daily_token_budget != doc->daily_token_budget ||
        fresh.difficulty_mask != doc->difficulty_mask)
        return zcl_ps_fail(err, err_cap, "drift");
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        if (fresh.weights[i] != doc->weights[i])
            return zcl_ps_fail(err, err_cap, "drift");
    paused = doc->paused;
    if (paused != 0 && paused != 1) return zcl_ps_fail(err, err_cap, "drift");
    return true;
}

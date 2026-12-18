/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compile one mission or preset into policy.json before init writes. */
#include "native_contrib_init_priv.h"
#include "native_contrib_policy_sim_priv.h"

#include "json/json.h"

#include <string.h>

static int im_opt(const struct json_value *in, const char *key, const char **out)
{
    const struct json_value *value;
    *out = NULL;
    if (!in) return 1;
    value = json_get(in, key);
    if (!value) return 1;
    if (value->type != JSON_STR || !value->val.s || !value->val.s[0]) return 0;
    *out = value->val.s;
    return 1;
}

static const char *im_code(const char *err)
{
    static const char *const known[] = {
        "unknown_preset", "share_sum", "unknown_mission", "bad_spec",
        "dup_mission", "mixed_share", "control_char", "bad_tier", "bad_args",
        "no_compatible_roles", "all_areas_denied", "no_room"
    };
    size_t i;
    if (!err || !err[0]) return "INVALID_INPUT";
    for (i = 0; i < sizeof known / sizeof known[0]; i++)
        if (strcmp(known[i], err) == 0) return known[i];
    return "INVALID_INPUT";
}

static bool im_doc(struct zcl_contrib_policy_doc *doc,
                   const struct zcl_contrib_compiled_mission_plan *plan,
                   uint32_t budget, const char *preset, const char *mission,
                   const char *tier)
{
    size_t i;
    memset(doc, 0, sizeof *doc);
    doc->role_mask = plan->effective_role_mask;
    doc->daily_token_budget = budget;
    doc->difficulty_mask = plan->effective_difficulty_mask;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        doc->weights[i] = plan->area_weights_bps[i];
    if (!zcl_ps_store(doc->preset, sizeof doc->preset, preset)) return false;
    if (!zcl_ps_store(doc->mission, sizeof doc->mission, mission)) return false;
    if (!zcl_ps_store(doc->role_tier, sizeof doc->role_tier, tier)) return false;
    return zcl_ps_store(doc->deny, sizeof doc->deny, "");
}

static bool im_preset(const char *name, struct zcl_contrib_policy_doc *doc,
                      char *err, size_t cap)
{
    struct zcl_contrib_mission_spec specs[ZCL_CONTRIB_MISSION_SPEC_MAX];
    struct zcl_contrib_compiled_mission_plan plan;
    size_t n = 0;
    uint32_t mask = 0, budget = 0;
    memset(specs, 0, sizeof specs);
    memset(&plan, 0, sizeof plan);
    if (!zcl_contrib_preset_resolve(name, specs, ZCL_CONTRIB_MISSION_SPEC_MAX,
                                    &n, &mask, &budget, err, cap))
        return false;
    if (!zcl_contrib_mission_compile(specs, n, mask, NULL, &plan, err, cap))
        return false;
    return im_doc(doc, &plan, budget, name, "", "");
}

static bool im_mission(const char *spec_csv, struct zcl_contrib_policy_doc *doc,
                       char *err, size_t cap)
{
    struct zcl_contrib_mission_spec specs[ZCL_CONTRIB_MISSION_SPEC_MAX];
    struct zcl_contrib_compiled_mission_plan plan;
    size_t n = 0;
    uint32_t mask = 0, budget = 0;
    memset(specs, 0, sizeof specs);
    memset(&plan, 0, sizeof plan);
    if (!zcl_contrib_policy_role_tier("all", &mask, &budget, err, cap))
        return false;
    if (!zcl_contrib_mission_parse_spec(spec_csv, specs,
                                        ZCL_CONTRIB_MISSION_SPEC_MAX, &n, err,
                                        cap))
        return false;
    if (!zcl_contrib_mission_compile(specs, n, mask, NULL, &plan, err, cap))
        return false;
    return im_doc(doc, &plan, budget, "", spec_csv, "all");
}

/* policy.json sits beside the worker file. No separator means this directory. */
static bool im_policy_path(const char *out, char *dst, size_t cap)
{
    const char *slash = out ? strrchr(out, '/') : NULL;
    const char *back = out ? strrchr(out, '\\') : NULL;
    const char *sep = slash;
    size_t dir_n;
    if (back && (!sep || back > sep)) sep = back;
    if (!out || !out[0] || !dst || cap < 12) return false;
    if (!sep) return zcl_ps_store(dst, cap, "policy.json");
    dir_n = (size_t)(sep - out);
    if (dir_n + 12 >= cap) return false;
    memcpy(dst, out, dir_n + 1);
    memcpy(dst + dir_n + 1, "policy.json", 12);
    return true;
}

static bool im_keep(struct zcl_contrib_init_spec *spec,
                    const struct zcl_contrib_policy_doc *doc)
{
    size_t i;
    if (!zcl_ps_store(spec->plan_preset, sizeof spec->plan_preset, doc->preset))
        return false;
    if (!zcl_ps_store(spec->plan_mission, sizeof spec->plan_mission, doc->mission))
        return false;
    if (!zcl_ps_store(spec->plan_tier, sizeof spec->plan_tier, doc->role_tier))
        return false;
    spec->plan_role_mask = doc->role_mask;
    spec->plan_daily_tokens = doc->daily_token_budget;
    spec->plan_difficulty = doc->difficulty_mask;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        spec->plan_weights[i] = doc->weights[i];
    if (!im_policy_path(spec->out, spec->policy_out, sizeof spec->policy_out))
        return false;
    spec->has_plan = true;
    return true;
}

const char *zcl_contrib_init_bind_mission(const struct zcl_command_request *request,
                                          struct zcl_contrib_init_spec *spec)
{
    const struct json_value *input = request ? request->input : NULL;
    const char *mission = NULL;
    const char *preset = NULL;
    struct zcl_contrib_policy_doc doc;
    char err[64];
    bool ok;
    if (!spec) return "INVALID_INPUT";
    spec->has_plan = false;
    if (!im_opt(input, "mission", &mission) || !im_opt(input, "preset", &preset))
        return "INVALID_INPUT";
    if (mission && preset) return "INVALID_INPUT";
    if (!mission && !preset) return NULL;
    err[0] = '\0';
    memset(&doc, 0, sizeof doc);
    ok = preset ? im_preset(preset, &doc, err, sizeof err)
                : im_mission(mission, &doc, err, sizeof err);
    if (!ok) return im_code(err);
    if (!im_keep(spec, &doc)) return "BAD_OUT";
    return NULL;
}

const char *zcl_contrib_init_mission_msg(const char *code)
{
    static const struct {
        const char *code;
        const char *msg;
    } rows[] = {
        { "INVALID_INPUT", "mission and preset are mutually exclusive" },
        { "unknown_preset",
          "preset must be cpu-only, night-owl, light-review, balanced, or "
          "max-frontier" },
        { "share_sum", "mission percents must be 1..100 and sum to 100" },
        { "unknown_mission", "mission id is not in the catalog" },
        { "bad_spec", "mission spec must be id or id:percent, comma-separated" },
        { "dup_mission", "mission spec repeats an id" },
        { "mixed_share", "mission spec mixes bare ids and percents" },
        { "control_char", "mission spec refuses control characters" },
    };
    size_t i;
    if (!code) return NULL;
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (strcmp(rows[i].code, code) == 0) return rows[i].msg;
    return NULL;
}

bool zcl_contrib_init_policy_text(const struct zcl_contrib_init_spec *spec,
                                  char *buf, size_t cap, size_t *n_out)
{
    struct zcl_contrib_policy_doc doc;
    size_t i;
    if (!spec || !spec->has_plan || !buf || !n_out) return false;
    memset(&doc, 0, sizeof doc);
    doc.role_mask = spec->plan_role_mask;
    doc.daily_token_budget = spec->plan_daily_tokens;
    doc.difficulty_mask = spec->plan_difficulty;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        doc.weights[i] = spec->plan_weights[i];
    if (!zcl_ps_store(doc.preset, sizeof doc.preset, spec->plan_preset)) return false;
    if (!zcl_ps_store(doc.mission, sizeof doc.mission, spec->plan_mission))
        return false;
    if (!zcl_ps_store(doc.role_tier, sizeof doc.role_tier, spec->plan_tier))
        return false;
    if (!zcl_ps_store(doc.deny, sizeof doc.deny, "")) return false;
    return zcl_contrib_policy_format_doc(&doc, buf, cap, n_out);
}

static bool im_reply_ids(struct json_value *data,
                         const struct zcl_contrib_init_spec *spec)
{
    if (!json_push_kv_str(data, "preset", spec->plan_preset)) return false;
    if (!json_push_kv_str(data, "mission", spec->plan_mission)) return false;
    return json_push_kv_str(data, "policy_path", spec->policy_out);
}

static bool im_reply_nums(struct json_value *data,
                          const struct zcl_contrib_init_spec *spec)
{
    if (!json_push_kv_int(data, "role_mask", (int64_t)spec->plan_role_mask))
        return false;
    if (!json_push_kv_int(data, "daily_token_budget",
                          (int64_t)spec->plan_daily_tokens))
        return false;
    return json_push_kv_int(data, "allowed_difficulties",
                            (int64_t)spec->plan_difficulty);
}

static bool im_reply_areas(struct json_value *data,
                           const struct zcl_contrib_init_spec *spec)
{
    struct json_value arr;
    size_t i;
    uint32_t sum = 0;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < ZCL_CONTRIB_AREA_COUNT; i++) {
        struct json_value row;
        const char *name = zcl_contrib_init_area_name((enum zcl_contrib_area)i);
        json_init(&row);
        json_set_object(&row);
        if (!name ||
            !json_push_kv_str(&row, "area", name) ||
            !json_push_kv_int(&row, "weight_bps", spec->plan_weights[i]) ||
            !json_push_back(&arr, &row))
            ok = false;
        json_free(&row);
        sum += spec->plan_weights[i];
    }
    if (ok) ok = json_push_kv(data, "area_weights", &arr);
    json_free(&arr);
    if (!ok) return false;
    return json_push_kv_int(data, "weight_sum", (int64_t)sum);
}

bool zcl_contrib_init_reply_plan(struct json_value *data,
                                 const struct zcl_contrib_init_spec *spec)
{
    if (!data || !spec) return false;
    if (!spec->has_plan) return true;
    if (!im_reply_ids(data, spec) || !im_reply_nums(data, spec)) return false;
    return im_reply_areas(data, spec);
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Read-only story.attention advisory attention projection leaf. */
#include "command/native_command.h"

#include "base/hex.h"
#include "controllers/strong_params.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "vcs/zcode_attention_advisory.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define STORY_ATTENTION_FALLBACK_RESERVE 448u
#define STORY_ATTENTION_HEADER_RESERVE 160u
#define STORY_ATTENTION_MAX_FORECAST_ROOTS \
    (VCS_ZCODE_ATTENTION_ADVISORY_MAX * VCS_ZCODE_ATTENTION_ADVISORY_SLOTS)

struct story_attention_cas_bundle {
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_attention_bid_v1 bids[VCS_ZCODE_ATTENTION_ADVISORY_MAX];
    struct vcs_zcode_heuristic_v1
        heuristics[VCS_ZCODE_ATTENTION_ADVISORY_MAX];
    struct vcs_zcode_forecast_v1
        forecasts[VCS_ZCODE_ATTENTION_ADVISORY_MAX]
                 [VCS_ZCODE_ATTENTION_ADVISORY_SLOTS];
    struct vcs_zcode_attention_advisory_input_v1
        inputs[VCS_ZCODE_ATTENTION_ADVISORY_MAX];
    struct vcs_zcode_attention_advisory_row_v1
        rows[VCS_ZCODE_ATTENTION_ADVISORY_MAX];
    size_t frontier_indices[VCS_ZCODE_ATTENTION_ADVISORY_MAX];
    size_t bid_count;
    size_t row_count;
};

static void sa_fail(struct zcl_command_reply *reply, const char *code,
                    const char *phase, const char *message)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, phase, false,
                           false, message, "advisory attention projection");
}

static bool sa_decode_root_exact(const char *text, size_t len, uint8_t out[32])
{
    if (!text || len != 64u)
        return false;
    char buf[65];
    memcpy(buf, text, 64u);
    buf[64] = '\0';
    return zcl_hex_decode_lower(buf, out, 32u);
}

static bool sa_parse_root_csv(const char *csv, uint8_t (*out)[32],
                              size_t max_count, size_t *count_out)
{
    *count_out = 0u;
    if (!csv || !csv[0])
        return true;
    const char *cursor = csv;
    while (*cursor) {
        const char *comma = strchr(cursor, ',');
        size_t seg_len = comma ? (size_t)(comma - cursor) : strlen(cursor);
        if (*count_out >= max_count ||
            !sa_decode_root_exact(cursor, seg_len, out[*count_out]))
            return false;
        (*count_out)++;
        if (!comma)
            break;
        cursor = comma + 1;
        if (!*cursor)
            return false;
    }
    return true;
}

static bool sa_parse_int64_field(const struct json_value *input,
                                 const char *key, int64_t min_val,
                                 int64_t max_val, int64_t *out)
{
    *out = 0;
    const struct json_value *val = input ? json_get(input, key) : NULL;
    if (!val || val->type == JSON_NULL)
        return true;
    if (val->type != JSON_INT)
        return false;
    int64_t v = json_get_int(val);
    if (v < min_val || v > max_val)
        return false;
    *out = v;
    return true;
}

static bool sa_build_row_json(
    const struct vcs_zcode_attention_advisory_row_v1 *row,
    struct json_value *out)
{
    char hex[65];
    zcl_hex_encode(row->bid_root, 32u, hex);
    json_init(out);
    json_set_object(out);
    return json_push_kv_str(out, "bid_root", hex) &&
        json_push_kv_int(out, "cpu_saved_bp", row->cpu_saved_bp) &&
        json_push_kv_int(out, "unblock_bp", row->unblock_bp) &&
        json_push_kv_int(out, "model_cost_eff_bp", row->model_cost_eff_bp) &&
        json_push_kv_int(out, "review_defect_bp", row->review_defect_bp) &&
        json_push_kv_int(out, "rank_key", (int64_t)row->rank_key) &&
        json_push_kv_int(out, "n_eff_bp", (int64_t)row->n_eff_bp) &&
        json_push_kv_int(out, "bss_bp", row->bss_bp);
}

static bool sa_render_header(struct json_value *data, size_t emitted,
                             size_t total, bool truncated)
{
    return json_push_kv_bool(data, "advisory_only", true) &&
        json_push_kv_bool(data, "may_execute", false) &&
        json_push_kv_bool(data, "may_accept", false) &&
        json_push_kv_bool(data, "may_schedule", false) &&
        json_push_kv_bool(data, "stored", false) &&
        json_push_kv_int(data, "row_count", (int64_t)emitted) &&
        (!truncated ||
         (json_push_kv_int(data, "total_rows", (int64_t)total) &&
          json_push_kv_bool(data, "truncated", true)));
}

static size_t sa_data_budget(const struct zcl_command_request *request)
{
    size_t fallback = (size_t)ZCL_COMMAND_STATUS_BUDGET -
        STORY_ATTENTION_FALLBACK_RESERVE;
    if (!request)
        return fallback;
    if (request->success_data_budget_provided) {
        size_t cap = request->success_data_budget;
        if (request->budget_bytes > 0u && request->budget_bytes < cap)
            cap = request->budget_bytes;
        return cap;
    }
    if (request->budget_bytes > 0u) {
        size_t req_cap = request->budget_bytes > STORY_ATTENTION_FALLBACK_RESERVE
            ? request->budget_bytes - STORY_ATTENTION_FALLBACK_RESERVE
            : 0u;
        return req_cap < fallback ? req_cap : fallback;
    }
    return fallback;
}

static bool sa_render_rows(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply,
    const struct vcs_zcode_attention_advisory_row_v1 *rows,
    size_t row_count)
{
    size_t data_budget = sa_data_budget(request);
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);

    size_t used = STORY_ATTENTION_HEADER_RESERVE;
    size_t emitted = 0u;
    bool ok = true;
    for (size_t i = 0; ok && i < row_count; i++) {
        struct json_value item;
        ok = sa_build_row_json(&rows[i], &item);
        size_t item_len = ok ? json_write(&item, NULL, 0u) + 1u : 0u;
        if (ok && used + item_len <= data_budget) {
            ok = json_push_back(&arr, &item);
            used += item_len;
            emitted++;
        } else {
            json_free(&item);
            break;
        }
        json_free(&item);
    }

    bool truncated = emitted < row_count;
    ok = ok && sa_render_header(&reply->data, emitted, row_count, truncated) &&
        json_push_kv(&reply->data, "rows", &arr);
    json_free(&arr);
    if (!ok)
        return false;
    return json_write(&reply->data, NULL, 0u) <= data_budget;
}

static const char *sa_advisory_error_code(
    enum vcs_zcode_attention_advisory_error err)
{
    switch (err) {
    case VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY:
        return "STORY_ATTENTION_AUTHORITY";
    case VCS_ZCODE_ATTENTION_ADVISORY_BINDING:
        return "STORY_ATTENTION_BINDING";
    case VCS_ZCODE_ATTENTION_ADVISORY_CAPACITY:
        return "STORY_ATTENTION_CAPACITY";
    case VCS_ZCODE_ATTENTION_ADVISORY_CAS:
        return "STORY_ATTENTION_CAS";
    default:
        return "STORY_ATTENTION_INVALID";
    }
}

static bool sa_load_bundle_items(
    const char *workspace,
    const uint8_t bid_roots[VCS_ZCODE_ATTENTION_ADVISORY_MAX][32],
    const uint8_t heuristic_roots[VCS_ZCODE_ATTENTION_ADVISORY_MAX][32],
    const uint8_t forecast_roots[STORY_ATTENTION_MAX_FORECAST_ROOTS][32],
    size_t count,
    struct story_attention_cas_bundle *bundle,
    struct zcl_command_reply *reply)
{
    for (size_t i = 0; i < count; i++) {
        enum vcs_zcode_attention_advisory_error err =
            vcs_zcode_attention_advisory_load_bid(workspace, bid_roots[i],
                                                  &bundle->bids[i]);
        if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK) {
            sa_fail(reply, sa_advisory_error_code(err), "load",
                    "attention bid could not be reverified from CAS");
            return false;
        }
        err = vcs_zcode_attention_advisory_load_heuristic(
            workspace, heuristic_roots[i], &bundle->heuristics[i]);
        if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK) {
            sa_fail(reply, sa_advisory_error_code(err), "load",
                    "heuristic could not be reverified from CAS");
            return false;
        }
        for (size_t s = 0; s < VCS_ZCODE_ATTENTION_ADVISORY_SLOTS; s++) {
            size_t idx = i * VCS_ZCODE_ATTENTION_ADVISORY_SLOTS + s;
            enum vcs_zcode_forecast_error ferr = vcs_zcode_forecast_load(
                workspace, forecast_roots[idx], &bundle->forecasts[i][s]);
            if (ferr != VCS_ZCODE_FORECAST_OK) {
                sa_fail(reply,
                        ferr == VCS_ZCODE_FORECAST_AUTHORITY
                            ? "STORY_ATTENTION_AUTHORITY"
                            : "STORY_ATTENTION_CAS",
                        "load",
                        "forecast object could not be reverified from CAS");
                return false;
            }
        }
    }
    bundle->bid_count = count;
    return true;
}

static bool sa_project_bundle(
    const uint8_t focus_root[32],
    const struct vcs_zcode_attention_calibration_v1 *cal,
    struct story_attention_cas_bundle *bundle,
    struct zcl_command_reply *reply)
{
    struct vcs_zcode_attention_frontier_query query;
    memset(&query, 0, sizeof(query));
    memcpy(query.focus_root, focus_root, 32u);
    memcpy(query.task_root, bundle->focus.task_root, 32u);
    memcpy(query.source_root, bundle->focus.source_universe_root, 32u);
    memcpy(query.priority_policy_root,
           bundle->bids[0].priority_policy_root, 32u);
    memcpy(query.bid_evaluator_root,
           bundle->bids[0].bid_evaluator_root, 32u);
    query.priority_class = VCS_ZCODE_ATTENTION_PRIORITY_AUTO;

    struct vcs_zcode_attention_choice_report report;
    enum vcs_zcode_attention_error ferr = vcs_zcode_attention_frontier_choose(
        bundle->bids, bundle->bid_count, bundle->heuristics, &query,
        bundle->frontier_indices, VCS_ZCODE_ATTENTION_ADVISORY_MAX, &report);
    if (ferr != VCS_ZCODE_ATTENTION_OK) {
        sa_fail(reply, "STORY_ATTENTION_FRONTIER", "frontier",
                "frontier projection failed closed on supplied bids");
        return false;
    }

    size_t fcount = report.frontier.returned_count;
    for (size_t i = 0; i < fcount; i++) {
        size_t bidx = bundle->frontier_indices[i];
        bundle->inputs[i].bid_index = bidx;
        memcpy(bundle->inputs[i].forecasts, bundle->forecasts[bidx],
               sizeof(bundle->inputs[i].forecasts));
        bundle->inputs[i].calibration = *cal;
    }

    enum vcs_zcode_attention_advisory_error aerr =
        vcs_zcode_attention_advisory_project(
            &bundle->focus, bundle->bids, bundle->heuristics,
            bundle->bid_count, bundle->frontier_indices, fcount,
            bundle->inputs, fcount, bundle->rows,
            VCS_ZCODE_ATTENTION_ADVISORY_MAX, &bundle->row_count);
    if (aerr != VCS_ZCODE_ATTENTION_ADVISORY_OK) {
        sa_fail(reply, sa_advisory_error_code(aerr), "project",
                "advisory attention projection rejected supplied bindings");
        return false;
    }
    return true;
}

static const char *sa_resolve_workspace(const struct json_value *input)
{
    const char *ws = rpc_json_string(input, "workspace");
    if (ws && ws[0])
        return ws;
    const char *dd = rpc_json_string(input, "datadir");
    if (dd && dd[0])
        return dd;
    return ".";
}

static bool sa_parse_all_roots(
    const char *bid_csv, const char *heuristic_csv, const char *forecast_csv,
    uint8_t bid_roots[VCS_ZCODE_ATTENTION_ADVISORY_MAX][32],
    uint8_t heuristic_roots[VCS_ZCODE_ATTENTION_ADVISORY_MAX][32],
    uint8_t forecast_roots[STORY_ATTENTION_MAX_FORECAST_ROOTS][32],
    size_t *bid_count_out, struct zcl_command_reply *reply)
{
    size_t bid_count = 0u, heuristic_count = 0u, forecast_count = 0u;
    if (!sa_parse_root_csv(bid_csv, bid_roots,
                           VCS_ZCODE_ATTENTION_ADVISORY_MAX, &bid_count) ||
        !sa_parse_root_csv(heuristic_csv, heuristic_roots,
                           VCS_ZCODE_ATTENTION_ADVISORY_MAX,
                           &heuristic_count) ||
        !sa_parse_root_csv(forecast_csv, forecast_roots,
                           STORY_ATTENTION_MAX_FORECAST_ROOTS,
                           &forecast_count) ||
        bid_count == 0u || heuristic_count != bid_count ||
        forecast_count != bid_count * VCS_ZCODE_ATTENTION_ADVISORY_SLOTS) {
        sa_fail(reply, "STORY_ATTENTION_INVALID_INPUT", "validate",
                "bid_roots, heuristic_roots, and 4x forecast_roots must match");
        return false;
    }
    *bid_count_out = bid_count;
    return true;
}

static bool sa_run_cas_empty(const struct zcl_command_request *request,
                             struct story_attention_cas_bundle *bundle,
                             struct zcl_command_reply *reply)
{
    enum vcs_zcode_attention_advisory_error err =
        vcs_zcode_attention_advisory_project(
            &bundle->focus, NULL, NULL, 0u, NULL, 0u, NULL, 0u,
            bundle->rows, VCS_ZCODE_ATTENTION_ADVISORY_MAX, &bundle->row_count);
    if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK) {
        sa_fail(reply, sa_advisory_error_code(err), "project",
                "empty advisory projection rejected focus");
        return false;
    }
    if (!sa_render_rows(request, reply, bundle->rows, bundle->row_count)) {
        sa_fail(reply, "STORY_ATTENTION_OUTPUT_FAILED", "render",
                "empty advisory attention view could not be rendered");
        return false;
    }
    return true;
}

static bool sa_run_cas_mode(const struct zcl_command_request *request,
                            const char *focus_hex,
                            const char *bid_csv,
                            const char *heuristic_csv,
                            const char *forecast_csv,
                            const struct vcs_zcode_attention_calibration_v1 *cal,
                            struct zcl_command_reply *reply)
{
    uint8_t focus_root[32];
    if (!sa_decode_root_exact(focus_hex, strlen(focus_hex), focus_root)) {
        sa_fail(reply, "STORY_ATTENTION_INVALID_INPUT", "validate",
                "focus_root must be 64 lowercase hex characters");
        return false;
    }

    struct story_attention_cas_bundle *bundle = zcl_reply_alloc(
        reply, sizeof(*bundle), "story_attention_bundle");
    if (!bundle) {
        sa_fail(reply, "STORY_ATTENTION_ALLOC", "alloc",
                "advisory projection workspace could not be allocated");
        return false;
    }

    const char *workspace = sa_resolve_workspace(request->input);
    enum vcs_zcode_attention_advisory_error err =
        vcs_zcode_attention_advisory_load_focus(workspace, focus_root,
                                                &bundle->focus);
    if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK) {
        sa_fail(reply, sa_advisory_error_code(err), "load",
                "focus object could not be reverified from CAS");
        return false;
    }

    if ((!bid_csv || !bid_csv[0]) && (!heuristic_csv || !heuristic_csv[0]) &&
        (!forecast_csv || !forecast_csv[0]))
        return sa_run_cas_empty(request, bundle, reply);

    uint8_t bid_roots[VCS_ZCODE_ATTENTION_ADVISORY_MAX][32];
    uint8_t heuristic_roots[VCS_ZCODE_ATTENTION_ADVISORY_MAX][32];
    uint8_t forecast_roots[STORY_ATTENTION_MAX_FORECAST_ROOTS][32];
    size_t bid_count = 0u;
    if (!sa_parse_all_roots(bid_csv, heuristic_csv, forecast_csv, bid_roots,
                            heuristic_roots, forecast_roots, &bid_count,
                            reply) ||
        !sa_load_bundle_items(workspace, bid_roots, heuristic_roots,
                              forecast_roots, bid_count, bundle, reply) ||
        !sa_project_bundle(focus_root, cal, bundle, reply))
        return false;

    if (!sa_render_rows(request, reply, bundle->rows, bundle->row_count)) {
        sa_fail(reply, "STORY_ATTENTION_OUTPUT_FAILED", "render",
                "advisory attention view could not be rendered within budget");
        return false;
    }
    return true;
}

void zcl_native_handle_story_attention(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;

    const char *focus_hex = rpc_json_string(request->input, "focus_root");
    const char *bid_csv = rpc_json_string(request->input, "bid_roots");
    const char *heuristic_csv =
        rpc_json_string(request->input, "heuristic_roots");
    const char *forecast_csv =
        rpc_json_string(request->input, "forecast_roots");

    int64_t n_eff_raw = 0;
    int64_t bss_raw = 0;
    if (!sa_parse_int64_field(request->input, "n_eff_bp", 0, 100000000,
                              &n_eff_raw) ||
        !sa_parse_int64_field(request->input, "bss_bp", -100000, 10000,
                              &bss_raw)) {
        sa_fail(reply, "STORY_ATTENTION_INVALID_INPUT", "validate",
                "calibration summary fields must be bounded integers");
        return;
    }

    bool has_focus = focus_hex && focus_hex[0];
    bool has_items = (bid_csv && bid_csv[0]) ||
        (heuristic_csv && heuristic_csv[0]) ||
        (forecast_csv && forecast_csv[0]);
    if (!has_focus) {
        if (has_items) {
            sa_fail(reply, "STORY_ATTENTION_INVALID_INPUT", "validate",
                    "focus_root is required when bid or forecast roots are set");
            return;
        }
        if (!sa_render_rows(request, reply, NULL, 0u)) {
            sa_fail(reply, "STORY_ATTENTION_OUTPUT_FAILED", "render",
                    "empty advisory attention view could not be rendered");
        }
        return;
    }

    struct vcs_zcode_attention_calibration_v1 cal = {
        .n_eff_bp = (uint32_t)n_eff_raw,
        .bss_bp = (int32_t)bss_raw,
    };
    (void)sa_run_cas_mode(request, focus_hex, bid_csv, heuristic_csv,
                          forecast_csv, &cal, reply);
}

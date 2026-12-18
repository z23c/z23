/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Inspect an admitted review and submit the operator verdict to the resident worker. */
#include "base/hex.h"
#include "command/native_command.h"
#include "config/boot_zcode_reviewer.h"
#include "config/runtime.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "vcs/zcode_dev.h"

#include <string.h>

static void reviewer_fail(struct zcl_command_reply *reply, const char *code,
                          const char *detail, bool mutated)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
        ZCL_COMMAND_EXIT_INVALID, code, "review", false, mutated, detail,
        "zcode.reviewer");
}

static bool reviewer_forward(const struct zcl_command_request *request,
                             struct zcl_command_reply *reply, const char *method)
{
    if (!request || (!request->spec && !request->context) ||
        app_runtime_node_db_handle_open(app_runtime_node_db()))
        return false;
    zcl_native_bridge_ensure_rpc();
    if (!zcl_native_forward_live_command(request, node_rpc_client_datadir(),
            method, "REVIEWER_UNAVAILABLE", "review", "zcode.reviewer", reply))
        reviewer_fail(reply, "REVIEWER_UNAVAILABLE",
            "The node is unavailable for manual review. Check that your configured node is running, then try again.", false);
    return true;
}

static bool reviewer_put_path(struct json_value *out, const char *key,
                              const char *path, size_t capacity)
{
    return path[0] && memchr(path, 0, capacity) && json_push_kv_str(out, key, path);
}

static bool reviewer_put_assignment(struct json_value *out,
                                    const struct boot_review_view *v)
{
    return boot_zcode_reviewer_json_root(out, "request_root", v->request_root) &&
        boot_zcode_reviewer_json_root(out, "task_root", v->task_root) &&
        boot_zcode_reviewer_json_root(out, "context_root", v->context_root) &&
        boot_zcode_reviewer_json_root(out, "candidate_root", v->candidate_root) &&
        boot_zcode_reviewer_json_root(out, "proof_set_root", v->proof_set_root);
}

static bool reviewer_render(struct json_value *out, enum boot_review_status status,
                            const struct boot_review_view *v)
{
    static const char *const names[] = {
        [BOOT_REVIEW_OFFLINE] = "offline", [BOOT_REVIEW_IDLE] = "idle",
        [BOOT_REVIEW_WAITING] = "waiting", [BOOT_REVIEW_ASSIGNED] = "assigned",
        [BOOT_REVIEW_SUBMITTED] = "submitted",
    };
    if ((unsigned)status >= sizeof(names) / sizeof(names[0]) ||
        !json_push_kv_str(out, "state", names[status]))
        return false;
    if (status == BOOT_REVIEW_IDLE || status == BOOT_REVIEW_OFFLINE)
        return true;
    if (!json_push_kv_int(out, "deadline_unix", v->deadline_unix))
        return false;
    if (status == BOOT_REVIEW_WAITING)
        return true;
    if (!reviewer_put_assignment(out, v)) return false;
    if (status == BOOT_REVIEW_SUBMITTED)
        return boot_zcode_reviewer_json_root(out, "receipt_root", v->receipt_root);
    return reviewer_put_path(out, "source_path", v->source_path, sizeof(v->source_path)) &&
        reviewer_put_path(out, "evidence_path", v->evidence_path, sizeof(v->evidence_path));
}

static bool reviewer_read_root(const struct json_value *input, const char *key,
                              uint8_t root[32])
{
    static const uint8_t zero[32] = {0};
    return zcl_hex_decode_lower(json_get_str(json_get(input, key)), root, 32)
        && memcmp(root, zero, sizeof(zero)) != 0;
}

static uint8_t reviewer_verdict(const char *text)
{
    if (!text) return 0;
    if (strcmp(text, "approve") == 0) return VCS_ZCODE_REVIEW_APPROVE;
    if (strcmp(text, "request_changes") == 0) return VCS_ZCODE_REVIEW_REQUEST_CHANGES;
    if (strcmp(text, "reject") == 0) return VCS_ZCODE_REVIEW_REJECT;
    return 0;
}

static void reviewer_reply(struct zcl_command_reply *reply,
                           enum boot_review_status status,
                           const struct boot_review_view *view, bool mutated)
{
    if (status == BOOT_REVIEW_STALE || status == BOOT_REVIEW_REFUSED) {
        reviewer_fail(reply, status == BOOT_REVIEW_STALE
            ? "REVIEW_LEASE_STALE" : "REVIEW_REFUSED",
            "Read the current assignment and its verified proof before submitting.", false);
    } else if (!reviewer_render(&reply->data, status, view)) {
        reviewer_fail(reply, "REVIEW_OUTPUT_FAILED",
            "Could not render the reviewer state.", mutated);
    }
}

void zcl_native_handle_zcode_reviewer_show(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (reviewer_forward(request, reply, "zcode_reviewer_show")) return;
    struct boot_review_view view = {0};
    enum boot_review_status status = boot_zcode_reviewer_show(&view);
    reviewer_reply(reply, status, &view, false);
}

void zcl_native_handle_zcode_reviewer_open(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (reviewer_forward(request, reply, "zcode_reviewer_open")) return;
    struct boot_review_view view = {0};
    enum boot_review_status status = boot_zcode_reviewer_open(&view);
    if (status != BOOT_REVIEW_WAITING && status != BOOT_REVIEW_ASSIGNED) {
        reviewer_fail(reply, "REVIEW_SLOT_UNAVAILABLE",
            "An initialized resident worker is required to open a manual review slot.", false);
        return;
    }
    reviewer_reply(reply, status, &view, true);
}

void zcl_native_handle_zcode_reviewer_complete(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request->input;
    struct boot_review_view expected = {0}, out = {0};
    const char *findings = json_get_str(json_get(input, "findings"));
    size_t len = findings ? strlen(findings) : 0;
    uint8_t verdict = reviewer_verdict(json_get_str(json_get(input, "verdict")));
    if (!verdict || len == 0 || len > 4096 ||
        !reviewer_read_root(input, "request_root", expected.request_root) ||
        !reviewer_read_root(input, "candidate_root", expected.candidate_root) ||
        !reviewer_read_root(input, "proof_set_root", expected.proof_set_root)) {
        reviewer_fail(reply, "BAD_REVIEW_INPUT",
            "Provide the exact request, candidate and proof-set roots, a review verdict and 1..4096 bytes of findings.", false);
        return;
    }
    if (reviewer_forward(request, reply, "zcode_reviewer_complete")) return;
    enum boot_review_status status = boot_zcode_reviewer_complete(
        &expected, verdict, (const uint8_t *)findings, len, &out);
    if (status != BOOT_REVIEW_SUBMITTED && status != BOOT_REVIEW_REFUSED) {
        reviewer_fail(reply, "REVIEW_LEASE_STALE",
            "The requested manual review assignment is no longer active.", false);
        return;
    }
    reviewer_reply(reply, status, &out, status == BOOT_REVIEW_SUBMITTED);
}

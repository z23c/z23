/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Native machine-mesh commands: identity, status receipts, the local pairing
 * accept ceremony (plan/commit), and owner pairing inspection/revocation. */

#include "command/native_command.h"
#include "base/cleanse.h"
#include "base/hex.h"

#include "config/mesh_distcc.h"
#include "controllers/rpc_client.h"
#include "controllers/rpc_params.h"
#include "crypto/random_secret.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "models/mesh_pairing.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NATIVE_MESH_TAG "native.mesh"
#define MESH_STATUS_ROUTE_BUDGET_MS 15000
#define MESH_STATUS_RECEIPT_BUDGET_MS 15000
#define MESH_STATUS_CLIENT_TOTAL_BUDGET_MS \
    (MESH_STATUS_ROUTE_BUDGET_MS + MESH_STATUS_RECEIPT_BUDGET_MS)
#define MESH_STATUS_CLIENT_POLL_MS 50
static_assert(MESH_STATUS_CLIENT_TOTAL_BUDGET_MS == 30000);
/* The fleet view collects receipts server-side for up to 12 s; the client
 * budget must outlive that plus serialization headroom. The server-side
 * watchdog extends mesh_machines to RPC_MESH_COLLECT_TIMEOUT_MS (20 s). */
#define MESH_MACHINES_CLIENT_CONNECT_MS 2000
#define MESH_MACHINES_CLIENT_TOTAL_MS 18000

static bool mesh_status_body_ok(const struct json_value *body)
{
    const struct json_value *value = json_get(body, "ok");
    return value && value->type == JSON_BOOL && json_get_bool(value);
}

/* Pairing ids and status request ids are exactly 64 hex characters. */
static bool mesh_id_is_valid(const char *id)
{
    return id && strlen(id) == 64;
}

static void mesh_status_fail(struct zcl_command_reply *reply,
                             enum zcl_command_status status,
                             enum zcl_command_exit exit_code,
                             const char *code, const char *phase,
                             bool retryable, const char *message,
                             const char *evidence)
{
    LOG_ERROR(NATIVE_MESH_TAG, "%s: %s", code, message);
    zcl_command_reply_fail(reply, status, exit_code, code, phase, retryable,
                           false, message, evidence);
}

/* One bounded bridge call; the parsed body moves to `body`. */
static bool mesh_status_rpc(const struct json_value *input, const char *method,
                            struct json_value *body,
                            struct zcl_command_reply *reply)
{
    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, input);
    char *params = rpc_arg_builder_to_json(&args);
    if (!params) {
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                         ZCL_COMMAND_EXIT_INTERNAL, "ARG_BUILD_FAILED",
                         "normalize", false,
                         "could not encode the mesh status request. Try again; if this continues, report this error with the command you ran.", method);
        return false;
    }
    zcl_native_bridge_ensure_rpc();
    bool joins = strcmp(method, "mesh_pairing_join") == 0;
    bool drop_send = strcmp(method, "mesh_drop_send") == 0;
    char *raw = joins ? node_rpc_call_deadline(method, params, 2000, 35000)
        : drop_send ? node_rpc_call_deadline(method, params, 2000, 70000)
                    : node_rpc_call(method, params);
    if (joins)
        memory_cleanse(params, strlen(params));
    free(params);
    if (!raw) {
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                         ZCL_COMMAND_EXIT_TRANSIENT, "NODE_UNAVAILABLE",
                         "dispatch", true,
                         "the running node returned no mesh status response. Run z23 status to check the node connection, then try again.",
                         method);
        return false;
    }
    json_init(body);
    bool parsed = json_read(body, raw, strlen(raw));
    if (strcmp(method, "mesh_pairing_invite") == 0)
        memory_cleanse(raw, strlen(raw));
    free(raw);
    if (!parsed || body->type != JSON_OBJ) {
        json_free(body);
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                         ZCL_COMMAND_EXIT_INTERNAL, "BAD_RPC_BODY",
                         "serialize", false,
                         "the mesh status RPC returned an unreadable body. Try again; if this continues, report this error with the command you ran.",
                         method);
        return false;
    }
    return true;
}

static void mesh_fail(struct zcl_command_reply *reply,
                      enum zcl_command_status status,
                      enum zcl_command_exit exit_code, const char *code,
                      const char *phase, const char *detail,
                      const char *evidence)
{
    bool mutated = reply && reply->error.mutated;
    LOG_ERROR(NATIVE_MESH_TAG, "%s: %s", code, detail);
    zcl_command_reply_fail(reply, status, exit_code, code, phase, false,
                           mutated, detail, evidence ? evidence : "");
}

static bool mesh_rpc_object(const char *method, const char *params,
                            struct json_value *out,
                            struct zcl_command_reply *reply)
{
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call(method, params);
    if (!raw) {
        mesh_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                  ZCL_COMMAND_EXIT_TRANSIENT, "NODE_UNAVAILABLE", "dispatch",
                  "the node did not answer the pairing request", method);
        return false;
    }
    bool parsed = json_read(out, raw, strlen(raw));
    free(raw);
    const struct json_value *ok = parsed && out->type == JSON_OBJ
                                      ? json_get(out, "ok") : NULL;
    if (!parsed || out->type != JSON_OBJ ||
        (ok && ok->type == JSON_BOOL && !json_get_bool(ok))) {
        const char *message = parsed && out->type == JSON_OBJ
                                  ? json_get_str(json_get(out, "message"))
                                  : NULL;
        char detail[224];
        snprintf(detail, sizeof(detail), "%s",
                 message && message[0] ? message
                                       : "pairing request returned an invalid body");
        json_free(out);
        mesh_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                  parsed ? ZCL_COMMAND_EXIT_INVALID : ZCL_COMMAND_EXIT_INTERNAL,
                  parsed ? "PAIRING_REFUSED" : "BAD_RPC_BODY", "execute",
                  detail, method);
        return false;
    }
    return true;
}

/* Apply an RPC-level refusal body to the reply, preserving its evidence. */
static void mesh_status_apply_refusal(struct zcl_command_reply *reply,
                                      struct json_value *body,
                                      const char *method)
{
    const char *code = json_get_str(json_get(body, "code"));
    const char *message = json_get_str(json_get(body, "message"));
    bool transient = code && (strcmp(code, "peer_not_connected") == 0 ||
                              strcmp(code, "route_pending") == 0 ||
                              strcmp(code, "peer_identity_unavailable") == 0 ||
                              strcmp(code, "busy") == 0 ||
                              strcmp(code, "send_failed") == 0);
    zcl_command_reply_fail(
        reply,
        transient ? ZCL_COMMAND_STATUS_BLOCKED : ZCL_COMMAND_STATUS_FAILED,
        transient ? ZCL_COMMAND_EXIT_TRANSIENT : ZCL_COMMAND_EXIT_FAILED,
        code && code[0] ? code : "MESH_STATUS_REFUSED", "execute", transient,
        false,
        message && message[0] ? message : "the node refused the status request",
        method);
    json_copy(&reply->data, body);
}

static void mesh_copy_fields(struct json_value *out,
                             const struct json_value *body,
                             const char *const *fields, size_t count)
{
    json_set_object(out);
    for (size_t i = 0; i < count; i++) {
        const struct json_value *value = json_get(body, fields[i]);
        if (value)
            (void)json_push_kv(out, fields[i], value);
    }
}

/* Read the pairing_id this request addresses; true when it is well formed. */
static bool mesh_peer_selector_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '_' ||
           c == ':';
}

static bool mesh_peer_selector_valid(const char *s)
{
    if (!s || !s[0])
        return false;
    size_t len = strlen(s);
    if (len > 128u)
        return false;
    for (size_t i = 0; i < len; i++)
        if (!mesh_peer_selector_char(s[i]))
            return false;
    return true;
}

static bool mesh_status_pairing_id(const struct zcl_command_request *request,
                                   const char **pairing_id)
{
    const struct json_value *input =
        request->input && request->input->type == JSON_OBJ ? request->input
                                                           : NULL;
    *pairing_id =
        input ? json_get_str(json_get(input, "pairing_id")) : NULL;
    return mesh_peer_selector_valid(*pairing_id);
}

/* Outcome of the client-side wait for the node to admit a status request. */
enum mesh_status_wait {
    MESH_STATUS_WAIT_ADMITTED,
    MESH_STATUS_WAIT_FAILED,
};

/* Poll mesh_status_request until the node admits the request or the route
 * budget ends. Owns begin_input; leaves the admitted body in *body, and the
 * reply is already failed on every MESH_STATUS_WAIT_FAILED path. */
static enum mesh_status_wait mesh_status_route_wait(
    int64_t route_deadline, struct json_value *begin_input,
    struct json_value *body, struct zcl_command_reply *reply)
{
    for (;;) {
        if (!mesh_status_rpc(begin_input, "mesh_status_request", body,
                             reply)) {
            json_free(begin_input);
            return MESH_STATUS_WAIT_FAILED;
        }
        if (mesh_status_body_ok(body))
            break;
        const char *code = json_get_str(json_get(body, "code"));
        if (!code || strcmp(code, "route_pending") != 0 ||
            platform_time_monotonic_ms() >= route_deadline) {
            mesh_status_apply_refusal(reply, body, "mesh_status_request");
            json_free(body);
            json_free(begin_input);
            return MESH_STATUS_WAIT_FAILED;
        }
        json_free(body);
        platform_sleep_ms(MESH_STATUS_CLIENT_POLL_MS);
    }
    json_free(begin_input);
    return MESH_STATUS_WAIT_ADMITTED;
}

/* A poll reply is actionable only when it is body-ok and names a state. */
static bool mesh_status_poll_readable(const struct json_value *body,
                                      const char *state)
{
    return mesh_status_body_ok(body) && state;
}

void zcl_native_handle_ops_mesh_status(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR(NATIVE_MESH_TAG, "INVALID_REQUEST: null request or reply");
        return;
    }
    const char *pairing_id;
    if (!mesh_status_pairing_id(request, &pairing_id)) {
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                         ZCL_COMMAND_EXIT_INVALID, "MISSING_PAIRING_ID",
                         "normalize", false,
                         "pairing_id (MagicDNS alias, overlay IP, or 64-hex id) is required",
                         "pairing_id");
        return;
    }
    int64_t route_deadline = platform_time_monotonic_ms() +
                             MESH_STATUS_ROUTE_BUDGET_MS;
    struct json_value begin_input;
    json_init(&begin_input);
    json_set_object(&begin_input);
    json_push_kv_str(&begin_input, "pairing_id", pairing_id);
    struct json_value body;
    if (mesh_status_route_wait(route_deadline, &begin_input, &body, reply) !=
        MESH_STATUS_WAIT_ADMITTED)
        return;
    const char *request_id = json_get_str(json_get(&body, "request_id"));
    char request_id_copy[65];
    if (!mesh_id_is_valid(request_id)) {
        json_free(&body);
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                         ZCL_COMMAND_EXIT_INTERNAL, "BAD_RPC_BODY",
                         "serialize", false,
                         "request admission omitted its request id",
                         "mesh_status_request");
        return;
    }
    memcpy(request_id_copy, request_id, sizeof(request_id_copy));
    json_free(&body);
    int64_t receipt_deadline = platform_time_monotonic_ms() +
                               MESH_STATUS_RECEIPT_BUDGET_MS;

    /* Bounded client-side poll: the responder answers on the established
     * Noise session or the request expires; both are honest outcomes. */
    for (;;) {
        struct json_value poll_input;
        json_init(&poll_input);
        json_set_object(&poll_input);
        json_push_kv_str(&poll_input, "request_id", request_id_copy);
        bool called = mesh_status_rpc(&poll_input, "mesh_status_poll", &body,
                                      reply);
        json_free(&poll_input);
        if (!called)
            return;
        const char *state = json_get_str(json_get(&body, "state"));
        if (!mesh_status_poll_readable(&body, state)) {
            mesh_status_apply_refusal(reply, &body, "mesh_status_poll");
            json_free(&body);
            return;
        }
        if (strcmp(state, "pending") != 0) {
            if (strcmp(state, "expired") == 0) {
                json_free(&body);
                mesh_status_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                                 ZCL_COMMAND_EXIT_TRANSIENT, "STATUS_TIMEOUT",
                                 "execute", true,
                                 "no receipt arrived before the request "
                                 "expired (peer offline, unpaired, or the "
                                 "session dropped)",
                                 "mesh_status_poll");
                return;
            }
            /* Terminal receipt view: "ok" or a named "refused" status — both
             * are successful observations of the peer's answer. */
            zcl_native_bridge_project(request, &body, reply);
            json_free(&body);
            return;
        }
        json_free(&body);
        if (platform_time_monotonic_ms() >= receipt_deadline) {
            mesh_status_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                             ZCL_COMMAND_EXIT_TRANSIENT, "STATUS_TIMEOUT",
                             "execute", true,
                             "the status request stayed pending for the full "
                             "client budget",
                             "mesh_status_poll");
            return;
        }
        platform_sleep_ms(MESH_STATUS_CLIENT_POLL_MS);
    }
}

void zcl_native_handle_ops_mesh_identity(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR("native.mesh", "INVALID_REQUEST: null request or reply");
        return;
    }
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call("dumpstate", "[\"machine_identity\"]");
    if (!raw) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                               ZCL_COMMAND_EXIT_TRANSIENT, "NODE_UNAVAILABLE",
                               "dispatch", true, false,
                               "the node did not return its machine identity",
                               "machine_identity");
        return;
    }
    struct json_value body = {0};
    bool parsed = json_read(&body, raw, strlen(raw));
    free(raw);
    const struct json_value *state = parsed && body.type == JSON_OBJ
                                         ? json_get(&body, "state")
                                         : NULL;
    if (!state || state->type != JSON_OBJ) {
        json_free(&body);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "BAD_STATE_BODY",
                               "serialize", false, false,
                               "machine identity response carried no state object",
                               "machine_identity");
        return;
    }
    zcl_native_bridge_project(request, state, reply);
    json_free(&body);
}

/* ── Local pairing ceremony (accept side) ────────────────────────────── */

/* days arrives as JSON_INT or a decimal string depending on the transport;
 * both normalize to the integer the RPC adapter requires. */
static bool mesh_pair_input_days(const struct json_value *input,
                                 int64_t *days_out, bool *given_out)
{
    *given_out = false;
    const struct json_value *value = input ? json_get(input, "days") : NULL;
    if (!value)
        return true;
    if (value->type == JSON_INT) {
        *days_out = json_get_int(value);
        *given_out = true;
        return true;
    }
    if (value->type == JSON_STR) {
        const char *s = json_get_str(value);
        char *end = NULL;
        long parsed = s ? strtol(s, &end, 10) : 0;
        if (s && end && *end == '\0' && end != s) {
            *days_out = (int64_t)parsed;
            *given_out = true;
            return true;
        }
    }
    return false;
}

/* Apply a pairing RPC refusal body, preserving its code and evidence. */
static void mesh_pair_apply_refusal(struct zcl_command_reply *reply,
                                    struct json_value *body,
                                    const char *method)
{
    const char *code = json_get_str(json_get(body, "code"));
    const char *message = json_get_str(json_get(body, "message"));
    bool transient = code && (strcmp(code, "PEER_NOT_CONNECTED") == 0 ||
                              strcmp(code, "UNAVAILABLE") == 0);
    zcl_command_reply_fail(
        reply,
        transient ? ZCL_COMMAND_STATUS_BLOCKED : ZCL_COMMAND_STATUS_FAILED,
        transient ? ZCL_COMMAND_EXIT_TRANSIENT : ZCL_COMMAND_EXIT_FAILED,
        code && code[0] ? code : "MESH_PAIRING_REFUSED", "execute", transient,
        false,
        message && message[0] ? message : "the node refused the pairing command",
        method);
    json_copy(&reply->data, body);
}

/* Bridge one pairing RPC body; on success projects it, optionally marking
 * the reply mutated (commit/revoke write durable authority). */
static void mesh_pair_bridge(const struct zcl_command_request *request,
                             const struct json_value *input, const char *method,
                             bool mutates, struct zcl_command_reply *reply)
{
    struct json_value body;
    if (!mesh_status_rpc(input, method, &body, reply))
        return;
    if (!mesh_status_body_ok(&body)) {
        mesh_pair_apply_refusal(reply, &body, method);
        json_free(&body);
        return;
    }
    if (mutates)
        reply->error.mutated = true;
    zcl_native_bridge_project(request, &body, reply);
    json_free(&body);
}

void zcl_native_handle_ops_mesh_pair_invite(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    mesh_pair_bridge(request, request->input, "mesh_pairing_invite", true, reply);
}

void zcl_native_handle_ops_mesh_pair_join(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    mesh_pair_bridge(request, request->input, "mesh_pairing_join", true, reply);
}

void zcl_native_handle_ops_mesh_drop_send(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    mesh_pair_bridge(request, request->input, "mesh_drop_send", true, reply);
}

void zcl_native_handle_ops_mesh_drop_inbox(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    mesh_pair_bridge(request, request->input, "mesh_drop_inbox", false, reply);
}

void zcl_native_handle_ops_mesh_pair_plan(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR(NATIVE_MESH_TAG, "INVALID_REQUEST: null request or reply");
        return;
    }
    const struct json_value *input =
        request->input && request->input->type == JSON_OBJ ? request->input
                                                           : NULL;
    const char *peer = input ? json_get_str(json_get(input, "peer")) : NULL;
    struct json_value plan_input;
    json_init(&plan_input);
    json_set_object(&plan_input);
    if (peer && peer[0])
        json_push_kv_str(&plan_input, "peer", peer);
    mesh_pair_bridge(request, &plan_input, "mesh_pairing_plan", false, reply);
    json_free(&plan_input);
}

static void mesh_pair_copy_bool_opt(struct json_value *dst,
                                    const struct json_value *src,
                                    const char *key)
{
    const struct json_value *v = src ? json_get(src, key) : NULL;
    if (v && v->type == JSON_BOOL && json_get_bool(v))
        json_push_kv_bool(dst, key, true);
}

/* Fill the mesh_pairing_commit params from the validated request fields. */
static void mesh_pair_fill_commit_input(struct json_value *commit_input,
                                        const struct json_value *input,
                                        const char *fingerprint, int64_t days,
                                        bool days_given)
{
    const char *peer = input ? json_get_str(json_get(input, "peer")) : NULL;
    if (peer && peer[0])
        json_push_kv_str(commit_input, "peer", peer);
    json_push_kv_str(commit_input, "fingerprint", fingerprint);
    if (days_given)
        json_push_kv_int(commit_input, "days", days);
    /* Boolean opt-ins are forwarded verbatim so the RPC layer owns the type
     * check (a non-boolean there refuses with nothing written). */
    mesh_pair_copy_bool_opt(commit_input, input, "terminal");
    mesh_pair_copy_bool_opt(commit_input, input, "drop");
    mesh_pair_copy_bool_opt(commit_input, input, "compile");
}

void zcl_native_handle_ops_mesh_pair_commit(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR(NATIVE_MESH_TAG, "INVALID_REQUEST: null request or reply");
        return;
    }
    const struct json_value *input =
        request->input && request->input->type == JSON_OBJ ? request->input
                                                           : NULL;
    const char *fingerprint =
        input ? json_get_str(json_get(input, "fingerprint")) : NULL;
    if (!fingerprint || !fingerprint[0]) {
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                         ZCL_COMMAND_EXIT_INVALID, "MISSING_FINGERPRINT",
                         "normalize", false,
                         "fingerprint (64 lowercase hex) is required: compare "
                         "the peer's Noise fingerprint out of band (ops mesh "
                         "pair plan here, ops mesh identity on the other "
                         "machine)",
                         "fingerprint");
        return;
    }
    int64_t days = 0;
    bool days_given = false;
    if (!mesh_pair_input_days(input, &days, &days_given)) {
        mesh_status_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                         ZCL_COMMAND_EXIT_INVALID, "INVALID_DAYS",
                         "normalize", false, "days must be an integer",
                         "days");
        return;
    }
    struct json_value commit_input;
    json_init(&commit_input);
    json_set_object(&commit_input);
    mesh_pair_fill_commit_input(&commit_input, input, fingerprint, days,
                                days_given);
    mesh_pair_bridge(request, &commit_input, "mesh_pairing_commit", true,
                     reply);
    json_free(&commit_input);
}

void zcl_native_handle_ops_mesh_pair_list(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR(NATIVE_MESH_TAG, "INVALID_REQUEST: null request or reply");
        return;
    }
    struct json_value body = {0};
    if (!mesh_rpc_object("mesh_pairing_list", "[]", &body, reply))
        return;
    static const char *const fields[] = {
        "schema", "observed_at", "total", "active", "expired", "revoked",
        "truncated", "pairings",
    };
    mesh_copy_fields(&reply->data, &body, fields,
                     sizeof(fields) / sizeof(fields[0]));
    json_free(&body);
}

/* Forward the caller's confirmation token when one was given. */
static void mesh_revoke_push_confirm(struct json_value *input,
                                     const char *confirm)
{
    if (confirm && confirm[0])
        (void)json_push_kv_str(input, "confirm", confirm);
}

/* Plan stage: report the next commit payload built from the plan's token. */
static void mesh_revoke_stage_plan(struct zcl_command_reply *reply,
                                   const struct json_value *body,
                                   const char *pairing_id)
{
    const char *token = json_get_str(json_get(body, "confirmation"));
    struct json_value commit = {0};
    json_set_object(&commit);
    (void)json_push_kv_str(&commit, "pairing_id", pairing_id);
    (void)json_push_kv_str(&commit, "confirm", token ? token : "");
    char encoded[384];
    size_t wrote = json_write(&commit, encoded, sizeof(encoded));
    json_free(&commit);
    if (wrote >= sizeof(encoded))
        encoded[0] = '\0';
    (void)json_push_kv_str(&reply->data, "stage", "plan");
    (void)json_push_kv_bool(&reply->data, "committed", false);
    (void)json_push_kv_str(&reply->data, "commit_input", encoded);
}

/* Commit stage: authority changed unless the node reported an idempotent
 * replay of an earlier revocation. */
static void mesh_revoke_stage_commit(struct zcl_command_reply *reply,
                                     const struct json_value *body)
{
    const struct json_value *replayed = json_get(body, "idempotent_replay");
    reply->error.mutated = !(replayed && replayed->type == JSON_BOOL &&
                             json_get_bool(replayed));
    (void)json_push_kv_str(&reply->data, "stage", "commit");
    (void)json_push_kv_bool(&reply->data, "committed", true);
}

/* Revocation confirmation tokens are 112 lowercase hexadecimal characters. */
static bool mesh_lower_hex_is_valid(const char *hex, size_t expected_len)
{
    if (!hex || strlen(hex) != expected_len)
        return false;
    for (size_t i = 0; i < expected_len; i++) {
        char c = hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

void zcl_native_handle_ops_mesh_pair_revoke(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR(NATIVE_MESH_TAG, "INVALID_REQUEST: null request or reply");
        return;
    }
    const char *pairing_id = request->input
        ? json_get_str(json_get(request->input, "pairing_id")) : NULL;
    const struct json_value *confirm_v = request->input
        ? json_get(request->input, "confirm") : NULL;
    const char *confirm = confirm_v && confirm_v->type == JSON_STR
        ? json_get_str(confirm_v) : NULL;
    if (!mesh_id_is_valid(pairing_id)) {
        mesh_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                  "PAIRING_ID_REQUIRED", "normalize",
                  "pairing_id must be exactly 64 lowercase hexadecimal characters",
                  "pairing_id");
        return;
    }
    if (confirm_v && !mesh_lower_hex_is_valid(confirm, 112)) {
        mesh_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                  "INVALID_CONFIRMATION", "normalize",
                  "confirm must be the 112 lowercase hexadecimal confirmation "
                  "token returned by the plan stage",
                  "confirm");
        return;
    }

    struct json_value input = {0};
    json_set_object(&input);
    (void)json_push_kv_str(&input, "pairing_id", pairing_id);
    mesh_revoke_push_confirm(&input, confirm);
    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, &input);
    json_free(&input);
    char *params = rpc_arg_builder_to_json(&args);
    if (!params) {
        mesh_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                  "ARG_BUILD_FAILED", "normalize",
                  "could not encode the pairing revocation request",
                  "pairing_id");
        return;
    }

    bool committing = confirm && confirm[0];
    struct json_value body = {0};
    bool called = mesh_rpc_object(committing ? "mesh_pairing_revoke_commit"
                                              : "mesh_pairing_revoke_plan",
                                  params, &body, reply);
    free(params);
    if (!called)
        return;
    static const char *const fields[] = {
        "schema", "status", "pairing_id", "state", "expires_at",
        "revoked_at", "revocation_generation", "confirmation",
        "idempotent_replay",
    };
    mesh_copy_fields(&reply->data, &body, fields,
                     sizeof(fields) / sizeof(fields[0]));
    if (!committing)
        mesh_revoke_stage_plan(reply, &body, pairing_id);
    else
        mesh_revoke_stage_commit(reply, &body);
    json_free(&body);
}

/* ── Fleet view (ops.mesh.machines) ───────────────────────────────────── */

void zcl_native_handle_ops_mesh_machines(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply) {
        LOG_ERROR(NATIVE_MESH_TAG, "INVALID_REQUEST: null request or reply");
        return;
    }
    zcl_native_bridge_ensure_rpc();
    /* The server collects receipts for up to 12 s inside the call; the
     * default 10 s client deadline would abandon a healthy reply. */
    char *raw = node_rpc_call_deadline("mesh_machines", "[]",
                                       MESH_MACHINES_CLIENT_CONNECT_MS,
                                       MESH_MACHINES_CLIENT_TOTAL_MS);
    if (!raw) {
        mesh_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                  ZCL_COMMAND_EXIT_TRANSIENT, "NODE_UNAVAILABLE", "dispatch",
                  "the node did not answer the fleet request",
                  "mesh_machines");
        return;
    }
    struct json_value body = {0};
    bool parsed = json_read(&body, raw, strlen(raw));
    free(raw);
    const struct json_value *ok = parsed && body.type == JSON_OBJ
                                      ? json_get(&body, "ok") : NULL;
    if (!parsed || body.type != JSON_OBJ) {
        json_free(&body);
        mesh_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                  ZCL_COMMAND_EXIT_INTERNAL, "BAD_RPC_BODY", "serialize",
                  "the fleet RPC returned an unreadable body",
                  "mesh_machines");
        return;
    }
    if (!ok || ok->type != JSON_BOOL || !json_get_bool(ok)) {
        /* The method's own refusals carry ok:false with a string code. A
         * JSON-RPC error object ({"code":-32601,...}) — e.g. the running
         * node predates mesh_machines — has no ok field at all; both are
         * failures, never a projected success. */
        const char *code = json_get_str(json_get(&body, "code"));
        const char *message = json_get_str(json_get(&body, "message"));
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED,
                               code && code[0] ? code : "MESH_MACHINES_REFUSED",
                               "execute", false, false,
                               message && message[0]
                                   ? message
                                   : "the node refused the fleet request",
                               "mesh_machines");
        json_copy(&reply->data, &body);
        json_free(&body);
        return;
    }
    zcl_native_bridge_project(request, &body, reply);
    json_free(&body);
}

static void mesh_demo_result(struct json_value *data, const char *placement,
    const struct db_mesh_pairing *peer, int64_t elapsed, const char *sha256)
{
    char identity[65] = {0};
    if (peer)
        zcl_hex_encode(peer->peer_noise_pubkey, sizeof(peer->peer_noise_pubkey),
                       identity);
    json_push_kv_str(data, "executed_on", placement);
    json_push_kv_bool(data, "fresh_compile", sha256 != NULL);
    json_push_kv_str(data, "peer_name",
        !peer ? "" : peer->peer_endpoint[0] ? peer->peer_endpoint : peer->pairing_id);
    json_push_kv_str(data, "peer_identity", identity);
    json_push_kv_int(data, "elapsed_ms", elapsed);
    json_push_kv_str(data, "object_sha256", sha256 ? sha256 : "");
}

static void mesh_demo_refuse(struct zcl_command_reply *reply,
    const struct db_mesh_pairing *peer, int64_t start, const char *code,
    const char *message, const char *next)
{
    mesh_status_fail(reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_TRANSIENT,
                     code, "execute", true, message, "mesh.compile.demo");
    snprintf(reply->error.next_action, sizeof(reply->error.next_action), "%s", next);
    struct json_value facts = {0};
    json_set_object(&facts);
    mesh_demo_result(&facts, "refused", peer, platform_time_monotonic_ms() - start,
                     NULL);
    json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
}

static bool mesh_demo_select(const char *datadir, const struct json_value *selector,
                             struct db_mesh_pairing *peer)
{
    const char *peer_id = json_get_str(selector);
    if (selector && (!peer_id || !*peer_id))
        return false;
    struct sqlite3 *db;
    struct node_db ndb;
    if (zcl_native_node_db_open_readonly(datadir, &db, &ndb, NULL, 0)
        != ZCL_NODE_DB_RO_OK)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool found = peer_id
        ? db_mesh_pairing_find(&ndb, peer_id, peer) &&
          mesh_pairing_allows(peer, MESH_PAIRING_CAP_COMPILE, now)
        : db_mesh_pairing_list_live_checked(&ndb, peer, 1,
              MESH_PAIRING_CAP_COMPILE, now) == 1;
    zcl_native_node_db_close_readonly(&db, &ndb);
    return found;
}

static enum mesh_distcc_proof_result mesh_demo_compile(
    struct zcl_command_reply *reply, const char *socket_path,
    const struct db_mesh_pairing *peer, char sha[65], int64_t *compile_ms)
{
    static const uint8_t flags[] = "-std=c23";
    uint8_t nonce[16], digest[32];
    char nonce_hex[33], source[160];
    if (!zcl_random_secret_bytes(nonce, sizeof(nonce), "mesh_demo_nonce"))
        return MESH_DISTCC_PROOF_REFUSED;
    zcl_hex_encode(nonce, sizeof(nonce), nonce_hex);
    int len = snprintf(source, sizeof(source),
        "/* %s */\nstatic_assert(true);\nint z23_mesh_demo(void) { return 23; }\n",
        nonce_hex);
    if (len <= 0 || (size_t)len >= sizeof(source))
        return MESH_DISTCC_PROOF_REFUSED;
    struct vcs_dist_wire_req req = {
        .version = VCS_DIST_WIRE_VERSION,
        .flags_len = sizeof(flags) - 1u,
        .preproc_len = (uint32_t)len,
        .flags_bytes = flags,
        .preproc_bytes = (const uint8_t *)source,
    };
    /* The demo object and diagnostics are bounded to 64 KiB together. */
    size_t capacity = 65536u;
    uint8_t *buffer = zcl_reply_alloc(reply, capacity, "mesh_demo_response");
    if (!buffer)
        return MESH_DISTCC_PROOF_REFUSED;
    struct vcs_dist_wire_resp response;
    enum mesh_distcc_proof_result result = mesh_distcc_ipc_proof(
        socket_path, peer->peer_noise_pubkey, &req, buffer, capacity, &response);
    if (result == MESH_DISTCC_PROOF_REMOTE || result == MESH_DISTCC_PROOF_LOCAL_FALLBACK) {
        struct sha256_ctx hash;
        sha256_init(&hash);
        sha256_write(&hash, response.obj_bytes, response.obj_len);
        sha256_finalize(&hash, digest);
        zcl_hex_encode(digest, sizeof(digest), sha);
        *compile_ms = response.elapsed_ms > INT64_MAX
            ? INT64_MAX : (int64_t)response.elapsed_ms;
    }
    return result;
}

void zcl_native_handle_ops_mesh_compile_demo(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    int64_t start = platform_time_monotonic_ms();
    const struct json_value *input = request->input;
    const char *datadir = json_get_str(json_get(input, "datadir"));
    const char *socket_path = json_get_str(json_get(input, "socket"));
    struct db_mesh_pairing peer;
    if (!datadir || !*datadir)
        datadir = zcl_native_command_datadir();
    if (!mesh_demo_select(datadir, json_get(input, "peer"), &peer)) {
        mesh_demo_refuse(reply, NULL, start, "COMPILE_PAIRING_REQUIRED",
            "No active local pairing grants compile. A new two-way setup needs "
            "z23 ops mesh pair commit --compile on both machines.",
            "z23 pair invite --allow=compile");
        reply->error.human_action_required = true;
        (void)zcl_command_reply_add_next(reply, "ops.mesh.pair.invite",
            "{\"allow\":\"compile\"}", "create a compile-enabled invite");
        return;
    }
    if (!socket_path || !*socket_path)
        socket_path = getenv("ZCL_DISTCC_SOCK");
    char path[104];
    if (!socket_path || !*socket_path) {
        int n = snprintf(path, sizeof(path), "%s/distcc.sock", datadir);
        socket_path = n > 0 && (size_t)n < sizeof(path) ? path : NULL;
    }
    char sha[65];
    int64_t compile_ms = 0;
    switch (mesh_demo_compile(reply, socket_path, &peer, sha, &compile_ms)) {
    case MESH_DISTCC_PROOF_REMOTE:
        mesh_demo_result(&reply->data, "remote", &peer, compile_ms, sha);
        break;
    case MESH_DISTCC_PROOF_LOCAL_FALLBACK:
        mesh_demo_result(&reply->data, "local_fallback", NULL, compile_ms, sha);
        break;
    case MESH_DISTCC_PROOF_UNAVAILABLE:
        mesh_demo_refuse(reply, &peer, start, "DISTCC_IPC_UNAVAILABLE",
            "The owner-private distcc socket is unavailable. Start the local node with the selected datadir.",
            "z23");
        reply->error.human_action_required = true;
        break;
    case MESH_DISTCC_PROOF_REFUSED:
        mesh_demo_refuse(reply, &peer, start, "FRESH_COMPILE_UNCONFIRMED",
            "The bridge did not confirm a fresh compile. Check the pairing connection and compatible C23 toolchains.",
            "z23 machines");
        (void)zcl_command_reply_add_next(reply, "ops.mesh.machines", "{}",
                                         "check paired-machine reachability");
        break;
    }
}

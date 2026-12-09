/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Local pairing ceremony RPC adapter (plan/commit). Inspection and
 * revocation belong to the mesh pairing controller's list/revoke methods.
 * Mirrors the boot_mesh_status_rpc.c precedent: every refusal carries an
 * explanatory body, every durable write goes through mesh_pairing_service
 * (ActiveRecord lifecycle) — never raw SQL here. */

#include "config/boot_mesh_pairing.h"
#include "boot_mesh_invite_private.h"
#include "boot_rpc_json_helpers.h"

#include "config/boot_mesh_status.h"
#include "config/runtime.h"
#include "base/hex.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "rpc/server.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

static bool input_days(const struct json_value *in, int64_t *days_out,
                       bool *given_out)
{
    *given_out = false;
    const struct json_value *value = in ? json_get(in, "days") : NULL;
    if (!value)
        return true;
    if (value->type == JSON_INT) {
        *days_out = json_get_int(value);
        *given_out = true;
        return true;
    }
    return false; /* a days value that is not an integer is a bad argument */
}

/* Optional capability flags default to false and reject every non-boolean. */
static bool input_capability(const struct json_value *in, const char *key,
                             bool *enabled_out)
{
    *enabled_out = false;
    const struct json_value *value = in ? json_get(in, key) : NULL;
    if (!value)
        return true;
    if (value->type == JSON_BOOL) {
        *enabled_out = json_get_bool(value);
        return true;
    }
    return false;
}

static const char *pairing_capability_text(uint64_t mask)
{
    static const char *const names[8] = {
        "status_read",
        "status_read+terminal_exec",
        "status_read+compile",
        "status_read+terminal_exec+compile",
        "status_read+private_object",
        "status_read+terminal_exec+private_object",
        "status_read+compile+private_object",
        "status_read+terminal_exec+compile+private_object",
    };
    unsigned idx = 0;
    if ((mask & MESH_PAIRING_CAP_TERMINAL_EXEC) != 0)
        idx |= 1u;
    if ((mask & MESH_PAIRING_CAP_COMPILE) != 0)
        idx |= 2u;
    if ((mask & MESH_PAIRING_CAP_PRIVATE_OBJECT) != 0)
        idx |= 4u;
    return names[idx];
}

/* Redacted owner view of a durable record, identical in shape to the
 * controller's `ops mesh pair list` rows: domain-separated fingerprints and
 * local policy only, never raw public keys. */
static void pairing_view_json(struct json_value *value,
                              const struct mesh_pairing_public_view *view)
{
    json_set_object(value);
    json_push_kv_str(value, "pairing_id", view->pairing_id);
    json_push_kv_str(value, "peer_master_fingerprint",
                     view->peer_master_fingerprint);
    json_push_kv_str(value, "peer_noise_fingerprint",
                     view->peer_noise_fingerprint);
    json_push_kv_int(value, "capability_mask", (int64_t)view->capability_mask);
    json_push_kv_str(value, "capability",
                     pairing_capability_text(view->capability_mask));
    json_push_kv_int(value, "delegation_sequence",
                     (int64_t)view->delegation_sequence);
    json_push_kv_int(value, "paired_at", view->paired_at);
    json_push_kv_int(value, "expires_at", view->expires_at);
    json_push_kv_int(value, "revoked_at", view->revoked_at);
    json_push_kv_int(value, "revocation_generation",
                     (int64_t)view->revocation_generation);
    json_push_kv_str(value, "state", view->state);
}

/* Re-reads the just-committed record through the service's redacted list
 * projection so the commit reply renders exactly like a pair list row. */
static bool pairing_public_view_by_id(const char *pairing_id,
                                      struct mesh_pairing_public_view *out)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !app_runtime_node_db_handle_open(ndb)) {
        LOG_ERROR("net.mesh_pairing", "commit view: node_db unavailable");
        return false;
    }
    struct mesh_pairing_public_view views[MESH_PAIRING_LIST_MAX];
    size_t count = 0;
    struct db_mesh_pairing_counts counts;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!mesh_pairing_service_list(ndb, now, views, MESH_PAIRING_LIST_MAX,
                                   &count, &counts)) {
        LOG_ERROR("net.mesh_pairing", "commit view: service list failed");
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(views[i].pairing_id, pairing_id) == 0) {
            *out = views[i];
            return true;
        }
    }
    LOG_ERROR("net.mesh_pairing",
              "commit view: accepted pairing_id missing from list");
    return false;
}

static const char *plan_result_message(
    enum boot_mesh_pairing_plan_result result)
{
    switch (result) {
    case MESH_PAIR_PLAN_PEER_NOT_CONNECTED:
        return "no connected peer with an established Noise session matches; "
               "no dial is attempted";
    case MESH_PAIR_PLAN_AMBIGUOUS_PEER:
        return "the selector matched more than one peer; narrow it with a "
               "longer fingerprint prefix";
    case MESH_PAIR_PLAN_NOISE_DISABLED:
        return "the Noise transport is disabled on this node";
    case MESH_PAIR_PLAN_DELEGATION_UNAVAILABLE:
        return "No saved ZID authorization matches this device's secure connection key. "
               "Check the device identity and its ZID authorization before pairing again.";
    default:
        return "Device pairing is unavailable right now. Check the node status before trying again.";
    }
}

static const char *plan_result_code(enum boot_mesh_pairing_plan_result result)
{
    switch (result) {
    case MESH_PAIR_PLAN_PEER_NOT_CONNECTED: return "PEER_NOT_CONNECTED";
    case MESH_PAIR_PLAN_AMBIGUOUS_PEER: return "AMBIGUOUS_PEER";
    case MESH_PAIR_PLAN_NOISE_DISABLED: return "NOISE_TRANSPORT_DISABLED";
    case MESH_PAIR_PLAN_DELEGATION_UNAVAILABLE:
        return "DELEGATION_UNAVAILABLE";
    default: return "UNAVAILABLE";
    }
}

/* One peer over several transports is one candidate, so AMBIGUOUS_PEER means
 * different Noise fingerprints: name them so the operator can pick. */
static void plan_refusal(struct json_value *result,
                         enum boot_mesh_pairing_plan_result planned)
{
    if (planned != MESH_PAIR_PLAN_AMBIGUOUS_PEER) {
        boot_rpc_error(result, plan_result_code(planned),
                  plan_result_message(planned));
        return;
    }
    char shown[128];
    char message[320];
    boot_mesh_pairing_ambiguity(shown, sizeof(shown));
    snprintf(message, sizeof(message),
             "%s; distinct Noise fingerprints (first %d hex): %s",
             plan_result_message(planned), BOOT_MESH_PAIRING_SHORT_FP, shown);
    boot_rpc_error(result, plan_result_code(planned), message);
}

/* `fleet roles grant --fp=` wants the fingerprint the role checker itself
 * derives (boot_mesh_pairing_role_fp_hex asks that checker; nothing here
 * hashes). A fleet pull is answered on the asker's ONLINE key (in the pairing
 * delegation, printed here) while posts are ingested on the signer's board
 * HOST key (not in the delegation), so a peer needs a grant for each. */
static void plan_role_fingerprints(struct json_value *result,
                                   const struct boot_mesh_pairing_plan *plan)
{
    char fp[65];
    if (boot_mesh_pairing_role_fp_hex(plan->peer_online_pubkey, fp))
        json_push_kv_str(result, "peer_online_key_role_fp", fp);
    else
        json_push_kv_str(result, "peer_online_key_role_fp_unavailable",
                         "no role checker is installed on this node");
    json_push_kv_str(
        result, "peer_board_host_key_role_fp_how",
        "not in the delegation: run `z23 fleet board status` on the peer and "
        "pass its `host_role_fp` to `fleet roles grant --fp=`");
}

static bool rpc_mesh_pairing_plan(const struct json_value *params, bool help,
                                  struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_pairing_plan {\"peer\":\"<addr substring or Noise "
                     "fingerprint hex prefix>\"} — peer optional when exactly "
                     "one session peer is connected");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    const char *selector = boot_rpc_input_str(in, "peer");
    struct boot_mesh_pairing_plan plan;
    enum boot_mesh_pairing_plan_result planned =
        boot_mesh_pairing_plan(selector, &plan);
    if (planned != MESH_PAIR_PLAN_OK) {
        plan_refusal(result, planned);
        return true;
    }
    char hex[65];
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "peer_addr", plan.peer_addr);
    zcl_hex_encode(plan.peer_noise_fingerprint, 32, hex);
    json_push_kv_str(result, "peer_noise_fingerprint_sha3", hex);
    zcl_hex_encode(plan.peer_noise_static, 32, hex);
    json_push_kv_str(result, "peer_noise_static", hex);
    zcl_hex_encode(plan.peer_master_pubkey, 32, hex);
    json_push_kv_str(result, "peer_master_pubkey", hex);
    json_push_kv_int(result, "delegation_not_before",
                     (int64_t)plan.delegation_not_before);
    json_push_kv_int(result, "delegation_expiry",
                     (int64_t)plan.delegation_expiry);
    json_push_kv_int(result, "delegation_sequence",
                     (int64_t)plan.delegation_sequence);
    json_push_kv_int(result, "delegation_beacon_height",
                     (int64_t)plan.delegation_beacon_height);
    json_push_kv_int(result, "capability_mask",
                     (int64_t)plan.capability_mask);
    json_push_kv_str(result, "capability", "status-read");
    json_push_kv_int(result, "default_days", BOOT_MESH_PAIRING_DEFAULT_DAYS);
    json_push_kv_int(result, "max_days", BOOT_MESH_PAIRING_MAX_DAYS);
    json_push_kv_int(result, "would_expire_at", plan.default_expires_at);
    json_push_kv_str(result, "pairing_id", plan.pairing_id);
    if (plan.existing_state[0])
        json_push_kv_str(result, "existing_state", plan.existing_state);
    plan_role_fingerprints(result, &plan);
    return true;
}

static bool rpc_mesh_pairing_commit(const struct json_value *params, bool help,
                                    struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_pairing_commit {\"peer\":\"<selector>\","
                     "\"fingerprint\":\"<64 lowercase hex>\",\"days\":7,"
                     "\"terminal\":true,\"drop\":true,\"compile\":true} - "
                     "fingerprint is the mandatory out-of-band compared "
                     "value; days defaults to 7 (max 30); terminal, drop and "
                     "compile are explicit capability opt-ins, never widened later");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    const char *selector = boot_rpc_input_str(in, "peer");
    const char *fingerprint_hex = boot_rpc_input_str(in, "fingerprint");
    if (!fingerprint_hex) {
        boot_rpc_error(result, "MISSING_FINGERPRINT",
                  "fingerprint is mandatory: compare the peer's Noise "
                  "fingerprint out of band (ops mesh identity on the other "
                  "machine) and pass it here; nothing was written");
        return true;
    }
    uint8_t fingerprint[32];
    if (!boot_mesh_pairing_decode_fingerprint(fingerprint_hex, fingerprint)) {
        boot_rpc_error(result, "INVALID_FINGERPRINT",
                  "fingerprint must be 64 canonical lowercase hex chars");
        return true;
    }
    int64_t days = 0;
    bool days_given = false;
    if (!input_days(in, &days, &days_given)) {
        boot_rpc_error(result, "INVALID_DAYS", "days must be an integer");
        return true;
    }
    if (days_given && !boot_mesh_pairing_days_valid(days)) {
        boot_rpc_error(result, "DAYS_OUT_OF_RANGE",
                  "days must be in [1, 30]; nothing was written");
        return true;
    }
    bool terminal = false, drop = false, compile = false;
    if (!input_capability(in, "terminal", &terminal)) {
        boot_rpc_error(result, "INVALID_TERMINAL",
                  "terminal must be a boolean; nothing was written");
        return true;
    }
    if (!input_capability(in, "drop", &drop)) {
        boot_rpc_error(result, "INVALID_DROP",
                  "drop must be a boolean; nothing was written");
        return true;
    }
    if (!input_capability(in, "compile", &compile)) {
        boot_rpc_error(result, "INVALID_COMPILE",
                  "compile must be a boolean; nothing was written");
        return true;
    }
    struct db_mesh_pairing row;
    enum mesh_pairing_reason service_reason = MESH_PAIRING_OK;
    enum boot_mesh_pairing_commit_result committed = boot_mesh_pairing_commit(
        selector, fingerprint, days, days_given, terminal, drop, compile, &row,
        &service_reason);
    if (committed != MESH_PAIR_COMMIT_OK) {
        if (committed == MESH_PAIR_COMMIT_SERVICE_REFUSED) {
            boot_rpc_error(result, boot_mesh_pairing_reason_code(service_reason),
                      "the pairing authority refused the commit; nothing was "
                      "written (see mesh_pairing_reason for the code)");
            return true;
        }
        enum boot_mesh_pairing_plan_result as_plan =
            (enum boot_mesh_pairing_plan_result)committed;
        plan_refusal(result, as_plan);
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    struct mesh_pairing_public_view view;
    if (pairing_public_view_by_id(row.pairing_id, &view)) {
        struct json_value record;
        json_init(&record);
        pairing_view_json(&record, &view);
        json_push_kv(result, "pairing", &record);
        json_free(&record);
    } else {
        /* The write landed; only the redacted re-read failed. */
        json_push_kv_str(result, "pairing_id", row.pairing_id);
    }
    return true;
}

void boot_mesh_pairing_register_rpc(struct rpc_table *table)
{
    const struct rpc_command commands[] = {
        {"mesh", "mesh_pairing_plan", rpc_mesh_pairing_plan, true},
        {"mesh", "mesh_pairing_commit", rpc_mesh_pairing_commit, true},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        rpc_table_must_append(table, &commands[i]);
    const struct rpc_command invite = {
        "mesh", "mesh_pairing_invite", rpc_mesh_pairing_invite, true};
    const struct rpc_command join = {
        "mesh", "mesh_pairing_join", rpc_mesh_pairing_join, true};
    rpc_table_must_append(table, &invite);
    rpc_table_must_append(table, &join);
}

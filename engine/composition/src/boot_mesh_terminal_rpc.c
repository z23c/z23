/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Nonblocking mesh terminal client RPC adapter. Mirrors the
 * boot_mesh_status_rpc.c begin/poll precedent: open reserves one bounded
 * client session and returns its terminal id; poll reports the honest
 * state machine; read drains bounded pending output; write sends bounded
 * keyboard DATA; resize and close are best-effort verbs on a live
 * session. */

#include "config/boot_mesh_terminal.h"
#include "config/mesh_vpn.h"
#include "boot_mesh_terminal_internal.h"
#include "boot_rpc_json_helpers.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "rpc/server.h"
#include "util/log_macros.h"

#include <stdlib.h>
#include <string.h>

static bool input_u64(const struct json_value *in, const char *key,
                      uint64_t *out)
{
    const struct json_value *value = in ? json_get(in, key) : NULL;
    if (!value || value->type != JSON_INT)
        return false;
    *out = (uint64_t)json_get_int(value);
    return true;
}

/* Named refusal text for each failed open result, so the client's error
 * carries an honest reason alongside the machine-readable code. */
static const char *mesh_terminal_open_refusal_message(
    enum boot_mesh_terminal_open_result opened)
{
    switch (opened) {
    case MESH_TERMINAL_OPEN_NOT_PAIRED:
        return "no local pairing record authorizes that peer";
    case MESH_TERMINAL_OPEN_REVOKED:
        return "the pairing is revoked";
    case MESH_TERMINAL_OPEN_EXPIRED:
        return "the pairing has expired";
    case MESH_TERMINAL_OPEN_PEER_NOT_CONNECTED:
        return "the paired peer has no established Noise session; no "
               "dial is attempted";
    case MESH_TERMINAL_OPEN_NOISE_DISABLED:
        return "the Noise transport is disabled on this node";
    case MESH_TERMINAL_OPEN_IDENTITY_UNAVAILABLE:
        return "this node's filed ZID delegation is unavailable";
    case MESH_TERMINAL_OPEN_PEER_IDENTITY_UNAVAILABLE:
        return "the paired peer has no unique active ZID delegation "
               "that authorizes this pairing";
    case MESH_TERMINAL_OPEN_BUSY:
        return "all remote terminal sessions are in use; close a session and try again";
    case MESH_TERMINAL_OPEN_SEND_FAILED:
        return "could not send the terminal request to the paired device; try again";
    default:
        return "remote terminal access is unavailable; try again later";
    }
}

static bool rpc_mesh_terminal_open(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_terminal_open {\"pairing_id\":\"<alias|ip|64 "
                     "hex>\",\"cols\":80,\"rows\":24}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    const char *raw_id = boot_rpc_input_str(in, "pairing_id");
    char pairing_id[65];
    bool ambiguous = false;
    if (!mesh_vpn_resolve_peer_hex(raw_id, pairing_id, &ambiguous)) {
        boot_rpc_error(result,
                       ambiguous ? "PEER_AMBIGUOUS" : "INVALID_PAIRING_ID",
                       ambiguous
                           ? "peer selector matches more than one paired machine"
                           : "pairing_id must be 64 canonical lowercase hex "
                             "chars or a known MagicDNS alias");
        return true;
    }
    uint64_t cols = 0, rows = 0;
    if ((json_get(in, "cols") && !input_u64(in, "cols", &cols)) ||
        (json_get(in, "rows") && !input_u64(in, "rows", &rows)) ||
        cols > MESH_TERMINAL_MAX_COLS || rows > MESH_TERMINAL_MAX_ROWS) {
        boot_rpc_error(result, "INVALID_GEOMETRY",
                  "cols/rows must be integers within the protocol geometry ceiling");
        return true;
    }
    uint8_t terminal_id[32];
    enum boot_mesh_terminal_open_result opened =
        boot_mesh_terminal_client_open(pairing_id, (uint16_t)cols,
                                       (uint16_t)rows, terminal_id);
    if (opened != MESH_TERMINAL_OPEN_OK) {
        boot_rpc_error(result, boot_mesh_terminal_open_result_string(opened),
                  mesh_terminal_open_refusal_message(opened));
        return true;
    }
    char terminal_hex[65];
    zcl_hex_encode(terminal_id, 32, terminal_hex);
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "state", "opening");
    json_push_kv_str(result, "terminal_id", terminal_hex);
    json_push_kv_str(result, "pairing_id", pairing_id);
    json_push_kv_int(result, "receipt_timeout_seconds",
                     MESH_TERMINAL_CLIENT_RECEIPT_TIMEOUT_SECONDS);
    return true;
}

/* Honest state machine view: OPENING waits for the OK receipt inside the
 * answer window; LIVE pumps; REFUSED carries the named receipt verdict;
 * ENDED carries the verdict plus a locally named close reason when one
 * exists (a CLOSED receipt's reason lives in its evidence capsule on the
 * responder). The receipt reached this point only after signature,
 * open-binding, session-binding, and responder-identity verification. */
void boot_mesh_terminal_client_view_json(struct json_value *result,
                             enum boot_mesh_terminal_client_state state,
                             const struct boot_mesh_terminal_client_view
                                 *view)
{
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "state",
                     boot_mesh_terminal_client_state_string(state));
    if (state == MESH_TERMINAL_CLIENT_REFUSED ||
        state == MESH_TERMINAL_CLIENT_ENDED)
        json_push_kv_str(result, "verdict",
                         mesh_terminal_receipt_status_string(view->verdict));
    if (state == MESH_TERMINAL_CLIENT_ENDED && view->close_reason_named)
        json_push_kv_str(result, "close_reason",
                         mesh_terminal_close_reason_string(
                             view->close_reason));
    json_push_kv_int(result, "cols", (int64_t)view->cols);
    json_push_kv_int(result, "rows", (int64_t)view->rows);
    json_push_kv_int(result, "bytes_in", (int64_t)view->bytes_in);
    json_push_kv_int(result, "bytes_out", (int64_t)view->bytes_out);
    json_push_kv_int(result, "output_pending", (int64_t)view->output_pending);
    json_push_kv_int(result, "idle_seconds", (int64_t)view->idle_seconds);
    if (view->evidence_valid) {
        struct json_value evidence;
        json_init(&evidence);
        json_set_object(&evidence);
        json_push_kv_int(&evidence, "bytes_in",
                         (int64_t)view->evidence_bytes_in);
        json_push_kv_int(&evidence, "bytes_out",
                         (int64_t)view->evidence_bytes_out);
        json_push_kv_int(&evidence, "duration_s",
                         (int64_t)view->evidence_duration_s);
        json_push_kv_str(&evidence, "reason", view->evidence_reason);
        if (view->evidence_has_exit)
            json_push_kv_int(&evidence, "exit_code",
                             (int64_t)view->evidence_exit_code);
        if (view->evidence_status_malformed)
            json_push_kv_bool(&evidence, "status_malformed", true);
        if (view->evidence_signal > 0)
            json_push_kv_int(&evidence, "signal",
                             (int64_t)view->evidence_signal);
        json_push_kv(result, "close_evidence", &evidence);
        json_free(&evidence);
    }
}

static bool rpc_mesh_terminal_poll(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_terminal_poll {\"terminal_id\":\"<64 lowercase "
                     "hex>\"}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint8_t terminal_id[32];
    if (!boot_rpc_input_hex32(in, "terminal_id", terminal_id)) {
        boot_rpc_error(result, "INVALID_TERMINAL_ID",
                  "terminal_id must be 64 canonical lowercase hex chars");
        return true;
    }
    struct boot_mesh_terminal_client_view view;
    enum boot_mesh_terminal_client_state state =
        boot_mesh_terminal_client_poll(terminal_id, &view);
    switch (state) {
    case MESH_TERMINAL_CLIENT_UNKNOWN:
        boot_rpc_error(result, "TERMINAL_UNKNOWN",
                  "terminal_id is unknown or from a previous run");
        return true;
    default:
        boot_mesh_terminal_client_view_json(result, state, &view);
        return true;
    }
}

static bool rpc_mesh_terminal_read(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_terminal_read {\"terminal_id\":\"<64 lowercase "
                     "hex>\",\"max_bytes\":8192}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint8_t terminal_id[32];
    if (!boot_rpc_input_hex32(in, "terminal_id", terminal_id)) {
        boot_rpc_error(result, "INVALID_TERMINAL_ID",
                  "terminal_id must be 64 canonical lowercase hex chars");
        return true;
    }
    uint64_t max_bytes = 8192;
    if ((json_get(in, "max_bytes") && !input_u64(in, "max_bytes", &max_bytes)) ||
        max_bytes == 0 || max_bytes > MESH_TERMINAL_CLIENT_OUTPUT_MAX) {
        boot_rpc_error(result, "INVALID_MAX_BYTES",
                       "max_bytes must be a positive integer within the output window");
        return true;
    }

    /* Poll first: watchdogs must run even when the reader only drains. */
    struct boot_mesh_terminal_client_view view;
    enum boot_mesh_terminal_client_state state =
        boot_mesh_terminal_client_poll(terminal_id, &view);
    if (state == MESH_TERMINAL_CLIENT_UNKNOWN) {
        boot_rpc_error(result, "TERMINAL_UNKNOWN",
                  "terminal_id is unknown or from a previous run");
        return true;
    }
    uint8_t *buffer = zcl_malloc(max_bytes, "mesh_terminal_rpc.read");
    if (!buffer) {
        boot_rpc_error(result, "READ_ALLOC_FAILED",
                  "the output drain buffer could not be allocated");
        return true;
    }
    size_t moved =
        boot_mesh_terminal_client_drain(terminal_id, buffer,
                                        (size_t)max_bytes);
    char *hex = NULL;
    if (moved) {
        hex = zcl_malloc(moved * 2u + 1u, "mesh_terminal_rpc.read_hex");
        if (hex)
            zcl_hex_encode(buffer, moved, hex);
    }
    free(buffer);
    if (moved && !hex) {
        boot_rpc_error(result, "READ_ALLOC_FAILED",
                  "the output hex buffer could not be allocated");
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "state",
                     boot_mesh_terminal_client_state_string(state));
    json_push_kv_int(result, "output_bytes", (int64_t)moved);
    if (hex) {
        json_push_kv_str(result, "output_hex", hex);
        free(hex);
    }
    json_push_kv_int(result, "output_pending", (int64_t)view.output_pending);
    return true;
}

static bool rpc_mesh_terminal_write(const struct json_value *params,
                                    bool help, struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_terminal_write {\"terminal_id\":\"<64 lowercase "
                     "hex>\",\"input_hex\":\"<hex bytes>\"}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint8_t terminal_id[32];
    if (!boot_rpc_input_hex32(in, "terminal_id", terminal_id)) {
        boot_rpc_error(result, "INVALID_TERMINAL_ID",
                  "terminal_id must be 64 canonical lowercase hex chars");
        return true;
    }
    const char *input_hex = boot_rpc_input_str(in, "input_hex");
    size_t hex_len = input_hex ? strlen(input_hex) : 0;
    if (hex_len > 2u * MESH_TERMINAL_PASTE_MAX) {
        boot_rpc_error(result, "PASTE_TOO_LARGE",
                       "split input into writes of at most 64465 decoded bytes");
        return true;
    }
    if (hex_len % 2u != 0) {
        boot_rpc_error(result, "INVALID_INPUT", "input_hex must be even-length hex");
        return true;
    }
    if (hex_len == 0) {
        boot_rpc_error(result, "INVALID_INPUT", "input_hex is empty");
        return true;
    }
    size_t len = hex_len / 2u;
    uint8_t *bytes = zcl_malloc(len, "mesh_terminal_rpc.write");
    if (!bytes || !zcl_hex_decode_lower(input_hex, bytes, len)) {
        free(bytes);
        boot_rpc_error(result, "INVALID_INPUT",
                  "input_hex is not valid lowercase hex");
        return true;
    }
    enum terminal_write_result sent = boot_mesh_terminal_write_result(terminal_id, bytes, len);
    free(bytes);
    if (sent == TERMINAL_WRITE_WAIT) {
        boot_rpc_error(result, "INSUFFICIENT_CREDIT",
                       "no bytes sent; retry when stream credit is replenished");
        return true;
    }
    if (sent != TERMINAL_WRITE_SENT) {
        boot_rpc_error(result, "WRITE_REFUSED",
                  "the session is not live, the peer session is gone, or "
                  "the keyboard budget is exhausted");
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_int(result, "bytes_sent", (int64_t)len);
    return true;
}

static bool rpc_mesh_terminal_resize(const struct json_value *params,
                                     bool help, struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_terminal_resize {\"terminal_id\":\"<64 lowercase "
                     "hex>\",\"cols\":80,\"rows\":24}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint8_t terminal_id[32];
    if (!boot_rpc_input_hex32(in, "terminal_id", terminal_id)) {
        boot_rpc_error(result, "INVALID_TERMINAL_ID",
                  "terminal_id must be 64 canonical lowercase hex chars");
        return true;
    }
    uint64_t cols = 0, rows = 0;
    if (!input_u64(in, "cols", &cols) || !input_u64(in, "rows", &rows) ||
        cols == 0 || cols > MESH_TERMINAL_MAX_COLS || rows == 0 ||
        rows > MESH_TERMINAL_MAX_ROWS) {
        boot_rpc_error(result, "INVALID_GEOMETRY",
                  "cols/rows must be within the protocol geometry ceiling");
        return true;
    }
    if (!boot_mesh_terminal_client_resize(terminal_id, (uint16_t)cols,
                                          (uint16_t)rows)) {
        boot_rpc_error(result, "RESIZE_REFUSED",
                  "the session is not live or the peer session is gone");
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    return true;
}

static bool rpc_mesh_terminal_close(const struct json_value *params, bool help,
                                    struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_terminal_close {\"terminal_id\":\"<64 lowercase "
                     "hex>\"}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint8_t terminal_id[32];
    if (!boot_rpc_input_hex32(in, "terminal_id", terminal_id)) {
        boot_rpc_error(result, "INVALID_TERMINAL_ID",
                  "terminal_id must be 64 canonical lowercase hex chars");
        return true;
    }
    if (!boot_mesh_terminal_client_close(terminal_id)) {
        boot_rpc_error(result, "TERMINAL_UNKNOWN",
                  "terminal_id is unknown or from a previous run");
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "state", "ended");
    return true;
}

void boot_mesh_terminal_register_rpc(struct rpc_table *table)
{
    if (!table) {
        LOG_ERROR("net.mesh_terminal", "RPC registration requires rpc_table");
        return;
    }
    const struct rpc_command commands[] = {
        {"mesh", "mesh_terminal_open", rpc_mesh_terminal_open, true},
        {"mesh", "mesh_terminal_poll", rpc_mesh_terminal_poll, true},
        {"mesh", "mesh_terminal_read", rpc_mesh_terminal_read, true},
        {"mesh", "mesh_terminal_write", rpc_mesh_terminal_write, true},
        {"mesh", "mesh_terminal_resize", rpc_mesh_terminal_resize, true},
        {"mesh", "mesh_terminal_close", rpc_mesh_terminal_close, true},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        rpc_table_must_append(table, &commands[i]);
}

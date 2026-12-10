/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Resident JSON-RPC adapters for private drop send and inbox. */
#include "boot_rpc_json_helpers.h"
#include "config/boot_mesh_drop.h"
#include "config/mesh_vpn.h"

#include "rpc/server.h"
#include "util/log_macros.h"

#include <string.h>

static bool rpc_mesh_drop_send(const struct json_value *params, bool help,
                               struct json_value *result)
{
    if (help) {
        json_set_str(result, "mesh_drop_send {to: alias|ip|pairing id|@fingerprint, path: local file}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    const char *to = boot_rpc_input_str(in, "to");
    const char *path = boot_rpc_input_str(in, "path");
    if (!to || !to[0] || !path || !path[0]) {
        boot_rpc_error(result, "DROP_INPUT", "to and path are required");
        return true;
    }
    char resolved[65];
    if (to[0] != '@') {
        bool ambiguous = false;
        if (mesh_vpn_resolve_peer_hex(to, resolved, &ambiguous))
            to = resolved;
        else if (ambiguous) {
            boot_rpc_error(result, "PEER_AMBIGUOUS",
                           "peer selector matches more than one paired machine");
            return true;
        }
    }
    struct mesh_drop_result sent;
    enum mesh_drop_result_code code = boot_mesh_drop_send(to, path, &sent);
    if (code != MESH_DROP_RESULT_OK || !sent.delivered) {
        boot_rpc_error(result, sent.refusal[0] ? sent.refusal : "DROP_REFUSED",
                       "The private drop was refused; no unverified content was published.");
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "schema", "zcl.mesh.drop.receipt.v1");
    json_push_kv_bool(result, "delivered", true);
    json_push_kv_str(result, "pairing_id", sent.pairing_id);
    json_push_kv_str(result, "name", sent.name);
    json_push_kv_str(result, "sha256", sent.sha256);
    json_push_kv_int(result, "size", (int64_t)sent.size);
    return true;
}

static bool rpc_mesh_drop_inbox(const struct json_value *params, bool help,
                                struct json_value *result)
{
    if (help) {
        json_set_str(result, "mesh_drop_inbox - list verified private drops");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    if (in && json_size(in) != 0) {
        boot_rpc_error(result, "DROP_INPUT", "mesh_drop_inbox accepts no input object");
        return true;
    }
    if (!boot_mesh_drop_inbox_json(result)) {
        boot_rpc_error(result, "DROP_INBOX_UNAVAILABLE",
                       "The private drop inbox could not be read safely.");
        return true;
    }
    return true;
}

void boot_mesh_drop_register_rpc(struct rpc_table *table)
{
    if (!table) {
        LOG_ERROR("net.mesh_drop", "RPC registration requires rpc_table");
        return;
    }
    const struct rpc_command commands[] = {
        {"mesh", "mesh_drop_send", rpc_mesh_drop_send, true},
        {"mesh", "mesh_drop_inbox", rpc_mesh_drop_inbox, true},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        rpc_table_must_append(table, &commands[i]);
}

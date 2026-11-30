/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Observe one local store's accepted publisher cursor without writes. */
#include "base/hex.h"
#include "chain/chainparams.h"
#include "command/native_command.h"
#include "config/runtime.h"
#include "json/json.h"
#include "keys/pubkey.h"
#include "vcs/package_store.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool publisher_input(const struct zcl_command_request *request,
                            const char **hex, const char **datadir, uint8_t out[33])
{
    *hex = json_get_str(json_get(request->input, "publisher_pubkey"));
    const struct json_value *value = json_get(request->input, "datadir");
    *datadir = value ? json_get_str(value) : zcl_native_command_datadir();
    if (!*hex || strlen(*hex) != 66 || !zcl_hex_decode_lower(*hex, out, 33) ||
        (out[0] != 2 && out[0] != 3) || (value && value->type != JSON_STR) ||
        !*datadir || !(*datadir)[0])
        return false;
    struct pubkey key;
    pubkey_set(&key, out, 33);
    return pubkey_is_fully_valid(&key);
}

static bool publisher_render(struct zcl_command_reply *reply, const char *hex,
                             bool found, uint64_t sequence, const uint8_t id[32])
{
    if (!json_push_kv_str(&reply->data, "publisher_pubkey", hex) ||
        !json_push_kv_bool(&reply->data, "found", found) ||
        !json_push_kv_str(&reply->data, "scope", "selected_store_only") ||
        !json_push_kv_bool(&reply->data, "reservation", false))
        return false;
    if (!found) return true;
    char seq[32], id_hex[65];
    (void)snprintf(seq, sizeof(seq), "%" PRIu64, sequence);
    zcl_hex_encode(id, 32, id_hex);
    return json_push_kv_str(&reply->data, "sequence", seq) &&
           json_push_kv_str(&reply->data, "release_id", id_hex);
}

void zcl_native_handle_zcode_publisher_head(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply) return;
    const char *hex, *datadir;
    uint8_t publisher[33], id[32];
    if (!publisher_input(request, &hex, &datadir, publisher)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_INPUT", "normalize", false, false,
            "provide a compressed lowercase public key and store datadir", "zcode.package.publish.head");
        return;
    }
    struct node_db *db = app_runtime_node_db();
    if (!db || !app_runtime_node_db_handle_open(db))
        chain_params_select(zcl_native_command_network());
    bool found = false;
    uint64_t sequence = 0;
    enum vcs_package_publisher_observe_result result =
        vcs_package_store_observe_publisher(datadir, publisher, &found, &sequence, id);
    if (result != VCS_PACKAGE_PUBLISHER_OBSERVED) {
        bool busy = result == VCS_PACKAGE_PUBLISHER_BUSY;
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            busy ? "STORE_BUSY" : "HISTORY_UNAVAILABLE", "execute", busy, false,
            busy ? "store is busy; retry the observation" :
                   "existing store history cannot be completely read and verified",
            "zcode.package.publish.head");
        return;
    }
    if (!publisher_render(reply, hex, found, sequence, id))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "OUT_OF_MEMORY", "render", false, false,
            "could not render publisher observation", "zcode.package.publish.head");
}

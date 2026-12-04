/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Observe or verify one local store's signed publisher head without writes. */
#include "native_zcode_publisher_head.h"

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

/* Leave room for the suffix and terminator in the store observer's lock path. */
#define PUBLISHER_DATADIR_MAX (4096u - sizeof("/zcode/store-process.lock"))
#define PUBLISHER_HEAD_LEAF "zcode.package.publish.head"

struct publisher_checkpoint {
    uint8_t release_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    uint64_t previous_sequence;
};

static bool publisher_key_valid(const char *hex, uint8_t out[33])
{
    if (!zcl_hex_decode_lower(hex, out, 33) || (out[0] != 2 && out[0] != 3))
        return false;
    struct pubkey key;
    pubkey_set(&key, out, 33);
    return pubkey_is_fully_valid(&key);
}

static bool publisher_render_cursor(struct json_value *data, uint64_t sequence,
                                    const uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES])
{
    char seq[sizeof("18446744073709551615")];
    int n = snprintf(seq, sizeof(seq), "%" PRIu64, sequence);
    if (n <= 0 || (size_t)n >= sizeof(seq))
        return false;
    char id_hex[2u * VCS_PACKAGE_RELEASE_ID_BYTES + 1u];
    zcl_hex_encode(id, VCS_PACKAGE_RELEASE_ID_BYTES, id_hex);
    return json_push_kv_str(data, "sequence", seq) &&
           json_push_kv_str(data, "release_id", id_hex);
}

static bool publisher_render(struct zcl_command_reply *reply, const char *hex,
                             bool found, uint64_t sequence,
                             const uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES])
{
    struct json_value data = {0};
    json_set_object(&data);
    if (!json_push_kv_str(&data, "publisher_pubkey", hex) ||
        !json_push_kv_bool(&data, "found", found) ||
        !json_push_kv_str(&data, "scope", "selected_store_only") ||
        !json_push_kv_bool(&data, "reservation", false) ||
        (found && !publisher_render_cursor(&data, sequence, id))) {
        json_free(&data);
        return false;
    }
    json_free(&reply->data);
    reply->data = data;
    return true;
}

static bool publisher_id_matches(const uint8_t a[VCS_PACKAGE_RELEASE_ID_BYTES],
                                 const uint8_t b[VCS_PACKAGE_RELEASE_ID_BYTES])
{
    unsigned diff = 0;
    for (size_t i = 0; i < VCS_PACKAGE_RELEASE_ID_BYTES; ++i)
        diff |= (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}

static bool publisher_verify(struct zcl_command_reply *reply,
                             const struct publisher_checkpoint *checkpoint,
                             bool found, uint64_t sequence,
                             const uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES])
{
    const char *code, *message;
    if (!found) {
        code = "HEAD_NOT_FOUND";
        message = "selected store has no accepted head for this publisher";
    } else if (sequence < checkpoint->previous_sequence) {
        code = "HEAD_ROLLBACK";
        message = "observed publisher sequence is below the trusted sequence";
    } else if (sequence == checkpoint->previous_sequence) {
        code = "HEAD_REPLAY";
        message = "observed publisher sequence has already been accepted";
    } else if (!publisher_id_matches(id, checkpoint->release_id)) {
        code = "HEAD_ID_MISMATCH";
        message = "signed publisher head differs from the expected SHA3 release ID";
    } else {
        return true;
    }
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        code, "verify", false, false, message, PUBLISHER_HEAD_LEAF);
    return false;
}

static bool publisher_read(struct zcl_command_reply *reply, const char *datadir,
                           const uint8_t publisher[33], bool *found, uint64_t *sequence,
                           uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES])
{
    struct node_db *db = app_runtime_node_db();
    if (!db || !app_runtime_node_db_handle_open(db))
        chain_params_select(zcl_native_command_network());
    enum vcs_package_publisher_observe_result result =
        vcs_package_store_observe_publisher(datadir, publisher, found, sequence, id);
    if (result == VCS_PACKAGE_PUBLISHER_OBSERVED)
        return true;
    bool busy = result == VCS_PACKAGE_PUBLISHER_BUSY;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
        busy ? "STORE_BUSY" : "HISTORY_UNAVAILABLE", "execute", busy, false,
        busy ? "store is busy; retry the observation" :
               "store release history is missing, unreadable, or failed verification",
        PUBLISHER_HEAD_LEAF);
    return false;
}

static void publisher_head(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply,
                           const struct publisher_checkpoint *checkpoint)
{
    const char *hex = json_get_str(json_get(request->input, "publisher_pubkey"));
    const struct json_value *value = json_get(request->input, "datadir");
    const char *datadir = value ? json_get_str(value) : zcl_native_command_datadir();
    uint8_t publisher[33];
    if (!publisher_key_valid(hex, publisher) || !datadir || !datadir[0]) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_INPUT", "normalize", false, false,
            "provide a compressed lowercase public key and store datadir", PUBLISHER_HEAD_LEAF);
        return;
    }
    if (strlen(datadir) > PUBLISHER_DATADIR_MAX) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "DATADIR_TOO_LONG", "normalize", false, false,
            "datadir exceeds the store lock path limit", PUBLISHER_HEAD_LEAF);
        return;
    }
    bool found = false;
    uint64_t sequence = 0;
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (!publisher_read(reply, datadir, publisher, &found, &sequence, id))
        return;
    if (checkpoint && !publisher_verify(reply, checkpoint, found, sequence, id))
        return;
    if (!publisher_render(reply, hex, found, sequence, id))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "RENDER_FAILED", "render", false, false,
            "could not render publisher observation", PUBLISHER_HEAD_LEAF);
}

void zcl_native_handle_zcode_publisher_head(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (request && reply)
        publisher_head(request, reply, NULL);
}

void zcl_native_verify_zcode_publisher_head(
    const struct zcl_command_request *request, struct zcl_command_reply *reply,
    const char *expected_release_id, uint64_t previous_sequence)
{
    if (!request || !reply)
        return;
    struct publisher_checkpoint checkpoint = {.previous_sequence = previous_sequence};
    if (!zcl_hex_decode_lower(expected_release_id, checkpoint.release_id,
                              sizeof(checkpoint.release_id))) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_RELEASE_ID", "normalize", false, false,
            "expected release ID must be exactly 64 lowercase hexadecimal characters",
            PUBLISHER_HEAD_LEAF);
        return;
    }
    publisher_head(request, reply, &checkpoint);
}

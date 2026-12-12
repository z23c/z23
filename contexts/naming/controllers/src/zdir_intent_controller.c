/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Wallet adapter and RPC for durable ZDIR overlay intents. */

#include "controllers/wallet_private_broadcast.h"
#include "controllers/zdir_controller.h"
#include "controllers/native_handler_body.h"
#include "controllers/vault_intent_controller.h"
#include "controllers/wallet_helpers.h"
#include "zslp_controller_internal.h"

#include "chain/chain.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "models/database.h"
#include "models/onion_directory.h"
#include "net/connman.h"
#include "net/onion_peer_merge.h"
#include "platform/time_compat.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "services/overlay_transaction_intent_service.h"
#include "services/wallet_money_service.h"
#include "services/zslp_command_service.h"
#include "util/log_macros.h"
#include "validation/main_state.h"
#include "wallet/wallet.h"
#include "zdir/zdir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZDIR_INTENT_APPLICATION "zdir_intent"
#define ZDIR_INTENT_HOST_OFFSET 1
#define ZDIR_INTENT_KEY_OFFSET  (ZDIR_INTENT_HOST_OFFSET + ZDIR_HOSTNAME_LEN)

static bool zdic_parse_key(const char *hex, uint8_t out[ZDIR_PUBKEY_LEN])
{
    if (!hex || strlen(hex) != 64 || !IsHex(hex) ||
        ParseHex(hex, out, ZDIR_PUBKEY_LEN) != ZDIR_PUBKEY_LEN)
        return false;
    for (size_t i = 0; i < ZDIR_PUBKEY_LEN; i++)
        if (out[i]) return true;
    return false;
}

static struct zcl_result zdic_money(
    void *opaque, const char *scope, struct wallet_money_snapshot *out)
{
    struct wallet_rpc_context *ctx = opaque;
    return wallet_money_snapshot_build(ctx ? ctx->node_db : NULL,
                                       ctx ? ctx->main_state : NULL,
                                       scope, out);
}

static struct zcl_result zdic_build_register_script(
    const struct overlay_intent_request *request, char *hostname,
    uint8_t *script, size_t capacity, size_t *script_len,
    char owner[ONION_DIRECTORY_ADDRESS_MAX], bool known,
    const struct db_onion_directory *previous)
{
    bool has_key = request->semantics[0] == 1;
    size_t expected = ZDIR_INTENT_KEY_OFFSET +
                      (has_key ? ZDIR_PUBKEY_LEN : 0);
    if (request->semantics_len != expected)
        return ZCL_ERR(-3, "Directory registration details are incomplete; create a new registration request");
    if (known) {
        if (!previous->owner_address[0])
            return ZCL_ERR(-4, "The directory entry has no verified owner; check its registration before updating it");
        snprintf(owner, ONION_DIRECTORY_ADDRESS_MAX, "%s",
                 previous->owner_address);
    }
    *script_len = zdir_build_register(
        script, capacity, hostname,
        has_key ? request->semantics + ZDIR_INTENT_KEY_OFFSET : NULL);
    return ZCL_OK;
}

static struct zcl_result zdic_build_deregister_script(
    const struct overlay_intent_request *request, char *hostname,
    uint8_t *script, size_t capacity, size_t *script_len,
    char owner[ONION_DIRECTORY_ADDRESS_MAX], bool known,
    const struct db_onion_directory *previous)
{
    if (request->semantics[0] != 0 ||
        request->semantics_len != ZDIR_INTENT_KEY_OFFSET)
        return ZCL_ERR(-5, "Directory removal details are invalid; create a new removal request");
    if (!known)
        return ZCL_ERR(-6, "This address is not registered in the directory; check the address before removing it");
    if (strcmp(previous->status, ONION_DIRECTORY_STATUS_RETIRED) == 0)
        return ZCL_ERR(-7, "This address has already been removed from the directory; no removal is needed");
    if (!previous->owner_address[0])
        return ZCL_ERR(-8, "The directory entry has no verified owner; check its registration before removing it");
    snprintf(owner, ONION_DIRECTORY_ADDRESS_MAX, "%s",
             previous->owner_address);
    *script_len = zdir_build_deregister(script, capacity, hostname);
    return ZCL_OK;
}

static struct zcl_result zdic_build_script(
    const struct overlay_intent_request *request, uint8_t *script,
    size_t capacity, size_t *script_len,
    char owner[ONION_DIRECTORY_ADDRESS_MAX], struct wallet_rpc_context *ctx)
{
    owner[0] = '\0';
    if (!request || request->semantics_len < ZDIR_INTENT_KEY_OFFSET ||
        request->semantics[0] > 1)
        return ZCL_ERR(-1, "ZDIR semantic payload is invalid");
    char hostname[ZDIR_HOSTNAME_LEN + 1];
    memcpy(hostname, request->semantics + ZDIR_INTENT_HOST_OFFSET,
           ZDIR_HOSTNAME_LEN);
    hostname[ZDIR_HOSTNAME_LEN] = '\0';
    if (!onion_hostname_valid(hostname))
        return ZCL_ERR(-2, "Enter a Tor v3 hostname: 56 lowercase letters or digits (a-z, 2-7), followed by .onion");

    struct db_onion_directory previous;
    memset(&previous, 0, sizeof(previous));
    bool known = db_onion_directory_find(ctx->node_db, hostname, &previous);
    struct zcl_result built;
    if (strcmp(request->operation, "register") == 0)
        built = zdic_build_register_script(
            request, hostname, script, capacity, script_len, owner, known,
            &previous);
    else if (strcmp(request->operation, "deregister") == 0)
        built = zdic_build_deregister_script(
            request, hostname, script, capacity, script_len, owner, known,
            &previous);
    else
        built = ZCL_ERR(-9, "ZDIR operation is invalid");
    if (!built.ok)
        return built;
    struct zdir_message parsed;
    return zdir_parse_strict(script, *script_len, &parsed)
        ? ZCL_OK : ZCL_ERR(-10, "ZDIR OP_RETURN builder refused the request");
}

static bool zdic_prepare_context_complete(
    struct wallet_rpc_context *ctx, const struct overlay_intent_request *request,
    const uint8_t *raw_tx, const size_t *raw_tx_len, const uint8_t *txid_out,
    const int64_t *actual_fee_zat, const struct vault_intent_input *inputs,
    const size_t *input_count, int64_t maximum_fee_zat)
{
    return ctx && ctx->wallet && ctx->node_db && request && raw_tx &&
           raw_tx_len && txid_out && actual_fee_zat && inputs && input_count &&
           maximum_fee_zat > 0;
}

static struct zcl_result zdic_prepare_funding_tx(
    struct wallet_rpc_context *ctx, char owner[ONION_DIRECTORY_ADDRESS_MAX],
    struct wallet_tx *wtx, int64_t *fee)
{
    const char *why = NULL;
    struct zcl_result built = owner[0]
        ? zslp_command_build_owner_base_tx(ctx->wallet, owner, wtx, fee, &why)
        : zslp_command_build_genesis_base_tx(ctx->wallet, wtx, fee, &why);
    if (!built.ok)
        return ZCL_ERR(-12, "ZDIR funding/owner input build failed: %s",
                       why ? why : built.message);
    return ZCL_OK;
}

static bool zdic_prepare_tx_within_contract(const struct wallet_tx *wtx,
                                            int64_t fee,
                                            int64_t maximum_fee_zat,
                                            size_t input_capacity)
{
    return fee >= 0 && fee <= maximum_fee_zat && wtx->tx.num_vin > 0 &&
           wtx->tx.num_vin <= input_capacity;
}

static bool zdic_prepare_serialize_tx(struct wallet_tx *wtx, uint8_t *raw_tx,
                                      size_t raw_capacity, size_t *raw_tx_len)
{
    struct byte_stream stream;
    stream_init(&stream, 1024);
    bool serialized = transaction_serialize(&wtx->tx, &stream) &&
                      stream.size <= raw_capacity;
    if (serialized) {
        memcpy(raw_tx, stream.data, stream.size);
        *raw_tx_len = stream.size;
    }
    stream_free(&stream);
    return serialized;
}

static void zdic_prepare_copy_inputs(struct vault_intent_input *inputs,
                                     const struct wallet_tx *wtx)
{
    for (size_t i = 0; i < wtx->tx.num_vin; i++) {
        memcpy(inputs[i].txid, wtx->tx.vin[i].prevout.hash.data, 32);
        inputs[i].vout = wtx->tx.vin[i].prevout.n;
    }
}

static struct zcl_result zdic_prepare(
    void *opaque, const struct overlay_intent_request *request,
    int64_t maximum_fee_zat, uint8_t *raw_tx, size_t raw_capacity,
    size_t *raw_tx_len, uint8_t txid_out[32], int64_t *actual_fee_zat,
    struct vault_intent_input *inputs, size_t input_capacity,
    size_t *input_count)
{
    struct wallet_rpc_context *ctx = opaque;
    if (!zdic_prepare_context_complete(ctx, request, raw_tx, raw_tx_len,
                                       txid_out, actual_fee_zat, inputs,
                                       input_count, maximum_fee_zat))
        return ZCL_ERR(-11, "ZDIR prepare context is incomplete");
    uint8_t script[ZDIR_SCRIPT_MAX];
    size_t script_len = 0;
    char owner[ONION_DIRECTORY_ADDRESS_MAX];
    ZCL_CHECK(zdic_build_script(
        request, script, sizeof(script), &script_len, owner, ctx));
    struct wallet_tx wtx; memset(&wtx, 0, sizeof(wtx));
    int64_t fee = 0;
    struct zcl_result funding =
        zdic_prepare_funding_tx(ctx, owner, &wtx, &fee);
    if (!funding.ok)
        return funding;
    struct zcl_result prepared = zslp_command_prepare_with_op_return(
        ctx->wallet, &wtx, script, script_len);
    if (!prepared.ok) {
        transaction_free(&wtx.tx);
        return ZCL_ERR(-13, "ZDIR exact signing failed: %s", prepared.message);
    }
    if (!zdic_prepare_tx_within_contract(&wtx, fee, maximum_fee_zat,
                                         input_capacity)) {
        transaction_free(&wtx.tx);
        return ZCL_ERR(-14, "ZDIR transaction exceeds fee or input contract");
    }
    struct zcl_result flushed = wallet_flush_from_context(ctx);
    if (!flushed.ok) {
        transaction_free(&wtx.tx);
        return ZCL_ERR(-15, "ZDIR plan key persistence failed: %s",
                       flushed.message);
    }
    bool serialized = zdic_prepare_serialize_tx(&wtx, raw_tx, raw_capacity,
                                                raw_tx_len);
    if (serialized) {
        memcpy(txid_out, wtx.tx.hash.data, 32);
        *actual_fee_zat = fee;
        *input_count = wtx.tx.num_vin;
        zdic_prepare_copy_inputs(inputs, &wtx);
    }
    transaction_free(&wtx.tx);
    return serialized ? ZCL_OK
                      : ZCL_ERR(-16, "prepared ZDIR transaction is too large");
}

static struct zcl_result zdic_publish(
    void *opaque, const uint8_t *raw_tx, size_t raw_tx_len,
    const uint8_t expected_txid[32])
{
    struct wallet_rpc_context *ctx = opaque;
    if (!ctx || !ctx->wallet || !raw_tx || raw_tx_len == 0 || !expected_txid)
        return ZCL_ERR(-17, "ZDIR publish context is incomplete");
    struct zcl_result private_refusal = wallet_private_broadcast_unsupported("a ZDIR intent");
    if (!private_refusal.ok)
        return private_refusal;
    struct wallet_tx wtx; memset(&wtx, 0, sizeof(wtx));
    struct byte_stream stream;
    stream_init_from_data(&stream, raw_tx, raw_tx_len);
    bool decoded = transaction_deserialize(&wtx.tx, &stream) &&
                   stream_remaining(&stream) == 0;
    stream_free(&stream);
    if (!decoded) {
        transaction_free(&wtx.tx);
        return ZCL_ERR(-18, "prepared ZDIR transaction failed to decode");
    }
    transaction_compute_hash(&wtx.tx);
    if (memcmp(wtx.tx.hash.data, expected_txid, 32) != 0) {
        transaction_free(&wtx.tx);
        return ZCL_ERR(-19, "prepared ZDIR transaction identity changed");
    }
    if (wallet_get_tx(ctx->wallet, &wtx.tx.hash)) {
        if (ctx->connman) connman_relay_transaction(ctx->connman, &wtx.tx.hash);
        transaction_free(&wtx.tx);
        return ZCL_OK;
    }
    char txid[65], error[256] = {0};
    bool published = zslp_controller_publish(&wtx, txid, error, sizeof(error));
    transaction_free(&wtx.tx);
    return published ? ZCL_OK
                     : ZCL_ERR(-20, "ZDIR publication failed: %s", error);
}

static struct zcl_result zdic_runtime(struct overlay_intent_runtime *out,
                                      struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_rpc_context_current();
    if (!out || !vault_intent_context_ready(ctx, result))
        return ZCL_ERR(-21, "ZDIR custody context is not ready");
    struct block_index *tip = active_chain_tip(&ctx->main_state->chain_active);
    if (!tip) return ZCL_ERR(-22, "ZDIR active tip is unavailable");
    memset(out, 0, sizeof(*out));
    out->node_db = ctx->node_db;
    out->read_money = zdic_money; out->money_ctx = ctx;
    out->prepare = zdic_prepare; out->prepare_ctx = ctx;
    out->publish = zdic_publish; out->publish_ctx = ctx;
    out->tip_height = tip->nHeight;
    memcpy(out->tip_hash, tip->hashBlock.data, 32);
    out->maximum_fee_zat = wallet_default_fee(ctx->wallet);
    out->now_unix = (int64_t)platform_time_wall_time_t();
    return ZCL_OK;
}

static void zdic_render(const struct overlay_intent_result *intent,
                        struct json_value *result)
{
    char plan[65], txid[65], root[65], digest[65];
    HexStr(intent->plan_id, 32, false, plan, sizeof(plan));
    HexStr(intent->snapshot_root, 32, false, root, sizeof(root));
    HexStr(intent->plan_digest, 32, false, digest, sizeof(digest));
    json_set_object(result);
    json_push_kv_str(result, "schema", "zcl.core_zdir_register.v2");
    json_push_kv_str(result, "wallet_scope", intent->wallet_scope);
    json_push_kv_str(result, "wallet_instance_id", intent->wallet_instance_id);
    json_push_kv_str(result, "network_genesis", intent->network_genesis);
    json_push_kv_str(result, "operation", intent->operation);
    json_push_kv_str(result, "plan_id", plan);
    json_push_kv_str(result, "plan_digest", digest);
    json_push_kv_str(result, "snapshot_root", root);
    json_push_kv_str(result, "snapshot_status", "CURRENT");
    json_push_kv_int(result, "actual_fee_zat", intent->actual_fee_zat);
    json_push_kv_int(result, "maximum_fee_zat", intent->maximum_fee_zat);
    json_push_kv_int(result, "reserved_zat", intent->reserved_zat);
    json_push_kv_int(result, "expires_at", intent->expires_at);
    json_push_kv_str(result, "state", intent->state);
    json_push_kv_bool(result, "idempotent_replay", intent->idempotent_replay);
    if (intent->broadcast && intent->has_txid) {
        HexStr(intent->txid, 32, false, txid, sizeof(txid));
        json_push_kv_str(result, "txid", txid);
        json_push_kv_str(result, "status", "broadcast");
    } else {
        json_push_kv_str(result, "status", "planned");
    }
}

static const struct json_value *zdic_rpc_input_object(
    const struct json_value *params)
{
    const struct json_value *input =
        params && params->type == JSON_ARR && json_size(params) == 1 ? json_at(params, 0) : NULL;
    return input && input->type == JSON_OBJ ? input : NULL;
}

static bool zdic_wallet_scope_valid(const char *scope)
{
    return scope && (strcmp(scope, "dev") == 0 || strcmp(scope, "prod") == 0);
}

static int zdic_plan_id_parse_status(const struct json_value *input,
                                     uint8_t out[32])
{
    const char *plan_hex = json_get_str(json_get(input, "plan_id"));
    if (!plan_hex || strlen(plan_hex) != 64 || !IsHex(plan_hex) ||
        ParseHex(plan_hex, out, 32) != 32)
        return -1;
    return 0;
}

/* The idempotency key is copied into a fixed buffer: an over-long key would be
 * silently truncated, letting two distinct keys share a prefix and replay
 * each other's plan. Refuse instead. */
static bool zdic_plan_fields_valid(const char *operation, const char *hostname,
                                   const char *idempotency)
{
    return operation && hostname && onion_hostname_valid(hostname) &&
           idempotency && idempotency[0] &&
           strnlen(idempotency, VAULT_INTENT_IDEMPOTENCY_MAX + 1) <=
               VAULT_INTENT_IDEMPOTENCY_MAX;
}

#ifdef ZCL_TESTING
bool zcl_test_zdic_plan_fields_valid(const char *operation,
                                     const char *hostname,
                                     const char *idempotency)
{ return zdic_plan_fields_valid(operation, hostname, idempotency); }
#endif

static int zdic_plan_semantics_fill(const char *operation, const char *pubkey,
                                    struct overlay_intent_request *request)
{
    if (strcmp(operation, "register") == 0) {
        if (pubkey && pubkey[0]) {
            if (!zdic_parse_key(pubkey,
                                request->semantics + ZDIR_INTENT_KEY_OFFSET))
                return -1;
            request->semantics[0] = 1;
            request->semantics_len += ZDIR_PUBKEY_LEN;
        }
        return 0;
    }
    if (strcmp(operation, "deregister") != 0)
        return -2;
    return 0;
}

static bool zdic_plan_keys_valid(const struct json_value *input)
{
    /* Native ZDIR commands forward their local preflight datadir with the plan. */
    static const char *const fields[] = {
        "wallet_scope", "confirm", "operation", "hostname", "pubkey", "idempotency_key",
        "datadir",
    };
    size_t present = 0;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        present += json_get(input, fields[i]) != NULL;
    const struct json_value *datadir = json_get(input, "datadir");
    return present == json_size(input) && (!datadir || datadir->type == JSON_STR);
}

static bool zdic_payload_valid(const struct json_value *input, bool confirm)
{
    const struct json_value *flag = json_get(input, "confirm");
    if (flag && flag->type != JSON_BOOL) return false;
    if (confirm)
        return json_size(input) == 3 && json_get(input, "plan_id");
    if (!zdic_plan_keys_valid(input)) return false;
    const struct json_value *key = json_get(input, "pubkey");
    const char *op = json_get_str(json_get(input, "operation"));
    if (!op) return false;
    if (!strcmp(op, "deregister")) return !key;
    uint8_t decoded[ZDIR_PUBKEY_LEN];
    return !strcmp(op, "register") && (!key || zdic_parse_key(json_get_str(key), decoded));
}

static bool rpc_zdir_intent(const struct json_value *params, bool help,
                            struct json_value *result)
{
    if (help) {
        json_set_str(result,
            "zdir_intent plan {wallet_scope,operation,hostname,pubkey?,idempotency_key}\n"
            "zdir_intent commit {wallet_scope,plan_id,confirm:true}\n");
        return true;
    }
    const struct json_value *input = zdic_rpc_input_object(params);
    if (!input) {
        json_set_str(result, "zdir_intent requires one object");
        return false;
    }
    const char *scope = json_get_str(json_get(input, "wallet_scope"));
    bool confirm = json_get_bool_or(input, "confirm", false);
    if (!zdic_payload_valid(input, confirm)) {
        json_set_str(result, "Invalid ZDIR intent fields (unsupported or malformed fields, or mixed plan and confirmation)");
        return false;
    }
    if (!zdic_wallet_scope_valid(scope)) {
        json_set_str(result, "zdir_intent requires wallet_scope=dev|prod");
        return false;
    }
    struct overlay_intent_runtime runtime;
    struct zcl_result ready = zdic_runtime(&runtime, result);
    if (!ready.ok) return false;
    struct overlay_intent_result intent;
    struct zcl_result outcome;
    if (confirm) {
        uint8_t plan_id[32];
        if (zdic_plan_id_parse_status(input, plan_id) != 0) {
            json_set_str(result, "ZDIR commit requires a 64-hex plan_id");
            return false;
        }
        outcome = overlay_transaction_intent_commit(
            &runtime, ZDIR_INTENT_APPLICATION, scope, plan_id, &intent);
    } else {
        const char *operation = json_get_str(json_get(input, "operation"));
        const char *hostname = json_get_str(json_get(input, "hostname"));
        const char *pubkey = json_get_str(json_get(input, "pubkey"));
        const char *idempotency =
            json_get_str(json_get(input, "idempotency_key"));
        if (!zdic_plan_fields_valid(operation, hostname, idempotency)) {
            json_set_str(result, "ZDIR plan requires a valid operation, hostname, and idempotency_key");
            return false;
        }
        struct overlay_intent_request request; memset(&request, 0, sizeof(request));
        request.semantics[0] = 0;
        size_t hostname_len = strnlen(hostname, ZDIR_HOSTNAME_LEN);
        memcpy(request.semantics + ZDIR_INTENT_HOST_OFFSET, hostname,
               hostname_len);
        request.semantics_len = ZDIR_INTENT_KEY_OFFSET;
        int semantics_status = zdic_plan_semantics_fill(operation, pubkey,
                                                        &request);
        if (semantics_status == -1) {
            json_set_str(result, "ZDIR pubkey must be 64 non-zero hex characters");
            return false;
        }
        if (semantics_status == -2) {
            json_set_str(result, "ZDIR operation must be register or deregister");
            return false;
        }
        snprintf(request.wallet_scope, sizeof(request.wallet_scope), "%s", scope);
        snprintf(request.application_kind, sizeof(request.application_kind),
                 "%s", ZDIR_INTENT_APPLICATION);
        snprintf(request.operation, sizeof(request.operation), "%s", operation);
        snprintf(request.idempotency_key, sizeof(request.idempotency_key),
                 "%s", idempotency);
        outcome = overlay_transaction_intent_plan(&runtime, &request, &intent);
    }
    if (!outcome.ok) {
        json_set_str(result, outcome.message);
        LOG_FAIL("zdir.intent", "request refused: %s", outcome.message);
    }
    zdic_render(&intent, result);
    return true;
}

void register_zdir_intent_rpc_command(struct rpc_table *table)
{
    struct rpc_command command = {
        "zdir", "zdir_intent", rpc_zdir_intent, false,
    };
    rpc_table_must_append(table, &command);
}

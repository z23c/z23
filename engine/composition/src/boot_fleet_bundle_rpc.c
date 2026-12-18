/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Run `fleet bundle offer` / `fleet bundle fetch` steps on the
 *          resident package store and swarm engine. The store and engine
 *          live only in the node, so the one-shot CLI forwards each step
 *          here (tools/command/native_fleet_bundle_command.c). */

#include "config/boot_zcode_dht.h"

#include "command/native_command.h"
#include "command/native_fleet_bundle.h"
#include "json/json.h"
#include "rpc/server.h"
#include "vcs/package_store.h"

static void bundle_rpc_refuse(struct json_value *result, const char *code,
                              const char *message)
{
    json_set_object(result);
    json_push_kv_bool(result, "ok", false);
    json_push_kv_str(result, "code", code);
    json_push_kv_str(result, "phase", "validate");
    json_push_kv_str(result, "message", message);
}

/* Shared body: one input object (no datadir; the resident owns the store),
 * the resident store must exist, then run `handler` and wrap its reply. */
static bool bundle_rpc_run(
    const struct json_value *params, struct json_value *result,
    const char *schema,
    void (*handler)(const struct zcl_command_request *,
                    struct zcl_command_reply *))
{
    const struct json_value *input =
        params && json_size(params) ? json_at(params, 0) : NULL;
    if (!input || input->type != JSON_OBJ || json_get(input, "datadir")) {
        bundle_rpc_refuse(result, "INVALID_INPUT",
                          "Send one JSON object and leave out datadir; this command uses the running node's data folder.");
        return true;
    }
    if (!vcs_package_store_global()) {
        bundle_rpc_refuse(result, "HOSTING_DISABLED",
                          "package hosting is disabled on this node "
                          "(start it with -packagehost=1)");
        return true;
    }
    struct zcl_command_request request = { .input = input };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, schema);
    handler(&request, &reply);

    bool passed = reply.status == ZCL_COMMAND_STATUS_PASSED &&
                  reply.exit_code == ZCL_COMMAND_EXIT_OK;
    json_set_object(result);
    json_push_kv_bool(result, "ok", passed);
    if (passed) {
        json_push_kv(result, "data", &reply.data);
    } else {
        json_push_kv_str(result, "code", reply.error.code);
        json_push_kv_str(result, "phase", reply.error.phase);
        json_push_kv_str(result, "message", reply.error.message);
        json_push_kv_bool(result, "retryable", reply.error.retryable);
        json_push_kv_bool(result, "mutated", reply.error.mutated);
    }
    zcl_command_reply_free(&reply);
    return true;
}

static bool bundle_offer(const struct json_value *params, bool help,
                         struct json_value *result)
{
    if (help) {
        json_set_str(result, "fleet_bundle_offer {file,endpoint?} (numeric IP:port or [IPv6]:port)");
        return true;
    }
    return bundle_rpc_run(params, result, "zcl.fleet_bundle_offer.v1",
                          zcl_native_handle_fleet_bundle_offer);
}

static void bundle_offer_checked_call(const struct zcl_command_request *request,
                                      struct zcl_command_reply *reply)
{
    const struct json_value *input = request->input;
    zcl_native_fleet_bundle_offer_checked(json_get_str(json_get(input, "file")),
                                         json_get_str(json_get(input, "sha256")), reply);
}

static bool bundle_offer_checked(const struct json_value *params, bool help,
                                 struct json_value *result)
{
    if (help) {
        json_set_str(result, "fleet_bundle_offer_checked {file,sha256}");
        return true;
    }
    return bundle_rpc_run(params, result, "zcl.fleet_bundle_offer.v1",
                          bundle_offer_checked_call);
}

static bool bundle_fetch(const struct json_value *params, bool help,
                         struct json_value *result)
{
    if (help) {
        json_set_str(result, "fleet_bundle_fetch {root,sha256,size,out}");
        return true;
    }
    const struct json_value *input = params && json_size(params) ? json_at(params, 0) : NULL;
    const struct json_value *continuation = json_get(input, "continuation");
    if (continuation && continuation->type != JSON_BOOL) {
        bundle_rpc_refuse(result, "BAD_CONTINUATION", "Set continuation to true or false, or leave it out to start a new download.");
        return true;
    }
    return bundle_rpc_run(params, result, "zcl.fleet_bundle_fetch.v1",
                          continuation && json_get_bool(continuation) ?
                              zcl_native_fleet_bundle_fetch_continue : zcl_native_handle_fleet_bundle_fetch);
}

static bool bundle_fetch_local(const struct json_value *params, bool help,
                               struct json_value *result)
{
    if (help) { json_set_str(result, "fleet_bundle_fetch_local {root,sha256,size,out,local_only}"); return true; }
    const struct json_value *input = params && json_size(params) ? json_at(params, 0) : NULL;
    const struct json_value *local = json_get(input, "local_only");
    if (!local || local->type != JSON_BOOL || !json_get_bool(local)) {
        bundle_rpc_refuse(result, "BAD_LOCAL_ONLY", "Set local_only to true to use this local download command."); return true;
    }
    return bundle_rpc_run(params, result, "zcl.fleet_bundle_fetch.v1",
                          zcl_native_fleet_bundle_fetch_local);
}

void boot_fleet_bundle_register_rpc(struct rpc_table *table)
{
    const struct rpc_command commands[] = {
        { "fleet", "fleet_bundle_offer", bundle_offer, true },
        { "fleet", "fleet_bundle_offer_checked", bundle_offer_checked, true },
        { "fleet", "fleet_bundle_fetch", bundle_fetch, true },
        { "fleet", "fleet_bundle_fetch_local", bundle_fetch_local, true },
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        rpc_table_must_append(table, &commands[i]);
}

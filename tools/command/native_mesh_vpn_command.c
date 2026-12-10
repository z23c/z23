/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Native CLI handlers for ops.mesh.ping (mesh.ping) and
 * ops.mesh.vpn.{up,down,status} (mesh.up, mesh.down, mesh.vpn).
 */

#include "command/native_command.h"

#include "controllers/rpc_client.h"
#include "controllers/rpc_params.h"
#include "json/json.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VPN_CMD_TAG "native.mesh_vpn"

static bool vpn_rpc_call(const struct json_value *input, const char *method,
                         struct json_value *body,
                         struct zcl_command_reply *reply)
{
    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, input);
    char *params = rpc_arg_builder_to_json(&args);
    if (!params) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "ARG_BUILD_FAILED",
                               "normalize", false, false,
                               "could not encode mesh VPN request", method);
        return false;
    }
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call(method, params);
    free(params); // hardening-ok: owns rpc_arg_builder_to_json heap string
    if (!raw) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                               ZCL_COMMAND_EXIT_TRANSIENT, "NODE_UNAVAILABLE",
                               "dispatch", true, false,
                               "the running node did not answer the mesh VPN "
                               "request",
                               method);
        return false;
    }
    json_init(body);
    bool parsed = json_read(body, raw, strlen(raw));
    free(raw); // hardening-ok: owns node_rpc_call heap response
    if (!parsed || body->type != JSON_OBJ) {
        json_free(body);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "BAD_RPC_BODY",
                               "serialize", false, false,
                               "mesh VPN RPC returned an unreadable body",
                               method);
        return false;
    }
    return true;
}

static void vpn_finish(struct json_value *body,
                       struct zcl_command_reply *reply, const char *method)
{
    const struct json_value *ok = json_get(body, "ok");
    if (ok && ok->type == JSON_BOOL && json_get_bool(ok)) {
        json_copy(&reply->data, body);
        json_free(body);
        return;
    }
    const char *refusal = json_get_str(json_get(body, "refusal"));
    char code[64];
    (void)snprintf(code, sizeof(code), "%s",
                   (refusal && refusal[0]) ? refusal : "MESH_VPN_REFUSED");
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, "execute", false,
                           false, "the node refused the mesh VPN request",
                           method);
    json_copy(&reply->data, body);
    json_free(body);
}

void zcl_native_handle_ops_mesh_ping(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    const struct json_value *in =
        (request && request->input && request->input->type == JSON_OBJ)
            ? request->input
            : NULL;
    const char *peer = in ? json_get_str(json_get(in, "peer")) : NULL;
    if (!peer || !peer[0]) {
        LOG_ERROR(VPN_CMD_TAG, "MISSING_PEER: peer is required");
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_PEER",
                               "normalize", false, false,
                               "peer (alias, overlay IP, or pairing id) is "
                               "required",
                               "peer");
        return;
    }
    struct json_value args, body;
    json_init(&args);
    json_set_object(&args);
    json_push_kv_str(&args, "peer", peer);
    const struct json_value *tval = json_get(in, "timeout_ms");
    if (tval && tval->type == JSON_INT)
        json_push_kv_int(&args, "timeout_ms", json_get_int(tval));
    if (vpn_rpc_call(&args, "mesh_ping", &body, reply))
        vpn_finish(&body, reply, "mesh_ping");
    json_free(&args);
}

static void vpn_forward_opt_int(const struct json_value *in, const char *key,
                                struct json_value *args)
{
    const struct json_value *v = in ? json_get(in, key) : NULL;
    if (v && v->type == JSON_INT)
        json_push_kv_int(args, key, json_get_int(v));
}

void zcl_native_handle_ops_mesh_vpn_up(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *in =
        (request && request->input && request->input->type == JSON_OBJ)
            ? request->input
            : NULL;
    struct json_value args, body;
    json_init(&args);
    json_set_object(&args);
    vpn_forward_opt_int(in, "socks5_port", &args);
    vpn_forward_opt_int(in, "dns_port", &args);
    const struct json_value *tval = in ? json_get(in, "tun") : NULL;
    if (tval && tval->type == JSON_BOOL)
        json_push_kv_bool(&args, "tun", json_get_bool(tval));
    const char *ifname = in ? json_get_str(json_get(in, "ifname")) : NULL;
    if (ifname && ifname[0])
        json_push_kv_str(&args, "ifname", ifname);
    if (vpn_rpc_call(&args, "mesh_vpn_up", &body, reply))
        vpn_finish(&body, reply, "mesh_vpn_up");
    json_free(&args);
}

static void vpn_empty_rpc(struct zcl_command_reply *reply, const char *method)
{
    struct json_value args, body;
    json_init(&args);
    json_set_object(&args);
    if (vpn_rpc_call(&args, method, &body, reply))
        vpn_finish(&body, reply, method);
    json_free(&args);
}

void zcl_native_handle_ops_mesh_vpn_down(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    (void)request;
    vpn_empty_rpc(reply, "mesh_vpn_down");
}

void zcl_native_handle_ops_mesh_vpn_status(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    (void)request;
    vpn_empty_rpc(reply, "mesh_vpn_status");
}

void zcl_native_handle_ops_mesh_vpn_name(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *in =
        (request && request->input && request->input->type == JSON_OBJ)
            ? request->input
            : NULL;
    struct json_value args, body;
    json_init(&args);
    json_set_object(&args);
    const char *peer = in ? json_get_str(json_get(in, "peer")) : NULL;
    if (peer && peer[0])
        json_push_kv_str(&args, "peer", peer);
    const char *name = in ? json_get_str(json_get(in, "name")) : NULL;
    if (name && name[0])
        json_push_kv_str(&args, "name", name);
    const struct json_value *rval = in ? json_get(in, "remove") : NULL;
    if (rval && rval->type == JSON_BOOL)
        json_push_kv_bool(&args, "remove", json_get_bool(rval));
    if (vpn_rpc_call(&args, "mesh_vpn_name", &body, reply))
        vpn_finish(&body, reply, "mesh_vpn_name");
    json_free(&args);
}

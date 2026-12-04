/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: one coherent RPC contract for embedded Tor/onion readiness. */

#include "controllers/blockchain_controller.h"
#include "controllers/network_controller.h"
#include "controllers/onion_remote_status.h"

#include "controllers/strong_params.h"
#include "json/json.h"
#include "net/onion_peer_merge.h"
#include "net/onion_service.h"
#include "net/onion_stream.h"
#include "net/peer_lifecycle.h"
#include "net/tor_integration.h"
#include "rpc/protocol.h"
#include "platform/time_compat.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Readiness probes in contract order: the first row not yet reached names
 * the first incomplete stage. */
struct onion_stage_row {
    bool reached;
    const char *incomplete_stage;
};

const char *network_onion_first_incomplete_stage(
    bool tor_enabled, bool tor_requested, bool dial_ready,
    const struct onion_stream_stages *stream,
    const struct peer_lifecycle_summary *peer)
{
    if (!stream || !peer) return "invalid_snapshot";
    if (!tor_requested && !tor_enabled) return "tor_disabled";
    const struct onion_stage_row stage_rows[] = {
        { tor_enabled, "tor_unavailable" },
        { dial_ready, "tor_dial_not_ready" },
        { stream->dial_started != 0, "dial_not_started" },
        { stream->stream_queued != 0, "stream_not_queued" },
        { stream->circuit_ready != 0, "circuit_not_ready" },
        { stream->bridge_up != 0, "bridge_not_up" },
        { peer->connected != 0, "p2p_not_connected" },
        { peer->version_sent != 0, "version_not_sent" },
        { stream->bytes_to_peer != 0, "p2p_bytes_not_sent" },
        { stream->bytes_from_peer != 0, "p2p_bytes_not_received" },
        { peer->version_received != 0, "version_not_received" },
        { peer->verack_received != 0, "verack_not_received" },
        { peer->handshake_complete != 0, "handshake_not_complete" },
    };
    for (size_t i = 0; i < sizeof(stage_rows) / sizeof(stage_rows[0]); i++)
        if (!stage_rows[i].reached)
            return stage_rows[i].incomplete_stage;
    return "complete";
}

static int64_t monotonic_delta(int64_t current, int64_t baseline)
{
    return current >= baseline ? current - baseline : 0;
}

static void peer_summary_from_json(const struct json_value *life,
                                   struct peer_lifecycle_summary *out)
{
    memset(out, 0, sizeof(*out));
    if (!life || life->type != JSON_OBJ)
        return;
#define COPY_PEER_COUNT(name) \
    out->name = json_get_int(json_get(life, #name))
    COPY_PEER_COUNT(connected);
    COPY_PEER_COUNT(version_sent);
    COPY_PEER_COUNT(version_received);
    COPY_PEER_COUNT(verack_received);
    COPY_PEER_COUNT(handshake_complete);
    COPY_PEER_COUNT(pre_handshake_disconnects);
#undef COPY_PEER_COUNT
}

static void push_recent_onion_dials(struct json_value *result)
{
    struct onion_stream_dial_snapshot
        snapshots[ONION_STREAM_RECENT_DIALS_MAX];
    size_t count = onion_stream_get_recent_dials(
        snapshots, ONION_STREAM_RECENT_DIALS_MAX);
    struct json_value recent = {0};
    json_set_array(&recent);

    int64_t now_ms = platform_time_monotonic_ms();
    for (size_t i = 0; i < count; i++) {
        const struct onion_stream_dial_snapshot *dial = &snapshots[i];
        struct json_value item = {0};
        struct json_value life = {0};
        struct json_value peer_delta = {0};
        struct peer_lifecycle_summary current = {0};
        struct peer_lifecycle_summary peer = {0};
        bool life_found = peer_lifecycle_addr_json(dial->target, &life);
        if (life_found)
            peer_summary_from_json(&life, &current);
        peer.connected = monotonic_delta(
            current.connected, dial->p2p_baseline.connected);
        peer.version_sent = monotonic_delta(
            current.version_sent, dial->p2p_baseline.version_sent);
        peer.version_received = monotonic_delta(
            current.version_received, dial->p2p_baseline.version_received);
        peer.verack_received = monotonic_delta(
            current.verack_received, dial->p2p_baseline.verack_received);
        peer.handshake_complete = monotonic_delta(
            current.handshake_complete,
            dial->p2p_baseline.handshake_complete);
        peer.pre_handshake_disconnects = monotonic_delta(
            current.pre_handshake_disconnects,
            dial->p2p_baseline.pre_handshake_disconnects);

        int64_t end_ms = dial->active ? now_ms : dial->ended_ms;
        int64_t elapsed_ms = end_ms >= dial->started_ms
            ? end_ms - dial->started_ms : 0;
        json_set_object(&item);
        json_push_kv_str(&item, "schema", "zcl.onion_dial_stages.v1");
        json_push_kv_str(&item, "target", dial->target);
        json_push_kv_int(&item, "generation", (int64_t)dial->generation);
        json_push_kv_bool(&item, "active", dial->active);
        json_push_kv_int(&item, "elapsed_ms", elapsed_ms);
        json_push_kv_str(&item, "first_incomplete_stage",
                         network_onion_first_incomplete_stage(
                             true, true, true, &dial->stages, &peer));
        json_push_kv_bool(&item, "p2p_lifecycle_found", life_found);
        json_set_object(&peer_delta);
        json_push_kv_int(&peer_delta, "connected", peer.connected);
        json_push_kv_int(&peer_delta, "version_sent", peer.version_sent);
        json_push_kv_int(&peer_delta, "version_received",
                         peer.version_received);
        json_push_kv_int(&peer_delta, "verack_received",
                         peer.verack_received);
        json_push_kv_int(&peer_delta, "handshake_complete",
                         peer.handshake_complete);
        json_push_kv_int(&peer_delta, "pre_handshake_disconnects",
                         peer.pre_handshake_disconnects);
        json_push_kv(&item, "p2p_handshake_delta", &peer_delta);
#define PUSH_DIAL_COUNT(name) \
        json_push_kv_int(&item, #name, (int64_t)dial->stages.name)
        PUSH_DIAL_COUNT(dial_started);
        PUSH_DIAL_COUNT(stream_queued);
        PUSH_DIAL_COUNT(circuit_ready);
        PUSH_DIAL_COUNT(bridge_up);
        PUSH_DIAL_COUNT(open_refused);
        PUSH_DIAL_COUNT(circuit_timeout);
        PUSH_DIAL_COUNT(circuit_torn_down);
        PUSH_DIAL_COUNT(bridge_closed);
        PUSH_DIAL_COUNT(bytes_to_peer);
        PUSH_DIAL_COUNT(bytes_from_peer);
        PUSH_DIAL_COUNT(peers_answered);
#undef PUSH_DIAL_COUNT
        if (life_found)
            json_push_kv(&item, "p2p_lifecycle", &life);
        json_push_back(&recent, &item);
        json_free(&peer_delta);
        json_free(&life);
        json_free(&item);
    }
    json_push_kv(result, "recent_dials", &recent);
    json_free(&recent);
}

/* Setup steps in operator-fix order: the first blocked row names the
 * setup state to report. */
struct onion_setup_row {
    bool blocked;
    const char *setup_state;
};

static const char *onion_status_bootstrap_state_name(
    bool tor_enabled, bool tor_requested, bool tor_ready,
    bool service_ready, bool address_valid, bool ready)
{
    return ready ? "ready" :
           !tor_requested ? "disabled" :
           !tor_enabled ? "unavailable" :
           !tor_ready ? "bootstrapping" :
           !service_ready ? "publishing" :
           !address_valid ? "invalid_address" :
           "address_mismatch";
}

static const char *onion_status_setup_state_name(
    bool tor_requested, bool tor_enabled,
    const struct tor_onion_port_map *port_map)
{
    const struct onion_setup_row setup_rows[] = {
        { !tor_requested, "enable_tor" },
        { !tor_enabled, "tor_start_failed" },
        { !port_map->persistent_identity, "enable_persistent_identity" },
        { !port_map->p2p_route_expected, "configure_p2p_port" },
        { port_map->state == TOR_ONION_PORT_MAP_FAILED, "inspect_tor_log" },
        { !port_map->p2p_route_installed, "wait_for_registration" },
    };
    for (size_t i = 0; i < sizeof(setup_rows) / sizeof(setup_rows[0]); i++)
        if (setup_rows[i].blocked)
            return setup_rows[i].setup_state;
    return "ready";
}

bool network_onion_status_rpc(const struct json_value *params, bool help,
                              struct json_value *result)
{
    (void)params;
    RPC_HELP(help, result,
        "onionstatus\n"
        "Returns embedded Tor readiness, the published onion address, and "
        "the live virtual-port mapping contract.");

    bool tor_enabled = tor_integration_is_enabled();
    bool tor_requested = tor_integration_is_requested() || tor_enabled;
    bool tor_ready = tor_integration_is_ready();
    bool dial_ready = tor_integration_is_dial_ready();
    const char *tor_address = tor_integration_get_onion_address();
    const char *service_address = onion_service_get_address();
    bool service_ready = service_address && service_address[0] != '\0';
    bool address_valid = service_ready && onion_hostname_valid(service_address);
    bool address_matches = address_valid && tor_address &&
                           strcmp(service_address, tor_address) == 0;
    bool ready = tor_ready && address_matches;
    /* "disabled" is only for operators who did not ask for Tor. A -tor
     * process whose thread never started or already exited is unavailable
     * — mesh self-dial of a published onion then fails closed instead of
     * looking like a no-onion node (version_verack_incomplete:state=absent). */
    const char *state = onion_status_bootstrap_state_name(
        tor_enabled, tor_requested, tor_ready, service_ready,
        address_valid, ready);
    const char *address = service_ready ? service_address :
                          tor_address ? tor_address : "";
    struct tor_onion_port_map port_map;
    tor_integration_port_map_snapshot(&port_map);
    bool p2p_publish_ready = port_map.p2p_route_installed;
    const char *setup_state = onion_status_setup_state_name(
        tor_requested, tor_enabled, &port_map);

    json_set_object(result);
    json_push_kv_str(result, "schema", "zcl.onion_status.v1");
    json_push_kv_str(result, "bootstrap_state", state);
    json_push_kv_bool(result, "tor_enabled", tor_enabled);
    json_push_kv_bool(result, "tor_requested", tor_requested);
    json_push_kv_bool(result, "tor_ready", tor_ready);
    json_push_kv_bool(result, "dial_ready", dial_ready);
    json_push_kv_bool(result, "onion_service_ready", service_ready);
    json_push_kv_str(result, "onion_address", address);
    json_push_kv_bool(result, "p2p_publish_ready", p2p_publish_ready);
    json_push_kv_str(result, "setup_state", setup_state);

    /* The raw-stream layer already owns a monotonic stage ledger so onion
     * acceptance never has to infer transport state from a rotated log. Keep
     * it in the public read contract: a published service and a dial-ready
     * Tor are only the two local setup halves, while these counters identify
     * how far real outbound circuits and peer bytes have progressed. */
    struct onion_stream_stages stream_stages;
    onion_stream_get_stages(&stream_stages);
    struct json_value outbound_streams = {0};
    json_set_object(&outbound_streams);
    json_push_kv_str(&outbound_streams, "schema",
                     "zcl.onion_stream_stages.v1");
    json_push_kv_str(&outbound_streams, "semantics",
                     "monotonic process-lifetime counters; deltas across a "
                     "bounded dial observation identify progress without "
                     "attributing concurrent attempts to one endpoint");
    json_push_kv_int(&outbound_streams, "dial_started",
                     (int64_t)stream_stages.dial_started);
    json_push_kv_int(&outbound_streams, "stream_queued",
                     (int64_t)stream_stages.stream_queued);
    json_push_kv_int(&outbound_streams, "circuit_ready",
                     (int64_t)stream_stages.circuit_ready);
    json_push_kv_int(&outbound_streams, "bridge_up",
                     (int64_t)stream_stages.bridge_up);
    json_push_kv_int(&outbound_streams, "open_refused",
                     (int64_t)stream_stages.open_refused);
    json_push_kv_int(&outbound_streams, "circuit_timeout",
                     (int64_t)stream_stages.circuit_timeout);
    json_push_kv_int(&outbound_streams, "circuit_torn_down",
                     (int64_t)stream_stages.circuit_torn_down);
    json_push_kv_int(&outbound_streams, "bridge_closed",
                     (int64_t)stream_stages.bridge_closed);
    json_push_kv_int(&outbound_streams, "bytes_to_peer",
                     (int64_t)stream_stages.bytes_to_peer);
    json_push_kv_int(&outbound_streams, "bytes_from_peer",
                     (int64_t)stream_stages.bytes_from_peer);
    json_push_kv_int(&outbound_streams, "peers_answered",
                     (int64_t)stream_stages.peers_answered);
    json_push_kv(result, "outbound_streams", &outbound_streams);

    /* Join the transport ledger to the P2P lifecycle ledger in one native
     * read.  These remain process aggregates: on a busy node the operator
     * compares deltas around one bounded dial; an isolated probe can read the
     * first-incomplete label directly without grepping or correlating logs. */
    struct peer_lifecycle_summary handshake_totals;
    peer_lifecycle_get_summary(&handshake_totals);
    struct json_value handshake = {0};
    json_set_object(&handshake);
    json_push_kv_str(&handshake, "schema",
                     "zcl.onion_handshake_stages.v1");
    json_push_kv_str(&handshake, "semantics",
                     "process-lifetime aggregate; compare deltas around one "
                     "bounded dial, or read directly in an isolated probe");
    json_push_kv_str(&handshake, "first_incomplete_stage",
                     network_onion_first_incomplete_stage(
                         tor_enabled, tor_requested, dial_ready,
                         &stream_stages, &handshake_totals));
    json_push_kv_int(&handshake, "attempted", handshake_totals.attempted);
    json_push_kv_int(&handshake, "connected", handshake_totals.connected);
    json_push_kv_int(&handshake, "version_sent",
                     handshake_totals.version_sent);
    json_push_kv_int(&handshake, "version_received",
                     handshake_totals.version_received);
    json_push_kv_int(&handshake, "verack_received",
                     handshake_totals.verack_received);
    json_push_kv_int(&handshake, "handshake_complete",
                     handshake_totals.handshake_complete);
    json_push_kv_int(&handshake, "pre_handshake_disconnects",
                     handshake_totals.pre_handshake_disconnects);
    json_push_kv(result, "p2p_handshake", &handshake);

    /* Exact endpoint attribution for concurrent production traffic.  This
     * bounded ring joins each raw Tor dial to the already-owned lifecycle
     * record for the same host:port, so one healthy peer can no longer hide
     * another peer's descriptor, circuit, byte, VERSION, or VERACK stall. */
    push_recent_onion_dials(result);

    struct onion_last_dial last_dial;
    onion_stream_get_last_dial(&last_dial);
    struct json_value last = {0};
    json_set_object(&last);
    json_push_kv_str(&last, "schema", "zcl.onion_last_dial.v1");
    json_push_kv_str(&last, "target", last_dial.target);
    json_push_kv_int(&last, "attempted_unix", last_dial.attempted_unix);
    json_push_kv_str(&last, "result", last_dial.result);
    json_push_kv(result, "last_outbound_dial", &last);
    json_free(&last);

    struct json_value mapping = {0};
    struct json_value routes = {0};
    struct json_value app_route = {0};
    struct json_value p2p_route = {0};
    json_set_object(&mapping);
    json_push_kv_str(&mapping, "state",
                     tor_onion_port_map_state_name(port_map.state));
    json_push_kv_bool(&mapping, "complete", port_map.complete);
    json_push_kv_bool(&mapping, "persistent_identity",
                      port_map.persistent_identity);
    json_push_kv_int(&mapping, "expected_route_count",
                     port_map.expected_route_count);
    json_push_kv_int(&mapping, "installed_route_count",
                     port_map.installed_route_count);

    json_set_array(&routes);
    json_set_object(&app_route);
    json_push_kv_str(&app_route, "name", "application_dynhost");
    json_push_kv_int(&app_route, "virtual_port",
                     port_map.application_virtual_port);
    json_push_kv_str(&app_route, "target", "in_process_callback");
    json_push_kv_bool(&app_route, "installed",
                      port_map.application_route_installed);
    json_push_back(&routes, &app_route);

    json_set_object(&p2p_route);
    json_push_kv_str(&p2p_route, "name", "p2p_tcp");
    json_push_kv_int(&p2p_route, "virtual_port",
                     port_map.p2p_virtual_port);
    json_push_kv_str(&p2p_route, "target_host", "127.0.0.1");
    json_push_kv_int(&p2p_route, "target_port",
                     port_map.p2p_target_port);
    json_push_kv_bool(&p2p_route, "expected",
                      port_map.p2p_route_expected);
    json_push_kv_bool(&p2p_route, "installed",
                      port_map.p2p_route_installed);
    json_push_back(&routes, &p2p_route);
    json_push_kv(&mapping, "routes", &routes);
    json_push_kv(result, "port_mapping", &mapping);

    json_free(&p2p_route);
    json_free(&app_route);
    json_free(&routes);
    json_free(&mapping);
    json_free(&handshake);
    json_free(&outbound_streams);
    return true;
}

/* Turn a typed refusal from the remote-status core into an RPC error. */
static bool onion_remote_status_refuse(struct json_value *result,
                                       const struct zcl_native_body_err *err)
{
    int code = RPC_MISC_ERROR;
    if (err->status == ZCL_NATIVE_BODY_INVALID)
        code = RPC_INVALID_PARAMS;
    else if (err->status == ZCL_NATIVE_BODY_INTERNAL)
        code = RPC_INTERNAL_ERROR;
    json_rpc_error_full(result, code, err->message, "onionremotestatus");
    return false;
}

bool network_onion_remote_status_rpc(const struct json_value *params,
                                     bool help, struct json_value *result)
{
    RPC_HELP(help, result,
        "onionremotestatus \"onion\" ( timeout_secs )\n"
        "Fetches one other node's public /status over this node's embedded "
        "Tor and returns an allowlisted summary beside this node's tip. "
        "Operator only; one fetch at a time; timeout_secs is 5..60.");
    bool is_array = params && params->type == JSON_ARR;
    struct zcl_native_body_err err = {0};
    int timeout_secs = 0;
    /* Validated again here: the caller is never trusted. */
    if (!onion_remote_status_check_args(is_array ? json_at(params, 0) : NULL,
                                        is_array ? json_at(params, 1) : NULL,
                                        &timeout_secs, &err))
        return onion_remote_status_refuse(result, &err);
    char *body = onion_remote_status_run(json_get_str(json_at(params, 0)),
                                         timeout_secs,
                                         rpc_blockchain_provable_tip_height(),
                                         &err);
    if (!body)
        return onion_remote_status_refuse(result, &err);
    json_free(result);
    bool parsed = json_read(result, body, strlen(body));
    free(body);
    if (!parsed) {
        err.status = ZCL_NATIVE_BODY_INTERNAL;
        snprintf(err.message, sizeof(err.message),
                 "The remote status response could not be read as JSON; "
                 "retry, and if this continues, check the remote node's /status response");
        return onion_remote_status_refuse(result, &err);
    }
    return true;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Node-side RPC adapters for Mesh VPN overlay: mesh_ping,
 * mesh_vpn_up, mesh_vpn_down, and mesh_vpn_status.
 */

#include "config/mesh_vpn.h"
#include "config/mesh_ping.h"
#include "boot_rpc_json_helpers.h"

#include "base/hex.h"
#include "json/json.h"
#include "rpc/server.h"
#include "services/mesh_overlay_addr.h"
#include "services/mesh_overlay_packet.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

static void vpn_push_ux_hints(struct json_value *out,
                              const struct mesh_vpn_status *st)
{
    char proxy_url[48] = "";
    char dns_hint[160] = "";
    if (st->socks5.running && st->socks5.bound_port > 0) {
        (void)snprintf(proxy_url, sizeof(proxy_url), "socks5h://127.0.0.1:%u",
                       (unsigned)st->socks5.bound_port);
    }
    if (st->dns.running && st->dns.bound_port > 0) {
        if (st->tun.mode == MESH_TUN_MODE_ACTIVE && st->tun.ifname[0]) {
            (void)snprintf(dns_hint, sizeof(dns_hint),
                           "resolvectl dns %s 127.0.0.1:%u && "
                           "resolvectl domain %s ~z23 ~mesh",
                           st->tun.ifname, (unsigned)st->dns.bound_port,
                           st->tun.ifname);
        } else {
            (void)snprintf(dns_hint, sizeof(dns_hint),
                           "dig @127.0.0.1 -p %u self.z23",
                           (unsigned)st->dns.bound_port);
        }
    }
    json_push_kv_str(out, "socks5_proxy_url", proxy_url);
    json_push_kv_str(out, "dns_split_hint", dns_hint);
}

static void vpn_push_startup_status(struct json_value *out,
                                    const struct mesh_vpn_status *st)
{
    static const char *const components[] = {
        [MESH_VPN_STARTUP_NONE] = "none",
        [MESH_VPN_STARTUP_SOCKS5] = "socks5",
        [MESH_VPN_STARTUP_DNS] = "dns",
        [MESH_VPN_STARTUP_TUN] = "tun",
    };
    json_push_kv_str(out, "startup_failed_component", components[st->startup_failed_component]);
    json_push_kv_str(out, "startup_error", st->startup_error);
    json_push_kv_bool(out, "retry_pending", st->retry_pending);
    json_push_kv_int(out, "retry_attempts", st->retry_attempts);
    json_push_kv_int(out, "next_retry_ms", (int64_t)st->next_retry_ms);
}

static bool vpn_push_peer_status(struct json_value *peers,
                                 const struct mesh_overlay_entry *entry,
                                 uint16_t mtu)
{
    struct mesh_vpn_peer_status status;
    mesh_vpn_get_peer_status(entry->noise_pubkey, &status);
    char pid_hex[65], v4[16], v6[40];
    zcl_hex_encode(entry->pairing_id, 32, pid_hex);
    (void)mesh_overlay_format_ipv4(entry->ip.ipv4, v4, sizeof(v4));
    (void)mesh_overlay_format_ipv6(entry->ip.ipv6, v6, sizeof(v6));
    struct json_value row, rtt, relay_peer;
    json_init(&row);
    json_init(&rtt);
    json_init(&relay_peer);
    json_set_object(&row);
    json_set_null(&rtt);
    json_set_null(&relay_peer);
    if (strcmp(status.rtt_state, "unknown") != 0)
        json_set_int(&rtt, (int64_t)status.rtt_us);
    json_push_kv_str(&row, "pairing_id", pid_hex);
    json_push_kv_str(&row, "alias", entry->alias);
    json_push_kv_str(&row, "ipv4", v4);
    json_push_kv_str(&row, "ipv6", v6);
    json_push_kv_bool(&row, "connected", status.connected);
    json_push_kv_str(&row, "transport", status.transport);
    json_push_kv_int(&row, "mtu", mtu);
    json_push_kv_str(&row, "route_reason", status.route_reason);
    json_push_kv(&row, "rtt_us", &rtt);
    json_push_kv_bool(&row, "rtt_fresh", strcmp(status.rtt_state, "fresh") == 0);
    json_push_kv_str(&row, "rtt_state", status.rtt_state);
    json_push_kv_bool(&row, "relay_candidate", status.relay_candidate);
    json_push_kv(&row, "relay_peer", &relay_peer);
    json_push_back(peers, &row);
    json_free(&row);
    return status.connected;
}

static void vpn_push_status_json(struct json_value *out,
                                 const struct mesh_vpn_status *st,
                                 const struct mesh_overlay_table *table)
{
    char v4[16] = "", v6[40] = "", listen_addr[32] = "", dns_addr[32] = "";
    if (st->has_local_ip) {
        (void)mesh_overlay_format_ipv4(st->local_ip.ipv4, v4, sizeof(v4));
        (void)mesh_overlay_format_ipv6(st->local_ip.ipv6, v6, sizeof(v6));
    }
    if (st->socks5.running) {
        (void)snprintf(listen_addr, sizeof(listen_addr), "127.0.0.1:%u",
                       (unsigned)st->socks5.bound_port);
    }
    if (st->dns.running) {
        (void)snprintf(dns_addr, sizeof(dns_addr), "127.0.0.1:%u",
                       (unsigned)st->dns.bound_port);
    }
    json_push_kv_str(out, "local_ipv4", v4);
    json_push_kv_str(out, "local_ipv6", v6);
    json_push_kv_bool(out, "socks5_running", st->socks5.running);
    json_push_kv_str(out, "socks5_listen", listen_addr);
    json_push_kv_int(out, "socks5_port", (int64_t)st->socks5.bound_port);
    json_push_kv_bool(out, "dns_running", st->dns.running);
    json_push_kv_str(out, "dns_listen", dns_addr);
    json_push_kv_int(out, "dns_port", (int64_t)st->dns.bound_port);
    json_push_kv_bool(out, "names_load_ok", st->names_load_ok);
    json_push_kv_str(out, "names_load_error", st->names_load_error);
    vpn_push_startup_status(out, st);
    vpn_push_ux_hints(out, st);
    json_push_kv_int(out, "dns_queries", (int64_t)st->dns.queries_total);
    json_push_kv_int(out, "dns_answered", (int64_t)st->dns.answered_total);
    json_push_kv_int(out, "dns_nxdomain", (int64_t)st->dns.nxdomain_total);
    json_push_kv_int(out, "dns_nodata", (int64_t)st->dns.nodata_total);
    json_push_kv_int(out, "dns_refused", (int64_t)st->dns.refused_total);
    json_push_kv_int(out, "dns_errors", (int64_t)st->dns.errors_total);
    json_push_kv_str(out, "tun_state", mesh_tun_mode_string(st->tun.mode));
    json_push_kv_bool(out, "tun_configured", st->tun.configured);
    json_push_kv_bool(out, "tun_ipv4_ready", st->tun.ipv4_ready);
    json_push_kv_bool(out, "tun_ipv6_ready", st->tun.ipv6_ready);
    json_push_kv_int(out, "tun_mtu", (int64_t)st->tun.mtu);
    json_push_kv_str(out, "tun_ifname", st->tun.ifname);
    json_push_kv_str(out, "tun_reason", st->tun.reason);
    json_push_kv_int(out, "socks5_accepted", (int64_t)st->socks5.accepted_total);
    json_push_kv_int(out, "socks5_connected",
                     (int64_t)st->socks5.connected_total);
    json_push_kv_int(out, "socks5_refused", (int64_t)st->socks5.refused_total);
    json_push_kv_int(out, "tun_in_ok", (int64_t)st->tun.inbound_ok);
    json_push_kv_int(out, "tun_in_refused", (int64_t)st->tun.inbound_refused);
    json_push_kv_int(out, "tun_spoofed_refused",
                     (int64_t)st->tun.spoofed_refused);
    json_push_kv_int(out, "tun_out_ok", (int64_t)st->tun.outbound_ok);
    json_push_kv_int(out, "tun_out_refused", (int64_t)st->tun.outbound_refused);
    json_push_kv_int(out, "tun_tx_packets", (int64_t)st->tun.tun_tx_packets);
    json_push_kv_int(out, "tun_rx_packets", (int64_t)st->tun.tun_rx_packets);
    json_push_kv_int(out, "tun_rx_drops_eagain", (int64_t)st->tun.tun_rx_drops_eagain);
    json_push_kv_int(out, "tun_rx_drops_error", (int64_t)st->tun.tun_rx_drops_error);
    json_push_kv_int(out, "tun_tx_drops", (int64_t)st->tun.tun_tx_drops);
    json_push_kv_int(out, "tun_pump_batches", (int64_t)st->tun.tun_pump_batches);
    json_push_kv_int(out, "relay_sessions_opened",
                     (int64_t)st->relay.sessions_opened);
    json_push_kv_int(out, "relay_sessions_spliced",
                     (int64_t)st->relay.sessions_spliced);
    json_push_kv_int(out, "relay_sessions_refused",
                     (int64_t)st->relay.sessions_refused);
    json_push_kv_int(out, "relay_active_sessions",
                     (int64_t)st->relay.active_sessions);
    json_push_kv_int(out, "relay_bytes_relayed",
                     (int64_t)st->relay.bytes_relayed);
    json_push_kv_int(out, "distcc_dispatched", (int64_t)st->distcc.dispatched);
    json_push_kv_int(out, "distcc_remote_ok", (int64_t)st->distcc.remote_ok);
    json_push_kv_int(out, "distcc_remote_fail",
                     (int64_t)st->distcc.remote_fail);
    json_push_kv_int(out, "distcc_remote_obj_bytes",
                     (int64_t)st->distcc.remote_obj_bytes);
    json_push_kv_int(out, "distcc_skipped_local_faster",
                     (int64_t)st->distcc.skipped_local_faster);
    json_push_kv_int(out, "distcc_local_obs_count",
                     (int64_t)st->distcc.local_obs_count);
    json_push_kv_int(out, "distcc_local_ewma_b0_ms", st->distcc.local_ewma_ms[0]);
    json_push_kv_int(out, "distcc_local_ewma_b1_ms", st->distcc.local_ewma_ms[1]);
    json_push_kv_int(out, "distcc_local_ewma_b2_ms", st->distcc.local_ewma_ms[2]);
    json_push_kv_int(out, "distcc_local_ewma_b3_ms", st->distcc.local_ewma_ms[3]);
    json_push_kv_int(out, "distcc_peer_hit_ewma_pct",
                     st->distcc.max_peer_hit_ewma_pct);
    json_push_kv_int(out, "distcc_peer_cold_ewma_ms",
                     st->distcc.min_peer_cold_ewma_ms);
    json_push_kv_int(out, "distcc_active_inflight",
                     (int64_t)st->distcc.active_inflight);
    json_push_kv_int(out, "distcc_worker_cache_hits",
                     (int64_t)st->distcc_worker.cache_hits);
    json_push_kv_int(out, "distcc_worker_cache_misses",
                     (int64_t)st->distcc_worker.cache_misses);
    json_push_kv_int(out, "distcc_worker_cache_entries",
                     (int64_t)st->distcc_worker.cache_entries);
    json_push_kv_int(out, "distcc_worker_cache_bytes",
                     (int64_t)st->distcc_worker.cache_bytes);
    json_push_kv_int(out, "distcc_worker_admit_busy",
                     (int64_t)st->distcc_worker.admit_busy);
    json_push_kv_int(out, "distcc_worker_single_flight_coalesced",
                     (int64_t)st->distcc_worker.single_flight_coalesced);
    json_push_kv_int(out, "ping_handled", (int64_t)st->ping_handled);

    struct json_value peers;
    json_init(&peers);
    json_set_array(&peers);
    size_t peers_total = table ? table->count : 0;
    size_t peers_connected = 0;
    if (table) {
        uint16_t effective_mtu =
            st->tun.mtu ? st->tun.mtu : (uint16_t)MESH_OVERLAY_MTU;
        for (size_t i = 0; i < table->count; i++)
            peers_connected += vpn_push_peer_status(&peers, &table->entries[i],
                                                    effective_mtu);
    }
    json_push_kv_int(out, "peers_total", (int64_t)peers_total);
    json_push_kv_int(out, "peers_connected", (int64_t)peers_connected);
    json_push_kv(out, "peers", &peers);
    json_free(&peers);
}

static bool rpc_mesh_ping(const struct json_value *params, bool help,
                          struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_ping {\"peer\":\"<alias|ip|pairing_id>\","
                     "\"timeout_ms\":5000}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    const char *query = boot_rpc_input_str(in, "peer");
    const struct json_value *tval = in ? json_get(in, "timeout_ms") : NULL;
    uint32_t timeout_ms = MESH_PING_DEFAULT_TIMEOUT_MS;
    if (tval && tval->type == JSON_INT) {
        int64_t raw = json_get_int(tval);
        if (raw > 0 && raw <= 60000)
            timeout_ms = (uint32_t)raw;
    }
    if (!query || !query[0]) {
        json_set_object(result);
        json_push_kv_bool(result, "ok", false);
        json_push_kv_str(result, "refusal", "missing_peer");
        return true;
    }
    struct mesh_overlay_table table;
    mesh_vpn_load_overlay_table(&table);
    bool ambiguous = false;
    const struct mesh_overlay_entry *peer =
        mesh_overlay_resolve(&table, query, &ambiguous);
    if (!peer) {
        json_set_object(result);
        json_push_kv_bool(result, "ok", false);
        json_push_kv_str(result, "refusal",
                         ambiguous ? "peer_ambiguous" : "peer_not_found");
        return true;
    }
    struct mesh_ping_result ping;
    bool ok = mesh_ping_peer(peer->noise_pubkey, &ping, timeout_ms);
    json_set_object(result);
    json_push_kv_bool(result, "ok", ok);
    char pid_hex[65], v4[16], v6[40], nonce_hex[17];
    zcl_hex_encode(peer->pairing_id, 32, pid_hex);
    zcl_hex_encode(ping.nonce, 8, nonce_hex);
    json_push_kv_str(result, "pairing_id", pid_hex);
    json_push_kv_str(result, "alias", peer->alias);
    if (!ok) {
        json_push_kv_str(result, "refusal",
                         ping.timed_out
                             ? "ping_timeout"
                             : mesh_stream_refusal_string(ping.refusal));
        return true;
    }
    (void)mesh_overlay_format_ipv4(ping.responder_ip.ipv4, v4, sizeof(v4));
    (void)mesh_overlay_format_ipv6(ping.responder_ip.ipv6, v6, sizeof(v6));
    json_push_kv_str(result, "ipv4", v4);
    json_push_kv_str(result, "ipv6", v6);
    json_push_kv_int(result, "rtt_us", ping.rtt_us);
    json_push_kv_int(result, "rtt_ms", ping.rtt_us / 1000);
    json_push_kv_int(result, "responder_unix_ms", ping.responder_unix_ms);
    json_push_kv_str(result, "nonce", nonce_hex);
    return true;
}

static bool vpn_parse_opt_port(const struct json_value *in, const char *key,
                               uint16_t *port_out)
{
    *port_out = 0;
    const struct json_value *pval = in ? json_get(in, key) : NULL;
    if (!pval || pval->type != JSON_INT)
        return true;
    int64_t raw = json_get_int(pval);
    if (raw < 0 || raw > 65535)
        return false;
    *port_out = (uint16_t)raw;
    return true;
}

static bool rpc_mesh_vpn_up(const struct json_value *params, bool help,
                            struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_vpn_up {\"socks5_port\":0,\"dns_port\":0,"
                     "\"tun\":false,\"ifname\":\"z23tun0\"}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint16_t port = 0, dns_port = 0;
    if (!vpn_parse_opt_port(in, "socks5_port", &port)) {
        json_set_object(result);
        json_push_kv_bool(result, "ok", false);
        json_push_kv_str(result, "refusal", "invalid_socks5_port");
        return true;
    }
    if (!vpn_parse_opt_port(in, "dns_port", &dns_port)) {
        json_set_object(result);
        json_push_kv_bool(result, "ok", false);
        json_push_kv_str(result, "refusal", "invalid_dns_port");
        return true;
    }
    const struct json_value *tval = in ? json_get(in, "tun") : NULL;
    bool want_tun = (tval && tval->type == JSON_BOOL && json_get_bool(tval));
    const char *ifname = boot_rpc_input_str(in, "ifname");
    struct mesh_vpn_status st;
    struct mesh_overlay_table table;
    (void)mesh_vpn_load_overlay_table(&table);
    bool ok = mesh_vpn_up_ex(port, dns_port, want_tun, ifname, &st);
    json_set_object(result);
    json_push_kv_bool(result, "ok", ok);
    if (!ok)
        json_push_kv_str(result, "refusal",
                         st.startup_failed_component == MESH_VPN_STARTUP_TUN
                             ? "vpn_tun_failed" : "vpn_bind_failed");
    vpn_push_status_json(result, &st, &table);
    return true;
}

static bool rpc_mesh_vpn_state_op(bool help, const char *usage, bool stop_vpn,
                                  struct json_value *result)
{
    if (help) {
        json_set_str(result, usage);
        return true;
    }
    if (stop_vpn)
        mesh_vpn_down(NULL);
    struct mesh_vpn_status st;
    struct mesh_overlay_table table;
    mesh_vpn_status_with_table(&st, &table);
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    vpn_push_status_json(result, &st, &table);
    return true;
}

static bool rpc_mesh_vpn_down(const struct json_value *params, bool help,
                              struct json_value *result)
{
    (void)params;
    return rpc_mesh_vpn_state_op(help, "mesh_vpn_down {}", true, result);
}

static bool rpc_mesh_vpn_status(const struct json_value *params, bool help,
                                struct json_value *result)
{
    (void)params;
    return rpc_mesh_vpn_state_op(help, "mesh_vpn_status {}", false, result);
}

static bool rpc_mesh_vpn_name(const struct json_value *params, bool help,
                              struct json_value *result)
{
    if (help) {
        json_set_str(result,
                     "mesh_vpn_name {\"peer\":\"<alias|ip|pairing_id>\","
                     "\"name\":\"<alias>\",\"remove\":false}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    const char *peer = boot_rpc_input_str(in, "peer");
    const char *name = boot_rpc_input_str(in, "name");
    const struct json_value *rval = in ? json_get(in, "remove") : NULL;
    bool remove = (rval && rval->type == JSON_BOOL && json_get_bool(rval));
    if (!peer || !peer[0])
        return rpc_mesh_vpn_state_op(false, "", false, result);
    if (!remove && (!name || !name[0])) {
        json_set_object(result);
        json_push_kv_bool(result, "ok", false);
        json_push_kv_str(result, "refusal", "missing_name");
        return true;
    }
    char pid_hex[65], alias[MESH_OVERLAY_ALIAS_MAX], refusal[32];
    bool ok = mesh_vpn_set_alias(peer, remove ? "" : name, pid_hex, alias,
                                 refusal);
    json_set_object(result);
    json_push_kv_bool(result, "ok", ok);
    if (!ok) {
        json_push_kv_str(result, "refusal", refusal[0] ? refusal : "refused");
        return true;
    }
    json_push_kv_str(result, "pairing_id", pid_hex);
    json_push_kv_str(result, "alias", alias);
    struct mesh_vpn_status st;
    struct mesh_overlay_table table;
    mesh_vpn_status_with_table(&st, &table);
    vpn_push_status_json(result, &st, &table);
    return true;
}

void mesh_vpn_register_rpc(struct rpc_table *table)
{
    if (!table) {
        LOG_ERROR("net.mesh_vpn", "RPC registration requires rpc_table");
        return;
    }
    const struct rpc_command commands[] = {
        {"mesh", "mesh_ping", rpc_mesh_ping, true},
        {"mesh", "mesh_vpn_up", rpc_mesh_vpn_up, true},
        {"mesh", "mesh_vpn_down", rpc_mesh_vpn_down, true},
        {"mesh", "mesh_vpn_status", rpc_mesh_vpn_status, true},
        {"mesh", "mesh_vpn_name", rpc_mesh_vpn_name, true},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        rpc_table_must_append(table, &commands[i]);
}

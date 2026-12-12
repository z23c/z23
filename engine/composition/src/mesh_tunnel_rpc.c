/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The node-side verbs behind `z23 dev fleet tunnel`. Each one is a
 * thin, bounded adapter over config/mesh_tunnel.h: the decisions, the allow
 * table and the sockets all live there, and nothing here widens any of
 * them. Every refusal is the tunnel's own named token. */

#include "config/mesh_tunnel.h"
#include "config/mesh_vpn.h"
#include "boot_mesh_invite_private.h"
#include "boot_rpc_json_helpers.h"

#include "base/hex.h"
#include "json/json.h"
#include "rpc/server.h"
#include "util/log_macros.h"

#include <string.h>

static int64_t tun_int(const struct json_value *in, const char *key)
{
    const struct json_value *value = in ? json_get(in, key) : NULL;
    return value && value->type == JSON_INT ? json_get_int(value) : -1;
}

/* Only omission or explicit integer zero requests an ephemeral port. */
static bool tun_port(const struct json_value *in, const char *key,
                     bool required, uint16_t *out)
{
    const struct json_value *value = in ? json_get(in, key) : NULL;
    *out = 0;
    if (!value)
        return !required;
    if (value->type != JSON_INT)
        return false;
    int64_t raw = json_get_int(value);
    if (raw < (required ? 1 : 0) || raw > UINT16_MAX)
        return false;
    *out = (uint16_t)raw;
    return true;
}

/* The tunnel wire format has no host field. Never silently reinterpret
 * an explicit address as a request for the peer's loopback. */
static bool tun_has_address(const struct json_value *in)
{
    return in && (json_get(in, "host") || json_get(in, "target") ||
                  json_get(in, "address") || json_get(in, "local_host") ||
                  json_get(in, "remote_host") || json_get(in, "target_host"));
}

/* One named refusal, in the tunnel's own vocabulary. */
static void tun_refuse(struct json_value *result,
                       enum mesh_tunnel_refusal reason)
{
    json_set_object(result);
    json_push_kv_bool(result, "ok", false);
    json_push_kv_str(result, "refusal", mesh_tunnel_refusal_string(reason));
    LOG_WARN("net.mesh_tunnel", "Could not complete the tunnel connection request. Reason: %s",
             mesh_tunnel_refusal_string(reason));
}

static bool tun_resolve_peer(const char *query, char out_hex[65],
                             enum mesh_tunnel_refusal *refusal_out)
{
    out_hex[0] = '\0';
    if (!query || !query[0]) {
        *refusal_out = MESH_TUNNEL_REFUSED_MALFORMED;
        return false;
    }
    if (!mesh_vpn_resolve_peer_hex(query, out_hex, NULL)) {
        *refusal_out = MESH_TUNNEL_REFUSED_PEER_UNPAIRED;
        return false;
    }
    return true;
}

static bool rpc_tunnel_open(const struct json_value *params, bool help,
                            struct json_value *result)
{
    if (help) {
        json_set_str(result, "mesh_tunnel_open {\"peer\":\"<alias|ip|64 hex>\","
                             "\"remote_port\":22,\"local_port\":0}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint16_t remote = 0, local = 0;
    if (tun_has_address(in) || !tun_port(in, "remote_port", true, &remote) ||
        !tun_port(in, "local_port", false, &local)) {
        tun_refuse(result, MESH_TUNNEL_REFUSED_MALFORMED);
        return true;
    }
    char peer_hex[65];
    enum mesh_tunnel_refusal r = MESH_TUNNEL_OK;
    if (!tun_resolve_peer(boot_rpc_input_str(in, "peer"), peer_hex, &r)) {
        tun_refuse(result, r);
        return true;
    }
    uint64_t tunnel_id = 0;
    uint16_t bound = 0;
    r = mesh_tunnel_listen(peer_hex, remote, local, &tunnel_id, &bound);
    if (r != MESH_TUNNEL_OK) {
        tun_refuse(result, r);
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_int(result, "tunnel_id", (int64_t)tunnel_id);
    json_push_kv_int(result, "local_port", (int64_t)bound);
    json_push_kv_int(result, "remote_port", (int64_t)remote);
    json_push_kv_str(result, "local_host", "127.0.0.1");
    return true;
}

static bool rpc_tunnel_close(const struct json_value *params, bool help,
                             struct json_value *result)
{
    if (help) {
        json_set_str(result, "mesh_tunnel_close {\"tunnel_id\":<id>}");
        return true;
    }
    int64_t id = tun_int(boot_rpc_input_obj(params), "tunnel_id");
    if (id <= 0) {
        tun_refuse(result, MESH_TUNNEL_REFUSED_MALFORMED);
        return true;
    }
    if (!mesh_tunnel_close((uint64_t)id)) {
        tun_refuse(result, MESH_TUNNEL_REFUSED_NO_SUCH_TUNNEL);
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_int(result, "tunnel_id", id);
    return true;
}

static bool tun_bare_token(const char *p)
{
    while (*p) {
        size_t run = strspn(p, "abcdefghijklmnopqrstuvwxyz0123456789_+-/=");
        if (run >= 24 && strcspn(p, "0123456789+/=") < run)
            return true;
        p += run ? run : 1;
    }
    return false;
}

static bool tun_assignment(const char *label, const char *word)
{
    const char *p = label;
    while ((p = strstr(p, word)) != NULL) {
        p += strlen(word);
        p += strspn(p, " \t");
        if (*p == '=' || *p == ':')
            return true;
    }
    return false;
}

/* Keep ordinary operator labels but suppress credential-bearing notes. */
static const char *tun_label(const char *label)
{
    char lower[MESH_TUNNEL_WHY_MAX];
    size_t i = 0;
    for (; label[i] && i + 1 < sizeof(lower); i++) {
        char c = label[i];
        lower[i] = c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c;
    }
    lower[i] = '\0';
    if (tun_bare_token(lower) || tun_assignment(lower, "key") ||
        tun_assignment(lower, "pass") || tun_assignment(lower, "auth"))
        return "[redacted]";
    static const char *const markers[] = {
        "psk", "token", "secret", "password", "bearer", "private key"
    };
    for (size_t j = 0; j < sizeof(markers) / sizeof(markers[0]); j++)
        if (strstr(lower, markers[j]))
            return "[redacted]";
    return label;
}

static bool rpc_tunnel_list(const struct json_value *params, bool help,
                            struct json_value *result)
{
    (void)params;
    if (help) {
        json_set_str(result, "mesh_tunnel_list {}");
        return true;
    }
    struct mesh_tunnel_row rows[MESH_TUNNEL_LISTENERS_MAX];
    size_t total = 0;
    size_t count = mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total);
    struct mesh_tunnel_allow_row allow[MESH_TUNNEL_ALLOW_MAX];
    size_t allow_total = 0;
    size_t allow_count =
        mesh_tunnel_allow_list(allow, MESH_TUNNEL_ALLOW_MAX, &allow_total);
    struct mesh_overlay_table overlay;
    const struct mesh_overlay_table *otbl =
        mesh_vpn_load_overlay_table(&overlay) ? &overlay : NULL;

    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    struct json_value list;
    json_init(&list);
    json_set_array(&list);
    for (size_t i = 0; i < count; i++) {
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        json_push_kv_int(&row, "tunnel_id", (int64_t)rows[i].tunnel_id);
        json_push_kv_str(&row, "peer", rows[i].peer);
        json_push_kv_str(&row, "alias",
                         mesh_vpn_alias_for_hex(otbl, rows[i].peer));
        json_push_kv_int(&row, "local_port", (int64_t)rows[i].local_port);
        json_push_kv_int(&row, "remote_port", (int64_t)rows[i].remote_port);
        json_push_kv_int(&row, "streams_open", (int64_t)rows[i].streams_open);
        json_push_kv_int(&row, "streams_total",
                         (int64_t)rows[i].streams_total);
        json_push_kv_int(&row, "bytes_out", (int64_t)rows[i].bytes_to_peer);
        json_push_kv_int(&row, "bytes_in", (int64_t)rows[i].bytes_from_peer);
        json_push_kv_int(&row, "opened_unix", rows[i].opened_unix);
        json_push_kv_int(&row, "last_activity_unix",
                         rows[i].last_activity_unix);
        json_push_kv_str(&row, "last_stream_end_reason",
                         rows[i].last_stream_end_reason);
        json_push_kv_int(&row, "last_stream_end_unix",
                         rows[i].last_stream_end_unix);
        json_push_kv_int(&row, "streams_failed_total",
                         (int64_t)rows[i].streams_failed_total);
        json_push_kv_int(&row, "streams_rejected_total",
                         (int64_t)rows[i].streams_rejected_total);
        json_push_kv_str(&row, "peer_session",
                         mesh_tunnel_peer_session_string(
                             rows[i].peer_session));
        json_push_back(&list, &row);
        json_free(&row);
    }
    json_push_kv(result, "tunnels", &list);
    json_free(&list);
    json_push_kv_int(result, "tunnels_total", (int64_t)total);

    struct json_value rules;
    json_init(&rules);
    json_set_array(&rules);
    for (size_t i = 0; i < allow_count; i++) {
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        json_push_kv_str(&row, "peer", allow[i].peer);
        json_push_kv_str(&row, "alias",
                         mesh_vpn_alias_for_hex(otbl, allow[i].peer));
        json_push_kv_int(&row, "port", (int64_t)allow[i].port);
        json_push_kv_str(&row, "why", tun_label(allow[i].why));
        json_push_back(&rules, &row);
        json_free(&row);
    }
    json_push_kv(result, "allow", &rules);
    json_free(&rules);
    json_push_kv_int(result, "allow_total", (int64_t)allow_total);
    struct boot_mesh_redial_status redial = boot_mesh_redial_snapshot();
    json_push_kv_bool(result, "redial_running", redial.running);
    json_push_kv_int(result, "redial_attempts", redial.attempts);
    json_push_kv_int(result, "redial_connected", redial.connected);
    json_push_kv_int(result, "redial_failures", redial.failures);
    return true;
}

static bool rpc_tunnel_allow(const struct json_value *params, bool help,
                             struct json_value *result)
{
    if (help) {
        json_set_str(result, "mesh_tunnel_allow {\"peer\":\"<alias|ip|64 hex>\","
                             "\"port\":22,\"why\":\"ssh\"}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint16_t port = 0;
    if (tun_has_address(in) || !tun_port(in, "port", true, &port)) {
        tun_refuse(result, MESH_TUNNEL_REFUSED_MALFORMED);
        return true;
    }
    char peer_hex[65];
    enum mesh_tunnel_refusal r = MESH_TUNNEL_OK;
    if (!tun_resolve_peer(boot_rpc_input_str(in, "peer"), peer_hex, &r)) {
        tun_refuse(result, r);
        return true;
    }
    r = mesh_tunnel_allow(peer_hex, port, boot_rpc_input_str(in, "why"));
    if (r != MESH_TUNNEL_OK) {
        tun_refuse(result, r);
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "peer", peer_hex);
    json_push_kv_int(result, "port", (int64_t)port);
    return true;
}

static bool rpc_tunnel_deny(const struct json_value *params, bool help,
                            struct json_value *result)
{
    if (help) {
        json_set_str(result, "mesh_tunnel_deny {\"peer\":\"<alias|ip|64 hex>\","
                             "\"port\":22}");
        return true;
    }
    const struct json_value *in = boot_rpc_input_obj(params);
    uint16_t port = 0;
    if (tun_has_address(in) || !tun_port(in, "port", true, &port)) {
        tun_refuse(result, MESH_TUNNEL_REFUSED_MALFORMED);
        return true;
    }
    char peer_hex[65];
    enum mesh_tunnel_refusal r = MESH_TUNNEL_OK;
    if (!tun_resolve_peer(boot_rpc_input_str(in, "peer"), peer_hex, &r)) {
        tun_refuse(result, r);
        return true;
    }
    /* Nothing to take back is not a removal: the caller learns that this
     * node was already admitting nothing for that peer and that port. */
    if (!mesh_tunnel_deny(peer_hex, port)) {
        tun_refuse(result, MESH_TUNNEL_REFUSED_TARGET_NOT_ALLOWED);
        return true;
    }
    json_set_object(result);
    json_push_kv_bool(result, "ok", true);
    json_push_kv_str(result, "peer", peer_hex);
    json_push_kv_int(result, "port", (int64_t)port);
    return true;
}

void mesh_tunnel_register_rpc(struct rpc_table *table)
{
    if (!table) {
        LOG_ERROR("net.mesh_tunnel", "RPC registration requires rpc_table");
        return;
    }
    const struct rpc_command commands[] = {
        {"mesh", "mesh_tunnel_open", rpc_tunnel_open, true},
        {"mesh", "mesh_tunnel_close", rpc_tunnel_close, true},
        {"mesh", "mesh_tunnel_list", rpc_tunnel_list, true},
        {"mesh", "mesh_tunnel_allow", rpc_tunnel_allow, true},
        {"mesh", "mesh_tunnel_deny", rpc_tunnel_deny, true},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        rpc_table_must_append(table, &commands[i]);
}

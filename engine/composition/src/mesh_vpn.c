/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Mesh VPN overlay coordinator: wires "ping" and "ip" stream
 * services, manages the zero-privilege loopback SOCKS5 proxy and optional
 * /dev/net/tun device, and builds the live peer overlay table from node_db
 * and <datadir>/mesh_names.
 */

#include "config/mesh_vpn.h"
#include "boot_mesh_status_internal.h"
#include "config/boot_internal.h"
#include "config/mesh_distcc.h"
#include "config/mesh_dns.h"
#include "config/mesh_ping.h"
#include "config/mesh_relay.h"
#include "mesh_tunnel_internal.h"
#include "mesh_tun_internal.h"
#include "config/mesh_socks5.h"
#include "config/mesh_tun.h"
#include "config/runtime.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/path_replace.h"
#include "platform/time_compat.h"
#include "supervisors/domains.h"
#include "util/file_io.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"
#include "util/util.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VPN_TAG "net.mesh_vpn"
#define MESH_VPN_NAMES_FILE_MAX (size_t)(64u * 1024u)

static zcl_mutex_t g_vpn_lock;
static zcl_once_t g_vpn_once = ZCL_ONCE_INIT;
static struct boot_svc_ctx *g_vpn_svc;
static struct mesh_socks5_proxy *g_vpn_socks5;
static struct mesh_dns_server *g_vpn_dns;
/* Protected by g_vpn_lock along with the service binding and name saves. */
static struct mesh_overlay_table g_vpn_last_names;
static char g_vpn_names_error[ZCL_RESULT_MSG_MAX];
static _Atomic supervisor_child_id g_vpn_child = SUPERVISOR_INVALID_ID;
static struct liveness_contract g_vpn_contract;

static void vpn_lock_init(void) { zcl_mutex_init(&g_vpn_lock); }

static void vpn_lock(void)
{
    (void)zcl_once_call(&g_vpn_once, vpn_lock_init);
    zcl_mutex_lock(&g_vpn_lock);
}

static void vpn_unlock(void) { zcl_mutex_unlock(&g_vpn_lock); }

static struct zcl_result vpn_load_names_file(const char *datadir,
                                            struct mesh_overlay_table *table)
{
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/%s", datadir, MESH_VPN_NAMES_FILE) >=
        (int)sizeof(path))
        return ZCL_ERR(ENAMETOOLONG, "mesh_names path is too long");
    FILE *probe = fopen(path, "rb");
    if (!probe) {
        int open_error = errno;
        if (open_error == ENOENT)
            return ZCL_OK;
        return ZCL_ERR(open_error, "cannot open mesh_names");
    }
    (void)fclose(probe);
    char *text = NULL;
    size_t len = 0;
    if (!zcl_read_whole_file_text(path, MESH_VPN_NAMES_FILE_MAX, &text, &len,
                                  VPN_TAG))
        return ZCL_ERR(EIO, "cannot read mesh_names within the file size limit");
    struct zcl_result r = mesh_overlay_aliases_parse(text, len, table);
    free(text);
    return r;
}

static void vpn_accept_names_locked(const struct mesh_overlay_table *table)
{
    g_vpn_last_names = *table;
    g_vpn_names_error[0] = '\0';
}

static void vpn_restore_names_locked(struct mesh_overlay_table *table)
{
    /* Pairing eligibility and addresses always come from the current DB. */
    for (size_t i = 0; i < table->count; i++) {
        struct mesh_overlay_entry *entry = &table->entries[i];
        for (size_t j = 0; j < g_vpn_last_names.count; j++) {
            const struct mesh_overlay_entry *prior = &g_vpn_last_names.entries[j];
            if (memcmp(entry->pairing_id, prior->pairing_id,
                       sizeof(entry->pairing_id)) == 0) {
                memcpy(entry->alias, prior->alias, sizeof(entry->alias));
                break;
            }
        }
    }
}

static bool vpn_load_overlay_table_locked(const char *datadir,
                                          struct mesh_overlay_table *out)
{
    if (!out)
        return false;
    mesh_overlay_table_init(out);
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return true;
    struct db_mesh_pairing rows[MESH_OVERLAY_TABLE_MAX];
    int count = db_mesh_pairing_list_after_checked(
        ndb, rows, MESH_OVERLAY_TABLE_MAX, 0);
    if (count < 0)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    for (int i = 0; i < count; i++) {
        if (!mesh_pairing_allows(&rows[i], MESH_PAIRING_CAP_STATUS_READ, now))
            continue;
        uint8_t pid[32];
        if (strlen(rows[i].pairing_id) != 64 ||
            !zcl_hex_decode_lower(rows[i].pairing_id, pid, 32))
            continue;
        (void)mesh_overlay_table_add(out, pid, rows[i].peer_noise_pubkey, NULL);
    }
    if (datadir && datadir[0]) {
        struct zcl_result r = vpn_load_names_file(datadir, out);
        if (r.ok) {
            vpn_accept_names_locked(out);
        } else {
            if (strcmp(g_vpn_names_error, r.message) != 0)
                LOG_WARN(VPN_TAG, "mesh_names load failed: %s", r.message);
            memcpy(g_vpn_names_error, r.message, sizeof(g_vpn_names_error));
            vpn_restore_names_locked(out);
        }
    }
    return true;
}

bool mesh_vpn_load_tun_table(struct mesh_overlay_table *out)
{
    /* TUN routes by address and has no need to load the peer aliases. */
    return vpn_load_overlay_table_locked(NULL, out);
}

bool mesh_vpn_load_overlay_table(struct mesh_overlay_table *out)
{
    if (!out)
        return false;
    vpn_lock();
    const char *datadir = g_vpn_svc ? g_vpn_svc->datadir : NULL;
    bool ok = vpn_load_overlay_table_locked(datadir, out);
    vpn_unlock();
    return ok;
}

bool mesh_vpn_resolve_peer_hex(const char *query, char out_hex[65],
                               bool *ambiguous_out)
{
    if (out_hex)
        out_hex[0] = '\0';
    if (ambiguous_out)
        *ambiguous_out = false;
    if (!query || !query[0] || !out_hex)
        return false;
    uint8_t raw[32];
    if (strlen(query) == 64 && zcl_hex_decode_lower(query, raw, sizeof(raw))) {
        memcpy(out_hex, query, 65);
        return true;
    }
    struct mesh_overlay_table table;
    if (!mesh_vpn_load_overlay_table(&table))
        return false;
    bool ambiguous = false;
    const struct mesh_overlay_entry *peer =
        mesh_overlay_resolve(&table, query, &ambiguous);
    if (ambiguous_out)
        *ambiguous_out = ambiguous;
    if (!peer)
        return false;
    zcl_hex_encode(peer->pairing_id, 32, out_hex);
    return true;
}

const char *mesh_vpn_alias_for_hex(const struct mesh_overlay_table *table,
                                   const char *pairing_id_hex)
{
    if (!table || !pairing_id_hex || strlen(pairing_id_hex) != 64)
        return "";
    uint8_t raw[32];
    if (!zcl_hex_decode_lower(pairing_id_hex, raw, sizeof(raw)))
        return "";
    for (size_t i = 0; i < table->count; i++) {
        if (memcmp(table->entries[i].pairing_id, raw, sizeof(raw)) == 0)
            return table->entries[i].alias;
    }
    return "";
}

static bool vpn_table_cb_locked(struct mesh_overlay_table *out, void *ctx)
{
    (void)ctx;
    /* Invoked from mesh_socks5_step / mesh_dns_step while vpn_lock() is
     * already held by vpn_supervisor_tick(); read g_vpn_svc->datadir directly
     * without re-entering vpn_lock(). */
    const char *datadir = g_vpn_svc ? g_vpn_svc->datadir : NULL;
    return vpn_load_overlay_table_locked(datadir, out);
}

static void vpn_fill_status_locked(struct mesh_vpn_status *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (g_vpn_svc && g_vpn_svc->msg_processor &&
        g_vpn_svc->msg_processor->net_mgr) {
        out->has_local_ip = mesh_overlay_derive_ip(
            g_vpn_svc->msg_processor->net_mgr->identity_pub, &out->local_ip);
    }
    mesh_socks5_get_stats(g_vpn_socks5, &out->socks5);
    mesh_dns_get_stats(g_vpn_dns, &out->dns);
    out->names_load_ok = g_vpn_names_error[0] == '\0';
    (void)snprintf(out->names_load_error, sizeof(out->names_load_error), "%s",
                   g_vpn_names_error);
    mesh_tun_get_stats(&out->tun);
    mesh_relay_get_stats(&out->relay);
    mesh_distcc_ipc_get_stats(&out->distcc);
    mesh_distcc_worker_get_stats(&out->distcc_worker);
    out->ping_handled = mesh_ping_handled_total();
}

void mesh_vpn_request_tick(void)
{
    supervisor_child_id child = atomic_load(&g_vpn_child);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_request_tick(child);
}

static void vpn_supervisor_tick(struct liveness_contract *contract)
{
    (void)contract;
    vpn_lock();
    if (g_vpn_socks5)
        mesh_socks5_step(g_vpn_socks5);
    if (g_vpn_dns)
        mesh_dns_step(g_vpn_dns);
    vpn_unlock();
    mesh_tun_step();
    mesh_relay_step();
    mesh_tunnel_relay_step();
    supervisor_progress_idle(g_vpn_child);
}

static uint16_t vpn_arg_port(const char *flag)
{
    int64_t raw = GetArgInt(flag, 0);
    if (raw >= 0 && raw <= 65535)
        return (uint16_t)raw;
    LOG_WARN(VPN_TAG, "ignoring out-of-range %s=%lld; using ephemeral 0", flag,
             (long long)raw);
    return 0;
}

static void vpn_autostart_from_args(void)
{
    if (!GetBoolArg("-meshvpn", false))
        return;
    uint16_t port = vpn_arg_port("-meshvpn-port");
    uint16_t dns_port = vpn_arg_port("-meshvpn-dns-port");
    bool want_tun = GetBoolArg("-meshvpn-tun", false);
    const char *ifname = GetArg("-meshvpn-ifname", "");
    struct mesh_vpn_status st;
    if (mesh_vpn_up_ex(port, dns_port, want_tun,
                       (ifname && ifname[0]) ? ifname : NULL, &st)) {
        LOG_INFO(VPN_TAG,
                 "mesh VPN auto-started (-meshvpn=1): socks5=127.0.0.1:%u "
                 "dns=127.0.0.1:%u tun=%s",
                 (unsigned)st.socks5.bound_port, (unsigned)st.dns.bound_port,
                 mesh_tun_mode_string(st.tun.mode));
    } else {
        LOG_WARN(VPN_TAG,
                 "mesh VPN auto-start (-meshvpn=1) failed to bind "
                 "socks5=127.0.0.1:%u dns=127.0.0.1:%u",
                 (unsigned)port, (unsigned)dns_port);
    }
}

void mesh_vpn_wire(struct boot_svc_ctx *svc)
{
    vpn_lock();
    g_vpn_svc = svc;
    mesh_overlay_table_init(&g_vpn_last_names);
    g_vpn_names_error[0] = '\0';
    vpn_unlock();
    mesh_ping_wire(svc);
    mesh_tun_wire(svc);
    mesh_relay_wire(svc);
    liveness_contract_init(&g_vpn_contract, "net.mesh_vpn");
    g_vpn_contract.on_tick = vpn_supervisor_tick;
    supervisor_domains_init();
    g_vpn_child = supervisor_register_in_domain(g_net_sup, &g_vpn_contract);
    if (g_vpn_child == SUPERVISOR_INVALID_ID) {
        LOG_ERROR(VPN_TAG, "mesh VPN supervisor register failed");
        return;
    }
    supervisor_set_period(g_vpn_child, 1);
    g_vpn_contract.period_us = 100000;
    supervisor_request_min_tick_ms(100);
    supervisor_set_deadline(g_vpn_child, 30);
    supervisor_set_progress_exempt(g_vpn_child,
                                   "an operator may never bring mesh VPN up");
    vpn_autostart_from_args();
}

void mesh_vpn_shutdown(void)
{
    supervisor_child_id child = atomic_exchange(&g_vpn_child, SUPERVISOR_INVALID_ID);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_unregister(child);
    mesh_vpn_down(NULL);
    mesh_relay_shutdown();
    mesh_tun_shutdown();
    mesh_ping_shutdown();
    vpn_lock();
    g_vpn_svc = NULL;
    mesh_overlay_table_init(&g_vpn_last_names);
    g_vpn_names_error[0] = '\0';
    vpn_unlock();
}

static bool vpn_local_overlay_ip(struct mesh_overlay_ip *out)
{
    bool ok = false;
    vpn_lock();
    if (g_vpn_svc && g_vpn_svc->msg_processor &&
        g_vpn_svc->msg_processor->net_mgr) {
        ok = mesh_overlay_derive_ip(
            g_vpn_svc->msg_processor->net_mgr->identity_pub, out);
    }
    vpn_unlock();
    return ok;
}

bool mesh_vpn_up_ex(uint16_t socks5_port, uint16_t dns_port, bool want_tun,
                    const char *ifname_opt, struct mesh_vpn_status *out)
{
    struct mesh_socks5_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.listen_port = socks5_port;
    cfg.table_fn = vpn_table_cb_locked;
    struct mesh_socks5_proxy *proxy = mesh_socks5_start(&cfg);
    if (!proxy) {
        vpn_lock();
        vpn_fill_status_locked(out);
        vpn_unlock();
        return false;
    }
    struct mesh_overlay_ip local_ip;
    memset(&local_ip, 0, sizeof(local_ip));
    bool has_local = vpn_local_overlay_ip(&local_ip);
    struct mesh_dns_config dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.listen_port = dns_port;
    dcfg.table_fn = vpn_table_cb_locked;
    dcfg.has_local_ip = has_local;
    dcfg.local_ip = local_ip;
    struct mesh_dns_server *dns = mesh_dns_start(&dcfg);
    if (!dns) {
        mesh_socks5_stop(proxy);
        vpn_lock();
        vpn_fill_status_locked(out);
        vpn_unlock();
        return false;
    }
    vpn_lock();
    struct mesh_socks5_proxy *old_socks5 = g_vpn_socks5;
    struct mesh_dns_server *old_dns = g_vpn_dns;
    g_vpn_socks5 = proxy;
    g_vpn_dns = dns;
    vpn_unlock();
    if (old_socks5)
        mesh_socks5_stop(old_socks5);
    if (old_dns)
        mesh_dns_stop(old_dns);
    if (want_tun) {
        (void)mesh_tun_open_configured(ifname_opt, has_local ? &local_ip : NULL,
                                       NULL, 0, NULL, 0);
    } else {
        mesh_tun_set_socks5_only(
            "socks5_only mode (zero-privilege loopback proxy active)");
    }
    vpn_lock();
    vpn_fill_status_locked(out);
    vpn_unlock();
    return true;
}

bool mesh_vpn_up(uint16_t socks5_port, bool want_tun, const char *ifname_opt,
                 struct mesh_vpn_status *out)
{
    return mesh_vpn_up_ex(socks5_port, 0, want_tun, ifname_opt, out);
}

void mesh_vpn_down(struct mesh_vpn_status *out)
{
    vpn_lock();
    struct mesh_socks5_proxy *old_socks5 = g_vpn_socks5;
    struct mesh_dns_server *old_dns = g_vpn_dns;
    g_vpn_socks5 = NULL;
    g_vpn_dns = NULL;
    vpn_unlock();
    if (old_socks5)
        mesh_socks5_stop(old_socks5);
    if (old_dns)
        mesh_dns_stop(old_dns);
    mesh_tun_close_device();
    vpn_lock();
    vpn_fill_status_locked(out);
    vpn_unlock();
}

void mesh_vpn_status(struct mesh_vpn_status *out)
{
    vpn_lock();
    vpn_fill_status_locked(out);
    vpn_unlock();
}

void mesh_vpn_status_with_table(struct mesh_vpn_status *out,
                                struct mesh_overlay_table *table)
{
    vpn_lock();
    const char *datadir = g_vpn_svc ? g_vpn_svc->datadir : NULL;
    (void)vpn_load_overlay_table_locked(datadir, table);
    vpn_fill_status_locked(out);
    vpn_unlock();
}

static bool vpn_normalize_alias(const char *raw,
                                char out[MESH_OVERLAY_ALIAS_MAX])
{
    out[0] = '\0';
    if (!raw || !raw[0])
        return true;
    char lowered[MESH_OVERLAY_ALIAS_MAX + 6u];
    size_t len = strlen(raw);
    if (len >= sizeof(lowered))
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = raw[i];
        lowered[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
    }
    lowered[len] = '\0';
    if (len > 4u && strcmp(lowered + len - 4u, ".z23") == 0)
        len -= 4u;
    else if (len > 5u && strcmp(lowered + len - 5u, ".mesh") == 0)
        len -= 5u;
    if (len == 0 || len >= MESH_OVERLAY_ALIAS_MAX)
        return false;
    memcpy(out, lowered, len);
    out[len] = '\0';
    return mesh_overlay_alias_valid(out);
}

static bool vpn_write_names_file(const char *datadir, const char *text,
                                 size_t len)
{
    if (!datadir || !datadir[0])
        return false;
    char path[1024], tmp[1088];
    if (snprintf(path, sizeof(path), "%s/%s", datadir, MESH_VPN_NAMES_FILE) >=
            (int)sizeof(path) ||
        snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return false;
    FILE *f = fopen(tmp, "wb");
    if (!f)
        return false;
    bool ok = (len == 0 || fwrite(text, 1, len, f) == len);
    if (fclose(f) != 0)
        ok = false;
    if (!ok || platform_path_replace(tmp, path) != 0) {
        (void)remove(tmp);
        return false;
    }
    return true;
}

static bool vpn_apply_alias_table(struct mesh_overlay_table *table,
                                  const char *peer_query,
                                  const char *norm_alias,
                                  char pairing_id_out[65],
                                  char refusal_out[32])
{
    bool ambiguous = false;
    const struct mesh_overlay_entry *found =
        mesh_overlay_resolve(table, peer_query, &ambiguous);
    if (!found) {
        (void)snprintf(refusal_out, 32, "%s",
                       ambiguous ? "peer_ambiguous" : "peer_not_found");
        return false;
    }
    size_t idx = (size_t)(found - table->entries);
    if (norm_alias[0]) {
        for (size_t i = 0; i < table->count; i++) {
            if (i != idx && strcmp(table->entries[i].alias, norm_alias) == 0) {
                (void)snprintf(refusal_out, 32, "alias_taken");
                return false;
            }
        }
    }
    (void)snprintf(table->entries[idx].alias,
                   sizeof(table->entries[idx].alias), "%s", norm_alias);
    if (pairing_id_out)
        zcl_hex_encode(table->entries[idx].pairing_id, 32, pairing_id_out);
    return true;
}

static bool vpn_save_aliases_locked(const char *datadir,
                                    const struct mesh_overlay_table *table,
                                    char *buf, char refusal[32])
{
    size_t out_len = 0;
    struct zcl_result fmt = mesh_overlay_aliases_format(
        table, buf, MESH_VPN_NAMES_FILE_MAX, &out_len);
    if (!fmt.ok || !vpn_write_names_file(datadir, buf, out_len)) {
        (void)snprintf(refusal, 32, "write_failed");
        return false;
    }
    vpn_accept_names_locked(table);
    return true;
}

bool mesh_vpn_set_alias(const char *peer_query, const char *alias_opt,
                        char pairing_id_out[65],
                        char alias_out[MESH_OVERLAY_ALIAS_MAX],
                        char refusal_out[32])
{
    if (pairing_id_out)
        pairing_id_out[0] = '\0';
    if (alias_out)
        alias_out[0] = '\0';
    char local_refusal[32] = {0};
    char *ref = refusal_out ? refusal_out : local_refusal;
    ref[0] = '\0';
    if (!peer_query || !peer_query[0]) {
        (void)snprintf(ref, 32, "missing_peer");
        return false;
    }
    char norm[MESH_OVERLAY_ALIAS_MAX];
    if (!vpn_normalize_alias(alias_opt, norm)) {
        (void)snprintf(ref, 32, "alias_invalid");
        return false;
    }
    char *buf = zcl_malloc(MESH_VPN_NAMES_FILE_MAX, "mesh_vpn_names");
    if (!buf) {
        (void)snprintf(ref, 32, "alloc_failed");
        return false;
    }
    struct mesh_overlay_table table;
    char pid_hex[65];
    bool written = false;
    vpn_lock();
    const char *datadir = g_vpn_svc ? g_vpn_svc->datadir : NULL;
    if (!vpn_load_overlay_table_locked(datadir, &table)) {
        (void)snprintf(ref, 32, "pairing_list_failed");
    } else if (g_vpn_names_error[0]) {
        (void)snprintf(ref, 32, "names_load_failed");
    } else if (vpn_apply_alias_table(&table, peer_query, norm, pid_hex, ref)) {
        written = vpn_save_aliases_locked(datadir, &table, buf, ref);
    }
    vpn_unlock();
    free(buf);
    if (!written)
        return false;
    if (pairing_id_out)
        memcpy(pairing_id_out, pid_hex, sizeof(pid_hex));
    if (alias_out)
        (void)snprintf(alias_out, MESH_OVERLAY_ALIAS_MAX, "%s", norm);
    return true;
}

const char *mesh_vpn_peer_transport(const uint8_t peer_noise[32],
                                    bool *connected_out)
{
    if (connected_out)
        *connected_out = false;
    if (!peer_noise)
        return "offline";
    vpn_lock();
    struct boot_svc_ctx *svc = g_vpn_svc;
    vpn_unlock();
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return "offline";
    struct net_manager *nm = svc->msg_processor->net_mgr;
    struct noise_transport_snapshot snap;
    struct p2p_node *peer =
        boot_mesh_find_transport_peer(nm, peer_noise, true, &snap);
    if (peer) {
        p2p_node_release(peer);
        if (connected_out)
            *connected_out = true;
        return "direct";
    }
    peer = boot_mesh_find_transport_peer(nm, peer_noise, false, &snap);
    if (peer) {
        p2p_node_release(peer);
        if (connected_out)
            *connected_out = true;
        return "tor";
    }
    return "offline";
}

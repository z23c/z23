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
#include "config/mesh_ping.h"
#include "config/mesh_socks5.h"
#include "config/mesh_tun.h"
#include "config/runtime.h"

#include "base/hex.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/time_compat.h"
#include "supervisors/domains.h"
#include "util/file_io.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VPN_TAG "net.mesh_vpn"
#define MESH_VPN_NAMES_FILE_MAX (size_t)(64u * 1024u)

static zcl_mutex_t g_vpn_lock;
static zcl_once_t g_vpn_once = ZCL_ONCE_INIT;
static struct boot_svc_ctx *g_vpn_svc;
static struct mesh_socks5_proxy *g_vpn_socks5;
static supervisor_child_id g_vpn_child = SUPERVISOR_INVALID_ID;
static struct liveness_contract g_vpn_contract;

static void vpn_lock_init(void) { zcl_mutex_init(&g_vpn_lock); }

static void vpn_lock(void)
{
    (void)zcl_once_call(&g_vpn_once, vpn_lock_init);
    zcl_mutex_lock(&g_vpn_lock);
}

static void vpn_unlock(void) { zcl_mutex_unlock(&g_vpn_lock); }

static void vpn_load_names_file(const char *datadir,
                                struct mesh_overlay_table *table)
{
    if (!datadir || !datadir[0] || !table)
        return;
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/%s", datadir, MESH_VPN_NAMES_FILE) >=
        (int)sizeof(path))
        return;
    FILE *probe = fopen(path, "rb");
    if (!probe)
        return;
    (void)fclose(probe);
    char *text = NULL;
    size_t len = 0;
    if (!zcl_read_whole_file_text(path, MESH_VPN_NAMES_FILE_MAX, &text, &len,
                                  VPN_TAG))
        return;
    struct zcl_result r = mesh_overlay_aliases_parse(text, len, table);
    free(text);
    if (!r.ok)
        LOG_WARN(VPN_TAG, "mesh_names ignored due to parse error: %s",
                 r.message);
}

bool mesh_vpn_load_overlay_table(struct mesh_overlay_table *out)
{
    if (!out)
        return false;
    mesh_overlay_table_init(out);
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return true;
    struct db_mesh_pairing rows[MESH_OVERLAY_TABLE_MAX];
    int count = db_mesh_pairing_list(ndb, rows, MESH_OVERLAY_TABLE_MAX);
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
    vpn_lock();
    const char *datadir = g_vpn_svc ? g_vpn_svc->datadir : NULL;
    vpn_unlock();
    vpn_load_names_file(datadir, out);
    return true;
}

static bool vpn_table_cb(struct mesh_overlay_table *out, void *ctx)
{
    (void)ctx;
    return mesh_vpn_load_overlay_table(out);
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
    mesh_tun_get_stats(&out->tun);
    out->ping_handled = mesh_ping_handled_total();
}

static void vpn_supervisor_tick(struct liveness_contract *contract)
{
    (void)contract;
    vpn_lock();
    if (g_vpn_socks5)
        mesh_socks5_step(g_vpn_socks5);
    vpn_unlock();
    struct mesh_tun_stats ts;
    mesh_tun_get_stats(&ts);
    if (ts.mode == MESH_TUN_MODE_ACTIVE) {
        struct mesh_overlay_table table;
        if (mesh_vpn_load_overlay_table(&table))
            mesh_tun_pump_device(&table);
    }
    supervisor_progress_idle(g_vpn_child);
}

void mesh_vpn_wire(struct boot_svc_ctx *svc)
{
    vpn_lock();
    g_vpn_svc = svc;
    vpn_unlock();
    mesh_ping_wire(svc);
    mesh_tun_wire(svc);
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
}

void mesh_vpn_shutdown(void)
{
    supervisor_child_id child = g_vpn_child;
    g_vpn_child = SUPERVISOR_INVALID_ID;
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_unregister(child);
    mesh_vpn_down(NULL);
    mesh_tun_shutdown();
    mesh_ping_shutdown();
    vpn_lock();
    g_vpn_svc = NULL;
    vpn_unlock();
}

bool mesh_vpn_up(uint16_t socks5_port, bool want_tun, const char *ifname_opt,
                 struct mesh_vpn_status *out)
{
    struct mesh_socks5_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.listen_port = socks5_port;
    cfg.table_fn = vpn_table_cb;
    struct mesh_socks5_proxy *proxy = mesh_socks5_start(&cfg);
    if (!proxy) {
        vpn_lock();
        vpn_fill_status_locked(out);
        vpn_unlock();
        return false;
    }
    vpn_lock();
    struct mesh_socks5_proxy *old = g_vpn_socks5;
    g_vpn_socks5 = proxy;
    vpn_unlock();
    if (old)
        mesh_socks5_stop(old);
    if (want_tun) {
        struct mesh_overlay_ip local_ip;
        bool has_local = false;
        vpn_lock();
        if (g_vpn_svc && g_vpn_svc->msg_processor &&
            g_vpn_svc->msg_processor->net_mgr) {
            has_local = mesh_overlay_derive_ip(
                g_vpn_svc->msg_processor->net_mgr->identity_pub, &local_ip);
        }
        vpn_unlock();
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

void mesh_vpn_down(struct mesh_vpn_status *out)
{
    vpn_lock();
    struct mesh_socks5_proxy *old = g_vpn_socks5;
    g_vpn_socks5 = NULL;
    vpn_unlock();
    if (old)
        mesh_socks5_stop(old);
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

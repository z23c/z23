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
#include "config/boot_mesh_route.h"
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
#include "net/netbase.h"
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
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VPN_TAG "net.mesh_vpn"
#define MESH_VPN_NAMES_FILE_MAX (size_t)(64u * 1024u)
#define MESH_VPN_RTT_FRESH_MS UINT64_C(15000)

/* Lifecycle callers may take g_vpn_lock, then drop it before any TUN
 * operation that can join the reader. The reader only takes g_vpn_lock. */
static zcl_mutex_t g_vpn_lifecycle_lock;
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
static struct {
    bool desired_up;
    bool listeners_ready;
    bool want_tun;
    uint16_t socks5_port;
    uint16_t dns_port;
    char ifname[MESH_TUN_IFNAME_MAX];
    enum mesh_vpn_startup_component failed_component;
    char error[MESH_TUN_REASON_MAX];
    unsigned attempts;
    uint64_t deadline_ms;
} g_vpn_startup;

#ifdef ZCL_TESTING
static _Thread_local uint64_t g_vpn_test_now;
static _Thread_local mesh_vpn_test_tun_start_fn g_vpn_test_tun_start;

void mesh_vpn_test_time_ms(uint64_t now) { g_vpn_test_now = now; }

void mesh_vpn_test_tun_start(mesh_vpn_test_tun_start_fn start)
{
    g_vpn_test_tun_start = start;
}

#ifdef __linux__
static void (*g_vpn_test_before_tun_table_load)(void);
static void (*g_vpn_test_before_tun_close)(void);

void mesh_vpn_test_tun_shutdown_hooks(void (*before_table_load)(void),
                                      void (*before_close)(void))
{
    g_vpn_test_before_tun_table_load = before_table_load;
    g_vpn_test_before_tun_close = before_close;
}
#endif
#endif

static uint64_t vpn_now_ms(void)
{
#ifdef ZCL_TESTING
    if (g_vpn_test_now)
        return g_vpn_test_now;
#endif
    int64_t now = platform_time_monotonic_ms();
    return now > 0 ? (uint64_t)now : 0;
}

static void vpn_lock_init(void)
{
    zcl_mutex_init(&g_vpn_lifecycle_lock);
    zcl_mutex_init(&g_vpn_lock);
}

static void vpn_lifecycle_lock(void)
{
    (void)zcl_once_call(&g_vpn_once, vpn_lock_init);
    zcl_mutex_lock(&g_vpn_lifecycle_lock);
}

static void vpn_lifecycle_unlock(void)
{
    zcl_mutex_unlock(&g_vpn_lifecycle_lock);
}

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

/* The TUN reader routes by address only. Reuse the derived addresses for
 * the same wall second (pairing expiry has second resolution) and only
 * while both the local and committed database views are unchanged. */
struct vpn_tun_revision {
    sqlite3 *db;
    sqlite3 *reader;
    uint64_t epoch;
    int64_t changes;
    int64_t version;
};

static struct {
    struct vpn_tun_revision revision;
    int64_t checked_at;
    struct mesh_overlay_table table;
} g_tun_routes; /* protected by g_vpn_lock */

static bool vpn_tun_revision_read(struct node_db *ndb, struct vpn_tun_revision *out)
{
    if (!ndb || !ndb->open || !ndb->db)
        return false;
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    out->db = ndb->db;
    out->reader = ndb->pairing_ro_db;
    out->epoch = mesh_pairing_mutation_epoch();
    out->changes = sqlite3_total_changes64(ndb->db);
    bool ok = out->epoch && node_db_read_data_version(ndb, &out->version) &&
              out->epoch == mesh_pairing_mutation_epoch();
    sqlite3_mutex_leave(lock);
    return ok;
}

static bool vpn_tun_revision_equal(const struct vpn_tun_revision *a,
                                   const struct vpn_tun_revision *b)
{
    return a->epoch == b->epoch && a->db == b->db && a->reader == b->reader &&
           a->changes == b->changes && a->version == b->version;
}

static bool vpn_load_routes(struct node_db *ndb, struct mesh_overlay_table *out,
                            int64_t *checked_at)
{
    if (!out)
        return false;
    mesh_overlay_table_init(out);
    if (!ndb || !ndb->open)
        return true;
    struct db_mesh_pairing rows[MESH_OVERLAY_TABLE_MAX];
    int64_t cutoff = (int64_t)platform_time_wall_time_t();
    int count = db_mesh_pairing_list_live_checked(
        ndb, rows, MESH_OVERLAY_TABLE_MAX, MESH_PAIRING_CAP_STATUS_READ, cutoff);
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
    /* A query crossing a clock boundary can omit newly eligible rows. */
    if (checked_at && cutoff == now)
        *checked_at = now;
    return true;
}

static bool vpn_load_tun_routes_locked(struct mesh_overlay_table *out)
{
    if (!out)
        return false;
    struct node_db *ndb = app_runtime_node_db();
    struct vpn_tun_revision before, after;
    bool stable = vpn_tun_revision_read(ndb, &before);
    if (stable && vpn_tun_revision_equal(&before, &g_tun_routes.revision) &&
        g_tun_routes.checked_at == (int64_t)platform_time_wall_time_t()) {
        *out = g_tun_routes.table;
        return true;
    }

    /* Never publish a pinned transaction, a failed read or a table built
     * across a revision change. Keep the original per-batch read on a miss. */
    g_tun_routes.revision.epoch = 0;
    int64_t now = 0;
    if (!vpn_load_routes(ndb, out, &now))
        return false;
    if (stable && now > 0 && vpn_tun_revision_read(ndb, &after) &&
        vpn_tun_revision_equal(&before, &after)) {
        g_tun_routes.revision = after;
        g_tun_routes.checked_at = now;
        g_tun_routes.table = *out;
    }
    return true;
}

static bool vpn_load_overlay_table_locked(const char *datadir,
                                          struct mesh_overlay_table *out)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!vpn_load_routes(ndb, out, NULL))
        return false;
    if (!ndb || !ndb->open)
        return true;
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
#if defined(ZCL_TESTING) && defined(__linux__)
    if (g_vpn_test_before_tun_table_load)
        g_vpn_test_before_tun_table_load();
#endif
    /* TUN routes by address and has no need to load the peer aliases. */
    vpn_lock();
    bool ok = vpn_load_tun_routes_locked(out);
    vpn_unlock();
    return ok;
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

static bool vpn_local_overlay_ip_locked(struct mesh_overlay_ip *out)
{
    return g_vpn_svc && g_vpn_svc->msg_processor &&
           g_vpn_svc->msg_processor->net_mgr &&
           mesh_overlay_derive_ip(
               g_vpn_svc->msg_processor->net_mgr->identity_pub, out);
}

static bool vpn_retry_pending_locked(void)
{
    return g_vpn_startup.desired_up && g_vpn_startup.deadline_ms != 0;
}

static void vpn_clear_startup_error_locked(void)
{
    g_vpn_startup.failed_component = MESH_VPN_STARTUP_NONE;
    g_vpn_startup.error[0] = '\0';
    g_vpn_startup.attempts = 0;
    g_vpn_startup.deadline_ms = 0;
}

static bool vpn_schedule_retry_locked(enum mesh_vpn_startup_component component,
                                      const char *reason)
{
    static const uint32_t delays_ms[] = {1000, 2000, 4000, 8000, 15000, 30000};
    size_t index = g_vpn_startup.attempts;
    if (index >= sizeof(delays_ms) / sizeof(delays_ms[0]))
        index = sizeof(delays_ms) / sizeof(delays_ms[0]) - 1;
    g_vpn_startup.failed_component = component;
    (void)snprintf(g_vpn_startup.error, sizeof(g_vpn_startup.error), "%s", reason);
    g_vpn_startup.deadline_ms = vpn_now_ms() + delays_ms[index];
    return false;
}

static bool vpn_listener_retry_locked(enum mesh_vpn_startup_component component,
                                      const char *listener, uint16_t port)
{
    char reason[MESH_TUN_REASON_MAX];
    (void)snprintf(reason, sizeof(reason), "could not start %s on 127.0.0.1:%u",
                   listener, (unsigned)port);
    return vpn_schedule_retry_locked(component, reason);
}

static bool vpn_start_listeners_locked(bool has_local,
                                        const struct mesh_overlay_ip *ip)
{
    const struct mesh_socks5_config socks5_cfg = {
        .listen_port = g_vpn_startup.socks5_port,
        .table_fn = vpn_table_cb_locked,
    };
    const struct mesh_dns_config dns_cfg = {
        .listen_port = g_vpn_startup.dns_port,
        .table_fn = vpn_table_cb_locked,
        .has_local_ip = has_local,
        .local_ip = *ip,
    };
    struct mesh_socks5_proxy *proxy = g_vpn_socks5;
    struct mesh_dns_server *dns = g_vpn_dns;
    if (!proxy || mesh_socks5_bound_port(proxy) != socks5_cfg.listen_port)
        proxy = mesh_socks5_start(&socks5_cfg);
    if (!proxy)
        return vpn_listener_retry_locked(MESH_VPN_STARTUP_SOCKS5, "SOCKS5/TCP",
                                         socks5_cfg.listen_port);
    if (!dns || mesh_dns_bound_port(dns) != dns_cfg.listen_port)
        dns = mesh_dns_start(&dns_cfg);
    if (!dns) {
        if (proxy != g_vpn_socks5)
            mesh_socks5_stop(proxy);
        return vpn_listener_retry_locked(MESH_VPN_STARTUP_DNS, "DNS/UDP",
                                         dns_cfg.listen_port);
    }
    if (proxy != g_vpn_socks5)
        mesh_socks5_stop(g_vpn_socks5);
    if (dns != g_vpn_dns)
        mesh_dns_stop(g_vpn_dns);
    g_vpn_socks5 = proxy;
    g_vpn_dns = dns;
    g_vpn_startup.listeners_ready = true;
    return true;
}

/* The lifecycle lock keeps the requested configuration stable across open. */
static enum mesh_tun_mode vpn_start_tun(const struct mesh_overlay_ip *ip,
                                       char *reason, size_t reason_cap)
{
#ifdef ZCL_TESTING
    if (g_vpn_test_tun_start)
        return g_vpn_test_tun_start(g_vpn_startup.ifname, ip, reason, reason_cap);
#endif
    return mesh_tun_open_configured(g_vpn_startup.ifname, ip, NULL, 0,
                                    reason, reason_cap);
}

/* Enter and return with both VPN locks held. */
static bool vpn_start_locked(void)
{
    struct mesh_overlay_ip local_ip = {0};
    bool has_local = vpn_local_overlay_ip_locked(&local_ip);
    if (!g_vpn_startup.listeners_ready &&
        !vpn_start_listeners_locked(has_local, &local_ip))
        return false;
    char reason[MESH_TUN_REASON_MAX] = "";
    enum mesh_tun_mode mode = MESH_TUN_MODE_SOCKS5_ONLY;
    const bool want_tun = g_vpn_startup.want_tun;
    vpn_unlock();
    if (want_tun) {
        mode = vpn_start_tun(has_local ? &local_ip : NULL, reason, sizeof(reason));
    } else {
        mesh_tun_set_socks5_only(
            "socks5_only mode (zero-privilege loopback proxy active)");
    }
    vpn_lock();
    if (want_tun && mode != MESH_TUN_MODE_ACTIVE)
        return vpn_schedule_retry_locked(MESH_VPN_STARTUP_TUN,
                                         reason[0] ? reason : "could not start TUN");
    vpn_clear_startup_error_locked();
    return true;
}

static void vpn_fill_status_locked(struct mesh_vpn_status *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->has_local_ip = vpn_local_overlay_ip_locked(&out->local_ip);
    out->startup_failed_component = g_vpn_startup.failed_component;
    memcpy(out->startup_error, g_vpn_startup.error, sizeof(out->startup_error));
    out->retry_pending = vpn_retry_pending_locked();
    out->retry_attempts = g_vpn_startup.attempts;
    uint64_t now = vpn_now_ms();
    if (out->retry_pending && g_vpn_startup.deadline_ms > now)
        out->next_retry_ms = g_vpn_startup.deadline_ms - now;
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
    vpn_lifecycle_lock();
    vpn_lock();
    if (vpn_retry_pending_locked() && vpn_now_ms() >= g_vpn_startup.deadline_ms) {
        if (g_vpn_startup.attempts < UINT_MAX)
            g_vpn_startup.attempts++;
        (void)vpn_start_locked();
    }
    if (g_vpn_socks5)
        mesh_socks5_step(g_vpn_socks5);
    if (g_vpn_dns)
        mesh_dns_step(g_vpn_dns);
    vpn_unlock();
    mesh_tun_step();
    vpn_lifecycle_unlock();
    mesh_relay_step();
    mesh_tunnel_relay_step();
    supervisor_progress_idle(g_vpn_child);
}

#ifdef ZCL_TESTING
void mesh_vpn_test_tick(void) { vpn_supervisor_tick(NULL); }
#endif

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
                 "mesh VPN auto-start (-meshvpn=1) %s: %s",
                 st.retry_pending ? "will retry" : "rejected",
                 st.startup_error);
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

static void vpn_stop_listeners_locked(void)
{
    g_vpn_startup.desired_up = false;
    g_vpn_startup.listeners_ready = false;
    vpn_clear_startup_error_locked();
    mesh_socks5_stop(g_vpn_socks5);
    mesh_dns_stop(g_vpn_dns);
    g_vpn_socks5 = NULL;
    g_vpn_dns = NULL;
}

void mesh_vpn_shutdown(void)
{
    vpn_lifecycle_lock();
    supervisor_child_id child = atomic_exchange(&g_vpn_child, SUPERVISOR_INVALID_ID);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_unregister(child);
    vpn_lock();
    vpn_stop_listeners_locked();
    vpn_unlock();
    mesh_tun_shutdown();
    mesh_relay_shutdown();
    mesh_ping_shutdown();
    vpn_lock();
    g_vpn_svc = NULL;
    memset(&g_tun_routes, 0, sizeof(g_tun_routes));
    mesh_overlay_table_init(&g_vpn_last_names);
    g_vpn_names_error[0] = '\0';
    vpn_unlock();
    vpn_lifecycle_unlock();
}

static bool vpn_reject_ifname(struct mesh_vpn_status *out)
{
    if (out) {
        mesh_vpn_status(out);
        out->startup_failed_component = MESH_VPN_STARTUP_TUN;
        (void)snprintf(out->startup_error, sizeof(out->startup_error),
                       "TUN interface name is too long (maximum %u bytes)",
                       MESH_TUN_IFNAME_MAX - 1u);
    }
    return false;
}

bool mesh_vpn_up_ex(uint16_t socks5_port, uint16_t dns_port, bool want_tun,
                    const char *ifname_opt, struct mesh_vpn_status *out)
{
    const char *ifname = ifname_opt ? ifname_opt : "";
    const size_t ifname_len = strlen(ifname);
    if (ifname_len >= sizeof(g_vpn_startup.ifname))
        return vpn_reject_ifname(out);

    vpn_lifecycle_lock();
    vpn_lock();
    vpn_clear_startup_error_locked();
    g_vpn_startup.desired_up = true;
    g_vpn_startup.listeners_ready = false;
    g_vpn_startup.socks5_port = socks5_port;
    g_vpn_startup.dns_port = dns_port;
    g_vpn_startup.want_tun = want_tun;
    memcpy(g_vpn_startup.ifname, ifname, ifname_len + 1u);
    bool ok = vpn_start_locked();
    vpn_fill_status_locked(out);
    vpn_unlock();
    vpn_lifecycle_unlock();
    return ok;
}

bool mesh_vpn_up(uint16_t socks5_port, bool want_tun, const char *ifname_opt,
                 struct mesh_vpn_status *out)
{
    return mesh_vpn_up_ex(socks5_port, 0, want_tun, ifname_opt, out);
}

void mesh_vpn_down(struct mesh_vpn_status *out)
{
    vpn_lifecycle_lock();
    vpn_lock();
    vpn_stop_listeners_locked();
    vpn_unlock();
#if defined(ZCL_TESTING) && defined(__linux__)
    if (g_vpn_test_before_tun_close)
        g_vpn_test_before_tun_close();
#endif
    mesh_tun_close_device();
    vpn_lock();
    vpn_fill_status_locked(out);
    vpn_unlock();
    vpn_lifecycle_unlock();
}

void mesh_vpn_status(struct mesh_vpn_status *out)
{
    vpn_lock();
    vpn_fill_status_locked(out);
    vpn_unlock();
}

bool mesh_vpn_status_with_table(struct mesh_vpn_status *out,
                                struct mesh_overlay_table *table)
{
    vpn_lock();
    const char *datadir = g_vpn_svc ? g_vpn_svc->datadir : NULL;
    bool loaded = vpn_load_overlay_table_locked(datadir, table);
    vpn_fill_status_locked(out);
    vpn_unlock();
    return loaded;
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

static bool vpn_observe_peer_rtt(const uint8_t peer_noise[32],
                                  enum mesh_ping_transport transport,
                                  const struct noise_transport_snapshot *session,
                                  uint64_t now, struct mesh_vpn_peer_status *out)
{
    struct mesh_ping_observation observation;
    if (!mesh_ping_last_observation(peer_noise, transport, now, &observation))
        return false;
    if (session && (observation.connection_serial != session->connection_serial ||
                    observation.connection_generation != session->connection_generation))
        return false;
    bool fresh = now - observation.observed_mono_ms <= MESH_VPN_RTT_FRESH_MS;
    out->rtt_us = observation.rtt_us;
    out->rtt_state = fresh ? "fresh" : "stale";
    return fresh;
}

void mesh_vpn_get_peer_status(const uint8_t peer_noise[32],
                              struct mesh_vpn_peer_status *out)
{
    *out = (struct mesh_vpn_peer_status){
        .transport = "offline", .route_reason = "no_session", .rtt_state = "unknown",
    };
    if (!peer_noise)
        return;
    vpn_lock();
    struct net_manager *nm = g_vpn_svc && g_vpn_svc->msg_processor
        ? g_vpn_svc->msg_processor->net_mgr : NULL;
    vpn_unlock();
    if (!nm)
        return;

    uint64_t now = vpn_now_ms();
    struct noise_transport_snapshot session;
    bool direct;
    if (boot_mesh_route_status(nm, peer_noise, now, &session, &direct,
                               &out->route_reason)) {
        out->connected = true;
        out->transport = direct ? "direct" : "tor";
        enum mesh_ping_transport path = direct ? MESH_PING_TRANSPORT_DIRECT_TCP
                                               : MESH_PING_TRANSPORT_ONION;
        (void)vpn_observe_peer_rtt(peer_noise, path, &session, now, out);
        return;
    }
    if (netbase_onlynet_onion() ||
        !boot_mesh_new_session_admitted(peer_noise, MESH_PAIRING_CAP_STATUS_READ))
        return;
    out->relay_candidate = boot_mesh_relay_candidate_status(peer_noise);
    if (vpn_observe_peer_rtt(peer_noise, MESH_PING_TRANSPORT_RELAY, NULL, now, out)) {
        out->transport = "relayed";
        out->route_reason = "recent_relay_ping";
    } else if (out->relay_candidate) {
        out->route_reason = "relay_candidate_available";
    }
}

const char *mesh_vpn_peer_transport(const uint8_t peer_noise[32],
                                    bool *connected_out)
{
    struct mesh_vpn_peer_status status;
    mesh_vpn_get_peer_status(peer_noise, &status);
    if (connected_out)
        *connected_out = status.connected;
    return status.transport;
}

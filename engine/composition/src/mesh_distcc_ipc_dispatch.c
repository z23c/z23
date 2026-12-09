/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: live daemon AF_UNIX distcc.sock startup and bounded-deadline
 * peer-selecting IPC dispatcher across connected paired Noise peers. */

#include "mesh_distcc_internal.h"
#include "boot_mesh_status_internal.h"

#include "base/safe_alloc.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/un.h>
#endif

#define DISTCC_IPC_TAG "mesh.distcc"
#define DISTCC_IPC_MAX_PEERS 64u
#define DISTCC_IPC_DEFAULT_TOTAL_MS 12000u
#define DISTCC_IPC_DEFAULT_PEER_MS 4000u
#define DISTCC_IPC_COOLDOWN_CAP 32u
#define DISTCC_IPC_COOLDOWN_MIN_MS 1000
#define DISTCC_IPC_COOLDOWN_MAX_MS 30000
#define DISTCC_IPC_SUN_PATH_LIMIT 104u

struct distcc_ipc_cooldown_slot {
    bool used;
    uint8_t peer_pk[32];
    int64_t until_ms;
};

static _Atomic uint32_t g_ipc_rr_cursor = 0;
static _Atomic uint32_t g_ipc_total_ms = DISTCC_IPC_DEFAULT_TOTAL_MS;
static _Atomic uint32_t g_ipc_peer_ms = DISTCC_IPC_DEFAULT_PEER_MS;
static zcl_once_t g_cd_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_cd_mu;
static struct distcc_ipc_cooldown_slot g_cd_slots[DISTCC_IPC_COOLDOWN_CAP];

static void distcc_ipc_cd_init_once(void)
{
    zcl_mutex_init(&g_cd_mu);
    memset(g_cd_slots, 0, sizeof(g_cd_slots));
}

static void distcc_ipc_cd_init(void)
{
    (void)zcl_once_call(&g_cd_once, distcc_ipc_cd_init_once);
}

void mesh_distcc_ipc_cooldown_reset(void)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    memset(g_cd_slots, 0, sizeof(g_cd_slots));
    zcl_mutex_unlock(&g_cd_mu);
}

uint32_t mesh_distcc_ipc_total_budget_ms(void)
{
    uint32_t v = atomic_load_explicit(&g_ipc_total_ms, memory_order_relaxed);
    return v ? v : DISTCC_IPC_DEFAULT_TOTAL_MS;
}

uint32_t mesh_distcc_ipc_peer_timeout_ms(void)
{
    uint32_t v = atomic_load_explicit(&g_ipc_peer_ms, memory_order_relaxed);
    return v ? v : DISTCC_IPC_DEFAULT_PEER_MS;
}

#ifdef ZCL_TESTING
void mesh_distcc_test_set_ipc_timeouts(uint32_t total_ms, uint32_t peer_ms)
{
    atomic_store_explicit(
        &g_ipc_total_ms,
        total_ms ? total_ms : DISTCC_IPC_DEFAULT_TOTAL_MS,
        memory_order_relaxed);
    atomic_store_explicit(
        &g_ipc_peer_ms,
        peer_ms ? peer_ms : DISTCC_IPC_DEFAULT_PEER_MS,
        memory_order_relaxed);
}
#endif

static bool distcc_ipc_peer_cooling_down(const uint8_t pk[32], int64_t now_ms)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    bool hot = false;
    for (size_t i = 0; i < DISTCC_IPC_COOLDOWN_CAP; i++) {
        if (!g_cd_slots[i].used)
            continue;
        if (g_cd_slots[i].until_ms <= now_ms) {
            g_cd_slots[i].used = false;
            continue;
        }
        if (memcmp(g_cd_slots[i].peer_pk, pk, 32) == 0)
            hot = true;
    }
    zcl_mutex_unlock(&g_cd_mu);
    return hot;
}

static void distcc_ipc_peer_record_cooldown(const uint8_t pk[32])
{
    int64_t now_ms = platform_time_monotonic_ms();
    int64_t dur_ms = (int64_t)mesh_distcc_ipc_peer_timeout_ms() * 4;
    if (dur_ms < DISTCC_IPC_COOLDOWN_MIN_MS)
        dur_ms = DISTCC_IPC_COOLDOWN_MIN_MS;
    if (dur_ms > DISTCC_IPC_COOLDOWN_MAX_MS)
        dur_ms = DISTCC_IPC_COOLDOWN_MAX_MS;
    int64_t until_ms = now_ms + dur_ms;

    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    size_t target = 0;
    bool found = false;
    for (size_t i = 0; i < DISTCC_IPC_COOLDOWN_CAP; i++) {
        if (g_cd_slots[i].used &&
            memcmp(g_cd_slots[i].peer_pk, pk, 32) == 0) {
            target = i;
            found = true;
            break;
        }
        if (!found && (!g_cd_slots[i].used ||
                       g_cd_slots[i].until_ms <= now_ms)) {
            target = i;
            found = true;
        }
    }
    g_cd_slots[target].used = true;
    memcpy(g_cd_slots[target].peer_pk, pk, 32);
    g_cd_slots[target].until_ms = until_ms;
    zcl_mutex_unlock(&g_cd_mu);
}

static bool distcc_ipc_svc_ready(const struct boot_svc_ctx *svc)
{
    return svc && svc->msg_processor && svc->msg_processor->net_mgr &&
           svc->msg_processor->net_mgr->noise_enabled;
}

static bool distcc_ipc_fp_is_zero(const uint8_t fp[32])
{
    for (size_t i = 0; i < 32; i++) {
        if (fp[i] != 0)
            return false;
    }
    return true;
}

static bool distcc_ipc_has_peer(const uint8_t peers[][32], size_t count,
                                const uint8_t pk[32])
{
    for (size_t i = 0; i < count; i++) {
        if (memcmp(peers[i], pk, 32) == 0)
            return true;
    }
    return false;
}

static struct node_db *distcc_ipc_node_db(struct boot_svc_ctx *svc)
{
    struct node_db *ndb = svc ? boot_node_db(svc) : NULL;
    if (!ndb)
        ndb = app_runtime_node_db();
    return (ndb && ndb->open) ? ndb : NULL;
}

/* Any active, non-expired paired peer with a live Noise session may be tried
 * outbound; the remote server authoritatively enforces MESH_PAIRING_CAP_COMPILE
 * on "c23cc" OPEN. This supports asymmetric joins where the worker invited the
 * client with --allow=compile while the client only holds STATUS_READ locally. */
static bool distcc_ipc_peer_eligible(struct net_manager *nm,
                                     const struct db_mesh_pairing *row,
                                     int64_t now_unix, int64_t now_mono_ms,
                                     const uint8_t toolchain_fp[32],
                                     const uint8_t seen[][32], size_t seen_n)
{
    const uint8_t *pk = row->peer_noise_pubkey;
    if (!mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now_unix))
        return false;
    if (distcc_ipc_has_peer(seen, seen_n, pk))
        return false;
    if (mesh_distcc_peer_is_quarantined(pk, toolchain_fp))
        return false;
    if (distcc_ipc_peer_cooling_down(pk, now_mono_ms))
        return false;
    return boot_mesh_observe_session_peer(nm, pk) == BOOT_MESH_SESSION_LIVE;
}

static size_t distcc_ipc_collect_peers(struct boot_svc_ctx *svc,
                                       const uint8_t toolchain_fp[32],
                                       uint8_t out_peers[][32], size_t cap)
{
    struct node_db *ndb = distcc_ipc_node_db(svc);
    int64_t now_unix = (int64_t)platform_time_wall_time_t();
    int64_t now_mono_ms = platform_time_monotonic_ms();
    if (!ndb || !distcc_ipc_svc_ready(svc) || now_unix <= 0 || cap == 0)
        return 0;

    struct db_mesh_pairing *rows =
        zcl_calloc(DISTCC_IPC_MAX_PEERS, sizeof(*rows), "distcc_ipc_pairings");
    if (!rows)
        return 0;

    struct net_manager *nm = svc->msg_processor->net_mgr;
    int count = db_mesh_pairing_list(ndb, rows, DISTCC_IPC_MAX_PEERS);
    size_t found = 0;
    for (int i = 0; i < count && found < cap; i++) {
        if (!distcc_ipc_peer_eligible(nm, &rows[i], now_unix, now_mono_ms,
                                      toolchain_fp, out_peers, found))
            continue;
        memcpy(out_peers[found], rows[i].peer_noise_pubkey, 32);
        found++;
    }
    free(rows);
    return found;
}

static bool distcc_ipc_encode_ok(const struct mesh_distcc_remote_result *res,
                                 uint8_t **wire_out, size_t *wire_len_out)
{
    if (!res || !wire_out || !wire_len_out ||
        res->status != VCS_DIST_STATUS_OK || res->exit_code != 0 ||
        res->obj_len == 0)
        return false;

    struct vcs_dist_wire_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.version = VCS_DIST_WIRE_VERSION;
    resp.status = (uint32_t)res->status;
    resp.exit_code = res->exit_code;
    resp.elapsed_ms = res->elapsed_ms;
    resp.confinement_mask = res->confinement_mask;
    resp.obj_len = (uint32_t)res->obj_len;
    resp.stderr_len = (uint32_t)res->stderr_len;
    memcpy(resp.object_sha3, res->object_sha3, 32);
    memcpy(resp.stderr_sha3, res->stderr_sha3, 32);
    resp.obj_bytes = res->obj_bytes;
    resp.stderr_bytes = res->stderr_len ? res->stderr_bytes : NULL;

    size_t need = vcs_dist_wire_resp_encoded_size(resp.obj_len,
                                                  resp.stderr_len);
    uint8_t *buf = need ? zcl_malloc(need, "mesh_distcc_ipc_resp") : NULL;
    size_t encoded = 0;
    if (!buf || !vcs_dist_wire_resp_encode(&resp, buf, need, &encoded)) {
        free(buf);
        return false;
    }
    *wire_out = buf;
    *wire_len_out = encoded;
    return true;
}

static bool distcc_ipc_error_needs_cooldown(const char *err)
{
    return strcmp(err, "distcc_timeout") == 0 ||
           strcmp(err, "peer_unpaired") == 0 ||
           strcmp(err, "unknown_service") == 0;
}

static bool distcc_ipc_try_peer(const uint8_t peer_pk[32],
                                const struct vcs_dist_wire_req *req,
                                uint32_t attempt_timeout_ms,
                                uint8_t **resp_wire_out,
                                size_t *resp_wire_len_out)
{
    if (mesh_distcc_peer_is_quarantined(peer_pk, req->toolchain_fp))
        return false;
    struct mesh_distcc_remote_result res;
    bool ok = mesh_distcc_compile_remote(peer_pk, req, attempt_timeout_ms,
                                         &res);
    bool done = false;
    if (ok && res.status == VCS_DIST_STATUS_OK && res.exit_code == 0 &&
        res.obj_len > 0) {
        done = distcc_ipc_encode_ok(&res, resp_wire_out, resp_wire_len_out);
    } else if (res.status == VCS_DIST_STATUS_TOOLCHAIN_MISMATCH) {
        mesh_distcc_record_quarantine(peer_pk, req->toolchain_fp);
    } else if (!mesh_distcc_ipc_is_stopping() &&
               distcc_ipc_error_needs_cooldown(res.error)) {
        distcc_ipc_peer_record_cooldown(peer_pk);
    }
    mesh_distcc_remote_result_free(&res);
    return done;
}

static uint32_t distcc_ipc_attempt_budget_ms(int64_t deadline_ms,
                                             uint32_t peer_cap)
{
    int64_t rem = deadline_ms - platform_time_monotonic_ms();
    if (rem <= 0)
        return 0;
    return (rem < (int64_t)peer_cap) ? (uint32_t)rem : peer_cap;
}

static bool distcc_ipc_dispatch_valid(const struct vcs_dist_wire_req *req,
                                      uint8_t **resp_wire_out,
                                      size_t *resp_wire_len_out,
                                      const struct boot_svc_ctx *svc)
{
    return req && resp_wire_out && resp_wire_len_out &&
           !mesh_distcc_ipc_is_stopping() && distcc_ipc_svc_ready(svc) &&
           !distcc_ipc_fp_is_zero(req->toolchain_fp);
}

bool mesh_distcc_daemon_ipc_dispatch_until(
    const struct vcs_dist_wire_req *req,
    int64_t deadline_ms,
    uint8_t **resp_wire_out,
    size_t *resp_wire_len_out,
    void *ctx)
{
    struct boot_svc_ctx *svc =
        ctx ? (struct boot_svc_ctx *)ctx : mesh_distcc_service_ctx();
    if (!distcc_ipc_dispatch_valid(req, resp_wire_out, resp_wire_len_out, svc))
        return false;

    uint8_t peers[DISTCC_IPC_MAX_PEERS][32];
    size_t count = distcc_ipc_collect_peers(svc, req->toolchain_fp,
                                            peers, DISTCC_IPC_MAX_PEERS);
    if (count == 0)
        return false;

    uint32_t peer_cap = mesh_distcc_ipc_peer_timeout_ms();
    if (count == 1u && peer_cap <= (UINT32_MAX / 2u))
        peer_cap *= 2u;

    uint32_t ticket = atomic_fetch_add(&g_ipc_rr_cursor, 1u);
    size_t start = (size_t)(ticket % (uint32_t)count);
    for (size_t step = 0; step < count; step++) {
        if (mesh_distcc_ipc_is_stopping())
            return false;
        uint32_t attempt_ms =
            distcc_ipc_attempt_budget_ms(deadline_ms, peer_cap);
        if (attempt_ms == 0)
            return false;
        if (distcc_ipc_try_peer(peers[(start + step) % count], req,
                                attempt_ms, resp_wire_out, resp_wire_len_out))
            return true;
    }
    return false;
}

bool mesh_distcc_daemon_ipc_handler(const struct vcs_dist_wire_req *req,
                                    uint8_t **resp_wire_out,
                                    size_t *resp_wire_len_out,
                                    void *ctx)
{
    int64_t deadline_ms = platform_time_monotonic_ms() +
                          (int64_t)mesh_distcc_ipc_total_budget_ms();
    return mesh_distcc_daemon_ipc_dispatch_until(
        req, deadline_ms, resp_wire_out, resp_wire_len_out, ctx);
}

#if !defined(_WIN32)
static const char *distcc_ipc_datadir(const struct boot_svc_ctx *svc)
{
    if (svc->datadir && svc->datadir[0])
        return svc->datadir;
    if (svc->app_ctx && svc->app_ctx->datadir && svc->app_ctx->datadir[0])
        return svc->app_ctx->datadir;
    return NULL;
}
#endif

void mesh_distcc_ipc_daemon_start(struct boot_svc_ctx *svc)
{
#if defined(_WIN32)
    (void)svc;
#else
    if (!distcc_ipc_svc_ready(svc))
        return;
    const char *datadir = distcc_ipc_datadir(svc);
    if (!datadir)
        return;

    struct sockaddr_un probe;
    size_t limit = sizeof(probe.sun_path);
    if (limit > DISTCC_IPC_SUN_PATH_LIMIT)
        limit = DISTCC_IPC_SUN_PATH_LIMIT;
    char sock_path[DISTCC_IPC_SUN_PATH_LIMIT];
    int n = snprintf(sock_path, limit, "%s/distcc.sock", datadir);
    if (n <= 0 || (size_t)n >= limit) {
        LOG_WARN(DISTCC_IPC_TAG,
                 "skipping distcc IPC socket: path under %s exceeds %zu-byte sun_path limit",
                 datadir, limit - 1u);
        return;
    }
    if (!mesh_distcc_ipc_start(sock_path, NULL, svc)) {
        LOG_WARN(DISTCC_IPC_TAG,
                 "distcc IPC bridge failed to start on %s; remote compile offload disabled",
                 sock_path);
        return;
    }
    LOG_INFO(DISTCC_IPC_TAG, "distcc IPC bridge listening on %s", sock_path);
#endif
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: live daemon AF_UNIX distcc.sock startup and bounded-deadline
 * peer-selecting IPC dispatcher across connected paired Noise peers. */

#include "mesh_distcc_internal.h"
#include "boot_mesh_status_internal.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "config/boot_internal.h"
#include "config/mesh_relay.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"
#include "vcs/dist_compile.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <poll.h>
#include <sys/un.h>
#endif

#define DISTCC_IPC_TAG "mesh.distcc"
#define DISTCC_IPC_MAX_PEERS 64u
#define DISTCC_IPC_DEFAULT_TOTAL_MS 12000u
#define DISTCC_IPC_DEFAULT_PEER_MS 4000u
#define DISTCC_IPC_PERF_CAP 32u
#define DISTCC_IPC_COOLDOWN_MIN_MS 1000
#define DISTCC_IPC_COOLDOWN_MAX_MS 30000
#define DISTCC_IPC_BUSY_INITIAL_MS 500u
#define DISTCC_IPC_BUSY_MAX_MS 4000u
#define DISTCC_IPC_CACHE_INTERVAL_MS 100
#define DISTCC_IPC_CACHE_TIMEOUT_MS 250u
#define DISTCC_IPC_SUN_PATH_LIMIT 104u
#define DISTCC_IPC_MAX_EWMA_MS 60000u
#define DISTCC_IPC_PROBE_RECHECK_MS 10u
#define DISTCC_IPC_SIZE_BUCKETS 4u
#define DISTCC_IPC_MIN_BPS UINT64_C(1024)
#define DISTCC_IPC_MAX_BPS (UINT64_C(10) * 1000u * 1000u * 1000u)

struct distcc_ipc_cooldown_slot {
    bool used;
    uint8_t peer_pk[32];
    int64_t failure_until_ms;
    int64_t busy_until_ms;
    int64_t busy_expired_at_ms;
    uint32_t busy_delay_ms;
    bool allow_cache;
    uint8_t refused_key[32];
    int64_t next_cache_ms;
};

struct distcc_ipc_bucket_perf {
    uint64_t compile_ewma_ms;
    uint64_t net_ewma_ms;
    uint64_t obj_ewma_bytes;
    uint64_t hit_ewma_pct;
    uint64_t samples;
    uint64_t cold_samples;
};

struct distcc_ipc_local_bucket {
    uint64_t compile_ewma_ms;
    uint64_t samples;
    unsigned eligible_requests;
};

struct distcc_ipc_peer_perf {
    bool used;
    uint8_t peer_pk[32];
    uint32_t inflight;
    uint64_t ewma_ms;
    uint64_t min_net_ms;
    uint64_t net_bps_ewma;
    uint64_t ok_count;
    uint64_t fail_count;
    int64_t last_ms;
    struct distcc_ipc_bucket_perf buckets[DISTCC_IPC_SIZE_BUCKETS];
};

static _Atomic uint32_t g_ipc_rr_cursor = 0;
static _Atomic uint32_t g_ipc_total_ms = DISTCC_IPC_DEFAULT_TOTAL_MS;
static _Atomic uint32_t g_ipc_peer_ms = DISTCC_IPC_DEFAULT_PEER_MS;
static _Atomic uint64_t g_ipc_stat_dispatched = 0;
static _Atomic uint64_t g_ipc_stat_remote_ok = 0;
static _Atomic uint64_t g_ipc_stat_remote_fail = 0;
static _Atomic uint64_t g_ipc_stat_obj_bytes = 0;
static _Atomic uint64_t g_ipc_stat_compile_ms = 0;
static _Atomic uint64_t g_ipc_stat_net_ms = 0;
static _Atomic uint64_t g_ipc_stat_shadow_offload = 0;
static _Atomic uint64_t g_ipc_stat_shadow_local = 0;
static _Atomic uint64_t g_ipc_stat_skipped_local = 0;
static _Atomic uint64_t g_ipc_stat_skipped_busy = 0;
static _Atomic uint32_t g_ipc_stat_inflight = 0;
static zcl_once_t g_cd_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_cd_mu;
static struct distcc_ipc_cooldown_slot g_cd_slots[DISTCC_IPC_MAX_PEERS];
static struct distcc_ipc_peer_perf g_perf_slots[DISTCC_IPC_PERF_CAP];
#ifdef ZCL_TESTING
/* Protected by g_cd_mu. Negative values select the real monotonic clock. */
static int64_t g_test_busy_now_ms = -1;
#endif
static struct distcc_ipc_local_bucket g_local_buckets[DISTCC_IPC_SIZE_BUCKETS];
static_assert(sizeof(g_local_buckets) / sizeof(g_local_buckets[0]) ==
              sizeof(((mesh_distcc_status_t *)0)->local_ewma_ms) / sizeof(uint32_t),
              "distcc status must represent every local bucket");
static uint32_t g_local_active_hint = 0;
static int64_t g_local_active_ms = 0;

static void distcc_ipc_cd_init_once(void)
{
    zcl_mutex_init(&g_cd_mu);
    memset(g_cd_slots, 0, sizeof(g_cd_slots));
    memset(g_perf_slots, 0, sizeof(g_perf_slots));
    memset(g_local_buckets, 0, sizeof(g_local_buckets));
    g_local_active_hint = 0;
    g_local_active_ms = 0;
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
    memset(g_perf_slots, 0, sizeof(g_perf_slots));
    memset(g_local_buckets, 0, sizeof(g_local_buckets));
    g_local_active_hint = 0;
    g_local_active_ms = 0;
    atomic_store_explicit(&g_ipc_stat_inflight, 0, memory_order_relaxed);
    zcl_mutex_unlock(&g_cd_mu);
    atomic_store_explicit(&g_ipc_stat_dispatched, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_remote_ok, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_remote_fail, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_obj_bytes, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_compile_ms, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_net_ms, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_shadow_offload, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_shadow_local, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_skipped_local, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_skipped_busy, 0, memory_order_relaxed);
}

static void distcc_ipc_get_calibration(mesh_distcc_status_t *out)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    out->local_obs_count = 0;
    for (size_t i = 0; i < DISTCC_IPC_SIZE_BUCKETS; i++) {
        out->local_obs_count += g_local_buckets[i].samples;
        out->local_ewma_ms[i] = (uint32_t)g_local_buckets[i].compile_ewma_ms;
    }
    out->max_peer_hit_ewma_pct = 0;
    out->min_peer_cold_ewma_ms = 0;
    for (size_t i = 0; i < DISTCC_IPC_PERF_CAP; i++) {
        const struct distcc_ipc_peer_perf *slot = &g_perf_slots[i];
        if (!slot->used)
            continue;
        for (size_t b = 0; b < DISTCC_IPC_SIZE_BUCKETS; b++) {
            const struct distcc_ipc_bucket_perf *bucket = &slot->buckets[b];
            if (bucket->hit_ewma_pct > out->max_peer_hit_ewma_pct)
                out->max_peer_hit_ewma_pct = (uint32_t)bucket->hit_ewma_pct;
            if (bucket->compile_ewma_ms > 0 &&
                (out->min_peer_cold_ewma_ms == 0 ||
                 bucket->compile_ewma_ms < out->min_peer_cold_ewma_ms))
                out->min_peer_cold_ewma_ms = (uint32_t)bucket->compile_ewma_ms;
        }
    }
    zcl_mutex_unlock(&g_cd_mu);
}

void mesh_distcc_ipc_get_stats(mesh_distcc_status_t *out)
{
    if (!out)
        return;
    out->dispatched =
        atomic_load_explicit(&g_ipc_stat_dispatched, memory_order_relaxed);
    out->remote_ok =
        atomic_load_explicit(&g_ipc_stat_remote_ok, memory_order_relaxed);
    out->remote_fail =
        atomic_load_explicit(&g_ipc_stat_remote_fail, memory_order_relaxed);
    out->remote_obj_bytes =
        atomic_load_explicit(&g_ipc_stat_obj_bytes, memory_order_relaxed);
    out->remote_compile_ms_total =
        atomic_load_explicit(&g_ipc_stat_compile_ms, memory_order_relaxed);
    out->remote_net_ms_total =
        atomic_load_explicit(&g_ipc_stat_net_ms, memory_order_relaxed);
    out->shadow_would_offload =
        atomic_load_explicit(&g_ipc_stat_shadow_offload, memory_order_relaxed);
    out->shadow_would_local =
        atomic_load_explicit(&g_ipc_stat_shadow_local, memory_order_relaxed);
    out->skipped_local_faster =
        atomic_load_explicit(&g_ipc_stat_skipped_local, memory_order_relaxed);
    out->skipped_busy_cooldown =
        atomic_load_explicit(&g_ipc_stat_skipped_busy, memory_order_relaxed);
    out->active_inflight =
        atomic_load_explicit(&g_ipc_stat_inflight, memory_order_relaxed);
    distcc_ipc_get_calibration(out);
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

static int64_t distcc_ipc_busy_now(int64_t now_ms)
{
#ifdef ZCL_TESTING
    if (g_test_busy_now_ms >= 0)
        return g_test_busy_now_ms;
#endif
    return now_ms;
}

static struct distcc_ipc_cooldown_slot *distcc_ipc_cooldown_find_locked(
    const uint8_t pk[32], bool create, int64_t now_ms)
{
    struct distcc_ipc_cooldown_slot *available = NULL;
    struct distcc_ipc_cooldown_slot *oldest = NULL;
    int64_t oldest_ms = 0;
    int64_t busy_now = distcc_ipc_busy_now(now_ms);
    for (size_t i = 0; i < DISTCC_IPC_MAX_PEERS; i++) {
        struct distcc_ipc_cooldown_slot *slot = &g_cd_slots[i];
        if (!slot->used) {
            available = slot;
            break;
        }
        if (memcmp(slot->peer_pk, pk, 32) == 0)
            return slot;
        if (!create || slot->failure_until_ms > now_ms)
            continue;
        if (slot->busy_until_ms == 0 && slot->busy_delay_ms == 0) {
            available = slot;
            continue;
        }
        int64_t deadline = slot->busy_until_ms != 0
            ? slot->busy_until_ms : slot->busy_expired_at_ms;
        if (deadline <= busy_now && (!oldest || deadline < oldest_ms)) {
            oldest = slot;
            oldest_ms = deadline;
        }
    }
    if (!create)
        return NULL;
    if (!available)
        available = oldest;
    if (!available)
        return NULL;
    *available = (struct distcc_ipc_cooldown_slot){ .used = true };
    memcpy(available->peer_pk, pk, 32);
    return available;
}

static bool distcc_ipc_peer_cooling_down_locked(const uint8_t pk[32],
                                                int64_t now_ms)
{
    const struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, false, now_ms);
    return slot && slot->failure_until_ms > now_ms;
}

static bool distcc_ipc_peer_skip_busy_locked(const uint8_t pk[32],
                                             int64_t now_ms)
{
    struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, false, now_ms);
    bool cooling = slot && slot->busy_until_ms > distcc_ipc_busy_now(now_ms);
    if (slot && !cooling && slot->busy_until_ms != 0) {
        slot->busy_expired_at_ms = slot->busy_until_ms;
        slot->busy_until_ms = 0;
    }
    if (cooling)
        atomic_fetch_add_explicit(&g_ipc_stat_skipped_busy, 1u,
                                  memory_order_relaxed);
    return cooling;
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
    struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, true, now_ms);
    if (slot)
        slot->failure_until_ms = until_ms;
    zcl_mutex_unlock(&g_cd_mu);
}

bool mesh_distcc_peer_skip_busy(const uint8_t pk[32])
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    bool cooling =
        distcc_ipc_peer_skip_busy_locked(pk, platform_time_monotonic_ms());
    zcl_mutex_unlock(&g_cd_mu);
    return cooling;
}

static bool distcc_ipc_affinity_key(const struct vcs_dist_wire_req *req,
                                    uint8_t key[32]);

void mesh_distcc_peer_record_busy_result(const uint8_t pk[32], bool busy,
                                         const struct vcs_dist_wire_req *refused)
{
    uint8_t key[32];
    bool allow_cache = refused && distcc_ipc_affinity_key(refused, key);
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    int64_t now_ms = platform_time_monotonic_ms();
    struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, busy, now_ms);
    if (!slot) {
        zcl_mutex_unlock(&g_cd_mu);
        return;
    }
    slot->allow_cache = allow_cache;
    if (allow_cache)
        memcpy(slot->refused_key, key, sizeof(key));
    if (busy) {
        /* Expiry allows another probe. A successful compile ends the streak. */
        uint32_t delay = slot->busy_delay_ms
            ? slot->busy_delay_ms * 2u : DISTCC_IPC_BUSY_INITIAL_MS;
        slot->busy_delay_ms = delay > DISTCC_IPC_BUSY_MAX_MS
            ? DISTCC_IPC_BUSY_MAX_MS : delay;
        int64_t busy_now = distcc_ipc_busy_now(now_ms);
        slot->busy_until_ms = busy_now > INT64_MAX - slot->busy_delay_ms
            ? INT64_MAX : busy_now + slot->busy_delay_ms;
    } else {
        slot->busy_until_ms = 0;
        slot->busy_expired_at_ms = 0;
        slot->busy_delay_ms = 0;
    }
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

static bool distcc_ipc_skip_locked(const uint8_t pk[32], int64_t now_ms,
                                   const uint8_t *key)
{
    const struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, false, now_ms);
    if (slot && key && slot->allow_cache &&
        distcc_ipc_busy_now(now_ms) >= slot->next_cache_ms &&
        memcmp(slot->refused_key, key, 32) != 0)
        return false;
    return distcc_ipc_peer_skip_busy_locked(pk, now_ms);
}

static size_t distcc_ipc_filter_peers_locked(uint8_t peers[][32], size_t count,
                                             const uint8_t toolchain_fp[32],
                                             int64_t now_ms, const uint8_t *key)
{
    size_t ready = 0;
    for (size_t i = 0; i < count; i++) {
        if (mesh_distcc_peer_is_quarantined(peers[i], toolchain_fp) ||
            distcc_ipc_peer_cooling_down_locked(peers[i], now_ms) ||
            distcc_ipc_skip_locked(peers[i], now_ms, key))
            continue;
        if (ready != i)
            memcpy(peers[ready], peers[i], 32);
        ready++;
    }
    return ready;
}

static size_t distcc_ipc_filter_peers(uint8_t peers[][32], size_t count,
                                      const uint8_t toolchain_fp[32], const uint8_t *key)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    size_t ready = distcc_ipc_filter_peers_locked(
        peers, count, toolchain_fp, platform_time_monotonic_ms(), key);
    zcl_mutex_unlock(&g_cd_mu);
    return ready;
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
                                     int64_t now_unix,
                                     const uint8_t seen[][32], size_t seen_n,
                                     bool allow_relay)
{
    const uint8_t *pk = row->peer_noise_pubkey;
    if (!mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now_unix))
        return false;
    if (distcc_ipc_has_peer(seen, seen_n, pk))
        return false;
    if (boot_mesh_observe_session_peer(nm, pk) == BOOT_MESH_SESSION_LIVE)
        return true;
    return allow_relay && mesh_relay_has_relay_peer(pk);
}

static size_t distcc_ipc_collect_peers(struct boot_svc_ctx *svc,
                                       const uint8_t toolchain_fp[32],
                                       uint8_t out_peers[][32], size_t cap,
                                       const uint8_t *key)
{
    struct node_db *ndb = distcc_ipc_node_db(svc);
    int64_t now_unix = (int64_t)platform_time_wall_time_t();
    if (!ndb || !distcc_ipc_svc_ready(svc) || now_unix <= 0 || cap == 0)
        return 0;

    struct db_mesh_pairing *rows =
        zcl_calloc(DISTCC_IPC_MAX_PEERS, sizeof(*rows), "distcc_ipc_pairings");
    if (!rows)
        return 0;

    struct net_manager *nm = svc->msg_processor->net_mgr;
    int count = db_mesh_pairing_list(ndb, rows, DISTCC_IPC_MAX_PEERS);
    size_t found = 0;
    /* Pass 0: direct/Tor live peers; Pass 1: 1-hop relay-reachable peers. */
    for (int pass = 0; pass < 2 && found < cap; pass++) {
        bool allow_relay = (pass == 1);
        for (int i = 0; i < count && found < cap; i++) {
            if (!distcc_ipc_peer_eligible(nm, &rows[i], now_unix,
                                          out_peers, found,
                                          allow_relay))
                continue;
            memcpy(out_peers[found], rows[i].peer_noise_pubkey, 32);
            found++;
        }
    }
    free(rows);

    return distcc_ipc_filter_peers(out_peers, found, toolchain_fp, key);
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

static size_t distcc_ipc_collect_proof_peer(struct boot_svc_ctx *svc,
    const uint8_t peer[32], const uint8_t fp[32], uint8_t out[][32],
    const uint8_t *key)
{
    struct node_db *ndb = distcc_ipc_node_db(svc);
    struct db_mesh_pairing row;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!ndb || now <= 0 || !db_mesh_pairing_find_live_noise(ndb, peer, now, &row) ||
        !mesh_pairing_allows(&row, MESH_PAIRING_CAP_COMPILE, now) ||
        !distcc_ipc_peer_eligible(svc->msg_processor->net_mgr, &row, now, out, 0, true))
        return 0;
    memcpy(out[0], peer, 32);
    return distcc_ipc_filter_peers(out, 1, fp, key);
}

static bool distcc_ipc_error_needs_cooldown(const char *err)
{
    return strcmp(err, "distcc_timeout") == 0 ||
           strcmp(err, "peer_unpaired") == 0 ||
           strcmp(err, "unknown_service") == 0;
}

static struct distcc_ipc_peer_perf *distcc_ipc_perf_find_locked(
    const uint8_t pk[32], bool create, int64_t now_ms)
{
    size_t lru = DISTCC_IPC_PERF_CAP;
    bool have_free = false;
    for (size_t i = 0; i < DISTCC_IPC_PERF_CAP; i++) {
        if (g_perf_slots[i].used &&
            memcmp(g_perf_slots[i].peer_pk, pk, 32) == 0)
            return &g_perf_slots[i];
        if (!have_free && !g_perf_slots[i].used) {
            lru = i;
            have_free = true;
        } else if (!have_free && g_perf_slots[i].inflight == 0 &&
                   (lru == DISTCC_IPC_PERF_CAP ||
                    g_perf_slots[i].last_ms < g_perf_slots[lru].last_ms)) {
            lru = i;
        }
    }
    if (!create || lru == DISTCC_IPC_PERF_CAP)
        return NULL;
    struct distcc_ipc_peer_perf *slot = &g_perf_slots[lru];
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    memcpy(slot->peer_pk, pk, 32);
    slot->last_ms = now_ms;
    return slot;
}

static bool distcc_ipc_peer_begin_locked(const uint8_t pk[32], int64_t now_ms,
                                         bool single_probe)
{
    struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(pk, true, now_ms);
    if (!slot)
        return false;
    if (single_probe && slot->ewma_ms == 0 && slot->inflight != 0)
        return false;
    slot->inflight++;
    slot->last_ms = now_ms;
    uint32_t cur =
        atomic_load_explicit(&g_ipc_stat_inflight, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_inflight, cur + 1u, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_ipc_stat_dispatched, 1u, memory_order_relaxed);
    return true;
}

static void distcc_ipc_peer_end(const uint8_t pk[32], bool ok,
                                uint64_t elapsed_ms, size_t obj_bytes)
{
    uint64_t sample = elapsed_ms ? elapsed_ms : 1u;
    if (sample > DISTCC_IPC_MAX_EWMA_MS)
        sample = DISTCC_IPC_MAX_EWMA_MS;
    int64_t now_ms = platform_time_monotonic_ms();
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(pk, true, now_ms);
    if (slot) {
        if (slot->inflight > 0)
            slot->inflight--;
        slot->last_ms = now_ms;
        if (ok) {
            slot->ok_count++;
            slot->ewma_ms = slot->ewma_ms
                ? ((slot->ewma_ms * 3u + sample) / 4u)
                : sample;
        } else {
            slot->fail_count++;
        }
    }
    uint32_t cur =
        atomic_load_explicit(&g_ipc_stat_inflight, memory_order_relaxed);
    if (cur > 0)
        atomic_store_explicit(&g_ipc_stat_inflight, cur - 1u,
                              memory_order_relaxed);
    zcl_mutex_unlock(&g_cd_mu);
    if (ok) {
        atomic_fetch_add_explicit(&g_ipc_stat_remote_ok, 1u,
                                  memory_order_relaxed);
        atomic_fetch_add_explicit(&g_ipc_stat_obj_bytes, (uint64_t)obj_bytes,
                                  memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(&g_ipc_stat_remote_fail, 1u,
                                  memory_order_relaxed);
    }
}

static bool distcc_ipc_affinity_key(const struct vcs_dist_wire_req *req,
                                    uint8_t key[32])
{
    struct vcs_dist_compile_key identity;
    char rows[VCS_DIST_MAX_FLAGS][VCS_DIST_FLAG_MAX_LEN];
    size_t row_count = 0;
    if (!vcs_dist_flags_parse_file_buf((const char *)req->flags_bytes,
                                      req->flags_len, rows, &row_count,
                                      identity.flags_sha3))
        return false;
    memcpy(identity.toolchain_fp, req->toolchain_fp, 32);
    /* IPC wire decode already verified the digest against preproc_bytes. */
    memcpy(identity.preproc_sha3, req->preproc_sha3, 32);
    return vcs_dist_compile_cache_key(&identity, key);
}

static uint64_t distcc_ipc_hrw(const uint8_t key[32], const uint8_t pk[32])
{
    static const char domain[] = "Z23:DISTCC:HRW:v1";
    uint8_t input[sizeof(domain) - 1u + 64u];
    memcpy(input, domain, sizeof(domain) - 1u);
    memcpy(input + sizeof(domain) - 1u, key, 32);
    memcpy(input + sizeof(domain) - 1u + 32u, pk, 32);
    uint8_t digest[32];
    sha3_256(input, sizeof(input), digest);
    return zcl_read_u64_le(digest);
}

struct distcc_ipc_rank {
    uint8_t pk[32];
    uint64_t score;
    uint64_t hrw;
    uint32_t inflight;
};

static bool distcc_ipc_hrw_precedes(const struct distcc_ipc_rank *a,
                                    const struct distcc_ipc_rank *b)
{
    if (a->hrw != b->hrw)
        return a->hrw > b->hrw;
    return memcmp(a->pk, b->pk, 32) < 0;
}

static void distcc_ipc_score_locked(struct distcc_ipc_rank *rank, bool affinity)
{
    const struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(rank->pk, false, 0);
    rank->inflight = slot ? slot->inflight : 0;
    if (slot && slot->ewma_ms != 0) {
        rank->score = ((uint64_t)rank->inflight + 1u) * slot->ewma_ms;
        return;
    }
    /* Probe idle unknown peers first. While a probe is in flight,
     * prefer measured peers. Keep the legacy score without a key. */
    rank->score = affinity && rank->inflight != 0
        ? UINT64_MAX : (uint64_t)rank->inflight * 100u;
}

static void distcc_ipc_promote_home(struct distcc_ipc_rank ranks[],
                                     size_t count, size_t home)
{
    uint64_t min_score = UINT64_MAX;
    uint32_t min_inflight = UINT32_MAX;
    for (size_t i = 0; i < count; i++) {
        if (ranks[i].score == 0 || ranks[i].score == UINT64_MAX)
            continue;
        if (ranks[i].score < min_score)
            min_score = ranks[i].score;
        if (ranks[i].inflight < min_inflight)
            min_inflight = ranks[i].inflight;
    }

    /* Give a healthy home the best measured score within both load bounds.
     * Its HRW tie-break then wins, while idle probes keep their zero score.
     * Measured scores fit comfortably in uint64_t (uint32_t load x 60000 ms). */
    if (min_score != UINT64_MAX && ranks[home].score != 0 &&
        ranks[home].score <= min_score * 2u &&
        ranks[home].inflight <= (uint64_t)min_inflight + 2u)
        ranks[home].score = min_score;
}

static void distcc_ipc_sort_ranks(struct distcc_ipc_rank ranks[], size_t count,
                                  bool affinity)
{
    for (size_t i = 1; i < count; i++) {
        struct distcc_ipc_rank rank = ranks[i];
        size_t j = i;
        while (j > 0 && (ranks[j - 1].score > rank.score ||
               (ranks[j - 1].score == rank.score && affinity &&
                distcc_ipc_hrw_precedes(&rank, &ranks[j - 1])))) {
            ranks[j] = ranks[j - 1];
            j--;
        }
        ranks[j] = rank;
    }
}

/* Caller holds g_cd_mu through ranking and reservation. */
static void distcc_ipc_order_peers_affinity(uint8_t peers[][32], size_t count,
                                           uint32_t ticket,
                                           const uint8_t affinity_key[32],
                                           bool prefer_home)
{
    if (count < 2u || count > DISTCC_IPC_MAX_PEERS)
        return;
    struct distcc_ipc_rank ranks[DISTCC_IPC_MAX_PEERS];
    size_t start = affinity_key ? 0u : (size_t)(ticket % (uint32_t)count);
    size_t home = 0;
    for (size_t i = 0; i < count; i++) {
        memcpy(ranks[i].pk, peers[(start + i) % count], 32);
        ranks[i].hrw = affinity_key
            ? distcc_ipc_hrw(affinity_key, ranks[i].pk) : 0;
        distcc_ipc_score_locked(&ranks[i], affinity_key != NULL);
        if (prefer_home && distcc_ipc_hrw_precedes(&ranks[i], &ranks[home]))
            home = i;
    }
    if (prefer_home)
        distcc_ipc_promote_home(ranks, count, home);
    distcc_ipc_sort_ranks(ranks, count, affinity_key != NULL);
    for (size_t i = 0; i < count; i++)
        memcpy(peers[i], ranks[i].pk, 32);
}

static size_t distcc_ipc_size_bucket(size_t preproc_bytes)
{
    if (preproc_bytes < 64u * 1024u)
        return 0;
    if (preproc_bytes < 256u * 1024u)
        return 1;
    if (preproc_bytes < 1024u * 1024u)
        return 2;
    return 3;
}

static uint64_t distcc_ipc_ewma_u64(uint64_t cur, uint64_t sample)
{
    return cur ? ((cur * 3u + sample) / 4u) : sample;
}

static uint64_t distcc_ipc_clamp_bps(uint64_t total_bytes, uint64_t xfer_ms)
{
    uint64_t denom = xfer_ms ? xfer_ms : 1u;
    uint64_t bps = (total_bytes <= UINT64_MAX / UINT64_C(1000))
                       ? (total_bytes * UINT64_C(1000)) / denom
                       : DISTCC_IPC_MAX_BPS;
    if (bps < DISTCC_IPC_MIN_BPS)
        return DISTCC_IPC_MIN_BPS;
    if (bps > DISTCC_IPC_MAX_BPS)
        return DISTCC_IPC_MAX_BPS;
    return bps;
}

static bool distcc_ipc_shadow_log_enabled(void)
{
    if (getenv("ZCC_VERIFIED") != NULL)
        return false;
    const char *v = getenv("ZCL_DISTCC_SHADOW");
    return v != NULL && strcmp(v, "1") == 0;
}

#define DISTCC_IPC_ADAPTIVE_MIN_SAMPLES 2u
#define DISTCC_IPC_ADAPTIVE_PROBE_EVERY 16u
#define DISTCC_IPC_LOCAL_SAMPLE_EVERY 8u
#define DISTCC_IPC_LOCAL_ACTIVE_TTL_MS INT64_C(5000)

enum distcc_ipc_policy { DISTCC_ALWAYS_TRY, DISTCC_AUTO, DISTCC_ADAPTIVE };

static enum distcc_ipc_policy distcc_ipc_policy(const char *value, bool verified)
{
    if (verified)
        return DISTCC_ALWAYS_TRY;
    if (!value || strcmp(value, "auto") == 0)
        return DISTCC_AUTO;
    return strcmp(value, "1") == 0 ? DISTCC_ADAPTIVE : DISTCC_ALWAYS_TRY;
}

void mesh_distcc_ipc_record_local_obs(size_t preproc_bytes,
                                      uint32_t elapsed_ms,
                                      uint32_t active_local)
{
    uint64_t comp_ms = elapsed_ms ? (uint64_t)elapsed_ms : 1u;
    if (comp_ms > DISTCC_IPC_MAX_EWMA_MS)
        comp_ms = DISTCC_IPC_MAX_EWMA_MS;
    size_t bi = distcc_ipc_size_bucket(preproc_bytes);
    int64_t now_ms = platform_time_monotonic_ms();
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    g_local_buckets[bi].compile_ewma_ms =
        distcc_ipc_ewma_u64(g_local_buckets[bi].compile_ewma_ms, comp_ms);
    g_local_buckets[bi].samples++;
    g_local_active_hint = active_local;
    g_local_active_ms = now_ms;
    zcl_mutex_unlock(&g_cd_mu);
}

/* In-flight IPC reservations are remote work. Only local observations
 * describe contention at the submitting compiler. */
static uint32_t distcc_ipc_local_depth_locked(uint32_t depth, int64_t now_ms)
{
    if (g_local_active_hint > depth && g_local_active_ms > 0 &&
        now_ms - g_local_active_ms <= DISTCC_IPC_LOCAL_ACTIVE_TTL_MS)
        return g_local_active_hint;
    return depth;
}

static bool distcc_ipc_shadow_eval_locked(
    const struct distcc_ipc_peer_perf *slot,
    const struct distcc_ipc_bucket_perf *b, size_t bidx, size_t preproc_bytes,
    uint32_t local_queue_depth, bool *would_offload_out)
{
    if (b->samples == 0 || slot->net_bps_ewma == 0)
        return false;
    uint64_t cold_remote = b->compile_ewma_ms ? b->compile_ewma_ms : 1u;
    uint64_t hit_pct = b->hit_ewma_pct > 100u ? 100u : b->hit_ewma_pct;
    uint64_t exp_remote = (cold_remote * (100u - hit_pct)) / 100u;
    if (exp_remote == 0u)
        exp_remote = 1u;
    uint64_t local_ms = cold_remote;
    if (bidx < DISTCC_IPC_SIZE_BUCKETS &&
        g_local_buckets[bidx].samples >= DISTCC_IPC_ADAPTIVE_MIN_SAMPLES &&
        g_local_buckets[bidx].compile_ewma_ms > 0)
        local_ms = g_local_buckets[bidx].compile_ewma_ms;

    struct vcs_dist_sched_est est;
    memset(&est, 0, sizeof(est));
    est.local_p50_ms = local_ms;
    est.local_queue_ms = (uint64_t)local_queue_depth * local_ms;
    est.remote_p50_ms = exp_remote;
    est.remote_queue_ms = (uint64_t)slot->inflight * exp_remote;
    est.rtt_ms = slot->min_net_ms;
    est.up_bps = slot->net_bps_ewma;
    est.down_bps = slot->net_bps_ewma;
    est.verify_ms = 1u;
    size_t pred_obj = b->obj_ewma_bytes <= VCS_DIST_WIRE_MAX_OBJECT
                          ? (size_t)b->obj_ewma_bytes
                          : VCS_DIST_WIRE_MAX_OBJECT;
    *would_offload_out = vcs_dist_should_offload(&est, preproc_bytes, pred_obj);
    return true;
}

static bool distcc_ipc_adaptive_should_try_locked(const uint8_t peer_pk[32],
                                                  size_t preproc_bytes,
                                                  uint32_t local_qdepth,
                                                  uint32_t ticket,
                                                  int64_t now_ms,
                                                  enum distcc_ipc_policy policy)
{
    if (policy == DISTCC_ALWAYS_TRY || (ticket % DISTCC_IPC_ADAPTIVE_PROBE_EVERY) == 0u)
        return true;
    size_t bi = distcc_ipc_size_bucket(preproc_bytes);
    if (policy == DISTCC_AUTO &&
        g_local_buckets[bi].samples < DISTCC_IPC_ADAPTIVE_MIN_SAMPLES)
        return true;
    if (policy == DISTCC_AUTO) {
        /* The busy filter already admitted only a rate-limited cache lookup.
         * A cold compile estimate cannot price this cache-only attempt. */
        const struct distcc_ipc_cooldown_slot *busy =
            distcc_ipc_cooldown_find_locked(peer_pk, false, now_ms);
        if (busy && busy->busy_until_ms > distcc_ipc_busy_now(now_ms))
            return true;
    }
    local_qdepth = distcc_ipc_local_depth_locked(local_qdepth, now_ms);
    const struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(peer_pk, false, 0);
    bool should = true;
    if (slot && slot->net_bps_ewma > 0) {
        const struct distcc_ipc_bucket_perf *b = &slot->buckets[bi];
        if (b->samples >= DISTCC_IPC_ADAPTIVE_MIN_SAMPLES)
            (void)distcc_ipc_shadow_eval_locked(
                slot, b, bi, preproc_bytes, local_qdepth, &should);
    }
    return should;
}

static uint64_t distcc_ipc_shadow_update_locked(
    struct distcc_ipc_peer_perf *slot, struct distcc_ipc_bucket_perf *b,
    size_t preproc_bytes, size_t obj_bytes, uint64_t comp_ms, uint64_t net_ms,
    bool is_hit)
{
    uint64_t xfer_ms = net_ms ? net_ms : 1u;
    if (slot->min_net_ms > 0 && net_ms > slot->min_net_ms)
        xfer_ms = net_ms - slot->min_net_ms;
    if (net_ms > 0 && (slot->min_net_ms == 0 || net_ms < slot->min_net_ms))
        slot->min_net_ms = net_ms;
    uint64_t obs_bps = distcc_ipc_clamp_bps(
        (uint64_t)preproc_bytes + (uint64_t)obj_bytes, xfer_ms);
    slot->net_bps_ewma = distcc_ipc_ewma_u64(slot->net_bps_ewma, obs_bps);
    uint64_t hit_sample = is_hit ? 100u : 0u;
    b->hit_ewma_pct = b->samples
                          ? ((b->hit_ewma_pct * 3u + hit_sample) / 4u)
                          : hit_sample;
    if (!is_hit) {
        b->compile_ewma_ms = distcc_ipc_ewma_u64(b->compile_ewma_ms, comp_ms);
        b->cold_samples++;
    }
    b->net_ewma_ms = distcc_ipc_ewma_u64(b->net_ewma_ms, net_ms);
    b->obj_ewma_bytes =
        distcc_ipc_ewma_u64(b->obj_ewma_bytes, (uint64_t)obj_bytes);
    b->samples++;
    return obs_bps;
}

/* Size-bucketed shadow observer for vcs_dist_should_offload(). Decomposes
 * observed wall time into worker compile time vs network/wire overhead and
 * separates remote cache hits (remote_compile_ms == 0) from cold compiles. */
static bool distcc_ipc_record_shadow(const uint8_t pk[32],
                                     size_t preproc_bytes, size_t obj_bytes,
                                     uint64_t wall_ms,
                                     uint64_t remote_compile_ms,
                                     uint32_t local_queue_depth,
                                     bool *would_offload_out)
{
    bool is_hit = (remote_compile_ms == 0u);
    uint64_t comp_ms = is_hit ? 0u : remote_compile_ms;
    if (comp_ms > DISTCC_IPC_MAX_EWMA_MS)
        comp_ms = DISTCC_IPC_MAX_EWMA_MS;
    uint64_t net_ms = (wall_ms > comp_ms) ? (wall_ms - comp_ms) : 0u;
    size_t bidx = distcc_ipc_size_bucket(preproc_bytes);

    atomic_fetch_add_explicit(&g_ipc_stat_compile_ms, comp_ms,
                              memory_order_relaxed);
    atomic_fetch_add_explicit(&g_ipc_stat_net_ms, net_ms,
                              memory_order_relaxed);

    int64_t now_ms = platform_time_monotonic_ms();
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(pk, true, now_ms);
    bool evaluated = false, would_offload = false;
    uint64_t obs_bps = DISTCC_IPC_MIN_BPS;
    if (slot) {
        struct distcc_ipc_bucket_perf *b = &slot->buckets[bidx];
        evaluated = distcc_ipc_shadow_eval_locked(
            slot, b, bidx, preproc_bytes,
            distcc_ipc_local_depth_locked(local_queue_depth, now_ms), &would_offload);
        obs_bps = distcc_ipc_shadow_update_locked(
            slot, b, preproc_bytes, obj_bytes, comp_ms, net_ms, is_hit);
    }
    zcl_mutex_unlock(&g_cd_mu);

    if (evaluated) {
        atomic_fetch_add_explicit(
            would_offload ? &g_ipc_stat_shadow_offload
                          : &g_ipc_stat_shadow_local,
            1u, memory_order_relaxed);
    }
    if (would_offload_out)
        *would_offload_out = would_offload;
    if (distcc_ipc_shadow_log_enabled()) {
        LOG_INFO(DISTCC_IPC_TAG,
                 "distcc.shadow.v1 bucket=%zu preproc=%zu obj=%zu "
                 "wall_ms=%llu remote_ms=%llu net_ms=%llu bps=%llu "
                 "evaluated=%u would_offload=%u",
                 bidx, preproc_bytes, obj_bytes, (unsigned long long)wall_ms,
                 (unsigned long long)comp_ms, (unsigned long long)net_ms,
                 (unsigned long long)obs_bps, (unsigned)evaluated,
                 (unsigned)would_offload);
    }
    return evaluated;
}

#ifdef ZCL_TESTING
void mesh_distcc_test_set_busy_clock(int64_t now_ms)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    g_test_busy_now_ms = now_ms;
    zcl_mutex_unlock(&g_cd_mu);
}

void mesh_distcc_test_record_busy_result(const uint8_t pk[32], bool busy)
{
    mesh_distcc_peer_record_busy_result(pk, busy, NULL);
}

void mesh_distcc_test_ipc_peer_begin(const uint8_t peer_pk[32])
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    (void)distcc_ipc_peer_begin_locked(peer_pk, platform_time_monotonic_ms(), false);
    zcl_mutex_unlock(&g_cd_mu);
}

void mesh_distcc_test_ipc_peer_end(const uint8_t peer_pk[32], bool ok,
                                   uint64_t elapsed_ms, size_t obj_bytes)
{
    distcc_ipc_peer_end(peer_pk, ok, elapsed_ms, obj_bytes);
}

void mesh_distcc_test_ipc_record_shadow(const uint8_t peer_pk[32],
                                        size_t preproc_bytes,
                                        size_t obj_bytes,
                                        uint64_t wall_ms,
                                        uint64_t remote_compile_ms,
                                        uint32_t local_queue_depth,
                                        bool *would_offload_out)
{
    (void)distcc_ipc_record_shadow(peer_pk, preproc_bytes, obj_bytes, wall_ms,
                                   remote_compile_ms, local_queue_depth,
                                   would_offload_out);
}

void mesh_distcc_test_ipc_rank_peers(uint8_t peers[][32], size_t count,
                                     uint32_t ticket)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    distcc_ipc_order_peers_affinity(peers, count, ticket, NULL, false);
    zcl_mutex_unlock(&g_cd_mu);
}

size_t mesh_distcc_test_ipc_rank_request(uint8_t peers[][32], size_t count,
                                         uint32_t ticket,
                                         const struct vcs_dist_wire_req *req,
                                         bool reserve)
{
    uint8_t key[32];
    bool have_key = distcc_ipc_affinity_key(req, key);
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    int64_t now_ms = platform_time_monotonic_ms();
    size_t ready = distcc_ipc_filter_peers_locked(peers, count,
                                                  req->toolchain_fp, now_ms, have_key ? key : NULL);
    distcc_ipc_order_peers_affinity(peers, ready, ticket, have_key ? key : NULL,
                                    have_key);
    if (reserve && ready > 0 &&
        !distcc_ipc_peer_begin_locked(peers[0], now_ms, have_key))
        ready = 0;
    zcl_mutex_unlock(&g_cd_mu);
    return ready;
}

bool mesh_distcc_test_ipc_adaptive_should_try(const uint8_t peer_pk[32],
                                              size_t preproc_bytes,
                                              uint32_t local_queue_depth,
                                              uint32_t ticket)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    bool should = distcc_ipc_adaptive_should_try_locked(
        peer_pk, preproc_bytes, local_queue_depth, ticket, platform_time_monotonic_ms(),
        DISTCC_ADAPTIVE);
    zcl_mutex_unlock(&g_cd_mu);
    return should;
}

void mesh_distcc_test_ipc_reset_calibration(void)
{
    mesh_distcc_ipc_cooldown_reset();
}

void mesh_distcc_test_ipc_record_local_obs(size_t preproc_bytes,
                                           uint32_t elapsed_ms,
                                           uint32_t active_local)
{
    mesh_distcc_ipc_record_local_obs(preproc_bytes, elapsed_ms, active_local);
}
#endif

static bool distcc_ipc_try_peer(const uint8_t peer_pk[32],
                                struct mesh_distcc_client_request request,
                                uint32_t attempt_timeout_ms, enum mesh_distcc_attempt attempt,
                                uint8_t **resp_wire_out,
                                size_t *resp_wire_len_out)
{
    int64_t t0 = platform_time_monotonic_ms();
    struct mesh_distcc_remote_result res;
    const struct vcs_dist_wire_req *req = request.req;
    bool ok = mesh_distcc_compile_remote_impl(peer_pk, request, attempt_timeout_ms,
                                               attempt, &res);
    int64_t dt = platform_time_monotonic_ms() - t0;
    uint64_t elapsed_ms = dt > 0 ? (uint64_t)dt : 1u;
    bool done = false;
    size_t obj_len = 0;
    uint64_t remote_ms = 0;
    if (ok && res.status == VCS_DIST_STATUS_OK && res.exit_code == 0 &&
        res.obj_len > 0 && (!request.proof_peer || res.elapsed_ms > 0)) {
        done = distcc_ipc_encode_ok(&res, resp_wire_out, resp_wire_len_out);
        if (done) {
            obj_len = res.obj_len;
            remote_ms = res.elapsed_ms;
        }
    } else if (res.status == VCS_DIST_STATUS_TOOLCHAIN_MISMATCH) {
        mesh_distcc_record_quarantine(peer_pk, req->toolchain_fp);
    } else if (!mesh_distcc_ipc_is_stopping() &&
               distcc_ipc_error_needs_cooldown(res.error)) {
        distcc_ipc_peer_record_cooldown(peer_pk);
    }
    distcc_ipc_peer_end(peer_pk, done, elapsed_ms, obj_len);
    if (done) {
        (void)distcc_ipc_record_shadow(peer_pk, req->preproc_len, obj_len,
                                       elapsed_ms, remote_ms, 0u, NULL);
    }
    mesh_distcc_remote_result_free(&res);
    return done;
}

static uint32_t distcc_ipc_attempt_budget_ms(int64_t remaining_ms,
                                             uint32_t peer_cap)
{
    if (remaining_ms <= 0)
        return 0;
    return (remaining_ms < (int64_t)peer_cap) ? (uint32_t)remaining_ms : peer_cap;
}

static bool distcc_ipc_wait_for_probe(int64_t deadline_ms)
{
#if !defined(_WIN32)
    uint32_t wait_ms = distcc_ipc_attempt_budget_ms(
        deadline_ms - platform_time_monotonic_ms(), DISTCC_IPC_PROBE_RECHECK_MS);
    if (wait_ms > 0 && !mesh_distcc_ipc_is_stopping()) {
        int rc = poll(NULL, 0, (int)wait_ms);
        return rc == 0 || (rc < 0 && errno == EINTR);
    }
#else
    (void)deadline_ms; /* Windows has no AF_UNIX distcc IPC worker. */
#endif
    return false;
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

struct distcc_ipc_schedule {
    const uint8_t *affinity_key;
    int64_t deadline_ms;
    size_t preproc_len;
    uint32_t ticket;
    uint32_t peer_cap;
    enum distcc_ipc_policy policy;
    enum mesh_distcc_attempt attempt;
    bool calibration_checked;
    bool tried_any;
    bool skipped_any;
};

/* Called under g_cd_mu after filtering and reserving. Spend the allowance
 * before releasing the lock so simultaneous requests cannot share it. */
static uint32_t distcc_ipc_select_attempt(const uint8_t pk[32], int64_t now_ms,
                                          struct distcc_ipc_schedule *schedule,
                                          uint32_t budget)
{
    struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, false, now_ms);
    int64_t now = distcc_ipc_busy_now(now_ms);
    schedule->attempt = MESH_DISTCC_RESERVED;
    if (!slot || slot->busy_until_ms <= now)
        return budget;
    schedule->attempt = MESH_DISTCC_CACHE_ONLY;
    slot->next_cache_ms = now > INT64_MAX - DISTCC_IPC_CACHE_INTERVAL_MS
        ? INT64_MAX : now + DISTCC_IPC_CACHE_INTERVAL_MS;
    return budget < DISTCC_IPC_CACHE_TIMEOUT_MS ? budget : DISTCC_IPC_CACHE_TIMEOUT_MS;
}

/* A successful remote stream otherwise never generates a local observation.
 * Count once per request and bucket, independent of peer count and retry order.
 * Leave cache opportunities and periodic remote probes alone. */
static bool distcc_ipc_sample_local_locked(const uint8_t peers[][32], size_t count,
                                            struct distcc_ipc_schedule *schedule,
                                            int64_t now_ms)
{
    if (!count || schedule->policy != DISTCC_AUTO || schedule->calibration_checked ||
        schedule->ticket % DISTCC_IPC_ADAPTIVE_PROBE_EVERY == 0)
        return false;
    schedule->calibration_checked = true;
    size_t bi = distcc_ipc_size_bucket(schedule->preproc_len);
    struct distcc_ipc_local_bucket *local = &g_local_buckets[bi];
    if (local->samples >= DISTCC_IPC_ADAPTIVE_MIN_SAMPLES)
        return false;
    for (size_t i = 0; i < count; ++i) {
        const struct distcc_ipc_peer_perf *peer =
            distcc_ipc_perf_find_locked(peers[i], false, 0);
        if (i == 0 && (!peer || peer->buckets[bi].cold_samples <
                                  DISTCC_IPC_ADAPTIVE_MIN_SAMPLES))
            return false;
        if (peer && peer->buckets[bi].hit_ewma_pct >= 50u)
            return false;
        const struct distcc_ipc_cooldown_slot *busy =
            distcc_ipc_cooldown_find_locked(peers[i], false, now_ms);
        if (busy && busy->busy_until_ms > distcc_ipc_busy_now(now_ms))
            return false;
    }
    return ++local->eligible_requests % DISTCC_IPC_LOCAL_SAMPLE_EVERY == 0;
}

static uint32_t distcc_ipc_reserve_next(uint8_t peers[][32], size_t *count_io,
                                       size_t *step, bool *probe_pending,
                                       const uint8_t toolchain_fp[32],
                                       struct distcc_ipc_schedule *schedule)
{
    const bool affinity = schedule->affinity_key != NULL;
    /* Filter, rank, and reserve under one lock acquisition so cooldown, busy,
     * quarantine, and perf-slot exhaustion cannot race peer selection. */
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    int64_t now_ms = platform_time_monotonic_ms();
    size_t kept = distcc_ipc_filter_peers_locked(
        peers + *step, *count_io - *step, toolchain_fp, now_ms, schedule->affinity_key);
    *count_io = *step + kept;
    distcc_ipc_order_peers_affinity(peers + *step, kept, schedule->ticket,
                                    schedule->affinity_key,
                                    affinity && !schedule->tried_any);
    if (distcc_ipc_sample_local_locked(peers + *step, kept, schedule, now_ms)) {
        zcl_mutex_unlock(&g_cd_mu);
        return 0;
    }
    uint32_t attempt_ms = 0;
    for (; *step < *count_io; (*step)++) {
        now_ms = platform_time_monotonic_ms();
        if (!distcc_ipc_adaptive_should_try_locked(
                peers[*step], schedule->preproc_len, 0u,
                schedule->ticket, now_ms, schedule->policy)) {
            schedule->skipped_any = true;
            continue;
        }
        attempt_ms = distcc_ipc_attempt_budget_ms(
            schedule->deadline_ms - now_ms, schedule->peer_cap);
        if (attempt_ms == 0)
            break;
        if (distcc_ipc_peer_begin_locked(peers[*step], now_ms, affinity)) {
            attempt_ms = distcc_ipc_select_attempt(peers[*step], now_ms,
                                                   schedule, attempt_ms);
            break;
        }
        *probe_pending = true;
        attempt_ms = 0;
    }
    zcl_mutex_unlock(&g_cd_mu);
    return attempt_ms;
}

#ifdef ZCL_TESTING
bool mesh_distcc_test_ipc_reserve(const uint8_t peer_pk[32], size_t bytes,
                                  uint32_t ticket, const char *value, bool verified)
{
    uint8_t peers[1][32], fp[32] = {1}, key[32] = {2};
    memcpy(peers[0], peer_pk, 32);
    struct distcc_ipc_schedule schedule = {
        .affinity_key = key,
        .deadline_ms = platform_time_monotonic_ms() + 1000,
        .preproc_len = bytes,
        .ticket = ticket,
        .peer_cap = 1000u,
        .policy = distcc_ipc_policy(value, verified),
    };
    size_t count = 1, step = 0;
    bool pending = false;
    if (!distcc_ipc_reserve_next(peers, &count, &step, &pending, fp, &schedule))
        return false;
    distcc_ipc_peer_end(peer_pk, true, 1, 4096);
    return true;
}
#endif

static bool distcc_ipc_run_schedule(
    struct mesh_distcc_client_request request,
    uint8_t peers[][32], size_t count,
    struct distcc_ipc_schedule *schedule,
    uint8_t **resp_wire_out,
    size_t *resp_wire_len_out)
{
    size_t step = 0;
    while (step < count) {
        if (mesh_distcc_ipc_is_stopping())
            return false;
        size_t first = step;
        bool probe_pending = false;
        uint32_t attempt_ms = distcc_ipc_reserve_next(
            peers, &count, &step, &probe_pending, request.req->toolchain_fp, schedule);
        /* Recheck pending probes in short intervals so both the request
         * deadline and IPC shutdown can interrupt the wait. */
        if (attempt_ms == 0) {
            if (!probe_pending || !distcc_ipc_wait_for_probe(schedule->deadline_ms))
                break;
            step = first;
            continue;
        }
        schedule->tried_any = true;
        if (distcc_ipc_try_peer(peers[step], request, attempt_ms, schedule->attempt,
                                resp_wire_out, resp_wire_len_out))
            return true;
        step++;
    }
    if (schedule->skipped_any && !schedule->tried_any)
        atomic_fetch_add_explicit(&g_ipc_stat_skipped_local, 1u,
                                  memory_order_relaxed);
    return false;
}

bool mesh_distcc_daemon_ipc_dispatch_until(
    struct mesh_distcc_client_request request,
    int64_t deadline_ms,
    uint8_t **resp_wire_out,
    size_t *resp_wire_len_out,
    void *ctx)
{
    struct boot_svc_ctx *svc = ctx ? ctx : mesh_distcc_service_ctx();
    const struct vcs_dist_wire_req *req = request.req;
    if (!distcc_ipc_dispatch_valid(req, resp_wire_out, resp_wire_len_out, svc))
        return false;

    uint8_t key[32];
    const uint8_t *identity = distcc_ipc_affinity_key(req, key) ? key : NULL;
    uint8_t peers[DISTCC_IPC_MAX_PEERS][32];
    size_t count = request.proof_peer
        ? distcc_ipc_collect_proof_peer(svc, request.proof_peer, req->toolchain_fp,
                                        peers, identity)
        : distcc_ipc_collect_peers(svc, req->toolchain_fp,
                                   peers, DISTCC_IPC_MAX_PEERS, identity);
    if (count == 0)
        return false;

    uint32_t peer_cap = mesh_distcc_ipc_peer_timeout_ms();
    if (count == 1u && peer_cap <= (UINT32_MAX / 2u))
        peer_cap *= 2u;

    struct distcc_ipc_schedule schedule = {
        .affinity_key = identity,
        .deadline_ms = deadline_ms,
        .preproc_len = req->preproc_len,
        .ticket = atomic_fetch_add(&g_ipc_rr_cursor, 1u),
        .peer_cap = peer_cap,
        .policy = request.proof_peer ? DISTCC_ALWAYS_TRY
            : distcc_ipc_policy(getenv("ZCL_DISTCC_ADAPTIVE"),
                                getenv("ZCC_VERIFIED") != NULL),
    };
    return distcc_ipc_run_schedule(request, peers, count, &schedule,
                                   resp_wire_out, resp_wire_len_out);
}

bool mesh_distcc_daemon_ipc_handler(const struct vcs_dist_wire_req *req,
                                    uint8_t **resp_wire_out,
                                    size_t *resp_wire_len_out,
                                    void *ctx)
{
    int64_t deadline_ms = platform_time_monotonic_ms() +
                          (int64_t)mesh_distcc_ipc_total_budget_ms();
    const struct mesh_distcc_client_request request = { .req = req };
    return mesh_distcc_daemon_ipc_dispatch_until(
        request, deadline_ms, resp_wire_out, resp_wire_len_out, ctx);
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

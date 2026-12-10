/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: live daemon AF_UNIX distcc.sock startup and bounded-deadline
 * peer-selecting IPC dispatcher across connected paired Noise peers. */

#include "mesh_distcc_internal.h"
#include "boot_mesh_status_internal.h"

#include "base/safe_alloc.h"
#include "config/boot_internal.h"
#include "config/mesh_relay.h"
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
#define DISTCC_IPC_PERF_CAP 32u
#define DISTCC_IPC_COOLDOWN_MIN_MS 1000
#define DISTCC_IPC_COOLDOWN_MAX_MS 30000
#define DISTCC_IPC_BUSY_INITIAL_MS 500u
#define DISTCC_IPC_BUSY_MAX_MS 4000u
#define DISTCC_IPC_SUN_PATH_LIMIT 104u
#define DISTCC_IPC_MAX_EWMA_MS 60000u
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
};

struct distcc_ipc_bucket_perf {
    uint64_t compile_ewma_ms;
    uint64_t net_ewma_ms;
    uint64_t obj_ewma_bytes;
    uint64_t hit_ewma_pct;
    uint64_t samples;
};

struct distcc_ipc_local_bucket {
    uint64_t compile_ewma_ms;
    uint64_t samples;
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

static bool distcc_ipc_peer_cooling_down(const uint8_t pk[32], int64_t now_ms)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    const struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, false, now_ms);
    bool hot = slot && slot->failure_until_ms > now_ms;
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
    int64_t now_ms = platform_time_monotonic_ms();
    struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, false, now_ms);
    bool cooling = slot && slot->busy_until_ms > distcc_ipc_busy_now(now_ms);
    if (slot && !cooling && slot->busy_until_ms != 0) {
        slot->busy_expired_at_ms = slot->busy_until_ms;
        slot->busy_until_ms = 0;
    }
    zcl_mutex_unlock(&g_cd_mu);
    if (cooling)
        atomic_fetch_add_explicit(&g_ipc_stat_skipped_busy, 1u,
                                  memory_order_relaxed);
    return cooling;
}

void mesh_distcc_peer_record_busy_result(const uint8_t pk[32], bool busy)
{
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    int64_t now_ms = platform_time_monotonic_ms();
    struct distcc_ipc_cooldown_slot *slot =
        distcc_ipc_cooldown_find_locked(pk, busy, now_ms);
    if (!slot) {
        zcl_mutex_unlock(&g_cd_mu);
        return;
    }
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
                                     const uint8_t seen[][32], size_t seen_n,
                                     bool allow_relay)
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
    if (boot_mesh_observe_session_peer(nm, pk) == BOOT_MESH_SESSION_LIVE)
        return true;
    return allow_relay && mesh_relay_has_relay_peer(pk);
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
    /* Pass 0: direct/Tor live peers; Pass 1: 1-hop relay-reachable peers. */
    for (int pass = 0; pass < 2 && found < cap; pass++) {
        bool allow_relay = (pass == 1);
        for (int i = 0; i < count && found < cap; i++) {
            if (!distcc_ipc_peer_eligible(nm, &rows[i], now_unix, now_mono_ms,
                                          toolchain_fp, out_peers, found,
                                          allow_relay))
                continue;
            memcpy(out_peers[found], rows[i].peer_noise_pubkey, 32);
            found++;
        }
    }
    free(rows);

    size_t ready = 0;
    for (size_t i = 0; i < found; i++) {
        if (mesh_distcc_peer_skip_busy(out_peers[i]))
            continue;
        if (ready != i)
            memcpy(out_peers[ready], out_peers[i], 32);
        ready++;
    }
    return ready;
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

static void distcc_ipc_peer_begin(const uint8_t pk[32])
{
    int64_t now_ms = platform_time_monotonic_ms();
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(pk, true, now_ms);
    if (slot) {
        slot->inflight++;
        slot->last_ms = now_ms;
    }
    uint32_t cur =
        atomic_load_explicit(&g_ipc_stat_inflight, memory_order_relaxed);
    atomic_store_explicit(&g_ipc_stat_inflight, cur + 1u, memory_order_relaxed);
    zcl_mutex_unlock(&g_cd_mu);
    atomic_fetch_add_explicit(&g_ipc_stat_dispatched, 1u, memory_order_relaxed);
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

static uint64_t distcc_ipc_peer_score_locked(const uint8_t pk[32])
{
    struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(pk, false, 0);
    /* Optimistic single-probe: an idle unmeasured peer scores 0 so newly
     * joined workers are probed once immediately, while a second concurrent TU
     * avoids piling onto an unverified peer before probe #1 completes. */
    if (!slot)
        return 0;
    if (slot->ewma_ms == 0)
        return (uint64_t)slot->inflight * 100u;
    uint64_t load = (uint64_t)slot->inflight + 1u;
    return load * slot->ewma_ms;
}

static void distcc_ipc_order_peers(uint8_t peers[][32], size_t count,
                                   uint32_t ticket)
{
    if (count < 2u || count > DISTCC_IPC_MAX_PEERS)
        return;
    uint8_t rot[DISTCC_IPC_MAX_PEERS][32];
    size_t start = (size_t)(ticket % (uint32_t)count);
    for (size_t i = 0; i < count; i++)
        memcpy(rot[i], peers[(start + i) % count], 32);

    uint64_t scores[DISTCC_IPC_MAX_PEERS];
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    for (size_t i = 0; i < count; i++)
        scores[i] = distcc_ipc_peer_score_locked(rot[i]);
    zcl_mutex_unlock(&g_cd_mu);

    for (size_t i = 1; i < count; i++) {
        uint64_t key_s = scores[i];
        uint8_t key_p[32];
        memcpy(key_p, rot[i], 32);
        size_t j = i;
        while (j > 0 && scores[j - 1] > key_s) {
            scores[j] = scores[j - 1];
            memcpy(rot[j], rot[j - 1], 32);
            j--;
        }
        scores[j] = key_s;
        memcpy(rot[j], key_p, 32);
    }
    memcpy(peers, rot, count * 32u);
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
#define DISTCC_IPC_LOCAL_ACTIVE_TTL_MS INT64_C(5000)

static bool distcc_ipc_adaptive_enabled(void)
{
    if (getenv("ZCC_VERIFIED") != NULL)
        return false;
    const char *v = getenv("ZCL_DISTCC_ADAPTIVE");
    return v != NULL && strcmp(v, "1") == 0;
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

static bool distcc_ipc_adaptive_should_try(const uint8_t peer_pk[32],
                                           size_t preproc_bytes,
                                           uint32_t local_qdepth,
                                           uint32_t ticket)
{
    if ((ticket % DISTCC_IPC_ADAPTIVE_PROBE_EVERY) == 0u)
        return true;
    int64_t now_ms = platform_time_monotonic_ms();
    distcc_ipc_cd_init();
    zcl_mutex_lock(&g_cd_mu);
    if (g_local_active_hint > local_qdepth && g_local_active_ms > 0 &&
        now_ms - g_local_active_ms <= DISTCC_IPC_LOCAL_ACTIVE_TTL_MS)
        local_qdepth = g_local_active_hint;
    const struct distcc_ipc_peer_perf *slot =
        distcc_ipc_perf_find_locked(peer_pk, false, 0);
    bool should = true;
    if (slot && slot->net_bps_ewma > 0) {
        size_t bi = distcc_ipc_size_bucket(preproc_bytes);
        const struct distcc_ipc_bucket_perf *b = &slot->buckets[bi];
        if (b->samples >= DISTCC_IPC_ADAPTIVE_MIN_SAMPLES)
            (void)distcc_ipc_shadow_eval_locked(
                slot, b, bi, preproc_bytes, local_qdepth, &should);
    }
    zcl_mutex_unlock(&g_cd_mu);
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
    if (!is_hit)
        b->compile_ewma_ms = distcc_ipc_ewma_u64(b->compile_ewma_ms, comp_ms);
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
            slot, b, bidx, preproc_bytes, local_queue_depth, &would_offload);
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
    mesh_distcc_peer_record_busy_result(pk, busy);
}

void mesh_distcc_test_ipc_peer_begin(const uint8_t peer_pk[32])
{
    distcc_ipc_peer_begin(peer_pk);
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
    distcc_ipc_order_peers(peers, count, ticket);
}

bool mesh_distcc_test_ipc_adaptive_should_try(const uint8_t peer_pk[32],
                                              size_t preproc_bytes,
                                              uint32_t local_queue_depth,
                                              uint32_t ticket)
{
    return distcc_ipc_adaptive_should_try(peer_pk, preproc_bytes,
                                          local_queue_depth, ticket);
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
                                const struct vcs_dist_wire_req *req,
                                uint32_t attempt_timeout_ms,
                                uint8_t **resp_wire_out,
                                size_t *resp_wire_len_out)
{
    if (mesh_distcc_peer_is_quarantined(peer_pk, req->toolchain_fp))
        return false;
    distcc_ipc_peer_begin(peer_pk);
    int64_t t0 = platform_time_monotonic_ms();
    struct mesh_distcc_remote_result res;
    bool ok = mesh_distcc_compile_remote_impl(peer_pk, req, attempt_timeout_ms,
                                               false, &res);
    int64_t dt = platform_time_monotonic_ms() - t0;
    uint64_t elapsed_ms = dt > 0 ? (uint64_t)dt : 1u;
    bool done = false;
    size_t obj_len = 0;
    uint64_t remote_ms = 0;
    if (ok && res.status == VCS_DIST_STATUS_OK && res.exit_code == 0 &&
        res.obj_len > 0) {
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
        uint32_t qdepth =
            atomic_load_explicit(&g_ipc_stat_inflight, memory_order_relaxed);
        (void)distcc_ipc_record_shadow(peer_pk, req->preproc_len, obj_len,
                                       elapsed_ms, remote_ms, qdepth, NULL);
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
    distcc_ipc_order_peers(peers, count, ticket);
    bool adaptive = distcc_ipc_adaptive_enabled();
    uint32_t local_qdepth =
        atomic_load_explicit(&g_ipc_stat_inflight, memory_order_relaxed);
    bool skipped_any = false;
    bool tried_any = false;
    for (size_t step = 0; step < count; step++) {
        if (mesh_distcc_ipc_is_stopping())
            return false;
        if (mesh_distcc_peer_skip_busy(peers[step]))
            continue;
        if (adaptive && !distcc_ipc_adaptive_should_try(
                            peers[step], req->preproc_len, local_qdepth,
                            ticket)) {
            skipped_any = true;
            continue;
        }
        uint32_t attempt_ms =
            distcc_ipc_attempt_budget_ms(deadline_ms, peer_cap);
        if (attempt_ms == 0)
            return false;
        tried_any = true;
        if (distcc_ipc_try_peer(peers[step], req, attempt_ms,
                                resp_wire_out, resp_wire_len_out))
            return true;
    }
    if (skipped_any && !tried_any)
        atomic_fetch_add_explicit(&g_ipc_stat_skipped_local, 1u,
                                  memory_order_relaxed);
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

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Lease table behind boot_zcode_swarm_discovery_tick(): one DHT record
 * discovery per stalled package root, retried with capped exponential
 * backoff, its completed route applied back into the swarm engine as
 * verified provider evidence. The same tick finishes routed carrier
 * fetches (boot_zcode_package_import_tick). See the header for the
 * contract. */

#include "config/boot_zcode_swarm_dht.h"

#include "config/boot_zcode_dht.h"
#include "net/netbase.h"
#include "platform/time_compat.h"
#include "vcs/package_swarm_node.h"
#include "vcs/zcode_dht_msgs.h"
#include "vcs/zcode_dht_service.h"

#include <stddef.h>
#include <string.h>

/* Half of the DHT service's own operation slots: normal record traffic
 * keeps room even while every swarm download is stalled at once. */
#define SWARM_DISCOVERY_MAX_LEASES 4u
#define SWARM_DISCOVERY_MAX_ROOTS VCS_SWARM_MAX_DOWNLOADS

/* Backoff ladder for terminal-but-unhelpful outcomes (no usable route,
 * discovery rejected). Short start: providers often enroll within one
 * membership-sync period. */
#define SWARM_DISCOVERY_RETRY_MIN_S 15u
#define SWARM_DISCOVERY_RETRY_CAP_S 1800u
/* Providers known to the record store but not yet enrolled as swarm
 * peers: retry inside one membership-sync horizon, without counting a
 * failed attempt. */
#define SWARM_DISCOVERY_ENROLL_WAIT_S 15u
/* Poll gate once a discovery is in flight. */
#define SWARM_DISCOVERY_POLL_PERIOD_S 1u

enum swarm_discovery_state {
    LEASE_RECHECK = 0,
    LEASE_DISCOVERING,
    LEASE_RETRY, /* parked until next_mono; begin() again after */
};

struct swarm_discovery_lease {
    bool used;
    uint8_t root[32];
    enum swarm_discovery_state state;
    uint64_t operation_id;
    uint64_t generation;
    uint64_t attempts;
    uint64_t next_mono; /* poll gate when DISCOVERING, retry gate else */
};

static struct swarm_discovery_lease s_leases[SWARM_DISCOVERY_MAX_ROOTS];

static const struct boot_zcode_swarm_dht_ops *s_ops;
static uint64_t s_last_wall, s_last_mono;

/* Same pair, and same intent, as dht_now() in boot_zcode_dht.c — that
 * file sits at the size ceiling, so this derivation lives here instead
 * of being exported. The values only gate lease bookkeeping; the DHT
 * adapters re-read time internally where it matters. */
static uint64_t swarm_dht_now_mono(void)
{
    return (uint64_t)(platform_time_monotonic_ms() / 1000);
}

static void swarm_dht_now(struct vcs_zcode_dht_time *out)
{
    out->wall_unix = (uint64_t)platform_time_wall_time_t();
    out->monotonic_s = swarm_dht_now_mono();
}

/* ── production adapters ──────────────────────────────────────────── */

static bool prod_begin(void *ctx, const uint8_t root[32], uint64_t now_mono,
                       uint64_t *operation_id, uint64_t *generation)
{
    (void)ctx;
    struct vcs_zcode_dht_time now;
    swarm_dht_now(&now);
    now.monotonic_s = now_mono; /* tests drive the lane clock */
    struct vcs_zcode_dht_record_selector selector = {
        .kind = VCS_ZCODE_DHT_RECORD_PROVIDER};
    memcpy(selector.root, root, 32);
    return boot_zcode_dht_record_discovery_begin(&selector, now,
                                                 operation_id, generation);
}

static int prod_poll(void *ctx, uint64_t operation_id, uint64_t generation,
                     uint64_t now_mono)
{
    (void)ctx;
    struct vcs_zcode_dht_time now;
    swarm_dht_now(&now);
    now.monotonic_s = now_mono;
    struct vcs_zcode_dht_record_discovery_result out;
    memset(&out, 0, sizeof(out));
    if (!boot_zcode_dht_record_discovery_poll(operation_id, generation, now,
                                              &out))
        return VCS_ZCODE_DHT_RECORD_OPERATION_REJECTED;
    return (int)out.state;
}

static bool prod_route(void *ctx, const uint8_t root[32], uint64_t now_mono,
                       uint64_t *known_peer_ids, uint64_t *expires_at,
                       size_t max, size_t *count_out)
{
    (void)ctx;
    (void)now_mono;
    struct vcs_zcode_dht_record_selector selector = {
        .kind = VCS_ZCODE_DHT_RECORD_PROVIDER};
    memcpy(selector.root, root, 32);
    struct vcs_zcode_dht_provider_route route;
    memset(&route, 0, sizeof(route));
    uint64_t wall_now = (uint64_t)platform_time_wall_time_t();
    if (!boot_zcode_dht_provider_route(wall_now, &selector, &route))
        return false;
    if (route.authenticated_count > max || route.authenticated_count > VCS_ZCODE_DHT_K)
        return false;
    *count_out = route.authenticated_count;
    memcpy(known_peer_ids, route.peer_ids, *count_out * sizeof(*known_peer_ids));
    memcpy(expires_at, route.expires_at, *count_out * sizeof(*expires_at));
    return true;
}

static const struct boot_zcode_swarm_dht_ops g_prod_ops = {
    .ctx = NULL,
    .begin = prod_begin,
    .poll = prod_poll,
    .route = prod_route,
    .poll_consumes = true,
};

void boot_zcode_swarm_dht_test_install(
    const struct boot_zcode_swarm_dht_ops *ops)
{
    s_ops = ops;
    s_last_wall = s_last_mono = 0;
    memset(s_leases, 0, sizeof(s_leases));
}

/* ── lane ─────────────────────────────────────────────────────────── */

static uint64_t retry_delay(uint64_t attempts)
{
    uint64_t delay =
        SWARM_DISCOVERY_RETRY_MIN_S << (attempts > 7u ? 7u : attempts);
    return delay > SWARM_DISCOVERY_RETRY_CAP_S ? SWARM_DISCOVERY_RETRY_CAP_S
                                               : delay;
}

static bool root_known(const uint8_t roots[][32], size_t n,
                       const uint8_t root[32])
{
    for (size_t i = 0; i < n; i++)
        if (memcmp(roots[i], root, 32) == 0)
            return true;
    return false;
}

static struct swarm_discovery_lease *lease_for(const uint8_t root[32])
{
    for (size_t i = 0; i < SWARM_DISCOVERY_MAX_ROOTS; i++)
        if (s_leases[i].used && memcmp(s_leases[i].root, root, 32) == 0)
            return &s_leases[i];
    return NULL;
}

/* Apply a completed route to the global engine. Only enrolled peers get
 * an offer here: enrollment rides the ordinary membership sync, and an
 * ENROLL_WAIT re-poll re-runs the route once those sessions show up.
 * Offers are idempotent by design. */
static size_t apply_route(const uint8_t root[32], uint64_t *ids,
                          const uint64_t *expires_at, size_t count)
{
    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    if (!engine)
        return 0;
    if (count > VCS_ZCODE_DHT_K)
        return 0;
    uint64_t now = s_last_wall;
    size_t offered = 0;
    for (size_t i = 0; i < count; i++) {
        if (!ids[i] || expires_at[i] <= now ||
            !vcs_swarm_engine_peer_known(engine, ids[i]))
            continue;
        /* One offer per session. An expired duplicate must not mask a
         * fresh one. Preserve the longest remaining verified window. */
        uint64_t expiry = expires_at[i];
        for (size_t j = i + 1; j < count; j++) {
            if (ids[j] != ids[i])
                continue;
            if (expires_at[j] > expiry)
                expiry = expires_at[j];
            ids[j] = 0;
        }
        if (expiry - now > VCS_ZCODE_DHT_PROVIDER_MAX_SECONDS)
            expiry = now + VCS_ZCODE_DHT_PROVIDER_MAX_SECONDS;
        if (vcs_swarm_engine_peer_offer(engine, ids[i], root, expiry, now))
            offered++;
    }
    if (offered > 0)
        vcs_swarm_engine_schedule_ready(engine, (int64_t)(now / 86400u), now);
    return offered;
}

/* Reap leases whose root left the work list (completed, failed, or
 * newly advertised by anyone). The cancel cannot wait for a grace:
 * polls stop for absent roots, so every unpolled second of grace is
 * one more second a discovery slot sits stranded for the whole lane.
 * Advertisements persist, so the root does not flicker back and the
 * old flapping worry bought nothing worth eight slots' silence. */
static void reap_absent_leases(const uint8_t roots[][32], size_t stalled)
{
    for (size_t i = 0; i < SWARM_DISCOVERY_MAX_ROOTS; i++) {
        struct swarm_discovery_lease *lease = &s_leases[i];
        if (!lease->used ||
            root_known(roots, stalled, lease->root))
            continue;
        /* Free the DHT operation slot with the lease so an adopted root
         * hands its capacity to the next waiting demand at once. */
        if (lease->state == LEASE_DISCOVERING && s_ops == &g_prod_ops)
            boot_zcode_dht_record_discovery_cancel(lease->operation_id,
                                                   lease->generation);
        lease->used = false;
    }
}

/* Leases currently holding one of the discovery slots. */
static size_t count_discovering_leases(void)
{
    size_t active = 0;
    for (size_t i = 0; i < SWARM_DISCOVERY_MAX_ROOTS; i++)
        active +=
            s_leases[i].used && s_leases[i].state == LEASE_DISCOVERING;
    return active;
}

/* Flip a lease into DISCOVERING and fire its begin() adapter. Returns
 * the adapter's own begin() result; the caller parks the lease on a
 * false return. */
static bool lease_start_discovery(struct swarm_discovery_lease *lease,
                                  uint64_t now_mono)
{
    lease->state = LEASE_RETRY;
    if (!s_ops->begin(s_ops->ctx, lease->root, now_mono,
                      &lease->operation_id, &lease->generation))
        return false;
    lease->state = LEASE_DISCOVERING;
    lease->next_mono = now_mono;
    return true;
}

/* Take a root with no lease yet into a free slot and start discovery. */
static void adopt_root_for_discovery(const uint8_t root[32],
                                     uint64_t now_mono, size_t *active)
{
    if (*active >= SWARM_DISCOVERY_MAX_LEASES)
        return; /* honest cap: existing work advances first */
    struct swarm_discovery_lease *fresh = NULL;
    for (size_t i = 0; i < SWARM_DISCOVERY_MAX_ROOTS && !fresh; i++)
        if (!s_leases[i].used)
            fresh = &s_leases[i];
    if (!fresh)
        return;
    fresh->used = true;
    memcpy(fresh->root, root, 32);
    fresh->attempts = 0;
    if (!lease_start_discovery(fresh, now_mono)) {
        fresh->state = LEASE_RETRY;
        fresh->next_mono =
            now_mono + retry_delay(fresh->attempts++);
    } else {
        (*active)++;
    }
}

/* Advance one DISCOVERING lease by a single poll: gate on the poll
 * period, then park on retry or apply the completed route. */
static void poll_discovering_lease(struct swarm_discovery_lease *lease,
                                   uint64_t now_mono, size_t *active)
{
    if (now_mono < lease->next_mono)
        return;
    bool recheck = lease->state == LEASE_RECHECK;
    lease->next_mono = now_mono + SWARM_DISCOVERY_POLL_PERIOD_S;
    int state = VCS_ZCODE_DHT_RECORD_OPERATION_COMPLETE;
    if (!recheck || !s_ops->poll_consumes)
        state = s_ops->poll(s_ops->ctx, lease->operation_id,
                            lease->generation, now_mono);
    if (state == VCS_ZCODE_DHT_RECORD_OPERATION_PENDING)
        return;
    if (!recheck)
        (*active)--;
    lease->state = LEASE_RETRY;
    lease->next_mono = now_mono + retry_delay(lease->attempts++);
    if (state != VCS_ZCODE_DHT_RECORD_OPERATION_COMPLETE)
        return;
    uint64_t ids[VCS_ZCODE_DHT_K] = {0}, expires_at[VCS_ZCODE_DHT_K] = {0};
    size_t count = 0;
    if (s_ops->route(s_ops->ctx, lease->root, now_mono, ids, expires_at,
                     VCS_ZCODE_DHT_K, &count) &&
        apply_route(lease->root, ids, expires_at, count)) {
        /* If all offers vanish before the next tick, restart immediately. */
        lease->used = false;
    } else if (!recheck) {
        lease->state = LEASE_RECHECK;
        lease->next_mono = now_mono + SWARM_DISCOVERY_ENROLL_WAIT_S;
    }
}

/* Restart a parked RETRY lease once its backoff has expired and a
 * discovery slot is free. */
static void retry_lease_when_due(struct swarm_discovery_lease *lease,
                                 uint64_t now_mono, size_t *active)
{
    if (now_mono < lease->next_mono ||
        *active >= SWARM_DISCOVERY_MAX_LEASES)
        return;
    if (!lease_start_discovery(lease, now_mono)) {
        lease->next_mono =
            now_mono + retry_delay(lease->attempts++);
    } else {
        (*active)++;
    }
}

void boot_zcode_swarm_discovery_tick(uint64_t now_mono)
{
    if (!s_ops)
        s_ops = &g_prod_ops;
    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    if (!engine)
        return;

    uint8_t roots[SWARM_DISCOVERY_MAX_ROOTS][32];
    uint64_t wall = s_ops->wall_now ? s_ops->wall_now(s_ops->ctx)
                                    : (uint64_t)platform_time_wall_time_t();
    if (now_mono < s_last_mono)
        reap_absent_leases(NULL, 0);
    s_last_mono = now_mono;
    /* The provider adapter can enqueue IPv4/IPv6 reachability before it
     * returns opaque session IDs. No endpoint classification is available
     * here, so refuse discovery before that side effect in onion mode. */
    if (netbase_onlynet_onion() || !wall || wall > INT64_MAX || wall < s_last_wall) {
        reap_absent_leases(NULL, 0);
        (void)boot_zcode_package_import_tick(engine);
        return;
    }
    s_last_wall = wall;
    size_t stalled =
        vcs_swarm_engine_unadvertised_roots(engine, roots,
                                            SWARM_DISCOVERY_MAX_ROOTS);

    reap_absent_leases(roots, stalled);

    size_t active = count_discovering_leases();

    for (size_t r = 0; r < stalled; r++) {
        struct swarm_discovery_lease *lease = lease_for(roots[r]);
        if (!lease) {
            adopt_root_for_discovery(roots[r], now_mono, &active);
            continue;
        }

        switch (lease->state) {
        case LEASE_RECHECK:
        case LEASE_DISCOVERING:
            poll_discovering_lease(lease, now_mono, &active);
            break;
        case LEASE_RETRY:
            retry_lease_when_due(lease, now_mono, &active);
            break;
        }
    }
    /* The other half of a routed fetch: once the carrier is whole, the
     * signed package inside it is reconstructed here instead of waiting
     * for the caller to ask again. CAS-only, inert, same checks as the
     * request path. */
    (void)boot_zcode_package_import_tick(engine);
}

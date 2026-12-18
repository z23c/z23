/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Download scheduling and roots of in-flight downloads nobody advertises.
 * The latter feed the discovery
 * fallback's work list: a download can only stall here — every other
 * scheduler state has a named exit — so these are exactly the roots a
 * DHT provider lookup could still rescue. Mirrors package_swarm_ads.c:
 * sorted, deduplicated snapshot under the engine lock. */

#include "package_swarm_priv.h"

#include "vcs/package_service.h"

#include <stdint.h>
#include <string.h>

static int root_cmp(const uint8_t a[32], const uint8_t b[32])
{
    return memcmp(a, b, 32);
}

/* Non-zero when the download is an unadvertised, provider-unrestricted
 * fetch still waiting on its manifest or chunks. */
static int root_is_stalled(const struct vcs_swarm_engine *engine,
                           const struct swarm_download *dl)
{
    if (!dl->used || dl->provider_restricted ||
        (dl->state != VCS_SWARM_DL_WANT_MANIFEST &&
         dl->state != VCS_SWARM_DL_CHUNKS))
        return 0;
    /* Zero live advertisements is the stall condition itself;
     * anything else still has scheduler moves available. */
    return advertisers_of(engine, dl) == 0;
}

/* Index of the first sorted entry not less than root, in out[0..n). */
static size_t root_lower_bound(uint8_t out[][32], size_t n,
                               const uint8_t *root)
{
    size_t lo = 0;
    size_t hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = root_cmp(out[mid], root);
        if (c < 0)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

/* Inserts root at sorted position lo, shifting out[lo..n) up by one. */
static void root_insert_at(uint8_t out[][32], size_t n, size_t lo,
                           const uint8_t *root)
{
    for (size_t j = n; j > lo; j--)
        memcpy(out[j], out[j - 1u], 32);
    memcpy(out[lo], root, 32);
}

size_t vcs_swarm_engine_unadvertised_roots(struct vcs_swarm_engine *engine,
                                           uint8_t out[][32], size_t max)
{
    if (!engine || !out || max == 0)
        return 0;
    pthread_mutex_lock(&engine->lock);
    size_t n = 0;
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        const struct swarm_download *dl = &engine->dls[i];
        if (!root_is_stalled(engine, dl))
            continue;
        const uint8_t *root = dl->root;
        size_t lo = root_lower_bound(out, n, root);
        if (lo < n && root_cmp(out[lo], root) == 0)
            continue; /* two downloads can race the same root */
        if (n >= max)
            continue; /* caller bound: report the sorted prefix only */
        root_insert_at(out, n, lo, root);
        n++;
    }
    pthread_mutex_unlock(&engine->lock);
    return n;
}

/* Playback and bulk share capacity and the provider policy. All scores are
 * local estimates from committed DATA, or conservative cold-start values. */
#define SWARM_COLD_RTT_US UINT64_C(250000)
#define SWARM_COLD_GOODPUT (UINT64_C(4) * 1024u * 1024u)
#define SWARM_MIN_SERVICE_US UINT64_C(1000)
#define SWARM_TIMEOUT_PENALTY_US UINT64_C(2000000)

uint64_t vcs_swarm_request_elapsed(const struct vcs_swarm_engine *engine,
                                   const struct swarm_req *req)
{
    return req->issued_us && engine->monotonic_us > req->issued_us
        ? engine->monotonic_us - req->issued_us : 0;
}

static uint64_t recent_penalty(const struct swarm_peer *peer, uint64_t now)
{
    uint64_t periods = (now - peer->last_timeout_us) / SWARM_TIMEOUT_US;
    return periods < 64 ? peer->timeout_penalty_us >> periods : 0;
}

void vcs_swarm_note_timeout(struct vcs_swarm_engine *engine,
                            const struct swarm_req *req)
{
    int slot = vcs_swarm_peer_slot(engine, req->peer);
    if (slot < 0 || !req->issued_us) return;
    struct swarm_peer *peer = &engine->peers[slot];
    uint64_t penalty = recent_penalty(peer, engine->monotonic_us) +
                       SWARM_TIMEOUT_PENALTY_US;
    peer->timeout_penalty_us = penalty < SWARM_TIMEOUT_US ? penalty : SWARM_TIMEOUT_US;
    peer->last_timeout_us = engine->monotonic_us;
}

/* The accounting key survives reconnects that get a fresh transport ID.
 * Reclaim expired entries only. If the table fills, identities without
 * a current entry get no hedge credit until the window rolls over. */
static struct swarm_hedge_window *hedge_window(struct vcs_swarm_engine *engine,
    const struct swarm_peer *peer, bool create)
{
    uint64_t window = engine->monotonic_us / VCS_SWARM_HEDGE_WINDOW_US;
    struct swarm_hedge_window *available = NULL;
    for (size_t i = 0; i < SWARM_HEDGE_WINDOWS; i++) {
        struct swarm_hedge_window *entry = &engine->hedge_windows[i];
        if (!entry->used || entry->window != window) {
            if (!available) available = entry;
            if (!entry->used) break;
        } else if (memcmp(entry->key, peer->key, sizeof(entry->key)) == 0) {
            return entry;
        }
    }
    if (!create || !available) return NULL;
    *available = (struct swarm_hedge_window){.window = window, .used = true};
    memcpy(available->key, peer->key, sizeof(available->key));
    return available;
}

static uint64_t ewma(uint64_t previous, uint64_t sample)
{
    return previous ? (7u * previous + sample) / 8u : sample;
}

void vcs_swarm_note_verified(struct vcs_swarm_engine *engine,
    struct swarm_peer *peer, const struct swarm_req *req, uint64_t bytes)
{
    uint64_t elapsed = vcs_swarm_request_elapsed(engine, req);
    if (elapsed) {
        uint64_t duration = elapsed < SWARM_MIN_SERVICE_US ? SWARM_MIN_SERVICE_US : elapsed;
        uint64_t rate = bytes * SWARM_US_PER_SECOND / duration;
        uint64_t rtt = duration < SWARM_TIMEOUT_US ? duration : SWARM_TIMEOUT_US;
        peer->service_rtt_us = ewma(peer->service_rtt_us, rtt);
        peer->goodput_bps = ewma(peer->goodput_bps, rate ? rate : 1u);
    }
    /* Only non-speculative verified commits fund hedges. Charge every
     * speculative WANT at issue, even if its DATA never reaches us. */
    if (engine->monotonic_us && !req->speculative) {
        struct swarm_hedge_window *budget = hedge_window(engine, peer, true);
        if (budget && UINT64_MAX - budget->verified_bytes >= bytes)
            budget->verified_bytes += bytes;
    }
}

static uint64_t peer_completion_us(const struct swarm_peer *peer,
                                    uint64_t bytes, uint64_t now)
{
    uint64_t rtt = peer->service_rtt_us ? peer->service_rtt_us : SWARM_COLD_RTT_US;
    uint64_t rate = peer->goodput_bps ? peer->goodput_bps : SWARM_COLD_GOODPUT;
    return rtt + (peer->queued_bytes + bytes) * SWARM_US_PER_SECOND / rate +
           recent_penalty(peer, now);
}

static bool allowance_denied(struct vcs_swarm_engine *engine,
    struct swarm_peer *peer, uint64_t bytes, int64_t day)
{
    int64_t week = vcs_policy_week_start(day);
    if (peer->allowance_week != week) {
        peer->allowance_week = week;
        peer->allowance_exhausted = false;
    }
    if (peer->allowance_exhausted) return true;
    uint64_t downloaded = 0;
    if (engine->book) {
        struct vcs_service_key_totals totals;
        if (vcs_service_key_totals(engine->book, peer->key, day, &totals))
            downloaded = totals.downloaded_this_week;
    }
    peer->allowance_exhausted = !vcs_policy_check_download(peer->tier, downloaded, 1).allow;
    /* Pending chunks also need room in the allowance. Manifest requests
     * retain the existing bootstrap exemption. */
    return !vcs_policy_check_download(peer->tier, downloaded,
                                     bytes + peer->queued_chunk_bytes).allow;
}

static bool failed_provider(const struct swarm_download *dl, uint32_t chunk, size_t slot)
{
    uint64_t mask = chunk == SWARM_MANIFEST_CHUNK
        ? dl->manifest_failed_mask : dl->peer_failed[chunk];
    return (mask & (UINT64_C(1) << slot)) != 0;
}

struct swarm_schedule_run {
    struct vcs_swarm_engine *engine;
    int64_t day;
    uint64_t wall;
    bool bulk_blocked;
    uint64_t deferred_bytes[2][VCS_SWARM_MAX_PEERS];
};

static bool capacity_open(const struct vcs_swarm_engine *engine,
                           const struct swarm_download *dl)
{
    return vcs_swarm_dl_inflight(dl) < SWARM_DL_INFLIGHT_MAX &&
           vcs_swarm_global_inflight(engine) < VCS_SWARM_GLOBAL_INFLIGHT_MAX &&
           engine->outq_count < VCS_SWARM_OUTBOUND_MAX;
}

struct swarm_assignment {
    uint32_t chunk;
    uint64_t bytes, deadline, alternate_of, limit, tried;
};

static bool hedge_allowed(struct vcs_swarm_engine *engine, const struct swarm_peer *peer,
                           const struct swarm_assignment *object)
{
    if (peer->id == object->alternate_of) return false;
    const struct swarm_hedge_window *budget = hedge_window(engine, peer, false);
    return budget && budget->hedge_bytes + object->bytes <= budget->verified_bytes / 20u;
}

static int best_peer(struct swarm_schedule_run *run, const struct swarm_download *dl,
                     const struct swarm_assignment *object, uint64_t *score_out)
{
    struct vcs_swarm_engine *engine = run->engine;
    uint64_t now = engine->monotonic_us;
    uint64_t best_score = object->limit;
    uint64_t *deferred = run->deferred_bytes[object->deadline != 0];
    int best = -1;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++) {
        struct swarm_peer *peer = &engine->peers[i];
        if ((object->tried & (UINT64_C(1) << i)) ||
            deferred[i] == object->bytes ||
            !vcs_swarm_peer_offers_download(dl, peer) ||
            peer->inflight >= VCS_SWARM_PEER_INFLIGHT_MAX ||
            failed_provider(dl, object->chunk, i))
            continue;
        if (object->alternate_of && !hedge_allowed(engine, peer, object)) continue;
        uint64_t score = now ? peer_completion_us(peer, object->bytes, now) : peer->inflight;
        if (score >= best_score) continue;
        best = (int)i;
        best_score = score;
    }
    *score_out = best_score;
    return best;
}

static bool quota_open(struct swarm_schedule_run *run, struct swarm_peer *peer,
                       const struct swarm_assignment *object)
{
    if (object->chunk == SWARM_MANIFEST_CHUNK)
        return !peer->allowance_exhausted ||
               peer->allowance_week != vcs_policy_week_start(run->day);
    return !allowance_denied(run->engine, peer, object->bytes, run->day);
}

static bool assign(struct swarm_schedule_run *run, struct swarm_download *dl,
    uint32_t chunk, uint64_t deadline, const struct swarm_req *primary)
{
    struct vcs_swarm_engine *engine = run->engine;
    const bool manifest = chunk == SWARM_MANIFEST_CHUNK;
    struct swarm_assignment object = {
        .chunk = chunk, .deadline = deadline, .limit = UINT64_MAX,
        .bytes = manifest ? VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES : vcs_swarm_chunk_len(dl, chunk),
    };
    const uint64_t now = engine->monotonic_us;
    if (primary) {
        /* Once a primary has exceeded its completion estimate, require
         * the alternate to finish in less than the elapsed slow tail. */
        uint64_t age = vcs_swarm_request_elapsed(engine, primary);
        if (deadline <= now || age < primary->predicted_us) return false;
        uint64_t remaining = deadline - now;
        object.limit = age < remaining ? age : remaining;
        object.alternate_of = primary->peer;
    }
    for (;;) {
        uint64_t score;
        int best = best_peer(run, dl, &object, &score);
        if (best < 0) return false;
        struct swarm_peer *peer = &engine->peers[best];
        object.tried |= UINT64_C(1) << (size_t)best;
        if (!quota_open(run, peer, &object)) continue;
        if (!vcs_swarm_issue_want(engine, dl, peer, chunk, run->wall,
                                 score, deadline != 0, primary != NULL)) {
            run->deferred_bytes[deadline != 0][best] = object.bytes;
            continue;
        }
        /* Timeout and invalid DATA charge the manifest budget once.
         * A queued request can still be cancelled by a disconnect. */
        if (primary) {
            /* best_peer already found this entry under the engine lock. */
            hedge_window(engine, peer, false)->hedge_bytes += object.bytes;
            vcs_swarm_bitmap_set(dl->hedged, chunk);
        }
        return true;
    }
}

static bool has_provider(const struct vcs_swarm_engine *engine,
                          const struct swarm_download *dl, uint32_t chunk)
{
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (vcs_swarm_peer_offers_download(dl, &engine->peers[i]) &&
            !failed_provider(dl, chunk, i))
            return true;
    return false;
}

static const char *chunk_failure(const struct vcs_swarm_engine *engine,
                                 const struct swarm_download *dl, uint32_t ads)
{
    for (size_t i = 0; i < dl->override_count; i++)
        if (dl->overrides[i].chunk >= dl->total_chunks)
            return "playback-coordinate-out-of-range";
    if (vcs_swarm_dl_inflight(dl)) return NULL;
    uint32_t unfinished = 0, exhausted = 0;
    for (uint32_t g = 0; g < dl->total_chunks; g++) {
        if (vcs_swarm_bitmap_get(dl->have, g) || vcs_swarm_schedule_expired(
                vcs_swarm_chunk_schedule(dl, g), engine->monotonic_us))
            continue;
        unfinished++;
        if (dl->chunk_attempts[g] >= VCS_SWARM_MAX_CHUNK_ATTEMPTS) exhausted++;
        else if (has_provider(engine, dl, g)) return NULL;
    }
    if (unfinished && unfinished == exhausted) return "chunk-attempts-exhausted";
    return unfinished && ads ? "no-serving-peer" : NULL;
}

static const char *manifest_failure(const struct vcs_swarm_engine *engine,
                                    const struct swarm_download *dl, uint32_t ads)
{
    if (vcs_swarm_dl_inflight(dl)) return NULL;
    if (dl->manifest_disconnects > SWARM_MANIFEST_DISCONNECT_RETRIES)
        return "manifest-disconnects-exhausted";
    if (dl->manifest_attempts >= VCS_SWARM_MAX_CHUNK_ATTEMPTS)
        return "manifest-attempts-exhausted";
    return ads && !has_provider(engine, dl, SWARM_MANIFEST_CHUNK) ? "no-serving-peer" : NULL;
}

static bool terminal(struct vcs_swarm_engine *engine, struct swarm_download *dl, uint32_t ads)
{
    const char *rule = dl->state == VCS_SWARM_DL_WANT_MANIFEST
        ? manifest_failure(engine, dl, ads) : chunk_failure(engine, dl, ads);
    if (!rule) return false;
    vcs_swarm_dl_fail(engine, dl, rule);
    return true;
}

struct swarm_lane {
    struct swarm_download *dl;
    const struct vcs_swarm_object_schedule *schedule;
    uint32_t chunk;
    bool is_default;
};

static bool timed_ready(const struct vcs_swarm_object_schedule *schedule,
                         uint64_t now)
{
    return schedule->monotonic_deadline_us != 0 &&
           !vcs_swarm_schedule_expired(schedule, now);
}

static bool lane_before(const struct swarm_lane *a, const struct swarm_lane *b)
{
    const struct vcs_swarm_object_schedule *x = a->schedule, *y = b->schedule;
    if (x->monotonic_deadline_us != y->monotonic_deadline_us)
        return x->monotonic_deadline_us < y->monotonic_deadline_us;
    if (x->priority != y->priority) return x->priority < y->priority;
    if (x->group_id != y->group_id) return x->group_id < y->group_id;
    if (x->object_id != y->object_id) return x->object_id < y->object_id;
    int root = memcmp(a->dl->root, b->dl->root, 32);
    return root != 0 ? root < 0 : a->chunk < b->chunk;
}

static void lane_insert(struct swarm_lane *lanes, size_t *count, struct swarm_lane lane)
{
    size_t i = (*count)++;
    while (i && lane_before(&lane, &lanes[i - 1])) {
        lanes[i] = lanes[i - 1];
        i--;
    }
    lanes[i] = lane;
}

struct swarm_bulk {
    struct swarm_download *dl;
    uint32_t ads;
    uint32_t cursor;
};

static bool chunk_pending(const struct swarm_download *dl, uint32_t chunk)
{
    return !vcs_swarm_bitmap_get(dl->have, chunk) &&
           dl->chunk_attempts[chunk] < VCS_SWARM_MAX_CHUNK_ATTEMPTS;
}

static bool schedule_bulk(struct swarm_schedule_run *run,
    struct swarm_bulk *bulk, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        struct swarm_download *dl = bulk[i].dl;
        if (!capacity_open(run->engine, dl)) continue;
        if (dl->state == VCS_SWARM_DL_WANT_MANIFEST) {
            if (!dl->schedule.monotonic_deadline_us && !vcs_swarm_dl_inflight(dl) &&
                assign(run, dl, SWARM_MANIFEST_CHUNK, 0, NULL))
                return true;
            continue;
        }
        while (bulk[i].cursor < dl->total_chunks && capacity_open(run->engine, dl)) {
            uint32_t g = bulk[i].cursor++;
            if (!chunk_pending(dl, g) || vcs_swarm_has_request(dl, g)) continue;
            const struct vcs_swarm_object_schedule *schedule = vcs_swarm_chunk_schedule(dl, g);
            if (schedule->monotonic_deadline_us) continue;
            if (assign(run, dl, g, 0, NULL)) return true;
        }
    }
    return false;
}

static struct swarm_req *hedge_primary(struct swarm_download *dl, uint32_t g)
{
    if (vcs_swarm_bitmap_get(dl->hedged, g)) return NULL;
    for (size_t i = 0; i < SWARM_DL_INFLIGHT_MAX; i++) {
        struct swarm_req *req = &dl->reqs[i];
        if (req->used && req->global_chunk == g && !req->speculative)
            return req;
    }
    return NULL;
}

static void assign_timed(struct swarm_schedule_run *run, const struct swarm_lane *lane,
    uint32_t chunk, struct swarm_bulk *bulk, size_t count)
{
    struct vcs_swarm_engine *engine = run->engine;
    struct swarm_download *dl = lane->dl;
    struct swarm_req *primary = NULL;
    if (vcs_swarm_has_request(dl, chunk)) {
        if (chunk == SWARM_MANIFEST_CHUNK) return;
        primary = hedge_primary(dl, chunk);
        if (!primary) return;
    }
    if (!run->bulk_blocked && engine->bulk_deficit == VCS_SWARM_BULK_INTERVAL - 1u) {
        if (schedule_bulk(run, bulk, count)) engine->bulk_deficit = 0;
        else run->bulk_blocked = true;
    }
    if (capacity_open(engine, dl) &&
        assign(run, dl, chunk, lane->schedule->monotonic_deadline_us, primary) &&
        engine->bulk_deficit < VCS_SWARM_BULK_INTERVAL - 1u)
        engine->bulk_deficit++;
}

static void timed_turn(struct swarm_schedule_run *run, struct swarm_lane lane,
                       struct swarm_bulk *bulk, size_t count)
{
    struct swarm_download *dl = lane.dl;
    if (!capacity_open(run->engine, dl)) return;
    if (dl->state == VCS_SWARM_DL_WANT_MANIFEST) {
        assign_timed(run, &lane, SWARM_MANIFEST_CHUNK, bulk, count);
        return;
    }
    uint32_t end = lane.is_default ? dl->total_chunks : lane.chunk + 1u;
    for (uint32_t g = lane.chunk; g < end && capacity_open(run->engine, dl); g++)
        if (chunk_pending(dl, g) && vcs_swarm_chunk_schedule(dl, g) == lane.schedule)
            assign_timed(run, &lane, g, bulk, count);
}

void vcs_swarm_schedule_locked(struct vcs_swarm_engine *engine, int64_t day,
                               uint64_t now)
{
    struct swarm_bulk bulk[VCS_SWARM_MAX_DOWNLOADS];
    struct swarm_lane lanes[VCS_SWARM_MAX_DOWNLOADS * (1u + VCS_SWARM_MAX_SCHEDULED_CHUNKS)];
    size_t count = 0, timed = 0;
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        struct swarm_download *dl = &engine->dls[i];
        if (dl->state != VCS_SWARM_DL_WANT_MANIFEST && dl->state != VCS_SWARM_DL_CHUNKS)
            continue;
        uint32_t ads = advertisers_of(engine, dl);
        if (terminal(engine, dl, ads) || !ads) continue;
        size_t j = count++;
        while (j && bulk[j - 1].ads > ads) {
            bulk[j] = bulk[j - 1];
            j--;
        }
        bulk[j] = (struct swarm_bulk){.dl = dl, .ads = ads};
        if (timed_ready(&dl->schedule, engine->monotonic_us))
            lane_insert(lanes, &timed, (struct swarm_lane){
                .dl = dl, .schedule = &dl->schedule, .is_default = true,
            });
        if (dl->state == VCS_SWARM_DL_CHUNKS)
            for (size_t k = 0; k < dl->override_count; k++)
                if (timed_ready(&dl->overrides[k].schedule, engine->monotonic_us))
                    lane_insert(lanes, &timed, (struct swarm_lane){
                        .dl = dl, .schedule = &dl->overrides[k].schedule,
                        .chunk = dl->overrides[k].chunk,
                    });
    }
    struct swarm_schedule_run run = {.engine = engine, .day = day, .wall = now};
    for (size_t i = 0; i < timed; i++) timed_turn(&run, lanes[i], bulk, count);
    while (schedule_bulk(&run, bulk, count)) engine->bulk_deficit = 0;
}

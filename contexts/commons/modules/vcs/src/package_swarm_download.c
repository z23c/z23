/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_swarm_download — per-download map lifecycle for the slice-12 swarm
 * engine: request timeout lifecycle, lookup, and manifest-derived coordinate maps
 * (file_of, chunk_of, have, peer_failed, chunk_attempts). */

#include "package_swarm_priv.h"
#include "vcs/package_service.h"

#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

#define SWARM_LOG "vcs.swarm"

void vcs_swarm_log_failure(const struct swarm_download *dl, const char *rule)
{
    if (!strcmp(rule, "chunk-attempts-exhausted"))
        LOG_WARN(SWARM_LOG, "download %.16s failed: %s timeouts=%llu invalid=%llu chunk_known=%u chunk=%u attempts=%u. Package pieces could not be retrieved after repeated attempts. Check your connection and try downloading again later.",
                 dl->root_hex, rule, (unsigned long long)dl->chunk_timeouts, (unsigned long long)dl->chunk_invalid,
                 dl->exhausted_chunk_known ? 1u : 0u, dl->exhausted_chunk, dl->exhausted_attempts);
    else
        LOG_WARN(SWARM_LOG, "download %.16s failed: %s. Check the reported reason before trying the download again.", dl->root_hex, rule);
}

void vcs_swarm_invalid_chunk(struct swarm_download *dl, uint32_t chunk)
{
    if (dl->chunk_invalid != UINT64_MAX) ++dl->chunk_invalid;
    if (dl->chunk_attempts[chunk] >= VCS_SWARM_MAX_CHUNK_ATTEMPTS) {
        dl->exhausted_chunk_known = true;
        dl->exhausted_chunk = chunk;
        dl->exhausted_attempts = dl->chunk_attempts[chunk];
    }
}

void vcs_swarm_exhaustion_status(const struct swarm_download *dl, struct vcs_swarm_download_status *out)
{
    out->chunk_timeouts = dl->chunk_timeouts;
    out->chunk_invalid = dl->chunk_invalid;
    out->exhausted_chunk_known = dl->exhausted_chunk_known;
    out->exhausted_chunk = dl->exhausted_chunk;
    out->exhausted_attempts = dl->exhausted_attempts;
}

void dl_free_maps(struct swarm_download *dl)
{
    if (dl->manifest_loaded)
        vcs_package_manifest_free(&dl->manifest);
    dl->manifest_loaded = false;
    free(dl->file_of);
    free(dl->chunk_of);
    free(dl->have);
    free(dl->peer_failed);
    free(dl->chunk_attempts);
    free(dl->hedged);
    dl->file_of = NULL;
    dl->chunk_of = NULL;
    dl->have = NULL;
    dl->peer_failed = NULL;
    dl->chunk_attempts = NULL;
    dl->hedged = NULL;
    dl->total_chunks = 0;
    dl->have_count = 0;
}

void dl_reset(struct swarm_download *dl)
{
    dl_free_maps(dl);
    memset(dl, 0, sizeof(*dl));
}

/* Per-chunk map slots: at least one, even for an empty manifest. */
static size_t dl_map_slots(const struct swarm_download *dl)
{
    return dl->total_chunks ? dl->total_chunks : 1;
}

static bool allocate_maps(struct swarm_download *dl)
{
    size_t bitmap_bytes = (dl_map_slots(dl) + 7u) / 8u;
    dl->file_of = zcl_malloc(dl_map_slots(dl) * sizeof(uint32_t),
                             "vcs_swarm_file_of");
    dl->chunk_of = zcl_malloc(dl_map_slots(dl) * sizeof(uint32_t),
                              "vcs_swarm_chunk_of");
    dl->have = zcl_malloc(bitmap_bytes, "vcs_swarm_have");
    dl->peer_failed = zcl_malloc(dl_map_slots(dl) * sizeof(uint64_t),
                                 "vcs_swarm_peer_failed");
    dl->chunk_attempts = zcl_malloc(dl_map_slots(dl) * sizeof(uint32_t),
                                    "vcs_swarm_chunk_attempts");
    if (dl->scheduled)
        dl->hedged = zcl_malloc(bitmap_bytes, "vcs_swarm_hedged");
    if (!dl->file_of || !dl->chunk_of || !dl->have || !dl->peer_failed ||
        !dl->chunk_attempts || (dl->scheduled && !dl->hedged))
        LOG_FAIL(SWARM_LOG, "download map allocation failed");
    if (dl->hedged) memset(dl->hedged, 0, bitmap_bytes);
    memset(dl->have, 0, bitmap_bytes);
    memset(dl->peer_failed, 0, dl_map_slots(dl) * sizeof(uint64_t));
    memset(dl->chunk_attempts, 0, dl_map_slots(dl) * sizeof(uint32_t));
    return true;
}

/* Build the flattened coordinate maps after dl->manifest was loaded. */
bool dl_build_maps(struct swarm_download *dl)
{
    uint64_t total = 0;
    for (size_t i = 0; i < dl->manifest.count; i++)
        total += dl->manifest.files[i].chunk_count;
    if (total > VCS_PACKAGE_MAX_TOTAL_CHUNKS)
        LOG_FAIL(SWARM_LOG, "manifest chunk count over the wire bound");
    dl->total_chunks = (uint32_t)total;
    if (!allocate_maps(dl)) return false;
    uint32_t g = 0;
    for (size_t i = 0; i < dl->manifest.count; i++)
        for (uint32_t c = 0; c < dl->manifest.files[i].chunk_count; c++) {
            dl->file_of[g] = (uint32_t)i;
            dl->chunk_of[g] = c;
            g++;
        }
    return true;
}

/* Request lifetime and timeout grace; caller holds the engine lock. */
void vcs_swarm_timeout_grace_clear(struct swarm_download *dl, uint64_t peer)
{
    for (size_t i = 0; i < dl->tomb_count; i++)
        if (peer == 0 || dl->tombs[i].expired.peer == peer)
            dl->tombs[i].expired.used = false;
}

struct swarm_tombstone *vcs_swarm_find_tombstone(struct swarm_download *dl,
                                                 uint64_t id)
{
    for (size_t i = 0; i < dl->tomb_count; i++)
        if (dl->tombs[i].id == id) return &dl->tombs[i];
    return NULL;
}

bool vcs_swarm_has_request(const struct swarm_download *dl, uint32_t chunk)
{
    for (size_t r = 0; r < SWARM_DL_INFLIGHT_MAX; r++)
        if (dl->reqs[r].used && dl->reqs[r].global_chunk == chunk)
            return true;
    return false;
}

const struct vcs_swarm_object_schedule *vcs_swarm_chunk_schedule(
    const struct swarm_download *dl, uint32_t chunk)
{
    for (size_t i = 0; i < dl->override_count; i++)
        if (dl->overrides[i].chunk == chunk) return &dl->overrides[i].schedule;
    return &dl->schedule;
}

bool vcs_swarm_schedule_expired(const struct vcs_swarm_object_schedule *schedule,
                                uint64_t monotonic_us)
{
    return schedule->skippable && schedule->monotonic_deadline_us != 0 &&
        monotonic_us >= schedule->monotonic_deadline_us;
}

static uint32_t expired_missing(const struct swarm_download *dl, uint64_t now)
{
    uint32_t expired = 0;
    bool default_expired = vcs_swarm_schedule_expired(&dl->schedule, now);
    if (default_expired) expired = dl->total_chunks - dl->have_count;
    for (size_t i = 0; i < dl->override_count; i++) {
        uint32_t g = dl->overrides[i].chunk;
        if (g >= dl->total_chunks || vcs_swarm_bitmap_get(dl->have, g)) continue;
        bool skipped = vcs_swarm_schedule_expired(&dl->overrides[i].schedule, now);
        if (skipped && !default_expired) expired++;
        if (!skipped && default_expired) expired--;
    }
    return expired;
}

void vcs_swarm_expire_locked(struct vcs_swarm_engine *engine)
{
    uint64_t now = engine->monotonic_us;
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        struct swarm_download *dl = &engine->dls[i];
        if (!dl->scheduled) continue;
        if (dl->state == VCS_SWARM_DL_WANT_MANIFEST) {
            if (!vcs_swarm_schedule_expired(&dl->schedule, now)) continue;
        } else if (dl->state == VCS_SWARM_DL_CHUNKS) {
            uint32_t expired = expired_missing(dl, now);
            if (!expired) continue;
            for (size_t r = 0; r < SWARM_DL_INFLIGHT_MAX; r++) {
                struct swarm_req *req = &dl->reqs[r];
                if (req->used && vcs_swarm_schedule_expired(
                    vcs_swarm_chunk_schedule(dl, req->global_chunk), now))
                    vcs_swarm_cancel_request(engine, dl, req);
            }
            if (expired != dl->total_chunks - dl->have_count) continue;
        } else {
            continue;
        }
        vcs_swarm_cancel_outstanding(engine, dl);
        dl->state = VCS_SWARM_DL_FAILED;
        dl->rule = "playback-deadline-skipped";
    }
}

static void timeout_request(struct vcs_swarm_engine *engine,
    struct swarm_download *dl, struct swarm_req *req, uint64_t wall)
{
    uint64_t clock = req->monotonic_timeout ? engine->monotonic_us : wall;
    if (!req->used || clock < req->deadline) return;
    uint32_t chunk = req->global_chunk;
    struct swarm_req expired = *req;
    /* Legacy wall-time callers count a queued WANT toward their existing
     * retry limit. For playback, an undispatched WANT is local deferral. */
    if (!vcs_swarm_req_finish(engine, dl, req, true, false) && dl->scheduled)
        return;
    vcs_swarm_note_timeout(engine, &expired);
    if (chunk == SWARM_MANIFEST_CHUNK) {
        dl->manifest_attempts++;
        return;
    }
    int slot = vcs_swarm_peer_slot(engine, expired.peer);
    if (slot >= 0 && expired.dispatched) engine->peers[slot].error_us = SWARM_TIMEOUT_US;
    struct swarm_tombstone *t = vcs_swarm_find_tombstone(dl, expired.want.request_id);
    expired.lease = NULL;
    if (t) t->expired = expired;
    if (!vcs_swarm_has_request(dl, chunk)) dl->chunk_attempts[chunk]++;
    if (dl->chunk_timeouts != UINT64_MAX) ++dl->chunk_timeouts;
}

void vcs_swarm_timeouts_locked(struct vcs_swarm_engine *engine, uint64_t now)
{
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        struct swarm_download *dl = &engine->dls[i];
        if (!dl->used ||
            (dl->state != VCS_SWARM_DL_WANT_MANIFEST &&
             dl->state != VCS_SWARM_DL_CHUNKS))
            continue;
        for (size_t r = 0; r < SWARM_DL_INFLIGHT_MAX; r++)
            timeout_request(engine, dl, &dl->reqs[r], now);
    }
}

static struct swarm_req *find_outstanding(struct swarm_download *dl,
                                          uint64_t peer, uint64_t id)
{
    for (size_t i = 0; i < SWARM_DL_INFLIGHT_MAX; i++)
        if (dl->reqs[i].used && dl->reqs[i].peer == peer &&
            dl->reqs[i].want.request_id == id)
            return &dl->reqs[i];
    return NULL;
}

/* Retain exact authorization for one retry interval, never revive a
 * canceled session, terminal download, manifest, or already stored chunk. */
static bool timeout_chunk_request(struct swarm_download *dl, uint64_t peer,
    uint64_t id, uint64_t now, uint64_t monotonic_us, struct swarm_req *out)
{
    if (dl->state != VCS_SWARM_DL_CHUNKS || !dl->manifest_loaded ||
        !vcs_swarm_provider_allowed(dl->provider_restricted, dl->provider_peers,
                                    dl->provider_count, peer)) return false;
    struct swarm_tombstone *t = vcs_swarm_find_tombstone(dl, id);
    if (!t || t->fulfilled || !t->expired.used || t->expired.peer != peer)
        return false;
    const struct swarm_req *r = &t->expired;
    uint64_t clock = r->monotonic_timeout ? monotonic_us : now;
    uint64_t limit = r->monotonic_timeout ? SWARM_TIMEOUT_US : VCS_SWARM_REQUEST_TIMEOUT_TICKS;
    if (clock < r->deadline || clock - r->deadline >= limit ||
        r->global_chunk >= dl->total_chunks || vcs_swarm_bitmap_get(dl->have, r->global_chunk) ||
        vcs_swarm_schedule_expired(vcs_swarm_chunk_schedule(dl, r->global_chunk), monotonic_us))
        return false;
    *out = *r;
    /* The timeout already released its slot and in-flight count. */
    out->used = false;
    t->expired.used = false;
    return true;
}

struct swarm_req *vcs_swarm_data_request(struct swarm_download *dl,
    uint64_t peer, uint64_t id, uint64_t now, uint64_t monotonic_us,
    struct swarm_req *late)
{
    if (!dl) return NULL;
    struct swarm_req *req = find_outstanding(dl, peer, id);
    if (req) return req;
    return timeout_chunk_request(dl, peer, id, now, monotonic_us, late) ? late : NULL;
}
/* The exact byte length of chunk g (the final chunk of a file may be
 * short). */
uint64_t vcs_swarm_chunk_len(const struct swarm_download *dl, uint32_t g)
{
    const struct vcs_package_file *file = &dl->manifest.files[dl->file_of[g]];
    uint64_t done = (uint64_t)dl->chunk_of[g] * VCS_PACKAGE_CHUNK_BYTES;
    uint64_t rest = file->size - done;
    return rest < VCS_PACKAGE_CHUNK_BYTES ? rest
                                          : VCS_PACKAGE_CHUNK_BYTES;
}

uint32_t advertisers_of(const struct vcs_swarm_engine *engine,
                        const struct swarm_download *dl)
{
    uint32_t n = 0;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (vcs_swarm_peer_offers_download(dl, &engine->peers[i]))
            n++;
    return n;
}

uint32_t vcs_swarm_dl_inflight(const struct swarm_download *dl)
{
    return dl->inflight;
}

uint32_t vcs_swarm_global_inflight(const struct vcs_swarm_engine *engine)
{
    return engine->inflight;
}

/* Tick-only callers have no playback clock. Refine the scheduler's admitted
 * minimum-load choice before reservation. A replacement must independently
 * pass the same pending-byte allowance and exact provider checks. */
static bool alternate_open(const struct vcs_swarm_engine *engine,
    const struct swarm_peer *peer, uint64_t bytes)
{
    if (peer->allowance_exhausted &&
        peer->allowance_week == vcs_policy_week_start(engine->schedule_day))
        return false;
    struct vcs_service_key_totals totals;
    uint64_t downloaded = 0;
    if (engine->book && vcs_service_key_totals(engine->book, peer->key,
                                               engine->schedule_day, &totals))
        downloaded = totals.downloaded_this_week;
    return vcs_policy_check_download(peer->tier, downloaded,
                                      bytes + peer->queued_chunk_bytes).allow;
}

static uint64_t tick_cost(const struct swarm_peer *peer)
{
    uint64_t latency = peer->latency_us ? peer->latency_us : SWARM_US_PER_SECOND;
    return (peer->inflight + 1u) * latency + peer->error_us;
}

static struct swarm_peer *pick_peer(struct vcs_swarm_engine *engine,
    const struct swarm_download *dl, struct swarm_peer *best, uint32_t chunk, uint64_t bytes)
{
    uint64_t cost = tick_cost(best);
    uint64_t oldest = 0;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++) {
        struct swarm_peer *p = &engine->peers[i];
        if (!vcs_swarm_peer_offers_download(dl, p) ||
            p->inflight >= VCS_SWARM_PEER_INFLIGHT_MAX || p->denied_bytes == bytes ||
            (dl->peer_failed[chunk] & (UINT64_C(1) << i))) continue;
        /* Probe with one real, first-attempt chunk, never a duplicate or
         * a retry. A busy peer already has a sample on the way. */
        uint64_t idle = engine->assignments - p->last_assignment;
        bool probe = !p->inflight && !dl->chunk_attempts[chunk] && idle >= 16u;
        uint64_t score = probe ? 0 : tick_cost(p);
        if (probe ? idle <= oldest : score >= cost) continue;
        if (!alternate_open(engine, p, bytes)) continue;
        if (probe) oldest = idle;
        best = p;
        cost = score;
    }
    return best;
}

struct swarm_peer *vcs_swarm_reserve_chunk(struct vcs_swarm_engine *engine,
    const struct swarm_download *dl, struct swarm_peer *original, uint32_t chunk,
    uint64_t bytes, bool timed, void **lease)
{
    struct swarm_peer *peer = original;
    if (!engine->monotonic_us && chunk != SWARM_MANIFEST_CHUNK)
        peer = pick_peer(engine, dl, original, chunk, bytes);
    if (!engine->monotonic_us && peer->denied_bytes == bytes) return NULL;
    if (!engine->budget.reserve ||
        engine->budget.reserve(engine->budget_ctx, peer->id, bytes, timed, lease))
        return peer;
    peer->denied_bytes = bytes;
    if (peer == original) return NULL;
    if (original->denied_bytes == bytes) return NULL;
    *lease = NULL;
    if (engine->budget.reserve(engine->budget_ctx, original->id, bytes, timed, lease))
        return original;
    original->denied_bytes = bytes;
    return NULL;
}

void vcs_swarm_tick_verified(struct swarm_peer *peer, const struct swarm_req *req,
                             uint64_t now)
{
    if (!req->dispatched || req->issued_us || now < req->dispatch_tick) return;
    uint64_t ticks = now - req->dispatch_tick;
    /* Without a drain timestamp this is only an upper bound. Both zero
     * and one tick map to the same minimum sample. */
    if (!req->dispatch_timed && ticks > 1u) {
        peer->error_us /= 2u;
        return;
    }
    if (ticks > VCS_SWARM_REQUEST_TIMEOUT_TICKS) ticks = VCS_SWARM_REQUEST_TIMEOUT_TICKS;
    uint64_t sample = (ticks ? ticks : 1u) * SWARM_US_PER_SECOND;
    peer->latency_us = peer->latency_us ? (peer->latency_us + sample) / 2u : sample;
    peer->error_us /= 2u;
}

void vcs_swarm_schedule_ready_locked(struct vcs_swarm_engine *engine, int64_t day, uint64_t now)
{
    if (!engine->store) return;
    engine->schedule_day = day;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        engine->peers[i].denied_bytes = 0;
    vcs_swarm_schedule_locked(engine, day, now);
}

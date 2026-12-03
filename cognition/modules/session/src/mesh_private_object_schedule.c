/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Allocation-free private-object request-window state machine. */

#include "session/mesh_private_object_schedule.h"

#include <limits.h>
#include <string.h>

_Static_assert(MESH_PRIVATE_OBJECT_REQUEST_WINDOW > 1u,
               "private transfer must pipeline more than one chunk");
_Static_assert(MESH_PRIVATE_OBJECT_REQUEST_WINDOW <= UINT8_MAX,
               "in-flight count must represent the request window");
_Static_assert(MESH_PRIVATE_OBJECT_MAX_CHUNKS <= UINT32_MAX,
               "chunk index must represent the protocol maximum");

static bool schedule_bit(const uint8_t *bits, uint32_t index)
{
    return (bits[index >> 3] & (uint8_t)(1u << (index & 7u))) != 0;
}

static void schedule_set(uint8_t *bits, uint32_t index)
{
    bits[index >> 3] |= (uint8_t)(1u << (index & 7u));
}

static void schedule_clear(uint8_t *bits, uint32_t index)
{
    bits[index >> 3] &= (uint8_t)~(1u << (index & 7u));
}

static struct mesh_private_object_schedule_peer *schedule_peer(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t peer_id)
{
    if (!peer_id) return NULL;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_SCHEDULE_MAX_PEERS; i++)
        if (schedule->peers[i].peer_id == peer_id) return &schedule->peers[i];
    return NULL;
}

static uint64_t schedule_deadline(uint64_t now, uint64_t delay)
{
    return now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
}

static void schedule_increment(uint32_t *count)
{
    if (*count < UINT32_MAX) (*count)++;
}

static void schedule_cooldown(struct mesh_private_object_schedule_peer *peer,
                              uint64_t now)
{
    uint64_t failures = (uint64_t)peer->auth_failures + peer->timeouts;
    uint64_t delay = MESH_PRIVATE_OBJECT_REQUEST_TIMEOUT_MS;
    while (failures > 1 && delay < UINT64_C(60000)) {
        delay *= 2;
        failures--;
    }
    if (delay > UINT64_C(60000)) delay = UINT64_C(60000);
    uint64_t until = schedule_deadline(now, delay);
    if (until > peer->cooldown_until_ms) peer->cooldown_until_ms = until;
}

bool mesh_schedule_add_peer(struct mesh_private_object_schedule_v1 *schedule,
                           uint64_t peer_id, uint8_t cap,
                           uint8_t auth_failure_threshold)
{
    if (!schedule || !schedule->chunk_count || schedule->cancelled ||
        !peer_id || !cap || cap > MESH_PRIVATE_OBJECT_REQUEST_WINDOW ||
        !auth_failure_threshold || schedule_peer(schedule, peer_id))
        return false;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_SCHEDULE_MAX_PEERS; i++) {
        if (schedule->peers[i].peer_id) continue;
        schedule->peers[i] = (struct mesh_private_object_schedule_peer){
            .peer_id = peer_id, .cap = cap,
            .auth_failure_threshold = auth_failure_threshold,
        };
        schedule->peer_mode = true;
        return true;
    }
    return false;
}

bool mesh_private_object_schedule_v1_init(
    struct mesh_private_object_schedule_v1 *schedule, uint32_t chunk_count,
    uint64_t first_request_id)
{
    if (!schedule || chunk_count == 0 ||
        chunk_count > MESH_PRIVATE_OBJECT_MAX_CHUNKS ||
        first_request_id == 0)
        return false;
    memset(schedule, 0, sizeof(*schedule));
    schedule->chunk_count = chunk_count;
    schedule->next_request_id = first_request_id;
    return true;
}

static void schedule_release_slot(
    struct mesh_private_object_schedule_v1 *schedule,
    struct mesh_private_object_request_slot *slot)
{
    if (!slot->used) return;
    struct mesh_private_object_schedule_peer *peer =
        schedule_peer(schedule, slot->peer_id);
    if (peer && peer->in_flight) peer->in_flight--;
    schedule_clear(schedule->inflight, slot->chunk_index);
    memset(slot, 0, sizeof(*slot));
    schedule->inflight_count--;
}

bool mesh_private_object_schedule_v1_complete_chunk(
    struct mesh_private_object_schedule_v1 *schedule, uint32_t chunk_index)
{
    if (!schedule || chunk_index >= schedule->chunk_count ||
        schedule->cancelled)
        return false;
    if (!schedule_bit(schedule->have, chunk_index)) {
        schedule_set(schedule->have, chunk_index);
        schedule->have_count++;
    }
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++) {
        if (schedule->slots[i].used &&
            schedule->slots[i].chunk_index == chunk_index) {
            struct mesh_private_object_schedule_peer *peer =
                schedule_peer(schedule, schedule->slots[i].peer_id);
            if (peer) schedule_increment(&peer->completed);
            schedule_release_slot(schedule, &schedule->slots[i]);
        }
    }
    return true;
}

bool mesh_private_object_schedule_v1_accepts_response(
    const struct mesh_private_object_schedule_v1 *schedule,
    uint32_t chunk_index, uint64_t request_id)
{
    if (!schedule || request_id == 0 ||
        chunk_index >= schedule->chunk_count || schedule->cancelled)
        return false;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++)
        if (schedule->slots[i].used &&
            schedule->slots[i].chunk_index == chunk_index &&
            schedule->slots[i].request_id == request_id)
            return true;
    return false;
}

bool mesh_private_object_schedule_v1_unissue(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t request_id)
{
    if (!schedule || request_id == 0 || schedule->cancelled) return false;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++) {
        struct mesh_private_object_request_slot *slot = &schedule->slots[i];
        if (!slot->used || slot->request_id != request_id) continue;
        if (schedule->attempts[slot->chunk_index] == 0) return false;
        schedule->next_scan = slot->chunk_index;
        schedule->attempts[slot->chunk_index]--;
        schedule_release_slot(schedule, slot);
        return true;
    }
    return false;
}

static void schedule_release_peer(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t peer_id)
{
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++) {
        struct mesh_private_object_request_slot *slot = &schedule->slots[i];
        if (slot->used && slot->peer_id == peer_id)
            schedule_release_slot(schedule, slot);
    }
}

bool mesh_schedule_report_bad_chunk(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t request_id)
{
    if (!schedule || !request_id || schedule->cancelled) return false;
    struct mesh_private_object_request_slot *bad = NULL;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++)
        if (schedule->slots[i].used &&
            schedule->slots[i].request_id == request_id)
            bad = &schedule->slots[i];
    if (!bad) return false;
    struct mesh_private_object_schedule_peer *peer =
        schedule_peer(schedule, bad->peer_id);
    if (!peer) return false;
    schedule_increment(&peer->auth_failures);
    schedule_cooldown(peer, bad->issued_ms);
    peer->quarantined = peer->auth_failures >= peer->auth_failure_threshold;
    uint32_t retry = bad->chunk_index;
    schedule_release_slot(schedule, bad);
    if (peer->quarantined) schedule_release_peer(schedule, peer->peer_id);
    schedule->next_scan = retry;
    return true;
}

uint32_t mesh_schedule_reclaim_timed_out(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms,
    uint64_t timeout_ms)
{
    if (!schedule || !timeout_ms || schedule->cancelled) return 0;
    uint32_t reclaimed = 0;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++) {
        struct mesh_private_object_request_slot *slot = &schedule->slots[i];
        if (!slot->used || now_ms < slot->issued_ms) continue;
        if (now_ms - slot->issued_ms < timeout_ms) continue;
        struct mesh_private_object_schedule_peer *peer =
            schedule_peer(schedule, slot->peer_id);
        if (peer) {
            schedule_increment(&peer->timeouts);
            schedule_cooldown(peer, now_ms);
        }
        schedule->next_scan = slot->chunk_index;
        schedule_release_slot(schedule, slot);
        reclaimed++;
    }
    return reclaimed;
}

static bool schedule_peer_better(
    const struct mesh_private_object_schedule_peer *peer,
    const struct mesh_private_object_schedule_peer *best)
{
    if (!best) return true;
    if (peer->in_flight != best->in_flight)
        return peer->in_flight < best->in_flight;
    uint64_t score = (uint64_t)peer->auth_failures + peer->timeouts;
    uint64_t best_score = (uint64_t)best->auth_failures + best->timeouts;
    if (score != best_score) return score < best_score;
    return peer->peer_id < best->peer_id;
}

static struct mesh_private_object_schedule_peer *schedule_choose_peer(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms)
{
    struct mesh_private_object_schedule_peer *best = NULL;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_SCHEDULE_MAX_PEERS; i++) {
        struct mesh_private_object_schedule_peer *peer = &schedule->peers[i];
        if (!peer->peer_id || peer->quarantined ||
            now_ms < peer->cooldown_until_ms || peer->in_flight >= peer->cap)
            continue;
        if (schedule_peer_better(peer, best)) best = peer;
    }
    return best;
}

static void schedule_expire(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms)
{
    if (schedule->peer_mode)
        (void)mesh_schedule_reclaim_timed_out(
            schedule, now_ms, MESH_PRIVATE_OBJECT_REQUEST_TIMEOUT_MS);
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++) {
        struct mesh_private_object_request_slot *slot = &schedule->slots[i];
        if (slot->used && !slot->peer_id && now_ms >= slot->deadline_ms)
            schedule_release_slot(schedule, slot);
    }
}

static bool schedule_has_exhausted(
    const struct mesh_private_object_schedule_v1 *schedule)
{
    for (uint32_t i = 0; i < schedule->chunk_count; i++) {
        if (!schedule_bit(schedule->have, i) &&
            schedule->attempts[i] >=
                MESH_PRIVATE_OBJECT_REQUEST_MAX_ATTEMPTS)
            return true;
    }
    return false;
}

static bool schedule_find_chunk(
    struct mesh_private_object_schedule_v1 *schedule, uint32_t *out)
{
    for (uint32_t visited = 0; visited < schedule->chunk_count; visited++) {
        uint32_t index = schedule->next_scan++;
        if (schedule->next_scan == schedule->chunk_count)
            schedule->next_scan = 0;
        if (!schedule_bit(schedule->have, index) &&
            !schedule_bit(schedule->inflight, index) &&
            schedule->attempts[index] <
                MESH_PRIVATE_OBJECT_REQUEST_MAX_ATTEMPTS) {
            *out = index;
            return true;
        }
    }
    return false;
}

static struct mesh_private_object_request_slot *schedule_free_slot(
    struct mesh_private_object_schedule_v1 *schedule)
{
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++)
        if (!schedule->slots[i].used) return &schedule->slots[i];
    return NULL;
}

static bool schedule_peers_exhausted(
    const struct mesh_private_object_schedule_v1 *schedule)
{
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_SCHEDULE_MAX_PEERS; i++)
        if (schedule->peers[i].peer_id && !schedule->peers[i].quarantined)
            return false;
    return true;
}

static enum mesh_private_object_schedule_result schedule_issue(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms,
    struct mesh_private_object_scheduled_request *out,
    struct mesh_private_object_schedule_peer *peer, uint32_t chunk_index);

static bool schedule_valid_next(
    const struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms,
    const struct mesh_private_object_scheduled_request *out)
{
    return schedule && out && now_ms != 0 && schedule->chunk_count != 0;
}

enum mesh_private_object_schedule_result
mesh_private_object_schedule_v1_next(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms,
    struct mesh_private_object_scheduled_request *out)
{
    if (!schedule_valid_next(schedule, now_ms, out))
        return MESH_PRIVATE_OBJECT_SCHEDULE_INVALID;
    memset(out, 0, sizeof(*out));
    if (schedule->cancelled)
        return MESH_PRIVATE_OBJECT_SCHEDULE_CANCELLED;
    schedule_expire(schedule, now_ms);
    if (schedule->have_count == schedule->chunk_count)
        return MESH_PRIVATE_OBJECT_SCHEDULE_COMPLETE;
    if (schedule->inflight_count >= MESH_PRIVATE_OBJECT_REQUEST_WINDOW)
        return MESH_PRIVATE_OBJECT_SCHEDULE_WAIT;
    uint32_t chunk_index = 0;
    if (!schedule_find_chunk(schedule, &chunk_index))
        return schedule_has_exhausted(schedule)
            ? MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED
            : MESH_PRIVATE_OBJECT_SCHEDULE_WAIT;
    struct mesh_private_object_schedule_peer *peer =
        schedule_choose_peer(schedule, now_ms);
    if (schedule->peer_mode && !peer)
        return schedule_peers_exhausted(schedule)
            ? MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED
            : MESH_PRIVATE_OBJECT_SCHEDULE_WAIT;
    return schedule_issue(schedule, now_ms, out, peer, chunk_index);
}

static enum mesh_private_object_schedule_result schedule_issue(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms,
    struct mesh_private_object_scheduled_request *out,
    struct mesh_private_object_schedule_peer *peer, uint32_t chunk_index)
{
    if (!schedule->peer_mode &&
        now_ms > UINT64_MAX - MESH_PRIVATE_OBJECT_REQUEST_TIMEOUT_MS)
        return MESH_PRIVATE_OBJECT_SCHEDULE_INVALID;
    struct mesh_private_object_request_slot *slot =
        schedule_free_slot(schedule);
    if (!slot) return MESH_PRIVATE_OBJECT_SCHEDULE_INVALID;
    uint64_t request_id = schedule->next_request_id++;
    if (schedule->next_request_id == 0) schedule->next_request_id = 1;
    schedule->attempts[chunk_index]++;
    *slot = (struct mesh_private_object_request_slot){
        .peer_id = peer ? peer->peer_id : 0,
        .issued_ms = now_ms,
        .request_id = request_id,
        .deadline_ms = schedule_deadline(
            now_ms, MESH_PRIVATE_OBJECT_REQUEST_TIMEOUT_MS),
        .chunk_index = chunk_index,
        .used = true,
    };
    schedule_set(schedule->inflight, chunk_index);
    schedule->inflight_count++;
    if (peer) peer->in_flight++;
    *out = (struct mesh_private_object_scheduled_request){
        .peer_id = slot->peer_id,
        .request_id = slot->request_id,
        .deadline_ms = slot->deadline_ms,
        .chunk_index = chunk_index,
        .attempt = schedule->attempts[chunk_index],
    };
    return MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST;
}

void mesh_private_object_schedule_v1_cancel(
    struct mesh_private_object_schedule_v1 *schedule)
{
    if (!schedule) return;
    schedule->cancelled = true;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_REQUEST_WINDOW; i++)
        schedule_release_slot(schedule, &schedule->slots[i]);
    memset(schedule->slots, 0, sizeof(schedule->slots));
    memset(schedule->inflight, 0, sizeof(schedule->inflight));
    schedule->inflight_count = 0;
}

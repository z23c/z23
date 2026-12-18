/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

#include <math.h>
#include <string.h>

static void hash_double(uint64_t *hash, double value)
{
    uint64_t bits;
    if (value == 0.0)
        value = 0.0;
    memcpy(&bits, &value, sizeof bits);
    zns_hash_u64(hash, bits);
}

static bool lease_before(const struct znetsess_lease *a,
                         const struct znetsess_lease *b)
{
    if (a->token.entity_id != b->token.entity_id)
        return a->token.entity_id < b->token.entity_id;
    return a->token.region_id < b->token.region_id;
}

static void hash_leases(uint64_t *hash,
                        const struct znetsess_authority *authority)
{
    uint16_t order[ZNETSESS_MAX_ENTITIES];
    zns_hash_u64(hash, authority->now_tick);
    zns_hash_u64(hash, authority->count);
    for (size_t i = 0; i < authority->count; ++i) {
        size_t j = i;
        order[i] = (uint16_t)i;
        while (j && lease_before(&authority->leases[order[j]],
                                 &authority->leases[order[j - 1]])) {
            uint16_t swap = order[j];
            order[j] = order[j - 1];
            order[j - 1] = swap;
            --j;
        }
    }
    for (size_t i = 0; i < authority->count; ++i) {
        const struct znetsess_lease *lease = &authority->leases[order[i]];
        zns_hash_u32(hash, lease->occupied);
        zns_hash_u64(hash, lease->token.entity_id);
        zns_hash_u64(hash, lease->token.region_id);
        zns_hash_u64(hash, lease->token.owner_id);
        zns_hash_u64(hash, lease->token.generation);
        zns_hash_u64(hash, lease->expires_tick);
        zns_hash_entity(hash, &lease->state);
    }
}

static void hash_entities(uint64_t *hash,
                          const struct znetsess_entity *entities, size_t count)
{
    uint16_t order[ZNETSESS_MAX_ENTITIES];
    for (size_t i = 0; i < count; ++i) {
        size_t j = i;
        order[i] = (uint16_t)i;
        while (j && entities[order[j]].id < entities[order[j - 1]].id) {
            uint16_t swap = order[j];
            order[j] = order[j - 1];
            order[j - 1] = swap;
            --j;
        }
    }
    for (size_t i = 0; i < count; ++i)
        zns_hash_entity(hash, &entities[order[i]]);
}

static void hash_snapshots(uint64_t *hash,
                           const struct znetsess_snapshot_ring *ring)
{
    size_t order[ZNETSESS_MAX_SNAPSHOTS];
    zns_hash_u64(hash, ring->count);
    for (size_t i = 0; i < ring->count; ++i) {
        size_t j = i;
        order[i] = i;
        while (j && ring->frames[order[j]].tick <
                    ring->frames[order[j - 1]].tick) {
            size_t swap = order[j];
            order[j] = order[j - 1];
            order[j - 1] = swap;
            --j;
        }
    }
    for (size_t i = 0; i < ring->count; ++i) {
        const struct znetsess_snapshot *frame = &ring->frames[order[i]];
        const struct znetsess_entity *entities =
            ring->entities + order[i] * ring->entities_per_frame;
        zns_hash_u64(hash, frame->tick);
        zns_hash_u32(hash, frame->count);
        hash_entities(hash, entities, frame->count);
    }
}

static void hash_input(uint64_t *hash, const struct znetsess_input *input)
{
    zns_hash_u32(hash, (uint32_t)input->move_x);
    zns_hash_u32(hash, (uint32_t)input->move_y);
    zns_hash_u32(hash, (uint32_t)input->move_z);
    zns_hash_u32(hash, input->flags);
}

static void hash_prediction(uint64_t *hash,
                            const struct znetsess_prediction *prediction)
{
    zns_hash_u32(hash, prediction->primed);
    zns_hash_u32(hash, prediction->max_rollback_ticks);
    hash_double(hash, prediction->epsilon);
    if (!prediction->primed)
        return;
    zns_hash_u64(hash, prediction->next_tick);
    zns_hash_u64(hash, prediction->next_sequence);
    zns_hash_u64(hash, prediction->rollback_count);
    zns_hash_u64(hash, prediction->last_rollback_ticks);
    zns_hash_entity(hash, &prediction->predicted);
    zns_hash_u64(hash, prediction->count);
    for (size_t i = 0; i < prediction->count; ++i) {
        size_t slot = (prediction->head + i) % prediction->capacity;
        const struct znetsess_input_frame *frame = &prediction->frames[slot];
        zns_hash_u64(hash, frame->tick);
        zns_hash_u64(hash, frame->sequence);
        hash_input(hash, &frame->input);
        zns_hash_entity(hash, &frame->predicted);
    }
}

static bool session_state_ok(const struct znetsess_session *session)
{
    if (session->state < ZNETSESS_SESSION_IDLE ||
        session->state > ZNETSESS_SESSION_CLOSED)
        return false;
    if (session->state == ZNETSESS_SESSION_IDLE)
        return !session->id && !session->local_tick && !session->server_tick;
    return session->id && session->prediction.primed;
}

static bool session_ok(const struct znetsess_session *session)
{
    if (!session || !session_state_ok(session) ||
        !session->config.local_owner_id || !isfinite(session->config.epsilon) ||
        session->config.epsilon != session->prediction.epsilon ||
        session->config.max_rollback_ticks !=
            session->prediction.max_rollback_ticks)
        return false;
    return zns_authority_ok(&session->authority) &&
           zns_snapshot_ok(&session->snapshots) &&
           zns_prediction_ok(&session->prediction);
}

bool znetsess_session_digest(const struct znetsess_session *session,
                             uint64_t *digest)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!session_ok(session) || !digest)
        return false;
    zns_hash_u32(&hash, 1);
    zns_hash_u32(&hash, (uint32_t)session->state);
    zns_hash_u64(&hash, session->id);
    zns_hash_u64(&hash, session->local_tick);
    zns_hash_u64(&hash, session->server_tick);
    zns_hash_u64(&hash, session->config.local_owner_id);
    zns_hash_u64(&hash, session->config.interp_delay);
    zns_hash_u32(&hash, 2);
    hash_leases(&hash, &session->authority);
    zns_hash_u32(&hash, 3);
    hash_snapshots(&hash, &session->snapshots);
    zns_hash_u32(&hash, 4);
    hash_prediction(&hash, &session->prediction);
    *digest = hash;
    return true;
}

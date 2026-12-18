/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

struct storage_sizes {
    size_t leases, snapshots, entities, inputs;
};

static bool storage_sizes_ok(const struct znetsess_storage *storage,
                             struct storage_sizes *sizes)
{
    size_t entity_count;
    if (!zns_storage_size(storage->leases, storage->lease_capacity,
                          sizeof *storage->leases, &sizes->leases) ||
        !zns_storage_size(storage->snapshots, storage->snapshot_capacity,
                          sizeof *storage->snapshots, &sizes->snapshots) ||
        !storage->snapshot_capacity ||
        storage->entities_per_snapshot > SIZE_MAX / storage->snapshot_capacity)
        return false;
    entity_count = storage->snapshot_capacity * storage->entities_per_snapshot;
    return zns_storage_size(storage->snapshot_entities, entity_count,
                            sizeof *storage->snapshot_entities, &sizes->entities) &&
           zns_storage_size(storage->inputs, storage->input_capacity,
                            sizeof *storage->inputs, &sizes->inputs);
}

static bool storage_disjoint(const struct znetsess_session *session,
                             const struct znetsess_storage *storage,
                             const struct storage_sizes *sizes)
{
    const void *arrays[] = {storage->leases, storage->snapshots,
                            storage->snapshot_entities, storage->inputs};
    const size_t bytes[] = {sizes->leases, sizes->snapshots,
                            sizes->entities, sizes->inputs};
    for (size_t i = 0; i < 4; ++i) {
        if (zns_overlap(session, sizeof *session, arrays[i], bytes[i]))
            return false;
        for (size_t j = 0; j < i; ++j) {
            if (zns_overlap(arrays[i], bytes[i], arrays[j], bytes[j]))
                return false;
        }
    }
    return true;
}

bool znetsess_session_init(struct znetsess_session *session,
                           const struct znetsess_config *config,
                           const struct znetsess_storage *storage)
{
    struct znetsess_session next = {0};
    struct storage_sizes sizes;
    if (!session || !config || !storage || !config->local_owner_id ||
        !storage_sizes_ok(storage, &sizes) ||
        !storage_disjoint(session, storage, &sizes))
        return false;
    if (!znetsess_authority_init(&next.authority, storage->leases,
                                 storage->lease_capacity) ||
        !znetsess_snapshot_init(&next.snapshots, storage->snapshots,
                                storage->snapshot_capacity,
                                storage->snapshot_entities,
                                storage->entities_per_snapshot) ||
        !znetsess_prediction_init(&next.prediction, storage->inputs,
                                  storage->input_capacity, config->epsilon,
                                  config->max_rollback_ticks))
        return false;
    next.config = *config;
    *session = next;
    return true;
}

bool znetsess_session_begin(struct znetsess_session *session,
                            uint64_t session_id, uint64_t initial_tick,
                            const struct znetsess_entity *initial_state)
{
    if (!session || session->state != ZNETSESS_SESSION_IDLE || !session_id ||
        !znetsess_prediction_reset(&session->prediction, initial_tick,
                                   initial_state))
        return false;
    session->id = session_id;
    session->local_tick = initial_tick;
    session->server_tick = initial_tick;
    session->state = ZNETSESS_SESSION_ACTIVE;
    return true;
}

bool znetsess_session_step(struct znetsess_session *session,
                           uint64_t tick, uint64_t sequence,
                           const struct znetsess_input *input)
{
    if (!session || session->state != ZNETSESS_SESSION_ACTIVE ||
        tick <= session->local_tick ||
        !znetsess_prediction_push(&session->prediction, tick, sequence, input))
        return false;
    session->local_tick = tick;
    return true;
}

bool znetsess_session_ingest(struct znetsess_session *session,
                             uint64_t tick, uint64_t arrival_tick,
                             const struct znetsess_entity *entities,
                             size_t count)
{
    if (!session || (session->state != ZNETSESS_SESSION_ACTIVE &&
                     session->state != ZNETSESS_SESSION_SUSPENDED) ||
        !znetsess_snapshot_push(&session->snapshots, tick, arrival_tick,
                                entities, count))
        return false;
    if (tick > session->server_tick)
        session->server_tick = tick;
    return true;
}

bool znetsess_session_render(struct znetsess_session *session,
                             uint64_t entity_id,
                             enum znetsess_interpolation mode,
                             struct znetsess_entity *entity)
{
    uint64_t tick;
    if (!session || (session->state != ZNETSESS_SESSION_ACTIVE &&
                     session->state != ZNETSESS_SESSION_SUSPENDED) ||
        !znetsess_render_tick(session->server_tick, session->config.interp_delay,
                              &tick))
        return false;
    return znetsess_snapshot_interpolate(&session->snapshots, tick, entity_id,
                                         mode, entity);
}

bool znetsess_session_reconcile(
    struct znetsess_session *session, uint64_t server_tick,
    uint64_t ack_sequence, const struct znetsess_entity *authoritative,
    struct znetsess_reconcile_report *report)
{
    if (!session || session->state != ZNETSESS_SESSION_ACTIVE ||
        !znetsess_prediction_reconcile(&session->prediction, server_tick,
                                      ack_sequence, authoritative, report))
        return false;
    if (server_tick > session->server_tick)
        session->server_tick = server_tick;
    return true;
}

bool znetsess_session_suspend(struct znetsess_session *session)
{
    if (!session || session->state != ZNETSESS_SESSION_ACTIVE)
        return false;
    session->state = ZNETSESS_SESSION_SUSPENDED;
    return true;
}

bool znetsess_session_resume(struct znetsess_session *session)
{
    if (!session || session->state != ZNETSESS_SESSION_SUSPENDED)
        return false;
    session->state = ZNETSESS_SESSION_ACTIVE;
    return true;
}

bool znetsess_session_close(struct znetsess_session *session)
{
    if (!session || session->state == ZNETSESS_SESSION_IDLE ||
        session->state == ZNETSESS_SESSION_CLOSED)
        return false;
    session->state = ZNETSESS_SESSION_CLOSED;
    return true;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNETSESS_H
#define ZNETSESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZNETSESS_MAX_ENTITIES = 256,
    ZNETSESS_MAX_SNAPSHOTS = 64,
    ZNETSESS_MAX_INPUTS = 128,
    ZNETSESS_DELTA_MAX_BYTES = 48,
    ZNETSESS_PACKET_HEADER_BYTES = 12,
    ZNETSESS_MAX_PACKET_BYTES =
        ZNETSESS_PACKET_HEADER_BYTES + ZNETSESS_MAX_ENTITIES * ZNETSESS_DELTA_MAX_BYTES
};

struct znetsess_vec3 {
    float x, y, z;
};

struct znetsess_entity {
    uint64_t id, region_id;
    struct znetsess_vec3 position, velocity;
    uint32_t flags;
};

struct znetsess_input {
    int32_t move_x, move_y, move_z;
    uint32_t flags;
};

struct znetsess_lease_token {
    uint64_t entity_id, region_id, owner_id, generation;
};

struct znetsess_lease {
    struct znetsess_lease_token token;
    uint64_t expires_tick;
    struct znetsess_entity state;
    bool occupied;
};

struct znetsess_authority {
    struct znetsess_lease *leases;
    size_t capacity, count;
    uint64_t now_tick;
};

bool znetsess_authority_init(struct znetsess_authority *authority,
                             struct znetsess_lease *leases, size_t capacity);
bool znetsess_lease_acquire(struct znetsess_authority *authority,
                            uint64_t entity_id, uint64_t region_id,
                            uint64_t owner_id, uint64_t now_tick,
                            uint64_t duration_ticks,
                            struct znetsess_lease_token *token);
bool znetsess_lease_handoff(struct znetsess_authority *authority,
                            const struct znetsess_lease_token *current,
                            uint64_t new_owner_id, uint64_t now_tick,
                            uint64_t duration_ticks,
                            struct znetsess_lease_token *token);
bool znetsess_lease_write(struct znetsess_authority *authority,
                          const struct znetsess_lease_token *token,
                          uint64_t now_tick,
                          const struct znetsess_entity *state);
bool znetsess_lease_revoke(struct znetsess_authority *authority,
                           const struct znetsess_lease_token *token,
                           uint64_t now_tick);
bool znetsess_lease_read(const struct znetsess_authority *authority,
                         uint64_t entity_id, uint64_t region_id,
                         struct znetsess_lease *lease);

struct znetsess_snapshot {
    uint64_t tick, arrival_tick;
    uint32_t count;
    bool occupied;
};

struct znetsess_snapshot_ring {
    struct znetsess_snapshot *frames;
    struct znetsess_entity *entities;
    size_t frame_capacity, entities_per_frame;
    size_t next, count;
    uint64_t newest_tick;
    bool has_tick;
};

enum znetsess_interpolation {
    ZNETSESS_INTERPOLATE_LINEAR,
    ZNETSESS_INTERPOLATE_HERMITE
};

bool znetsess_snapshot_init(struct znetsess_snapshot_ring *ring,
                            struct znetsess_snapshot *frames,
                            size_t frame_capacity,
                            struct znetsess_entity *entities,
                            size_t entities_per_frame);
bool znetsess_snapshot_push(struct znetsess_snapshot_ring *ring,
                            uint64_t tick, uint64_t arrival_tick,
                            const struct znetsess_entity *entities,
                            size_t count);
bool znetsess_snapshot_at(const struct znetsess_snapshot_ring *ring,
                          uint64_t tick, uint64_t entity_id,
                          struct znetsess_entity *entity);
bool znetsess_render_tick(uint64_t server_tick, uint64_t interp_delay,
                          uint64_t *render_tick);
bool znetsess_snapshot_interpolate(const struct znetsess_snapshot_ring *ring,
                                   uint64_t render_tick, uint64_t entity_id,
                                   enum znetsess_interpolation mode,
                                   struct znetsess_entity *entity);

struct znetsess_input_frame {
    uint64_t tick, sequence;
    struct znetsess_input input;
    struct znetsess_entity predicted;
};

struct znetsess_prediction {
    struct znetsess_input_frame *frames;
    size_t capacity, count, head;
    uint64_t next_tick, next_sequence;
    uint64_t rollback_count, last_rollback_ticks;
    struct znetsess_entity predicted;
    double epsilon;
    uint32_t max_rollback_ticks;
    bool primed;
};

struct znetsess_reconcile_report {
    uint64_t rollback_ticks;
    size_t replayed_inputs;
    bool corrected;
};

bool znetsess_step(const struct znetsess_entity *state,
                   const struct znetsess_input *input,
                   struct znetsess_entity *next);
bool znetsess_prediction_init(struct znetsess_prediction *prediction,
                              struct znetsess_input_frame *frames,
                              size_t capacity, double epsilon,
                              uint32_t max_rollback_ticks);
bool znetsess_prediction_reset(struct znetsess_prediction *prediction,
                               uint64_t initial_tick,
                               const struct znetsess_entity *initial_state);
bool znetsess_prediction_push(struct znetsess_prediction *prediction,
                              uint64_t tick, uint64_t sequence,
                              const struct znetsess_input *input);
bool znetsess_prediction_reconcile(
    struct znetsess_prediction *prediction, uint64_t server_tick,
    uint64_t ack_sequence, const struct znetsess_entity *authoritative,
    struct znetsess_reconcile_report *report);

struct znetsess_interest_item {
    struct znetsess_entity current;
    const struct znetsess_entity *baseline;
};

bool znetsess_delta_encode(const struct znetsess_entity *current,
                           const struct znetsess_entity *baseline,
                           uint8_t *out, size_t out_capacity,
                           size_t *written);
bool znetsess_delta_decode(const uint8_t *bytes, size_t size,
                           const struct znetsess_entity *baseline,
                           struct znetsess_entity *entity,
                           size_t *consumed);
bool znetsess_interest_write(uint64_t tick,
                             struct znetsess_vec3 observer, float radius,
                             const struct znetsess_interest_item *items,
                             size_t item_count, uint8_t *out,
                             size_t out_capacity, size_t byte_budget,
                             size_t *written, size_t *selected);
bool znetsess_packet_begin(const uint8_t *packet, size_t size,
                           uint64_t *tick, size_t *count, size_t *offset);
bool znetsess_packet_next(const uint8_t *packet, size_t size,
                          size_t *offset,
                          const struct znetsess_entity *baseline,
                          struct znetsess_entity *entity);

enum znetsess_session_state {
    ZNETSESS_SESSION_IDLE,
    ZNETSESS_SESSION_ACTIVE,
    ZNETSESS_SESSION_SUSPENDED,
    ZNETSESS_SESSION_CLOSED
};

struct znetsess_config {
    uint64_t local_owner_id, interp_delay;
    double epsilon;
    uint32_t max_rollback_ticks;
};

struct znetsess_storage {
    struct znetsess_lease *leases;
    size_t lease_capacity;
    struct znetsess_snapshot *snapshots;
    size_t snapshot_capacity;
    struct znetsess_entity *snapshot_entities;
    size_t entities_per_snapshot;
    struct znetsess_input_frame *inputs;
    size_t input_capacity;
};

struct znetsess_session {
    enum znetsess_session_state state;
    uint64_t id, local_tick, server_tick;
    struct znetsess_config config;
    struct znetsess_authority authority;
    struct znetsess_snapshot_ring snapshots;
    struct znetsess_prediction prediction;
};

bool znetsess_session_init(struct znetsess_session *session,
                           const struct znetsess_config *config,
                           const struct znetsess_storage *storage);
bool znetsess_session_begin(struct znetsess_session *session,
                            uint64_t session_id, uint64_t initial_tick,
                            const struct znetsess_entity *initial_state);
bool znetsess_session_step(struct znetsess_session *session,
                           uint64_t tick, uint64_t sequence,
                           const struct znetsess_input *input);
bool znetsess_session_ingest(struct znetsess_session *session,
                             uint64_t tick, uint64_t arrival_tick,
                             const struct znetsess_entity *entities,
                             size_t count);
bool znetsess_session_render(struct znetsess_session *session,
                             uint64_t entity_id,
                             enum znetsess_interpolation mode,
                             struct znetsess_entity *entity);
bool znetsess_session_reconcile(
    struct znetsess_session *session, uint64_t server_tick,
    uint64_t ack_sequence, const struct znetsess_entity *authoritative,
    struct znetsess_reconcile_report *report);
bool znetsess_session_suspend(struct znetsess_session *session);
bool znetsess_session_resume(struct znetsess_session *session);
bool znetsess_session_close(struct znetsess_session *session);
bool znetsess_session_digest(const struct znetsess_session *session,
                             uint64_t *digest);

#endif

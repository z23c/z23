/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Shared budget-backed mesh rings and receive credit accounting. */
#ifndef ZCL_MESH_RECEIVE_RING_H
#define ZCL_MESH_RECEIVE_RING_H
#include "config/mesh_stream.h"
#include "services/mesh_buffer_budget.h"

#define MESH_RECEIVE_CREDIT_DELAY_MS 100
/* Keep rings at stable addresses; component locks serialize their mutations.
 * Lock order: stream, component, shared budget. */
struct mesh_receive_ring {
    struct mesh_buffer_lease lease;
    uint8_t *data;
    uint32_t capacity, offset, length;
};
struct mesh_receive_credit {
    uint32_t target, pending;
    uint64_t total_consumed, growth_at;
};
/* Each component starts once and stops once; leases may outlive its stop. */
bool mesh_receive_budget_start(const struct mesh_buffer_budget_config *);
void mesh_receive_budget_stop(void);
bool mesh_receive_budget_stats(struct mesh_buffer_budget_stats *);
/* Reservations are increments; growth may grant less than desired. */
bool mesh_receive_ring_reserve(struct mesh_receive_ring *, const uint8_t peer[32],
    enum mesh_buffer_tier, uint32_t minimum, uint32_t desired);
void mesh_receive_ring_clear(struct mesh_receive_ring *);
bool mesh_receive_ring_move(struct mesh_receive_ring *from, struct mesh_receive_ring *to);
bool mesh_receive_ring_append(struct mesh_receive_ring *, const uint8_t *, size_t);
uint32_t mesh_receive_ring_span(const struct mesh_receive_ring *);
void mesh_receive_ring_consume(struct mesh_receive_ring *, uint32_t);
void mesh_receive_credit_consume(struct mesh_receive_credit *, uint32_t);
bool mesh_receive_credit_wants_growth(struct mesh_receive_credit *,
    const struct mesh_stream *, uint32_t capacity);
bool mesh_receive_ring_grow(struct mesh_receive_ring *, const uint8_t peer[32]);
/* Account for credit only after the selected grant policy succeeds. */
bool mesh_receive_credit_flush(struct mesh_receive_credit *, struct mesh_stream *,
    uint32_t capacity, bool flush_remainder,
    bool (*grant)(struct mesh_stream *, uint32_t));
#endif

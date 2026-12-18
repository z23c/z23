/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOSIM_H
#define ZCOSIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Caller-owned capacities. The simulator object and every state, output,
 * and checkpoint buffer live in storage the caller provides. */
enum {
    ZCS_NODE_CAP = 8,
    ZCS_EDGE_CAP = 16,
    ZCS_EVENT_CAP = 32,
    ZCS_FIRED_CAP = 32,
    ZCS_STATE_CAP = 4,
    ZCS_OUT_CAP = 4
};

typedef void (*zcs_step_fn)(double t_s, double dt_s,
                            double *state, size_t state_n,
                            const double *in, size_t in_n,
                            double *out, size_t out_n,
                            void *user);

typedef double (*zcs_signal_fn)(double t_s, void *user);

typedef struct zcs_node_desc {
    double dt_s;
    double *state;
    size_t state_n;
    double *out;
    size_t out_n;
    zcs_step_fn step;
    void *user;
} zcs_node_desc;

typedef struct zcs_event {
    double time_s;
    uint64_t seq_id;
    uint32_t node;
    uint64_t tag;
} zcs_event;

typedef struct zcs_stats {
    double t_s;
    double max_coupling_err;
    uint64_t steps;
    uint64_t events_fired;
} zcs_stats;

typedef struct zcs_node {
    double dt_s;
    double t0_s;
    double t_s;
    double wave_hold;
    uint64_t steps;
    double *state;
    size_t state_n;
    double *out;
    size_t out_n;
    zcs_step_fn step;
    void *user;
} zcs_node;

typedef struct zcs_edge {
    uint32_t src;
    uint32_t dst;
    bool direct_feedthrough;
    bool seen;
    double held;
    double lo;
    double hi;
} zcs_edge;

typedef struct zcs_sim {
    double t_s;
    double max_coupling_err;
    uint64_t next_seq;
    uint64_t steps_total;
    uint64_t events_fired;
    uint32_t node_count;
    uint32_t edge_count;
    uint32_t event_count;
    uint32_t fired_count;
    uint32_t order_count;
    bool topo_ok;
    zcs_node nodes[ZCS_NODE_CAP];
    zcs_edge edges[ZCS_EDGE_CAP];
    zcs_event events[ZCS_EVENT_CAP];
    zcs_event fired[ZCS_FIRED_CAP];
    uint32_t order[ZCS_NODE_CAP];
    double in_buf[ZCS_EDGE_CAP];
} zcs_sim;

void zcs_init(zcs_sim *sim);

/* False on rejection. *out_index is 0 on failure and the new index on success. */
bool zcs_add_node(zcs_sim *sim, const zcs_node_desc *desc, uint32_t *out_index);

/* Direct-feedthrough cycles are algebraic loops and are rejected.
 * A cycle survives when at least one edge is delayed (direct_feedthrough false). */
bool zcs_add_edge(zcs_sim *sim, uint32_t src, uint32_t dst, bool direct_feedthrough);

/* Inserts by (time_s, seq_id). seq_id is assigned in schedule order. */
bool zcs_schedule_event(zcs_sim *sim, double time_s, uint32_t node, uint64_t tag);

/* Steps each node on its own period and fires events at their timestamps. */
bool zcs_advance_to(zcs_sim *sim, double target_t_s, zcs_stats *out_stats);

/* Illinois regula falsi with a bisection fallback. Bracket must change sign. */
bool zcs_locate_zero_crossing(zcs_signal_fn fn, void *user,
                              double t_lo, double t_hi,
                              double time_tol_s, uint32_t max_iter,
                              double *out_t);

size_t zcs_checkpoint_size(const zcs_sim *sim);
bool zcs_checkpoint(const zcs_sim *sim, void *buf, size_t cap);
bool zcs_rollback(zcs_sim *sim, const void *buf, size_t len);

#endif

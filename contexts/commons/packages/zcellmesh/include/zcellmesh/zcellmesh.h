#ifndef ZCELLMESH_H
#define ZCELLMESH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { ZCM_HALO_CAPACITY = 7 };

typedef struct {
    int64_t cx, cy, cz;
} zcm_cell;

typedef struct {
    double cell_size_m;
    double halo_width_m;
    uint64_t lease_duration_ms;
    uint32_t split_load;
    uint32_t merge_load;
    uint32_t advice_windows;
} zcm_config;

typedef struct {
    uint64_t peer_id;
    uint32_t capacity;
    uint32_t rtt_ms;
} zcm_peer;

typedef enum {
    ZCM_OK = 0,
    ZCM_INVALID,
    ZCM_STALE,
    ZCM_STATE,
    ZCM_EXPIRED,
    ZCM_FULL,
    ZCM_NO_AUTHORITY
} zcm_status;

typedef enum {
    ZCM_ADVICE_HOLD = 0,
    ZCM_ADVICE_SPLIT = 1,
    ZCM_ADVICE_MERGE = 2
} zcm_advice;

typedef struct {
    uint64_t authority_id;
    uint64_t epoch;
    uint64_t expires_at_ms;
    bool active;
} zcm_lease;

typedef struct {
    uint32_t split_run;
    uint32_t merge_run;
} zcm_load_state;

typedef enum {
    ZCM_HANDOFF_IDLE = 0,
    ZCM_HANDOFF_PREPARED,
    ZCM_HANDOFF_ACKED,
    ZCM_HANDOFF_COMMITTED,
    ZCM_HANDOFF_ABORTED
} zcm_handoff_state;

typedef struct {
    uint64_t entity_id;
    uint64_t handoff_seq;
    zcm_cell from;
    zcm_cell to;
    zcm_handoff_state state;
} zcm_handoff;

/* Coordinates must be finite and the resulting cell must fit int64_t. */
bool zcm_world_to_cell(const zcm_config *cfg, double x, double y, double z,
                       zcm_cell *out);

/* Enumerates each adjacent cell whose ghost halo contains the position. */
zcm_status zcm_halo_neighbors(const zcm_config *cfg, double x, double y,
                              double z, zcm_cell *out, size_t capacity,
                              size_t *out_count);

/* Highest SHA3-256 rendezvous score wins; zero-capacity peers are ignored. */
bool zcm_elect_authority(zcm_cell cell, const zcm_peer *peers, size_t count,
                         uint64_t *out_peer_id);

bool zcm_lease_is_active(const zcm_lease *lease, uint64_t now_ms);
zcm_status zcm_lease_renew(zcm_lease *lease, const zcm_config *cfg,
                           uint64_t authority_id, uint64_t now_ms);
/* Initial acquisition and expired-lease failover; the old holder is excluded. */
zcm_status zcm_lease_promote(zcm_lease *lease, const zcm_config *cfg,
                             zcm_cell cell, const zcm_peer *peers,
                             size_t count, uint64_t now_ms);

/* Dual thresholds plus consecutive windows provide split/merge hysteresis. */
zcm_status zcm_cell_advice(const zcm_config *cfg, zcm_load_state *state,
                           uint32_t entity_count, zcm_advice *out);

/* One zero-initialized tracker per entity; sequences start at one. */
zcm_status zcm_handoff_begin(zcm_handoff *handoff, uint64_t entity_id,
                             zcm_cell from, zcm_cell to, uint64_t handoff_seq);
zcm_status zcm_handoff_ack(zcm_handoff *handoff, uint64_t handoff_seq);
zcm_status zcm_handoff_commit(zcm_handoff *handoff, uint64_t handoff_seq);
zcm_status zcm_handoff_abort(zcm_handoff *handoff, uint64_t handoff_seq);
/* PREPARED and ACKED remain source-owned; COMMITTED is target-owned. */
bool zcm_handoff_owner(const zcm_handoff *handoff, zcm_cell *out);

#ifdef __cplusplus
}
#endif

#endif /* ZCELLMESH_H */

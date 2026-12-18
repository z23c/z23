/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDJOIN_H
#define ZWORLDJOIN_H

#include "zaoi/zaoi.h"
#include "znetworld/znetworld.h"
#include "zreplicate/zreplicate.h"
#include "zsession/zsession.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZWORLDJOIN_MAX_ENTITIES = 256,
    ZWORLDJOIN_DELTA_DEPTH = 64,
    /* Logical delta limit: 20 bytes of framing and up to 33 bytes per entity. */
    ZWORLDJOIN_MAX_PACKET = 20 + 33 * ZWORLDJOIN_MAX_ENTITIES,
    ZWORLDJOIN_BASELINE_HEADER = 28,
    ZWORLDJOIN_SMOOTH_TICKS = 6
};

enum zworldjoin_phase {
    ZWORLDJOIN_IDLE,
    ZWORLDJOIN_JOINING,
    ZWORLDJOIN_SYNCHRONIZED,
    ZWORLDJOIN_DISCONNECTED,
    ZWORLDJOIN_ERROR
};

struct zworldjoin_config {
    zrep_config replication;
    double epsilon;
    double snap_distance;
    zrep_step step;
};

struct zworldjoin_pending_delta {
    uint32_t tick;
    size_t size;
    uint8_t data[ZWORLDJOIN_MAX_PACKET];
};

struct zworldjoin_client {
    struct zworldjoin_config config;
    struct zsession_lobby *lobby;
    uint64_t player_id;
    uint32_t local_entity_id;
    size_t session_slot;
    size_t local_slot;
    size_t entity_count;
    size_t pending_count;
    size_t received_count;
    enum zworldjoin_phase phase;
    bool resume_valid;
    bool prediction_active;
    bool correcting;
    bool authority_ready;
    uint32_t tick;
    uint32_t baseline_tick;
    uint32_t ids[ZWORLDJOIN_MAX_ENTITIES];
    uint64_t regions[ZWORLDJOIN_MAX_ENTITIES];
    zrep_state baseline[ZWORLDJOIN_MAX_ENTITIES];
    zrep_state world[ZWORLDJOIN_MAX_ENTITIES];
    zrep_state scratch[ZWORLDJOIN_MAX_ENTITIES];
    bool present[ZWORLDJOIN_MAX_ENTITIES];
    struct zworldjoin_pending_delta pending[ZWORLDJOIN_DELTA_DEPTH];
    zrep_history prediction;
    zrep_state render_from;
    zrep_state render_target;
    zrep_state render_state;
    unsigned correction_step;
    znw_entity authority;
    uint64_t baseline_chunks;
    uint64_t buffered_deltas;
    uint64_t applied_deltas;
    uint64_t corrections;
    uint64_t snaps;
    uint64_t reconnects;
    uint64_t handoffs;
    int last_replay;
};

struct zworldjoin_publisher {
    zrep_config replication;
    zaoi_observer observer;
    zaoi_scheduler scheduler;
    znw_link link;
    bool link_ready;
    bool streaming;
    uint32_t baseline_tick;
    uint32_t count;
    uint32_t next;
    uint32_t ids[ZWORLDJOIN_MAX_ENTITIES];
    uint64_t regions[ZWORLDJOIN_MAX_ENTITIES];
    zrep_state baseline[ZWORLDJOIN_MAX_ENTITIES];
    zrep_state last_sent[ZWORLDJOIN_MAX_ENTITIES];
    zrep_state selected[ZWORLDJOIN_MAX_ENTITIES];
    uint64_t published_chunks;
    uint64_t published_deltas;
};

bool zworldjoin_client_init(struct zworldjoin_client *client,
                            const struct zworldjoin_config *config);
bool zworldjoin_join(struct zworldjoin_client *client,
                     struct zsession_lobby *lobby, uint64_t player_id,
                     uint32_t entity_id);

bool zworldjoin_publisher_init(struct zworldjoin_publisher *publisher,
                               zrep_config replication,
                               const zaoi_observer *observer);
bool zworldjoin_baseline_begin(struct zworldjoin_publisher *publisher,
                               const zrep_state *states, const uint32_t *ids,
                               const uint64_t *regions, size_t count,
                               uint32_t tick);
bool zworldjoin_baseline_next(struct zworldjoin_publisher *publisher,
                              uint8_t *out, size_t capacity, size_t *written);
bool zworldjoin_accept_baseline(struct zworldjoin_client *client,
                                const uint8_t *packet, size_t size);

bool zworldjoin_publish_delta(struct zworldjoin_publisher *publisher,
                              const zrep_state *states, size_t count,
                              uint32_t tick, double dt, uint8_t *out,
                              size_t capacity, size_t *written);
bool zworldjoin_accept_delta(struct zworldjoin_client *client,
                             const uint8_t *packet, size_t size);

const zrep_state *zworldjoin_predict(struct zworldjoin_client *client,
                                     zrep_vec input);
int zworldjoin_reconcile(struct zworldjoin_client *client, uint32_t ack,
                         zrep_state authority);
void zworldjoin_smooth(struct zworldjoin_client *client);
const zrep_state *zworldjoin_render_state(const struct zworldjoin_client *client);

bool zworldjoin_disconnect(struct zworldjoin_client *client, uint64_t token,
                           uint64_t now_ms);
bool zworldjoin_reconnect(struct zworldjoin_client *client, uint64_t token,
                          uint64_t now_ms);
void zworldjoin_session_tick(struct zworldjoin_client *client, uint64_t now_ms);

int zworldjoin_authority_init(struct zworldjoin_client *client, uint64_t peer,
                              uint64_t region, uint32_t margin);
int zworldjoin_handoff_offer(struct zworldjoin_client *client, uint64_t target,
                             uint64_t region, uint32_t penetration);
int zworldjoin_handoff_ack(struct zworldjoin_client *client, uint64_t target,
                           uint64_t region, uint64_t epoch);
int zworldjoin_handoff_commit(struct zworldjoin_client *client,
                              struct zworldjoin_publisher *publisher);

int zworldjoin_link_connect(struct zworldjoin_publisher *publisher,
                            uint64_t peer, uint32_t min_bps, uint32_t max_bps);
int zworldjoin_link_sample(struct zworldjoin_publisher *publisher,
                           uint64_t peer, double rtt_ms, double loss);

uint64_t zworldjoin_world_digest(const zrep_state *states, const uint32_t *ids,
                                 const uint64_t *regions, size_t count,
                                 uint32_t tick, zrep_config replication);
uint64_t zworldjoin_client_digest(const struct zworldjoin_client *client);

#ifdef __cplusplus
}
#endif

#endif

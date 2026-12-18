// SPDX-License-Identifier: Apache-2.0
#ifndef ZNETWORLD_H
#define ZNETWORLD_H

#include <stddef.h>
#include <stdint.h>

enum znw_result {
    ZNW_OK, ZNW_ERR_INVALID, ZNW_ERR_NOT_OWNER, ZNW_ERR_STATE,
    ZNW_ERR_PERMISSION, ZNW_ERR_ASSET, ZNW_ERR_CONFLICT, ZNW_ERR_FULL
};

enum znw_state { ZNW_OWNED, ZNW_PENDING_OUT, ZNW_ACKED };

typedef struct {
    uint64_t entity_id, owner_peer_id, region_id, auth_epoch;
    uint64_t next_peer, next_region, value;
    enum znw_state handoff_state;
    uint32_t margin;
} znw_entity;

int znw_own(znw_entity *e, uint64_t entity, uint64_t peer, uint64_t region,
            uint32_t margin);
int znw_write(znw_entity *e, uint64_t peer, uint64_t epoch, uint64_t value);
int znw_offer(znw_entity *e, uint64_t peer, uint64_t epoch,
              uint64_t target, uint64_t region, uint32_t penetration);
int znw_ack(znw_entity *e, uint64_t target, uint64_t region, uint64_t epoch);
int znw_commit(znw_entity *e, uint64_t peer, uint64_t epoch);

typedef struct {
    uint64_t peer_id;
    uint32_t min_bps, max_bps, bps, hz, tick_bytes;
    double rtt_ms, jitter_ms, loss;
    bool sampled;
} znw_link;

int znw_connect(znw_link *link, uint64_t peer, uint32_t min_bps, uint32_t max_bps);
int znw_sample(znw_link *link, uint64_t peer, double rtt_ms, double loss);

enum znw_permission {
    ZNW_PERM_VIEW = 1, ZNW_PERM_SPAWN_PROP = 2, ZNW_PERM_EDIT_TERRAIN = 4,
    ZNW_PERM_EDIT_REGION = 8, ZNW_PERM_PUBLISH_ASSET = 16
};

enum { ZNW_PEERS = 256, ZNW_CELLS = 64, ZNW_BATCH = 64 };
typedef struct { uint8_t bytes[32]; } znw_root;

typedef struct {
    uint64_t peer_id;
    uint32_t mask;
    znw_root verified;
} znw_grant;

typedef struct {
    uint64_t region_id, base_world_rev, peer_id, edit_seq;
    uint32_t operation, cell;
    uint64_t value;
    znw_root asset;
} znw_edit;

typedef struct {
    uint64_t region_id, world_rev;
    znw_grant grants[ZNW_PEERS];
    znw_edit cells[ZNW_CELLS];
} znw_world;

int znw_open(znw_world *world, uint64_t region);
int znw_permit(znw_world *world, uint64_t peer, uint32_t mask);
int znw_check(const znw_world *world, uint64_t peer, uint64_t region, uint32_t mask);
int znw_sync(znw_world *world, uint64_t peer, const znw_root *expected,
             const void *bytes, size_t length);
int znw_apply(znw_world *world, const znw_edit *edits, size_t count);
int znw_digest(const znw_world *world, znw_root *out);

#endif

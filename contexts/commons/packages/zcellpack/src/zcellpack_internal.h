/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCELLPACK_INTERNAL_H
#define ZCELLPACK_INTERNAL_H

#include "zcellpack/zcellpack.h"

#define ZCP_INDEX_NONE SIZE_MAX

typedef struct zcp_sha3 {
    uint64_t state[25];
    size_t used;
} zcp_sha3;

void zcp_sha3_init(zcp_sha3 *sha);
void zcp_sha3_update(zcp_sha3 *sha, const void *data, size_t size);
void zcp_sha3_final(zcp_sha3 *sha, uint8_t out[32]);
void zcp_sha3_256(const void *data, size_t size, uint8_t out[32]);

struct path {
    zcell_vec3 start;
    zcell_vec3 end;
    zcell_vec3 velocity;
    zcell_coord home;
    double speed;
};

int zcp_schedule(zcp_manager *manager, const struct path *path, zcp_frame *frame);
size_t zcp_cell_index(const zcp_manager *manager, zcell_coord cell);
zcp_cell *zcp_cell_at(zcp_manager *manager, zcell_coord cell);
size_t zcp_request_index(const zcp_manager *manager, uint64_t operation);
void zcp_remove_request(zcp_manager *manager, size_t index);
unsigned zcp_cell_readiness(const zcp_cell *cell);
void zcp_recount_bytes(zcp_manager *manager);
void zcp_chunk_id(const zcp_view *view, unsigned section, zcc_id out);
int zcp_finish_evictions(zcp_manager *manager);
int zcp_cancel_request(zcp_manager *manager, size_t index, uint64_t *operation);

#endif

/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTEXSTREAM_H
#define ZTEXSTREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZTS_HYSTERESIS_FRAMES 2u

typedef enum {
    ZTS_OK = 0,
    ZTS_INVALID,
    ZTS_CAPACITY,
    ZTS_BUDGET,
    ZTS_STATE,
    ZTS_OVERFLOW
} zts_status;

typedef struct {
    uint64_t vram_budget_bytes;
    uint64_t staging_ring_bytes;
    uint64_t max_upload_bytes_per_frame;
} zts_config;

typedef struct {
    uint32_t texture_id, width, height;
    uint32_t mip_count, pinned_tail_mips;
    const uint64_t *mip_bytes;
} zts_texture_desc;

typedef struct {
    uint32_t texture_id, width, height;
    uint32_t mip_count, pinned_tail_mips;
    size_t mip_offset;
    uint64_t last_used_frame;
    uint32_t target_mip, requested_mip, candidate_mip, candidate_frames;
    uint32_t coverage, smoothed_coverage;
    bool visible, seen_feedback, pending;
    uint32_t pending_mip, pending_coverage;
} zts_texture;

typedef struct {
    uint64_t bytes, last_used_frame;
    bool resident, uploading, pinned;
} zts_mip;

typedef struct {
    uint32_t texture_id, mip, coverage;
} zts_feedback;

typedef struct {
    uint32_t texture_id, mip;
    uint64_t offset, bytes, fence;
} zts_upload;

typedef struct {
    zts_upload upload;
    uint64_t span, issue_frame;
} zts_ticket;

/* All arrays are supplied by the caller and must be disjoint. Fields are
 * read-only outside the library. Mip zero is finest; coarse tail mips are
 * pinned and resident from registration until shutdown. */
typedef struct {
    zts_config config;
    zts_texture *textures;
    zts_mip *mips;
    zts_ticket *tickets;
    size_t texture_capacity, mip_capacity, ticket_capacity;
    size_t texture_count, mip_count;
    size_t ticket_head, ticket_count;
    uint64_t active_vram_bytes, resident_vram_bytes, inflight_vram_bytes;
    uint64_t staging_used_bytes, staging_head_offset, staging_tail_offset;
    uint64_t frame, completed_fence, next_fence, queued_frame;
} zts_manager;

zts_status ztexstream_init(zts_manager *manager, zts_config config,
                           zts_texture *textures, size_t texture_capacity,
                           zts_mip *mips, size_t mip_capacity,
                           zts_ticket *tickets, size_t ticket_capacity);
zts_status ztexstream_register(zts_manager *manager,
                               const zts_texture_desc *desc);

/* Queue one next-frame batch. Repeated texture entries select highest coverage,
 * then the finest requested mip. A tick without feedback treats all as offscreen. */
zts_status ztexstream_feedback(zts_manager *manager, uint64_t frame,
                               const zts_feedback *feedback, size_t count);

/* Retire completed tickets, apply feedback, evict, then emit uploads in priority
 * order. An empty result is normal backpressure, not a budget violation. */
zts_status ztexstream_tick(zts_manager *manager, uint64_t frame,
                           uint64_t completed_fence, zts_upload *uploads,
                           size_t upload_capacity, size_t *upload_count);

const zts_texture *ztexstream_texture(const zts_manager *manager,
                                      uint32_t texture_id);
const zts_mip *ztexstream_mip(const zts_manager *manager, uint32_t texture_id,
                              uint32_t mip);
uint64_t ztexstream_digest(const zts_manager *manager);

#endif

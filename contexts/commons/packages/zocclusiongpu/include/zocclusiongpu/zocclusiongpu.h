/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOCCLUSIONGPU_H
#define ZOCCLUSIONGPU_H

#include <zcmdbuf/zcmdbuf.h>
#include <zcollision/zcollision.h>
#include <zcontract/zcontract.h>
#include <zrender/zrender.h>

typedef struct zog_hiz {
    const float *data[32];
    uint32_t width[32], height[32], levels;
    bool reverse;
} zog_hiz;

typedef struct {
    const zog_hiz *hiz;
    /* Column-major zrender clip transform, with geometric near at z = -w.
     * Reverse depth storage uses (1 - z/w)/2, standard uses (1 + z/w)/2. */
    float view_proj[16];
} zog_view;

typedef enum {
    ZOG_VISIBLE,
    ZOG_FRUSTUM_CULLED,
    ZOG_HIZ_CULLED
} zog_visibility;

typedef struct {
    struct zcol_aabb bounds;
    zrender_indirect_cmd draw;
} zog_candidate;

typedef struct {
    zrender_indirect_cmd *records;
    size_t record_capacity;
    uint8_t *packets;
    size_t packet_capacity; /* bytes */
} zog_output;

typedef struct {
    uint32_t tested, frustum_culled, hiz_culled, visible;
    uint32_t phase1_visible, phase1_deferred, phase2_rescued;
    uint32_t packet_count;
} zog_stats;

/* Capacity is in floats. Mip 0 borrows bottom-up row-major depth in [0,1].
 * The reduced mips occupy contiguous scratch, which may be NULL for 1x1.
 * Keep the descriptor and both depth ranges immutable during queries. */
enum zcontract_err zog_hiz_storage(uint32_t width, uint32_t height, size_t *floats);
enum zcontract_err zog_build_hiz(zog_hiz *out, const float *depth, uint32_t width,
                                 uint32_t height, bool reverse, float *scratch,
                                 size_t capacity);

/* All writable ranges are disjoint from one another and from every input.
 * Calls leave all outputs unchanged on error. The view uses a built pyramid. */
enum zcontract_err zog_test_aabb(const zog_view *view, const struct zcol_aabb *box,
                                 zog_visibility *out);

/* Produce the phase-1 batch before rasterizing fresh occluder depth.
 * Only current->view_proj is read. Deferred draws are counted in
 * phase1_deferred. Use the same inputs for the completed cull and submit
 * its rescue batch after refreshing current depth. */
enum zcontract_err zog_cull_phase1(const zog_view *history, const zog_view *current,
                                   const zog_candidate *candidates, uint32_t count,
                                   const zog_output *output, zog_stats *stats);

/* With history in its original coordinates, supply the previous VP. With
 * depth already reprojected into the current view, supply the current VP.
 * Current must contain current-view occluder depth. Only history occlusions
 * are retested. Records are stable within each phase, phase 1 first. Each
 * nonempty phase emits one indexed-indirect packet addressing the shared
 * record buffer. Submit inside a pass with a pipeline and index binding.
 * Stats count candidates, while packet words count records in each batch.
 * Candidates may be NULL for count=0. Zero-capacity output spans may be NULL. */
enum zcontract_err zog_cull_and_pack(const zog_view *history, const zog_view *current,
                                     const zog_candidate *candidates, uint32_t count,
                                     const zog_output *output, zog_stats *stats);
#endif

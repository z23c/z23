/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMT_DEMO_FRAME_H
#define ZMT_DEMO_FRAME_H

#include "zmetal/zmetal.h"

enum { FRAME_ATTACHMENTS = 4, FRAME_PASSES = 5, FRAME_TARGETS = 6 };

static const zmt_device frame_device = { true, true, 32, 32, 65536 };
static const zmt_attachment frame_attachments[FRAME_ATTACHMENTS] = {
    { 8, 4, true,  ZMT_LOAD, ZMT_STORE_AND_RESOLVE },
    { 4, 4, true,  ZMT_LOAD, ZMT_STORE },
    { 4, 4, true,  ZMT_LOAD, ZMT_STORE },
    { 4, 4, false, ZMT_LOAD, ZMT_STORE },
};

static const zmt_pass frame_passes[FRAME_PASSES] = {
    { 0, ZMT_RENDER }, { 0, ZMT_COMPUTE }, { 1, ZMT_BLIT },
    { 1, ZMT_RENDER }, { 0, ZMT_RENDER },
};

static const zmt_heap_resource frame_resources[FRAME_TARGETS] = {
    { 1048576, 4096 }, { 1048576, 4096 }, { 1048576, 4096 },
    { 1048576, 4096 }, { 1048576, 4096 }, { 1048576, 4096 },
};

static const zmt_access frame_accesses[] = {
    { 0, 0, true }, { 1, 1, true }, { 2, 2, true },
    { 3, 3, true }, { 4, 4, true }, { 4, 5, true },
};

static const unsigned char frame_draw[ZMT_DRAW_BYTES] = { 3, 0, 0, 0, 1 };
static const unsigned char frame_indexed[ZMT_DRAW_INDEXED_BYTES] = {
    6, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 255, 255, 255, 255,
};
static const zmt_mesh_dispatch frame_mesh = { { 4, 2, 1 }, { 8, 1, 1 }, { 32, 1, 1 } };
static const zmt_mesh_limits frame_mesh_limits = { { 64, 64, 64 }, 32, 64 };

#define FRAME_ACCESS_COUNT (sizeof frame_accesses / sizeof *frame_accesses)

typedef struct {
    zmt_storage_plan stream;
    zmt_attachment_plan attachments[FRAME_ATTACHMENTS];
    zmt_pass_plan render;
    zmt_placement placements[FRAME_TARGETS];
    zmt_heap_stats heap;
    zmt_sync sync[FRAME_PASSES];
    size_t sync_count;
    uint64_t digest;
} frame_result;

static inline bool frame_commands(zmt_icb *icb, unsigned char *records, size_t bytes)
{
    return zmt_icb_init(icb, records, bytes, ZMT_INHERIT_PIPELINE | ZMT_INHERIT_BUFFERS) == ZMT_OK &&
           zmt_icb_encode_draw(icb, frame_draw, sizeof frame_draw) == ZMT_OK &&
           zmt_icb_encode_indexed(icb, frame_indexed, sizeof frame_indexed) == ZMT_OK &&
           zmt_icb_encode_mesh(icb, frame_mesh, frame_mesh_limits) == ZMT_OK;
}

static inline bool frame_bindings(zmt_residency_set *set, zmt_argbuf *table,
    zmt_resident resident[4], zmt_descriptor bindings[4])
{
    if (zmt_residency_init(set, resident, 4) != ZMT_OK ||
        zmt_argbuf_init(table, bindings, 4) != ZMT_OK)
        return false;
    for (uint32_t i = 0; i < 4; ++i) {
        zmt_resource_ref ref = { i, 1, (zmt_resource_kind)(ZMT_BUFFER + i) };
        if (zmt_residency_register(set, ref, 256 + i) != ZMT_OK ||
            zmt_argbuf_set(table, i, set, ref) != ZMT_OK)
            return false;
    }
    return zmt_argbuf_validate(table, set) == ZMT_OK;
}

static inline bool build_frame(frame_result *out)
{
    zmt_storage_request stream = { .cpu_access = true, .gpu_access = true };
    zmt_resident resident[4];
    zmt_descriptor bindings[4];
    zmt_residency_set set;
    zmt_argbuf table;
    zmt_icb icb;
    unsigned char records[3 * ZMT_ICB_STRIDE], scratch[FRAME_PASSES * FRAME_PASSES];

    if (zmt_plan_storage(&frame_device, stream, &out->stream) != ZMT_OK ||
        zmt_plan_render_pass(&frame_device, 1920, 1080, frame_attachments, FRAME_ATTACHMENTS,
                             out->attachments, &out->render) != ZMT_OK ||
        zmt_heap_plan(frame_resources, FRAME_TARGETS, frame_accesses, FRAME_ACCESS_COUNT,
                      FRAME_PASSES, out->placements, &out->heap) != ZMT_OK ||
        zmt_fence_solve(frame_passes, FRAME_PASSES, frame_accesses, FRAME_ACCESS_COUNT,
                        FRAME_TARGETS, out->placements, scratch, sizeof scratch, out->sync,
                        FRAME_PASSES, &out->sync_count) != ZMT_OK ||
        !frame_bindings(&set, &table, resident, bindings) || !frame_commands(&icb, records, sizeof records))
        return false;

    const zmt_session session = {
        .storage = &out->stream, .render_pass = &out->render,
        .attachments = out->attachments, .attachment_count = FRAME_ATTACHMENTS,
        .resident_count = set.count, .descriptor_count = table.count, .icb = &icb,
        .heap = &out->heap, .sync = out->sync, .sync_count = out->sync_count,
    };
    return zmt_session_digest(&session, &out->digest) == ZMT_OK;
}

#endif

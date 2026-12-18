/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMETAL_H
#define ZMETAL_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    ZMT_OK, ZMT_INVALID, ZMT_FULL, ZMT_STALE, ZMT_MISS
} zmt_status;

typedef enum { ZMT_SHARED, ZMT_PRIVATE, ZMT_MEMORYLESS } zmt_storage;
typedef struct {
    bool unified, memoryless;
    uint32_t tile_width, tile_height;
    uint64_t tile_budget;
} zmt_device;

typedef struct {
    bool cpu_access, gpu_access;
    bool transient_attachment;
    uint64_t tile_bytes;
} zmt_storage_request;

typedef struct {
    zmt_storage mode;
    bool staged_blit;
} zmt_storage_plan;

zmt_status zmt_plan_storage(const zmt_device *, zmt_storage_request,
                            zmt_storage_plan *);

typedef enum { ZMT_LOAD_DONT_CARE, ZMT_LOAD, ZMT_CLEAR } zmt_load;
typedef enum {
    ZMT_STORE_DONT_CARE, ZMT_STORE, ZMT_RESOLVE, ZMT_STORE_AND_RESOLVE
} zmt_store;

typedef struct {
    uint32_t bytes_per_sample, samples;
    bool transient;
    zmt_load load;
    zmt_store store;
} zmt_attachment;

typedef struct {
    zmt_storage storage;
    zmt_load load;
    zmt_store store;
    uint64_t tile_bytes;
} zmt_attachment_plan;

typedef struct {
    uint64_t tile_bytes, private_dram_bytes, planned_dram_bytes, dram_saved;
} zmt_pass_plan;

zmt_status zmt_plan_render_pass(const zmt_device *, uint32_t width,
    uint32_t height, const zmt_attachment *, size_t count,
    zmt_attachment_plan *, zmt_pass_plan *);

typedef enum {
    ZMT_RESOURCE_NONE, ZMT_BUFFER, ZMT_TEXTURE, ZMT_SAMPLER, ZMT_ACCELERATION
} zmt_resource_kind;

typedef struct {
    uint64_t token;
    uint32_t generation;
    zmt_resource_kind kind;
} zmt_resident;

typedef struct {
    zmt_resident *slots;
    size_t capacity, count;
} zmt_residency_set;

typedef struct {
    uint32_t id, generation;
    zmt_resource_kind kind;
} zmt_resource_ref;

typedef struct {
    uint64_t token;
    zmt_resource_ref ref;
} zmt_descriptor;

typedef struct {
    zmt_descriptor *slots;
    size_t capacity, count;
} zmt_argbuf;

zmt_status zmt_residency_init(zmt_residency_set *, zmt_resident *, size_t);
zmt_status zmt_residency_register(zmt_residency_set *, zmt_resource_ref, uint64_t token);
zmt_status zmt_residency_unregister(zmt_residency_set *, zmt_resource_ref);
zmt_status zmt_argbuf_init(zmt_argbuf *, zmt_descriptor *, size_t);
zmt_status zmt_argbuf_set(zmt_argbuf *, size_t slot, const zmt_residency_set *,
                          zmt_resource_ref);
zmt_status zmt_argbuf_validate(const zmt_argbuf *, const zmt_residency_set *);

enum {
    ZMT_DRAW_BYTES = 16, ZMT_DRAW_INDEXED_BYTES = 20, ZMT_ICB_STRIDE = 48,
    ZMT_INHERIT_PIPELINE = 1, ZMT_INHERIT_BUFFERS = 2, ZMT_INHERIT_DEPTH_BIAS = 4
};

typedef enum {
    ZMT_DRAW = 1, ZMT_DRAW_INDEXED, ZMT_DRAW_MESH_THREADGROUPS
} zmt_opcode;

typedef struct {
    unsigned char *records;
    size_t capacity, count;
    uint32_t inheritance;
    int32_t depth_bias_q16[3];
} zmt_icb;

typedef struct {
    uint32_t groups[3], object_threads[3], mesh_threads[3];
} zmt_mesh_dispatch;

typedef struct {
    uint32_t groups[3], object_threads, mesh_threads;
} zmt_mesh_limits;

typedef struct { size_t first, count; } zmt_icb_range;

zmt_status zmt_icb_init(zmt_icb *, unsigned char *, size_t bytes, uint32_t inheritance);
zmt_status zmt_icb_set_depth_bias(zmt_icb *, double bias, double slope, double clamp);
zmt_status zmt_icb_encode_draw(zmt_icb *, const void *, size_t);
zmt_status zmt_icb_encode_indexed(zmt_icb *, const void *, size_t);
zmt_status zmt_icb_encode_mesh(zmt_icb *, zmt_mesh_dispatch, zmt_mesh_limits);
zmt_status zmt_icb_compact(zmt_icb *, const zmt_icb_range *, size_t);

typedef enum { ZMT_RENDER, ZMT_COMPUTE, ZMT_BLIT } zmt_encoder;
typedef struct { uint32_t queue; zmt_encoder encoder; } zmt_pass;

/* Accesses are sorted by pass index. A pass is one encoder scope. */
typedef struct { uint32_t pass, resource; bool write; } zmt_access;
typedef struct { uint64_t bytes, alignment; } zmt_heap_resource;
typedef struct { uint64_t offset, bytes; uint32_t first, last; } zmt_placement;
typedef struct {
    uint64_t private_bytes, peak_bytes, saved_bytes;
    uint32_t reduction_basis_points;
} zmt_heap_stats;

zmt_status zmt_heap_plan(const zmt_heap_resource *, size_t resource_count,
    const zmt_access *, size_t access_count, size_t pass_count,
    zmt_placement *, zmt_heap_stats *);

typedef enum { ZMT_FENCE, ZMT_EVENT } zmt_sync_kind;
typedef struct {
    uint32_t update_pass, wait_pass, update_queue, wait_queue;
    zmt_sync_kind kind;
    uint64_t value;
} zmt_sync;

/* Mutates pass_count squared bytes of caller scratch, including on ZMT_FULL. */
zmt_status zmt_fence_solve(const zmt_pass *, size_t pass_count,
    const zmt_access *, size_t access_count, size_t resource_count,
    const zmt_placement *optional_heap, unsigned char *scratch, size_t scratch_bytes,
    zmt_sync *, size_t sync_capacity, size_t *sync_count);

typedef struct {
    uint64_t digest;
    size_t offset, key_size, binary_size;
} zmt_archive_entry;

typedef struct {
    zmt_archive_entry *entries;
    unsigned char *bytes;
    size_t capacity, byte_capacity, count, used;
    uint64_t version, hits, misses;
} zmt_archive;

typedef struct { const unsigned char *data; size_t size; } zmt_binary;

zmt_status zmt_archive_init(zmt_archive *, uint64_t version, zmt_archive_entry *,
    size_t entry_capacity, unsigned char *, size_t byte_capacity);
zmt_status zmt_archive_reset(zmt_archive *, uint64_t version);
zmt_status zmt_archive_insert(zmt_archive *, uint64_t version, bool fast_math,
    const void *key, size_t key_size, const void *binary, size_t binary_size);
zmt_status zmt_archive_lookup(zmt_archive *, uint64_t version, bool fast_math,
    const void *key, size_t key_size, zmt_binary *);

typedef struct {
    const zmt_storage_plan *storage;
    const zmt_pass_plan *render_pass;
    const zmt_attachment_plan *attachments;
    size_t attachment_count, resident_count, descriptor_count;
    const zmt_icb *icb;
    const zmt_heap_stats *heap;
    const zmt_sync *sync;
    size_t sync_count;
} zmt_session;

zmt_status zmt_session_digest(const zmt_session *, uint64_t *);

#endif

/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKMEM_H
#define ZVKMEM_H

#include <zcontract/zcontract.h>

#define ZVKM_FLI 64
#define ZVKM_SLI 16
#define ZVKM_MAX_MEMORY_TYPES 32
#define ZVKM_MAX_HEAPS 16

enum zvkm_resource_kind { ZVKM_LINEAR = 0, ZVKM_OPTIMAL = 1 };

/* Internal metadata. Allocate these objects as arrays and leave their fields alone. */
struct zvkm_node {
    uint64_t offset, size, alignment;
    uint32_t prev, next, list_prev, list_next, generation;
    enum zvkm_resource_kind kind;
    bool live;
};

struct zvkm_block {
    struct zvkm_node *nodes;
    uint64_t block_size, buffer_image_granularity, used_bytes, fl_bitmap;
    uint32_t node_cap, first, available, spare_count, live_allocations;
    uint32_t sl_bitmap[ZVKM_FLI];
    uint32_t heads[ZVKM_FLI][ZVKM_SLI];
};

struct zvkm_allocation {
    uint64_t offset, size;
    zcontract_handle handle;
};

struct zvkm_stats {
    uint64_t used_bytes, free_bytes, largest_free_block;
    double fragmentation_ratio;
    uint32_t live_allocations;
};

/* Handles are local to one initialization of one block. On false, all supplied
 * objects remain unchanged. Caller storage must be disjoint for each call. */
bool zvkm_block_init(struct zvkm_block *block, struct zvkm_node *nodes,
                     uint32_t node_cap, uint64_t block_size,
                     uint64_t buffer_image_granularity);
bool zvkm_alloc(struct zvkm_block *block, uint64_t size, uint64_t alignment,
                enum zvkm_resource_kind kind, struct zvkm_allocation *out);
bool zvkm_free(struct zvkm_block *block, zcontract_handle handle);
bool zvkm_block_stats(const struct zvkm_block *block, struct zvkm_stats *out);

enum zvkm_memory_property {
    ZVKM_DEVICE_LOCAL = 1u << 0,
    ZVKM_HOST_VISIBLE = 1u << 1,
    ZVKM_HOST_COHERENT = 1u << 2,
    ZVKM_HOST_CACHED = 1u << 3,
    ZVKM_LAZILY_ALLOCATED = 1u << 4
};

enum zvkm_usage {
    ZVKM_GPU_ONLY, ZVKM_CPU_TO_GPU, ZVKM_GPU_TO_CPU, ZVKM_TRANSIENT_ATTACHMENT
};

struct zvkm_memory_type { uint32_t property_flags, heap_index; };
struct zvkm_heap { uint64_t budget, usage; };
struct zvkm_device_caps {
    uint32_t type_count, heap_count;
    struct zvkm_memory_type types[ZVKM_MAX_MEMORY_TYPES];
    struct zvkm_heap heaps[ZVKM_MAX_HEAPS];
};

/* Rank by preferred flag count, then remaining bytes, then lowest type index. */
bool zvkm_select_memory_type(const struct zvkm_device_caps *caps,
                             enum zvkm_usage usage, uint32_t type_bits_mask,
                             uint64_t size, uint32_t *out_index);

struct zvkm_resource {
    uint64_t id, size, alignment;
    enum zvkm_resource_kind kind;
    uint32_t first_pass, last_pass;
};

struct zvkm_placement { uint64_t id, offset; };
struct zvkm_alias_plan {
    uint64_t total_heap_bytes;
    double aliasing_savings_ratio;
};

/* One work entry and one output placement per resource. Work contents are
 * unspecified on success. The same order as the input is used for placements. */
struct zvkm_alias_work {
    uint64_t offset, best_offset, high;
    size_t choice, next;
    bool placed;
};

bool zvkm_plan_aliasing(const struct zvkm_resource *resources, size_t count,
                        uint64_t buffer_image_granularity,
                        struct zvkm_alias_work *work, size_t work_count,
                        struct zvkm_placement *placements, size_t placement_count,
                        struct zvkm_alias_plan *out);

struct zvkm_move {
    uint64_t src_offset, dst_offset, size;
    zcontract_handle handle;
};

/* Apply copies in the emitted order. A move's source and destination are
 * disjoint. The plan describes a relocation and leaves block metadata intact. */
bool zvkm_plan_defrag(const struct zvkm_block *block, struct zvkm_move *moves,
                      size_t capacity, size_t *out_count);

/* Hashes physical ranges and allocator state followed by placements in input
 * order. Pass a null plan, null placements and count zero to hash only a block.
 * A false return preserves the output. */
bool zvkm_block_digest(const struct zvkm_block *block,
                       const struct zvkm_alias_plan *plan,
                       const struct zvkm_placement *placements, size_t count,
                       uint64_t *out);

#endif

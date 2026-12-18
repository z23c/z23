/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTELEMETRY_H
#define ZTELEMETRY_H

#include <stddef.h>
#include <stdint.h>

enum { ZTLM_MAX_PASSES = 16 };

typedef struct {
    uint64_t cpu_us, gpu_us, draw_calls, visible_instances, triangles, streaming_wait_us;
} ztlm_pass;

typedef enum { ZTLM_BALANCED, ZTLM_CPU, ZTLM_GPU } ztlm_bound;

typedef struct {
    ztlm_pass passes[ZTLM_MAX_PASSES], total;
    size_t pass_count;
    uint64_t elapsed_us;
    ztlm_bound bound;
} ztlm_frame;

typedef struct {
    ztlm_frame *frames;
    size_t cap, count, next;
} ztlm_ring;

typedef struct {
    uint64_t p50, p95, p99, max;
    size_t count, hitches;
    ztlm_frame latest;
} ztlm_summary;

bool ztlm_init(ztlm_ring *ring, ztlm_frame *storage, size_t cap);
bool ztlm_record(ztlm_ring *ring, const ztlm_pass *passes, size_t count);
bool ztlm_summarize(const ztlm_ring *ring, uint64_t budget_us, ztlm_summary *out);
/* Returns length excluding NUL, or zero on failure. NULL with size zero measures. */
size_t ztlm_report(const ztlm_summary *summary, char *buf, size_t size);
uint64_t ztlm_digest(const ztlm_summary *summary);

typedef enum { ZTLM_RAM, ZTLM_VRAM, ZTLM_POOLS } ztlm_pool;
typedef enum {
    ZTLM_GEOMETRY, ZTLM_TEXTURES, ZTLM_LIGHTMAPS, ZTLM_PHYSICS,
    ZTLM_AUDIO, ZTLM_WORLD_CELLS, ZTLM_SCRATCH, ZTLM_CATEGORIES
} ztlm_category;

typedef struct {
    uint64_t used_bytes, peak_bytes, budget_bytes;
    bool breached;
} ztlm_meter;

/* Zero initialize. Set limits before charging. Zero is a hard threshold. */
typedef struct {
    ztlm_meter total[ZTLM_POOLS];
    ztlm_meter category[ZTLM_POOLS][ZTLM_CATEGORIES];
} ztlm_ledger;

bool ztlm_add(ztlm_ledger *ledger, ztlm_pool pool, ztlm_category category, uint64_t bytes);
bool ztlm_sub(ztlm_ledger *ledger, ztlm_pool pool, ztlm_category category, uint64_t bytes);

typedef struct { uint32_t index, generation; } ztlm_handle;
typedef enum {
    ZTLM_EMPTY, ZTLM_SKELETON, ZTLM_CLIP, ZTLM_MORPH, ZTLM_MATERIAL
} ztlm_kind;

typedef struct {
    ztlm_kind kind;
    union {
        uint32_t joint_count;
        struct { double duration_s; uint32_t joint_count; ztlm_handle skeleton; } clip;
        uint32_t target_count;
        struct { uint32_t material_id; ztlm_handle morph; } binding;
    };
} ztlm_resource;

typedef struct {
    ztlm_resource resource;
    uint32_t generation;
} ztlm_slot;

typedef struct { ztlm_slot *slots; size_t cap; } ztlm_registry;

/* Handles belong to one registry lifetime. Generation zero is invalid. */
bool ztlm_registry_init(ztlm_registry *reg, ztlm_slot *slots, size_t cap);
bool ztlm_insert(ztlm_registry *reg, const ztlm_resource *resource, ztlm_handle *out);
const ztlm_resource *ztlm_lookup(const ztlm_registry *reg, ztlm_handle handle);
bool ztlm_remove(ztlm_registry *reg, ztlm_handle handle);

#endif

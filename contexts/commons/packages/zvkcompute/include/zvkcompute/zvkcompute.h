/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKCOMPUTE_H
#define ZVKCOMPUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZVC_MAX_PASSES = 64, ZVC_MAX_RESOURCES = 128, ZVC_MAX_USES = 1024,
    ZVC_MAX_BARRIERS = 2 * ZVC_MAX_USES, ZVC_NONE = UINT16_MAX
};

/* Vulkan Synchronization2 encodings. Queue family IGNORED is also used to
 * declare concurrent sharing. Queue configuration uses real family indices. */
#define ZVC_FAMILY_IGNORED UINT32_MAX
#define ZVC_ALL_COMMANDS UINT64_C(0x10000)
#define ZVC_MEMORY_READ UINT64_C(0x8000)
#define ZVC_MEMORY_WRITE UINT64_C(0x10000)
#define ZVC_LAYOUT_UNDEFINED UINT32_C(0)
#define ZVC_LAYOUT_PRESENT UINT32_C(1000001002)

typedef enum { ZVC_GRAPHICS, ZVC_COMPUTE, ZVC_TRANSFER, ZVC_QUEUE_COUNT } zvc_queue;
typedef enum { ZVC_BUFFER, ZVC_TILED_IMAGE } zvc_kind;
typedef enum {
    ZVC_OK, ZVC_INVALID, ZVC_LIMIT, ZVC_CYCLE, ZVC_UNINITIALIZED, ZVC_OVERFLOW
} zvc_result;
typedef enum {
    ZVC_BEFORE, ZVC_RELEASE, ZVC_ACQUIRE
} zvc_barrier_kind;
typedef enum {
    ZVC_RAW = 1, ZVC_WAR = 2, ZVC_WAW = 4, ZVC_LAYOUT = 8, ZVC_OWNERSHIP = 16
} zvc_hazard;

typedef struct {
    uint32_t family[ZVC_QUEUE_COUNT];
    uint64_t timeline_base[ZVC_QUEUE_COUNT];
    uint64_t buffer_image_granularity;
} zvc_config;

typedef struct {
    const char *name;
    zvc_kind kind;
    bool transient, sink;
    uint32_t initial_layout, initial_family;
    uint64_t size, alignment;
} zvc_resource;

typedef struct {
    const char *name;
    zvc_queue queue;
    bool sink;
} zvc_pass;

/* At most one whole-resource use per pass. Read and write contain the
 * corresponding access flags. PRESENT_SRC_KHR uses both masks zero. */
typedef struct {
    uint16_t pass, resource;
    uint32_t layout;
    uint64_t stages, read, write;
} zvc_use;

typedef struct {
    zvc_pass passes[ZVC_MAX_PASSES];
    zvc_resource resources[ZVC_MAX_RESOURCES];
    zvc_use uses[ZVC_MAX_USES];
    uint64_t requires[ZVC_MAX_PASSES];
    uint16_t pass_count, resource_count, use_count;
} zvc_graph;

typedef struct {
    uint16_t pass, resource;
    zvc_barrier_kind kind;
    unsigned hazards;
    uint32_t old_layout, new_layout, src_family, dst_family;
    uint64_t src_stage, src_access, dst_stage, dst_access;
} zvc_barrier;

typedef struct {
    uint16_t wave;
    /* One signal on this pass's queue; one wait slot per source queue.
     * Every nonzero entry uses ALL_COMMANDS. Zero means absent. */
    uint64_t signal, wait[ZVC_QUEUE_COUNT];
    /* Before resource barriers, emit one global execution or alias barrier
     * with ALL_COMMANDS scopes. Alias adds MEMORY_WRITE -> MEMORY_READ|WRITE. */
    bool execution_before, alias_before;
} zvc_submission;

typedef struct {
    uint16_t first_pass, last_pass; /* Inclusive indices in plan.order. */
    uint64_t offset, size, alignment;
} zvc_allocation;

typedef struct {
    zvc_allocation allocations[ZVC_MAX_RESOURCES];
    uint64_t bytes, unaliased_bytes;
    /* Exact percentage is 100 * saved_bytes / unaliased_bytes (0 if empty). */
    uint64_t saved_bytes;
} zvc_alias_heap;

typedef struct {
    uint64_t live;
    uint16_t order[ZVC_MAX_PASSES];
    uint16_t count, wave_count, barrier_count;
    zvc_submission submissions[ZVC_MAX_PASSES]; /* Indexed by pass ID. */
    zvc_barrier barriers[ZVC_MAX_BARRIERS];
    zvc_alias_heap heap;
} zvc_plan;

/* Scratch has no state between calls. Each concurrently active compile needs
 * distinct graph/plan/workspace objects and a stable configuration. */
typedef struct {
    uint16_t use_at[ZVC_MAX_RESOURCES][ZVC_MAX_PASSES];
    uint64_t edges[ZVC_MAX_PASSES], ordering[ZVC_MAX_PASSES];
    uint16_t last_on_queue[ZVC_MAX_RESOURCES][ZVC_QUEUE_COUNT];
} zvc_workspace;

void zvc_graph_init(zvc_graph *graph);
zvc_result zvc_add_pass(zvc_graph *graph, zvc_pass pass, uint16_t *id);
zvc_result zvc_add_resource(zvc_graph *graph, zvc_resource resource, uint16_t *id);
zvc_result zvc_add_use(zvc_graph *graph, zvc_use use);
zvc_result zvc_require(zvc_graph *graph, uint16_t pass, uint16_t predecessor);

/* Accesses establish resource order by pass ID. Explicit edges may point
 * either direction when consistent with that order. Any failure clears plan. */
zvc_result zvc_compile(const zvc_graph *graph, const zvc_config *config,
                       zvc_workspace *workspace, zvc_plan *plan);
bool zvc_verify_heap(const zvc_graph *graph, const zvc_config *config,
                     const zvc_plan *plan);
double zvc_savings_percent(const zvc_alias_heap *heap);

#endif

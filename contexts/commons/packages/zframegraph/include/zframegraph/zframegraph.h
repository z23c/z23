/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFRAMEGRAPH_H
#define ZFRAMEGRAPH_H

#include <stddef.h>
#include <stdint.h>

#define ZFG_NIL UINT32_MAX

typedef enum {
    ZFG_OK = 0,
    ZFG_ERR_ARG,
    ZFG_ERR_STATE,
    ZFG_ERR_RANGE,
    ZFG_ERR_NOT_FOUND,
    ZFG_ERR_DUPLICATE,
    ZFG_ERR_SELF_LOOP,
    ZFG_ERR_CYCLE,
    ZFG_ERR_FULL,
    ZFG_ERR_OVERFLOW,
    ZFG_ERR_UNWRITTEN
} zfg_status;

typedef enum {
    ZFG_GRAPHICS = 0,
    ZFG_ASYNC_COMPUTE = 1,
    ZFG_TRANSFER = 2
} zfg_queue;

typedef enum {
    ZFG_READ = 0,
    ZFG_WRITE = 1,
    ZFG_PRESENT = 2,
    ZFG_DISCARD = 3
} zfg_usage_type;

typedef enum {
    ZFG_LAYOUT_UNDEFINED = 0,
    ZFG_LAYOUT_GENERAL,
    ZFG_LAYOUT_SHADER_READ,
    ZFG_LAYOUT_COLOR_ATTACHMENT,
    ZFG_LAYOUT_DEPTH_STENCIL,
    ZFG_LAYOUT_TRANSFER_SRC,
    ZFG_LAYOUT_TRANSFER_DST,
    ZFG_LAYOUT_PRESENT
} zfg_layout;

enum {
    ZFG_ACCESS_NONE = 0,
    ZFG_ACCESS_SHADER_READ = 1u << 0,
    ZFG_ACCESS_SHADER_WRITE = 1u << 1,
    ZFG_ACCESS_COLOR_READ = 1u << 2,
    ZFG_ACCESS_COLOR_WRITE = 1u << 3,
    ZFG_ACCESS_DEPTH_READ = 1u << 4,
    ZFG_ACCESS_DEPTH_WRITE = 1u << 5,
    ZFG_ACCESS_TRANSFER_READ = 1u << 6,
    ZFG_ACCESS_TRANSFER_WRITE = 1u << 7,
    ZFG_ACCESS_PRESENT_READ = 1u << 8
};

#define ZFG_ACCESS_WRITE_MASK (ZFG_ACCESS_SHADER_WRITE | ZFG_ACCESS_COLOR_WRITE | \
    ZFG_ACCESS_DEPTH_WRITE | ZFG_ACCESS_TRANSFER_WRITE)
#define ZFG_ACCESS_ALL ((ZFG_ACCESS_PRESENT_READ << 1) - 1u)
#define ZFG_PASS_SIDE_EFFECT 1u
#define ZFG_BARRIER_ALIAS 1u
#define ZFG_BARRIER_INITIAL 2u
#define ZFG_BARRIER_DISCARD 4u
#define ZFG_SEMAPHORE_ALIAS 1u

typedef struct {
    uint32_t id;
    uint64_t size, alignment;
    uint32_t initial_layout, initial_access;
    uint8_t transient, external;
} zfg_resource_desc;

typedef struct {
    zfg_resource_desc desc;
    uint32_t present;
} zfg_resource;

typedef struct {
    uint32_t id, queue, flags;
} zfg_pass_desc;

typedef struct {
    zfg_pass_desc desc;
    uint32_t present, mark;
} zfg_pass;

typedef struct {
    uint32_t pass_id, resource_id, type, layout, access;
} zfg_usage;

typedef struct {
    uint32_t before, after;
} zfg_dependency;

typedef struct {
    zfg_resource *resources;
    zfg_pass *passes;
    zfg_usage *usages;
    zfg_dependency *dependencies;
    uint32_t resource_capacity, pass_capacity;
    uint32_t usage_capacity, dependency_capacity;
    uint32_t resource_count, pass_count, usage_count, dependency_count;
    uint32_t state;
} zfg_graph;

typedef struct {
    uint32_t pass_id, queue;
    size_t first_barrier, barrier_count, first_wait, wait_count;
} zfg_scheduled_pass;

typedef struct {
    uint32_t pass_id, resource_id, previous_resource;
    uint32_t old_layout, new_layout, src_access, dst_access, flags;
    uint32_t src_queue, dst_queue; /* Equal when no ownership transfer is needed. */
    uint64_t offset;
} zfg_barrier;

typedef struct {
    uint32_t resource_id, previous_resource, signal_pass, wait_pass;
    uint32_t signal_queue, wait_queue, flags;
    uint64_t value;
} zfg_semaphore;

typedef struct {
    uint32_t resource_id, first_schedule, last_schedule;
    uint64_t offset, size, alignment;
} zfg_allocation;

typedef struct {
    void *memory;
    size_t bytes;
} zfg_workspace;

typedef struct {
    zfg_scheduled_pass *passes;
    zfg_barrier *barriers;
    zfg_semaphore *semaphores;
    zfg_allocation *allocations;
    size_t pass_capacity, barrier_capacity, semaphore_capacity, allocation_capacity;
    size_t pass_count, barrier_count, semaphore_count, allocation_count;
    uint64_t naive_bytes, peak_bytes, saved_bytes, digest;
} zfg_plan;

/* All arrays and the workspace are owned by the caller. Zero-capacity arrays
 * may be null. Distinct arrays and descriptor inputs must not overlap. */
zfg_status zfg_init(zfg_graph *graph, zfg_resource *resources, uint32_t resource_capacity,
                    zfg_pass *passes, uint32_t pass_capacity,
                    zfg_usage *usages, uint32_t usage_capacity,
                    zfg_dependency *dependencies, uint32_t dependency_capacity);
size_t zfg_workspace_bytes(uint32_t resource_capacity, uint32_t pass_capacity);

zfg_status zfg_add_resource(zfg_graph *graph, const zfg_resource_desc *desc);
zfg_status zfg_add_pass(zfg_graph *graph, const zfg_pass_desc *desc);
zfg_status zfg_add_dependency(zfg_graph *graph, uint32_t before, uint32_t after);
/* READ and PRESENT inherit the latest writer. WRITE and DISCARD also inherit
 * write-after-write and read-after-write edges. All additions are atomic. */
zfg_status zfg_add_usage(zfg_graph *graph, const zfg_usage *usage);

/* External writes, presents, and side-effect passes root the backward live
 * walk. The schedule is topological with pass ID as the deterministic tie
 * break. Transient first and last schedule positions are inclusive. */
zfg_status zfg_compile(const zfg_graph *graph, const zfg_workspace *workspace,
                       zfg_plan *plan);
const char *zfg_status_name(zfg_status status);

#endif

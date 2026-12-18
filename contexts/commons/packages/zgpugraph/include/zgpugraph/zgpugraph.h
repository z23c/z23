/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPUGRAPH_H
#define ZGPUGRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZGPUGRAPH_NONE UINT32_MAX

enum {
    ZGPUGRAPH_MAX_PASSES = 32,
    ZGPUGRAPH_MAX_RESOURCES = 32,
    ZGPUGRAPH_MAX_EDGES = 128,
    ZGPUGRAPH_MAX_DEPENDENCIES = 256,
    ZGPUGRAPH_MAX_BARRIERS = ZGPUGRAPH_MAX_EDGES +
        ZGPUGRAPH_MAX_RESOURCES * (ZGPUGRAPH_MAX_RESOURCES - 1) / 2,
    ZGPUGRAPH_MAX_SYNCS = ZGPUGRAPH_MAX_PASSES * (ZGPUGRAPH_MAX_PASSES - 1) / 2
};

enum zgpugraph_status {
    ZGPUGRAPH_OK,
    ZGPUGRAPH_INVALID_ARGUMENT,
    ZGPUGRAPH_CAPACITY,
    ZGPUGRAPH_CONFLICT,
    ZGPUGRAPH_CYCLE,
    ZGPUGRAPH_OVERFLOW
};

enum zgpugraph_queue {
    ZGPUGRAPH_QUEUE_GRAPHICS,
    ZGPUGRAPH_QUEUE_ASYNC_COMPUTE,
    ZGPUGRAPH_QUEUE_TRANSFER,
    ZGPUGRAPH_QUEUE_COUNT
};

enum zgpugraph_edge_type {
    ZGPUGRAPH_READ,
    ZGPUGRAPH_WRITE,
    ZGPUGRAPH_PRESENT
};

enum zgpugraph_layout {
    ZGPUGRAPH_LAYOUT_UNDEFINED,
    ZGPUGRAPH_LAYOUT_GENERAL,
    ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT,
    ZGPUGRAPH_LAYOUT_DEPTH_ATTACHMENT,
    ZGPUGRAPH_LAYOUT_SHADER_READ,
    ZGPUGRAPH_LAYOUT_TRANSFER_SRC,
    ZGPUGRAPH_LAYOUT_TRANSFER_DST,
    ZGPUGRAPH_LAYOUT_PRESENT,
    ZGPUGRAPH_LAYOUT_COUNT
};

enum zgpugraph_access {
    ZGPUGRAPH_ACCESS_SHADER_READ = 1u << 0,
    ZGPUGRAPH_ACCESS_SHADER_WRITE = 1u << 1,
    ZGPUGRAPH_ACCESS_COLOR_READ = 1u << 2,
    ZGPUGRAPH_ACCESS_COLOR_WRITE = 1u << 3,
    ZGPUGRAPH_ACCESS_DEPTH_READ = 1u << 4,
    ZGPUGRAPH_ACCESS_DEPTH_WRITE = 1u << 5,
    ZGPUGRAPH_ACCESS_TRANSFER_READ = 1u << 6,
    ZGPUGRAPH_ACCESS_TRANSFER_WRITE = 1u << 7,
    ZGPUGRAPH_ACCESS_PRESENT = 1u << 8
};

enum zgpugraph_hazard {
    ZGPUGRAPH_HAZARD_NONE,
    ZGPUGRAPH_HAZARD_RAW,
    ZGPUGRAPH_HAZARD_WAW,
    ZGPUGRAPH_HAZARD_WAR
};

enum zgpugraph_barrier_flag {
    ZGPUGRAPH_BARRIER_LAYOUT = 1u << 0,
    ZGPUGRAPH_BARRIER_OWNERSHIP = 1u << 1,
    ZGPUGRAPH_BARRIER_ALIAS = 1u << 2
};

struct zgpugraph_resource_desc {
    uint64_t size;
    uint64_t alignment;
    enum zgpugraph_layout initial_layout;
    uint32_t initial_access;
    enum zgpugraph_queue initial_queue;
    bool transient;
    bool external_output;
};

struct zgpugraph_pass {
    enum zgpugraph_queue queue;
};

struct zgpugraph_resource {
    struct zgpugraph_resource_desc desc;
    uint32_t last_write_pass;
    uint32_t last_write_edge;
};

struct zgpugraph_edge {
    uint32_t pass;
    uint32_t resource;
    enum zgpugraph_edge_type type;
    enum zgpugraph_layout layout;
    uint32_t access;
};

struct zgpugraph_dependency {
    uint32_t before;
    uint32_t after;
};

struct zgpugraph_compiled_pass {
    uint32_t id;
    enum zgpugraph_queue queue;
    uint32_t first_barrier;
    uint32_t barrier_count;
    uint32_t first_wait;
    uint32_t wait_count;
    uint32_t first_signal;
    uint32_t signal_count;
};

struct zgpugraph_barrier {
    uint32_t pass;
    uint32_t resource;
    enum zgpugraph_queue src_queue;
    enum zgpugraph_queue dst_queue;
    enum zgpugraph_layout old_layout;
    enum zgpugraph_layout new_layout;
    uint32_t src_access;
    uint32_t dst_access;
    enum zgpugraph_hazard hazard;
    uint32_t flags;
};

struct zgpugraph_semaphore {
    uint32_t id;
    uint32_t pass;
    uint32_t other_pass;
    uint32_t resource;
    enum zgpugraph_queue queue;
};

struct zgpugraph_allocation {
    uint32_t resource;
    uint32_t first_use;
    uint32_t last_use;
    uint64_t size;
    uint64_t alignment;
    uint64_t offset;
};

struct zgpugraph_compiled {
    bool valid;
    uint64_t digest;
    uint64_t heap_size;
    uint32_t pass_count;
    uint32_t barrier_count;
    uint32_t wait_count;
    uint32_t signal_count;
    uint32_t allocation_count;
    struct zgpugraph_compiled_pass passes[ZGPUGRAPH_MAX_PASSES];
    struct zgpugraph_barrier barriers[ZGPUGRAPH_MAX_BARRIERS];
    struct zgpugraph_semaphore waits[ZGPUGRAPH_MAX_SYNCS];
    struct zgpugraph_semaphore signals[ZGPUGRAPH_MAX_SYNCS];
    struct zgpugraph_allocation allocations[ZGPUGRAPH_MAX_RESOURCES];
};

struct zgpugraph {
    bool initialized;
    uint32_t pass_count;
    uint32_t resource_count;
    uint32_t edge_count;
    uint32_t dependency_count;
    struct zgpugraph_pass passes[ZGPUGRAPH_MAX_PASSES];
    struct zgpugraph_resource resources[ZGPUGRAPH_MAX_RESOURCES];
    struct zgpugraph_edge edges[ZGPUGRAPH_MAX_EDGES];
    struct zgpugraph_dependency dependencies[ZGPUGRAPH_MAX_DEPENDENCIES];
    struct zgpugraph_compiled compiled;
};

enum zgpugraph_status zgpugraph_init(struct zgpugraph *graph);
enum zgpugraph_status zgpugraph_add_pass(struct zgpugraph *graph,
    enum zgpugraph_queue queue, uint32_t *pass_id);
enum zgpugraph_status zgpugraph_add_resource(struct zgpugraph *graph,
    const struct zgpugraph_resource_desc *desc, uint32_t *resource_id);
enum zgpugraph_status zgpugraph_add_edge(struct zgpugraph *graph,
    uint32_t pass, uint32_t resource, enum zgpugraph_edge_type type,
    enum zgpugraph_layout layout, uint32_t access);
enum zgpugraph_status zgpugraph_add_dependency(struct zgpugraph *graph,
    uint32_t before, uint32_t after);
enum zgpugraph_status zgpugraph_compile(struct zgpugraph *graph);
const struct zgpugraph_compiled *zgpugraph_get_compiled(
    const struct zgpugraph *graph);
uint64_t zgpugraph_digest(const struct zgpugraph *graph);

#endif

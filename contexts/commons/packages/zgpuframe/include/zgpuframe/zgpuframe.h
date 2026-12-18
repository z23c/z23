/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPUFRAME_H
#define ZGPUFRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZGPUFRAME_MAX_FRAMES = 4,
    ZGPUFRAME_RETIRE_CAP = 32,
    ZGPUFRAME_STAGE_CAP = 64,
    ZGPUFRAME_SAMPLE_CAP = 128
};

typedef uint64_t zgpuframe_handle;

enum zgpuframe_state {
    ZGPUFRAME_READY = 1,
    ZGPUFRAME_LOST = 2,
    ZGPUFRAME_RECOVERING = 3,
    ZGPUFRAME_FAILED = 4
};

typedef struct {
    uint64_t timeline;
    uint32_t generation;
    bool acquired;
    bool submitted;
    bool profiled;
} zgpuframe_frame;

typedef struct {
    uint64_t resource;
    uint64_t timeline;
} zgpuframe_retired;

typedef struct {
    uint64_t timeline;
    size_t offset;
    size_t bytes;
    size_t advance;
} zgpuframe_staging;

typedef struct {
    zgpuframe_frame frames[ZGPUFRAME_MAX_FRAMES];
    zgpuframe_retired retired[ZGPUFRAME_RETIRE_CAP];
    zgpuframe_staging staging[ZGPUFRAME_STAGE_CAP];
    uint64_t samples[ZGPUFRAME_SAMPLE_CAP];
    uint64_t sorted[ZGPUFRAME_SAMPLE_CAP];
} zgpuframe_storage;

typedef struct {
    zgpuframe_storage *storage;
    unsigned char *arena;
    size_t arena_size;
    size_t staging_head;
    size_t staging_tail;
    size_t staging_used;
    uint64_t submitted;
    uint64_t completed;
    uint32_t epoch;
    uint32_t magic;
    enum zgpuframe_state state;
    unsigned frame_count;
    unsigned next_frame;
    unsigned retire_limit;
    unsigned retire_head;
    unsigned retire_count;
    unsigned stage_head;
    unsigned stage_count;
    unsigned sample_limit;
    unsigned sample_next;
    unsigned sample_count;
} zgpuframe;

typedef struct {
    uint64_t p50_ns;
    uint64_t p95_ns;
    uint64_t p99_ns;
    uint64_t min_ns;
    uint64_t max_ns;
    unsigned count;
} zgpuframe_stats;

bool zgpuframe_init(zgpuframe *ctx, zgpuframe_storage *storage,
                    unsigned frame_count, unsigned retire_limit,
                    unsigned sample_limit, void *arena, size_t arena_size);
bool zgpuframe_begin(zgpuframe *ctx, zgpuframe_handle *out);
bool zgpuframe_submit(zgpuframe *ctx, zgpuframe_handle handle);
void *zgpuframe_stage(zgpuframe *ctx, zgpuframe_handle handle,
                      size_t bytes, size_t alignment);
bool zgpuframe_defer(zgpuframe *ctx, zgpuframe_handle handle,
                     uint64_t resource);
bool zgpuframe_poll(zgpuframe *ctx, uint64_t completed,
                    uint64_t *resources, size_t capacity, size_t *count);
bool zgpuframe_timestamps(zgpuframe *ctx, zgpuframe_handle handle,
                          uint64_t begin_ns, uint64_t end_ns);
bool zgpuframe_profile(zgpuframe *ctx, zgpuframe_stats *out);
unsigned zgpuframe_in_flight(const zgpuframe *ctx);
bool zgpuframe_mark_lost(zgpuframe *ctx);
bool zgpuframe_begin_recovery(zgpuframe *ctx);
bool zgpuframe_finish_recovery(zgpuframe *ctx, uint64_t *resources,
                               size_t capacity, size_t *count);
uint64_t zgpuframe_digest(const zgpuframe *ctx);

#endif

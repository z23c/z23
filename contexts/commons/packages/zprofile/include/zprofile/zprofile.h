/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* zprofile — hierarchical scope profiler (C23).
 *
 * Caller-owned storage. No heap. Timestamps are integer nanoseconds
 * supplied by the caller. Names are [A-Za-z0-9_.:-] of length 1..31.
 */
#ifndef ZPROFILE_H
#define ZPROFILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZPROF_NAME_CAP = 32,
    ZPROF_SCOPE_CAP = 24,
    ZPROF_STACK_CAP = 16,
    ZPROF_FRAME_CAP = 64,
    ZPROF_EVENT_CAP = 64,
    ZPROF_TAG_CAP = 16,
    ZPROF_NO_PARENT = 0xffffffffu
};

struct zprof_scope {
    char name[ZPROF_NAME_CAP];
    uint32_t parent;
    uint32_t depth;
    uint64_t calls;
    uint64_t total_ns;
    uint64_t min_ns;
    uint64_t max_ns;
};

struct zprof_event {
    uint32_t scope_id;
    uint32_t depth;
    uint64_t start_ns;
    uint64_t dur_ns;
};

struct zprof_ctx {
    struct zprof_scope scopes[ZPROF_SCOPE_CAP];
    uint32_t scope_count;
    uint32_t stack[ZPROF_STACK_CAP];
    uint64_t stack_t0[ZPROF_STACK_CAP];
    uint32_t stack_depth[ZPROF_STACK_CAP];
    uint32_t depth;
    uint64_t frames[ZPROF_FRAME_CAP];
    uint32_t frame_count;
    uint32_t frame_next;
    struct zprof_event events[ZPROF_EVENT_CAP];
    uint32_t event_count;
    uint32_t event_next;
};

struct zprof_frame_stats {
    uint64_t p50_ns;
    uint64_t p95_ns;
    uint64_t p99_ns;
    uint64_t max_ns;
    uint32_t low1_fps;
    uint32_t n;
};

struct zprof_mem_tag {
    char name[ZPROF_NAME_CAP];
    uint64_t live;
    uint64_t peak;
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t budget;
    bool breach;
};

struct zprof_mem_track {
    struct zprof_mem_tag tags[ZPROF_TAG_CAP];
    uint32_t tag_count;
    uint64_t live;
    uint64_t peak;
};

void zprof_init(struct zprof_ctx *ctx);

/* Open a scope. Returns the scope id, or ZPROF_NO_PARENT on rejection. */
uint32_t zprof_begin_scope(struct zprof_ctx *ctx, const char *name,
                           uint64_t now_ns);

/* Close the innermost scope. now_ns must be >= the matching begin. */
bool zprof_end_scope(struct zprof_ctx *ctx, uint64_t now_ns);

uint32_t zprof_scope_count(const struct zprof_ctx *ctx);
const struct zprof_scope *zprof_scope_at(const struct zprof_ctx *ctx,
                                         uint32_t index);
uint64_t zprof_scope_avg_ns(const struct zprof_scope *scope);

/* Push one frame duration into the bounded ring. */
bool zprof_frame_push(struct zprof_ctx *ctx, uint64_t frame_ns);

/* Nearest-rank percentiles over the live frame window.
 * scratch must hold at least frame_count uint64_t values.
 * low1_fps is 1000000000 / mean_ns of the slowest ceil(n/100) frames,
 * or 0 when that mean is 0. */
bool zprof_frame_stats(const struct zprof_ctx *ctx, uint64_t *scratch,
                       uint32_t scratch_n, struct zprof_frame_stats *out);

void zprof_mem_init(struct zprof_mem_track *track);

/* budget 0 disables the breach check. Returns the tag index, or
 * ZPROF_NO_PARENT when the table is full or the name is rejected. */
uint32_t zprof_mem_tag(struct zprof_mem_track *track, const char *name,
                       uint64_t budget);

bool zprof_mem_alloc(struct zprof_mem_track *track, uint32_t tag,
                     uint64_t bytes);
bool zprof_mem_free(struct zprof_mem_track *track, uint32_t tag,
                    uint64_t bytes);

/* Complete Chrome trace JSON, NUL-terminated. Returns the byte count
 * excluding the NUL, or 0 when the buffer cannot hold the document. */
size_t zprof_export_trace_json(const struct zprof_ctx *ctx, char *buf,
                               size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* ZPROFILE_H */

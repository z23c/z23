/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZASSETPIPE_H
#define ZASSETPIPE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZAP_MAX_NODES = 64,
    ZAP_MAX_DEPS = 8,
    ZAP_HASH_BYTES = 32
};

typedef uint16_t zap_id;
#define ZAP_ID_NONE ((zap_id)UINT16_MAX)

enum zap_status {
    ZAP_OK = 0,
    ZAP_READY,
    ZAP_JOINED,
    ZAP_EMPTY,
    ZAP_BACKPRESSURE,
    ZAP_ERR_ARG,
    ZAP_ERR_CAPACITY,
    ZAP_ERR_ALIAS,
    ZAP_ERR_OVERFLOW,
    ZAP_ERR_UNKNOWN,
    ZAP_ERR_DUPLICATE,
    ZAP_ERR_CYCLE,
    ZAP_ERR_STATE,
    ZAP_ERR_MISMATCH
};

enum zap_state {
    ZAP_STATE_INVALID = 0,
    ZAP_STATE_IDLE,
    ZAP_STATE_PENDING,
    ZAP_STATE_INFLIGHT,
    ZAP_STATE_CANCELLING,
    ZAP_STATE_READY,
    ZAP_STATE_FAILED,
    ZAP_STATE_CANCELLED
};

enum zap_kind {
    ZAP_KIND_DATA = 0,
    ZAP_KIND_TEXTURE = 1,
    ZAP_KIND_MATERIAL = 2,
    ZAP_KIND_MESH = 3
};

struct zap_hash {
    uint8_t width;
    uint8_t bytes[ZAP_HASH_BYTES];
};

struct zap_asset {
    struct zap_hash source;
    struct zap_hash options;
    uint64_t bytes;
    uint32_t kind;
    const zap_id *deps;
    uint16_t dep_count;
};

struct zap_node {
    struct zap_hash source;
    struct zap_hash options;
    uint64_t bytes;
    uint64_t generation;
    uint32_t kind;
    uint32_t priority;
    zap_id deps[ZAP_MAX_DEPS];
    uint16_t dep_count;
    uint16_t refs;
    uint8_t state;
    uint8_t root_active;
};

struct zap_config {
    uint64_t max_inflight_bytes;
    uint32_t max_inflight_jobs;
    uint32_t max_pending;
};

struct zap {
    struct zap_node *nodes;
    size_t node_cap;
    size_t node_count;
    size_t pending_count;
    uint64_t max_inflight_bytes;
    uint64_t active_bytes;
    uint32_t max_inflight_jobs;
    uint32_t inflight_jobs;
    uint32_t max_pending;
    uint32_t magic;
};

struct zap_job {
    struct zap_hash source;
    struct zap_hash options;
    uint64_t bytes;
    uint64_t generation;
    uint32_t kind;
    uint32_t priority;
    zap_id id;
};

/* Hash widths are eight or 32 bytes. The 64-bit form uses big-endian bytes. */
struct zap_hash zap_hash_64(uint64_t value);
struct zap_hash zap_hash_256(const uint8_t bytes[ZAP_HASH_BYTES]);

/* The node array belongs to the caller and is cleared by initialization. */
enum zap_status zap_init(struct zap *pipe, struct zap_node *nodes,
                         size_t node_cap, const struct zap_config *config);
enum zap_status zap_register(struct zap *pipe, const struct zap_asset *asset,
                             zap_id *out_id);
enum zap_status zap_add_dependency(struct zap *pipe, zap_id id, zap_id dependency);

/* A request includes its transitive dependencies. Higher priority runs first. */
enum zap_status zap_request(struct zap *pipe, zap_id id, uint32_t priority);
enum zap_status zap_dispatch(struct zap *pipe, struct zap_job *out_job);

/* Completion accepts READY, FAILED, or CANCELLED. Cancellation of active work
 * finishes when the worker reports CANCELLED with the dispatched generation. */
enum zap_status zap_finish(struct zap *pipe, zap_id id, uint64_t generation,
                           enum zap_state result);
enum zap_status zap_cancel(struct zap *pipe, zap_id id);

enum zap_state zap_asset_state(const struct zap *pipe, zap_id id);
zap_id zap_find(const struct zap *pipe, const struct zap_hash *source,
                const struct zap_hash *options);
uint64_t zap_active_bytes(const struct zap *pipe);
uint32_t zap_inflight_jobs(const struct zap *pipe);
size_t zap_pending_count(const struct zap *pipe);

/* FNV-1a-64 over a canonical little-endian graph and observable runtime state. */
enum zap_status zap_digest(const struct zap *pipe, uint64_t *out_digest);

#ifdef __cplusplus
}
#endif

#endif

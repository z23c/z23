/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDSYNC_H
#define ZWORLDSYNC_H

#include "zassetgraph/zassetgraph.h"
#include "zchunkcache/zchunkcache.h"
#include "zchunkswarm/zchunkswarm.h"
#include "zhotload/zhotload.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum zworldsync_status {
    ZWORLDSYNC_OK = 0,
    ZWORLDSYNC_ERR_ARG,
    ZWORLDSYNC_ERR_STATE,
    ZWORLDSYNC_ERR_CAPACITY,
    ZWORLDSYNC_ERR_OVERFLOW,
    ZWORLDSYNC_ERR_MANIFEST,
    ZWORLDSYNC_ERR_ROOT,
    ZWORLDSYNC_ERR_CACHE,
    ZWORLDSYNC_ERR_DIGEST,
    ZWORLDSYNC_ERR_UNAVAILABLE,
    ZWORLDSYNC_ERR_INCOMPLETE,
    ZWORLDSYNC_ERR_DEPENDENCY,
    ZWORLDSYNC_ERR_VALIDATION,
    ZWORLDSYNC_ERR_ACTIVATION
} zworldsync_status;

typedef enum zworldsync_state {
    ZWORLDSYNC_IDLE = 0,
    ZWORLDSYNC_STAGING,
    ZWORLDSYNC_READY,
    ZWORLDSYNC_ACTIVE
} zworldsync_state;

/* Each asset owns one contiguous, nonempty range in the revision chunk table. */
typedef struct zworldsync_asset {
    uint32_t asset_id;
    size_t first_chunk;
    size_t chunk_count;
} zworldsync_asset;

/* Chunk IDs are SHA3-256 of the exact bytes. The swarm descriptor carries the
 * byte length and scheduling digest. The graph nodes carry asset identities. */
typedef struct zworldsync_revision {
    uint64_t revision_id;
    uint8_t merkle_root[ZAG_HASH_LEN];
    const zag_dag *graph;
    const zworldsync_asset *assets;
    size_t asset_count;
    const zcs_chunk *chunks;
    const zcc_id *chunk_ids;
    size_t chunk_count;
} zworldsync_revision;

typedef struct zworldsync_workspace {
    zcs_request *requests;
    size_t request_capacity;
    zcc_id *missing_ids;
    size_t missing_capacity;
    uint64_t *merkle_work;
    size_t merkle_capacity;
    uint32_t *topo_order;
    size_t topo_capacity;
    zhotload_dependency *dependencies;
    size_t dependency_capacity;
    uint32_t *changed_assets;
    size_t changed_capacity;
} zworldsync_workspace;

typedef struct zworldsync_plan {
    size_t cached_chunks;
    size_t missing_chunks;
    size_t changed_assets;
    size_t request_count;
} zworldsync_plan;

typedef struct zworldsync {
    struct zcc_cache *cache;
    zhotload *hotload;
    zworldsync_workspace work;
    zcs_swarm swarm;
    const zworldsync_revision *active;
    const zworldsync_revision *target;
    const zworldsync_revision *previous;
    zworldsync_plan plan;
    size_t changed_count;
    size_t fetched_chunks;
    size_t rejected_chunks;
    zworldsync_state state;
    uint32_t magic;
} zworldsync;

/* Compute the SHA3-256 root for an immutable revision manifest. */
zworldsync_status zworldsync_revision_root(const zworldsync_revision *revision,
                                           uint8_t out[ZAG_HASH_LEN]);

/* Externally serialize access to sync, the cache and hotload, including readers.
 * The validator may inspect hotload but must not reenter sync or mutate inputs.
 * While syncing, this instance owns the pin state of its revision chunks. */
zworldsync_status zworldsync_init(zworldsync *sync, struct zcc_cache *cache,
                                  zhotload *hotload,
                                  const zworldsync_workspace *workspace);

/* Verify both manifests against their trusted roots and check the live asset set.
 * Pin verified cached content and schedule cache misses.
 * Peer availability bits use target chunk indices and must outlive the swarm. */
zworldsync_status zworldsync_begin(zworldsync *sync,
                                   const zworldsync_revision *active,
                                   const zworldsync_revision *target,
                                   const zcs_peer *peers, size_t peer_count,
                                   zworldsync_plan *plan_out);

/* Replan after every rejected or accepted delivery. The returned request array
 * belongs to sync and is replaced by the next scheduling or begin call. */
zworldsync_status zworldsync_schedule(zworldsync *sync,
                                      const zcs_request **requests_out,
                                      size_t *request_count_out);

/* A SHA3-256 mismatch bans the sender and leaves the chunk missing. A verified
 * delivery is pinned before it can make the revision ready. */
zworldsync_status zworldsync_deliver(zworldsync *sync, size_t peer_index,
                                     size_t chunk_index, const void *data,
                                     size_t length);

/* Recheck the complete graph and every cached chunk, then stage all changed
 * assets in one hotload transaction. validator may be NULL. */
zworldsync_status zworldsync_activate(zworldsync *sync, uint64_t frame,
                                      uint64_t fence,
                                      zhotload_validator validator,
                                      void *validator_context);

/* Restore all changed assets at one frame and fence if the previous revision
 * is still cached. Superseded chunks are eligible for cache eviction. */
zworldsync_status zworldsync_rollback(zworldsync *sync, uint64_t frame,
                                      uint64_t fence);

/* Deterministic state fingerprint for regression tests and health receipts. */
uint64_t zworldsync_digest(const zworldsync *sync);
const char *zworldsync_status_name(zworldsync_status status);

#ifdef __cplusplus
}
#endif

#endif

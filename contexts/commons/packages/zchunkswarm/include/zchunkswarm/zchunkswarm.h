/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: content-defined binary chunks, Merkle roots, delta discovery,
 * Byzantine-safe multi-peer scheduling, and dependency-ordered mounting.
 *
 * All storage is supplied by the caller and no function allocates. All status
 * returns use ZCS_OK for success. On failure, public outputs and output counts
 * are zeroed. A rejected delivery additionally bans its sender; that required
 * state change is the only exception to failure leaving scheduler state intact.
 */
#ifndef ZCHUNKSWARM_H
#define ZCHUNKSWARM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZCS_MAX_CHUNKS 4096u
#define ZCS_CHUNK_WORDS (ZCS_MAX_CHUNKS / 64u)
#define ZCS_MAX_PEERS 256u
#define ZCS_MAX_MODULES 32u
#define ZCS_MAX_DEPS 32u

typedef enum {
  ZCS_OK = 0,
  ZCS_ERR_ARG,
  ZCS_ERR_BOUND,
  ZCS_ERR_SPACE,
  ZCS_ERR_UNAVAILABLE,
  ZCS_ERR_DIGEST,
  ZCS_ERR_STATE,
  ZCS_ERR_MISSING_DEP,
  ZCS_ERR_CYCLE,
  ZCS_ERR_DUPLICATE
} zcs_status;

typedef struct {
  size_t offset;
  size_t length;
  uint64_t digest;
} zcs_chunk;

/* FNV-1a-64 over exactly length bytes. NULL is valid only for length zero;
 * an invalid input returns zero. This digest is not collision-resistant. */
uint64_t zcs_fnv1a64(const void *data, size_t length);

/* FastCDC gear-hash chunking. avg_size must be a power of two no greater than
 * 2^30, with 0 < min_size <= avg_size <= max_size. The returned slices refer
 * to the original buffer. Empty input produces zero chunks. */
zcs_status zcs_chunk_buffer(const void *data, size_t length,
                            size_t min_size, size_t avg_size, size_t max_size,
                            zcs_chunk *chunks, size_t chunk_cap,
                            size_t *chunk_count);

/* Canonical binary Merkle tree over the chunk digests. Leaves are the supplied
 * digests, pairs hash 0x01 || left_u64le || right_u64le with FNV-1a-64, and an
 * odd final leaf is paired with itself. The empty root is FNV-1a-64 of empty.
 * work needs chunk_count entries. */
zcs_status zcs_merkle_root(const zcs_chunk *chunks, size_t chunk_count,
                           uint64_t *work, size_t work_cap, uint64_t *root_out);

/* Return every remote index whose digest is absent from the local CAS table.
 * Duplicate remote indices are reported independently; indices are ascending. */
zcs_status zcs_diff_chunks(const uint64_t *local_digests, size_t local_count,
                           const zcs_chunk *remote_chunks, size_t remote_count,
                           size_t *missing_indices, size_t missing_cap,
                           size_t *missing_count);

typedef struct {
  const uint64_t *available; /* ceil(swarm.chunk_count / 64) words */
  uint32_t rtt_ms;
  uint32_t bandwidth_kbps;
  bool trusted;
  bool banned;
} zcs_peer;

typedef struct {
  size_t chunk_index;
  size_t peer_index;
  uint32_t rarity;
} zcs_request;

typedef struct {
  const zcs_chunk *manifest; /* immutable and owned by the caller */
  size_t chunk_count;
  zcs_peer peers[ZCS_MAX_PEERS];
  size_t peer_count;
  uint64_t received[ZCS_CHUNK_WORDS];
  size_t received_count;
} zcs_swarm;

/* Initialize a swarm by copying peer descriptors and clearing delivery state.
 * Availability bitmasks and the manifest must outlive the swarm. */
zcs_status zcs_swarm_init(zcs_swarm *swarm, const zcs_chunk *manifest,
                          size_t chunk_count, const zcs_peer *peers,
                          size_t peer_count);

/* Plan every missing chunk, rarest first (ties: lowest chunk index). Each chunk
 * is assigned to its fastest eligible peer using RTT/bandwidth, with stable
 * ties. Untrusted and banned peers are excluded. Any unavailable chunk fails
 * the whole plan and zeroes all outputs. */
zcs_status zcs_swarm_plan(zcs_swarm *swarm, zcs_request *requests,
                          size_t request_cap, size_t *request_count);

/* Verify and record one delivery. A size or digest mismatch bans the peer,
 * leaves the chunk missing, and returns ZCS_ERR_DIGEST so the next plan retries
 * it elsewhere. Successful delivery is idempotence-free: duplicates fail. */
zcs_status zcs_swarm_record_delivery(zcs_swarm *swarm, size_t peer_index,
                                     size_t chunk_index, const void *data,
                                     size_t length);

/* One for a received chunk, zero for a missing chunk or invalid argument. */
int zcs_swarm_received(const zcs_swarm *swarm, size_t chunk_index);

typedef struct {
  uint64_t root;
  const uint64_t *dep_roots;
  size_t dep_count;
} zcs_module;

/* Resolve a dependency DAG into dependency-first mount indices. Among all ready
 * modules, the smallest numeric content root mounts first, making the result
 * independent of input order. Missing roots, duplicate module roots, and cycles
 * are rejected without partial output. */
zcs_status zcs_mount_order(const zcs_module *modules, size_t module_count,
                           size_t *order, size_t order_cap,
                           size_t *order_count);

const char *zcs_status_name(zcs_status status);

#ifdef __cplusplus
}
#endif

#endif /* ZCHUNKSWARM_H */

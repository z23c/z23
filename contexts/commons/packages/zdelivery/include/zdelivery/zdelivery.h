/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDELIVERY_H
#define ZDELIVERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  ZDEL_MIN_CHUNK_SIZE = 64,
  ZDEL_MAX_CHUNK_SIZE = 65536,
  ZDEL_MAX_CHUNKS = 1024,
  ZDEL_BIT_WORDS = (ZDEL_MAX_CHUNKS + 63) / 64,
  ZDEL_MAX_PEERS = 64,
  ZDEL_CACHE_MAX_SLOTS = 16,
  ZDEL_FAILURE_PENALTY_MS = 250
};

typedef enum {
  ZDEL_OK = 0,
  ZDEL_ERR_ARG,
  ZDEL_ERR_RANGE,
  ZDEL_ERR_LIMIT,
  ZDEL_ERR_LENGTH,
  ZDEL_ERR_DIGEST,
  ZDEL_ERR_ASSET_DIGEST,
  ZDEL_ERR_DUPLICATE,
  ZDEL_ERR_NO_PIECE,
  ZDEL_ERR_FULL,
  ZDEL_ERR_NOT_FOUND,
  ZDEL_ERR_OVERFLOW
} zdel_status;

/* FNV-1a is a deterministic content checksum, not a cryptographic hash. */
zdel_status zdel_digest(const void *data, size_t length,
                        uint64_t *out_digest);

typedef struct {
  uint64_t asset_digest;
  size_t total_size;
  size_t chunk_size;
  size_t chunk_count;
  size_t final_chunk_size;
  uint64_t chunk_digests[ZDEL_MAX_CHUNKS];
} zdel_manifest;

/* Empty assets have zero chunks and final_chunk_size == 0. An exact multiple
 * has final_chunk_size == chunk_size. Failure leaves manifest unchanged. */
zdel_status zdel_manifest_init(zdel_manifest *manifest, const void *data,
                               size_t total_size, size_t chunk_size);
size_t zdel_manifest_piece_length(const zdel_manifest *manifest,
                                  size_t chunk_index);

typedef struct {
  const zdel_manifest *manifest;
  uint8_t *output;
  size_t output_size;
  uint64_t received[ZDEL_BIT_WORDS];
  size_t received_count;
  bool initialized;
  bool complete;
} zdel_transfer;

/* manifest and output are borrowed and must remain valid for the transfer. */
zdel_status zdel_transfer_init(zdel_transfer *transfer,
                               const zdel_manifest *manifest, void *output,
                               size_t output_size);
/* Verification precedes every write. Rejected pieces change no transfer
 * state. The last piece also checks the whole-asset digest. */
zdel_status zdel_transfer_accept(zdel_transfer *transfer, size_t chunk_index,
                                 const void *data, size_t length);
bool zdel_transfer_has_piece(const zdel_transfer *transfer,
                             size_t chunk_index);
bool zdel_transfer_is_complete(const zdel_transfer *transfer);

typedef struct {
  const uint64_t *available;
  uint32_t rtt_ms;
  uint32_t failures;
  bool in_flight;
  bool banned;
} zdel_peer;

typedef struct {
  size_t chunk_index;
  size_t peer_index;
} zdel_pick;

/* Availability and chunks_in_flight have enough words for chunk_count bits.
 * chunks_in_flight may be NULL when no chunk is in flight. An idle peer is
 * one with in_flight == false. Rarity wins first, then lowest chunk index.
 * RTT + failures * ZDEL_FAILURE_PENALTY_MS picks a peer, then lowest peer. */
zdel_status zdel_pick_next(const zdel_transfer *transfer,
                           const zdel_peer *peers, size_t peer_count,
                           const uint64_t *chunks_in_flight, zdel_pick *pick);

typedef struct {
  uint64_t asset_digest;
  const uint8_t *data;
  size_t length;
  uint64_t last_used;
  bool occupied;
  bool pinned;
} zdel_cache_slot;

typedef struct {
  zdel_cache_slot slots[ZDEL_CACHE_MAX_SLOTS];
  size_t capacity;
  size_t count;
  size_t byte_budget;
  size_t used_bytes;
  uint64_t clock;
} zdel_cache;

/* Cached byte buffers remain caller-owned and must not change while cached.
 * Put verifies asset_digest, evicting unpinned LRU entries transactionally. */
zdel_status zdel_cache_init(zdel_cache *cache, size_t capacity,
                            size_t byte_budget);
zdel_status zdel_cache_put(zdel_cache *cache, uint64_t asset_digest,
                           const void *data, size_t length, bool pinned);
zdel_status zdel_cache_get(zdel_cache *cache, uint64_t asset_digest,
                           const uint8_t **data, size_t *length);
zdel_status zdel_cache_set_pin(zdel_cache *cache, uint64_t asset_digest,
                               bool pinned);
zdel_status zdel_cache_evict(zdel_cache *cache);
size_t zdel_cache_size(const zdel_cache *cache);
size_t zdel_cache_used_bytes(const zdel_cache *cache);

#ifdef __cplusplus
}
#endif

#endif /* ZDELIVERY_H */

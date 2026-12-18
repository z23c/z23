/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdelivery/zdelivery.h"

#include <string.h>

static uint64_t fnv1a_fold(uint64_t digest, const void *data, size_t length) {
  const uint8_t *bytes = data;
  for (size_t i = 0; i < length; ++i) {
    digest ^= bytes[i];
    digest *= UINT64_C(1099511628211);
  }
  return digest;
}

static uint64_t fnv1a(const void *data, size_t length) {
  return fnv1a_fold(UINT64_C(14695981039346656037), data, length);
}

/* Whole-asset digest of output with [offset, offset + length) replaced by
 * data, without writing. The three slices are [0, offset), the candidate,
 * and [offset + length, total). */
static bool prospective_asset_matches(const zdel_transfer *transfer,
                                      size_t offset, const void *data,
                                      size_t length) {
  const uint8_t *output = transfer->output;
  size_t total = transfer->manifest->total_size;
  uint64_t digest = fnv1a(output, offset);
  digest = fnv1a_fold(digest, data, length);
  digest = fnv1a_fold(digest, output + offset + length,
                      total - offset - length);
  return digest == transfer->manifest->asset_digest;
}

static bool bit_test(const uint64_t *bits, size_t index) {
  return (bits[index / 64] & (UINT64_C(1) << (index % 64))) != 0;
}

static void bit_set(uint64_t *bits, size_t index) {
  bits[index / 64] |= UINT64_C(1) << (index % 64);
}

zdel_status zdel_digest(const void *data, size_t length,
                        uint64_t *out_digest) {
  if (!out_digest || (!data && length != 0))
    return ZDEL_ERR_ARG;
  uint64_t digest = fnv1a(data, length);
  *out_digest = digest;
  return ZDEL_OK;
}

static bool manifest_valid(const zdel_manifest *manifest) {
  if (!manifest || manifest->chunk_size < ZDEL_MIN_CHUNK_SIZE ||
      manifest->chunk_size > ZDEL_MAX_CHUNK_SIZE ||
      manifest->chunk_count > ZDEL_MAX_CHUNKS)
    return false;
  size_t expected = manifest->total_size / manifest->chunk_size;
  if (manifest->total_size % manifest->chunk_size != 0)
    ++expected;
  if (expected != manifest->chunk_count)
    return false;
  if (expected == 0)
    return manifest->total_size == 0 && manifest->final_chunk_size == 0;
  size_t tail = manifest->total_size % manifest->chunk_size;
  if (tail == 0)
    tail = manifest->chunk_size;
  return manifest->final_chunk_size == tail;
}

static bool piece_layout(const zdel_manifest *manifest, size_t index,
                         size_t *offset, size_t *length) {
  if (!manifest_valid(manifest) || index >= manifest->chunk_count ||
      index > SIZE_MAX / manifest->chunk_size)
    return false;
  *offset = index * manifest->chunk_size;
  *length = index + 1 == manifest->chunk_count
                ? manifest->final_chunk_size
                : manifest->chunk_size;
  return *offset <= manifest->total_size &&
         *length <= manifest->total_size - *offset;
}

zdel_status zdel_manifest_init(zdel_manifest *manifest, const void *data,
                               size_t total_size, size_t chunk_size) {
  if (!manifest || (!data && total_size != 0))
    return ZDEL_ERR_ARG;
  if (chunk_size < ZDEL_MIN_CHUNK_SIZE || chunk_size > ZDEL_MAX_CHUNK_SIZE)
    return ZDEL_ERR_RANGE;
  size_t count = total_size / chunk_size;
  if (total_size % chunk_size != 0)
    ++count;
  if (count > ZDEL_MAX_CHUNKS)
    return ZDEL_ERR_LIMIT;

  zdel_manifest next = {0};
  next.asset_digest = fnv1a(data, total_size);
  next.total_size = total_size;
  next.chunk_size = chunk_size;
  next.chunk_count = count;
  if (count != 0) {
    next.final_chunk_size = total_size % chunk_size;
    if (next.final_chunk_size == 0)
      next.final_chunk_size = chunk_size;
  }
  for (size_t i = 0; i < count; ++i) {
    size_t offset;
    size_t length;
    if (!piece_layout(&next, i, &offset, &length))
      return ZDEL_ERR_OVERFLOW;
    const uint8_t *bytes = data;
    next.chunk_digests[i] = fnv1a(bytes + offset, length);
  }
  *manifest = next;
  return ZDEL_OK;
}

size_t zdel_manifest_piece_length(const zdel_manifest *manifest,
                                  size_t chunk_index) {
  size_t offset;
  size_t length;
  if (!piece_layout(manifest, chunk_index, &offset, &length))
    return 0;
  return length;
}

static bool transfer_valid(const zdel_transfer *transfer) {
  if (!transfer || !transfer->initialized ||
      !manifest_valid(transfer->manifest) ||
      transfer->received_count > transfer->manifest->chunk_count ||
      transfer->output_size < transfer->manifest->total_size)
    return false;
  if (transfer->manifest->total_size != 0 && !transfer->output)
    return false;
  return !transfer->complete ||
         transfer->received_count == transfer->manifest->chunk_count;
}

zdel_status zdel_transfer_init(zdel_transfer *transfer,
                               const zdel_manifest *manifest, void *output,
                               size_t output_size) {
  if (!transfer || !manifest_valid(manifest))
    return ZDEL_ERR_ARG;
  if (output_size < manifest->total_size)
    return ZDEL_ERR_LENGTH;
  if (manifest->total_size != 0 && !output)
    return ZDEL_ERR_ARG;
  if (manifest->chunk_count == 0 &&
      manifest->asset_digest != fnv1a(NULL, 0))
    return ZDEL_ERR_ASSET_DIGEST;

  zdel_transfer next = {0};
  next.manifest = manifest;
  next.output = output;
  next.output_size = output_size;
  next.initialized = true;
  next.complete = manifest->chunk_count == 0;
  *transfer = next;
  return ZDEL_OK;
}

bool zdel_transfer_has_piece(const zdel_transfer *transfer,
                             size_t chunk_index) {
  if (!transfer_valid(transfer) ||
      chunk_index >= transfer->manifest->chunk_count)
    return false;
  return bit_test(transfer->received, chunk_index);
}

zdel_status zdel_transfer_accept(zdel_transfer *transfer, size_t chunk_index,
                                 const void *data, size_t length) {
  if (!transfer_valid(transfer) || (!data && length != 0))
    return ZDEL_ERR_ARG;
  if (chunk_index >= transfer->manifest->chunk_count)
    return ZDEL_ERR_RANGE;
  if (bit_test(transfer->received, chunk_index))
    return ZDEL_ERR_DUPLICATE;

  size_t offset;
  size_t expected;
  if (!piece_layout(transfer->manifest, chunk_index, &offset, &expected))
    return ZDEL_ERR_OVERFLOW;
  if (length != expected)
    return ZDEL_ERR_LENGTH;
  if (fnv1a(data, length) !=
      transfer->manifest->chunk_digests[chunk_index])
    return ZDEL_ERR_DIGEST;
  if (transfer->received_count + 1 == transfer->manifest->chunk_count &&
      !prospective_asset_matches(transfer, offset, data, length))
    return ZDEL_ERR_ASSET_DIGEST;

  memmove(transfer->output + offset, data, length);
  bit_set(transfer->received, chunk_index);
  ++transfer->received_count;
  transfer->complete =
      transfer->received_count == transfer->manifest->chunk_count;
  return ZDEL_OK;
}

bool zdel_transfer_is_complete(const zdel_transfer *transfer) {
  return transfer_valid(transfer) && transfer->complete;
}

static bool peer_has_piece(const zdel_peer *peer, size_t chunk_index) {
  return peer->available && !peer->in_flight && !peer->banned &&
         bit_test(peer->available, chunk_index);
}

static uint64_t peer_score(const zdel_peer *peer) {
  return (uint64_t)peer->rtt_ms +
         (uint64_t)peer->failures * ZDEL_FAILURE_PENALTY_MS;
}

static size_t rarest_chunk(const zdel_transfer *transfer,
                           const zdel_peer *peers, size_t peer_count,
                           const uint64_t *chunks_in_flight) {
  size_t best_chunk = SIZE_MAX;
  size_t best_rarity = SIZE_MAX;
  for (size_t chunk = 0; chunk < transfer->manifest->chunk_count; ++chunk) {
    if (bit_test(transfer->received, chunk) ||
        (chunks_in_flight && bit_test(chunks_in_flight, chunk)))
      continue;
    size_t rarity = 0;
    for (size_t peer = 0; peer < peer_count; ++peer) {
      if (peer_has_piece(&peers[peer], chunk))
        ++rarity;
    }
    if (rarity != 0 && rarity < best_rarity) {
      best_chunk = chunk;
      best_rarity = rarity;
    }
  }
  return best_chunk;
}

static size_t cheapest_peer(const zdel_peer *peers, size_t peer_count,
                            size_t chunk) {
  size_t best_peer = SIZE_MAX;
  uint64_t best_score = UINT64_MAX;
  for (size_t peer = 0; peer < peer_count; ++peer) {
    if (!peer_has_piece(&peers[peer], chunk))
      continue;
    uint64_t score = peer_score(&peers[peer]);
    if (score < best_score) {
      best_peer = peer;
      best_score = score;
    }
  }
  return best_peer;
}

zdel_status zdel_pick_next(const zdel_transfer *transfer,
                           const zdel_peer *peers, size_t peer_count,
                           const uint64_t *chunks_in_flight, zdel_pick *pick) {
  if (!pick)
    return ZDEL_ERR_ARG;
  pick->chunk_index = SIZE_MAX;
  pick->peer_index = SIZE_MAX;
  if (!transfer_valid(transfer) || (peer_count != 0 && !peers))
    return ZDEL_ERR_ARG;
  if (peer_count > ZDEL_MAX_PEERS)
    return ZDEL_ERR_LIMIT;
  if (transfer->complete)
    return ZDEL_ERR_NO_PIECE;

  size_t chunk = rarest_chunk(transfer, peers, peer_count, chunks_in_flight);
  if (chunk == SIZE_MAX)
    return ZDEL_ERR_NO_PIECE;
  size_t peer = cheapest_peer(peers, peer_count, chunk);
  if (peer == SIZE_MAX)
    return ZDEL_ERR_NO_PIECE;
  pick->chunk_index = chunk;
  pick->peer_index = peer;
  return ZDEL_OK;
}

static bool cache_valid(const zdel_cache *cache) {
  if (!cache || cache->capacity == 0 ||
      cache->capacity > ZDEL_CACHE_MAX_SLOTS ||
      cache->count > cache->capacity || cache->used_bytes > cache->byte_budget)
    return false;
  size_t count = 0;
  size_t bytes = 0;
  for (size_t i = 0; i < cache->capacity; ++i) {
    const zdel_cache_slot *slot = &cache->slots[i];
    if (!slot->occupied)
      continue;
    if ((!slot->data && slot->length != 0) ||
        slot->length > SIZE_MAX - bytes)
      return false;
    ++count;
    bytes += slot->length;
  }
  return count == cache->count && bytes == cache->used_bytes;
}

static size_t cache_find(const zdel_cache *cache, uint64_t asset_digest) {
  for (size_t i = 0; i < cache->capacity; ++i) {
    if (cache->slots[i].occupied &&
        cache->slots[i].asset_digest == asset_digest)
      return i;
  }
  return SIZE_MAX;
}

static void cache_remove_slot(zdel_cache *cache, size_t index) {
  cache->used_bytes -= cache->slots[index].length;
  cache->slots[index] = (zdel_cache_slot){0};
  --cache->count;
}

static bool cache_evict_one(zdel_cache *cache) {
  size_t victim = SIZE_MAX;
  for (size_t i = 0; i < cache->capacity; ++i) {
    const zdel_cache_slot *slot = &cache->slots[i];
    if (!slot->occupied || slot->pinned)
      continue;
    if (victim == SIZE_MAX ||
        slot->last_used < cache->slots[victim].last_used)
      victim = i;
  }
  if (victim == SIZE_MAX)
    return false;
  cache_remove_slot(cache, victim);
  return true;
}

zdel_status zdel_cache_init(zdel_cache *cache, size_t capacity,
                            size_t byte_budget) {
  if (!cache || capacity == 0 || capacity > ZDEL_CACHE_MAX_SLOTS)
    return ZDEL_ERR_ARG;
  zdel_cache next = {0};
  next.capacity = capacity;
  next.byte_budget = byte_budget;
  *cache = next;
  return ZDEL_OK;
}

static zdel_status cache_make_room(zdel_cache *cache, size_t length) {
  while ((cache->used_bytes <= SIZE_MAX - length &&
          cache->used_bytes + length > cache->byte_budget) ||
         cache->count == cache->capacity) {
    if (!cache_evict_one(cache))
      return ZDEL_ERR_FULL;
  }
  if (cache->used_bytes > SIZE_MAX - length)
    return ZDEL_ERR_OVERFLOW;
  return ZDEL_OK;
}

static size_t cache_empty_slot(const zdel_cache *cache) {
  size_t slot = 0;
  while (slot < cache->capacity && cache->slots[slot].occupied)
    ++slot;
  return slot;
}

zdel_status zdel_cache_put(zdel_cache *cache, uint64_t asset_digest,
                           const void *data, size_t length, bool pinned) {
  if (!cache_valid(cache) || (!data && length != 0))
    return ZDEL_ERR_ARG;
  if (fnv1a(data, length) != asset_digest)
    return ZDEL_ERR_DIGEST;
  if (length > cache->byte_budget)
    return ZDEL_ERR_FULL;

  zdel_cache next = *cache;
  size_t existing = cache_find(&next, asset_digest);
  if (existing != SIZE_MAX)
    cache_remove_slot(&next, existing);
  zdel_status status = cache_make_room(&next, length);
  if (status != ZDEL_OK)
    return status;
  size_t slot = cache_empty_slot(&next);
  if (slot == next.capacity)
    return ZDEL_ERR_FULL;
  if (next.clock == UINT64_MAX)
    return ZDEL_ERR_OVERFLOW;

  next.slots[slot].asset_digest = asset_digest;
  next.slots[slot].data = data;
  next.slots[slot].length = length;
  next.slots[slot].last_used = ++next.clock;
  next.slots[slot].occupied = true;
  next.slots[slot].pinned = pinned;
  next.used_bytes += length;
  ++next.count;
  *cache = next;
  return ZDEL_OK;
}

zdel_status zdel_cache_get(zdel_cache *cache, uint64_t asset_digest,
                           const uint8_t **data, size_t *length) {
  if (data)
    *data = NULL;
  if (length)
    *length = 0;
  if (!cache_valid(cache) || !data || !length)
    return ZDEL_ERR_ARG;
  size_t index = cache_find(cache, asset_digest);
  if (index == SIZE_MAX)
    return ZDEL_ERR_NOT_FOUND;
  if (cache->clock == UINT64_MAX)
    return ZDEL_ERR_OVERFLOW;
  cache->slots[index].last_used = ++cache->clock;
  *data = cache->slots[index].data;
  *length = cache->slots[index].length;
  return ZDEL_OK;
}

zdel_status zdel_cache_set_pin(zdel_cache *cache, uint64_t asset_digest,
                               bool pinned) {
  if (!cache_valid(cache))
    return ZDEL_ERR_ARG;
  size_t index = cache_find(cache, asset_digest);
  if (index == SIZE_MAX)
    return ZDEL_ERR_NOT_FOUND;
  cache->slots[index].pinned = pinned;
  return ZDEL_OK;
}

zdel_status zdel_cache_evict(zdel_cache *cache) {
  if (!cache_valid(cache))
    return ZDEL_ERR_ARG;
  return cache_evict_one(cache) ? ZDEL_OK : ZDEL_ERR_NOT_FOUND;
}

size_t zdel_cache_size(const zdel_cache *cache) {
  return cache_valid(cache) ? cache->count : 0;
}

size_t zdel_cache_used_bytes(const zdel_cache *cache) {
  return cache_valid(cache) ? cache->used_bytes : 0;
}

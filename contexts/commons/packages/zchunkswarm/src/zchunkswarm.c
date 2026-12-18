/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: bounded, allocation-free zchunkswarm implementation. */
#include "zchunkswarm/zchunkswarm.h"

#include <string.h>

#define ZCS_FNV_BASIS UINT64_C(14695981039346656037)
#define ZCS_FNV_PRIME UINT64_C(1099511628211)
#define ZCS_MAX_AVG ((size_t)1u << 30)

static uint64_t fnv_update(uint64_t hash, const unsigned char *data,
                           size_t length) {
  for (size_t i = 0; i < length; i++) {
    hash ^= data[i];
    hash *= ZCS_FNV_PRIME;
  }
  return hash;
}

uint64_t zcs_fnv1a64(const void *data, size_t length) {
  if (!data && length != 0) return 0;
  return fnv_update(ZCS_FNV_BASIS, data, length);
}

static void zero_chunks(zcs_chunk *chunks, size_t count) {
  if (chunks && count) memset(chunks, 0, count * sizeof(*chunks));
}

static void zero_indices(size_t *indices, size_t count) {
  if (indices && count) memset(indices, 0, count * sizeof(*indices));
}

static bool chunk_sizes_valid(size_t min_size, size_t avg_size,
                              size_t max_size) {
  if (!min_size || min_size > avg_size || avg_size > max_size) return false;
  if (avg_size > ZCS_MAX_AVG || (avg_size & (avg_size - 1)) != 0) return false;
  return true;
}

static unsigned average_bits(size_t avg_size) {
  unsigned bits = 0;
  while (avg_size > 1) {
    bits++;
    avg_size >>= 1;
  }
  return bits;
}

static uint64_t gear_for(unsigned char byte) {
  uint64_t x = (uint64_t)byte + UINT64_C(0x9e3779b97f4a7c15);
  x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
  return x ^ (x >> 31);
}

static size_t content_cut(const unsigned char *data, size_t start,
                          size_t length, size_t min_size, size_t max_size,
                          uint64_t mask) {
  size_t remaining = length - start;
  size_t limit = remaining < max_size ? remaining : max_size;
  uint64_t gear_hash = 0;
  if (limit <= min_size) return start + limit;
  for (size_t i = 0; i < limit; i++) {
    gear_hash = (gear_hash << 1) + gear_for(data[start + i]);
    if (i + 1 < min_size) continue;
    if ((gear_hash & mask) == 0) return start + i + 1;
  }
  return start + limit;
}

static zcs_status chunk_failure(zcs_chunk *chunks, size_t chunk_cap,
                                size_t *chunk_count, zcs_status status) {
  zero_chunks(chunks, chunk_cap);
  if (chunk_count) *chunk_count = 0;
  return status;
}

zcs_status zcs_chunk_buffer(const void *data, size_t length,
                            size_t min_size, size_t avg_size, size_t max_size,
                            zcs_chunk *chunks, size_t chunk_cap,
                            size_t *chunk_count) {
  if (chunk_count) *chunk_count = 0;
  if (chunk_cap > ZCS_MAX_CHUNKS) return ZCS_ERR_BOUND;
  if (!chunk_count) return chunk_failure(chunks, chunk_cap, NULL, ZCS_ERR_ARG);
  if ((!data && length) || (!chunks && chunk_cap))
    return chunk_failure(chunks, chunk_cap, chunk_count, ZCS_ERR_ARG);
  if (!chunk_sizes_valid(min_size, avg_size, max_size))
    return chunk_failure(chunks, chunk_cap, chunk_count, ZCS_ERR_ARG);
  if (length && !chunk_cap)
    return chunk_failure(chunks, chunk_cap, chunk_count, ZCS_ERR_SPACE);
  zero_chunks(chunks, chunk_cap);
  const unsigned char *bytes = data;
  uint64_t mask = (UINT64_C(1) << average_bits(avg_size)) - 1;
  size_t start = 0;
  size_t count = 0;
  while (start < length) {
    size_t end = content_cut(bytes, start, length, min_size, max_size, mask);
    if (count >= ZCS_MAX_CHUNKS)
      return chunk_failure(chunks, chunk_cap, chunk_count, ZCS_ERR_BOUND);
    if (count >= chunk_cap)
      return chunk_failure(chunks, chunk_cap, chunk_count, ZCS_ERR_SPACE);
    chunks[count].offset = start;
    chunks[count].length = end - start;
    chunks[count].digest = fnv_update(ZCS_FNV_BASIS, bytes + start, end - start);
    count++;
    start = end;
  }
  *chunk_count = count;
  return ZCS_OK;
}

static void store_u64le(unsigned char out[8], uint64_t value) {
  for (unsigned i = 0; i < 8; i++) out[i] = (unsigned char)(value >> (8 * i));
}

static uint64_t merkle_pair(uint64_t left, uint64_t right) {
  unsigned char node[17];
  node[0] = 1;
  store_u64le(node + 1, left);
  store_u64le(node + 9, right);
  return fnv_update(ZCS_FNV_BASIS, node, sizeof(node));
}

static uint64_t merkle_compute(const zcs_chunk *chunks, size_t chunk_count,
                               uint64_t *work) {
  for (size_t i = 0; i < chunk_count; i++) work[i] = chunks[i].digest;
  size_t width = chunk_count;
  while (width > 1) {
    size_t next = 0;
    for (size_t i = 0; i < width; i += 2) {
      uint64_t right = i + 1 < width ? work[i + 1] : work[i];
      work[next++] = merkle_pair(work[i], right);
    }
    width = next;
  }
  return work[0];
}

zcs_status zcs_merkle_root(const zcs_chunk *chunks, size_t chunk_count,
                           uint64_t *work, size_t work_cap, uint64_t *root_out) {
  if (root_out) *root_out = 0;
  if (!root_out || (chunk_count && !chunks) || (!work && work_cap))
    return ZCS_ERR_ARG;
  if (chunk_count > ZCS_MAX_CHUNKS) return ZCS_ERR_BOUND;
  if (work_cap < chunk_count || (chunk_count && !work)) return ZCS_ERR_SPACE;
  if (!chunk_count) {
    *root_out = ZCS_FNV_BASIS;
    return ZCS_OK;
  }
  *root_out = merkle_compute(chunks, chunk_count, work);
  return ZCS_OK;
}

static bool local_has(const uint64_t *local, size_t count, uint64_t digest) {
  for (size_t i = 0; i < count; i++) {
    if (local[i] == digest) return true;
  }
  return false;
}

static zcs_status diff_args_valid(const uint64_t *local, size_t local_count,
                                  const zcs_chunk *remote, size_t remote_count,
                                  const size_t *missing, size_t missing_cap,
                                  const size_t *count) {
  if (!count || (local_count && !local) || (remote_count && !remote) ||
      (!missing && missing_cap))
    return ZCS_ERR_ARG;
  if (local_count > ZCS_MAX_CHUNKS || remote_count > ZCS_MAX_CHUNKS)
    return ZCS_ERR_BOUND;
  return ZCS_OK;
}

zcs_status zcs_diff_chunks(const uint64_t *local_digests, size_t local_count,
                           const zcs_chunk *remote_chunks, size_t remote_count,
                           size_t *missing_indices, size_t missing_cap,
                           size_t *missing_count) {
  if (missing_count) *missing_count = 0;
  if (missing_cap > ZCS_MAX_CHUNKS) return ZCS_ERR_BOUND;
  zero_indices(missing_indices, missing_cap);
  zcs_status status = diff_args_valid(local_digests, local_count, remote_chunks,
                                      remote_count, missing_indices, missing_cap,
                                      missing_count);
  if (status != ZCS_OK) return status;
  size_t needed = 0;
  for (size_t i = 0; i < remote_count; i++) {
    if (!local_has(local_digests, local_count, remote_chunks[i].digest)) needed++;
  }
  if (!needed) return ZCS_OK;
  if (!missing_cap) return ZCS_ERR_SPACE;
  if (!missing_indices) return ZCS_ERR_ARG;
  if (missing_cap < needed) return ZCS_ERR_SPACE;
  size_t out = 0;
  for (size_t i = 0; i < remote_count; i++) {
    if (!local_has(local_digests, local_count, remote_chunks[i].digest))
      missing_indices[out++] = i;
  }
  *missing_count = needed;
  return ZCS_OK;
}

static bool bit_get(const uint64_t *bits, size_t index) {
  return (bits[index / 64] & (UINT64_C(1) << (index % 64))) != 0;
}

static void bit_set(uint64_t *bits, size_t index) {
  bits[index / 64] |= UINT64_C(1) << (index % 64);
}

static bool peer_eligible(const zcs_peer *peer) {
  return peer->trusted && !peer->banned;
}

static bool peer_config_valid(const zcs_peer *peer) {
  if (!peer_eligible(peer)) return true;
  return peer->available && peer->rtt_ms && peer->bandwidth_kbps;
}

static zcs_status swarm_valid(const zcs_swarm *swarm) {
  if (!swarm || swarm->chunk_count > ZCS_MAX_CHUNKS ||
      swarm->peer_count > ZCS_MAX_PEERS)
    return ZCS_ERR_BOUND;
  if ((swarm->chunk_count && !swarm->manifest) ||
      (swarm->chunk_count && !swarm->peer_count))
    return ZCS_ERR_ARG;
  size_t received = 0;
  for (size_t i = 0; i < swarm->chunk_count; i++) {
    if (!swarm->manifest[i].length) return ZCS_ERR_ARG;
    if (bit_get(swarm->received, i)) received++;
  }
  if (received != swarm->received_count) return ZCS_ERR_STATE;
  for (size_t i = 0; i < swarm->peer_count; i++) {
    if (!peer_config_valid(&swarm->peers[i])) return ZCS_ERR_ARG;
  }
  return ZCS_OK;
}

zcs_status zcs_swarm_init(zcs_swarm *swarm, const zcs_chunk *manifest,
                          size_t chunk_count, const zcs_peer *peers,
                          size_t peer_count) {
  if (!swarm) return ZCS_ERR_ARG;
  memset(swarm, 0, sizeof(*swarm));
  if (chunk_count > ZCS_MAX_CHUNKS || peer_count > ZCS_MAX_PEERS)
    return ZCS_ERR_BOUND;
  if ((chunk_count && (!manifest || !peers || !peer_count)) ||
      (peer_count && !peers))
    return ZCS_ERR_ARG;
  for (size_t i = 0; i < peer_count; i++) {
    if (!peer_config_valid(&peers[i])) return ZCS_ERR_ARG;
  }
  for (size_t i = 0; i < chunk_count; i++) {
    if (!manifest[i].length) return ZCS_ERR_ARG;
  }
  swarm->manifest = manifest;
  swarm->chunk_count = chunk_count;
  swarm->peer_count = peer_count;
  for (size_t i = 0; i < peer_count; i++) swarm->peers[i] = peers[i];
  return ZCS_OK;
}

static_assert(ZCS_MAX_PEERS <= UINT16_MAX, "chunk rarity must hold every peer");

static uint16_t chunk_rarity(const zcs_swarm *swarm, size_t chunk_index) {
  uint16_t rarity = 0;
  for (size_t i = 0; i < swarm->peer_count; i++) {
    const zcs_peer *peer = &swarm->peers[i];
    if (peer_eligible(peer) && bit_get(peer->available, chunk_index)) rarity++;
  }
  return rarity;
}

static bool peer_faster(const zcs_peer *a, const zcs_peer *b) {
  uint64_t left = (uint64_t)a->rtt_ms * b->bandwidth_kbps;
  uint64_t right = (uint64_t)b->rtt_ms * a->bandwidth_kbps;
  if (left != right) return left < right;
  if (a->rtt_ms != b->rtt_ms) return a->rtt_ms < b->rtt_ms;
  return a->bandwidth_kbps > b->bandwidth_kbps;
}

static size_t fastest_peer(const zcs_swarm *swarm, size_t chunk_index) {
  size_t best = ZCS_MAX_PEERS;
  for (size_t i = 0; i < swarm->peer_count; i++) {
    const zcs_peer *peer = &swarm->peers[i];
    if (!peer_eligible(peer) || !bit_get(peer->available, chunk_index)) continue;
    if (best == ZCS_MAX_PEERS || peer_faster(peer, &swarm->peers[best])) best = i;
  }
  return best;
}

static zcs_status prepare_plan(const zcs_swarm *swarm, uint16_t *rarity,
                               size_t *missing) {
  *missing = 0;
  for (size_t i = 0; i < swarm->chunk_count; i++) {
    if (bit_get(swarm->received, i)) continue;
    rarity[i] = chunk_rarity(swarm, i);
    if (!rarity[i]) return ZCS_ERR_UNAVAILABLE;
    (*missing)++;
  }
  return ZCS_OK;
}

static size_t next_rarest(const zcs_swarm *swarm, const uint16_t *rarity) {
  size_t best = ZCS_MAX_CHUNKS;
  for (size_t i = 0; i < swarm->chunk_count; i++) {
    if (!rarity[i]) continue;
    if (best == ZCS_MAX_CHUNKS || rarity[i] < rarity[best]) best = i;
  }
  return best;
}

static zcs_status plan_failure(zcs_request *requests, size_t cap,
                               size_t *count, zcs_status status) {
  if (requests && cap) memset(requests, 0, cap * sizeof(*requests));
  if (count) *count = 0;
  return status;
}

zcs_status zcs_swarm_plan(zcs_swarm *swarm, zcs_request *requests,
                          size_t request_cap, size_t *request_count) {
  if (request_count) *request_count = 0;
  if (request_cap > ZCS_MAX_CHUNKS) return ZCS_ERR_BOUND;
  if (!request_count || (!requests && request_cap))
    return plan_failure(requests, request_cap, request_count, ZCS_ERR_ARG);
  zcs_status status = swarm_valid(swarm);
  if (status != ZCS_OK)
    return plan_failure(requests, request_cap, request_count, status);
  if (requests && request_cap) memset(requests, 0, request_cap * sizeof(*requests));
  /* Received and already scheduled chunks have zero rarity in this plan. */
  uint16_t rarity[ZCS_MAX_CHUNKS] = {0};
  size_t missing = 0;
  status = prepare_plan(swarm, rarity, &missing);
  if (status != ZCS_OK)
    return plan_failure(requests, request_cap, request_count, status);
  if (request_cap < missing || (missing && !requests))
    return plan_failure(requests, request_cap, request_count, ZCS_ERR_SPACE);
  for (size_t out = 0; out < missing; out++) {
    size_t index = next_rarest(swarm, rarity);
    requests[out].chunk_index = index;
    requests[out].peer_index = fastest_peer(swarm, index);
    requests[out].rarity = rarity[index];
    rarity[index] = 0;
  }
  *request_count = missing;
  return ZCS_OK;
}

zcs_status zcs_swarm_record_delivery(zcs_swarm *swarm, size_t peer_index,
                                     size_t chunk_index, const void *data,
                                     size_t length) {
  zcs_status status = swarm_valid(swarm);
  if (status != ZCS_OK) return status;
  if (peer_index >= swarm->peer_count || chunk_index >= swarm->chunk_count ||
      (!data && length))
    return ZCS_ERR_ARG;
  zcs_peer *peer = &swarm->peers[peer_index];
  if (!peer_eligible(peer) || bit_get(swarm->received, chunk_index))
    return ZCS_ERR_STATE;
  const zcs_chunk *chunk = &swarm->manifest[chunk_index];
  uint64_t digest = zcs_fnv1a64(data, length);
  if (length != chunk->length || digest != chunk->digest) {
    peer->banned = true;
    return ZCS_ERR_DIGEST;
  }
  bit_set(swarm->received, chunk_index);
  swarm->received_count++;
  return ZCS_OK;
}

int zcs_swarm_received(const zcs_swarm *swarm, size_t chunk_index) {
  if (!swarm || chunk_index >= swarm->chunk_count ||
      swarm->chunk_count > ZCS_MAX_CHUNKS)
    return 0;
  return bit_get(swarm->received, chunk_index) ? 1 : 0;
}

static zcs_status modules_valid(const zcs_module *modules, size_t count) {
  if (count > ZCS_MAX_MODULES) return ZCS_ERR_BOUND;
  if (count && !modules) return ZCS_ERR_ARG;
  for (size_t i = 0; i < count; i++) {
    if (modules[i].dep_count > ZCS_MAX_DEPS) return ZCS_ERR_BOUND;
    if (modules[i].dep_count && !modules[i].dep_roots) return ZCS_ERR_ARG;
    for (size_t j = i + 1; j < count; j++) {
      if (modules[i].root == modules[j].root) return ZCS_ERR_DUPLICATE;
    }
  }
  return ZCS_OK;
}

static size_t find_root(const zcs_module *modules, size_t count, uint64_t root) {
  for (size_t i = 0; i < count; i++) {
    if (modules[i].root == root) return i;
  }
  return SIZE_MAX;
}

static zcs_status resolve_deps(const zcs_module *modules, size_t count,
                               size_t deps[ZCS_MAX_MODULES][ZCS_MAX_DEPS]) {
  for (size_t i = 0; i < count; i++) {
    for (size_t j = 0; j < modules[i].dep_count; j++) {
      size_t found = find_root(modules, count, modules[i].dep_roots[j]);
      if (found == SIZE_MAX) return ZCS_ERR_MISSING_DEP;
      deps[i][j] = found;
    }
  }
  return ZCS_OK;
}

static bool deps_mounted(const zcs_module *module, const size_t *deps,
                         const bool *mounted) {
  for (size_t i = 0; i < module->dep_count; i++) {
    if (!mounted[deps[i]]) return false;
  }
  return true;
}

static size_t next_mount(const zcs_module *modules, size_t count,
                         const size_t deps[ZCS_MAX_MODULES][ZCS_MAX_DEPS],
                         const bool *mounted) {
  size_t best = SIZE_MAX;
  for (size_t i = 0; i < count; i++) {
    if (mounted[i] || !deps_mounted(&modules[i], deps[i], mounted)) continue;
    if (best == SIZE_MAX || modules[i].root < modules[best].root) best = i;
  }
  return best;
}

zcs_status zcs_mount_order(const zcs_module *modules, size_t module_count,
                           size_t *order, size_t order_cap,
                           size_t *order_count) {
  if (order_count) *order_count = 0;
  if (order_cap > ZCS_MAX_MODULES) return ZCS_ERR_BOUND;
  zero_indices(order, order_cap);
  if (!order_count || (!order && order_cap)) return ZCS_ERR_ARG;
  zcs_status status = modules_valid(modules, module_count);
  if (status != ZCS_OK) return status;
  if (order_cap < module_count || (module_count && !order)) return ZCS_ERR_SPACE;
  size_t deps[ZCS_MAX_MODULES][ZCS_MAX_DEPS] = {{0}};
  bool mounted[ZCS_MAX_MODULES] = {false};
  size_t result[ZCS_MAX_MODULES] = {0};
  status = resolve_deps(modules, module_count, deps);
  if (status != ZCS_OK) return status;
  for (size_t out = 0; out < module_count; out++) {
    size_t next = next_mount(modules, module_count, deps, mounted);
    if (next == SIZE_MAX) return ZCS_ERR_CYCLE;
    result[out] = next;
    mounted[next] = true;
  }
  for (size_t i = 0; i < module_count; i++) order[i] = result[i];
  *order_count = module_count;
  return ZCS_OK;
}

const char *zcs_status_name(zcs_status status) {
  switch (status) {
  case ZCS_OK: return "ok";
  case ZCS_ERR_ARG: return "invalid argument";
  case ZCS_ERR_BOUND: return "input bound exceeded";
  case ZCS_ERR_SPACE: return "insufficient output space";
  case ZCS_ERR_UNAVAILABLE: return "chunk unavailable";
  case ZCS_ERR_DIGEST: return "chunk digest mismatch";
  case ZCS_ERR_STATE: return "invalid scheduler state";
  case ZCS_ERR_MISSING_DEP: return "missing dependency";
  case ZCS_ERR_CYCLE: return "dependency cycle";
  case ZCS_ERR_DUPLICATE: return "duplicate module root";
  }
  return "unknown error";
}

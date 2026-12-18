/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdelivery/zdelivery.h"

#include <stdio.h>
#include <string.h>

enum { ASSET_SIZE = 200, PEER_COUNT = 3 };

static int fail(const char *message) {
  fprintf(stderr, "zdelivery: %s\n", message);
  return 1;
}

static void fill_asset(uint8_t *asset) {
  for (size_t i = 0; i < ASSET_SIZE; ++i)
    asset[i] = (uint8_t)((i * 37u + 11u) & 255u);
}

static int accept_route(zdel_transfer *transfer,
                        const zdel_manifest *manifest, const uint8_t *asset,
                        const zdel_pick *pick, bool *injected) {
  uint8_t piece[ZDEL_MIN_CHUNK_SIZE];
  size_t offset = pick->chunk_index * ZDEL_MIN_CHUNK_SIZE;
  size_t length = zdel_manifest_piece_length(manifest, pick->chunk_index);
  memcpy(piece, asset + offset, length);
  if (!*injected) {
    piece[length / 2] ^= 0x80u;
    if (zdel_transfer_accept(transfer, pick->chunk_index, piece, length) !=
        ZDEL_ERR_DIGEST)
      return fail("corrupt chunk was not rejected by digest");
    *injected = true;
    printf("rejected corrupt chunk %zu from peer %zu\n", pick->chunk_index,
           pick->peer_index);
    memcpy(piece, asset + offset, length);
  }
  if (zdel_transfer_accept(transfer, pick->chunk_index, piece, length) !=
      ZDEL_OK)
    return fail("verified chunk was rejected");
  printf("accepted chunk %zu from peer %zu (%zu bytes)\n", pick->chunk_index,
         pick->peer_index, length);
  return 0;
}

static int run_transfer(zdel_transfer *transfer,
                        const zdel_manifest *manifest, const uint8_t *asset,
                        const zdel_peer *peers, bool *peer_used) {
  uint64_t chunks_in_flight[ZDEL_BIT_WORDS] = {0};
  bool injected = false;
  while (!zdel_transfer_is_complete(transfer)) {
    zdel_pick pick;
    if (zdel_pick_next(transfer, peers, PEER_COUNT, chunks_in_flight,
                       &pick) != ZDEL_OK)
      return fail("scheduler stalled");
    if (pick.chunk_index >= manifest->chunk_count ||
        pick.peer_index >= PEER_COUNT)
      return fail("scheduler returned an invalid route");
    if (accept_route(transfer, manifest, asset, &pick, &injected) != 0)
      return 1;
    peer_used[pick.peer_index] = true;
  }
  if (!injected || memcmp(asset, transfer->output, ASSET_SIZE) != 0)
    return fail("whole-asset assembly mismatch");
  for (size_t i = 0; i < PEER_COUNT; ++i) {
    if (!peer_used[i])
      return fail("demo did not use all three peers");
  }
  return 0;
}

static int verify_cache(const zdel_manifest *manifest,
                        const uint8_t *output) {
  zdel_cache cache;
  if (zdel_cache_init(&cache, 2, ASSET_SIZE) != ZDEL_OK ||
      zdel_cache_put(&cache, manifest->asset_digest, output, ASSET_SIZE,
                     true) != ZDEL_OK)
    return fail("cache insertion failed");
  const uint8_t *cached;
  size_t cached_length;
  if (zdel_cache_get(&cache, manifest->asset_digest, &cached, &cached_length) !=
          ZDEL_OK ||
      cached_length != ASSET_SIZE || memcmp(cached, output, ASSET_SIZE) != 0)
    return fail("cache verification failed");
  return 0;
}

int main(void) {
  uint8_t asset[ASSET_SIZE];
  uint8_t output[ASSET_SIZE];
  uint64_t availability[PEER_COUNT][ZDEL_BIT_WORDS] = {{0}};
  bool peer_used[PEER_COUNT] = {false};
  zdel_manifest manifest;
  zdel_transfer transfer;

  fill_asset(asset);
  availability[0][0] = UINT64_C(0x07);
  availability[1][0] = UINT64_C(0x0a);
  availability[2][0] = UINT64_C(0x09);
  zdel_peer peers[PEER_COUNT] = {
      {.available = availability[0], .rtt_ms = 20, .failures = 1},
      {.available = availability[1], .rtt_ms = 30, .failures = 0},
      {.available = availability[2], .rtt_ms = 40, .failures = 0},
  };
  if (zdel_manifest_init(&manifest, asset, sizeof asset,
                         ZDEL_MIN_CHUNK_SIZE) != ZDEL_OK)
    return fail("manifest initialization failed");
  if (zdel_transfer_init(&transfer, &manifest, output, sizeof output) !=
      ZDEL_OK)
    return fail("transfer initialization failed");
  if (run_transfer(&transfer, &manifest, asset, peers, peer_used) != 0)
    return 1;
  if (verify_cache(&manifest, output) != 0)
    return 1;
  printf("zdelivery: verified %zu bytes in %zu chunks across 3 peers; "
         "1 corrupt chunk rejected; pinned cache hit\n",
         sizeof output, manifest.chunk_count);
  return 0;
}

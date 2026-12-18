/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdelivery/zdelivery.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(bool condition, const char *name) {
  if (condition)
    return;
  fprintf(stderr, "FAIL %s\n", name);
  ++failures;
}

static uint64_t digest_of(const void *data, size_t length) {
  uint64_t digest = 0;
  check(zdel_digest(data, length, &digest) == ZDEL_OK, "digest helper");
  return digest;
}

static void fill_asset(uint8_t *data, size_t length) {
  for (size_t i = 0; i < length; ++i)
    data[i] = (uint8_t)((i * 37u + 11u) & 255u);
}

static void test_digest(void) {
  uint64_t digest = 7;
  check(zdel_digest(NULL, 0, &digest) == ZDEL_OK, "empty digest status");
  check(digest == UINT64_C(0xcbf29ce484222325), "empty FNV-1a vector");
  check(zdel_digest("a", 1, &digest) == ZDEL_OK, "one-byte digest status");
  check(digest == UINT64_C(0xaf63dc4c8601ec8c), "one-byte FNV-1a vector");
  check(zdel_digest("foobar", 6, &digest) == ZDEL_OK, "foobar digest status");
  check(digest == UINT64_C(0x85944171f73967e8), "foobar FNV-1a vector");
  digest = 99;
  check(zdel_digest(NULL, 1, &digest) == ZDEL_ERR_ARG, "null digest input");
  check(digest == 99, "failed digest preserves output");
  check(zdel_digest("a", 1, NULL) == ZDEL_ERR_ARG, "null digest output");
}

static void test_manifest(void) {
  uint8_t data[193];
  zdel_manifest manifest;
  fill_asset(data, sizeof data);
  check(zdel_manifest_init(&manifest, data, sizeof data, 64) == ZDEL_OK,
        "manifest with tail");
  check(manifest.total_size == 193 && manifest.chunk_size == 64,
        "manifest dimensions");
  check(manifest.chunk_count == 4 && manifest.final_chunk_size == 1,
        "manifest exact count and tail");
  check(zdel_manifest_piece_length(&manifest, 0) == 64 &&
            zdel_manifest_piece_length(&manifest, 3) == 1,
        "manifest piece lengths");
  check(zdel_manifest_piece_length(&manifest, 4) == 0,
        "manifest out-of-range length");
  check(manifest.asset_digest == digest_of(data, sizeof data),
        "manifest whole digest");
  check(manifest.chunk_digests[2] == digest_of(data + 128, 64),
        "manifest chunk digest");

  check(zdel_manifest_init(&manifest, data, 192, 64) == ZDEL_OK,
        "manifest exact multiple");
  check(manifest.chunk_count == 3 && manifest.final_chunk_size == 64,
        "exact multiple has full tail");
  check(zdel_manifest_init(&manifest, NULL, 0, 64) == ZDEL_OK,
        "empty manifest");
  check(manifest.chunk_count == 0 && manifest.final_chunk_size == 0,
        "empty manifest has no tail");
  check(manifest.asset_digest == UINT64_C(0xcbf29ce484222325),
        "empty manifest digest");
  check(zdel_manifest_init(&manifest, data, sizeof data, 65536) == ZDEL_OK,
        "maximum chunk size");
  check(manifest.chunk_count == 1 && manifest.final_chunk_size == 193,
        "single chunk tail");

  zdel_manifest saved = manifest;
  check(zdel_manifest_init(&manifest, data, sizeof data, 63) ==
            ZDEL_ERR_RANGE,
        "minimum chunk bound");
  check(memcmp(&manifest, &saved, sizeof saved) == 0,
        "failed manifest remains unchanged");
  check(zdel_manifest_init(&manifest, data, sizeof data, 65537) ==
            ZDEL_ERR_RANGE,
        "maximum chunk bound");
  check(zdel_manifest_init(NULL, data, sizeof data, 64) == ZDEL_ERR_ARG,
        "null manifest");
  check(zdel_manifest_init(&manifest, NULL, 1, 64) == ZDEL_ERR_ARG,
        "null asset with length");
  check(zdel_manifest_init(&manifest, data, SIZE_MAX, 64) == ZDEL_ERR_LIMIT,
        "huge asset rejected before arithmetic wrap");
  check(zdel_manifest_init(&manifest, data,
                           (ZDEL_MAX_CHUNKS * (size_t)64) + 1,
                           64) == ZDEL_ERR_LIMIT,
        "chunk count bound");
}

static void accept_piece(zdel_transfer *transfer, const uint8_t *asset,
                         size_t index) {
  size_t offset = index * 64;
  size_t length = zdel_manifest_piece_length(transfer->manifest, index);
  check(zdel_transfer_accept(transfer, index, asset + offset, length) ==
            ZDEL_OK,
        "accepted verified piece");
}

static void test_transfer_rejections(const zdel_manifest *manifest,
                                     const uint8_t *asset) {
  uint8_t output[193];
  uint8_t snapshot[193];
  uint8_t piece[65];
  zdel_transfer transfer;
  memset(output, 0xa5, sizeof output);
  check(zdel_transfer_init(&transfer, manifest, output, sizeof output) ==
            ZDEL_OK,
        "transfer init");
  accept_piece(&transfer, asset, 2);
  memcpy(snapshot, output, sizeof output);

  memcpy(piece, asset, 64);
  piece[9] ^= 1u;
  check(zdel_transfer_accept(&transfer, 0, piece, 64) == ZDEL_ERR_DIGEST,
        "corrupt piece rejected");
  check(memcmp(output, snapshot, sizeof output) == 0,
        "corrupt piece changed no output");
  check(zdel_transfer_accept(&transfer, 0, asset, 65) == ZDEL_ERR_LENGTH,
        "oversized piece rejected");
  check(zdel_transfer_accept(&transfer, 0, asset, 63) == ZDEL_ERR_LENGTH,
        "short piece rejected");
  check(zdel_transfer_accept(&transfer, 4, asset, 64) == ZDEL_ERR_RANGE,
        "out-of-range piece rejected");
  check(zdel_transfer_accept(&transfer, 0, NULL, 64) == ZDEL_ERR_ARG,
        "null piece rejected");
  check(memcmp(output, snapshot, sizeof output) == 0 &&
            transfer.received_count == 1,
        "all rejected pieces preserve transfer state");

  accept_piece(&transfer, asset, 0);
  memcpy(snapshot, output, sizeof output);
  piece[0] = asset[0] ^ 1u;
  check(zdel_transfer_accept(&transfer, 0, piece, 64) == ZDEL_ERR_DUPLICATE,
        "duplicate piece rejected");
  check(memcmp(output, snapshot, sizeof output) == 0,
        "duplicate cannot overwrite verified output");
  accept_piece(&transfer, asset, 3);
  accept_piece(&transfer, asset, 1);
  check(zdel_transfer_is_complete(&transfer), "out-of-order completion");
  check(transfer.received_count == 4 && memcmp(output, asset, 193) == 0,
        "assembled asset matches original");
  for (size_t i = 0; i < 4; ++i)
    check(zdel_transfer_has_piece(&transfer, i), "received bitset entry");
  check(!zdel_transfer_has_piece(&transfer, 4), "received bitset range");
}

static void test_whole_asset_mismatch(const zdel_manifest *manifest,
                                      const uint8_t *asset) {
  static const size_t order[4] = {2, 0, 3, 1};
  zdel_manifest bad = *manifest;
  uint8_t output[193];
  uint8_t snapshot[193];
  zdel_transfer transfer;
  bad.asset_digest ^= 1u;
  memset(output, 0xa5, sizeof output);
  check(zdel_transfer_init(&transfer, &bad, output, sizeof output) == ZDEL_OK,
        "whole mismatch transfer init");
  for (size_t i = 0; i < 3; ++i) {
    size_t index = order[i];
    size_t length = zdel_manifest_piece_length(&bad, index);
    check(zdel_transfer_accept(&transfer, index, asset + index * 64,
                               length) == ZDEL_OK,
          "prefix pieces accepted before whole digest");
  }
  memcpy(snapshot, output, sizeof output);
  size_t last = order[3];
  size_t last_length = zdel_manifest_piece_length(&bad, last);
  size_t last_offset = last * 64;
  check(zdel_transfer_accept(&transfer, last, asset + last_offset,
                             last_length) == ZDEL_ERR_ASSET_DIGEST,
        "whole-asset digest mismatch");
  check(!zdel_transfer_is_complete(&transfer) && transfer.received_count == 3,
        "whole mismatch does not count the piece");
  check(!zdel_transfer_has_piece(&transfer, last),
        "whole mismatch leaves the piece bit clear");
  check(memcmp(output + last_offset, snapshot + last_offset, last_length) ==
            0,
        "whole mismatch leaves the output slot unchanged");
  uint64_t available[ZDEL_BIT_WORDS] = {UINT64_C(0x0f)};
  zdel_peer peer = {.available = available, .rtt_ms = 5};
  zdel_pick pick = {SIZE_MAX, SIZE_MAX};
  check(zdel_pick_next(&transfer, &peer, 1, NULL, &pick) == ZDEL_OK &&
            pick.chunk_index == last && pick.peer_index == 0,
        "whole mismatch leaves the piece schedulable");
}

static void test_transfer_init_bounds(const zdel_manifest *manifest) {
  uint8_t output[193];
  zdel_transfer transfer;
  check(zdel_transfer_init(&transfer, manifest, output, 192) ==
            ZDEL_ERR_LENGTH,
        "short output rejected");
  check(zdel_transfer_init(&transfer, manifest, NULL, 193) == ZDEL_ERR_ARG,
        "null output rejected");
  check(zdel_transfer_init(NULL, manifest, output, 193) == ZDEL_ERR_ARG,
        "null transfer rejected");
  check(zdel_transfer_init(&transfer, NULL, output, 193) == ZDEL_ERR_ARG,
        "null transfer manifest rejected");
}

static void test_empty_transfer(void) {
  zdel_manifest manifest;
  zdel_transfer transfer;
  check(zdel_manifest_init(&manifest, NULL, 0, 64) == ZDEL_OK,
        "empty transfer manifest");
  check(zdel_transfer_init(&transfer, &manifest, NULL, 0) == ZDEL_OK,
        "empty transfer init");
  check(zdel_transfer_is_complete(&transfer), "empty transfer complete");
  check(zdel_transfer_accept(&transfer, 0, NULL, 0) == ZDEL_ERR_RANGE,
        "empty transfer has no piece zero");
  manifest.asset_digest ^= 1u;
  check(zdel_transfer_init(&transfer, &manifest, NULL, 0) ==
            ZDEL_ERR_ASSET_DIGEST,
        "empty whole digest checked");
}

static void test_transfer(void) {
  uint8_t asset[193];
  zdel_manifest manifest;
  fill_asset(asset, sizeof asset);
  check(zdel_manifest_init(&manifest, asset, sizeof asset, 64) == ZDEL_OK,
        "transfer manifest");
  test_transfer_rejections(&manifest, asset);
  test_whole_asset_mismatch(&manifest, asset);
  test_transfer_init_bounds(&manifest);
  test_empty_transfer();
}

static void setup_scheduler(zdel_transfer *transfer, zdel_peer *peers,
                            uint64_t availability[3][ZDEL_BIT_WORDS],
                            const zdel_manifest *manifest, uint8_t *output) {
  memset(availability, 0, sizeof(uint64_t) * 3 * ZDEL_BIT_WORDS);
  availability[0][0] = UINT64_C(0x07);
  availability[1][0] = UINT64_C(0x0a);
  availability[2][0] = UINT64_C(0x09);
  peers[0] = (zdel_peer){.available = availability[0],
                         .rtt_ms = 20,
                         .failures = 1};
  peers[1] = (zdel_peer){.available = availability[1], .rtt_ms = 30};
  peers[2] = (zdel_peer){.available = availability[2], .rtt_ms = 40};
  check(zdel_transfer_init(transfer, manifest, output, 193) == ZDEL_OK,
        "scheduler transfer init");
}

static void test_scheduler_rarity(const zdel_manifest *manifest,
                                  const uint8_t *asset) {
  uint64_t availability[3][ZDEL_BIT_WORDS];
  uint64_t in_flight[ZDEL_BIT_WORDS] = {0};
  uint8_t output[193];
  zdel_peer peers[3];
  zdel_transfer transfer;
  zdel_pick pick;
  setup_scheduler(&transfer, peers, availability, manifest, output);

  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.chunk_index == 2 && pick.peer_index == 0,
        "rarest chunk wins");
  accept_piece(&transfer, asset, 2);
  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.chunk_index == 0 && pick.peer_index == 2,
        "rarity tie uses lowest chunk and peer penalty");
  accept_piece(&transfer, asset, 0);
  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.chunk_index == 1 && pick.peer_index == 1,
        "next deterministic route");
  in_flight[0] = UINT64_C(1) << 1;
  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.chunk_index == 3,
        "in-flight chunk skipped");
  in_flight[0] = 0;

  peers[1].banned = true;
  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.chunk_index == 1 && pick.peer_index == 0,
        "banned peer skipped");
  peers[1].banned = false;
  peers[1].in_flight = true;
  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.peer_index == 0,
        "busy peer skipped");
  peers[1].in_flight = false;
  peers[0].rtt_ms = 10;
  peers[0].failures = 0;
  peers[1].rtt_ms = 10;
  peers[1].failures = 1;
  check(zdel_pick_next(&transfer, peers, 3, in_flight, &pick) == ZDEL_OK &&
            pick.chunk_index == 1 && pick.peer_index == 0,
        "failure penalty changes selected peer");
}

static void test_scheduler_no_piece(const zdel_manifest *manifest) {
  uint64_t availability[3][ZDEL_BIT_WORDS];
  uint8_t output[193];
  zdel_peer peers[3];
  zdel_transfer transfer;
  zdel_pick pick = {4, 4};
  setup_scheduler(&transfer, peers, availability, manifest, output);
  check(zdel_pick_next(&transfer, NULL, 0, NULL, &pick) == ZDEL_ERR_NO_PIECE,
        "no peers means no piece");
  check(pick.chunk_index == SIZE_MAX && pick.peer_index == SIZE_MAX,
        "no piece invalidates route");
  check(zdel_pick_next(&transfer, peers, 3, NULL, NULL) == ZDEL_ERR_ARG,
        "null scheduler output");
  check(zdel_pick_next(&transfer, NULL, 1, NULL, &pick) == ZDEL_ERR_ARG,
        "null peer array");
  check(zdel_pick_next(&transfer, peers, ZDEL_MAX_PEERS + 1, NULL, &pick) ==
            ZDEL_ERR_LIMIT,
        "peer bound");
  peers[0].available = NULL;
  peers[1].available = NULL;
  peers[2].available = NULL;
  check(zdel_pick_next(&transfer, peers, 3, NULL, &pick) == ZDEL_ERR_NO_PIECE,
        "null availability is unavailable");
}

static void test_scheduler(void) {
  uint8_t asset[193];
  zdel_manifest manifest;
  fill_asset(asset, sizeof asset);
  check(zdel_manifest_init(&manifest, asset, sizeof asset, 64) == ZDEL_OK,
        "scheduler manifest");
  test_scheduler_rarity(&manifest, asset);
  test_scheduler_no_piece(&manifest);
}

static void test_cache_lru(void) {
  uint8_t a[3] = {1, 2, 3};
  uint8_t b[3] = {4, 5, 6};
  uint8_t c[3] = {7, 8, 9};
  uint64_t da = digest_of(a, sizeof a);
  uint64_t db = digest_of(b, sizeof b);
  uint64_t dc = digest_of(c, sizeof c);
  const uint8_t *data;
  size_t length;
  zdel_cache cache;
  check(zdel_cache_init(&cache, 2, 6) == ZDEL_OK, "cache init");
  check(zdel_cache_put(&cache, da, a, sizeof a, false) == ZDEL_OK, "cache put a");
  check(zdel_cache_put(&cache, db, b, sizeof b, false) == ZDEL_OK, "cache put b");
  check(zdel_cache_get(&cache, da, &data, &length) == ZDEL_OK && data == a &&
            length == sizeof a,
        "cache get promotes a");
  check(zdel_cache_put(&cache, dc, c, sizeof c, false) == ZDEL_OK,
        "cache insertion evicts LRU");
  check(zdel_cache_get(&cache, db, &data, &length) == ZDEL_ERR_NOT_FOUND &&
            data == NULL && length == 0,
        "LRU b evicted");
  check(zdel_cache_get(&cache, da, &data, &length) == ZDEL_OK,
        "recent a retained");
  check(zdel_cache_set_pin(&cache, da, true) == ZDEL_OK, "pin a");
  check(zdel_cache_put(&cache, db, b, sizeof b, false) == ZDEL_OK,
        "insert around pinned a");
  check(zdel_cache_get(&cache, dc, &data, &length) == ZDEL_ERR_NOT_FOUND,
        "unpinned c evicted before pinned a");
  check(zdel_cache_set_pin(&cache, db, true) == ZDEL_OK, "pin b");

  zdel_cache saved = cache;
  check(zdel_cache_put(&cache, dc, c, sizeof c, false) == ZDEL_ERR_FULL,
        "all pinned insertion refused");
  check(memcmp(&cache, &saved, sizeof saved) == 0,
        "full pinned cache unchanged");
  check(zdel_cache_put(&cache, dc, c, sizeof c, false) == ZDEL_ERR_FULL &&
            zdel_cache_size(&cache) == 2 && zdel_cache_used_bytes(&cache) == 6,
        "cache accounting after refusal");
  check(zdel_cache_set_pin(&cache, da, false) == ZDEL_OK, "unpin a");
  check(zdel_cache_evict(&cache) == ZDEL_OK, "explicit eviction");
  check(zdel_cache_get(&cache, da, &data, &length) == ZDEL_ERR_NOT_FOUND,
        "explicit eviction removes unpinned a");
}

static void test_cache_verification_and_replace(void) {
  uint8_t a[3] = {1, 2, 3};
  uint8_t copy[3] = {1, 2, 3};
  uint8_t b[3] = {4, 5, 6};
  uint64_t da = digest_of(a, sizeof a);
  uint64_t db = digest_of(b, sizeof b);
  const uint8_t *data;
  size_t length;
  zdel_cache cache;
  check(zdel_cache_init(&cache, 2, 6) == ZDEL_OK, "replace cache init");
  check(zdel_cache_put(&cache, da, a, sizeof a, false) == ZDEL_OK,
        "replace original put");
  zdel_cache saved = cache;
  check(zdel_cache_put(&cache, db ^ 1u, b, sizeof b, false) == ZDEL_ERR_DIGEST,
        "cache content digest verified");
  check(memcmp(&cache, &saved, sizeof saved) == 0,
        "digest failure leaves cache unchanged");
  check(zdel_cache_put(&cache, da, copy, sizeof copy, true) == ZDEL_OK &&
            zdel_cache_size(&cache) == 1 && zdel_cache_used_bytes(&cache) == 3,
        "same digest replaces without growth");
  check(zdel_cache_get(&cache, da, &data, &length) == ZDEL_OK && data == copy,
        "replacement buffer returned");
  check(cache.slots[0].pinned, "replacement pin flag");
}

static void test_cache_budget_and_ties(void) {
  uint8_t a[3] = {1, 2, 3};
  uint8_t b[3] = {4, 5, 6};
  uint64_t da = digest_of(a, sizeof a);
  uint64_t db = digest_of(b, sizeof b);
  const uint8_t *data;
  size_t length;
  zdel_cache cache;
  check(zdel_cache_init(&cache, 2, 3) == ZDEL_OK, "budget cache init");
  check(zdel_cache_put(&cache, da, a, sizeof a, true) == ZDEL_OK,
        "budget pinned put");
  zdel_cache saved = cache;
  check(zdel_cache_put(&cache, db, b, sizeof b, false) == ZDEL_ERR_FULL,
        "pinned byte budget refusal");
  check(memcmp(&cache, &saved, sizeof saved) == 0,
        "budget failure is transactional");
  check(zdel_cache_set_pin(&cache, da, false) == ZDEL_OK, "budget unpin");
  check(zdel_cache_put(&cache, db, b, sizeof b, false) == ZDEL_OK &&
            zdel_cache_used_bytes(&cache) == 3,
        "byte budget eviction succeeds");
  check(zdel_cache_get(&cache, da, &data, &length) == ZDEL_ERR_NOT_FOUND,
        "budget evicted old asset");

  check(zdel_cache_init(&cache, 2, 6) == ZDEL_OK, "tie cache init");
  check(zdel_cache_put(&cache, da, a, sizeof a, false) == ZDEL_OK,
        "tie setup first asset");
  check(zdel_cache_put(&cache, db, b, sizeof b, false) == ZDEL_OK,
        "tie setup second asset");
  cache.slots[0].last_used = 7;
  cache.slots[1].last_used = 7;
  cache.clock = 7;
  check(zdel_cache_evict(&cache) == ZDEL_OK,
        "deterministic tie eviction");
  check(!cache.slots[0].occupied && cache.slots[1].occupied,
        "equal recency evicts lowest slot");
}

static void test_cache_empty_and_overflow(void) {
  uint8_t a[1] = {1};
  uint64_t empty = digest_of(NULL, 0);
  uint64_t da = digest_of(a, sizeof a);
  const uint8_t *data = a;
  size_t length = 1;
  zdel_cache cache;
  check(zdel_cache_init(&cache, 1, 0) == ZDEL_OK, "empty cache init");
  check(zdel_cache_put(&cache, empty, NULL, 0, false) == ZDEL_OK,
        "empty asset cached");
  check(zdel_cache_get(&cache, empty, &data, &length) == ZDEL_OK &&
            data == NULL && length == 0,
        "empty cache hit is distinct");
  check(zdel_cache_put(&cache, da, a, sizeof a, false) == ZDEL_ERR_FULL,
        "nonempty exceeds zero byte budget");
  cache.clock = UINT64_MAX;
  check(zdel_cache_get(&cache, empty, &data, &length) == ZDEL_ERR_OVERFLOW,
        "cache get clock exhaustion");
  zdel_cache saved = cache;
  check(zdel_cache_put(&cache, empty, NULL, 0, false) == ZDEL_ERR_OVERFLOW,
        "cache put clock exhaustion");
  check(memcmp(&cache, &saved, sizeof saved) == 0,
        "clock exhaustion leaves cache unchanged");
  check(zdel_cache_init(&cache, 0, 0) == ZDEL_ERR_ARG &&
            zdel_cache_init(&cache, ZDEL_CACHE_MAX_SLOTS + 1, 0) ==
                ZDEL_ERR_ARG,
        "cache capacity bounds");
}

static void test_cache(void) {
  test_cache_lru();
  test_cache_verification_and_replace();
  test_cache_budget_and_ties();
  test_cache_empty_and_overflow();
}

int main(void) {
  test_digest();
  test_manifest();
  test_transfer();
  test_scheduler();
  test_cache();
  if (failures != 0) {
    fprintf(stderr, "test_zdelivery: %d failure(s)\n", failures);
    return 1;
  }
  puts("test_zdelivery: all tests passed");
  return 0;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: end-to-end zchunkswarm deduplication, Merkle/delta, Byzantine
 * swarm recovery, and dependency-DAG acceptance tests. */
#include "zchunkswarm/zchunkswarm.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);    \
      failures++;                                                              \
    }                                                                          \
  } while (0)

enum { PAYLOAD_SIZE = 64 * 1024, INSERT_AT = 997, INSERT_SIZE = 137 };

static int failures;
static unsigned char v1[PAYLOAD_SIZE];
static unsigned char v2[PAYLOAD_SIZE + INSERT_SIZE];
static unsigned char reassembled[PAYLOAD_SIZE];
static unsigned char corrupted[4096];
static zcs_chunk chunks1[ZCS_MAX_CHUNKS];
static zcs_chunk chunks2[ZCS_MAX_CHUNKS];
static uint64_t work[ZCS_MAX_CHUNKS];
static uint64_t local_digests[ZCS_MAX_CHUNKS];
static size_t missing[ZCS_MAX_CHUNKS];
static zcs_request requests[ZCS_MAX_CHUNKS];
static uint64_t availability[4][ZCS_CHUNK_WORDS];
static zcs_swarm swarm;

static void test_bit_set(uint64_t *bits, size_t index) {
  bits[index / 64] |= UINT64_C(1) << (index % 64);
}

static void fill_payloads(void) {
  uint64_t random = UINT64_C(0x4d595df4d0f33173);
  for (size_t i = 0; i < sizeof(v1); i++) {
    random ^= random << 13;
    random ^= random >> 7;
    random ^= random << 17;
    v1[i] = (unsigned char)(random >> 32);
  }
  memcpy(v2, v1, INSERT_AT);
  for (size_t i = 0; i < INSERT_SIZE; i++)
    v2[INSERT_AT + i] = (unsigned char)(i * 37u + 11u);
  memcpy(v2 + INSERT_AT + INSERT_SIZE, v1 + INSERT_AT,
         sizeof(v1) - INSERT_AT);
}

static size_t common_chunks(size_t count1, size_t count2) {
  bool matched[ZCS_MAX_CHUNKS] = {false};
  size_t common = 0;
  for (size_t i = 0; i < count1; i++) {
    for (size_t j = 0; j < count2; j++) {
      if (matched[j] || chunks1[i].length != chunks2[j].length ||
          chunks1[i].digest != chunks2[j].digest)
        continue;
      if (memcmp(v1 + chunks1[i].offset, v2 + chunks2[j].offset,
                 chunks1[i].length) != 0)
        continue;
      matched[j] = true;
      common++;
      break;
    }
  }
  return common;
}

static size_t fixed_offset_common(void) {
  size_t common = 0;
  for (size_t offset = 0; offset + 1024 <= sizeof(v1); offset += 1024) {
    if (memcmp(v1 + offset, v2 + offset, 1024) == 0) common++;
  }
  return common;
}

static void test_chunking_and_delta(void) {
  size_t count1 = 0, count2 = 0;
  zcs_status status = zcs_chunk_buffer(v1, sizeof(v1), 256, 1024, 4096,
                                       chunks1, ZCS_MAX_CHUNKS, &count1);
  CHECK(status == ZCS_OK);
  CHECK(count1 > 8 && count1 < ZCS_MAX_CHUNKS);
  size_t offset = 0;
  for (size_t i = 0; i < count1; i++) {
    CHECK(chunks1[i].offset == offset);
    CHECK(chunks1[i].length >= 256 && chunks1[i].length <= 4096);
    CHECK(chunks1[i].digest == zcs_fnv1a64(v1 + offset, chunks1[i].length));
    offset += chunks1[i].length;
  }
  CHECK(offset == sizeof(v1));
  status = zcs_chunk_buffer(v2, sizeof(v2), 256, 1024, 4096, chunks2,
                            ZCS_MAX_CHUNKS, &count2);
  CHECK(status == ZCS_OK);
  size_t common = common_chunks(count1, count2);
  size_t fixed_common = fixed_offset_common();
  printf("deduplication: %zu/%zu content chunks, %zu fixed-offset chunks\n",
         common, count1, fixed_common);
  CHECK(common * 100 >= count1 * 75);
  CHECK(common > fixed_common * 2);

  uint64_t root1 = 0, root2 = 0;
  CHECK(zcs_merkle_root(chunks1, count1, work, ZCS_MAX_CHUNKS, &root1) == ZCS_OK);
  CHECK(zcs_merkle_root(chunks2, count2, work, ZCS_MAX_CHUNKS, &root2) == ZCS_OK);
  CHECK(root1 != 0 && root2 != 0 && root1 != root2);
  for (size_t i = 0; i < count1; i++) local_digests[i] = chunks1[i].digest;
  size_t missing_count = 0;
  CHECK(zcs_diff_chunks(local_digests, count1, chunks2, count2, missing,
                        ZCS_MAX_CHUNKS, &missing_count) == ZCS_OK);
  CHECK(missing_count > 0 && missing_count <= count2);
  for (size_t i = 0; i < missing_count; i++) {
    CHECK(missing[i] < count2);
    if (i) CHECK(missing[i - 1] < missing[i]);
  }

  memcpy(v2, v1, INSERT_AT);
  memcpy(v2 + INSERT_AT, v1 + INSERT_AT + INSERT_SIZE,
         sizeof(v1) - INSERT_AT - INSERT_SIZE);
  CHECK(zcs_chunk_buffer(v2, sizeof(v1) - INSERT_SIZE, 256, 1024, 4096,
                         chunks2, ZCS_MAX_CHUNKS, &count2) == ZCS_OK);
  common = common_chunks(count1, count2);
  printf("deletion deduplication: %zu/%zu content chunks\n", common, count1);
  CHECK(common * 100 >= count1 * 75);
}

static void test_digest_and_merkle_failures(void) {
  CHECK(zcs_fnv1a64(NULL, 0) == UINT64_C(0xcbf29ce484222325));
  CHECK(zcs_fnv1a64("hello", 5) == UINT64_C(0xa430d84680aabd0b));
  CHECK(zcs_fnv1a64(NULL, 1) == 0);
  size_t count = 99;
  chunks1[0].digest = 99;
  CHECK(zcs_chunk_buffer(v1, sizeof(v1), 256, 1000, 4096, chunks1,
                         ZCS_MAX_CHUNKS, &count) == ZCS_ERR_ARG);
  CHECK(count == 0 && chunks1[0].digest == 0);
  chunks1[0].digest = 99;
  CHECK(zcs_chunk_buffer(v1, sizeof(v1), 256, 1024, 4096, chunks1, 1,
                         &count) == ZCS_ERR_SPACE);
  CHECK(count == 0 && chunks1[0].digest == 0);
  CHECK(zcs_chunk_buffer(v1, sizeof(v1), 256, 1024, 4096, chunks1, SIZE_MAX,
                         &count) == ZCS_ERR_BOUND);
  CHECK(count == 0);
  uint64_t root = 99;
  CHECK(zcs_merkle_root(chunks1, 1, work, 0, &root) == ZCS_ERR_SPACE);
  CHECK(root == 0);
  CHECK(zcs_merkle_root(NULL, 0, NULL, 0, &root) == ZCS_OK);
  CHECK(root == UINT64_C(0xcbf29ce484222325));
}

static void test_exact_diff_and_space_failure(void) {
  const uint64_t local[] = {11, 44};
  const zcs_chunk remote[] = {{0, 1, 11}, {1, 1, 22}, {2, 1, 33},
                              {3, 1, 22}, {4, 1, 44}};
  size_t indices[5] = {99, 99, 99, 99, 99};
  size_t count = 99;
  CHECK(zcs_diff_chunks(local, 2, remote, 5, indices, 5, &count) == ZCS_OK);
  CHECK(count == 3 && indices[0] == 1 && indices[1] == 2 && indices[2] == 3);
  indices[0] = 99;
  CHECK(zcs_diff_chunks(local, 2, remote, 5, indices, 2, &count) ==
        ZCS_ERR_SPACE);
  CHECK(count == 0 && indices[0] == 0 && indices[1] == 0 && indices[2] == 3);
}

static void deliver_valid(const zcs_request *request) {
  const zcs_chunk *chunk = &chunks1[request->chunk_index];
  zcs_status status = zcs_swarm_record_delivery(
      &swarm, request->peer_index, request->chunk_index, v1 + chunk->offset,
      chunk->length);
  CHECK(status == ZCS_OK);
  if (status == ZCS_OK)
    memcpy(reassembled + chunk->offset, v1 + chunk->offset, chunk->length);
}

static void configure_peers(size_t count) {
  memset(availability, 0, sizeof(availability));
  for (size_t i = 0; i < count; i++) {
    if (i % 3 == 0) test_bit_set(availability[0], i);
    if (i % 3 == 1) test_bit_set(availability[1], i);
    test_bit_set(availability[2], i);
    test_bit_set(availability[3], i);
  }
}

static void test_byzantine_swarm(void) {
  size_t count = 0;
  CHECK(zcs_chunk_buffer(v1, sizeof(v1), 256, 1024, 4096, chunks1,
                         ZCS_MAX_CHUNKS, &count) == ZCS_OK);
  configure_peers(count);
  const zcs_peer peers[] = {
      {availability[0], 50, 1000, true, false},
      {availability[1], 40, 1000, true, false},
      {availability[2], 1, 10000, true, false},
      {availability[3], 2, 10000, true, false},
  };
  CHECK(zcs_swarm_init(&swarm, chunks1, count, peers, 4) == ZCS_OK);
  memset(reassembled, 0, sizeof(reassembled));
  size_t request_count = 0;
  CHECK(zcs_swarm_plan(&swarm, requests, ZCS_MAX_CHUNKS, &request_count) ==
        ZCS_OK);
  CHECK(request_count == count);
  CHECK(requests[0].chunk_index == 2 && requests[0].peer_index == 2 &&
        requests[0].rarity == 2);
  for (size_t i = 1; i < request_count; i++)
    CHECK(requests[i - 1].rarity <= requests[i].rarity);

  const zcs_chunk *bad = &chunks1[requests[0].chunk_index];
  memcpy(corrupted, v1 + bad->offset, bad->length);
  corrupted[bad->length / 2] ^= 1u;
  CHECK(zcs_swarm_record_delivery(&swarm, 2, requests[0].chunk_index, corrupted,
                                  bad->length) == ZCS_ERR_DIGEST);
  CHECK(swarm.peers[2].banned && swarm.received_count == 0);
  CHECK(!zcs_swarm_received(&swarm, requests[0].chunk_index));

  CHECK(zcs_swarm_plan(&swarm, requests, ZCS_MAX_CHUNKS, &request_count) ==
        ZCS_OK);
  CHECK(request_count == count && requests[0].chunk_index == 2 &&
        requests[0].peer_index == 3 && requests[0].rarity == 1);
  deliver_valid(&requests[0]);
  CHECK(zcs_swarm_received(&swarm, 2) == 1);

  CHECK(zcs_swarm_plan(&swarm, requests, ZCS_MAX_CHUNKS, &request_count) ==
        ZCS_OK);
  CHECK(request_count == count - 1);
  for (size_t i = 0; i < request_count; i++) {
    CHECK(requests[i].peer_index != 2);
    deliver_valid(&requests[i]);
  }
  CHECK(swarm.received_count == count);
  CHECK(memcmp(reassembled, v1, sizeof(v1)) == 0);
  CHECK(zcs_swarm_plan(&swarm, requests, ZCS_MAX_CHUNKS, &request_count) ==
        ZCS_OK);
  CHECK(request_count == 0);
}

static void test_full_swarm(void) {
  enum { PEER_COUNT = 256, LAST_PEER = PEER_COUNT - 1 };
  static zcs_peer peers[PEER_COUNT + 1];
  const uint64_t common = UINT64_C(2);
  const uint64_t both = UINT64_C(3);
  const zcs_chunk manifest[] = {
      {0, 1, zcs_fnv1a64("a", 1)}, {1, 1, zcs_fnv1a64("b", 1)},
  };
  for (size_t i = 0; i < PEER_COUNT + 1; i++)
    peers[i] = (zcs_peer){&common, 2, 1000, true, false};
  peers[0].available = &both;
  peers[LAST_PEER].available = &both;
  peers[LAST_PEER].rtt_ms = 1;

  CHECK(zcs_swarm_init(&swarm, manifest, 2, peers, PEER_COUNT) == ZCS_OK);
  size_t count = 0;
  CHECK(zcs_swarm_plan(&swarm, requests, 2, &count) == ZCS_OK);
  CHECK(count == 2);
  CHECK(requests[0].chunk_index == 0 && requests[0].peer_index == LAST_PEER &&
        requests[0].rarity == 2);
  CHECK(requests[1].chunk_index == 1 && requests[1].peer_index == LAST_PEER &&
        requests[1].rarity == PEER_COUNT);

  CHECK(zcs_swarm_record_delivery(&swarm, PEER_COUNT, 0, "a", 1) == ZCS_ERR_ARG);
  CHECK(zcs_swarm_record_delivery(&swarm, LAST_PEER, 0, "b", 1) == ZCS_ERR_DIGEST);
  CHECK(swarm.peers[LAST_PEER].banned && swarm.received_count == 0);
  CHECK(zcs_swarm_record_delivery(&swarm, LAST_PEER, 0, "a", 1) == ZCS_ERR_STATE);
  CHECK(zcs_swarm_plan(&swarm, requests, 2, &count) == ZCS_OK);
  CHECK(count == 2 && requests[0].chunk_index == 0 &&
        requests[0].peer_index == 0 && requests[0].rarity == 1);
  CHECK(requests[1].peer_index == 0 && requests[1].rarity == LAST_PEER);
  CHECK(zcs_swarm_record_delivery(&swarm, 0, 0, "a", 1) == ZCS_OK);
  CHECK(zcs_swarm_received(&swarm, 0) == 1);

  CHECK(zcs_swarm_init(&swarm, manifest, 2, peers, PEER_COUNT + 1) == ZCS_ERR_BOUND);
  CHECK(swarm.manifest == NULL && swarm.peer_count == 0 &&
        swarm.chunk_count == 0 && swarm.received_count == 0);
}

static void test_mount_diamond(void) {
  const uint64_t dep_b[] = {10};
  const uint64_t dep_c[] = {10};
  const uint64_t dep_d[] = {20, 30};
  const zcs_module modules[] = {{40, dep_d, 2}, {10, NULL, 0},
                                {30, dep_c, 1}, {20, dep_b, 1}};
  size_t order[4] = {99, 99, 99, 99};
  size_t count = 0;
  CHECK(zcs_mount_order(modules, 4, order, 4, &count) == ZCS_OK);
  CHECK(count == 4 && order[0] == 1 && order[1] == 3 && order[2] == 2 &&
        order[3] == 0);
}

static void test_mount_fail_closed(void) {
  const uint64_t to_two[] = {2};
  const uint64_t to_one[] = {1};
  const zcs_module cycle[] = {{1, to_two, 1}, {2, to_one, 1}};
  const uint64_t absent[] = {99};
  const zcs_module missing_root[] = {{1, absent, 1}};
  const zcs_module duplicate[] = {{1, NULL, 0}, {1, NULL, 0}};
  size_t order[2] = {99, 99};
  size_t count = 99;
  CHECK(zcs_mount_order(cycle, 2, order, 2, &count) == ZCS_ERR_CYCLE);
  CHECK(count == 0 && order[0] == 0 && order[1] == 0);
  order[0] = 99;
  CHECK(zcs_mount_order(missing_root, 1, order, 2, &count) ==
        ZCS_ERR_MISSING_DEP);
  CHECK(count == 0 && order[0] == 0 && order[1] == 0);
  order[0] = 99;
  CHECK(zcs_mount_order(duplicate, 2, order, 2, &count) == ZCS_ERR_DUPLICATE);
  CHECK(count == 0 && order[0] == 0 && order[1] == 0);
}

int main(void) {
  fill_payloads();
  test_digest_and_merkle_failures();
  test_chunking_and_delta();
  test_exact_diff_and_space_failure();
  test_byzantine_swarm();
  test_full_swarm();
  test_mount_diamond();
  test_mount_fail_closed();
  if (failures) {
    fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  puts("zchunkswarm: all tests passed");
  return 0;
}

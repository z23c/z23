/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Known-answer tests for zdatastore. Every observed status and value
 * is mixed into one deterministic FNV-1a-64 digest printed as the
 * final line; the program exits nonzero if any expectation fails.
 */
#include "zdatastore/zdatastore.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define FNV_BASIS UINT64_C(0xcbf29ce484222325)
#define FNV_PRIME UINT64_C(0x100000001b3)

static uint64_t dig = FNV_BASIS;
static int fails;

static void expect_int(long long got, long long want)
{
    dig = (dig ^ (uint8_t)got) * FNV_PRIME;
    dig = (dig ^ (uint8_t)want) * FNV_PRIME;
    if (got != want)
        ++fails;
}

static void expect_u64(uint64_t got, uint64_t want)
{
    if (got != want)
        ++fails;
    for (unsigned i = 0; i < 8u; ++i) {
        dig = (dig ^ (uint8_t)got) * FNV_PRIME;
        dig = (dig ^ (uint8_t)want) * FNV_PRIME;
        got >>= 8;
        want >>= 8;
    }
}

static void expect_bytes(const uint8_t *got, uint32_t got_len,
                         const char *want, uint32_t want_len)
{
    expect_int((long long)got_len, (long long)want_len);
    for (uint32_t i = 0; i < want_len; ++i) {
        dig = (dig ^ got[i]) * FNV_PRIME;
        dig = (dig ^ (uint8_t)want[i]) * FNV_PRIME;
    }
    if (got_len != want_len || memcmp(got, want, want_len) != 0)
        ++fails;
}

static void test_fnv_known_answers(void)
{
    expect_u64(zds_fnv1a64("", 0u), UINT64_C(0xcbf29ce484222325));
    expect_u64(zds_fnv1a64("a", 1u), UINT64_C(0xaf63dc4c8601ec8c));
    expect_u64(zds_fnv1a64("foobar", 6u), UINT64_C(0x85944171f73967e8));
    expect_u64(zds_fnv1a64("hello", 5u), UINT64_C(0xa430d84680aabd0b));
}

static void test_cas_store(void)
{
    zds_store s;
    uint8_t buf[ZDS_VALUE_MAX];
    uint32_t len = 0u, schema = 0u;
    uint64_t version = 0u;
    expect_int(zds_store_init(&s, 1u), ZDS_OK);
    expect_int((long long)zds_store_schema(&s), 1);
    expect_int((long long)zds_store_schema(NULL), 0);
    expect_int(zds_advance_tick(&s, 100u), ZDS_OK);
    expect_int(zds_advance_tick(&s, 99u), ZDS_ERR_TICK);
    expect_int(zds_get(&s, "player:42", buf, sizeof buf, &len, &version,
                       &schema),
               ZDS_ERR_MISSING);
    expect_int(zds_put_cas(&s, "player:42", "coins=100", 9u, 0u, NULL),
               ZDS_OK);
    expect_int(zds_put_cas(&s, "player:42", "coins=1", 7u, 0u, NULL),
               ZDS_ERR_CAS);
    expect_int(zds_put_cas(&s, "player:42", "coins=2", 7u, 99u, NULL),
               ZDS_ERR_CAS);
    expect_int(zds_put_cas(&s, "player:42", buf, ZDS_VALUE_MAX + 1u, 0u,
                           NULL),
               ZDS_ERR_ARGS);
    expect_int(zds_put_cas(&s, "player:42", "coins=200", 9u, 1u, NULL),
               ZDS_OK);
    expect_int(zds_get(&s, "player:42", buf, sizeof buf, &len, &version,
                       &schema),
               ZDS_OK);
    expect_bytes(buf, len, "coins=200", 9u);
    expect_u64(version, UINT64_C(2));
    expect_int((long long)schema, 1);
    expect_int(zds_get(&s, "player:42", buf, 4u, &len, &version, &schema),
               ZDS_ERR_BOUNDS);
    expect_int(zds_delete_cas(&s, "player:42", 1u, NULL), ZDS_ERR_CAS);
    expect_int(zds_delete_cas(&s, "player:42", 2u, NULL), ZDS_OK);
    expect_int(zds_delete_cas(&s, "player:42", 2u, NULL), ZDS_ERR_MISSING);
    expect_int(zds_get(&s, "player:42", buf, sizeof buf, &len, &version,
                       &schema),
               ZDS_ERR_MISSING);
    expect_int(zds_put_cas(&s, "player:42", "v", 1u, 0u, NULL), ZDS_OK);
    expect_int(zds_delete_cas(&s, "player:42", 1u, NULL), ZDS_ERR_CAS);
    expect_int(zds_put_cas(&s, "player:42", "x", 1u, 2u, NULL), ZDS_ERR_CAS);
    zds_entry *e = &s.entries[0];
    expect_int(zds_put_cas(&s, e->key, e->value, 1u, 3u, NULL), ZDS_OK);
    expect_int(e->value[0], 'v');
    e->version = UINT64_MAX;
    expect_int(zds_put_cas(&s, "player:42", "x", 1u, UINT64_MAX, NULL),
               ZDS_ERR_BOUNDS);
    expect_u64(e->version, UINT64_MAX);
    expect_int(e->value[0], 'v');
}

static void test_store_full_and_reuse(void)
{
    zds_store s;
    char key[ZDS_KEY_MAX];
    expect_int(zds_store_init(&s, 2u), ZDS_OK);
    for (unsigned i = 0; i < ZDS_STORE_MAX; ++i) {
        snprintf(key, sizeof key, "world:%02u", i);
        expect_int(zds_put_cas(&s, key, "d", 1u, 0u, NULL), ZDS_OK);
    }
    expect_int(zds_put_cas(&s, "world:overflow", "d", 1u, 0u, NULL),
               ZDS_ERR_FULL);
    expect_int(zds_delete_cas(&s, "world:07", 1u, NULL), ZDS_OK);
    expect_int(zds_put_cas(&s, "world:new", "d", 1u, 0u, NULL), ZDS_OK);
}

static void test_session_lease(void)
{
    zds_store s;
    expect_int(zds_store_init(&s, 1u), ZDS_OK);
    expect_int(zds_advance_tick(&s, 100u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "inv:7", "server_a", 10u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "inv:7", "server_b", 10u),
               ZDS_ERR_LOCKED);
    expect_int(zds_acquire_lease(&s, "inv:7", NULL, 10u), ZDS_ERR_ARGS);
    expect_int(zds_acquire_lease(&s, "inv:7", "server_a", 0u), ZDS_ERR_ARGS);
    expect_int(zds_put_cas(&s, "inv:7", "sword", 5u, 0u, "server_b"),
               ZDS_ERR_LOCKED);
    expect_int(zds_put_cas(&s, "inv:7", "sword", 5u, 0u, NULL),
               ZDS_ERR_LOCKED);
    expect_int(zds_put_cas(&s, "inv:7", "sword", 5u, 0u, "server_a"),
               ZDS_OK);
    expect_int(zds_release_lease(&s, "inv:7", "server_b"), ZDS_ERR_LOCKED);
    expect_int(zds_advance_tick(&s, 105u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "inv:7", "server_a", 10u), ZDS_OK);
    expect_int(zds_advance_tick(&s, 110u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "inv:7", "server_b", 10u),
               ZDS_ERR_LOCKED);
    expect_int(zds_advance_tick(&s, 115u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "inv:7", "server_b", 10u), ZDS_OK);
    expect_int(zds_release_lease(&s, "inv:7", "server_a"), ZDS_ERR_LOCKED);
    expect_int(zds_release_lease(&s, "inv:7", "server_b"), ZDS_OK);
    expect_int(zds_release_lease(&s, "inv:7", "server_b"), ZDS_ERR_MISSING);
}

static void test_board(void)
{
    zds_board b;
    zds_board_row top[4];
    uint32_t n = 0u;
    expect_int(zds_board_init(&b), ZDS_OK);
    expect_int(zds_board_upsert(&b, "alice", 10), ZDS_OK);
    expect_int(zds_board_upsert(&b, "bob", 30), ZDS_OK);
    expect_int(zds_board_upsert(&b, "carol", 30), ZDS_OK);
    expect_int(zds_board_upsert(&b, "dave", 5), ZDS_OK);
    expect_int(zds_board_upsert(&b, "eve", 30), ZDS_OK);
    expect_int(zds_board_upsert(&b, "alice", 40), ZDS_OK);
    expect_int((long long)b.count, 5);
    expect_int(zds_board_top_k(&b, 1, top, 3u, &n), ZDS_OK);
    expect_int((long long)n, 3);
    expect_bytes((const uint8_t *)top[0].player,
                 (uint32_t)strlen(top[0].player), "alice", 5u);
    expect_bytes((const uint8_t *)top[1].player,
                 (uint32_t)strlen(top[1].player), "bob", 3u);
    expect_bytes((const uint8_t *)top[2].player,
                 (uint32_t)strlen(top[2].player), "carol", 5u);
    expect_int(zds_board_top_k(&b, 0, top, 3u, &n), ZDS_OK);
    expect_int((long long)n, 3);
    expect_bytes((const uint8_t *)top[0].player,
                 (uint32_t)strlen(top[0].player), "dave", 4u);
    expect_bytes((const uint8_t *)top[1].player,
                 (uint32_t)strlen(top[1].player), "bob", 3u);
    expect_bytes((const uint8_t *)top[2].player,
                 (uint32_t)strlen(top[2].player), "carol", 5u);
    expect_int(zds_board_top_k(&b, 1, top, 0u, &n), ZDS_OK);
    expect_int((long long)n, 0);
    expect_int(zds_board_top_k(&b, 1, top, ZDS_BOARD_MAX + 1u, &n),
               ZDS_ERR_ARGS);
    expect_int(zds_board_upsert(NULL, "x", 1), ZDS_ERR_ARGS);
    zds_board full;
    expect_int(zds_board_init(&full), ZDS_OK);
    for (unsigned i = 0; i < ZDS_BOARD_MAX; ++i) {
        char player[ZDS_PLAYER_MAX];
        snprintf(player, sizeof player, "r%02u", i);
        expect_int(zds_board_upsert(&full, player, (long long)i), ZDS_OK);
    }
    expect_int(zds_board_upsert(&full, "overflow", 1), ZDS_ERR_FULL);
}

static void test_mem_ring(void)
{
    zds_mem ring;
    uint8_t buf[ZDS_MEM_VALUE_MAX];
    uint32_t len = 0u, expired = 0u, live = 0u;
    char key[ZDS_KEY_MAX];
    expect_int(zds_mem_init(&ring), ZDS_OK);
    expect_int(zds_mem_set(&ring, "auction:1", "bid=5", 5u, 1000u, 5u),
               ZDS_OK);
    expect_int(zds_mem_set(&ring, "auction:1", "bid=6", 5u, 999u, 5u),
               ZDS_ERR_TICK);
    expect_int(zds_mem_get(&ring, "auction:1", buf, sizeof buf, &len, 1000u),
               ZDS_OK);
    expect_bytes(buf, len, "bid=5", 5u);
    expect_int(zds_mem_get(&ring, "auction:1", buf, sizeof buf, &len, 1004u),
               ZDS_OK);
    expect_int(zds_mem_get(&ring, "auction:1", buf, sizeof buf, &len, 1005u),
               ZDS_ERR_MISSING);
    expect_int(zds_mem_get(&ring, "match:none", buf, sizeof buf, &len,
                           1005u),
               ZDS_ERR_MISSING);
    expect_int(zds_mem_set(&ring, "m", "v", 1u, 1005u, 0u), ZDS_ERR_ARGS);
    expect_int(zds_mem_expire(&ring, 1005u, &expired), ZDS_OK);
    expect_int((long long)expired, 1);
    expect_int(zds_mem_expire(&ring, 1006u, &expired), ZDS_OK);
    expect_int((long long)expired, 0);
    for (unsigned i = 0; i < ZDS_MEM_MAX; ++i) {
        snprintf(key, sizeof key, "queue:%02u", i);
        expect_int(zds_mem_set(&ring, key, "q", 1u, 2000u, 100u), ZDS_OK);
    }
    expect_int(zds_mem_set(&ring, "queue:overflow", "q", 1u, 2000u, 100u),
               ZDS_OK);
    for (unsigned i = 0; i < ZDS_MEM_MAX; ++i) {
        snprintf(key, sizeof key, "queue:%02u", i);
        if (zds_mem_get(&ring, key, buf, sizeof buf, &len, 2000u) == ZDS_OK)
            ++live;
    }
    if (zds_mem_get(&ring, "queue:overflow", buf, sizeof buf, &len, 2000u) ==
        ZDS_OK)
        ++live;
    /* 17 keys, 16 slots: exactly one earliest-expiry victim. */
    expect_int((long long)live, (long long)ZDS_MEM_MAX);
}

static void test_lease_limits(void)
{
    zds_store s;
    char key[ZDS_KEY_MAX];
    expect_int(zds_store_init(&s, 1u), ZDS_OK);
    for (unsigned i = 0; i < ZDS_LEASE_MAX; ++i) {
        snprintf(key, sizeof key, "lease:%u", i);
        expect_int(zds_acquire_lease(&s, key, "a", 1u), ZDS_OK);
    }
    expect_int(zds_acquire_lease(&s, "new", "a", 1u), ZDS_ERR_FULL);
    expect_int(zds_advance_tick(&s, UINT64_MAX - 1u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "new", "a", 1u), ZDS_OK);
    expect_int(zds_acquire_lease(&s, "new", "a", 2u), ZDS_ERR_TICK);
    expect_int(zds_put_cas(&s, "new", "x", 1u, 0u, NULL), ZDS_ERR_LOCKED);
    expect_int(zds_advance_tick(&s, UINT64_MAX), ZDS_OK);
    expect_int(zds_advance_tick(&s, 0u), ZDS_ERR_TICK);
    expect_int(zds_put_cas(&s, "new", "x", 1u, 0u, NULL), ZDS_OK);
}

static void test_ring_limits(void)
{
    zds_mem r;
    uint8_t byte = 42u;
    uint32_t len = 9u;
    char key[ZDS_KEY_MAX];
    expect_int(zds_mem_init(&r), ZDS_OK);
    for (unsigned i = 0; i < ZDS_MEM_MAX; ++i) {
        snprintf(key, sizeof key, "k%u", i);
        expect_int(zds_mem_set(&r, key, "v", 1u, 1u, 10u), ZDS_OK);
    }
    /* x probes from slot 7, reaching 9 before wrapping to 1. */
    r.slots[1].expires_tick = r.slots[9].expires_tick = 3u;
    expect_int(zds_mem_set(&r, "x", "v", 1u, 1u, 2u), ZDS_OK);
    expect_int(strcmp(r.slots[1].key, "x"), 0);
    expect_int(zds_mem_set(&r, "x", "z", 1u, 2u, UINT64_MAX), ZDS_ERR_TICK);
    expect_u64(r.now_tick, 1u);
    expect_int(zds_mem_get(&r, "x", &byte, 1u, &len, 0u), ZDS_ERR_TICK);
    expect_int(byte, 42);
    expect_int(len, 9);
    expect_int(zds_mem_get(&r, "x", &byte, 1u, &len, 2u), ZDS_OK);
    expect_int(byte, 'v');
}

int main(void)
{
    test_lease_limits();
    test_ring_limits();
    test_fnv_known_answers();
    test_cas_store();
    test_store_full_and_reuse();
    test_session_lease();
    test_board();
    test_mem_ring();
    printf("%016" PRIx64 "\n", dig);
    return (fails == 0) ? 0 : 1;
}

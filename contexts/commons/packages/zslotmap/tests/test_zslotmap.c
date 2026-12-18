/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * zslotmap suite: exits nonzero on the first failed assertion and prints an
 * FNV-1a-64 witness of everything it observed; two builds print the same line. */
#undef NDEBUG
#include <assert.h>

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "zslotmap/zslotmap.h"

#define FNV_BASIS UINT64_C(14695981039346656037)
#define FNV_PRIME UINT64_C(1099511628211)
/* The witness of a green run, pinned as a known answer. */
#define WITNESS UINT64_C(0x347a9862d60eb81c)
/* A handle: generation in the high half, index in the low half. */
#define HANDLE(g, i) ((((zslotmap_handle)(g)) << 32) | (zslotmap_handle)(i))
/* Fill every field of a map with a pattern no valid map can hold. */
#define POISON(m) memset((m), 0xA5, sizeof *(m))

static uint64_t witness = FNV_BASIS;

/* Mix the low `bytes` bytes of v, least significant first. */
static void mix_le(uint64_t v, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; i++)
        witness = (witness ^ (uint8_t)(v >> (8u * i))) * FNV_PRIME;
}

static void mix_map(const zslotmap *m)
{
    mix_le(zslotmap_count(m), 4);
    mix_le(zslotmap_free(m), 4);
    mix_le(zslotmap_retired(m), 4);
    mix_le(zslotmap_digest(m), 8);
}

/* Caller storage. Unions, so the standard guarantees the alignment. */
static union { max_align_t align; unsigned char bytes[8192]; } store; /* 409 */
static union { max_align_t align; unsigned char bytes[80]; } quad;    /* 4 */
static union { max_align_t align; unsigned char bytes[64]; } tiny;    /* 3 */

/* Every live dense entry resolves back to its own position. */
static void audit(const zslotmap *m)
{
    assert(zslotmap_count(m) + zslotmap_free(m) + zslotmap_retired(m) == zslotmap_capacity(m));
    assert(zslotmap_full(m) == (zslotmap_free(m) == 0));
    const zslotmap_handle *handles = zslotmap_dense_handles(m);
    const unsigned char *values = zslotmap_dense_values(m);
    for (uint32_t position = 0; position < zslotmap_count(m); position++) {
        zslotmap_handle handle = handles[position];
        assert(handle != ZSLOTMAP_HANDLE_NONE && zslotmap_handle_generation(handle) & 1u);
        assert(zslotmap_handle_index(handle) < zslotmap_capacity(m) && zslotmap_contains(m, handle));
        assert(zslotmap_get(m, handle) == values + (size_t)position * zslotmap_value_size(m));
    }
}

static void test_null_guards(void)
{
    zslotmap m;
    uint32_t value = 1;
    assert(!zslotmap_init(NULL, store.bytes, sizeof store.bytes, sizeof value));
    assert(!zslotmap_init(&m, NULL, sizeof store.bytes, sizeof value));
    assert(zslotmap_insert(NULL, &value) == ZSLOTMAP_HANDLE_NONE && !zslotmap_erase(NULL, HANDLE(1, 0)));
    assert(zslotmap_get(NULL, HANDLE(1, 0)) == NULL && !zslotmap_contains(NULL, HANDLE(1, 0)));
    assert(zslotmap_capacity(NULL) == 0 && zslotmap_count(NULL) == 0 && zslotmap_free(NULL) == 0);
    assert(zslotmap_retired(NULL) == 0 && zslotmap_full(NULL) && zslotmap_value_size(NULL) == 0);
    assert(zslotmap_dense_handles(NULL) == NULL && zslotmap_dense_values(NULL) == NULL);
    assert(zslotmap_each(NULL, NULL, NULL) == 0 && zslotmap_digest(NULL) == FNV_BASIS);
}

static void test_empty(void)
{
    zslotmap m;
    assert(zslotmap_init(&m, store.bytes, sizeof store.bytes, sizeof(uint32_t)));
    uint32_t capacity = zslotmap_capacity(&m);
    assert(capacity == 409); /* 8192 bytes, 16 + 4 per entry */
    assert(zslotmap_count(&m) == 0 && zslotmap_free(&m) == capacity && zslotmap_retired(&m) == 0);
    assert(!zslotmap_full(&m) && zslotmap_value_size(&m) == sizeof(uint32_t));
    /* No handle resolves before the first insert, live-looking or not. */
    for (uint32_t index = 0; index <= capacity; index++)
        assert(zslotmap_get(&m, HANDLE(1, index)) == NULL && !zslotmap_erase(&m, HANDLE(1, index)));
    assert(zslotmap_get(&m, ZSLOTMAP_HANDLE_NONE) == NULL && zslotmap_each(&m, NULL, NULL) == 0);
    assert(zslotmap_digest(&m) == FNV_BASIS); /* nothing to hash */
    assert(zslotmap_free(&m) == capacity); /* the misses changed nothing */
    audit(&m);
    mix_map(&m);
}

static void test_insert_get_erase(void)
{
    zslotmap m;
    uint32_t a = 11, b = 22, c = 33, d = 44;
    assert(zslotmap_init(&m, store.bytes, sizeof store.bytes, sizeof(uint32_t)));
    uint32_t free_before = zslotmap_free(&m);
    zslotmap_handle ha = zslotmap_insert(&m, &a);
    zslotmap_handle hb = zslotmap_insert(&m, &b);
    zslotmap_handle hc = zslotmap_insert(&m, &c);
    assert(ha == HANDLE(1, 0) && hb == HANDLE(1, 1) && hc == HANDLE(1, 2)); /* lowest slot, gen 1 */
    assert(zslotmap_count(&m) == 3 && zslotmap_free(&m) == free_before - 3);
    assert(*(uint32_t *)zslotmap_get(&m, ha) == 11 && zslotmap_contains(&m, hb));
    assert(*(uint32_t *)zslotmap_get(&m, hb) == 22 && *(uint32_t *)zslotmap_get(&m, hc) == 33);
    audit(&m);
    mix_map(&m);
    assert(zslotmap_erase(&m, hb));
    assert(zslotmap_get(&m, hb) == NULL && !zslotmap_contains(&m, hb));
    assert(!zslotmap_erase(&m, hb)); /* a double erase is a miss */
    assert(zslotmap_count(&m) == 2 && zslotmap_free(&m) == free_before - 2);
    const zslotmap_handle *dense = zslotmap_dense_handles(&m);
    assert(dense[0] == ha && dense[1] == hc); /* the last entry moved into the hole */
    zslotmap_handle hd = zslotmap_insert(&m, &d);
    assert(hd == HANDLE(3, 1) && zslotmap_free(&m) == free_before - 3); /* slot 1, gen 3 */
    assert(zslotmap_get(&m, hb) == NULL); /* same slot, older occupant */
    assert(*(uint32_t *)zslotmap_get(&m, hd) == 44 && *(uint32_t *)zslotmap_get(&m, ha) == 11);
    assert(*(uint32_t *)zslotmap_get(&m, hc) == 33 && dense[2] == hd);
    audit(&m);
    mix_map(&m);
}

static void test_forged_handles(void)
{
    zslotmap m;
    uint32_t value = 7;
    assert(zslotmap_init(&m, store.bytes, 20, sizeof value)); /* one slot */
    zslotmap_handle live = zslotmap_insert(&m, &value);
    assert(live == HANDLE(1, 0));
    const zslotmap_handle forged[] = {
        ZSLOTMAP_HANDLE_NONE, HANDLE(2, 0), /* generation 0; an even generation */
        HANDLE(3, 0), HANDLE(1, 1),         /* a future generation; index out of range */
        UINT64_MAX, HANDLE(UINT32_MAX, 0),  /* both halves maximal; generation maximal */
    };
    for (size_t i = 0; i < sizeof forged / sizeof forged[0]; i++) {
        assert(zslotmap_get(&m, forged[i]) == NULL && !zslotmap_contains(&m, forged[i]));
        assert(!zslotmap_erase(&m, forged[i]));
    }
    assert(zslotmap_count(&m) == 1 && zslotmap_free(&m) == 0);
    assert(*(uint32_t *)zslotmap_get(&m, live) == 7);
    assert(zslotmap_erase(&m, live));
    assert(zslotmap_get(&m, HANDLE(2, 0)) == NULL); /* freed: even generation */
    audit(&m);
    mix_map(&m);
}

static void test_full(void)
{
    zslotmap m;
    uint32_t values[4] = {0, 1, 2, 3};
    assert(zslotmap_init(&m, tiny.bytes, sizeof tiny.bytes, sizeof(uint32_t)));
    assert(zslotmap_capacity(&m) == 3); /* 64 bytes hold three entries */
    zslotmap_handle h0 = zslotmap_insert(&m, &values[0]);
    zslotmap_handle h1 = zslotmap_insert(&m, &values[1]);
    zslotmap_handle h2 = zslotmap_insert(&m, &values[2]);
    assert(h0 != ZSLOTMAP_HANDLE_NONE && h1 != ZSLOTMAP_HANDLE_NONE && h2 != ZSLOTMAP_HANDLE_NONE);
    assert(zslotmap_full(&m) && zslotmap_free(&m) == 0);
    uint64_t before = zslotmap_digest(&m);
    values[0] = 99;
    assert(zslotmap_insert(&m, &values[0]) == ZSLOTMAP_HANDLE_NONE && zslotmap_count(&m) == 3);
    assert(zslotmap_digest(&m) == before); /* a refused insert changes nothing */
    assert(zslotmap_erase(&m, h1) && !zslotmap_full(&m));
    zslotmap_handle h3 = zslotmap_insert(&m, &values[3]);
    assert(h3 == HANDLE(3, 1) && zslotmap_full(&m) && zslotmap_get(&m, h1) == NULL);
    assert(*(uint32_t *)zslotmap_get(&m, h0) == 0 && *(uint32_t *)zslotmap_get(&m, h2) == 2);
    assert(*(uint32_t *)zslotmap_get(&m, h3) == 3);
    audit(&m);
    mix_map(&m);
}

/* The ABA wrap: a slot one life from exhaustion is retired, never reused. */
static void test_generation_exhaustion(void)
{
    zslotmap m;
    uint32_t value = 5, later = 6;
    /* Only an even floor keeps every even generation out of live use. */
    assert(!zslotmap_init_at_generation(&m, tiny.bytes, sizeof tiny.bytes, sizeof value, 1u));
    assert(!zslotmap_init_at_generation(&m, tiny.bytes, sizeof tiny.bytes, sizeof value, UINT32_MAX));
    assert(zslotmap_init_at_generation(&m, tiny.bytes, sizeof tiny.bytes, sizeof value, UINT32_MAX - 1u));
    zslotmap_handle h0 = zslotmap_insert(&m, &value);
    assert(h0 == HANDLE(UINT32_MAX, 0) && zslotmap_erase(&m, h0)); /* index 0, last life */
    assert(zslotmap_get(&m, h0) == NULL); /* over for good */
    assert(zslotmap_retired(&m) == 1 && zslotmap_free(&m) == 2);
    zslotmap_handle h1 = zslotmap_insert(&m, &value);
    zslotmap_handle h2 = zslotmap_insert(&m, &value);
    assert(zslotmap_handle_index(h1) == 1 && zslotmap_handle_index(h2) == 2); /* skipped */
    assert(zslotmap_full(&m)); /* nothing free although one slot is empty */
    assert(zslotmap_insert(&m, &later) == ZSLOTMAP_HANDLE_NONE && zslotmap_erase(&m, h1));
    assert(zslotmap_insert(&m, &later) == ZSLOTMAP_HANDLE_NONE && zslotmap_erase(&m, h2));
    assert(zslotmap_count(&m) == 0 && zslotmap_free(&m) == 0 && zslotmap_retired(&m) == 3);
    assert(zslotmap_full(&m)); /* exhausted: empty, and done */
    assert(zslotmap_insert(&m, &later) == ZSLOTMAP_HANDLE_NONE && zslotmap_digest(&m) == FNV_BASIS);
    audit(&m);
}

/* Handles are a pure function of the floor and the operation sequence. */
static void test_reincarnation(void)
{
    zslotmap m;
    uint32_t value = 1;
    assert(zslotmap_init(&m, store.bytes, sizeof store.bytes, sizeof value));
    zslotmap_handle first = zslotmap_insert(&m, &value);
    assert(zslotmap_init(&m, store.bytes, sizeof store.bytes, sizeof value));
    zslotmap_handle again = zslotmap_insert(&m, &value);
    assert(again == first); /* same floor: the same handle */
    assert(zslotmap_init_at_generation(&m, store.bytes, sizeof store.bytes, sizeof value, 2u));
    zslotmap_handle raised = zslotmap_insert(&m, &value);
    assert(raised == HANDLE(3, 0)); /* index 0, generation 3 */
    assert(zslotmap_get(&m, first) == NULL); /* stale across the rebinding */
    assert(*(uint32_t *)zslotmap_get(&m, raised) == 1);
    audit(&m);
    mix_map(&m);
}

/* Only bytes are compared: a poisoned pointer field is never dereferenced. */
static void assert_poisoned(const zslotmap *m)
{
    const unsigned char *bytes = (const unsigned char *)m;
    for (size_t i = 0; i < sizeof *m; i++)
        assert(bytes[i] == 0xA5);
}

static void test_aliased_buffers(void)
{
    zslotmap m;
    uint32_t value = 7;
    POISON(&m);
    memset(store.bytes, 0x5A, sizeof store.bytes);
    /* The control object inside the storage it would be bound to. */
    assert(!zslotmap_init((zslotmap *)(void *)store.bytes, store.bytes, sizeof store.bytes, sizeof value));
    /* The storage inside the control object. */
    assert(!zslotmap_init(&m, (unsigned char *)&m + sizeof m.storage, 32, sizeof value));
    /* Misaligned storage: the dense handle array holds 64-bit values. */
    assert(!zslotmap_init(&m, store.bytes + 1, sizeof store.bytes, sizeof value));
    assert(!zslotmap_init(&m, store.bytes + 4, sizeof store.bytes - 4, sizeof value));
    assert_poisoned(&m);
    for (size_t i = 0; i < sizeof store.bytes; i++)
        assert(store.bytes[i] == 0x5A); /* a refused binding writes nothing */
    assert(zslotmap_init(&m, store.bytes + 8, 72, sizeof value) && zslotmap_capacity(&m) == 3);
    /* A value that points into the map's storage is refused. */
    assert(zslotmap_init(&m, tiny.bytes, sizeof tiny.bytes, sizeof value));
    zslotmap_handle live = zslotmap_insert(&m, &value);
    assert(live == HANDLE(1, 0) && zslotmap_insert(&m, zslotmap_get(&m, live)) == ZSLOTMAP_HANDLE_NONE);
    assert(zslotmap_insert(&m, tiny.bytes) == ZSLOTMAP_HANDLE_NONE); /* the slot array */
    assert(zslotmap_insert(&m, tiny.bytes + sizeof tiny.bytes - 2) == ZSLOTMAP_HANDLE_NONE); /* end */
    assert(zslotmap_insert(&m, NULL) == ZSLOTMAP_HANDLE_NONE); /* the size is 4 */
    assert(zslotmap_count(&m) == 1); /* every refusal changed nothing */
    assert(zslotmap_insert(&m, store.bytes) != ZSLOTMAP_HANDLE_NONE && zslotmap_free(&m) == 1);
    audit(&m);
    mix_map(&m);
}

static void test_overflow(void)
{
    assert(zslotmap_storage_bytes(0, 4) == 0 && zslotmap_storage_bytes(3, 4) == 75); /* 3 x 20 + slack */
    assert(zslotmap_storage_bytes(1u << 20, 0) == (1u << 20) * 16u + 15u);
    assert(zslotmap_storage_bytes(ZSLOTMAP_MAX_CAPACITY + 1u, 0) == 0);
    assert(zslotmap_storage_bytes(UINT32_MAX, 0) == 0);
    /* A value size beyond 32 bits, or a stride that overflows, is refused. */
    assert(zslotmap_storage_bytes(4, SIZE_MAX) == 0 && zslotmap_storage_bytes(4, SIZE_MAX - 31u) == 0);
    assert(zslotmap_storage_bytes(2, SIZE_MAX - 32u) == 0);
    zslotmap m;
    POISON(&m);
    assert(!zslotmap_init(&m, store.bytes, 19, sizeof(uint32_t)) && !zslotmap_init(&m, store.bytes, 0, sizeof(uint32_t)));
    assert(!zslotmap_init(&m, store.bytes, sizeof store.bytes, SIZE_MAX));
    assert(!zslotmap_init(&m, store.bytes, SIZE_MAX, sizeof(uint32_t))); /* wraps the address space */
    assert(!zslotmap_init(&m, store.bytes, sizeof store.bytes, UINT32_MAX));
    assert_poisoned(&m);
    assert(zslotmap_init(&m, store.bytes, 20, sizeof(uint32_t)) && zslotmap_capacity(&m) == 1); /* one slot */
}

static void test_zero_size(void)
{
    zslotmap m;
    assert(zslotmap_init(&m, store.bytes, sizeof store.bytes, 0));
    assert(zslotmap_capacity(&m) == 512 && zslotmap_value_size(&m) == 0); /* 16 bytes per entry */
    zslotmap_handle a = zslotmap_insert(&m, NULL);
    zslotmap_handle b = zslotmap_insert(&m, NULL);
    assert(a == HANDLE(1, 0) && b == HANDLE(1, 1));
    assert(zslotmap_get(&m, a) != NULL && zslotmap_get(&m, b) == zslotmap_get(&m, a)); /* zero stride */
    assert(zslotmap_contains(&m, b) && zslotmap_erase(&m, a));
    assert(!zslotmap_contains(&m, a) && zslotmap_contains(&m, b) && zslotmap_count(&m) == 1);
    audit(&m);
    mix_map(&m);
}

static zslotmap_handle visited[4];
static uint32_t visited_count;

static void visit_record(zslotmap_handle handle, void *value, void *ctx)
{
    (void)ctx;
    visited[visited_count++] = handle;
    mix_le(*(const uint32_t *)value, 4);
}

/* The shared sequence: insert 1..4, erase 2, insert 5, erase 1, insert 6. */
static void run_sequence(zslotmap *m)
{
    uint32_t v[6] = {1, 2, 3, 4, 5, 6};
    zslotmap_handle h[4];
    for (uint32_t i = 0; i < 4; i++) {
        h[i] = zslotmap_insert(m, &v[i]);
        assert(h[i] != ZSLOTMAP_HANDLE_NONE);
    }
    assert(zslotmap_erase(m, h[1]) && zslotmap_insert(m, &v[4]) != ZSLOTMAP_HANDLE_NONE);
    assert(zslotmap_erase(m, h[0]) && zslotmap_insert(m, &v[5]) != ZSLOTMAP_HANDLE_NONE);
}

static void test_dense_iteration(void)
{
    zslotmap small_map, large_map;
    assert(zslotmap_init(&small_map, quad.bytes, sizeof quad.bytes, sizeof(uint32_t)));
    assert(zslotmap_init(&large_map, store.bytes, sizeof store.bytes, sizeof(uint32_t)));
    assert(zslotmap_capacity(&small_map) == 4 && zslotmap_capacity(&large_map) == 409);
    run_sequence(&small_map);
    run_sequence(&large_map);
    /* [1 2 3 4] -2-> [1 4 3] +5-> [1 4 3 5] -1-> [5 4 3] +6-> [5 4 3 6]
     * Slot 0 and slot 1 are each reused at generation 3. */
    static const uint32_t expected_values[4] = {5, 4, 3, 6};
    static const zslotmap_handle expected_handles[4] = {HANDLE(3, 1), HANDLE(1, 3), HANDLE(1, 2), HANDLE(3, 0)};
    assert(zslotmap_count(&small_map) == 4 && zslotmap_count(&large_map) == 4);
    assert(zslotmap_digest(&small_map) == zslotmap_digest(&large_map));
    const uint32_t *small_values = zslotmap_dense_values(&small_map);
    const uint32_t *large_values = zslotmap_dense_values(&large_map);
    const zslotmap_handle *small_handles = zslotmap_dense_handles(&small_map);
    const zslotmap_handle *large_handles = zslotmap_dense_handles(&large_map);
    for (uint32_t position = 0; position < 4; position++) {
        assert(small_values[position] == expected_values[position] && large_values[position] == expected_values[position]);
        assert(small_handles[position] == expected_handles[position] && large_handles[position] == expected_handles[position]);
        assert(*(const uint32_t *)zslotmap_get(&small_map, small_handles[position]) == expected_values[position]);
    }
    visited_count = 0;
    assert(zslotmap_each(&small_map, visit_record, NULL) == 4 && visited_count == 4);
    for (uint32_t position = 0; position < 4; position++)
        assert(visited[position] == expected_handles[position]);
    audit(&small_map);
    audit(&large_map);
    mix_map(&small_map);
    mix_map(&large_map);
}

int main(void)
{
    test_null_guards();
    test_empty();
    test_insert_get_erase();
    test_forged_handles();
    test_full();
    test_generation_exhaustion();
    test_reincarnation();
    test_aliased_buffers();
    test_overflow();
    test_zero_size();
    test_dense_iteration();
    printf("%016" PRIx64 "\n", witness);
    fflush(stdout);
    assert(witness == WITNESS);
    puts("zslotmap: all tests passed");
    return 0;
}

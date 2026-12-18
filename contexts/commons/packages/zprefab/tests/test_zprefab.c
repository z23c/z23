/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Acceptance tests for zprefab: codec round trips, truncation, strict
 * floats, record integrity, inheritance, cycles, depth, the dependency
 * graph and deterministic digests. Nonzero exit on failure.
 * The suite compiles as one translation unit: this driver holds the
 * shared harness and includes the codec and world case files.
 */
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zprefab/zprefab.h"

static int failures, checks;

#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %d: %s\n", __LINE__, #c); } } while (0)
#define CHECK_EQ(a, b) do { uint64_t x_ = (uint64_t)(a), y_ = (uint64_t)(b); checks++; \
    if (x_ != y_) { failures++; printf("FAIL %d: %s == %s (%llu != %llu)\n", __LINE__, #a, #b, \
        (unsigned long long)x_, (unsigned long long)y_); } } while (0)
#define IS(c, t, s) CHECK((c).type_id == (t) && (c).len == strlen(s) && memcmp((c).data, (s), (c).len) == 0)
#define COMP(t, s) ((zpfb_component){(t), (uint32_t)strlen(s), (const uint8_t *)(s)})

static uint32_t bits32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static uint64_t bits64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

static int add_prefab(zpfb_registry *reg, uint32_t id, int has_parent, uint32_t parent,
                      const zpfb_component *comps, uint32_t n)
{
    uint8_t hash[ZPFB_ASSET_HASH_LEN] = {0};
    hash[0] = (uint8_t)id;
    hash[31] = 0xa5;
    return zpfb_reg_add(reg, id, has_parent ? &parent : NULL, hash, comps, n);
}

/* Serialized record length, or 0 when the writer rejected it. */
static size_t make_record(uint8_t *buf, size_t cap, uint32_t type_id, const void *payload, uint32_t len)
{
    zpfb_writer w;
    if (zpfb_writer_init(&w, buf, cap) != ZPFB_OK) return 0;
    if (zpfb_write_record(&w, type_id, payload, len) != ZPFB_OK) return 0;
    return w.len;
}

#include "zprefab_codec_cases.inc"
#include "zprefab_world_cases.inc"

int main(void)
{
    test_codec_roundtrip();
    test_float_strict();
    test_truncation_and_bounds();
    test_record_roundtrip();
    test_record_integrity();
    test_inheritance();
    test_inheritance_cycle_and_depth();
    test_graph();
    test_digest_determinism();
    printf("zprefab: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}

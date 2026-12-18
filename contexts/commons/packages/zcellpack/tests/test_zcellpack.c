/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include "../src/zcellpack_internal.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int sha3_vectors(void)
{
    static const uint8_t empty[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
        0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    static const uint8_t abc[32] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    zcp_digest digest;
    zcp_sha3_256("", 0, digest);
    CHECK(memcmp(digest, empty, sizeof digest) == 0);
    zcp_sha3 sha;
    zcp_sha3_init(&sha);
    zcp_sha3_update(&sha, "a", 1);
    zcp_sha3_update(&sha, "bc", 2);
    zcp_sha3_final(&sha, digest);
    CHECK(memcmp(digest, abc, sizeof digest) == 0);
    return 0;
}

static int malformed_packages(struct zcp_scenario_storage *s)
{
    zcp_view view;
    CHECK(zcp_validate(NULL, 10, &view) == ZCP_ERR_ARGUMENT);
    CHECK(zcp_validate(s->blobs[0].bytes, s->sizes[0], NULL) == ZCP_ERR_ARGUMENT);
    CHECK(zcp_validate(s->blobs[0].bytes, 0, &view) == ZCP_ERR_BOUNDS);
    CHECK(zcp_validate(s->blobs[0].bytes, s->sizes[0], &view) == ZCP_OK);
    CHECK(view.cell.x == 0 && view.cell.y == 0 && view.cell.z == 0);
    CHECK(view.hlod_size == 24);

    for (size_t size = 0; size < s->sizes[0]; ++size)
        CHECK(zcp_validate(s->blobs[0].bytes, size, &view) != ZCP_OK);
    for (unsigned section = 0; section < ZCP_SECTION_COUNT; ++section) {
        memcpy(s->blobs[2].bytes, s->blobs[0].bytes, s->sizes[0]);
        size_t offset = (size_t)(s->views[0].sections[section].data -
                                 s->blobs[0].bytes);
        s->blobs[2].bytes[offset] ^= 0x80u;
        CHECK(zcp_validate(s->blobs[2].bytes, s->sizes[0], &view) ==
              ZCP_ERR_DIGEST);
    }

    memcpy(s->blobs[2].bytes, s->blobs[0].bytes, s->sizes[0]);
    s->blobs[2].bytes[0] = 0;
    CHECK(zcp_validate(s->blobs[2].bytes, s->sizes[0], &view) == ZCP_ERR_FORMAT);
    memcpy(s->blobs[2].bytes, s->blobs[0].bytes, s->sizes[0]);
    s->blobs[2].bytes[4] ^= 1u;
    CHECK(zcp_validate(s->blobs[2].bytes, s->sizes[0], &view) == ZCP_ERR_VERSION);
    memcpy(s->blobs[2].bytes, s->blobs[0].bytes, s->sizes[0]);
    s->blobs[2].bytes[ZCP_HEADER_BYTES + 8] ^= 1u;
    CHECK(zcp_validate(s->blobs[2].bytes, s->sizes[0], &view) == ZCP_ERR_BOUNDS);

    uint32_t trailing = (uint32_t)s->sizes[0] + 1;
    memcpy(s->blobs[2].bytes, s->blobs[0].bytes, s->sizes[0]);
    for (unsigned i = 0; i < 4; ++i)
        s->blobs[2].bytes[8 + i] = (uint8_t)(trailing >> (8 * i));
    s->blobs[2].bytes[s->sizes[0]] = 0x5a;
    CHECK(zcp_validate(s->blobs[2].bytes, trailing, &view) == ZCP_ERR_BOUNDS);

    memcpy(s->blobs[2].bytes + 1, s->blobs[0].bytes, s->sizes[0]);
    CHECK(zcp_validate(s->blobs[2].bytes + 1, s->sizes[0], &view) ==
          ZCP_ERR_ALIGNMENT);
    uint8_t small[16];
    size_t written = 99;
    CHECK(zcp_unpack(&s->views[0], ZCP_GEOMETRY, small, sizeof small, &written) ==
          ZCP_ERR_CAPACITY);
    CHECK(written == 0);
    zcp_section proxy;
    CHECK(zcp_hlod_at(&s->views[0], &proxy) == ZCP_OK);
    CHECK(proxy.size == 24 && proxy.data == s->views[0].sections[0].data);
    return 0;
}

static int deterministic_package(struct zcp_scenario_storage *s)
{
    static const uint8_t sizes[ZCP_SECTION_COUNT] = {192, 32, 48, 96, 40, 56};
    zcp_section sections[ZCP_SECTION_COUNT];
    for (unsigned i = 0; i < ZCP_SECTION_COUNT; ++i)
        sections[i] = (zcp_section){s->source[0][i], sizes[i]};
    size_t packed;
    CHECK(zcp_packed_size(sections, 24, &packed) == ZCP_OK);
    CHECK(packed == s->sizes[0]);
    zcp_section overflow[ZCP_SECTION_COUNT] = {0};
    overflow[0].size = UINT32_MAX;
    CHECK(zcp_packed_size(overflow, 1, &packed) == ZCP_ERR_OVERFLOW);
    CHECK(packed == 0);
    size_t written;
    CHECK(zcp_pack(s->blobs[2].bytes, sizeof s->blobs[2].bytes,
                   (zcell_coord){0, 0, 0}, sections, 24, &written) == ZCP_OK);
    CHECK(written == s->sizes[0]);
    CHECK(memcmp(s->blobs[2].bytes, s->blobs[0].bytes, written) == 0);
    CHECK(zcp_pack(s->blobs[2].bytes, 16, (zcell_coord){0}, sections, 24,
                   &written) == ZCP_ERR_CAPACITY);
    CHECK(written == 0);
    CHECK(zcp_pack(s->blobs[2].bytes, sizeof s->blobs[2].bytes,
                   (zcell_coord){0}, sections, 0, &written) == ZCP_ERR_ARGUMENT);
    CHECK(zcp_pack(s->blobs[2].bytes + 1, sizeof s->blobs[2].bytes - 1,
                   (zcell_coord){0}, sections, 24, &written) == ZCP_ERR_ALIGNMENT);
    CHECK(zcp_manager_add(&s->manager, s->blobs[0].bytes, s->sizes[0]) ==
          ZCP_ERR_STATE);
    CHECK(zcp_manager_complete(&s->manager, UINT64_MAX, true) == ZCP_ERR_NOT_FOUND);
    CHECK(zcp_manager_cancel(&s->manager, UINT64_MAX) == ZCP_ERR_NOT_FOUND);
    return 0;
}

static int cached_region(struct zcp_scenario_storage *s)
{
    zcell_coord a = {0, 0, 0};
    zcell_coord b = {1, 0, 0};
    const zcp_cell *old = zcp_manager_cell(&s->manager, a);
    const zcp_cell *cell = zcp_manager_cell(&s->manager, b);
    CHECK(old != NULL && cell != NULL);
    CHECK(zcp_manager_state(&s->manager, a) == ZCELL_UNLOADED);
    CHECK(zcp_manager_residency(&s->manager, a) == ZCP_NOT_READY);
    CHECK(zcp_manager_residency(&s->manager, b) ==
          (ZCP_COLLISION_READY | ZCP_HLOD_READY | ZCP_FULL_READY));
    for (unsigned section = 0; section < ZCP_SECTION_COUNT; ++section) {
        const uint8_t *data;
        size_t size;
        CHECK(zcc_get(&s->manager.cache, old->chunk_ids[section], &data, &size) ==
              ZCC_ERR_MISS);
        CHECK(zcc_get(&s->manager.cache, cell->chunk_ids[section], &data, &size) ==
              ZCC_OK);
        CHECK(size == cell->package.sections[section].size);
        CHECK(memcmp(data, cell->package.sections[section].data, size) == 0);
    }
    CHECK(s->manager.request_count == 0);
    CHECK(s->manager.resident_bytes <= s->manager.stream.max_resident_bytes);
    return 0;
}

static int tight_budget_and_readmission(struct zcp_scenario_storage *s)
{
    zcell_coord a = {0, 0, 0};
    zcell_coord b = {1, 0, 0};
    struct zcp_scenario_result result = {.budget_ok = true,
                                         .collision_first = true};
    CHECK(zcp_scenario_pack(s) == ZCP_OK);
    CHECK(zcp_scenario_manager(s) == ZCP_OK);
    s->manager.world.config.max_budget_bytes = s->sizes[0];
    s->manager.stream.max_resident_bytes = s->sizes[0];
    CHECK(zcp_scenario_tick(s, 96.0, 8.0, true, &result) == ZCP_OK);
    CHECK(zcp_manager_state(&s->manager, b) == ZCELL_PREFETCHING);
    CHECK(zcp_manager_residency(&s->manager, b) == ZCP_COLLISION_READY);

    CHECK(zcell_unpin(&s->manager.world, b) == ZCELL_OK);
    s->manager.cells[1].wanted = 0;
    CHECK(zcp_scenario_tick(s, 32.0, 8.0, false, &result) == ZCP_OK);
    CHECK(zcp_manager_state(&s->manager, a) == ZCELL_UNLOADED);
    CHECK(zcp_manager_state(&s->manager, b) == ZCELL_PREFETCHING);
    CHECK(s->manager.admission_skipped == 1);
    CHECK(s->frame.issued_count == 1 && s->issued[0].cell.x == 1 &&
          s->issued[0].kind == ZCP_REQUEST_HLOD);
    uint64_t stale = s->issued[0].operation;

    zcp_cell *cell = s->manager.cells + 1;
    CHECK(zcell_unpin(&s->manager.world, b) == ZCELL_OK);
    CHECK(zcc_pin(&s->manager.cache, cell->chunk_ids[ZCP_PHYSICS_COLLISION],
                  false) == ZCC_OK);
    CHECK(zcc_evict_one(&s->manager.cache) == ZCC_OK);
    CHECK(zcell_transition(&s->manager.world, b, ZCELL_EVICTING) == ZCELL_OK);
    CHECK(s->manager.request_count == 1);
    CHECK(zcp_finish_evictions(&s->manager) == ZCP_OK);
    CHECK(s->manager.request_count == 0 && cell->cached == 0);
    CHECK(zcp_manager_state(&s->manager, b) == ZCELL_UNLOADED);
    CHECK(zcp_manager_complete(&s->manager, stale, true) == ZCP_ERR_NOT_FOUND);

    for (unsigned i = 0;
         i < 32 && !(zcp_manager_residency(&s->manager, b) & ZCP_FULL_READY); ++i)
        CHECK(zcp_scenario_tick(s, 96.0, 8.0, true, &result) == ZCP_OK);
    CHECK(zcp_manager_residency(&s->manager, b) & ZCP_FULL_READY);
    CHECK(result.budget_ok);
    return 0;
}

static int zero_progress_rejected(struct zcp_scenario_storage *s)
{
    zcell_coord a = {0, 0, 0};
    CHECK(zcp_scenario_pack(s) == ZCP_OK);
    CHECK(zcp_scenario_manager(s) == ZCP_OK);
    CHECK(zcell_admit(&s->manager.world, a, s->sizes[0]) == ZCELL_OK);
    CHECK(zcell_pin(&s->manager.world, a) == ZCELL_OK);
    zcp_cell *cell = s->manager.cells;
    cell->wanted = 1;
    for (unsigned section = 0; section < ZCP_SECTION_COUNT; ++section)
        cell->loaded[section] = cell->package.sections[section].size;
    cell->loaded[ZCP_MATERIALS] = 0;
    s->manager.textures.staging_ring_bytes = 0;
    struct path path = {0};
    s->frame = (zcp_frame){.issued = s->issued, .issued_capacity = 8,
                           .cancelled = s->cancelled, .cancelled_capacity = 16};
    CHECK(zcp_schedule(&s->manager, &path, &s->frame) == ZCP_ERR_STATE);
    CHECK(s->frame.issued_count == 0 && s->manager.request_count == 0);
    return 0;
}

int main(void)
{
    static struct zcp_scenario_storage first;
    static struct zcp_scenario_storage second;
    static struct zcp_scenario_storage third;
    static struct zcp_scenario_storage fourth;
    struct zcp_scenario_result a;
    struct zcp_scenario_result b;
    CHECK(sha3_vectors() == 0);
    CHECK(zcp_scenario_run(&first, &a) == ZCP_OK);
    CHECK(a.round_trip);
    CHECK(a.tamper_detected);
    CHECK(a.collision_ready_before_crossing);
    CHECK(a.hlod_before_crossing);
    CHECK(a.full_after_crossing);
    CHECK(a.reverse_cancelled);
    CHECK(a.region_a_active);
    CHECK(a.region_a_evicted);
    CHECK(a.budget_ok);
    CHECK(a.collision_first);
    CHECK(malformed_packages(&first) == 0);
    CHECK(deterministic_package(&first) == 0);
    CHECK(cached_region(&first) == 0);
    CHECK(zcp_scenario_run(&second, &b) == ZCP_OK);
    uint64_t digest = a.digest;
    assert(digest == 0x76c1dcea2895578dULL);
    CHECK(digest == b.digest);
    CHECK(tight_budget_and_readmission(&third) == 0);
    CHECK(zero_progress_rejected(&fourth) == 0);
    printf("digest=%016" PRIx64 "\n", digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcidentity/znpcidentity.h"
#include "zpersistence/zpersistence.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CAP 128u
#define INDEX_CAP 256u
#define IMAGE_CAP 65536u
#define SEED UINT64_C(0x5a17c17e)
#define GOLDEN UINT64_C(0x0522912f976c4a7d)

typedef struct {
    zni_registry registry;
    zni_slot slots[CAP];
    zni_index_entry index[INDEX_CAP];
} fixture;

static uint8_t image[IMAGE_CAP], restored_image[IMAGE_CAP], bad[IMAGE_CAP];

static void init_fixture(fixture *f, uint64_t seed)
{
    memset(f, 0, sizeof *f);
    assert(zni_registry_init(&f->registry, seed, f->slots, CAP,
                             f->index, INDEX_CAP) == ZNI_OK);
}

static int same_fixture(const fixture *a, const fixture *b)
{
    return memcmp(&a->registry, &b->registry, sizeof a->registry) == 0 &&
           memcmp(a->slots, b->slots, sizeof a->slots) == 0 &&
           memcmp(a->index, b->index, sizeof a->index) == 0;
}

static void fill(fixture *f, zcontract_handle handles[CAP])
{
    for (uint64_t id = 0; id < CAP; ++id)
        assert(zni_arrive(&f->registry, id, &handles[id]) == ZNI_OK);
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static unsigned get16(const uint8_t *p)
{
    return (unsigned)p[0] | (unsigned)p[1] << 8;
}

static int matches(const zni_resident *r, zni_filter filter, uint64_t value)
{
    switch (filter) {
    case ZNI_FILTER_HOME: return r->home_building_id == value;
    case ZNI_FILTER_WORKPLACE: return r->workplace_building_id == value;
    case ZNI_FILTER_HOUSEHOLD: return r->household_id == value;
    case ZNI_FILTER_OCCUPATION: return r->occupation == (zni_occupation)value;
    default: return 0;
    }
}

static void check_query(const zni_registry *registry, zni_filter filter, uint64_t value)
{
    zcontract_handle actual[CAP];
    uint64_t expected[CAP];
    size_t expected_count = 0, actual_count = 0;
    for (size_t i = 0; i < CAP; ++i) {
        if (!registry->slots[i].active ||
            !matches(&registry->slots[i].resident, filter, value))
            continue;
        uint64_t id = registry->slots[i].resident.resident_id;
        size_t at = expected_count;
        while (at && expected[at - 1] > id) {
            expected[at] = expected[at - 1];
            --at;
        }
        expected[at] = id;
        ++expected_count;
    }
    assert(zni_query(registry, filter, value, actual, CAP, &actual_count) == ZNI_OK);
    assert(actual_count == expected_count);
    for (size_t i = 0; i < actual_count; ++i) {
        zni_resident resident;
        assert(zni_resolve(registry, actual[i], &resident) == ZNI_OK);
        assert(resident.resident_id == expected[i]);
    }
}

static void neighborhood(void)
{
    fixture f;
    zcontract_handle handles[CAP];
    init_fixture(&f, SEED);
    fill(&f, handles);
    assert(f.registry.count == CAP);
    for (uint64_t id = 0; id < CAP; ++id) {
        zni_resident generated, stored;
        assert(zni_generate(SEED, id, &generated) == ZNI_OK);
        assert(zni_find(&f.registry, id, &stored) == ZNI_OK);
        assert(memcmp(&generated, &stored, sizeof generated) == 0);
        assert(zni_resolve(&f.registry, handles[id], &stored) == ZNI_OK);
        assert(memcmp(&generated, &stored, sizeof generated) == 0);
    }
    for (uint64_t household = 1; household <= ZNI_HOUSEHOLD_COUNT; ++household) {
        check_query(&f.registry, ZNI_FILTER_HOUSEHOLD, household);
        check_query(&f.registry, ZNI_FILTER_HOME, 1000 + household);
    }
    for (uint64_t work = 1; work <= ZNI_WORKPLACE_COUNT; ++work)
        check_query(&f.registry, ZNI_FILTER_WORKPLACE, work);
    for (uint64_t job = 0; job < ZNI_OCCUPATION_COUNT; ++job)
        check_query(&f.registry, ZNI_FILTER_OCCUPATION, job);
    size_t size = 0;
    assert(zni_encode(&f.registry, image, sizeof image, &size) == ZNI_OK);
    assert(size == 30641 && get64(image + 24) == GOLDEN);
}

static void checksum(uint8_t *bytes, size_t size)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i) {
        if (i >= 24 && i < 32)
            continue;
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    }
    for (unsigned i = 0; i < 8; ++i)
        bytes[24 + i] = (uint8_t)(hash >> (8 * i));
}

static void duplicate_second_id(uint8_t *bytes)
{
    size_t first = 32 + CAP * 8;
    size_t second = first + 2 + get16(bytes + first);
    zpers_record a = {0}, b = {0};
    assert(zpers_decode(&a, bytes + first + 2, get16(bytes + first)));
    assert(zpers_decode(&b, bytes + second + 2, get16(bytes + second)));
    b.fields[0].u64 = a.fields[0].u64;
    assert(zpers_encode(&b, bytes + second + 2, IMAGE_CAP - second - 2) ==
           get16(bytes + second));
}

#include "test_edges.h"

static void relocation_and_persistence(void)
{
    fixture f, restored, scratch;
    zcontract_handle handles[CAP];
    init_fixture(&f, SEED);
    fill(&f, handles);
    assert(zni_set_workplace(&f.registry, handles[5], 501) == ZNI_OK);
    assert(zni_relocate(&f.registry, handles[5], 9001, 10001) == ZNI_OK);
    assert(zni_set_workplace(&f.registry, handles[6], 502) == ZNI_OK);
    assert(zni_relocate(&f.registry, handles[6], 9002, 10002) == ZNI_OK);
    assert(zni_set_workplace(&f.registry, handles[17], 503) == ZNI_OK);
    assert(zni_relocate(&f.registry, handles[17], 9003, 10003) == ZNI_OK);
    assert(zni_update_baselines(&f.registry, handles[5], 12345.75, 88.25) == ZNI_OK);
    zcontract_handle stale_a = handles[9], stale_b = handles[70];
    assert(zni_retire(&f.registry, stale_a) == ZNI_OK);
    assert(zni_retire(&f.registry, stale_b) == ZNI_OK);
    zcontract_handle replacement_a, replacement_b;
    assert(zni_arrive(&f.registry, 200, &replacement_a) == ZNI_OK);
    assert(zni_arrive(&f.registry, 201, &replacement_b) == ZNI_OK);
    assert(zcontract_handle_unpack(replacement_a).index ==
           zcontract_handle_unpack(stale_a).index);
    assert(zcontract_handle_unpack(replacement_a).generation ==
           zcontract_handle_unpack(stale_a).generation + 1);
    zni_resident resident;
    assert(zni_resolve(&f.registry, stale_a, &resident) == ZNI_STALE_HANDLE);
    assert(zni_resolve(&f.registry, stale_b, &resident) == ZNI_STALE_HANDLE);
    check_replacement_household(&f, replacement_a);
    size_t size = 0, restored_size = 0;
    assert(zni_encode(&f.registry, image, sizeof image, &size) == ZNI_OK);
    init_fixture(&restored, 1);
    init_fixture(&scratch, 2);
    assert(zni_decode(&restored.registry, image, size, &scratch.registry) == ZNI_OK);
    assert(zni_encode(&restored.registry, restored_image, sizeof restored_image,
                      &restored_size) == ZNI_OK);
    assert(restored_size == size && memcmp(image, restored_image, size) == 0);
    assert(zni_resolve(&restored.registry, stale_a, &resident) == ZNI_STALE_HANDLE);
    assert(zni_resolve(&restored.registry, replacement_b, &resident) == ZNI_OK);
    assert(resident.resident_id == 201);
    for (size_t i = 0; i < CAP; ++i) {
        if (!f.slots[i].active)
            continue;
        zni_resident copy;
        assert(zni_find(&restored.registry, f.slots[i].resident.resident_id,
                        &copy) == ZNI_OK);
        assert(memcmp(&copy, &f.slots[i].resident, sizeof copy) == 0);
    }
    fixture before = restored;
    memcpy(bad, image, size);
    bad[40] ^= 1;
    assert(zni_decode(&restored.registry, bad, size, &scratch.registry) == ZNI_CORRUPT);
    assert(same_fixture(&restored, &before));
    assert(zni_decode(&restored.registry, image, size - 1,
                      &scratch.registry) == ZNI_CORRUPT);
    assert(same_fixture(&restored, &before));
    memcpy(bad, image, size);
    duplicate_second_id(bad);
    checksum(bad, size);
    assert(zni_decode(&restored.registry, bad, size,
                      &scratch.registry) == ZNI_DUPLICATE_ID);
    assert(same_fixture(&restored, &before));
}

static void invalid_profiles(fixture *f, zcontract_handle handle)
{
    zni_resident base, cases[14];
    assert(zni_generate(SEED, 999, &base) == ZNI_OK);
    for (size_t i = 0; i < 14; ++i)
        cases[i] = base;
    cases[0].traits.openness = NAN;
    cases[1].traits.caution = INFINITY;
    cases[2].traits.extraversion = -0.01;
    cases[3].traits.agreeableness = 1.01;
    cases[4].wealth = NAN;
    cases[5].wealth = INFINITY;
    cases[6].reputation = NAN;
    cases[7].reputation = -INFINITY;
    cases[8].age = 17;
    cases[9].age = 86;
    cases[10].occupation = (zni_occupation)-1;
    cases[11].occupation = ZNI_OCCUPATION_COUNT;
    cases[12].given_name_index = ZNI_GIVEN_NAME_COUNT;
    cases[13].display_name[0] = '!';
    for (size_t i = 0; i < 14; ++i) {
        fixture before = *f;
        assert(zni_add(&f->registry, &cases[i], &handle) == ZNI_INVALID_ARG);
        assert(same_fixture(f, &before));
    }
}

static void validation(void)
{
    fixture f;
    zcontract_handle handles[CAP];
    init_fixture(&f, SEED);
    fill(&f, handles);
    invalid_profiles(&f, handles[0]);
    fixture before = f;
    zni_resident output;
    assert(zni_add(&f.registry, NULL, &handles[0]) == ZNI_INVALID_ARG);
    assert(zni_generate(SEED, 1, NULL) == ZNI_INVALID_ARG);
    assert(zni_find(&f.registry, 1, NULL) == ZNI_INVALID_ARG);
    assert(zni_update_baselines(&f.registry, handles[0], NAN, 1) == ZNI_INVALID_ARG);
    assert(zni_update_baselines(&f.registry, handles[0], 1, INFINITY) == ZNI_INVALID_ARG);
    assert(zni_relocate(&f.registry, handles[1], 9999, 1) == ZNI_CONFLICT);
    assert(zni_retire(&f.registry, 0) == ZNI_STALE_HANDLE);
    size_t count = 77, size = 0;
    zcontract_handle query[CAP] = {0};
    assert(zni_query(&f.registry, ZNI_FILTER_HOUSEHOLD, 1, query, 0,
                     &count) == ZNI_CAPACITY);
    assert(count == 77 && !query[0]);
    assert(zni_query(&f.registry, ZNI_FILTER_OCCUPATION, 99, query, CAP,
                     &count) == ZNI_INVALID_ARG);
    assert(zni_encode(&f.registry, image, 10, &size) == ZNI_CAPACITY);
    assert(same_fixture(&f, &before));
    assert(zni_relocate_household(&f.registry, 1, 5000) == ZNI_OK);
    for (size_t i = 0; i < CAP; ++i)
        if (f.slots[i].active && f.slots[i].resident.household_id == 1)
            assert(f.slots[i].resident.home_building_id == 5000);

    fixture small;
    memset(&small, 0, sizeof small);
    assert(zni_registry_init(&small.registry, SEED, small.slots, 2,
                             small.index, 4) == ZNI_OK);
    zcontract_handle a, b, extra;
    assert(zni_arrive(&small.registry, 0, &a) == ZNI_OK);
    assert(zni_arrive(&small.registry, 1, &b) == ZNI_OK);
    (void)b;
    fixture small_before = small;
    assert(zni_arrive(&small.registry, 1, &extra) == ZNI_DUPLICATE_ID);
    assert(zni_arrive(&small.registry, 2, &extra) == ZNI_CAPACITY);
    assert(same_fixture(&small, &small_before));
    assert(zni_retire(&small.registry, a) == ZNI_OK);
    small_before = small;
    output = small.slots[0].resident;
    assert(zni_set_workplace(&small.registry, a, 9) == ZNI_STALE_HANDLE);
    assert(zni_resolve(&small.registry, a, &output) == ZNI_STALE_HANDLE);
    assert(same_fixture(&small, &small_before));
}

int main(void)
{
    neighborhood();
    relocation_and_persistence();
    validation();
    structural_corruption();
    aliased_decode();
    empty_slot_restart();
    retire_index_reuse();
    printf("PASS residents=128 households=32 fnv=%016" PRIx64 "\n", GOLDEN);
    return 0;
}

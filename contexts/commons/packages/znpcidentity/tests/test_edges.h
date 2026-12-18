/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNI_TEST_EDGES_H
#define ZNI_TEST_EDGES_H

static size_t encode_pair(void)
{
    fixture source;
    zcontract_handle handle;
    size_t size = 0;
    init_fixture(&source, SEED);
    assert(zni_arrive(&source.registry, 0, &handle) == ZNI_OK);
    assert(zni_arrive(&source.registry, 1, &handle) == ZNI_OK);
    assert(zni_encode(&source.registry, image, sizeof image, &size) == ZNI_OK);
    return size;
}

static void expect_corrupt(fixture *target, fixture *scratch, size_t size,
                           zni_err expected)
{
    fixture before;
    memcpy(&before, target, sizeof before);
    checksum(bad, size);
    assert(zni_decode(&target->registry, bad, size, &scratch->registry) == expected);
    assert(same_fixture(target, &before));
}

static void corrupt_records(fixture *target, fixture *scratch, size_t size)
{
    enum { HOME_FIELD = 10, HOUSEHOLD_FIELD = 12, HANDLE_FIELD = 15 };
    size_t first = 32 + CAP * 8;
    size_t second = first + 2 + get16(image + first);
    size_t width = get16(image + second);
    zpers_record a = {0}, b = {0};
    assert(zpers_decode(&a, image + first + 2, get16(image + first)));
    assert(zpers_decode(&b, image + second + 2, width));

    memcpy(bad, image, size);
    zpers_record changed = b;
    zcontract_handle handle = changed.fields[HANDLE_FIELD].u64;
    assert(zcontract_handle_advance(&handle) == ZCONTRACT_OK);
    changed.fields[HANDLE_FIELD].u64 = handle;
    assert(zpers_encode(&changed, bad + second + 2, width) == width);
    expect_corrupt(target, scratch, size, ZNI_CORRUPT);

    memcpy(bad, image, size);
    changed = b;
    assert(a.fields[HOUSEHOLD_FIELD].u64 == b.fields[HOUSEHOLD_FIELD].u64);
    assert(a.fields[HOME_FIELD].u64 == b.fields[HOME_FIELD].u64);
    ++changed.fields[HOME_FIELD].u64;
    assert(zpers_encode(&changed, bad + second + 2, width) == width);
    expect_corrupt(target, scratch, size, ZNI_CORRUPT);

    memcpy(bad, image, size);
    changed = b;
    ++changed.fields[HANDLE_FIELD].key;
    assert(zpers_encode(&changed, bad + second + 2, width) == width);
    expect_corrupt(target, scratch, size, ZNI_CORRUPT);
}

static void structural_corruption(void)
{
    fixture target, scratch;
    zcontract_handle handle;
    size_t size = encode_pair();
    init_fixture(&target, 1);
    init_fixture(&scratch, 2);
    assert(zni_arrive(&target.registry, 99, &handle) == ZNI_OK);

    memcpy(bad, image, size);
    bad[size] = 0;
    expect_corrupt(&target, &scratch, size + 1, ZNI_CORRUPT);

    memcpy(bad, image, size);
    bad[4] ^= 1;
    expect_corrupt(&target, &scratch, size, ZNI_VERSION);

    memcpy(bad, image, size);
    bad[12] ^= 1;
    expect_corrupt(&target, &scratch, size, ZNI_CAPACITY);

    corrupt_records(&target, &scratch, size);
}

static void expect_alias(fixture *target, fixture *scratch,
                         const uint8_t *bytes, size_t size)
{
    fixture target_before, scratch_before;
    memcpy(&target_before, target, sizeof target_before);
    memcpy(&scratch_before, scratch, sizeof scratch_before);
    assert(zni_decode(&target->registry, bytes, size, &scratch->registry) ==
           ZNI_INVALID_ARG);
    assert(same_fixture(target, &target_before));
    assert(same_fixture(scratch, &scratch_before));
    assert(memcmp(bytes, image, size) == 0);
}

static void aliased_decode(void)
{
    fixture target, scratch;
    zcontract_handle handle;
    size_t size = encode_pair();
    init_fixture(&target, 1);
    init_fixture(&scratch, 2);
    assert(zni_arrive(&target.registry, 99, &handle) == ZNI_OK);

    scratch.registry.slots = target.slots;
    expect_alias(&target, &scratch, image, size);
    scratch.registry.slots = scratch.slots;

    scratch.registry.index = target.index;
    expect_alias(&target, &scratch, image, size);
    scratch.registry.index = (zni_index_entry *)(void *)&target.slots[1];
    expect_alias(&target, &scratch, image, size);
    scratch.registry.index = scratch.index;

    target.registry.index = (zni_index_entry *)(void *)&scratch.slots[1];
    expect_alias(&target, &scratch, image, size);
    target.registry.index = target.index;

    uint8_t *slot_bytes = (uint8_t *)&scratch.slots + 1;
    assert(size < sizeof scratch.slots);
    memcpy(slot_bytes, image, size);
    expect_alias(&target, &scratch, slot_bytes, size);

    uint8_t *index_bytes = (uint8_t *)&scratch.index + 1;
    assert(size < sizeof scratch.index);
    memcpy(index_bytes, image, size);
    expect_alias(&target, &scratch, index_bytes, size);
}

static void empty_slot_restart(void)
{
    fixture source, restored, scratch;
    zcontract_handle handles[CAP], replacement;
    zni_resident resident;
    size_t size = 0;
    init_fixture(&source, SEED);
    fill(&source, handles);
    zcontract_handle retired = handles[9];
    struct zcontract_parts old = zcontract_handle_unpack(retired);
    assert(zni_retire(&source.registry, retired) == ZNI_OK);
    assert(!source.slots[old.index].active);
    assert(zni_encode(&source.registry, image, sizeof image, &size) == ZNI_OK);

    init_fixture(&restored, 1);
    init_fixture(&scratch, 2);
    assert(zni_decode(&restored.registry, image, size, &scratch.registry) == ZNI_OK);
    assert(restored.registry.count == CAP - 1);
    assert(!restored.slots[old.index].active);
    assert(zni_arrive(&restored.registry, 200, &replacement) == ZNI_OK);
    struct zcontract_parts next = zcontract_handle_unpack(replacement);
    assert(next.index == old.index);
    assert(next.generation > old.generation);
    assert(zni_resolve(&restored.registry, retired, &resident) == ZNI_STALE_HANDLE);
}

static void check_replacement_household(const fixture *f, zcontract_handle replacement)
{
    zni_resident resident;
    assert(zni_resolve(&f->registry, replacement, &resident) == ZNI_OK);
    assert(f->slots[72].resident.household_id == resident.household_id);
    assert(f->slots[72].resident.resident_id < resident.resident_id);
    check_query(&f->registry, ZNI_FILTER_HOUSEHOLD, resident.household_id);
}

static void retire_index_reuse(void)
{
    fixture f;
    zcontract_handle original, replacement;
    zni_resident resident;
    zni_index_entry original_index[INDEX_CAP];
    init_fixture(&f, SEED);
    assert(zni_arrive(&f.registry, 99, &original) == ZNI_OK);
    memcpy(original_index, f.index, sizeof original_index);
    assert(zni_retire(&f.registry, original) == ZNI_OK);
    assert(zni_find(&f.registry, 99, &resident) == ZNI_NOT_FOUND);
    assert(zni_arrive(&f.registry, 99, &replacement) == ZNI_OK);
    assert(zni_find(&f.registry, 99, &resident) == ZNI_OK);
    assert(resident.resident_id == 99);
    for (size_t i = 0; i < INDEX_CAP; ++i) {
        assert(f.index[i].resident_id == original_index[i].resident_id);
        assert(f.index[i].slot == original_index[i].slot);
        assert(f.index[i].state == original_index[i].state);
    }
}

#endif

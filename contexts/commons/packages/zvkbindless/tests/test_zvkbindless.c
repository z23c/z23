/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkbindless/zvkbindless.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) check((expr), #expr, __LINE__)

static void check(bool condition, const char *expression, int line)
{
    if (!condition) {
        fprintf(stderr, "test_zvkbindless.c:%d: %s\n", line, expression);
        exit(EXIT_FAILURE);
    }
}

enum { IMAGE_SLOTS = 66, SAMPLER_SLOTS = 2 };
static const zvb_descriptor original = {UINT64_MAX, 0};

typedef struct {
    zvb_table table;
    zvb_slot images[IMAGE_SLOTS];
    zvb_descriptor image_descriptors[IMAGE_SLOTS];
    uint64_t image_dirty[(IMAGE_SLOTS + ZVB_DIRTY_WORD_BITS - 1u) / ZVB_DIRTY_WORD_BITS];
    zvb_slot samplers[SAMPLER_SLOTS];
    zvb_descriptor sampler_descriptors[SAMPLER_SLOTS];
    uint64_t sampler_dirty[(SAMPLER_SLOTS + ZVB_DIRTY_WORD_BITS - 1u) / ZVB_DIRTY_WORD_BITS];
    zvb_retirement retirements[2];
} fixture;

static void init(fixture *f, uint32_t image_count, size_t ring_capacity, uint64_t frames)
{
    const zvb_pool_config pools[ZVB_KIND_COUNT] = {
        [ZVB_SAMPLED_IMAGE] = {100, image_count, f->images,
                               f->image_descriptors, f->image_dirty},
        [ZVB_SAMPLER] = {ZVB_INDEX_MASK - 1u, SAMPLER_SLOTS, f->samplers,
                         f->sampler_descriptors, f->sampler_dirty}
    };
    CHECK(zvb_init(&f->table, pools, f->retirements, ring_capacity, frames) == ZVB_OK);
}

static zvb_handle acquire(fixture *f, zvb_kind kind)
{
    zvb_handle handle = ZVB_INVALID_HANDLE;
    CHECK(zvb_acquire(&f->table, kind, original, &handle) == ZVB_OK);
    CHECK(zvb_handle_kind(handle) == kind);
    return handle;
}

static void check_descriptor(zvb_descriptor actual, zvb_descriptor expected)
{
    CHECK(actual.resource == expected.resource);
    CHECK(actual.auxiliary == expected.auxiliary);
}

static void test_handle_layout(void)
{
    const zvb_handle low = zvb_handle_pack(ZVB_SAMPLED_IMAGE, 0, 1);
    const zvb_handle high = zvb_handle_pack(ZVB_ACCELERATION_STRUCTURE,
                                           ZVB_INDEX_MASK, ZVB_GENERATION_MASK);
    CHECK(low == UINT32_C(0x20100000));
    CHECK(high == UINT32_C(0xbfffffff));
    CHECK(zvb_handle_kind(high) == ZVB_ACCELERATION_STRUCTURE);
    CHECK(zvb_handle_index(high) == ZVB_INDEX_MASK);
    CHECK(zvb_handle_generation(high) == ZVB_GENERATION_MASK);
    CHECK(zvb_handle_pack(ZVB_SAMPLED_IMAGE, 0, 0) == ZVB_INVALID_HANDLE);
    CHECK(zvb_handle_pack(ZVB_SAMPLED_IMAGE, ZVB_MAX_SLOTS, 1) == ZVB_INVALID_HANDLE);
    CHECK(zvb_handle_pack(ZVB_SAMPLED_IMAGE, 0, ZVB_GENERATION_MASK + 1u)
          == ZVB_INVALID_HANDLE);
    CHECK(zvb_handle_pack(0, 0, 1) == ZVB_INVALID_HANDLE);
    CHECK(zvb_handle_pack(ZVB_KIND_COUNT, 0, 1) == ZVB_INVALID_HANDLE);
}

static void test_retirement(void)
{
    fixture f;
    init(&f, 2, 1, 3);
    CHECK(zvb_begin_frame(&f.table, 7) == ZVB_OK);
    const zvb_handle a = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle b = acquire(&f, ZVB_SAMPLED_IMAGE);
    zvb_handle again;
    zvb_descriptor readback;

    CHECK(zvb_release(&f.table, a) == ZVB_OK);
    CHECK(zvb_lookup(&f.table, a, &readback) == ZVB_STALE_HANDLE);
    CHECK(zvb_retire(&f.table, b) == ZVB_RETIRE_FULL);
    CHECK(zvb_lookup(&f.table, b, &readback) == ZVB_OK);
    check_descriptor(readback, original);
    CHECK(zvb_advance_frame(&f.table, 9) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 9) == ZVB_FRAME_ORDER);
    CHECK(zvb_begin_frame(&f.table, 10) == ZVB_OK);
    CHECK(zvb_acquire(&f.table, ZVB_SAMPLED_IMAGE, original, &again) == ZVB_EXHAUSTED);
    CHECK(zvb_advance_frame(&f.table, 10) == ZVB_OK);
    CHECK(zvb_advance_frame(&f.table, 10) == ZVB_OK);
    CHECK(zvb_advance_frame(&f.table, 9) == ZVB_FRAME_ORDER);
    CHECK(zvb_begin_frame(&f.table, 11) == ZVB_OK);
    again = acquire(&f, ZVB_SAMPLED_IMAGE);
    CHECK(zvb_handle_index(a) == zvb_handle_index(again));
    CHECK(zvb_handle_generation(again) == zvb_handle_generation(a) + 1u);
    CHECK(zvb_lookup(&f.table, a, &readback) == ZVB_STALE_HANDLE);

    CHECK(zvb_retire(&f.table, b) == ZVB_OK);
    CHECK(zvb_advance_frame(&f.table, 14) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 15) == ZVB_OK);
    CHECK(zvb_handle_index(acquire(&f, ZVB_SAMPLED_IMAGE)) == zvb_handle_index(b));
}

static void test_generation_burn(void)
{
    fixture f;
    init(&f, 1, 1, 1);
    const zvb_handle first = acquire(&f, ZVB_SAMPLED_IMAGE);
    zvb_handle handle = first;
    for (uint32_t generation = 1; generation <= ZVB_GENERATION_MASK; ++generation) {
        const uint64_t frame = 2u * (generation - 1u);
        CHECK(zvb_handle_generation(handle) == generation);
        CHECK(zvb_handle_index(handle) == zvb_handle_index(first));
        CHECK(zvb_release(&f.table, handle) == ZVB_OK);
        CHECK(zvb_advance_frame(&f.table, frame + 1u) == ZVB_OK);
        CHECK(zvb_begin_frame(&f.table, frame + 2u) == ZVB_OK);
        if (generation < ZVB_GENERATION_MASK)
            handle = acquire(&f, ZVB_SAMPLED_IMAGE);
    }
    zvb_descriptor readback;
    CHECK(zvb_lookup(&f.table, first, &readback) == ZVB_STALE_HANDLE);
    CHECK(zvb_lookup(&f.table, handle, &readback) == ZVB_STALE_HANDLE);
    CHECK(zvb_acquire(&f.table, ZVB_SAMPLED_IMAGE, original, &handle) == ZVB_EXHAUSTED);
}

static void test_retirement_ring_wrap(void)
{
    fixture f;
    init(&f, 3, 2, 3);
    const zvb_handle a = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle b = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle c = acquire(&f, ZVB_SAMPLED_IMAGE);
    CHECK(zvb_retire(&f.table, a) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 1) == ZVB_OK);
    CHECK(zvb_retire(&f.table, b) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 2) == ZVB_OK);
    CHECK(zvb_retire(&f.table, c) == ZVB_RETIRE_FULL);
    CHECK(zvb_advance_frame(&f.table, 3) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 4) == ZVB_OK);
    CHECK(zvb_retire(&f.table, c) == ZVB_OK);
    CHECK(zvb_handle_index(acquire(&f, ZVB_SAMPLED_IMAGE)) == zvb_handle_index(a));
    CHECK(zvb_advance_frame(&f.table, 4) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 5) == ZVB_OK);
    CHECK(zvb_handle_index(acquire(&f, ZVB_SAMPLED_IMAGE)) == zvb_handle_index(b));
    CHECK(zvb_advance_frame(&f.table, 6) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 7) == ZVB_OK);
    zvb_handle handle = c;
    CHECK(zvb_acquire(&f.table, ZVB_SAMPLED_IMAGE, original, &handle) == ZVB_EXHAUSTED);
    CHECK(handle == ZVB_INVALID_HANDLE);
    CHECK(zvb_advance_frame(&f.table, 7) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 8) == ZVB_OK);
    CHECK(zvb_handle_index(acquire(&f, ZVB_SAMPLED_IMAGE)) == zvb_handle_index(c));
}

typedef struct {
    size_t calls;
    size_t reject_call;
    zvb_kind kinds[4];
    uint32_t starts[4];
    uint32_t counts[4];
    zvb_descriptor descriptors[4][IMAGE_SLOTS];
} writes;

static bool record_write(void *context, const zvb_descriptor_write *write)
{
    writes *record = context;
    const size_t index = record->calls++;
    CHECK(index < 4u);
    CHECK(write->count > 0);
    CHECK(write->count <= IMAGE_SLOTS);
    record->kinds[index] = write->kind;
    record->starts[index] = write->first_index;
    record->counts[index] = write->count;
    for (uint32_t i = 0; i < write->count; ++i)
        record->descriptors[index][i] = write->descriptors[i];
    return record->calls != record->reject_call;
}

static void check_range(const writes *record, size_t batch, zvb_kind kind,
                        uint32_t start, uint32_t count)
{
    CHECK(record->kinds[batch] == kind);
    CHECK(record->starts[batch] == start);
    CHECK(record->counts[batch] == count);
}

static void test_update_batches(void)
{
    fixture f;
    init(&f, IMAGE_SLOTS, 1, 1);
    zvb_handle by_offset[IMAGE_SLOTS] = {0};
    for (uint32_t i = 0; i < IMAGE_SLOTS; ++i) {
        const zvb_handle handle = acquire(&f, ZVB_SAMPLED_IMAGE);
        const uint32_t offset = zvb_handle_index(handle) - 100u;
        CHECK(offset < IMAGE_SLOTS);
        CHECK(by_offset[offset] == ZVB_INVALID_HANDLE);
        by_offset[offset] = handle;
    }
    const zvb_handle sampler = acquire(&f, ZVB_SAMPLER);
    writes record = {0};
    CHECK(zvb_flush_updates(&f.table, record_write, &record, NULL) == ZVB_OK);
    CHECK(record.calls == 2u);

    const zvb_descriptor replacement = {0, UINT64_MAX};
    CHECK(zvb_update(&f.table, sampler, replacement) == ZVB_OK);
    CHECK(zvb_update(&f.table, by_offset[64], replacement) == ZVB_OK);
    CHECK(zvb_update(&f.table, by_offset[63], original) == ZVB_OK);
    CHECK(zvb_update(&f.table, by_offset[2], replacement) == ZVB_OK);
    CHECK(zvb_update(&f.table, by_offset[63], replacement) == ZVB_OK);

    record = (writes){.reject_call = 2};
    size_t batches = 99;
    CHECK(zvb_flush_updates(&f.table, record_write, &record, &batches) == ZVB_WRITE_FAILED);
    CHECK(batches == 1u);
    CHECK(record.calls == 2u);
    check_range(&record, 0, ZVB_SAMPLED_IMAGE, 102, 1);
    check_descriptor(record.descriptors[0][0], replacement);
    check_range(&record, 1, ZVB_SAMPLED_IMAGE, 163, 2);

    record = (writes){0};
    CHECK(zvb_flush_updates(&f.table, record_write, &record, &batches) == ZVB_OK);
    CHECK(batches == 2u);
    CHECK(record.calls == 2u);
    check_range(&record, 0, ZVB_SAMPLED_IMAGE, 163, 2);
    check_descriptor(record.descriptors[0][0], replacement);
    check_descriptor(record.descriptors[0][1], replacement);
    check_range(&record, 1, ZVB_SAMPLER, zvb_handle_index(sampler), 1);
    check_descriptor(record.descriptors[1][0], replacement);
    record = (writes){0};
    CHECK(zvb_flush_updates(&f.table, record_write, &record, &batches) == ZVB_OK);
    CHECK(batches == 0);
    CHECK(record.calls == 0);
}

static void test_marked_use(void)
{
    fixture f;
    init(&f, 1, 1, 2);
    const zvb_handle image = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_descriptor replacement = {0, 42};
    writes record = {0};
    zvb_descriptor readback;

    CHECK(zvb_mark_used(&f.table, image) == ZVB_UNPUBLISHED);
    CHECK(zvb_flush_updates(&f.table, record_write, &record, NULL) == ZVB_OK);
    CHECK(zvb_mark_used(&f.table, image) == ZVB_OK);
    CHECK(zvb_update(&f.table, image, replacement) == ZVB_BUSY);
    CHECK(zvb_begin_frame(&f.table, 1) == ZVB_OK);
    CHECK(zvb_mark_used(&f.table, image) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, 2) == ZVB_OK);
    CHECK(zvb_advance_frame(&f.table, 0) == ZVB_OK);
    CHECK(zvb_update(&f.table, image, replacement) == ZVB_BUSY);
    CHECK(zvb_lookup(&f.table, image, &readback) == ZVB_OK);
    check_descriptor(readback, original);
    CHECK(zvb_advance_frame(&f.table, 1) == ZVB_OK);
    CHECK(zvb_update(&f.table, image, replacement) == ZVB_OK);
    CHECK(zvb_lookup(&f.table, image, &readback) == ZVB_OK);
    check_descriptor(readback, replacement);
    CHECK(zvb_mark_used(&f.table, image) == ZVB_UNPUBLISHED);
    CHECK(zvb_advance_frame(&f.table, 2) == ZVB_OK);
    CHECK(zvb_update(&f.table, image, original) == ZVB_FRAME_ORDER);
    CHECK(zvb_release(&f.table, image) == ZVB_FRAME_ORDER);
    CHECK(zvb_flush_updates(&f.table, record_write, &record, NULL) == ZVB_FRAME_ORDER);
    CHECK(zvb_begin_frame(&f.table, 3) == ZVB_OK);
    CHECK(zvb_flush_updates(&f.table, record_write, &record, NULL) == ZVB_OK);
    CHECK(zvb_mark_used(&f.table, image) == ZVB_OK);
}

static void test_material(void)
{
    fixture f;
    init(&f, 4, 1, 2);
    const zvb_handle albedo = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle normal = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle orm = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle emissive = acquire(&f, ZVB_SAMPLED_IMAGE);
    const zvb_handle sampler = acquire(&f, ZVB_SAMPLER);
    zvb_gpu_material_ref material;
    writes record = {.reject_call = 2};

    CHECK(zvb_pack_material_ref(&f.table, albedo, 0, 0, 0, 0, &material) == ZVB_UNPUBLISHED);
    CHECK(zvb_flush_updates(&f.table, record_write, &record, NULL) == ZVB_WRITE_FAILED);
    CHECK(zvb_pack_material_ref(&f.table, albedo, 0, 0, 0, sampler, &material)
          == ZVB_UNPUBLISHED);
    record = (writes){0};
    CHECK(zvb_flush_updates(&f.table, record_write, &record, NULL) == ZVB_OK);
    CHECK(zvb_pack_material_ref(&f.table, albedo, normal, orm, emissive, sampler, &material)
          == ZVB_OK);
    CHECK(material.albedo == zvb_handle_index(albedo));
    CHECK(material.normal == zvb_handle_index(normal));
    CHECK(material.orm == zvb_handle_index(orm));
    CHECK(material.emissive == zvb_handle_index(emissive));
    CHECK(material.sampler == zvb_handle_index(sampler));
    CHECK(zvb_pack_material_ref(&f.table, 0, 0, 0, 0, 0, &material) == ZVB_OK);
    CHECK(material.albedo == ZVB_GPU_INVALID_INDEX);
    CHECK(material.normal == ZVB_GPU_INVALID_INDEX);
    CHECK(material.orm == ZVB_GPU_INVALID_INDEX);
    CHECK(material.emissive == ZVB_GPU_INVALID_INDEX);
    CHECK(material.sampler == ZVB_GPU_INVALID_INDEX);
    CHECK(zvb_pack_material_ref(&f.table, sampler, 0, 0, 0, 0, &material)
          == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_retire(&f.table, albedo) == ZVB_OK);
    CHECK(zvb_pack_material_ref(&f.table, albedo, 0, 0, 0, 0, &material) == ZVB_STALE_HANDLE);
}

static void test_lookup_boundaries(void)
{
    fixture f;
    init(&f, 1, 1, 1);
    const zvb_handle image = acquire(&f, ZVB_SAMPLED_IMAGE);
    zvb_descriptor descriptor = original;
    zvb_handle spare = image;

    CHECK(zvb_lookup(&f.table, 0, &descriptor) == ZVB_STALE_HANDLE);
    CHECK(zvb_lookup(&f.table, zvb_handle_pack(ZVB_SAMPLED_IMAGE, 99, 1), &descriptor)
          == ZVB_STALE_HANDLE);
    CHECK(zvb_lookup(&f.table, zvb_handle_pack(ZVB_SAMPLED_IMAGE, 101, 1), &descriptor)
          == ZVB_STALE_HANDLE);
    check_descriptor(descriptor, original);
    CHECK(zvb_acquire(&f.table, ZVB_STORAGE_IMAGE, original, &spare) == ZVB_EXHAUSTED);
    CHECK(spare == ZVB_INVALID_HANDLE);
    CHECK(zvb_lookup(NULL, image, &descriptor) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_lookup(&f.table, image, NULL) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_acquire(&f.table, ZVB_SAMPLED_IMAGE, original, NULL) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_flush_updates(&f.table, NULL, NULL, NULL) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_pack_material_ref(&f.table, 0, 0, 0, 0, 0, NULL) == ZVB_INVALID_ARGUMENT);
}

static void test_init_and_overflow(void)
{
    fixture f;
    zvb_pool_config pools[ZVB_KIND_COUNT] = {
        [ZVB_SAMPLED_IMAGE] = {ZVB_INDEX_MASK, 2, f.images,
                               f.image_descriptors, f.image_dirty}
    };

    CHECK(zvb_init(NULL, pools, f.retirements, 1, 1) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_init(&f.table, NULL, f.retirements, 1, 1) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_init(&f.table, pools, f.retirements, 1, 1) == ZVB_INVALID_ARGUMENT);
    pools[ZVB_SAMPLED_IMAGE].count = 1;
    CHECK(zvb_init(&f.table, pools, NULL, 1, 1) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_init(&f.table, pools, f.retirements, 0, 1) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_init(&f.table, pools, f.retirements, 1, 0) == ZVB_INVALID_ARGUMENT);
    CHECK(zvb_init(&f.table, pools, f.retirements, 1, 1) == ZVB_OK);

    CHECK(zvb_begin_frame(&f.table, UINT64_MAX) == ZVB_OK);
    const zvb_handle image = acquire(&f, ZVB_SAMPLED_IMAGE);
    zvb_descriptor readback;
    CHECK(zvb_handle_index(image) == ZVB_INDEX_MASK);
    CHECK(zvb_retire(&f.table, image) == ZVB_FRAME_OVERFLOW);
    CHECK(zvb_lookup(&f.table, image, &readback) == ZVB_OK);
    check_descriptor(readback, original);
    CHECK(zvb_advance_frame(&f.table, UINT64_MAX) == ZVB_OK);
    CHECK(zvb_begin_frame(&f.table, UINT64_MAX) == ZVB_FRAME_ORDER);
}

int main(void)
{
    test_handle_layout();
    test_retirement();
    test_generation_burn();
    test_retirement_ring_wrap();
    test_update_batches();
    test_marked_use();
    test_material();
    test_lookup_boundaries();
    test_init_and_overflow();
    puts("zvkbindless tests passed");
    return EXIT_SUCCESS;
}

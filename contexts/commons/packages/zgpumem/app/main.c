/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgpumem/zgpumem.h"

#include <inttypes.h>
#include <stdio.h>

enum {
    KIB = 1024, MIB = 1024 * KIB,
    CHURN_OPS = 10000, DEVICE_SLOTS = 96, SLOTS = 128, NODES = 512,
    DEVICE_BYTES = 256 * MIB, UPLOAD_BYTES = 64 * MIB,
    TILE_BYTES = 16 * MIB, TILE_COUNT = DEVICE_BYTES / TILE_BYTES,
    FRAME_BYTES = 16 * MIB
};

typedef struct {
    zgm_pool pool;
    uint64_t digest;
    uint32_t device, upload;
} benchmark;

static void hash_word(benchmark *bench, uint64_t value)
{
    /* Serialize every integer as eight little-endian bytes. */
    for (unsigned byte = 0; byte < 8; ++byte) {
        bench->digest ^= value & UINT64_C(255);
        bench->digest *= UINT64_C(1099511628211);
        value >>= 8;
    }
}

static uint32_t next_random(uint32_t *state)
{
    uint32_t value = *state;
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    return *state = value;
}

static bool get_location(const benchmark *bench, zgm_handle handle,
                         uint32_t block, uint64_t offset, uint64_t size)
{
    zgm_location location;
    return zgm_locate(&bench->pool, handle, &location) &&
           location.block == block && location.offset == offset && location.size == size;
}

static bool allocate(benchmark *bench, const zgm_request *request,
                     uint32_t block, zgm_handle *handle)
{
    zgm_location location;
    if (!zgm_allocate(&bench->pool, request, handle) ||
        !zgm_locate(&bench->pool, *handle, &location)) return false;
    if (location.block != block || location.size != request->size ||
        location.offset % request->alignment != 0) return false;
    hash_word(bench, request->layout);
    hash_word(bench, location.block);
    hash_word(bench, location.offset);
    hash_word(bench, location.size);
    return true;
}

static bool release(benchmark *bench, zgm_handle *handle)
{
    zgm_location location;
    if (!zgm_locate(&bench->pool, *handle, &location) ||
        !zgm_free(&bench->pool, *handle)) return false;
    if (zgm_locate(&bench->pool, *handle, &location)) return false;
    *handle = (zgm_handle){0};
    return true;
}

static bool churn_step(benchmark *bench, zgm_handle *handles, uint32_t *random)
{
    uint32_t index = next_random(random) % SLOTS;
    hash_word(bench, index);
    hash_word(bench, handles[index].slot != 0);
    if (handles[index].slot) return release(bench, &handles[index]);

    bool upload = index >= DEVICE_SLOTS;
    uint32_t choice = next_random(random);
    bool image = !upload && (choice & 1) != 0;
    zgm_request request = {
        .size = ((choice >> 1) % (upload ? 1024u : 2048u) + 1) * KIB,
        .alignment = image ? 64 * KIB : 4 * KIB,
        .type_mask = 3,
        .usage = upload ? ZGM_UPLOAD : ZGM_GPU_ONLY,
        .layout = image ? ZGM_NONLINEAR : ZGM_LINEAR,
        .movable = !upload
    };
    return allocate(bench, &request, upload ? bench->upload : bench->device,
                    &handles[index]);
}

static bool run_churn(benchmark *bench)
{
    zgm_handle handles[SLOTS] = {0};
    uint32_t random = UINT32_C(0x6d2b79f5);
    for (unsigned step = 0; step < CHURN_OPS; ++step) {
        if (!churn_step(bench, handles, &random) || !zgm_verify_integrity(&bench->pool)) {
            fprintf(stderr, "Streaming churn failed at operation %u\n", step + 1);
            return false;
        }
    }
    for (unsigned index = 0; index < SLOTS; ++index) {
        if (handles[index].slot && !release(bench, &handles[index])) return false;
    }
    return zgm_verify_integrity(&bench->pool);
}

static bool prepare_tiles(benchmark *bench, zgm_handle *tiles)
{
    const zgm_request tile = {
        .size = TILE_BYTES, .alignment = 64 * KIB, .type_mask = 1,
        .usage = ZGM_GPU_ONLY, .layout = ZGM_NONLINEAR, .movable = true
    };
    for (unsigned index = 0; index < TILE_COUNT; ++index) {
        if (!allocate(bench, &tile, bench->device, &tiles[index])) return false;
    }
    for (unsigned index = 0; index < TILE_COUNT; index += 2) {
        if (!release(bench, &tiles[index])) return false;
    }
    return zgm_verify_integrity(&bench->pool);
}

static bool finish_tile_move(benchmark *bench, const zgm_move_cmd *move)
{
    zgm_stats reserved;
    if (!zgm_measure(&bench->pool, bench->device, &reserved) ||
        reserved.moves != 1 || reserved.reserved_bytes != move->size) return false;
    if (!get_location(bench, move->alloc_id, move->src_block, move->src_offset, move->size) ||
        !zgm_verify_integrity(&bench->pool)) return false;
    if (!zgm_finish_move(&bench->pool, move, true) ||
        !get_location(bench, move->alloc_id, move->dst_block, move->dst_offset, move->size))
        return false;
    hash_word(bench, move->src_block);
    hash_word(bench, move->src_offset);
    hash_word(bench, move->dst_block);
    hash_word(bench, move->dst_offset);
    hash_word(bench, move->size);
    return zgm_verify_integrity(&bench->pool);
}

static bool compact_tiles(benchmark *bench, unsigned *frames)
{
    for (*frames = 0; *frames < TILE_COUNT; ++*frames) {
        zgm_move_cmd move;
        size_t count = zgm_plan_moves(&bench->pool, FRAME_BYTES, NODES, &move, 1);
        if (count == 0) return true;
        if (count != 1 || move.size != TILE_BYTES || move.size > FRAME_BYTES ||
            !finish_tile_move(bench, &move)) return false;
    }
    return false;
}

static bool run_defrag(benchmark *bench)
{
    zgm_handle tiles[TILE_COUNT];
    zgm_stats before, after;
    unsigned frames;
    if (!prepare_tiles(bench, tiles) ||
        !zgm_measure(&bench->pool, bench->device, &before)) return false;
    if (before.free_bytes != DEVICE_BYTES / 2 || before.largest_free != TILE_BYTES)
        return false;
    if (!compact_tiles(bench, &frames) ||
        !zgm_measure(&bench->pool, bench->device, &after)) return false;
    if (frames == 0 || after.free_bytes != before.free_bytes ||
        after.largest_free <= before.largest_free || after.reserved_bytes != 0 ||
        after.outstanding != before.outstanding) return false;
    for (unsigned index = 1; index < TILE_COUNT; index += 2) {
        if (!release(bench, &tiles[index])) return false;
    }
    if (!zgm_verify_integrity(&bench->pool)) return false;
    hash_word(bench, before.largest_free);
    hash_word(bench, after.largest_free);
    hash_word(bench, after.free_bytes);
    hash_word(bench, frames);
    printf("Largest free device span %" PRIu64 " -> %" PRIu64
           " MiB out of %" PRIu64 " MiB free\n",
           before.largest_free / MIB, after.largest_free / MIB, after.free_bytes / MIB);
    printf("Completed %u move frames with up to %u MiB per frame\n",
           frames, (unsigned)(FRAME_BYTES / MIB));
    return true;
}

int main(void)
{
    const zgm_memory_type types[] = {{0, ZGM_DEVICE_LOCAL}, {1, ZGM_HOST_VISIBLE}};
    zgm_heap heaps[] = {{DEVICE_BYTES, 0}, {UPLOAD_BYTES, 0}};
    zgm_block blocks[2];
    zgm_node nodes[NODES];
    benchmark bench = {.digest = UINT64_C(14695981039346656037)};
    if (!zgm_init(&bench.pool, nodes, NODES, blocks, 2, heaps, 2, types, 2,
                  64 * KIB, false)) {
        fputs("Could not initialize benchmark allocator\n", stderr);
        return 1;
    }
    bench.device = zgm_add_block(&bench.pool, 0, DEVICE_BYTES);
    bench.upload = zgm_add_block(&bench.pool, 1, UPLOAD_BYTES);
    if (!bench.device || !bench.upload || !run_churn(&bench)) {
        fputs("Open World streaming benchmark failed\n", stderr);
        return 1;
    }
    printf("Open World VRAM streaming metadata simulation\n");
    printf("Verified %u churn operations across %u MiB device and %u MiB upload heaps\n",
           (unsigned)CHURN_OPS, (unsigned)(DEVICE_BYTES / MIB), (unsigned)(UPLOAD_BYTES / MIB));
    if (!run_defrag(&bench)) {
        fputs("Open World defragmentation benchmark failed\n", stderr);
        return 1;
    }
    printf("FNV-1a digest %016" PRIx64 "\n", bench.digest);
    return 0;
}

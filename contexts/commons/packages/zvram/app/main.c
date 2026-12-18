/* SPDX-License-Identifier: Apache-2.0
 * Purpose: standalone deterministic smoke test for the zvram package. */
#include "zvram/zvram.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool allocator_test(void)
{
    struct zvram_block blocks[4];
    struct zvram_allocator allocator;
    struct zvram_allocation allocation;
    if (zvram_allocator_init(&allocator, blocks, 4, 4096) != ZVR_OK) return false;
    if (zvram_alloc(&allocator, 512, 4096, &allocation) != ZVR_OK) return false;
    if (allocation.offset != 0 || zvram_free(&allocator, allocation.handle, 3) != ZVR_OK)
        return false;
    if (zvram_allocator_advance(&allocator, 2) != ZVR_OK ||
        allocator.largest_free_block != 3584) return false;
    return zvram_allocator_advance(&allocator, 3) == ZVR_OK &&
           allocator.largest_free_block == 4096 && allocator.block_count == 1;
}

static bool staging_test(void)
{
    alignas(64) unsigned char storage[128];
    struct zvram_staging_slice slices[2], slice;
    struct zvram_staging ring;
    unsigned char bytes[48];
    memset(bytes, 0x5a, sizeof(bytes));
    if (zvram_staging_init(&ring, storage, sizeof(storage), slices, 2) != ZVR_OK)
        return false;
    if (zvram_staging_push(&ring, bytes, sizeof(bytes), 64, 1, &slice) != ZVR_OK)
        return false;
    if (slice.offset != 0 || memcmp(storage, bytes, sizeof(bytes))) return false;
    return zvram_staging_advance(&ring, 1) == ZVR_OK && ring.used_bytes == 0;
}

static bool recovery_test(uint64_t *digest)
{
    struct zvram_resource resources[2];
    struct zvram_residency ledger;
    uint8_t first_hash[32] = {1}, second_hash[32] = {2};
    struct zvram_resource_desc first = {
        .handle = 7, .generation = 1, .pin_count = 1, .kind = ZVRAM_TLAS,
        .byte_size = 256, .last_used_frame = 4, .content_hash = first_hash
    };
    struct zvram_resource_desc second = {
        .handle = 9, .generation = 1, .pin_count = 1, .kind = ZVRAM_BLAS,
        .byte_size = 512, .last_used_frame = 5, .content_hash = second_hash
    };
    if (zvram_residency_init(&ledger, resources, 2, 1024) != ZVR_OK ||
        zvram_residency_add(&ledger, &first) != ZVR_OK ||
        zvram_residency_add(&ledger, &second) != ZVR_OK ||
        zvram_mark_device_lost(&ledger) != ZVR_OK) return false;
    if (resources[0].state != ZVRAM_NEEDS_REUPLOAD ||
        resources[1].state != ZVRAM_NEEDS_REUPLOAD) return false;
    if (zvram_residency_begin_recovery(&ledger) != ZVR_OK ||
        zvram_mark_reuploaded(&ledger, 7, 1, first_hash) != ZVR_OK ||
        zvram_mark_reuploaded(&ledger, 9, 1, second_hash) != ZVR_OK)
        return false;
    *digest = zvram_digest(&ledger);
    return ledger.resident_bytes == 768 && *digest != 0;
}

static bool selftest(uint64_t *digest)
{
    return allocator_test() && staging_test() && recovery_test(digest);
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zvram selftest\n", stderr);
        return 2;
    }
    uint64_t digest = 0;
    if (!selftest(&digest)) {
        fputs("zvram selftest: failed\n", stderr);
        return 1;
    }
    if (printf("zvram selftest: ok, ledger digest %016" PRIx64 "\n", digest) < 0)
        return 1;
    return fflush(stdout) != 0;
}

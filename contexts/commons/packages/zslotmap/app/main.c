/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * zslotmap demo: a small resource table over a caller buffer. It shows
 * the packed dense array after a few inserts and erases, a stale handle
 * missing, a freed slot coming back under a new generation, and ends
 * with the content digest. Takes no input. */

#include "zslotmap/zslotmap.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define ENTRIES 6u

/* Caller storage. A union, so the standard guarantees the alignment. */
static union {
    max_align_t align;
    unsigned char bytes[ENTRIES * 20u + 15u];
} arena;

static void print_dense(const zslotmap *m)
{
    const zslotmap_handle *handles = zslotmap_dense_handles(m);
    const unsigned char *values = zslotmap_dense_values(m);
    for (uint32_t position = 0; position < zslotmap_count(m); position++) {
        uint32_t value = 0;
        memcpy(&value, values + (size_t)position * zslotmap_value_size(m),
               sizeof value);
        printf("  [%u] index %" PRIu32 " generation %" PRIu32 " value %" PRIu32 "\n",
               position, zslotmap_handle_index(handles[position]),
               zslotmap_handle_generation(handles[position]), value);
    }
}

/* Insert one 32-bit value; 0 when the map refused it. */
static int insert(zslotmap *m, uint32_t value, zslotmap_handle *handle)
{
    *handle = zslotmap_insert(m, &value);
    if (*handle == ZSLOTMAP_HANDLE_NONE) {
        fprintf(stderr, "zslotmap: insert of %" PRIu32 " refused\n", value);
        return 0;
    }
    return 1;
}

int main(void)
{
    size_t need = zslotmap_storage_bytes(ENTRIES, sizeof(uint32_t));
    zslotmap m;
    if (need > sizeof arena.bytes || !zslotmap_init(&m, arena.bytes, need, sizeof(uint32_t))) {
        fputs("zslotmap: cannot bind the arena\n", stderr);
        return 1;
    }
    printf("bound %" PRIu32 " slots of %zu-byte values over %zu bytes\n",
           zslotmap_capacity(&m), zslotmap_value_size(&m), need);

    zslotmap_handle handles[ENTRIES];
    for (uint32_t i = 0; i < ENTRIES; i++)
        if (!insert(&m, (i + 1u) * 10u, &handles[i]))
            return 1;
    printf("inserted %" PRIu32 " resources\n", zslotmap_count(&m));

    /* Erasing a middle entry moves the last one into its place. */
    if (!zslotmap_erase(&m, handles[1])) {
        fputs("zslotmap: erase failed\n", stderr);
        return 1;
    }
    printf("erased index 1; its handle now %s\n",
           zslotmap_get(&m, handles[1]) ? "resolves (wrong)" : "misses");
    puts("dense array:");
    print_dense(&m);

    /* The freed slot comes back under a new generation: a new handle. */
    zslotmap_handle reused;
    if (!insert(&m, 70, &reused))
        return 1;
    printf("inserted into index %" PRIu32 " again at generation %" PRIu32 "\n",
           zslotmap_handle_index(reused), zslotmap_handle_generation(reused));
    printf("old handle %016" PRIx64 ": %s; new handle %016" PRIx64 ": %s\n",
           handles[1], zslotmap_contains(&m, handles[1]) ? "live" : "stale",
           reused, zslotmap_contains(&m, reused) ? "live" : "stale");
    puts("dense array:");
    print_dense(&m);
    printf("digest %016" PRIx64 "\n", zslotmap_digest(&m));
    return fflush(stdout) == 0 ? 0 : 1;
}

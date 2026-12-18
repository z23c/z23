/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvirtualtex/zvirtualtex.h>

#include <inttypes.h>
#include <stdio.h>

enum { extent = 131072, tile_size = 128, gutter = 4, side = 1024,
       columns = 8, rows = 4, budget = 8, frames = 60, requests = 22 };
static zvt_slot slots[columns * rows];
static uint32_t hash[2 * columns * rows];
/* Eleven quadtree levels down to one page, then seven single-page mips. */
static uint32_t entries[(4 * side * side - 1) / 3 + 7];

static size_t camera_feedback(uint32_t frame, zvt_tile *feedback)
{
    uint32_t stop = frame / 3;
    uint32_t x = 1 + stop * (side - 6) / (frames / 3 - 1);
    uint32_t y = 4 + (stop * 73) % (side - 8);
    size_t n = 0;
    for (uint32_t dy = 0; dy < 3; dy++) {
        for (uint32_t dx = 0; dx < 3; dx++) {
            zvt_tile tile = {0, 0, x + dx - 1, y + dy - 1};
            feedback[n++] = tile;
            feedback[n++] = tile;
        }
    }
    for (uint32_t dy = 0; dy < 2; dy++) {
        for (uint32_t dx = 0; dx < 2; dx++)
            feedback[n++] = (zvt_tile){0, 2, ((x - 1) >> 2) + dx, ((y - 1) >> 2) + dy};
    }
    return n;
}

static uint64_t mix(uint64_t digest, uint32_t word)
{
    return (digest ^ word) * UINT64_C(1099511628211);
}

static bool stream_frame(zvt_atlas *atlas, zvt_page_table *table, uint32_t frame,
                         uint64_t *digest, size_t *total_hits, size_t *total_uploads)
{
    zvt_tile feedback[requests];
    zvt_request scratch[requests];
    zvt_upload_cmd commands[budget];
    size_t n = camera_feedback(frame, feedback);
    size_t hits = 0;
    for (size_t i = 0; i < n; i++) {
        zvt_tile tile = feedback[i];
        float span = (float)(tile_size << tile.mip);
        zvt_sample sample;
        if (!zvt_sample_virtual(atlas, table, tile.mip, (tile.x + 0.5f) * span / extent,
                                 (tile.y + 0.5f) * span / extent, &sample))
            return false;
        hits += sample.resident_mip == tile.mip;
        *digest = mix(*digest, sample.slot | sample.resident_mip << 16);
    }
    size_t written;
    if (!zvt_feedback(atlas, table, 1, feedback, n, scratch, requests, commands, budget,
                      budget, &written))
        return false;
    for (size_t i = 0; i < written; i++) {
        if (!zvt_apply_upload(atlas, table, 1, &commands[i]))
            return false;
        *digest = mix(*digest, commands[i].slot | commands[i].tile.mip << 16);
    }
    *total_hits += hits;
    *total_uploads += written;
    *digest = mix(*digest, (uint32_t)written);
    printf("frame=%02" PRIu32 " hit=%.1f%% fallback=%.1f%% uploads=%zu\n", frame + 1,
           100.0 * (double)hits / (double)n, 100.0 * (double)(n - hits) / (double)n, written);
    return true;
}

int main(void)
{
    zvt_atlas atlas;
    zvt_page_table table;
    zvt_upload_cmd root;
    if (!zvt_atlas_init(&atlas, columns, rows, tile_size, gutter, slots, columns * rows,
                        hash, sizeof hash / sizeof *hash) ||
        !zvt_page_table_init(&table, 0, extent, extent, tile_size, entries,
                             sizeof entries / sizeof *entries) ||
        !zvt_plan_upload(&atlas, &table, 1, (zvt_tile){0, table.mip_count - 1, 0, 0}, true, &root) ||
        !zvt_apply_upload(&atlas, &table, 1, &root)) {
        fputs("virtual texture initialization failed\n", stderr);
        return 1;
    }

    enum { samples = frames * requests, vram_bytes = columns * rows *
           (tile_size + 2 * gutter) * (tile_size + 2 * gutter) * 4 + sizeof entries };
    size_t hits = 0, uploads = 0;
    uint64_t digest = UINT64_C(14695981039346656037);
    printf("world=16x16km extent=%dx%d atlas_slots=%d vram_bytes=%d budget=%d\n",
           extent, extent, columns * rows, vram_bytes, budget);
    for (uint32_t frame = 0; frame < frames; frame++) {
        if (!stream_frame(&atlas, &table, frame, &digest, &hits, &uploads)) {
            fprintf(stderr, "streaming failed at frame %" PRIu32 "\n", frame + 1);
            return 1;
        }
    }
    printf("frames=%d hit=%.2f%% fallback=%.2f%% uploads/frame=%.2f digest=%016" PRIx64 "\n",
           frames, 100.0 * (double)hits / samples, 100.0 * (double)(samples - hits) / samples,
           (double)uploads / frames, digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * Reproduces the Engine Reuse 02 test_banks.c valley and sampling parameters. */
#include "zwetsurface/zwetsurface.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

enum { W = 128, H = 96, N = W * H, TW = W / 2, TH = H / 2, RUNS = 100 };
static uint8_t wet[N], mask[TW * TH];
static uint32_t full[N], scratch[(TW + 5) * (TH + 5)];
static zrf_cell cells[N];
static zrf_node nodes[N];
static zrf_reach reaches[N];
static size_t heap[N], order[N];
static double heights[N];

static int exhaustive(int w, int h, int expected, bool rows_only)
{
    static int targets[N];
    int count = 0;
    for (int i = 0; i < w * h; ++i)
        if (wet[i])
            targets[count++] = i;
    CHECK(count == expected);
    /* The negative control intentionally makes every row an independent world. */
    int step = rows_only ? 1 : h;
    for (int y = 0; y < h; y += step) {
        zws_raster r = {wet + y * w, (size_t)(w * step), (size_t)w, (size_t)step};
        CHECK(zws_bank_squared(r, full + y * w, r.count) == ZCONTRACT_OK);
    }
    for (int i = 0; i < w * h; ++i) {
        uint32_t best = UINT32_MAX;
        for (int j = 0; j < count; ++j) {
            int dx = i % w - targets[j] % w, dy = i / w - targets[j] / w;
            uint32_t d = (uint32_t)(dx * dx + dy * dy);
            if (d < best)
                best = d;
        }
        CHECK(full[i] == best);
    }
    return 0;
}

static double elapsed_ms(clock_t start)
{
    return 1000.0 * (double)(clock() - start) / CLOCKS_PER_SEC;
}

int main(int argc, char **argv)
{
    bool rows_only = argc == 2 && strcmp(argv[1], "--rows-only") == 0;
    CHECK(argc == 1 || rows_only);
    zws_raster world = {wet, N, W, H};
    zws_tile first = {0, 0, TW, TH};
    size_t capacity = sizeof scratch / sizeof *scratch;
    CHECK(zws_bank_squared(world, full, N - 1) == ZCONTRACT_INVALID_ARG);
    mask[0] = 99;
    CHECK(zws_bank_cook(world, first, scratch, capacity - 1, mask, sizeof mask)
          == ZCONTRACT_INVALID_ARG);
    CHECK(zws_bank_cook(world, first, scratch, capacity, mask, sizeof mask - 1)
          == ZCONTRACT_INVALID_ARG);
    CHECK(zws_bank_cook(world, (zws_tile){SIZE_MAX, 0, 1, 1}, scratch, capacity,
                        mask, sizeof mask) == ZCONTRACT_INVALID_ARG);
    CHECK(mask[0] == 99);
    CHECK(exhaustive(7, 5, 0, false) == 0);
    wet[0] = 1;
    CHECK(exhaustive(7, 5, 1, false) == 0);
    memset(wet, 1, 35);
    CHECK(exhaustive(7, 5, 35, false) == 0);

    for (int y = 0; y < H; ++y) {
        double valley = 59 + 11 * sin(y * 0.071) + 4 * cos(y * 0.137);
        for (int x = 0; x < W; ++x) {
            double a = (x - valley) * 0.08;
            heights[y * W + x] = 20 + 0.23 * (H - y) + a * a
                + 0.91 * sin(x * 0.17 + y * 0.132) + 1.1 * cos(y * 0.38 + x * 0.065)
                + 0.45 * sin((x - y) * 0.28);
        }
    }
    /* Check the maximum line length and a fully surrounded tile. */
    memset(wet, 0, N);
    wet[ZWS_BANK_AXIS - 1] = 1;
    CHECK(exhaustive(1, ZWS_BANK_AXIS, 1, false) == 0);
    memset(wet, 0, N);
    wet[9 * W + 9] = 1;
    CHECK(zws_bank_cook(world, (zws_tile){10, 10, 1, 1}, scratch, 121, mask, 1)
          == ZCONTRACT_OK);
    CHECK(mask[0] == 2);

    zrf_network river = {0};
    zrf_grid grid = {heights, N, W, H, 2, 0.00005, 80};
    zrf_storage storage = {cells, nodes, reaches, N, N, N, heap, order, N};
    CHECK(zrf_build(grid, storage, &river) == ZCONTRACT_OK && river.reach_count == 696);
    CHECK(zws_channel_raster(&river, wet, N - 1) == ZCONTRACT_INVALID_ARG);
    clock_t start = clock();
    CHECK(zws_channel_raster(&river, wet, N) == ZCONTRACT_OK);
    double raster_ms = elapsed_ms(start);
    CHECK(exhaustive(W, H, 820, rows_only) == 0);

    size_t checked = 0;
    for (size_t y = 0; y < H; y += TH) {
        for (size_t x = 0; x < W; x += TW) {
            zws_tile tile = {x, y, TW, TH};
            CHECK(zws_bank_cook(world, tile, scratch, capacity, mask, sizeof mask)
                  == ZCONTRACT_OK);
            for (size_t i = 0; i < sizeof mask; ++i) {
                uint32_t ref = full[(y + i / TW) * W + x + i % TW];
                CHECK(mask[i] == (ref < 25 ? ref : 25));
                ++checked;
            }
        }
    }
    CHECK(checked == N);
    start = clock();
    for (int i = 0; i < RUNS; ++i)
        for (size_t y = 0; y < H; y += TH)
            for (size_t x = 0; x < W; x += TW)
                CHECK(zws_bank_cook(world, (zws_tile){x, y, TW, TH}, scratch, capacity,
                                    mask, sizeof mask) == ZCONTRACT_OK);
    printf("exact=%d cropped=%zu raster_cpu_ms=%.3f four_tiles_cpu_ms=%.4f "
           "runs=%d raster_bytes=%zu scratch_bytes=%zu tile_bytes=%zu\n",
           N, checked, raster_ms, elapsed_ms(start) / RUNS, RUNS,
           sizeof wet, sizeof scratch, sizeof mask);
    return 0;
}

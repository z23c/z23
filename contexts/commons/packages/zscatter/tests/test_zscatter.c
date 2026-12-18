/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "zscatter/zscatter.h"

enum species { CONIFER, BOULDER, FERN, GRASS, SPECIES };
enum { TILE_CAP = 4096, FOREST = 1, CLIFF = 2, MEADOW = 3, ROCK = 4 };

static const zsc_layer layers[SPECIES] = {
    {CONIFER, 9, 4.5, 0, 100, 0, 28, .3, .9, 1u << FOREST, .85, 1.3, .25, false},
    {BOULDER, 7, 2.5, 0, 100, 8, 50, 0, 1, 0, .8, 1.6, .9, false},
    {FERN, 3.5, .9, 0, 100, 0, 34, .55, .9, 1u << FOREST, .7, 1.2, .7, false},
    {GRASS, 2.25, 0, 0, 100, 0, 52, .2, .9, 0, .6, 1.1, 1, false}
};

static bool surface(double x, double z, zsc_surface *out, void *ctx)
{
    (void)ctx;
    const double east = x - floor(x / 200) * 200;
    const double north = z - floor(z / 200) * 200;
    const bool cliff = east >= 65 && east < 105;
    const bool rocky = east >= 105 && east < 137;
    const bool meadow = east >= 170;
    *out = (zsc_surface){
        .height_y = cliff ? 53 : 27,
        .slope_deg = cliff ? 57 : (rocky ? 38 : 12),
        .moisture = meadow ? .4 : .65,
        .biome_id = cliff ? CLIFF : (rocky ? ROCK : (meadow ? MEADOW : FOREST)),
        .water_depth = north >= 91 && north < 105 ? 2 : 0,
        .exclusion_mask = east >= 137 && east < 143 ? 1u : 0u,
        .normal = cliff ? (struct zcontract_vec3d){.8, .6, 0}
                        : (struct zcontract_vec3d){0, .98, .2}
    };
    return true;
}

static zsc_tile forest(void)
{
    return (zsc_tile){0, 0, 100, UINT64_C(0x71d854e53b8159ad), layers, SPECIES,
                      surface, NULL};
}

static zsc_instance scratch[TILE_CAP];
static zsc_instance forward[4][TILE_CAP], reverse[4][TILE_CAP];

static void digest_word(struct zcontract_digest *hash, uint64_t bits, unsigned n)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < n; ++i) bytes[i] = (uint8_t)(bits >> (8 * i));
    assert(zcontract_digest_update(hash, bytes, n) == ZCONTRACT_OK);
}

static void digest_double(struct zcontract_digest *hash, double v)
{
    static_assert(sizeof(double) == sizeof(uint64_t) && DBL_MANT_DIG == 53);
    uint64_t bits;
    memcpy(&bits, &v, sizeof bits);
    digest_word(hash, bits, 8);
}

static uint64_t digest_scene(zsc_instance scene[4][TILE_CAP], const zsc_counts counts[4])
{
    struct zcontract_digest hash;
    zcontract_digest_init(&hash);
    for (size_t tile = 0; tile < 4; ++tile) {
        digest_word(&hash, counts[tile].written, 8);
        for (size_t i = 0; i < counts[tile].written; ++i) {
            const zsc_instance *p = &scene[tile][i];
            digest_double(&hash, p->pos_xyz.x);
            digest_double(&hash, p->pos_xyz.y);
            digest_double(&hash, p->pos_xyz.z);
            digest_double(&hash, p->up.x);
            digest_double(&hash, p->up.y);
            digest_double(&hash, p->up.z);
            digest_double(&hash, p->yaw_rad);
            digest_double(&hash, p->scale);
            digest_word(&hash, p->instance_id, 8);
            digest_word(&hash, p->species_id, 4);
        }
    }
    return zcontract_digest_finish(&hash);
}

static uint32_t check_instance(const zsc_instance *p, double x, double z)
{
    zsc_surface s;
    assert(surface(p->pos_xyz.x, p->pos_xyz.z, &s, NULL));
    assert(p->species_id < SPECIES);
    const zsc_layer *l = &layers[p->species_id];
    assert(p->pos_xyz.x >= x && p->pos_xyz.x < x + 100);
    assert(p->pos_xyz.z >= z && p->pos_xyz.z < z + 100);
    assert(!s.exclusion_mask && s.water_depth == 0);
    assert(p->pos_xyz.y == s.height_y);
    assert(s.slope_deg >= l->min_slope_deg && s.slope_deg <= l->max_slope_deg);
    assert(s.moisture >= l->min_moisture && s.moisture <= l->max_moisture);
    assert(!l->biome_mask || (l->biome_mask & (UINT64_C(1) << s.biome_id)));
    assert(p->yaw_rad >= 0 && p->yaw_rad < 0x1.921fb54442d18p+2);
    assert(p->scale >= l->scale_min && p->scale <= l->scale_max);
    assert(fabs(hypot(hypot(p->up.x, p->up.y), p->up.z) - 1) < 1e-14);
    if (l->normal_blend == 1) assert(p->up.z > 0);
    return s.biome_id;
}

static void check_pair(const zsc_instance *a, const zsc_instance *b, size_t *seam,
                       bool different_tiles)
{
    assert(a->instance_id != b->instance_id);
    const double dx = a->pos_xyz.x - b->pos_xyz.x;
    const double dz = a->pos_xyz.z - b->pos_xyz.z;
    assert(dx != 0 || dz != 0);
    const zsc_layer *la = &layers[a->species_id], *lb = &layers[b->species_id];
    double bound = la->min_spacing_m;
    if (a->species_id < b->species_id) bound = la->exclusion_radius_m;
    if (b->species_id < a->species_id) bound = lb->exclusion_radius_m;
    if (fabs(dx) <= 2 * bound && fabs(dz) <= 2 * bound) {
        assert(fma(dx, dx, dz * dz) >= bound * bound);
        if (different_tiles && a->species_id == CONIFER && b->species_id == CONIFER)
            ++*seam;
    }
}

static void check_scene(const zsc_counts counts[4])
{
    size_t totals[SPECIES] = {0}, cliff_total = 0, slope_boulders = 0, seam_trees = 0;
    for (size_t t = 0; t < 4; ++t) {
        for (size_t i = 0; i < counts[t].written; ++i) {
            const zsc_instance *a = &forward[t][i];
            const uint32_t biome = check_instance(a, (double)(t % 2) * 100, (double)(t / 2) * 100);
            ++totals[a->species_id];
            cliff_total += biome == CLIFF;
            slope_boulders += biome == ROCK && a->species_id == BOULDER;
            for (size_t u = 0; u <= t; ++u) {
                const size_t n = u == t ? i : counts[u].written;
                for (size_t j = 0; j < n; ++j)
                    check_pair(a, &forward[u][j], &seam_trees, u != t);
            }
        }
    }
    for (size_t s = 0; s < SPECIES; ++s) assert(totals[s] > 0);
    assert(cliff_total == 0 && slope_boulders > 0 && seam_trees > 0);
}

static void check_stitched(const zsc_counts counts[4])
{
    zsc_tile tile = forest();
    tile.tile_size_m = 200;
    static zsc_instance whole[ZSC_MAX_CELLS], staged[ZSC_MAX_CELLS];
    zsc_counts all;
    assert(zsc_scatter_tile(&tile, whole, ZSC_MAX_CELLS, staged, &all) == ZCONTRACT_OK);
    size_t next[4] = {0};
    for (size_t i = 0; i < all.written; ++i) {
        const zsc_instance *p = &whole[i];
        const size_t t = (p->pos_xyz.z >= 100 ? 2u : 0u) + (p->pos_xyz.x >= 100);
        assert(next[t] < counts[t].written);
        assert(memcmp(p, &forward[t][next[t]++], sizeof *p) == 0);
    }
    for (size_t t = 0; t < 4; ++t) assert(next[t] == counts[t].written);
}

static void test_order(void)
{
    zsc_counts a[4], b[4];
    zsc_tile tile = forest();
    for (int i = 0; i < 4; ++i) {
        tile.tile_x = i % 2;
        tile.tile_z = i / 2;
        assert(zsc_scatter_tile(&tile, forward[i], TILE_CAP, scratch, &a[i]) == ZCONTRACT_OK);
        assert(a[i].written == a[i].total && a[i].written > 0);
    }
    for (int i = 3; i >= 0; --i) {
        tile.tile_x = i % 2;
        tile.tile_z = i / 2;
        assert(zsc_scatter_tile(&tile, reverse[i], TILE_CAP, scratch, &b[i]) == ZCONTRACT_OK);
        assert(b[i].written == a[i].written && b[i].total == a[i].total);
    }
    assert(memcmp(forward, reverse, sizeof forward) == 0);
    check_scene(a);
    check_stitched(a);
    const uint64_t digest = digest_scene(forward, a);
    printf("forest FNV-1a: %016" PRIx64 "\n", digest);
    fflush(stdout);
    assert(digest_scene(reverse, b) == digest);
    assert(digest == UINT64_C(0x280a2d7c86130003));
}

static void test_negative_seam(void)
{
    zsc_tile tile = forest();
    tile.tile_x = -1;
    tile.tile_z = -1;
    zsc_counts left, right;
    assert(zsc_scatter_tile(&tile, reverse[0], TILE_CAP, scratch, &left) == ZCONTRACT_OK);
    tile.tile_z = 0;
    assert(zsc_scatter_tile(&tile, reverse[1], TILE_CAP, scratch, &right) == ZCONTRACT_OK);
    size_t seam_trees = 0;
    for (size_t i = 0; i < left.written; ++i) {
        check_instance(&reverse[0][i], -100, -100);
        for (size_t j = 0; j < right.written; ++j)
            check_pair(&reverse[0][i], &reverse[1][j], &seam_trees, true);
    }
    for (size_t j = 0; j < right.written; ++j)
        check_instance(&reverse[1][j], -100, 0);
    assert(seam_trees > 0);
}

static void check_budget(const zsc_tile *tile, size_t expected)
{
    enum { CAP = 11 };
    zsc_instance limited[CAP + 1], staged[CAP];
    unsigned char sentinel[sizeof(zsc_instance)];
    memset(limited, 0x6b, sizeof limited);
    memcpy(sentinel, &limited[CAP], sizeof sentinel);
    zsc_counts budget, zero;
    assert(zsc_scatter_tile(tile, limited, CAP, staged, &budget) == ZCONTRACT_CAPACITY);
    assert(budget.written == CAP && budget.total == expected);
    assert(memcmp(limited, forward[0], CAP * sizeof *limited) == 0);
    assert(memcmp(&limited[CAP], sentinel, sizeof sentinel) == 0);
    assert(zsc_scatter_tile(tile, limited, 0, staged, &zero) == ZCONTRACT_CAPACITY);
    assert(zero.written == 0 && zero.total == expected);
    assert(memcmp(limited, forward[0], CAP * sizeof *limited) == 0);
}

static void test_large_area(void)
{
    size_t totals[SPECIES] = {0}, total = 0;
    zsc_tile tile = forest();
    for (int z = -5; z < 5; ++z) {
        for (int x = -5; x < 5; ++x) {
            tile.tile_x = x;
            tile.tile_z = z;
            zsc_counts full;
            assert(zsc_scatter_tile(&tile, forward[0], TILE_CAP, scratch, &full) == ZCONTRACT_OK);
            assert(full.written == full.total && full.total > 11);
            total += full.total;
            for (size_t i = 0; i < full.written; ++i)
                ++totals[forward[0][i].species_id];
            check_budget(&tile, full.total);
        }
    }
    printf("1 km2: total=%zu conifers=%zu boulders=%zu ferns=%zu grass=%zu\n",
           total, totals[CONIFER], totals[BOULDER], totals[FERN], totals[GRASS]);
    fflush(stdout);
    const size_t expected[SPECIES] = {2109, 4559, 8014, 35245};
    assert(total == 49927 && memcmp(totals, expected, sizeof totals) == 0);
}

#include "test_validation.h"

static void test_work_limit(void)
{
    zsc_layer dense[ZSC_MAX_LAYERS];
    for (size_t i = 0; i < ZSC_MAX_LAYERS; ++i) {
        dense[i] = layers[GRASS];
        dense[i].species_id = (uint32_t)i;
        dense[i].min_spacing_m = 1;
        dense[i].exclusion_radius_m = 2;
    }
    /* Eight maximum-radius layers, one metre below the cell-budget refusal. */
    const zsc_tile tile = {0, 0, 26, 0, dense, ZSC_MAX_LAYERS, surface, NULL};
    zsc_counts counts;
    const clock_t start = clock();
    assert(zsc_scatter_tile(&tile, forward[0], TILE_CAP, scratch, &counts) == ZCONTRACT_OK);
    const clock_t stop = clock();
    assert(start != (clock_t)-1 && stop != (clock_t)-1 && stop >= start);
    const double ms = 1000 * (double)(stop - start) / CLOCKS_PER_SEC;
    assert(counts.written > 0 && ms < 100);

    zsc_tile oversized = tile;
    oversized.tile_size_m = 27;
    check_failure(&oversized, ZCONTRACT_OUT_OF_RANGE);
}

static void test_aquatic(void)
{
    zsc_layer aquatic = layers[GRASS];
    aquatic.aquatic = true;
    zsc_tile tile = forest();
    tile.tile_size_m = 10;
    tile.tile_x = 15;
    tile.tile_z = 10;
    tile.layer_count = 1;
    tile.layers = &aquatic;
    zsc_counts counts;
    assert(zsc_scatter_tile(&tile, forward[0], TILE_CAP, scratch, &counts) == ZCONTRACT_OK);
    size_t wet = 0;
    for (size_t i = 0; i < counts.written; ++i)
        if (forward[0][i].pos_xyz.z < 105) ++wet;
    assert(wet > 0);
}

int main(void)
{
    test_order();
    test_negative_seam();
    test_large_area();
    test_bad_parameters();
    test_bad_tiles();
    test_bad_buffers();
    test_work_limit();
    test_aquatic();
    return 0;
}

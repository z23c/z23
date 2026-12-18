/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */

static bool failing_surface(double x, double z, zsc_surface *out, void *ctx)
{
    size_t *seen = ctx;
    return ++*seen < 500 && surface(x, z, out, NULL);
}

static bool corrupt_surface(double x, double z, zsc_surface *out, void *ctx)
{
    (void)x;
    (void)z;
    *out = *(const zsc_surface *)ctx;
    return true;
}

static void check_failure(const zsc_tile *tile, enum zcontract_err err)
{
    zsc_instance out[16], staged[16];
    zsc_counts counts;
    unsigned char saved[sizeof out], saved_counts[sizeof counts];
    memset(out, 0xa5, sizeof out);
    memset(staged, 0xa5, sizeof staged);
    memset(&counts, 0x4b, sizeof counts);
    memcpy(saved, out, sizeof saved);
    memcpy(saved_counts, &counts, sizeof saved_counts);
    assert(zsc_scatter_tile(tile, out, 16, staged, &counts) == err);
    assert(memcmp(out, saved, sizeof saved) == 0);
    assert(memcmp(&counts, saved_counts, sizeof saved_counts) == 0);
    if (err == ZCONTRACT_DENIED)
        assert(memcmp(staged, saved, sizeof saved) != 0);
}

static void test_bad_parameters(void)
{
    zsc_tile tile = forest();
    const struct { size_t offset; double value; } bad[] = {
        {offsetof(zsc_layer, min_spacing_m), 0}, {offsetof(zsc_layer, min_spacing_m), -1},
        {offsetof(zsc_layer, min_spacing_m), INFINITY},
        {offsetof(zsc_layer, min_spacing_m), NAN},
        {offsetof(zsc_layer, exclusion_radius_m), -1},
        {offsetof(zsc_layer, exclusion_radius_m), INFINITY},
        {offsetof(zsc_layer, exclusion_radius_m), 0x1.2000000000001p+4}, /* just over 18 */
        {offsetof(zsc_layer, min_altitude), 101}, {offsetof(zsc_layer, max_altitude), NAN},
        {offsetof(zsc_layer, max_altitude), INFINITY},
        {offsetof(zsc_layer, min_slope_deg), 29}, {offsetof(zsc_layer, max_slope_deg), 91},
        {offsetof(zsc_layer, min_slope_deg), -INFINITY},
        {offsetof(zsc_layer, max_slope_deg), NAN},
        {offsetof(zsc_layer, min_moisture), .95}, {offsetof(zsc_layer, max_moisture), NAN},
        {offsetof(zsc_layer, scale_min), 2}, {offsetof(zsc_layer, scale_min), 0},
        {offsetof(zsc_layer, scale_max), INFINITY}, {offsetof(zsc_layer, scale_min), NAN},
        {offsetof(zsc_layer, normal_blend), NAN}, {offsetof(zsc_layer, normal_blend), 1.1}
    };
    zsc_layer changed[SPECIES];
    tile.layers = changed;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        memcpy(changed, layers, sizeof changed);
        memcpy((unsigned char *)changed + bad[i].offset, &bad[i].value, sizeof(double));
        check_failure(&tile, ZCONTRACT_INVALID_ARG);
    }
    memcpy(changed, layers, sizeof changed);
    changed[1].species_id = changed[0].species_id;
    check_failure(&tile, ZCONTRACT_INVALID_ARG);
}

static void test_bad_tiles(void)
{
    const zsc_tile good = forest();
    const double bad_sizes[] = {0, -1, NAN, INFINITY};
    for (size_t i = 0; i < sizeof bad_sizes / sizeof bad_sizes[0]; ++i) {
        zsc_tile t = good;
        t.tile_size_m = bad_sizes[i];
        check_failure(&t, ZCONTRACT_INVALID_ARG);
    }
    const zsc_tile bad[] = {
        {.layers = layers, .surface = surface, .tile_size_m = 100},
        {.layer_count = SPECIES, .surface = surface, .tile_size_m = 100},
        {.layer_count = SPECIES, .layers = layers, .tile_size_m = 100},
        {.layer_count = ZSC_MAX_LAYERS + 1, .layers = layers, .surface = surface,
         .tile_size_m = 100}
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        check_failure(&bad[i], ZCONTRACT_INVALID_ARG);
    check_failure(NULL, ZCONTRACT_INVALID_ARG);

    zsc_tile t = good;
    t.tile_size_m = DBL_MAX;
    check_failure(&t, ZCONTRACT_OUT_OF_RANGE);
    t = good;
    t.surface = corrupt_surface;
    zsc_surface bad_samples[] = {
        {.slope_deg = NAN}, {.biome_id = 64}, {.normal = {1.01, 1, 0}},
        {.normal = {0, -.01, 0}}, {.normal = {0, 1.01, 0}}, {.normal = {0, 1, -1.01}}
    };
    for (size_t i = 0; i < sizeof bad_samples / sizeof bad_samples[0]; ++i) {
        t.surface_ctx = &bad_samples[i];
        check_failure(&t, ZCONTRACT_CORRUPT);
    }
    size_t seen = 0;
    t.surface = failing_surface;
    t.surface_ctx = &seen;
    check_failure(&t, ZCONTRACT_DENIED);
    assert(seen == 500);
}

static void test_bad_buffers(void)
{
    const zsc_tile tile = forest();
    zsc_instance span[5], saved[5];
    zsc_counts counts = {3, 7};
    memset(span, 0x6b, sizeof span);
    memcpy(saved, span, sizeof span);
    assert(zsc_scatter_tile(&tile, NULL, 2, span, &counts) == ZCONTRACT_INVALID_ARG);
    assert(zsc_scatter_tile(&tile, span, 2, NULL, &counts) == ZCONTRACT_INVALID_ARG);
    assert(zsc_scatter_tile(&tile, span, 2, span + 2, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zsc_scatter_tile(&tile, span, 0, span, &counts) == ZCONTRACT_INVALID_ARG);
    assert(zsc_scatter_tile(&tile, span, 3, span + 2, &counts) == ZCONTRACT_INVALID_ARG);
    assert(zsc_scatter_tile(&tile, span + 2, 3, span, &counts) == ZCONTRACT_INVALID_ARG);
    assert(zsc_scatter_tile(&tile, span, SIZE_MAX, span + 2, &counts) == ZCONTRACT_OUT_OF_RANGE);
    assert(counts.written == 3 && counts.total == 7 && memcmp(span, saved, sizeof span) == 0);
    assert(zsc_scatter_tile(&tile, span, 2, span + 2, &counts) == ZCONTRACT_CAPACITY);
}

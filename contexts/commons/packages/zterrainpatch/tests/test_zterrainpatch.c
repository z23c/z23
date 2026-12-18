// SPDX-License-Identifier: Apache-2.0
#include "zterrainpatch/zterrainpatch.h"

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { SIDE = 16, CELLS = SIDE * SIDE, STAMPS = 5, BLOB_MAX = 512 };

static const ztp_stamp fixture[] = {
    {.kind = ZTP_FLATTEN_PAD, .p0 = {20, 10, 20}, .radius_m = 3, .skirt_m = 4},
    {.kind = ZTP_ROAD_GRADE, .p0 = {16, 12, 30}, .p1 = {32, 16, 30},
     .radius_m = 2, .skirt_m = 2},
    {.kind = ZTP_RAISE_MOUND, .p0 = {14, 0, 12}, .radius_m = 2, .delta_y = 2},
    {.kind = ZTP_PAINT_MATERIAL, .p0 = {24, 0, 22}, .radius_m = 2, .material = 7},
    {.kind = ZTP_CRATER, .p0 = {40, 0, 20}, .radius_m = 6, .skirt_m = 2, .delta_y = 3}
};

static double hill(double x)
{
    return 0.2 * x + 5.0;
}

static void populate(ztp_layer *layer, ztp_entry entries[STAMPS])
{
    zcontract_handle handle;
    assert(ztp_init(layer, entries, STAMPS));
    for (size_t i = 0; i < STAMPS; ++i)
        assert(ztp_append(layer, &fixture[i], &handle));
}

static double sample(const ztp_layer *layer, double x, double z)
{
    double height;
    uint32_t mat;
    assert(ztp_eval_height(layer, hill(x), x, z, &height, &mat));
    return height;
}

static void pad_skirt(const ztp_layer *layer)
{
    const double step = 1.0 / 256.0;
    double previous = sample(layer, 13, 20);
    for (unsigned i = 1; i <= 1024; ++i) {
        const double next = sample(layer, 13 + i * step, 20);
        assert(next >= previous && next - previous < 0.005);
        previous = next;
    }
    const double e = 0.0001;
    assert(fabs(sample(layer, 17 - e, 20) - 10.0) / e < e);
    assert(fabs((sample(layer, 13 + e, 20) - sample(layer, 13, 20)) / e - 0.2) < e);
}

static void geometry(const ztp_layer *layer)
{
    assert(fabs(sample(layer, 20, 20) - 10.0) <= 1e-6);
    assert(fabs(sample(layer, 22, 21) - 10.0) <= 1e-6);
    assert(sample(layer, 80, 20) == hill(80));
    assert(sample(layer, 40, 20) < hill(40));
    assert(sample(layer, 46, 20) > hill(46));
    assert(sample(layer, 48, 20) == hill(48));
    assert(sample(layer, 24, 31) == 14.0);
    assert(sample(layer, 15, 30) == 12.0);
    assert(sample(layer, 33, 30) == 16.0);
    assert(sample(layer, 24, 34) == hill(24));
    assert(sample(layer, 14, 12) == hill(14) + 2);
    assert(sample(layer, 16, 12) == hill(16));
    pad_skirt(layer);
}

static void composition(void)
{
    ztp_entry entries[3];
    ztp_layer layer;
    zcontract_handle first, middle, last, replacement;
    ztp_stamp stamp = {.kind = ZTP_RAISE_MOUND, .radius_m = 2, .delta_y = 3};
    assert(ztp_init(&layer, entries, 3));
    assert(ztp_append(&layer, &stamp, &first));
    stamp = (ztp_stamp){.kind = ZTP_FLATTEN_PAD, .p0.y = 10, .radius_m = 1, .skirt_m = 1};
    assert(ztp_append(&layer, &stamp, &middle));
    stamp.kind = ZTP_RAISE_MOUND;
    stamp.delta_y = 2;
    assert(ztp_append(&layer, &stamp, &last));
    assert(sample(&layer, 0, 0) == 12);
    assert(ztp_remove(&layer, middle));
    assert(sample(&layer, 0, 0) == 10);
    assert(ztp_append(&layer, &stamp, &replacement));
    assert(replacement != middle && !ztp_remove(&layer, middle));
    assert(ztp_remove(&layer, first));
    assert(ztp_remove(&layer, last));
    assert(ztp_undo(&layer) && !ztp_undo(&layer));
    assert(!ztp_remove(&layer, replacement));
}

static ztp_tile make_tile(double base[CELLS], uint32_t mats[CELLS],
                          double out[CELLS], uint32_t out_mat[CELLS])
{
    for (size_t i = 0; i < CELLS; ++i) {
        base[i] = hill(12 + 2 * (double)(i % SIDE));
        mats[i] = 2;
    }
    return (ztp_tile){SIDE, SIDE, CELLS, 12, 8, 2, base, mats, out, out_mat};
}

static uint64_t digest_of(const uint8_t *bytes, size_t length)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    assert(zcontract_digest_update(&digest, bytes, length) == ZCONTRACT_OK);
    return zcontract_digest_finish(&digest);
}

static void rejected_blobs(ztp_layer *layer, const uint8_t *bytes, size_t len)
{
    uint8_t snapshot[sizeof(*layer)], storage[STAMPS * sizeof(ztp_entry)];
    uint8_t bad[BLOB_MAX];
    memcpy(snapshot, layer, sizeof(snapshot));
    memcpy(storage, layer->entries, sizeof(storage));
    assert(!ztp_decode(layer, bytes, len - 1));
    assert(!ztp_decode(layer, bytes, 0));
    assert(!ztp_decode(layer, nullptr, len));
    memcpy(bad, bytes, len);
    bad[13] ^= 0x80;
    assert(!ztp_decode(layer, bad, len));
    memcpy(bad, bytes, len);
    bad[len - 80 - 8] = 0;
    const uint64_t digest = digest_of(bad, len - 8);
    for (unsigned i = 0; i < 8; ++i)
        bad[len - 8 + i] = (uint8_t)(digest >> (8 * i));
    assert(!ztp_decode(layer, bad, len));
    assert(memcmp(snapshot, layer, sizeof(snapshot)) == 0);
    assert(memcmp(storage, layer->entries, sizeof(storage)) == 0);
}

static void short_layer(const uint8_t *bytes, size_t len)
{
    ztp_entry storage[1] = {0};
    ztp_layer layer;
    zcontract_handle handle;
    assert(ztp_init(&layer, storage, 1));
    assert(ztp_append(&layer, &fixture[0], &handle));
    uint8_t saved_layer[sizeof(layer)], saved_storage[sizeof(storage)];
    memcpy(saved_layer, &layer, sizeof(layer));
    memcpy(saved_storage, storage, sizeof(storage));
    assert(!ztp_decode(&layer, bytes, len));
    assert(memcmp(saved_layer, &layer, sizeof(layer)) == 0);
    assert(memcmp(saved_storage, storage, sizeof(storage)) == 0);
}

static void persistence(const ztp_layer *source)
{
    ztp_entry entries[STAMPS];
    ztp_layer loaded;
    uint8_t bytes[BLOB_MAX], again[BLOB_MAX];
    double base[CELLS], a[CELLS], b[CELLS];
    uint32_t base_mat[CELLS], mat_a[CELLS], mat_b[CELLS];
    ztp_tile tile = make_tile(base, base_mat, a, mat_a);
    zcontract_handle old;
    assert(ztp_init(&loaded, entries, STAMPS));
    assert(ztp_append(&loaded, &fixture[0], &old));
    const size_t size = ztp_encode(source, bytes, sizeof(bytes));
    assert(size == ztp_encoded_size(source) && size == 420);
    const uint64_t golden = digest_of(bytes, size - 8);
    assert(golden == UINT64_C(0xe775e1c0c939d35b));
    printf("%016" PRIx64 "\n", golden);
    assert(ztp_decode(&loaded, bytes, size));
    assert(!ztp_remove(&loaded, old));
    assert(ztp_encode(&loaded, again, sizeof(again)) == size);
    assert(memcmp(bytes, again, size) == 0);
    assert(ztp_bake_tile(source, &tile));
    tile.out_h = b;
    tile.out_mat = mat_b;
    assert(ztp_bake_tile(&loaded, &tile));
    assert(memcmp(a, b, sizeof(a)) == 0 && memcmp(mat_a, mat_b, sizeof(mat_a)) == 0);
    assert(mat_b[0] == 2 && mat_b[7 * SIDE + 6] == 7);
    rejected_blobs(&loaded, bytes, size);
    short_layer(bytes, size);
    assert(ztp_undo(&loaded));
    assert(sample(&loaded, 40, 20) == hill(40));
}

static void invalid_stamps(ztp_layer *layer)
{
    static const ztp_stamp invalid[] = {
        {.kind = 0, .radius_m = 1},
        {.kind = ZTP_FLATTEN_PAD, .p0.x = NAN, .radius_m = 1},
        {.kind = ZTP_FLATTEN_PAD, .p0.y = INFINITY, .radius_m = 1},
        {.kind = ZTP_FLATTEN_PAD, .p0.z = -INFINITY, .radius_m = 1},
        {.kind = ZTP_FLATTEN_PAD, .p1.z = NAN, .radius_m = 1},
        {.kind = ZTP_FLATTEN_PAD, .radius_m = 0},
        {.kind = ZTP_FLATTEN_PAD, .radius_m = -1},
        {.kind = ZTP_FLATTEN_PAD, .radius_m = NAN},
        {.kind = ZTP_FLATTEN_PAD, .radius_m = INFINITY},
        {.kind = ZTP_FLATTEN_PAD, .radius_m = 1, .skirt_m = -1},
        {.kind = ZTP_FLATTEN_PAD, .radius_m = 1, .skirt_m = INFINITY},
        {.kind = ZTP_CRATER, .radius_m = 1, .delta_y = NAN},
        {.kind = ZTP_ROAD_GRADE, .radius_m = 1, .p1.y = 1}
    };
    zcontract_handle marker = 37;
    assert(!ztp_append(layer, nullptr, &marker));
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        assert(!ztp_append(layer, &invalid[i], &marker));
        assert(marker == 37);
    }
    assert(!ztp_append(layer, &fixture[0], nullptr));
    assert(!ztp_append(nullptr, &fixture[0], &marker));
}

static void invalid_outputs(const ztp_layer *layer)
{
    static const double bad[][3] = {{NAN, 0, 0}, {0, INFINITY, 0}, {0, 0, -INFINITY}};
    double out = 17, base[] = {1, NAN}, grid[] = {30, 40};
    uint32_t mat = 23, base_mat[] = {1, 2}, grid_mat[] = {3, 4};
    const double saved_grid[] = {30, 40};
    const uint32_t saved_mat[] = {3, 4};
    const uint8_t saved_bytes[2] = {0xaa, 0x55};
    uint8_t bytes[2] = {0xaa, 0x55};
    ztp_tile tile = {2, 1, 2, 0, 0, 1, base, base_mat, grid, grid_mat};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(!ztp_eval_height(layer, bad[i][0], bad[i][1], bad[i][2], &out, &mat));
    assert(!ztp_eval_height(layer, 0, 0, 0, nullptr, &mat));
    assert(!ztp_eval_height(layer, 0, 0, 0, &out, nullptr));
    assert(out == 17 && mat == 23);
    assert(!ztp_bake_tile(layer, &tile));
    assert(memcmp(grid, saved_grid, sizeof(grid)) == 0);
    assert(memcmp(grid_mat, saved_mat, sizeof(grid_mat)) == 0);
    base[1] = 2;
    tile.capacity = 1;
    assert(!ztp_bake_tile(layer, &tile));
    assert(memcmp(grid, saved_grid, sizeof(grid)) == 0);
    assert(memcmp(grid_mat, saved_mat, sizeof(grid_mat)) == 0);
    assert(ztp_encode(layer, bytes, sizeof(bytes)) == 0);
    assert(memcmp(bytes, saved_bytes, sizeof(bytes)) == 0);
}

static void validation(void)
{
    ztp_entry entries[1] = {0};
    ztp_layer layer;
    assert(ztp_init(&layer, entries, 1));
    uint8_t saved_layer[sizeof(layer)], saved_entries[sizeof(entries)];
    memcpy(saved_layer, &layer, sizeof(layer));
    memcpy(saved_entries, entries, sizeof(entries));
    invalid_stamps(&layer);
    assert(!ztp_init(&layer, nullptr, 1));
    assert(!ztp_remove(&layer, 37));
    assert(memcmp(saved_layer, &layer, sizeof(layer)) == 0);
    assert(memcmp(saved_entries, entries, sizeof(entries)) == 0);
    zcontract_handle handle, marker = 37;
    assert(ztp_append(&layer, &fixture[0], &handle));
    memcpy(saved_layer, &layer, sizeof(layer));
    memcpy(saved_entries, entries, sizeof(entries));
    assert(!ztp_append(&layer, &fixture[1], &marker) && marker == 37);
    assert(!ztp_remove(&layer, handle + 1));
    invalid_outputs(&layer);
    assert(memcmp(saved_layer, &layer, sizeof(layer)) == 0);
    assert(memcmp(saved_entries, entries, sizeof(entries)) == 0);
}

static void extreme_values(void)
{
    ztp_entry entries[1];
    ztp_layer layer;
    const ztp_stamp mound = {.kind = ZTP_RAISE_MOUND, .radius_m = 1, .delta_y = DBL_MAX};
    const ztp_stamp road = {.kind = ZTP_ROAD_GRADE, .p0 = {1e16, 10, 1e16}, .p1 = {0, 20, 0},
                            .radius_m = 0.25, .skirt_m = 0.25};
    zcontract_handle handle;
    double out = 42;
    uint32_t mat = 23;
    assert(ztp_init(&layer, entries, 1));
    assert(ztp_append(&layer, &mound, &handle));
    assert(!ztp_eval_height(&layer, DBL_MAX, 0, 0, &out, &mat));
    assert(out == 42 && mat == 23);
    assert(ztp_eval_height(&layer, -0.0, 2, 0, &out, &mat));
    assert(out == 0 && signbit(out));
    assert(ztp_undo(&layer));
    assert(ztp_append(&layer, &road, &handle));
    assert(fabs(sample(&layer, 1, 1) - 20) < 1e-6);
}

int main(void)
{
    ztp_entry entries[STAMPS];
    ztp_layer layer;
    populate(&layer, entries);
    geometry(&layer);
    composition();
    persistence(&layer);
    validation();
    extreme_values();
    return 0;
}

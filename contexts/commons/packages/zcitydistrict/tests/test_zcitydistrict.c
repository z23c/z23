/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zcitydistrict/zcitydistrict.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { LOT_CAP = 128, DISTRICTS = 16, CITY_PITCH = (ZCD_WORLD_SPAN_M - 256) / 3 };
static const uint64_t world_seed = UINT64_C(0x8c137de502a49b21);

static double flat(double x, double z, void *ctx) { (void)x; (void)z; (void)ctx; return 0.0; }
static double steep(double x, double z, void *ctx) { (void)x; (void)z; (void)ctx; return 0.5; }

static void digest_word(struct zcontract_digest *digest, uint64_t word)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i) bytes[i] = (uint8_t)(word >> (8 * i));
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void digest_bounds(struct zcontract_digest *digest, zcd_bounds b)
{
    digest_word(digest, (uint64_t)llround(b.min_x * 1000));
    digest_word(digest, (uint64_t)llround(b.min_z * 1000));
    digest_word(digest, (uint64_t)llround(b.max_x * 1000));
    digest_word(digest, (uint64_t)llround(b.max_z * 1000));
}

static void digest_parcel(struct zcontract_digest *digest, zcd_parcel p)
{
    digest_bounds(digest, p.lot);
    digest_bounds(digest, p.footprint);
    digest_word(digest, p.building_id);
    digest_word(digest, p.block_index);
    digest_word(digest, p.floors);
    digest_word(digest, (uint64_t)llround(p.height_m * 1000));
    digest_word(digest, (uint64_t)llround(p.coverage * 1000000));
    digest_word(digest, p.use);
    digest_word(digest, p.roof);
    digest_word(digest, p.frontage);
    digest_word(digest, p.has_frontage);
    digest_word(digest, p.ground_floor_retail);
    digest_word(digest, p.driveway);
    digest_word(digest, p.walking_path);
}

static bool overlaps(zcd_bounds a, zcd_bounds b)
{
    return a.min_x < b.max_x && b.min_x < a.max_x && a.min_z < b.max_z && b.min_z < a.max_z;
}

static bool on_street(double edge, double border, bool min_side)
{
    double sign = min_side ? 1 : -1;
    if (edge == border + sign * ZCD_PERIMETER_INSET_M) return true;
    double center = round(edge / ZCD_STREET_SPACING_M) * ZCD_STREET_SPACING_M;
    double width = fmod(center - ZCD_ARTERIAL_OFFSET_M, ZCD_ARTERIAL_SPACING_M) == 0
                   ? ZCD_ARTERIAL_WIDTH_M : ZCD_LOCAL_WIDTH_M;
    return edge == center + sign * width / 2;
}

static void assert_massing(zcd_parcel p, zcd_zone zone)
{
    static const unsigned min_floors[] = {8, 3, 1, 1, 1};
    static const unsigned max_floors[] = {32, 8, 3, 2, 1};
    assert(p.walking_path == (zone == ZCD_PARK));
    if (!p.floors) {
        assert(p.roof == ZCD_ROOF_NONE);
        assert(p.height_m == 0 && p.coverage == 0);
        return;
    }
    assert(p.floors >= min_floors[zone] && p.floors <= max_floors[zone]);
    assert(p.ground_floor_retail == (zone == ZCD_COMMERCIAL));
    assert(p.driveway == (zone == ZCD_RESIDENTIAL));
    assert(p.footprint.min_x > p.lot.min_x && p.footprint.max_x < p.lot.max_x);
    assert(p.footprint.min_z > p.lot.min_z && p.footprint.max_z < p.lot.max_z);
    assert(p.footprint.min_x < p.footprint.max_x && p.footprint.min_z < p.footprint.max_z);
    assert(p.coverage > 0 && p.coverage < 1 && p.height_m > 0);
}

static void assert_parcels(const zcd_parcel *lots, zcd_district d)
{
    for (size_t i = 0; i < d.parcel_count; ++i) {
        zcd_parcel p = lots[i];
        assert(p.lot.min_x >= d.bounds.min_x && p.lot.max_x <= d.bounds.max_x);
        assert(p.lot.min_z >= d.bounds.min_z && p.lot.max_z <= d.bounds.max_z);
        assert(p.lot.min_x < p.lot.max_x && p.lot.min_z < p.lot.max_z);
        assert(p.has_frontage);
        bool north = p.frontage == ZCD_FRONT_MIN_Z;
        assert(on_street(north ? p.lot.min_z : p.lot.max_z,
                         north ? d.bounds.min_z : d.bounds.max_z, north));
        assert_massing(p, d.zone);
        for (size_t j = 0; j < i; ++j) {
            assert(!overlaps(p.lot, lots[j].lot));
            assert(p.building_id != lots[j].building_id);
        }
    }
}

static void assert_connectors(zcd_connectors a, zcd_connectors b)
{
    assert(a.count == 2 && a.count == b.count);
    for (size_t i = 0; i < a.count; ++i) {
        double offset = (double)i * ZCD_ARTERIAL_SPACING_M;
        assert(fabs((a.first_m + offset) - (b.first_m + offset)) < 1e-6);
    }
}

static void assert_cross_ids(const zcd_parcel *lots, size_t count, const uint64_t *ids, size_t used)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = 0; j < used; ++j)
            assert(lots[i].building_id != ids[j]);
}

static void five_zones(struct zcontract_digest *digest)
{
    zcd_district city[5];
    uint64_t ids[5 * LOT_CAP];
    size_t used = 0;
    for (unsigned i = 0; i < 5; ++i) {
        double x = ((double)i - 2) * 256;
        zcd_bounds b = {x, -256, x + 256, 0};
        zcd_parcel lots[LOT_CAP], repeated[LOT_CAP];
        zcd_district again;
        assert(zcd_generate_district(world_seed, i, b, (zcd_zone)i, flat, NULL,
                                     lots, LOT_CAP, &city[i]) == ZCONTRACT_OK);
        assert(zcd_generate_district(world_seed, i, b, (zcd_zone)i, flat, NULL,
                                     repeated, LOT_CAP, &again) == ZCONTRACT_OK);
        assert(city[i].parcel_count == again.parcel_count && city[i].block_count == 16);
        assert_parcels(lots, city[i]);
        assert_cross_ids(lots, city[i].parcel_count, ids, used);
        assert(lots[0].use == (i == ZCD_PARK ? ZCD_PAVILION : ZCD_PLAZA));
        if (i) assert_connectors(city[i - 1].arterials_z, city[i].arterials_z);
        digest_word(digest, city[i].parcel_count);
        digest_word(digest, city[i].building_count);
        for (size_t j = 0; j < city[i].parcel_count; ++j) {
            assert(lots[j].building_id == repeated[j].building_id);
            ids[used++] = lots[j].building_id;
            digest_parcel(digest, lots[j]);
        }
    }
    assert(city[0].mean_building_height_m > city[1].mean_building_height_m);
    assert(city[1].mean_building_height_m > city[2].mean_building_height_m);
    assert(city[2].mean_building_height_m > city[4].mean_building_height_m);
    assert(city[0].lot_coverage > city[2].lot_coverage);
    assert(city[4].building_count == 1);
}

static void terrain_and_seam(void)
{
    zcd_parcel lots[LOT_CAP], sloped[LOT_CAP];
    zcd_district base, hillside, north;
    zcd_bounds b = {15737.25, 1003.5, 15993.25, 1259.5};
    size_t count;
    assert(zcd_count_parcels(b, ZCD_RESIDENTIAL, &count) == ZCONTRACT_OK);
    assert(zcd_generate_district(world_seed, 71, b, ZCD_RESIDENTIAL, flat, NULL,
                                 lots, count, &base) == ZCONTRACT_OK);
    assert(count == base.parcel_count);
    assert_parcels(lots, base);
    assert(zcd_generate_district(world_seed, 71, b, ZCD_RESIDENTIAL, steep, NULL,
                                 sloped, count, &hillside) == ZCONTRACT_OK);
    assert(hillside.building_count == 0 && hillside.lot_coverage == 0);
    for (size_t i = 0; i < count; ++i) assert(sloped[i].building_id == lots[i].building_id);
    b.max_z = b.min_z;
    b.min_z -= 256;
    assert(zcd_generate_district(world_seed, 72, b, ZCD_INDUSTRIAL, flat, NULL,
                                 lots, LOT_CAP, &north) == ZCONTRACT_OK);
    assert_connectors(base.arterials_x, north.arterials_x);
    b = (zcd_bounds){-320, 0, nextafter(-64.0, INFINITY), 256};
    assert(zcd_generate_district(world_seed, 73, b, ZCD_PARK, flat, NULL,
                                 lots, LOT_CAP, &north) == ZCONTRACT_OK);
    assert(north.arterials_x.count == 3 && north.arterials_x.first_m == -320);
    b.min_x = b.max_x;
    b.max_x = 128;
    assert(zcd_generate_district(world_seed, 74, b, ZCD_PARK, flat, NULL,
                                 lots, LOT_CAP, &north) == ZCONTRACT_OK);
    assert(north.arterials_x.count == 1 && north.arterials_x.first_m == 64);
}

static void build_catalog(zcd_stream_district *catalog)
{
    zcd_parcel lots[LOT_CAP];
    for (unsigned i = 0; i < DISTRICTS; ++i) {
        double x = (i % 4) * CITY_PITCH, z = (i / 4) * CITY_PITCH;
        assert(zcd_generate_district(world_seed, i, (zcd_bounds){x, z, x + 256, z + 256},
                                     (zcd_zone)(i % 5), flat, NULL, lots, LOT_CAP,
                                     &catalog[i].district) == ZCONTRACT_OK);
        catalog[i].previous = ZCD_UNLOADED;
    }
}

static void streaming_sweep(struct zcontract_digest *digest)
{
    zcd_stream_district catalog[DISTRICTS];
    zcd_residency rows[DISTRICTS];
    zcd_stream_limits limits = {120, 1.27 * CITY_PITCH, 2.5 * CITY_PITCH, 8};
    build_catalog(catalog);
    for (unsigned step = 0; step < 4; ++step) {
        struct zcontract_vec3d camera = {128 + step * CITY_PITCH, 0, 128};
        zcd_stream_summary sum;
        assert(zcd_plan_streaming(catalog, DISTRICTS, camera, limits,
                                   rows, DISTRICTS, &sum) == ZCONTRACT_OK);
        assert(rows[step].lod == ZCD_DETAIL_INTERIORS);
        assert(rows[step + 4].lod == ZCD_EXTERIOR_PARCELS);
        assert(rows[step + 8].lod == ZCD_SKYLINE_IMPOSTOR);
        assert(rows[step + 12].lod == ZCD_UNLOADED);
        size_t loaded = 0, parcels = 0, buildings = 0, impostors = 0;
        for (size_t i = 0; i < DISTRICTS; ++i) {
            assert(rows[i].district_index == i);
            loaded += rows[i].lod != ZCD_UNLOADED;
            impostors += rows[i].lod == ZCD_SKYLINE_IMPOSTOR;
            if (rows[i].lod <= ZCD_EXTERIOR_PARCELS) {
                parcels += catalog[i].district.parcel_count;
                buildings += catalog[i].district.building_count;
            }
            catalog[i].previous = rows[i].lod;
            digest_word(digest, rows[i].lod);
        }
        assert(sum.resident_districts == loaded && loaded == limits.max_loaded);
        assert(sum.resident_parcels == parcels && sum.resident_buildings == buildings);
        assert(sum.resident_impostors == impostors);
    }
}

static void hysteresis(void)
{
    zcd_stream_district catalog[DISTRICTS];
    zcd_residency row;
    zcd_stream_summary sum;
    const zcd_stream_limits limits = {100, 200, 400, 1};
    const struct { double distance; zcd_lod lod; } trace[] = {
        {99, ZCD_DETAIL_INTERIORS}, {104, ZCD_DETAIL_INTERIORS},
        {98, ZCD_DETAIL_INTERIORS}, {109, ZCD_DETAIL_INTERIORS},
        {111, ZCD_EXTERIOR_PARCELS}, {102, ZCD_EXTERIOR_PARCELS},
        {211, ZCD_EXTERIOR_PARCELS}, {221, ZCD_SKYLINE_IMPOSTOR},
        {435, ZCD_SKYLINE_IMPOSTOR}, {441, ZCD_UNLOADED}, {411, ZCD_UNLOADED},
    };
    build_catalog(catalog);
    for (size_t i = 0; i < sizeof trace / sizeof *trace; ++i) {
        struct zcontract_vec3d camera = {128 + trace[i].distance, 0, 128};
        assert(zcd_plan_streaming(catalog, 1, camera, limits, &row, 1, &sum) == ZCONTRACT_OK);
        assert(row.distance_m == trace[i].distance && row.lod == trace[i].lod);
        catalog[0].previous = row.lod;
    }
}

static void budget_priority(void)
{
    zcd_stream_district catalog[DISTRICTS];
    zcd_residency rows[3];
    zcd_stream_summary sum;
    struct zcontract_vec3d camera = {128 + CITY_PITCH / 2, 0, 128};
    zcd_stream_limits limits = {100, CITY_PITCH, 2 * CITY_PITCH, 1};
    build_catalog(catalog);
    catalog[0].district.district_id = 100;
    assert(zcd_plan_streaming(catalog, 3, camera, limits, rows, 3, &sum) == ZCONTRACT_OK);
    assert(rows[0].lod == ZCD_UNLOADED && rows[1].lod == ZCD_EXTERIOR_PARCELS);
    assert(rows[2].lod == ZCD_UNLOADED && sum.resident_districts == 1);
    /* Finer tier survives over a nearer coarser skyline district. */
    catalog[0].previous = ZCD_UNLOADED;
    catalog[1].previous = ZCD_EXTERIOR_PARCELS;
    zcd_stream_limits tier_lim = {100, CITY_PITCH / 2.0 - 50.0, 2 * CITY_PITCH, 1};
    struct zcontract_vec3d tier_cam = {128 + CITY_PITCH / 2.0 - 20.0, 0, 128};
    assert(zcd_plan_streaming(catalog, 2, tier_cam, tier_lim, rows, 2, &sum) == ZCONTRACT_OK);
    assert(rows[0].distance_m < rows[1].distance_m && rows[0].lod == ZCD_UNLOADED);
    assert(rows[1].lod == ZCD_EXTERIOR_PARCELS && sum.resident_districts == 1);
    limits.max_loaded = 0;
    assert(zcd_plan_streaming(catalog, 3, camera, limits, rows, 3, &sum) == ZCONTRACT_OK);
    assert(sum.resident_districts == 0 && rows[1].lod == ZCD_UNLOADED);
}

static void invalid_generation(void)
{
    const zcd_bounds valid = {0, 0, 256, 256};
    const struct {
        zcd_bounds b;
        zcd_zone zone;
        zcd_terrain_slope_cb sampler;
        size_t capacity;
        enum zcontract_err error;
    } cases[] = {
        {{NAN, 0, 256, 256}, ZCD_PARK, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {{0, 0, INFINITY, 256}, ZCD_PARK, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {{0, 200, 256, 128}, ZCD_PARK, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {{0, 0, 127, 256}, ZCD_PARK, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {{-DBL_MAX, 0, DBL_MAX, 256}, ZCD_PARK, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {valid, (zcd_zone)-1, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {valid, (zcd_zone)5, flat, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {valid, ZCD_PARK, NULL, LOT_CAP, ZCONTRACT_INVALID_ARG},
        {valid, ZCD_PARK, flat, 31, ZCONTRACT_CAPACITY},
    };
    zcd_parcel lots[LOT_CAP];
    unsigned char old_lots[sizeof lots], old_district[sizeof(zcd_district)];
    zcd_district district;
    memset(lots, 0xa5, sizeof lots);
    memset(&district, 0x5a, sizeof district);
    memcpy(old_lots, lots, sizeof lots);
    memcpy(old_district, &district, sizeof district);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        assert(zcd_generate_district(world_seed, 0, cases[i].b, cases[i].zone,
                                     cases[i].sampler, NULL, lots, cases[i].capacity, &district)
                == cases[i].error);
    }
    assert(zcd_generate_district(world_seed, 0, valid, ZCD_PARK, flat, NULL,
                                 NULL, LOT_CAP, &district) == ZCONTRACT_INVALID_ARG);
    assert(zcd_generate_district(world_seed, 0, valid, ZCD_PARK, flat, NULL,
                                 lots, LOT_CAP, NULL) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(lots, old_lots, sizeof lots) == 0);
    assert(memcmp(&district, old_district, sizeof district) == 0);
}

static void invalid_streaming(void)
{
    const struct zcontract_vec3d camera = {0, 0, 0};
    const zcd_stream_limits limits = {1, 2, 3, 1};
    const struct {
        struct zcontract_vec3d camera;
        zcd_stream_limits limits;
        size_t capacity;
        enum zcontract_err error;
    } cases[] = {
        {{NAN, 0, 0}, limits, 1, ZCONTRACT_INVALID_ARG},
        {{0, INFINITY, 0}, limits, 1, ZCONTRACT_INVALID_ARG},
        {{0, 0, -INFINITY}, limits, 1, ZCONTRACT_INVALID_ARG},
        {{DBL_MAX, DBL_MAX, 0}, limits, 1, ZCONTRACT_OVERFLOW},
        {camera, {NAN, 2, 3, 1}, 1, ZCONTRACT_INVALID_ARG},
        {camera, {1, INFINITY, 3, 1}, 1, ZCONTRACT_INVALID_ARG},
        {camera, {1, 2, INFINITY, 1}, 1, ZCONTRACT_INVALID_ARG},
        {camera, {0, 2, 3, 1}, 1, ZCONTRACT_INVALID_ARG},
        {camera, {1, 3, 2, 1}, 1, ZCONTRACT_INVALID_ARG},
        {camera, {1, 2, 2, 1}, 1, ZCONTRACT_INVALID_ARG},
        {camera, limits, 0, ZCONTRACT_CAPACITY},
    };
    zcd_stream_district catalog[DISTRICTS];
    zcd_residency row;
    zcd_stream_summary sum;
    unsigned char old_row[sizeof row], old_sum[sizeof sum];
    build_catalog(catalog);
    memset(&row, 0xa5, sizeof row);
    memset(&sum, 0x5a, sizeof sum);
    memcpy(old_row, &row, sizeof row);
    memcpy(old_sum, &sum, sizeof sum);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        assert(zcd_plan_streaming(catalog, 1, cases[i].camera, cases[i].limits,
                                   &row, cases[i].capacity, &sum) == cases[i].error);
    }
    assert(zcd_plan_streaming(NULL, 1, camera, limits, &row, 1, &sum) == ZCONTRACT_INVALID_ARG);
    assert(zcd_plan_streaming(catalog, 1, camera, limits, NULL, 1, &sum) == ZCONTRACT_INVALID_ARG);
    assert(zcd_plan_streaming(catalog, 1, camera, limits, &row, 1, NULL) == ZCONTRACT_INVALID_ARG);
    catalog[1].previous = (zcd_lod)4;
    assert(zcd_plan_streaming(catalog + 1, 1, camera, limits, &row, 1, &sum) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&row, old_row, sizeof row) == 0);
    assert(memcmp(&sum, old_sum, sizeof sum) == 0);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    five_zones(&digest);
    terrain_and_seam();
    streaming_sweep(&digest);
    hysteresis();
    budget_priority();
    invalid_generation();
    invalid_streaming();
    uint64_t golden = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", golden);
    assert(golden == UINT64_C(0xc46ffacb1768e56f));
    return 0;
}

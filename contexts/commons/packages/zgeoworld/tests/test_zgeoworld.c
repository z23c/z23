/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeoworld/zgeoworld.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "test_refs.h"

static const double pi = 3.1415926535897932384626433832795;

/* Hash fixed-width quantized results in little-endian order. */
static void fold(struct zcontract_digest *digest, int64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)((uint64_t)value >> (8 * i));
    assert(zcontract_digest_update(digest, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static double bearing_error(double first, double second)
{
    return fabs(remainder(first - second, 2.0 * pi));
}

static void round_trip(struct zcontract_digest *digest)
{
    static const struct zgw_geodetic locations[] = {
        {0.0, 0.0, 0.0},
        {51.5074, -0.1278, 12000.0},
        {40.7128, -74.0060, 10.0},
        {35.6762, 139.6503, 40.0},
        {-33.8688, 151.2093, 15.0},
        {-34.6037, -58.3816, 25.0},
        {-1.2921, 36.8219, 1795.0},
        {90.0, 45.0, 50000.0},
        {-90.0, -65.0, 0.0},
        {-89.999999, 180.0, 50000.0},
        {0.0, -180.0, 50000.0},
    };
    for (size_t i = 0; i < sizeof(locations) / sizeof(locations[0]); ++i) {
        struct zcontract_vec3d ecef, restored;
        struct zgw_geodetic point;
        assert(zgw_geodetic_to_ecef(locations[i], &ecef));
        assert(zgw_ecef_to_geodetic(ecef, &point));
        assert(fabs(point.alt_m - locations[i].alt_m) < 1e-6);
        if (fabs(locations[i].lat_deg) == 90.0) {
            assert(point.lon_deg == 0.0);
            assert(fabs(point.lat_deg - locations[i].lat_deg) < 1e-12);
        }
        assert(zgw_geodetic_to_ecef(point, &restored));
        assert(hypot(hypot(restored.x - ecef.x, restored.y - ecef.y),
                     restored.z - ecef.z) < 1e-6);
        fold(digest, llround(ecef.x * 100.0));
        fold(digest, llround(ecef.y * 100.0));
        fold(digest, llround(ecef.z * 100.0));
    }
    struct zcontract_vec3d equator;
    assert(zgw_geodetic_to_ecef(locations[0], &equator));
    assert(equator.x == 6378137.0 && equator.y == 0.0 && equator.z == 0.0);
}

static void route_round_trip(struct zcontract_digest *digest)
{
    const struct zgw_geodetic starts[] = {
        {51.5074, -0.1278, 12000.0}, {-33.8688, 151.2093, 0.0},
        {0.0, 179.9, 0.0}, {90.0, -64.0, 0.0}, {-90.0, 120.0, 0.0},
    };
    for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); ++i) {
        double heading = 0.42 + i * 1.13;
        double final_azimuth;
        struct zgw_geodetic end;
        struct zgw_geodesic inverse;
        assert(zgw_geodesic_direct(starts[i], heading, 5000000.0, &end, &final_azimuth));
        assert(end.alt_m == starts[i].alt_m);
        assert(zgw_geodesic_inverse(starts[i], end, &inverse));
        assert(fabs(inverse.distance_m - 5000000.0) < 0.0005);
        assert(bearing_error(inverse.forward_azimuth_rad, heading) < 1e-7);
        assert(bearing_error(inverse.final_azimuth_rad, final_azimuth) < 1e-7);
        fold(digest, llround(end.lat_deg * 1e6));
        fold(digest, llround(end.lon_deg * 1e6));
        fold(digest, llround(final_azimuth * 1e6));
    }
}

static void geodesic_edges(void)
{
    struct zgw_geodesic route;
    struct zgw_geodetic end;
    double final;
    assert(zgw_geodesic_inverse((struct zgw_geodetic){45, 0, 0},
                                (struct zgw_geodetic){45.00000001, 1e-8, 0}, &route));
    double expected = hypot(6367381.81562, 4517590.87885) * pi / 180.0 * 1e-8;
    assert(fabs(route.distance_m - expected) < 5e-9);

    const struct zgw_geodetic start = {-30, 0, 0};
    const struct zgw_geodetic target = {30.00000001, 179.9, 0};
    assert(zgw_geodesic_inverse(start, target, &route));
    assert(zgw_geodesic_direct(start, route.forward_azimuth_rad, route.distance_m, &end, &final));
    assert(fabs(end.lat_deg - target.lat_deg) < 1e-9);
    assert(fabs(end.lon_deg - target.lon_deg) < 1e-9);
    assert(bearing_error(final, route.final_azimuth_rad) < 1e-9);

    assert(zgw_geodesic_direct((struct zgw_geodetic){0, 10, 0}, pi / 2,
                               3 * pi * 6378137.0, &end, &final));
    assert(fabs(end.lat_deg) < 1e-9 && fabs(end.lon_deg + 170.0) < 1e-9);
}

static void geodesic_answers(struct zcontract_digest *digest)
{
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); ++i) {
        struct zgw_geodesic result;
        assert(zgw_geodesic_inverse(routes[i].start, routes[i].end, &result));
        assert(fabs(result.distance_m - routes[i].distance) < 1e-6);
        assert(bearing_error(result.forward_azimuth_rad, routes[i].forward * pi / 180) < 1e-10);
        assert(bearing_error(result.final_azimuth_rad, routes[i].final * pi / 180) < 1e-10);
        fold(digest, llround(result.distance_m * 100.0));
    }
}

static void tile_answers(struct zcontract_digest *digest, enum zgw_projection projection)
{
    struct zgw_tile west, east, wrapped, parent, children[4];
    assert(zgw_tile_for_geodetic(projection, 0.0, -180.0, 8, &west));
    assert(zgw_tile_for_geodetic(projection, 0.0, 180.0, 8, &wrapped));
    assert(west.level == wrapped.level && west.tx == wrapped.tx && west.ty == wrapped.ty);
    assert(zgw_tile_neighbor(west, -1, 0, &east));
    assert(east.tx == 255 && east.ty == 128);
    assert(zgw_tile_neighbor(east, 1, 0, &wrapped));
    assert(wrapped.tx == 0 && wrapped.ty == 128);
    assert(zgw_tile_parent(east, &parent));
    assert(zgw_tile_children(parent, children, 4));
    assert(children[1].tx == east.tx && children[1].ty == east.ty);

    struct zgw_bounds bounds;
    double gsd;
    assert(zgw_tile_bounds(projection, west, &bounds));
    assert(bounds.west_deg == -180.0 && bounds.east_deg == -178.59375);
    assert(bounds.north_deg == 0.0);
    assert(zgw_tile_gsd(projection, west, 0.0, 256, &gsd));
    assert(fabs(gsd - 2.0 * pi * 6378137.0 / 65536.0) < 1e-10);
    assert(zgw_tile_gsd(projection, west, 90.0, 256, &gsd) && gsd == 0.0);
    fold(digest, east.tx);
    fold(digest, llround(bounds.south_deg * 1e7));
}

static void elevation_answers(struct zcontract_digest *digest)
{
    const double coarse[] = {21, 21, 21, 30, 30, 30, 42, 42, 42};
    const double fine[] = {1000, 1100, 1200, 900, 1000, 1100, 800, 900, 1000};
    struct zgw_dem_tile slots[2] = {0};
    struct zgw_dem mosaic = {ZGW_PLATE_CARREE, slots, 0, 2};
    struct zgw_tile peak = {16, 32768, 32768};
    assert(zgw_dem_register(&mosaic, (struct zgw_dem_tile){{0, 0, 0}, 3, 3, coarse, 9}));
    assert(zgw_dem_register(&mosaic, (struct zgw_dem_tile){peak, 3, 3, fine, 9}));
    struct zgw_bounds b;
    assert(zgw_tile_bounds(mosaic.projection, peak, &b));
    double lat = (b.north_deg + b.south_deg) * 0.5;
    double lon = b.west_deg + (b.east_deg - b.west_deg) * 0.625;
    double h, spacing;
    struct zcontract_vec3d normal;
    assert(zgw_dem_sample(&mosaic, lat, lon, &h, &normal));
    assert(fabs(h - 1025.0) < 1e-9);
    assert(zgw_tile_gsd(mosaic.projection, peak, lat, 2, &spacing));
    assert(fabs(normal.x / normal.z + 100.0 / spacing) < 1e-9);
    assert(normal.y < normal.x && normal.x < 0.0 && normal.z > 0.0);
    assert(fabs(hypot(hypot(normal.x, normal.y), normal.z) - 1.0) < 1e-12);
    fold(digest, llround(h * 1000.0));
    fold(digest, llround(normal.y * 1e6));
    assert(zgw_dem_sample(&mosaic, -45.0, -180.0, &h, &normal));
    assert(h == 36.0 && normal.x == 0.0 && normal.y > 0.0);
    assert(zgw_dem_sample(&mosaic, -45.0, 180.0, &h, &normal));
    assert(h == 36.0);
    fold(digest, llround(h * 1000.0));
}

static void invalid_geodetics(void)
{
    const struct zgw_geodetic bad[] = {
        {95, 0, 0}, {NAN, 0, 0}, {0, INFINITY, 0},
        {0, 181, 0}, {0, 0, NAN}, {0, 0, -INFINITY},
    };
    const struct zgw_geodetic good = {0, 0, 0};
    struct zcontract_vec3d vec = {1, 2, 3}, saved_vec;
    struct zgw_geodesic route = {4, 5, 6}, saved_route;
    struct zgw_geodetic point = {7, 8, 9}, saved_point;
    memcpy(&saved_vec, &vec, sizeof(vec));
    memcpy(&saved_route, &route, sizeof(route));
    memcpy(&saved_point, &point, sizeof(point));
    double azimuth = 8;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        assert(!zgw_geodetic_to_ecef(bad[i], &vec));
        assert(!zgw_geodesic_inverse(good, bad[i], &route));
        assert(!zgw_geodesic_direct(bad[i], 0, 0, &point, &azimuth));
    }
    assert(!zgw_geodetic_to_ecef(good, NULL));
    assert(!zgw_ecef_to_geodetic((struct zcontract_vec3d){NAN, 0, 0}, &point));
    assert(!zgw_ecef_to_geodetic(vec, NULL));
    assert(!zgw_geodesic_inverse(good, good, NULL));
    assert(!zgw_geodesic_direct(good, NAN, 0, &point, &azimuth));
    assert(!zgw_geodesic_direct(good, 0, INFINITY, &point, &azimuth));
    assert(!zgw_geodesic_direct(good, 0, 0, NULL, &azimuth));
    assert(!zgw_geodesic_direct(good, 0, 0, &point, NULL));
    assert(memcmp(&vec, &saved_vec, sizeof(vec)) == 0);
    assert(memcmp(&route, &saved_route, sizeof(route)) == 0);
    assert(memcmp(&point, &saved_point, sizeof(point)) == 0);
    assert(azimuth == 8);
}

static void mercator_elevation_answers(struct zcontract_digest *digest)
{
    const double data[] = {100, 140, 180, 260};
    struct zgw_dem_tile slots[1];
    struct zgw_dem mosaic = {ZGW_MERCATOR, slots, 0, 1};
    assert(zgw_dem_register(&mosaic, (struct zgw_dem_tile){{0, 0, 0}, 2, 2, data, 4}));

    /* One quarter from the north edge and three eighths from the west. */
    const double latitude = 66.51326044311186;
    double height;
    struct zcontract_vec3d normal;
    assert(zgw_dem_sample(&mosaic, latitude, -45.0, &height, &normal));
    assert(fabs(height - 138.75) < 1e-9);
    assert(normal.x < 0.0 && normal.y > 0.0 && normal.z > 0.0);
    assert(fabs(hypot(hypot(normal.x, normal.y), normal.z) - 1.0) < 1e-12);
    fold(digest, llround(height * 1000.0));

    double saved_height = height;
    struct zcontract_vec3d saved_normal;
    memcpy(&saved_normal, &normal, sizeof(normal));
    assert(!zgw_dem_sample(&mosaic, 85.052, -45.0, &height, &normal));
    assert(height == saved_height && memcmp(&normal, &saved_normal, sizeof(normal)) == 0);
    assert(!zgw_dem_sample(&mosaic, -85.052, -45.0, &height, &normal));
    assert(height == saved_height && memcmp(&normal, &saved_normal, sizeof(normal)) == 0);
}

static void invalid_tiles(void)
{
    struct zgw_tile out[4] = {{5, 6, 7}}, saved[4];
    memcpy(saved, out, sizeof(out));
    const struct { double lat, lon; unsigned level; } bad[] = {
        {95, 0, 0}, {0, NAN, 0}, {0, 181, 0}, {0, 0, 21},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(!zgw_tile_for_geodetic(ZGW_PLATE_CARREE, bad[i].lat, bad[i].lon, bad[i].level, out));
    assert(!zgw_tile_for_geodetic(ZGW_MERCATOR, 0, 0, 0, NULL));
    assert(!zgw_tile_children((struct zgw_tile){3, 2, 1}, out, 3));
    assert(!zgw_tile_neighbor((struct zgw_tile){1, 0, 0}, 0, -1, out));
    assert(memcmp(saved, out, sizeof(out)) == 0);
}

static void invalid_mosaic(void)
{
    const double data[] = {3, 4, 5, 6};
    struct zgw_dem_tile slots[1] = {0};
    struct zgw_dem mosaic = {ZGW_PLATE_CARREE, slots, 0, 1};
    const struct zgw_dem_tile tile = {{0, 0, 0}, 2, 2, data, 4};
    const struct zgw_dem_tile bad[] = {
        {{0, 0, 0}, 2, 2, data, 3},
        {{0, 0, 0}, 2, 2, NULL, 4},
        {{17, 0, 0}, 2, 2, data, 4},
    };
    unsigned char saved[sizeof(slots)];
    memcpy(saved, slots, sizeof(saved));
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(!zgw_dem_register(&mosaic, bad[i]));
    assert(!zgw_dem_register(NULL, tile));
    assert(mosaic.count == 0 && memcmp(saved, slots, sizeof(saved)) == 0);

    assert(zgw_dem_register(&mosaic, tile));
    memcpy(saved, slots, sizeof(saved));
    const double with_nan[] = {3, 4, 5, NAN};
    assert(!zgw_dem_register(&mosaic, (struct zgw_dem_tile){{0, 0, 0}, 2, 2, with_nan, 4}));
    assert(mosaic.count == 1 && memcmp(saved, slots, sizeof(saved)) == 0);
    assert(!zgw_dem_register(&mosaic, (struct zgw_dem_tile){{1, 0, 0}, 2, 2, data, 4}));
    assert(mosaic.count == 1 && memcmp(saved, slots, sizeof(saved)) == 0);
    double height = 19;
    struct zcontract_vec3d normal = {1, 2, 3}, before;
    memcpy(&before, &normal, sizeof(before));
    assert(!zgw_dem_sample(&mosaic, 95, 0, &height, &normal));
    assert(!zgw_dem_sample(&mosaic, 0, NAN, &height, &normal));
    assert(!zgw_dem_sample(&mosaic, 0, 181, &height, &normal));
    assert(!zgw_dem_sample(&mosaic, 0, 0, &height, NULL));
    assert(!zgw_dem_sample(NULL, 0, 0, &height, &normal));
    assert(height == 19 && memcmp(&normal, &before, sizeof(normal)) == 0);
}

static void replace_elevation_answer(struct zcontract_digest *digest)
{
    const double original[] = {3, 4, 5, 6};
    const double replacement[] = {10, 20, 30, 40};
    struct zgw_dem_tile slots[1];
    struct zgw_dem mosaic = {ZGW_PLATE_CARREE, slots, 0, 1};
    const struct zgw_tile key = {0, 0, 0};
    assert(zgw_dem_register(&mosaic, (struct zgw_dem_tile){key, 2, 2, original, 4}));
    assert(zgw_dem_register(&mosaic, (struct zgw_dem_tile){key, 2, 2, replacement, 4}));
    assert(mosaic.count == 1 && slots[0].samples_m == replacement);

    double height;
    struct zcontract_vec3d normal;
    assert(zgw_dem_sample(&mosaic, 0.0, 0.0, &height, &normal));
    assert(height == 25.0);
    fold(digest, llround(height * 1000.0));
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    round_trip(&digest);
    route_round_trip(&digest);
    geodesic_answers(&digest);
    geodesic_edges();
    tile_answers(&digest, ZGW_PLATE_CARREE);
    tile_answers(&digest, ZGW_MERCATOR);
    elevation_answers(&digest);
    mercator_elevation_answers(&digest);
    replace_elevation_answer(&digest);
    invalid_geodetics();
    invalid_tiles();
    invalid_mosaic();
    uint64_t result = zcontract_digest_finish(&digest);
    assert(result == UINT64_C(0xdbc2a983aefa4786));
    printf("%016" PRIx64 "\n", result);
    return 0;
}

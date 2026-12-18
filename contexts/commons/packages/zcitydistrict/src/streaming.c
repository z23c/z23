/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "district_internal.h"
#include <float.h>
#include <math.h>

static bool stream_args_valid(struct zcontract_vec3d camera, zcd_stream_limits limits)
{
    return isfinite(camera.x) && isfinite(camera.y) && isfinite(camera.z) &&
           isfinite(limits.near_m) && isfinite(limits.mid_m) && isfinite(limits.far_m) &&
           limits.near_m > 0.0 && limits.near_m < limits.mid_m && limits.mid_m < limits.far_m;
}

static double distance_to(zcd_bounds b, struct zcontract_vec3d camera)
{
    double dx = camera.x - (b.min_x + b.max_x) / 2;
    double dz = camera.z - (b.min_z + b.max_z) / 2;
    return hypot(hypot(dx, dz), camera.y);
}

static enum zcontract_err check_districts(const zcd_stream_district *districts, size_t count,
                                          struct zcontract_vec3d camera)
{
    bool extreme = fabs(camera.x) > DBL_MAX / 4 || fabs(camera.y) > DBL_MAX / 4 ||
                   fabs(camera.z) > DBL_MAX / 4;
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        const zcd_district *district = &districts[i].district;
        if (!zcd_bounds_valid(district->bounds) || (unsigned)district->zone > ZCD_PARK ||
            (unsigned)districts[i].previous > ZCD_UNLOADED ||
            district->building_count > district->parcel_count)
            return ZCONTRACT_INVALID_ARG;
        if (district->parcel_count > SIZE_MAX - total) return ZCONTRACT_OVERFLOW;
        if (extreme && !isfinite(distance_to(district->bounds, camera))) return ZCONTRACT_OVERFLOW;
        total += district->parcel_count;
    }
    return ZCONTRACT_OK;
}

static bool within(double distance, double radius, bool held)
{
    return distance <= radius || (held && distance - radius <= radius / 10.0);
}

static zcd_lod choose_lod(double d, zcd_stream_limits limits, zcd_lod previous)
{
    if (within(d, limits.near_m, previous == ZCD_DETAIL_INTERIORS)) return ZCD_DETAIL_INTERIORS;
    if (within(d, limits.mid_m, previous <= ZCD_EXTERIOR_PARCELS)) return ZCD_EXTERIOR_PARCELS;
    if (within(d, limits.far_m, previous <= ZCD_SKYLINE_IMPOSTOR)) return ZCD_SKYLINE_IMPOSTOR;
    return ZCD_UNLOADED;
}

static bool lower_priority(zcd_residency a, zcd_residency b, const zcd_stream_district *districts)
{
    if (a.lod != b.lod) return a.lod > b.lod;
    if (a.distance_m != b.distance_m) return a.distance_m > b.distance_m;
    uint32_t id_a = districts[a.district_index].district.district_id;
    uint32_t id_b = districts[b.district_index].district.district_id;
    if (id_a != id_b) return id_a > id_b;
    return a.district_index > b.district_index;
}

static void swap(zcd_residency *a, zcd_residency *b)
{
    zcd_residency temp = *a;
    *a = *b;
    *b = temp;
}

static void sift(zcd_residency *rows, size_t root, size_t length,
                 const zcd_stream_district *districts)
{
    while (root < length / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < length && lower_priority(rows[child + 1], rows[child], districts))
            ++child;
        if (!lower_priority(rows[child], rows[root], districts)) break;
        swap(&rows[child], &rows[root]);
        root = child;
    }
}

/* Evict worst candidates first, using the output as the heap. */
static void trim(zcd_residency *rows, size_t count, size_t excess,
                 const zcd_stream_district *districts)
{
    for (size_t i = count / 2; i > 0; --i) sift(rows, i - 1, count, districts);
    size_t remaining = count;
    while (excess > 0) {
        --remaining;
        swap(&rows[0], &rows[remaining]);
        excess -= rows[remaining].lod != ZCD_UNLOADED;
        rows[remaining].lod = ZCD_UNLOADED;
        sift(rows, 0, remaining, districts);
    }
    for (size_t i = 0; i < count; ++i) {
        while (rows[i].district_index != i) swap(&rows[i], &rows[rows[i].district_index]);
    }
}

static zcd_stream_summary summarize(const zcd_stream_district *districts,
                                     const zcd_residency *rows, size_t count)
{
    zcd_stream_summary sum = {0};
    for (size_t i = 0; i < count; ++i) {
        if (rows[i].lod == ZCD_UNLOADED) continue;
        ++sum.resident_districts;
        if (rows[i].lod == ZCD_SKYLINE_IMPOSTOR) {
            ++sum.resident_impostors;
            continue;
        }
        sum.resident_parcels += districts[i].district.parcel_count;
        sum.resident_buildings += districts[i].district.building_count;
    }
    return sum;
}

enum zcontract_err zcd_plan_streaming(const zcd_stream_district *districts, size_t count,
                                      struct zcontract_vec3d camera, zcd_stream_limits limits,
                                      zcd_residency *rows, size_t capacity, zcd_stream_summary *out)
{
    if (!districts || !rows || !out || !stream_args_valid(camera, limits))
        return ZCONTRACT_INVALID_ARG;
    if (capacity < count) return ZCONTRACT_CAPACITY;
    enum zcontract_err error = check_districts(districts, count, camera);
    if (error != ZCONTRACT_OK) return error;

    size_t loaded = 0;
    for (size_t i = 0; i < count; ++i) {
        double distance = distance_to(districts[i].district.bounds, camera);
        zcd_lod lod = choose_lod(distance, limits, districts[i].previous);
        rows[i] = (zcd_residency){i, distance, lod};
        loaded += lod != ZCD_UNLOADED;
    }
    if (loaded > limits.max_loaded) trim(rows, count, loaded - limits.max_loaded, districts);
    *out = summarize(districts, rows, count);
    return ZCONTRACT_OK;
}

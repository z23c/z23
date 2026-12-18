/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "district_internal.h"
#include <math.h>

typedef struct interval { double min, max; } interval;

typedef struct zone_profile {
    unsigned lots_per_front, min_floors, max_floors;
    double setback_m, floor_height_m, max_grade;
    zcd_roof roof;
} zone_profile;

static const zone_profile profiles[] = {
    [ZCD_DOWNTOWN]    = {2, 8, 32, 1.5, 3.5, 0.18, ZCD_ROOF_STEPPED},
    [ZCD_COMMERCIAL]  = {2, 3,  8, 2.0, 3.5, 0.15, ZCD_ROOF_FLAT},
    [ZCD_RESIDENTIAL] = {3, 1,  3, 2.5, 3.0, 0.25, ZCD_ROOF_GABLE},
    [ZCD_INDUSTRIAL]  = {1, 1,  2, 2.0, 5.0, 0.10, ZCD_ROOF_FLAT},
    [ZCD_PARK]        = {1, 1,  1, 2.0, 2.8, 0.20, ZCD_ROOF_HIP},
};

static bool axis_valid(double min, double max)
{
    return isfinite(min) && isfinite(max) &&
           min >= -ZCD_WORLD_SPAN_M && max <= ZCD_WORLD_SPAN_M &&
           max - min >= ZCD_MIN_DISTRICT_SPAN_M && max - min <= ZCD_WORLD_SPAN_M;
}

bool zcd_bounds_valid(zcd_bounds b)
{
    return axis_valid(b.min_x, b.max_x) && axis_valid(b.min_z, b.max_z);
}

static double street_half_width(int index)
{
    return (index % 2 ? ZCD_ARTERIAL_WIDTH_M : ZCD_LOCAL_WIDTH_M) / 2.0;
}

static interval block_interval(double min, double max, int street)
{
    return (interval){
        fmax(min + ZCD_PERIMETER_INSET_M,
             street * ZCD_STREET_SPACING_M + street_half_width(street)),
        fmin(max - ZCD_PERIMETER_INSET_M,
             (street + 1) * ZCD_STREET_SPACING_M - street_half_width(street + 1))
    };
}

static size_t axis_blocks(double min, double max)
{
    size_t count = 0;
    for (int i = (int)floor(min / ZCD_STREET_SPACING_M);
         i * ZCD_STREET_SPACING_M < max; ++i) {
        interval cell = block_interval(min, max, i);
        count += cell.max - cell.min >= 24.0;
    }
    return count;
}

static int first_arterial(double edge)
{
    int band = (int)floor(edge / ZCD_ARTERIAL_SPACING_M);
    int center = band * ZCD_ARTERIAL_SPACING_M + ZCD_ARTERIAL_OFFSET_M;
    return edge <= center ? center : center + ZCD_ARTERIAL_SPACING_M;
}

static zcd_connectors connectors(double min, double max)
{
    int first = first_arterial(min);
    int end = first_arterial(max);
    return (zcd_connectors){first, (size_t)((end - first) / ZCD_ARTERIAL_SPACING_M)};
}

/* Each step is a permutation of 64-bit words. */
static uint64_t mix(uint64_t word)
{
    word = (word ^ (word >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    word = (word ^ (word >> 27)) * UINT64_C(0x94d049bb133111eb);
    return word ^ (word >> 31);
}

static double area(zcd_bounds b)
{
    return (b.max_x - b.min_x) * (b.max_z - b.min_z);
}

static zcd_bounds footprint(zcd_bounds lot, zcd_zone zone, double setback)
{
    if (zone == ZCD_PARK) {
        double x = lot.min_x + setback;
        double z = lot.min_z + setback;
        return (zcd_bounds){x, z, x + 6.0, z + 5.0};
    }

    double front_yard = zone == ZCD_RESIDENTIAL ? 4.0 : setback;
    return (zcd_bounds){lot.min_x + setback, lot.min_z + front_yard,
                        lot.max_x - setback, lot.max_z - front_yard};
}

static zcd_land_use parcel_use(zcd_zone zone, uint32_t index)
{
    if (zone == ZCD_PARK) return index == 0 ? ZCD_PAVILION : ZCD_OPEN_SPACE;
    if (index == 0) return ZCD_PLAZA;
    if (index == 1 && zone == ZCD_DOWNTOWN) return ZCD_LANDMARK;
    return ZCD_BUILDING;
}

static zcd_parcel make_parcel(const zcd_district *district, zcd_bounds lot,
                              zcd_frontage front, uint32_t index, uint64_t seed,
                              zcd_terrain_slope_cb sample, void *context)
{
    const zone_profile *profile = &profiles[district->zone];
    uint64_t key = ((uint64_t)district->district_id << 32) | index;
    zcd_parcel parcel = {
        .lot = lot, .footprint = {lot.min_x, lot.min_z, lot.min_x, lot.min_z},
        .building_id = mix(mix(seed) ^ key), .block_index = (uint32_t)district->block_count,
        .use = parcel_use(district->zone, index), .frontage = front, .has_frontage = true,
        .walking_path = district->zone == ZCD_PARK
    };
    if (parcel.use == ZCD_OPEN_SPACE || parcel.use == ZCD_PLAZA) return parcel;

    double grade = sample((lot.min_x + lot.max_x) / 2, (lot.min_z + lot.max_z) / 2, context);
    if (!isfinite(grade) || grade < 0.0 || grade > profile->max_grade) {
        parcel.use = ZCD_OPEN_SPACE;
        return parcel;
    }

    unsigned range = profile->max_floors - profile->min_floors + 1;
    parcel.floors = profile->min_floors + (unsigned)(mix(parcel.building_id) % range);
    if (parcel.use == ZCD_LANDMARK) parcel.floors = profile->max_floors;
    parcel.height_m = parcel.floors * profile->floor_height_m;
    parcel.footprint = footprint(lot, district->zone, profile->setback_m);
    parcel.coverage = area(parcel.footprint) / area(lot);
    parcel.roof = profile->roof;
    parcel.ground_floor_retail = district->zone == ZCD_COMMERCIAL;
    parcel.driveway = district->zone == ZCD_RESIDENTIAL;
    return parcel;
}

static void subdivide(zcd_district *district, zcd_parcel *parcels, interval x, interval z,
                       uint64_t seed, zcd_terrain_slope_cb sample, void *context,
                       double *built_area, double *lot_area)
{
    unsigned columns = profiles[district->zone].lots_per_front;
    double mid = (z.min + z.max) / 2;
    for (unsigned row = 0; row < 2; ++row) {
        double left = x.min;
        for (unsigned col = 0; col < columns; ++col) {
            double right = col + 1 == columns ? x.max :
                           x.min + (x.max - x.min) * (col + 1) / columns;
            zcd_bounds lot = {left, row == 0 ? z.min : mid, right, row == 0 ? mid : z.max};
            size_t index = district->parcel_count++;
            zcd_parcel parcel = make_parcel(district, lot, (zcd_frontage)row,
                                            (uint32_t)index, seed, sample, context);
            parcels[index] = parcel;
            district->building_count += parcel.floors != 0;
            district->mean_building_height_m += parcel.height_m;
            district->max_building_height_m = fmax(district->max_building_height_m, parcel.height_m);
            *built_area += area(parcel.footprint);
            *lot_area += area(lot);
            left = right;
        }
    }
    ++district->block_count;
}

enum zcontract_err zcd_count_parcels(zcd_bounds bounds, zcd_zone zone, size_t *out)
{
    if (!out || (unsigned)zone > ZCD_PARK || !zcd_bounds_valid(bounds))
        return ZCONTRACT_INVALID_ARG;
    size_t x = axis_blocks(bounds.min_x, bounds.max_x);
    size_t z = axis_blocks(bounds.min_z, bounds.max_z);
    size_t lots_per_block = 2 * profiles[zone].lots_per_front;
    if (x > SIZE_MAX / lots_per_block / z) return ZCONTRACT_OVERFLOW;
    *out = x * z * lots_per_block;
    return ZCONTRACT_OK;
}

enum zcontract_err zcd_generate_district(uint64_t seed, uint32_t id, zcd_bounds b,
                                        zcd_zone zone, zcd_terrain_slope_cb sample, void *context,
                                        zcd_parcel *parcels, size_t capacity, zcd_district *out)
{
    size_t count;
    if (!sample || !parcels || !out) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = zcd_count_parcels(b, zone, &count);
    if (error != ZCONTRACT_OK) return error;
    if (capacity < count) return ZCONTRACT_CAPACITY;

    zcd_district district = {
        .bounds = b, .district_id = id, .zone = zone,
        .arterials_x = connectors(b.min_x, b.max_x), .arterials_z = connectors(b.min_z, b.max_z),
    };
    double built_area = 0, lot_area = 0;
    for (int iz = (int)floor(b.min_z / ZCD_STREET_SPACING_M);
         iz * ZCD_STREET_SPACING_M < b.max_z; ++iz) {
        interval z = block_interval(b.min_z, b.max_z, iz);
        if (z.max - z.min < 24.0) continue;
        for (int ix = (int)floor(b.min_x / ZCD_STREET_SPACING_M);
             ix * ZCD_STREET_SPACING_M < b.max_x; ++ix) {
            interval x = block_interval(b.min_x, b.max_x, ix);
            if (x.max - x.min < 24.0) continue;
            subdivide(&district, parcels, x, z, seed, sample, context, &built_area, &lot_area);
        }
    }
    if (district.building_count)
        district.mean_building_height_m /= (double)district.building_count;
    district.lot_coverage = built_area / lot_area;
    *out = district;
    return ZCONTRACT_OK;
}

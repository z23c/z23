/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskyframe/zskyframe.h"

#include <math.h>

#define SEMIMAJOR_M 6378137.0
#define FLATTENING (1.0 / 298.257223563)
#define ECCENTRICITY_SQ (FLATTENING * (2.0 - FLATTENING))
#define HALF_PI 1.57079632679489661923
#define MIN_HEIGHT_M (-6000000.0)

static bool geodetic_valid(struct zsf_geodetic point)
{
    return fabs(point.latitude_rad) <= HALF_PI && isfinite(point.longitude_rad) &&
           isfinite(point.height_m) && point.height_m > MIN_HEIGHT_M;
}

static double prime_vertical_radius(double sin_lat)
{
    return SEMIMAJOR_M / sqrt(1.0 - ECCENTRICITY_SQ * sin_lat * sin_lat);
}

bool zsf_geodetic_to_ecef(struct zsf_geodetic point, struct zcontract_vec3d *out)
{
    if (!out || !geodetic_valid(point))
        return false;
    double sin_lat = sin(point.latitude_rad);
    double cos_lat = fabs(point.latitude_rad) == HALF_PI ? 0.0 : cos(point.latitude_rad);
    double n = prime_vertical_radius(sin_lat);
    double p = (n + point.height_m) * cos_lat;
    double z = (n * (1.0 - ECCENTRICITY_SQ) + point.height_m) * sin_lat;
    if (!isfinite(p) || !isfinite(z))
        return false;
    *out = (struct zcontract_vec3d){p * cos(point.longitude_rad),
                                    p * sin(point.longitude_rad), z};
    return true;
}

static double geodetic_latitude(double p, double z)
{
    double latitude = atan2(z, p * (1.0 - ECCENTRICITY_SQ));
    for (unsigned i = 0; i < 24; ++i) {
        double sin_lat = sin(latitude);
        double next = atan2(z + ECCENTRICITY_SQ * prime_vertical_radius(sin_lat) * sin_lat, p);
        if (next == latitude)
            break;
        latitude = next;
    }
    return latitude;
}

bool zsf_ecef_to_geodetic(struct zcontract_vec3d point, struct zsf_geodetic *out)
{
    if (!out || !isfinite(point.z))
        return false;
    double p = hypot(point.x, point.y);
    if (!isfinite(p) || hypot(p, point.z) < SEMIMAJOR_M * (1.0 - FLATTENING) + MIN_HEIGHT_M)
        return false;
    double latitude = geodetic_latitude(p, point.z);
    double sin_lat = sin(latitude);
    /* Project onto the ellipsoid normal to keep the height stable at poles. */
    double surface = SEMIMAJOR_M * sqrt(1.0 - ECCENTRICITY_SQ * sin_lat * sin_lat);
    double height = p * cos(latitude) + point.z * sin_lat - surface;
    if (!isfinite(height) || height <= MIN_HEIGHT_M)
        return false;
    *out = (struct zsf_geodetic){latitude, p == 0.0 ? 0.0 : atan2(point.y, point.x), height};
    return true;
}

bool zsf_frame_init(struct zsf_frame *frame, struct zsf_geodetic anchor)
{
    struct zsf_frame next = {.anchor = anchor};
    if (!frame || !zsf_geodetic_to_ecef(anchor, &next.ecef_m))
        return false;
    double s = sin(anchor.latitude_rad), c = cos(anchor.latitude_rad);
    double sl = sin(anchor.longitude_rad), cl = cos(anchor.longitude_rad);
    next.ecef_to_enu[0] = (struct zcontract_vec3d){-sl, cl, 0.0};
    next.ecef_to_enu[1] = (struct zcontract_vec3d){-s * cl, -s * sl, c};
    next.ecef_to_enu[2] = (struct zcontract_vec3d){c * cl, c * sl, s};
    next.ecef_to_yup[0] = next.ecef_to_enu[0];
    next.ecef_to_yup[1] = next.ecef_to_enu[2];
    next.ecef_to_yup[2] = (struct zcontract_vec3d){s * cl, s * sl, -c};
    *frame = next;
    return true;
}

static double dot(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static struct zcontract_vec3d to_local(struct zcontract_vec3d origin,
                                       const struct zcontract_vec3d rows[3],
                                       struct zcontract_vec3d point)
{
    struct zcontract_vec3d d = {point.x - origin.x, point.y - origin.y, point.z - origin.z};
    return (struct zcontract_vec3d){dot(rows[0], d), dot(rows[1], d), dot(rows[2], d)};
}

static struct zcontract_vec3d to_ecef(struct zcontract_vec3d origin,
                                      const struct zcontract_vec3d rows[3],
                                      struct zcontract_vec3d local)
{
    return (struct zcontract_vec3d){
        origin.x + (rows[0].x * local.x + rows[1].x * local.y + rows[2].x * local.z),
        origin.y + (rows[0].y * local.x + rows[1].y * local.y + rows[2].y * local.z),
        origin.z + (rows[0].z * local.x + rows[1].z * local.y + rows[2].z * local.z)
    };
}

struct zcontract_vec3d zsf_ecef_to_enu(const struct zsf_frame *frame, struct zcontract_vec3d point)
{
    return to_local(frame->ecef_m, frame->ecef_to_enu, point);
}

struct zcontract_vec3d zsf_enu_to_ecef(const struct zsf_frame *frame, struct zcontract_vec3d point)
{
    return to_ecef(frame->ecef_m, frame->ecef_to_enu, point);
}

struct zcontract_vec3d zsf_ecef_to_yup(const struct zsf_frame *frame, struct zcontract_vec3d point)
{
    return to_local(frame->ecef_m, frame->ecef_to_yup, point);
}

struct zcontract_vec3d zsf_yup_to_ecef(const struct zsf_frame *frame, struct zcontract_vec3d point)
{
    return to_ecef(frame->ecef_m, frame->ecef_to_yup, point);
}

bool zsf_horizon_distance(struct zsf_geodetic point, double bearing_rad, double *out_m)
{
    if (!out_m || !geodetic_valid(point) || !isfinite(bearing_rad))
        return false;
    double sin_lat = sin(point.latitude_rad);
    double n = prime_vertical_radius(sin_lat);
    double m = n * (1.0 - ECCENTRICITY_SQ) / (1.0 - ECCENTRICITY_SQ * sin_lat * sin_lat);
    double north = cos(bearing_rad), east = sin(bearing_rad);
    double radius = 1.0 / (north * north / m + east * east / n);
    double h = fmax(0.0, point.height_m);
    double distance = sqrt(h) * sqrt(h + 2.0 * radius);
    if (!isfinite(distance))
        return false;
    *out_m = distance;
    return true;
}

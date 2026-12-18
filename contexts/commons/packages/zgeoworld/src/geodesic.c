/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>

struct angle { double s, c; };

struct arc {
    struct angle sigma1, sigma2;
    double sin_alpha0, cos_alpha0, span;
};

struct integrals { double distance, longitude; };

static struct angle unit_angle(double s, double c)
{
    double length = hypot(s, c);
    if (length == 0.0)
        return (struct angle){s, 1.0};
    return (struct angle){s / length, c / length};
}

static struct angle reduced_latitude(double degrees)
{
    double r = degrees * ZGW_RAD;
    return unit_angle((1.0 - ZGW_F) * sin(r), cos(r));
}

/* Rationalizing the longitude correction cancels its polar singularity.
 * Integrate an arc of up to pi in two panels of eight symmetric nodes each. */
static struct integrals integrate(struct arc a)
{
    static const double nodes[] = {
        0.1834346424956498, 0.5255324099163290,
        0.7966664774136267, 0.9602898564975363,
    };
    static const double weights[] = {
        0.3626837833783620, 0.3137066458778873,
        0.2223810344533745, 0.1012285362903763,
    };
    double start = atan2(a.sigma1.s, a.sigma1.c);
    double half_panel = a.span * 0.25;
    double distance = 0.0, longitude = 0.0;
    for (unsigned panel = 0; panel < 2; ++panel) {
        double mid = start + (2 * panel + 1) * half_panel;
        for (unsigned i = 0; i < 4; ++i) {
            for (int side = -1; side <= 1; side += 2) {
                double s = a.cos_alpha0 * sin(mid + side * nodes[i] * half_panel);
                double factor = sqrt(1.0 - ZGW_E2 * (1.0 - s * s));
                distance += weights[i] * factor;
                longitude += weights[i] / (1.0 + factor);
            }
        }
    }
    return (struct integrals){ZGW_A * half_panel * distance,
                              -ZGW_E2 * a.sin_alpha0 * half_panel * longitude};
}

static struct arc make_arc(struct angle beta, struct angle azimuth)
{
    return (struct arc){.sigma1 = unit_angle(beta.s, beta.c * azimuth.c),
                        .sin_alpha0 = beta.c * azimuth.s,
                        .cos_alpha0 = hypot(azimuth.c, beta.s * azimuth.s)};
}

static double arc_longitude(struct arc a, double sin_span)
{
    double real = a.sigma1.c * a.sigma2.c +
                  a.sin_alpha0 * a.sin_alpha0 * a.sigma1.s * a.sigma2.s;
    return atan2(a.sin_alpha0 * sin_span, real);
}

/* Iterate auxiliary longitude. Half-angle identities preserve accuracy
 * for nearby points with nearly equal latitudes. */
static bool inverse_longitude(struct angle first, struct angle second, double lon,
                              struct zgw_geodesic *out)
{
    double omega = lon;
    double beta_cross = second.s * first.c - first.s * second.c;
    for (unsigned i = 0; i < 32; ++i) {
        double sh = sin(omega * 0.5);
        double correction = 2.0 * sh * sh;
        double sw = sin(omega), cw = cos(omega);
        double east = second.c * sw;
        double north = beta_cross + first.s * second.c * correction;
        double span = atan2(hypot(east, north),
                            first.s * second.s + first.c * second.c * cw);
        struct arc a = make_arc(first, unit_angle(east, north));
        a.span = span;
        struct integrals integral = integrate(a);
        double next = lon - integral.longitude;
        if (fabs(omega - next) <= 4.0 * DBL_EPSILON * fabs(omega)) {
            double final_north = beta_cross - first.c * second.s * correction;
            *out = (struct zgw_geodesic){integral.distance, atan2(east, north),
                                        atan2(first.c * sw, final_north)};
            return true;
        }
        if (!isfinite(next) || fabs(next) > ZGW_PI)
            break;
        omega = next;
    }
    return false;
}

static double cross_angle(struct angle first, struct angle second)
{
    return second.s * first.c - second.c * first.s;
}

static struct arc canonical_arc(struct angle first, struct angle second, struct angle azimuth)
{
    struct arc a = make_arc(first, azimuth);
    double x = first.c * azimuth.c;
    double c2 = sqrt(fmax(0.0, x * x + (second.c - first.c) * (second.c + first.c)));
    a.sigma2 = unit_angle(second.s, c2);
    double cos_span = a.sigma1.c * a.sigma2.c + a.sigma1.s * a.sigma2.s;
    a.span = atan2(fmax(0.0, cross_angle(a.sigma1, a.sigma2)), cos_span);
    return a;
}

/* Near the cut locus, bracket initial azimuth instead. Start on the
 * southern parallel of greater absolute latitude and travel east to
 * the northbound intersection with the target parallel. */
static struct zgw_geodesic inverse_azimuth(struct angle first, struct angle second, double lon)
{
    bool swap = first.c > second.c;
    if (swap) {
        struct angle temp = first;
        first = second;
        second = temp;
        lon = -lon;
    }
    double east = copysign(1.0, lon);
    double north = -copysign(1.0, first.s);
    first.s *= north;
    second.s *= north;
    if (second.s == 0.0)
        second.s = 0.0;
    double lower = 0.0, upper = ZGW_PI;
    struct arc a = {0};
    struct integrals integral = {0};
    struct angle azimuth = {0};
    for (unsigned i = 0; i < 56; ++i) {
        double mid = (lower + upper) * 0.5;
        azimuth = (struct angle){sin(mid), cos(mid)};
        a = canonical_arc(first, second, azimuth);
        integral = integrate(a);
        double sin_span = fmax(0.0, cross_angle(a.sigma1, a.sigma2));
        double lambda = arc_longitude(a, sin_span) + integral.longitude;
        if (lambda < fabs(lon))
            lower = mid;
        else
            upper = mid;
    }
    struct angle final = {a.sin_alpha0, a.cos_alpha0 * a.sigma2.c};
    if (swap) {
        return (struct zgw_geodesic){integral.distance,
                                    atan2(-east * final.s, -north * final.c),
                                    atan2(-east * azimuth.s, -north * azimuth.c)};
    }
    return (struct zgw_geodesic){integral.distance,
                                atan2(east * azimuth.s, north * azimuth.c),
                                atan2(east * final.s, north * final.c)};
}

static struct zgw_geodesic inverse_meridian(struct angle first, struct angle second,
                                           bool opposite)
{
    double beta1 = atan2(first.s, first.c);
    double beta2 = atan2(second.s, second.c);
    bool north = opposite ? beta1 + beta2 >= 0.0 : beta2 >= beta1;
    struct arc a = make_arc(first, (struct angle){0.0, north ? 1.0 : -1.0});
    a.span = opposite ? ZGW_PI - fabs(beta1 + beta2) : fabs(beta2 - beta1);
    double azimuth = north ? 0.0 : ZGW_PI;
    return (struct zgw_geodesic){integrate(a).distance, azimuth,
                                opposite ? ZGW_PI - azimuth : azimuth};
}

bool zgw_geodesic_inverse(struct zgw_geodetic start, struct zgw_geodetic end,
                         struct zgw_geodesic *out)
{
    if (!out || !zgw_valid_geodetic(start) || !zgw_valid_geodetic(end))
        return false;

    double delta = remainder(end.lon_deg - start.lon_deg, 360.0);
    struct angle first = reduced_latitude(start.lat_deg);
    struct angle second = reduced_latitude(end.lat_deg);
    if (start.lat_deg == end.lat_deg && (delta == 0.0 || fabs(start.lat_deg) == 90.0)) {
        *out = (struct zgw_geodesic){0};
    } else if (delta == 0.0 || fabs(delta) == 180.0) {
        *out = inverse_meridian(first, second, delta != 0.0);
    } else if (start.lat_deg == 0.0 && end.lat_deg == 0.0 &&
               fabs(delta) <= 180.0 * (1.0 - ZGW_F)) {
        /* At 180(1 - f) degrees the first equatorial conjugate point ends the shortest arc on WGS84. */
        double azimuth = copysign(ZGW_PI * 0.5, delta);
        *out = (struct zgw_geodesic){ZGW_A * fabs(delta) * ZGW_RAD, azimuth, azimuth};
    } else {
        struct zgw_geodesic result;
        if (!inverse_longitude(first, second, delta * ZGW_RAD, &result))
            result = inverse_azimuth(first, second, delta * ZGW_RAD);
        *out = result;
    }
    return true;
}

static double solve_span(struct arc a, double distance)
{
    double start = atan2(a.sigma1.s, a.sigma1.c);
    a.span = distance / ZGW_A;
    for (unsigned i = 0; i < 8; ++i) {
        double s = a.cos_alpha0 * sin(start + a.span);
        double derivative = ZGW_A * sqrt(1.0 - ZGW_E2 * (1.0 - s * s));
        double step = (distance - integrate(a).distance) / derivative;
        a.span += step;
        if (fabs(step) <= DBL_EPSILON * a.span)
            break;
    }
    return a.span;
}

bool zgw_geodesic_direct(struct zgw_geodetic start, double azimuth_rad, double distance_m,
                        struct zgw_geodetic *out, double *out_final_azimuth_rad)
{
    if (!out || !out_final_azimuth_rad || !zgw_valid_geodetic(start) ||
        !isfinite(azimuth_rad) || !isfinite(distance_m) || distance_m < 0.0)
        return false;

    double heading = remainder(azimuth_rad, 2.0 * ZGW_PI);
    if (distance_m == 0.0) {
        *out = start;
        *out_final_azimuth_rad = heading;
        return true;
    }

    struct angle beta = reduced_latitude(start.lat_deg);
    struct angle azimuth = {sin(heading), cos(heading)};
    if (fabs(heading) == ZGW_PI)
        azimuth.s = 0.0;
    struct arc a = make_arc(beta, azimuth);
    a.span = ZGW_PI;
    struct integrals period = integrate(a);
    double rest = fmod(distance_m, period.distance);
    double periods = nearbyint((distance_m - rest) / period.distance);
    double correction = remainder(periods * period.longitude, 2.0 * ZGW_PI);
    a.span = solve_span(a, rest);
    double s = sin(a.span), c = cos(a.span);
    a.sigma2 = (struct angle){a.sigma1.s * c + a.sigma1.c * s,
                              a.sigma1.c * c - a.sigma1.s * s};
    double lon = arc_longitude(a, s) + correction + integrate(a).longitude;
    if (fmod(periods, 2.0) != 0.0) {
        lon += ZGW_PI;
        a.sigma2.s = -a.sigma2.s;
        a.sigma2.c = -a.sigma2.c;
    }
    double sin_beta = a.cos_alpha0 * a.sigma2.s;
    double cos_beta = hypot(a.sin_alpha0, a.cos_alpha0 * a.sigma2.c);
    double latitude = atan2(sin_beta, (1.0 - ZGW_F) * cos_beta);
    double longitude = remainder(start.lon_deg + lon / ZGW_RAD, 360.0);
    *out = (struct zgw_geodetic){latitude / ZGW_RAD, longitude, start.alt_m};
    *out_final_azimuth_rad = atan2(a.sin_alpha0, a.cos_alpha0 * a.sigma2.c);
    return true;
}

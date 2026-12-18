// SPDX-License-Identifier: Apache-2.0
#include "zwx_internal.h"

static const double rad = 0.017453292519943295;

// Rotate an ecliptic unit vector through obliquity, then into the local frame.
static zwx_vec3 local(double lon, double lat, double sidereal, double phi)
{
    double tilt = 23.439 * rad;
    double x = cos(lat) * cos(lon);
    double y = cos(lat) * sin(lon) * cos(tilt) - sin(lat) * sin(tilt);
    double z = cos(lat) * sin(lon) * sin(tilt) + sin(lat) * cos(tilt);
    double meridian = x * cos(sidereal) + y * sin(sidereal);
    return (zwx_vec3){y * cos(sidereal) - x * sin(sidereal),
                      meridian * cos(phi) + z * sin(phi),
                      meridian * sin(phi) - z * cos(phi)};
}

bool zwx_ephemeris(double latitude_deg, double longitude_deg, int day_of_year,
                   double utc_seconds, zwx_sky *out)
{
    if (!out || !zwx_range(latitude_deg, -90, 90) ||
        !zwx_range(longitude_deg, -180, 180) || day_of_year < 1 ||
        day_of_year > 366 || !(utc_seconds >= 0 && utc_seconds < 86400))
        return false;

    double t = utc_seconds / 86400.0 - 0.5;
    double days = day_of_year - 80 + t;
    double lambda = days * (360.0 / 365.2422) * rad;
    double ra = atan2(sin(lambda) * cos(23.439 * rad), cos(lambda));
    double theta = ra + (360 * t + longitude_deg) * rad;
    double phi = latitude_deg * rad;
    zwx_vec3 sun = local(lambda, 0, theta, phi);

    // Circular inclined orbit, ascending node at the reference equinox.
    double u = days * (360.0 / 27.21222) * rad;
    double node = -days * (360.0 / 6798.4) * rad;
    double inc = 5.145 * rad;
    double lon = node + atan2(sin(u) * cos(inc), cos(u));
    zwx_vec3 moon = local(lon, asin(sin(u) * sin(inc)), theta, phi);

    double elevation = atan2(sun.y, hypot(sun.x, sun.z)) / rad;
    double azimuth = atan2(sun.x, -sun.z) / rad;
    double twilight = zwx_smooth(zwx_unit((elevation + 18) / 18));
    double height = zwx_unit(sun.y);
    *out = (zwx_sky){sun, moon, elevation, fmod(azimuth + 360, 360),
                     0.04 * twilight + 0.96 * height, 2000 + 4500 * height};
    return true;
}

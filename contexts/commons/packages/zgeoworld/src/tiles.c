/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>
#include <stdint.h>


static bool projection_valid(enum zgw_projection p)
{
    return p == ZGW_PLATE_CARREE || p == ZGW_MERCATOR;
}

static bool key_valid(struct zgw_tile key)
{
    return key.level <= ZGW_TILE_MAX_LEVEL && key.tx < (1u << key.level) &&
           key.ty < (1u << key.level);
}

static double longitude_x(double lon)
{
    return lon == 180.0 ? 0.0 : (lon + 180.0) / 360.0;
}

static double cutoff(void)
{
    return atan(sinh(ZGW_PI)) * 180.0 / ZGW_PI;
}

static bool point_valid(double lat, double lon)
{
    return fabs(lat) <= 90.0 && fabs(lon) <= 180.0;
}

static double latitude_y(enum zgw_projection p, double lat)
{
    if (p == ZGW_PLATE_CARREE) return (90.0 - lat) / 180.0;
    lat = fmax(-cutoff(), fmin(cutoff(), lat));
    return (1.0 - asinh(tan(lat * ZGW_PI / 180.0)) / ZGW_PI) / 2.0;
}

static double y_latitude(enum zgw_projection p, double y)
{
    if (p == ZGW_PLATE_CARREE) return 90.0 - 180.0 * y;
    return atan(sinh(ZGW_PI * (1.0 - 2.0 * y))) * 180.0 / ZGW_PI;
}

bool zgw_tile_for_geodetic(enum zgw_projection p, double lat, double lon,
                          unsigned level, struct zgw_tile *out)
{
    if (!out || !projection_valid(p) || !point_valid(lat, lon) || level > ZGW_TILE_MAX_LEVEL)
        return false;
    unsigned n = 1u << level;
    double x = longitude_x(lon);
    double y = latitude_y(p, lat);
    unsigned tx = (unsigned)floor(x * n);
    unsigned ty = (unsigned)floor(fmax(0.0, fmin(1.0, y)) * n);
    if (tx >= n) tx = n - 1;
    if (ty >= n) ty = n - 1;
    *out = (struct zgw_tile){level, tx, ty};
    return true;
}

bool zgw_tile_bounds(enum zgw_projection p, struct zgw_tile key,
                     struct zgw_bounds *out)
{
    if (!out || !projection_valid(p) || !key_valid(key)) return false;
    double n = (double)(1u << key.level);
    *out = (struct zgw_bounds){
        y_latitude(p, (key.ty + 1.0) / n),
        key.tx * 360.0 / n - 180.0,
        y_latitude(p, key.ty / n),
        (key.tx + 1.0) * 360.0 / n - 180.0};
    return true;
}

static double parallel_radius(double lat)
{
    if (fabs(lat) == 90.0) return 0.0;
    double r = lat * ZGW_RAD;
    double s = sin(r);
    return ZGW_A * cos(r) / sqrt(1.0 - ZGW_E2 * s * s);
}

bool zgw_tile_gsd(enum zgw_projection p, struct zgw_tile key, double lat,
                  size_t intervals, double *out)
{
    if (!out || !intervals || !(fabs(lat) <= 90.0) ||
        !projection_valid(p) || !key_valid(key)) return false;
    *out = parallel_radius(lat) * (2.0 * ZGW_PI / (1u << key.level)) / (double)intervals;
    return true;
}

bool zgw_tile_parent(struct zgw_tile key, struct zgw_tile *out)
{
    if (!out || !key_valid(key) || key.level == 0) return false;
    *out = (struct zgw_tile){key.level - 1, key.tx / 2, key.ty / 2};
    return true;
}

bool zgw_tile_children(struct zgw_tile key, struct zgw_tile *out, size_t capacity)
{
    if (!out || capacity < 4 || !key_valid(key) || key.level == ZGW_TILE_MAX_LEVEL) return false;
    struct zgw_tile children[4];
    for (unsigned i = 0; i < 4; ++i)
        children[i] = (struct zgw_tile){key.level + 1,
                                      key.tx * 2 + i % 2, key.ty * 2 + i / 2};
    for (unsigned i = 0; i < 4; ++i) out[i] = children[i];
    return true;
}

bool zgw_tile_neighbor(struct zgw_tile key, int dx, int dy, struct zgw_tile *out)
{
    if (!out || !key_valid(key)) return false;
    int64_t n = (int64_t)(1u << key.level);
    int64_t y = (int64_t)key.ty + dy;
    int64_t x = ((int64_t)key.tx + dx) % n;
    if (y < 0 || y >= n) return false;
    if (x < 0) x += n;
    *out = (struct zgw_tile){key.level, (unsigned)x, (unsigned)y};
    return true;
}

static bool dem_valid(const struct zgw_dem *m)
{
    return m && projection_valid(m->projection) && m->count <= m->capacity &&
           (m->capacity == 0 || m->slots);
}

static bool dem_grid_valid(struct zgw_dem_tile t)
{
    if (!key_valid(t.key) || t.key.level > ZGW_DEM_MAX_LEVEL || !t.samples_m || t.width < 2 || t.height < 2)
        return false;
    return t.width <= SIZE_MAX / sizeof(double) / t.height &&
           t.sample_count >= t.width * t.height;
}

static bool key_equal(struct zgw_tile a, struct zgw_tile b)
{
    return a.level == b.level && a.tx == b.tx && a.ty == b.ty;
}

bool zgw_dem_register(struct zgw_dem *m, struct zgw_dem_tile tile)
{
    if (!dem_valid(m) || !dem_grid_valid(tile)) return false;
    for (size_t i = 0; i < tile.width * tile.height; ++i)
        if (!isfinite(tile.samples_m[i])) return false;
    for (size_t i = 0; i < m->count; ++i) {
        if (key_equal(m->slots[i].key, tile.key)) {
            m->slots[i] = tile;
            return true;
        }
    }
    if (m->count == m->capacity) return false;
    m->slots[m->count++] = tile;
    return true;
}

static const struct zgw_dem_tile *dem_find(const struct zgw_dem *m,
                                          double lat, double lon)
{
    const struct zgw_dem_tile *best = NULL;
    for (size_t i = 0; i < m->count; ++i) {
        const struct zgw_dem_tile *t = &m->slots[i];
        struct zgw_tile key;
        if (!zgw_tile_for_geodetic(m->projection, lat, lon, t->key.level, &key))
            return NULL;
        if (key_equal(key, t->key) && (!best || key.level > best->key.level))
            best = t;
    }
    return best;
}

static double meridian_radius(double lat)
{
    double s = sin(lat * ZGW_PI / 180.0);
    double d = 1.0 - ZGW_E2 * s * s;
    return ZGW_A * (1.0 - ZGW_E2) / (d * sqrt(d));
}

/* Finite differences use physical distances at the grid sample latitude. */
static bool grid_slopes(enum zgw_projection p, const struct zgw_dem_tile *t,
                         size_t x, size_t y, double *east, double *north)
{
    size_t xl = x > 0 ? x - 1 : x;
    size_t xr = x + 1 < t->width ? x + 1 : x;
    size_t yn = y > 0 ? y - 1 : y;
    size_t ys = y + 1 < t->height ? y + 1 : y;
    double n = (double)(1u << t->key.level);
    double lat = y_latitude(p, (t->key.ty + (double)y / (t->height - 1)) / n);
    double latn = y_latitude(p, (t->key.ty + (double)yn / (t->height - 1)) / n);
    double lats = y_latitude(p, (t->key.ty + (double)ys / (t->height - 1)) / n);
    double de = parallel_radius(lat) * (2.0 * ZGW_PI / n) * (xr - xl) / (t->width - 1);
    double dn = meridian_radius(lat) * (latn - lats) * ZGW_PI / 180.0;
    double he = t->samples_m[y * t->width + xr] - t->samples_m[y * t->width + xl];
    double hn = t->samples_m[yn * t->width + x] - t->samples_m[ys * t->width + x];
    /* Longitude collapses at a polar row. */
    *east = de == 0.0 ? 0.0 : he / de;
    *north = hn / dn;
    return isfinite(*east) && isfinite(*north);
}

static double blend(const double v[4], double x, double y)
{
    return (v[0] * (1.0 - x) + v[1] * x) * (1.0 - y) +
           (v[2] * (1.0 - x) + v[3] * x) * y;
}

static bool interpolate(enum zgw_projection p, const struct zgw_dem_tile *t,
                         double gx, double gy, double *height,
                         struct zcontract_vec3d *normal)
{
    size_t x = (size_t)floor(gx), y = (size_t)floor(gy);
    if (x >= t->width - 1) x = t->width - 2;
    if (y >= t->height - 1) y = t->height - 2;
    double h[4], e[4], n[4];
    for (unsigned i = 0; i < 4; ++i) {
        size_t sx = x + i % 2, sy = y + i / 2;
        h[i] = t->samples_m[sy * t->width + sx];
        if (!grid_slopes(p, t, sx, sy, &e[i], &n[i])) return false;
    }
    double se = blend(e, gx - x, gy - y), sn = blend(n, gx - x, gy - y);
    double length = hypot(hypot(se, sn), 1.0);
    double elevation = blend(h, gx - x, gy - y);
    if (!isfinite(length) || !isfinite(elevation)) return false;
    *height = elevation;
    *normal = (struct zcontract_vec3d){-se / length, -sn / length, 1.0 / length};
    return true;
}

bool zgw_dem_sample(const struct zgw_dem *m, double lat, double lon,
                    double *out_elev, struct zcontract_vec3d *out_normal_enu)
{
    if (!out_elev || !out_normal_enu || !dem_valid(m) || !point_valid(lat, lon))
        return false;
    if (m->projection == ZGW_MERCATOR && fabs(lat) > cutoff()) return false;
    const struct zgw_dem_tile *t = dem_find(m, lat, lon);
    if (!t || !dem_grid_valid(*t)) return false;
    double n = (double)(1u << t->key.level);
    double x = longitude_x(lon) * n - t->key.tx;
    double y = latitude_y(m->projection, lat) * n - t->key.ty;
    double gx = fmax(0.0, fmin(1.0, x)) * (t->width - 1);
    double gy = fmax(0.0, fmin(1.0, y)) * (t->height - 1);
    double elevation;
    struct zcontract_vec3d normal;
    if (!interpolate(m->projection, t, gx, gy, &elevation, &normal)) return false;
    *out_elev = elevation;
    *out_normal_enu = normal;
    return true;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Double-precision grid mapping and hysteresis ring classification. */
#include "zcell_internal.h"

#include <math.h>
#include <stdbool.h>

static bool finite_vec(zcell_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool sizes_valid(const zcell_config *c)
{
    if (!isfinite(c->cell_size) || !isfinite(c->active_radius))
        return false;
    if (!isfinite(c->load_radius) || !isfinite(c->unload_radius))
        return false;
    if (!isfinite(c->prefetch_lead) || !isfinite(c->lookahead_seconds))
        return false;
    return c->cell_size > 0.0 && c->prefetch_lead >= 0.0 &&
           c->lookahead_seconds >= 0.0 && c->max_budget_bytes > 0;
}

static bool rings_valid(const zcell_config *c)
{
    double half_diagonal = c->cell_size * sqrt(3.0) * 0.5;
    if (c->active_radius < half_diagonal)
        return false;
    if (c->load_radius < c->active_radius)
        return false;
    return c->unload_radius > c->load_radius;
}

static bool spans_valid(const zcell_config *c)
{
    return c->load_radius / c->cell_size <= ZCELL_LOAD_SPAN_MAX &&
           c->unload_radius / c->cell_size <= ZCELL_UNLOAD_SPAN_MAX &&
           c->prefetch_lead / c->cell_size <= ZCELL_LEAD_SPAN_MAX;
}

int zcell_config_check(const zcell_config *config)
{
    if (!config)
        return ZCELL_ERR_ARG;
    if (!sizes_valid(config) || !rings_valid(config) || !spans_valid(config))
        return ZCELL_ERR_CONFIG;
    return ZCELL_OK;
}

static bool axis_index(double position, double size, int64_t *out)
{
    double index = floor(position / size);
    if (position < 0.0 && index >= 0.0)
        index = -1.0; /* the quotient underflowed to a signed zero */
    if (!(fabs(index) < ZCELL_INDEX_LIMIT))
        return false;
    *out = (int64_t)index;
    return true;
}

int zcell_coord_of(const zcell_config *config, zcell_vec3 position,
                   zcell_coord *out)
{
    if (!out || !finite_vec(position))
        return ZCELL_ERR_ARG;
    int status = zcell_config_check(config);
    if (status != ZCELL_OK)
        return status;
    zcell_coord c;
    if (!axis_index(position.x, config->cell_size, &c.x) ||
        !axis_index(position.y, config->cell_size, &c.y) ||
        !axis_index(position.z, config->cell_size, &c.z))
        return ZCELL_ERR_RANGE;
    *out = c;
    return ZCELL_OK;
}

static zcell_vec3 center_of(const zcell_config *config, zcell_coord coord)
{
    double s = config->cell_size;
    return (zcell_vec3){((double)coord.x + 0.5) * s,
                        ((double)coord.y + 0.5) * s,
                        ((double)coord.z + 0.5) * s};
}

int zcell_center_of(const zcell_config *config, zcell_coord coord,
                    zcell_vec3 *out)
{
    if (!out)
        return ZCELL_ERR_ARG;
    int status = zcell_config_check(config);
    if (status != ZCELL_OK)
        return status;
    *out = center_of(config, coord);
    return ZCELL_OK;
}

static double length(double x, double y, double z)
{
    return sqrt(x * x + y * y + z * z);
}

/* Norm of a center offset. Huge cells overflow the squares, so rescale
 * by the largest component then; other distances are unchanged. */
static double distance3(double x, double y, double z)
{
    double d = length(x, y, z);
    if (isfinite(d))
        return d;
    double m = fmax(fabs(x), fmax(fabs(y), fabs(z)));
    return isfinite(m) ? m * length(x / m, y / m, z / m) : m;
}

double zcell_distance(const zcell_config *config, zcell_coord coord,
                      zcell_vec3 point)
{
    zcell_vec3 c = center_of(config, coord);
    return distance3(c.x - point.x, c.y - point.y, c.z - point.z);
}

/* Parameter of the segment point nearest r. Dividing by the largest
 * component first keeps the squares and the dot product finite. */
static double path_fraction(double dx, double dy, double dz, double rx,
                            double ry, double rz)
{
    double m = fmax(fmax(fabs(dx), fabs(dy)), fabs(dz));
    m = fmax(m, fmax(fmax(fabs(rx), fabs(ry)), fabs(rz)));
    if (!(m > 0.0))
        return 0.0;
    double ux = dx / m, uy = dy / m, uz = dz / m;
    double span = ux * ux + uy * uy + uz * uz;
    if (!(span > 0.0))
        return 0.0;
    double dot = rx / m * ux + ry / m * uy + rz / m * uz;
    return fmin(1.0, fmax(0.0, dot / span));
}

double zcell_path_distance(const zcell_config *config, zcell_coord coord,
                           const zcell_path *path)
{
    zcell_vec3 c = center_of(config, coord);
    double dx = path->end.x - path->start.x;
    double dy = path->end.y - path->start.y;
    double dz = path->end.z - path->start.z;
    double rx = c.x - path->start.x;
    double ry = c.y - path->start.y;
    double rz = c.z - path->start.z;
    double t = path_fraction(dx, dy, dz, rx, ry, rz);
    return distance3(rx - t * dx, ry - t * dy, rz - t * dz);
}

int zcell_path_make(const zcell_config *config, zcell_vec3 player,
                    zcell_vec3 velocity, zcell_path *out)
{
    if (!finite_vec(velocity))
        return ZCELL_ERR_ARG;
    zcell_path path = {.start = player, .end = player, .velocity = velocity};
    int status = zcell_coord_of(config, player, &path.home);
    if (status != ZCELL_OK)
        return status;
    double speed = length(velocity.x, velocity.y, velocity.z);
    if (!isfinite(speed))
        return ZCELL_ERR_ARG;
    if (speed > 0.0) {
        double lead = fmin(speed * config->lookahead_seconds,
                           config->prefetch_lead);
        path.end.x += velocity.x / speed * lead;
        path.end.y += velocity.y / speed * lead;
        path.end.z += velocity.z / speed * lead;
    }
    zcell_coord ignored;
    status = zcell_coord_of(config, path.end, &ignored);
    if (status == ZCELL_OK)
        *out = path;
    return status;
}

int zcell_classify(const zcell_config *config, zcell_coord coord,
                   zcell_vec3 player, zcell_ring *out)
{
    if (!out || !finite_vec(player))
        return ZCELL_ERR_ARG;
    int status = zcell_config_check(config);
    if (status != ZCELL_OK)
        return status;
    double d = zcell_distance(config, coord, player);
    if (d <= config->active_radius)
        *out = ZCELL_RING_ACTIVE;
    else if (d <= config->load_radius)
        *out = ZCELL_RING_LOAD;
    else if (d <= config->unload_radius)
        *out = ZCELL_RING_HOLD;
    else
        *out = ZCELL_RING_OUTSIDE;
    return ZCELL_OK;
}

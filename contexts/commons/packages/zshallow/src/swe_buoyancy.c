// SPDX-License-Identifier: Apache-2.0
#include "zshw_internal.h"

static bool finite_vec(zshw_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static zshw_vec add(zshw_vec a, zshw_vec b)
{
    return (zshw_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static zshw_vec scale(zshw_vec a, double k)
{
    return (zshw_vec){a.x * k, a.y * k, a.z * k};
}

static zshw_vec cross(zshw_vec a, zshw_vec b)
{
    return (zshw_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                      a.x * b.y - a.y * b.x};
}

static double norm(zshw_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static bool valid_body(const zshw_body *b)
{
    return b && finite_vec(b->center) && finite_vec(b->velocity) && finite_vec(b->omega) &&
           isfinite(b->density) && b->density > 0 && isfinite(b->drag) && b->drag >= 0 &&
           isfinite(b->angular_drag) && b->angular_drag >= 0;
}

static bool integrate(const zshw_grid *g, const zshw_body *b, zshw_voxel p, zshw_load *load)
{
    zshw_surface s;
    double bed;
    if (!finite_vec(p.center) || !isfinite(p.area) || p.area <= 0 ||
        !isfinite(p.height) || p.height <= 0 ||
        !zshw_interpolate(g, p.center.x, p.center.z, &s, &bed))
        return false;
    double low = fmax(bed, p.center.y - p.height / 2);
    double high = fmin(s.eta, p.center.y + p.height / 2);
    if (high <= low)
        return true;
    double volume = p.area * (high - low);
    p.center.y = low + (high - low) / 2;
    zshw_vec r = add(p.center, scale(b->center, -1));
    zshw_vec motion = add(b->velocity, cross(b->omega, r));
    zshw_vec flow = {s.u, 0, s.v};
    zshw_vec relative = add(flow, scale(motion, -1));
    double mass = b->density * volume;
    zshw_vec f = scale(relative, 0.5 * b->drag * mass * norm(relative) / p.height);
    f.y += mass * g->gravity;
    zshw_vec spin = scale(b->omega, -b->angular_drag * mass * p.area * norm(b->omega));
    load->volume += volume;
    load->force = add(load->force, f);
    load->torque = add(load->torque, add(cross(r, f), spin));
    return true;
}

bool zshw_buoyancy(const zshw_grid *g, const zshw_body *b, const zshw_voxel *points,
                   size_t count, zshw_load *out)
{
    double dt;
    if (!out || !points || !count || !valid_body(b) || !zshw_limit(g, &dt))
        return false;
    zshw_load load = {0};
    for (size_t i = 0; i < count; ++i)
        if (!integrate(g, b, points[i], &load))
            return false;
    if (!finite_vec(load.force) || !finite_vec(load.torque) || !isfinite(load.volume))
        return false;
    *out = load;
    return true;
}

// SPDX-License-Identifier: Apache-2.0
#include "zprb_internal.h"

static const double pi = 3.14159265358979323846;

bool zprb_oct_encode(zprb_vec d, zprb_uv *uv)
{
    if (!uv || !unit(d, &d))
        return false;
    // Stable form of sqrt(1 - |z|) near either pole.
    double r = hypot(d.x, d.y) / sqrt(1 + fabs(d.z));
    double t = atan2(fabs(d.y), fabs(d.x)) * (2 / pi);
    double x = r * (1 - t), y = r * t;
    if (d.z < 0) {
        x = 1 - r * t;
        y = 1 - r * (1 - t);
    }
    x = fmin(x, 1);
    y = fmin(y, 1);
    *uv = (zprb_uv){d.x < 0 ? -x : x, d.y < 0 ? -y : y};
    return true;
}

bool zprb_oct_decode(zprb_uv uv, zprb_vec *d)
{
    double x = fabs(uv.u), y = fabs(uv.v);
    if (!d || !(x <= 1 && y <= 1))
        return false;
    double h = 1 - x - y;
    double r = h < 0 ? (1 - x) + (1 - y) : x + y;
    double t = r == 0 ? 0 : (h < 0 ? 1 - x : y) / r;
    double radial = r * sqrt(2 - r*r);
    *d = (zprb_vec){copysign(radial * cos(t*pi/2), uv.u),
                    copysign(radial * sin(t*pi/2), uv.v),
                    copysign(1 - r*r, h)};
    return true;
}

bool zprb_rays_valid(const zprb_ray *rays, size_t count)
{
    if (!rays || !count)
        return false;
    for (size_t i = 0; i < count; ++i) {
        zprb_ray r = rays[i];
        zprb_vec c = r.radiance;
        if (!finite3(c) || c.x < 0 || c.y < 0 || c.z < 0)
            return false;
        if (r.distance < 0 || !isfinite(r.distance * r.distance) ||
            fabs(length3(r.direction) - 1) > 1e-6 || !finite3(r.direction))
            return false;
    }
    return true;
}

// Extend across a folded edge by reversing its tangential coordinate.
// Crossing two edges sends a corner to the diagonally opposite texel.
static zprb_vec texel(int x, int y, int n)
{
    if (x == 0 || x == n+1) {
        x = x == 0 ? 1 : n;
        y = n+1-y;
    }
    if (y == 0 || y == n+1) {
        y = y == 0 ? 1 : n;
        x = n+1-x;
    }
    zprb_vec dir = {0};
    zprb_oct_decode((zprb_uv){(2.0*x-1)/n-1, (2.0*y-1)/n-1}, &dir);
    return dir;
}

static zprb_vec convolve(zprb_vec dir, const zprb_ray *rays, size_t count, bool depth)
{
    zprb_vec sum = {0}, nearest = {0};
    double total = 0, best = -2;
    for (size_t i = 0; i < count; ++i) {
        double cosine = dot(dir, rays[i].direction);
        double d = rays[i].distance;
        zprb_vec value = depth ? (zprb_vec){d, d*d, 0} : rays[i].radiance;
        if (cosine > best) {
            best = cosine;
            nearest = value;
        }
        if (cosine <= 0)
            continue;
        double w = depth ? pow(cosine, 64) : cosine;
        if (w == 0)
            continue;
        total += w;
        sum = add(sum, scale(add(value, scale(sum, -1)), w / total));
    }
    return total > 0 ? sum : nearest;
}

static zprb_vec blend(zprb_vec old, zprb_vec fresh, double a)
{
    return add(scale(old, 1-a), scale(fresh, a));
}

bool zprb_integrate(zprb_probe *p, const zprb_ray *rays, size_t count, double alpha)
{
    if (!p || !(alpha > 0 && alpha <= 1) || !zprb_rays_valid(rays, count))
        return false;
    if (!p->valid)
        alpha = 1;
    for (int y = 0; y < 10; ++y) {
        for (int x = 0; x < 10; ++x) {
            zprb_vec c = convolve(texel(x,y,8), rays, count, false);
            p->irradiance[y][x] = blend(p->irradiance[y][x], c, alpha);
        }
    }
    for (int y = 0; y < 18; ++y) {
        for (int x = 0; x < 18; ++x) {
            zprb_vec m = convolve(texel(x,y,16), rays, count, true);
            zprb_moments *dst = &p->depth[y][x];
            m = blend((zprb_vec){dst->mean, dst->second, 0}, m, alpha);
            *dst = (zprb_moments){m.x, m.y};
        }
    }
    p->valid = true;
    return true;
}

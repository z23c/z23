/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlensoptics/zlensoptics.h"
#include <math.h>
#include <stdint.h>

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static double dispersion(double nm)
{
    double f = 1000 / nm;
    return f * f;
}

zl_status zl_index(zl_glass glass, double nm, double *out)
{
    if (!out || !positive(nm) || !positive(glass.nd) ||
        !isfinite(glass.abbe) || glass.abbe < 0) return ZL_INVALID;
    double n = glass.nd;
    if (glass.abbe > 0)
        n += (glass.nd - 1) / glass.abbe * (dispersion(nm) - dispersion(587.56)) /
             (dispersion(486.13) - dispersion(656.27));
    if (!positive(n)) return ZL_RANGE;
    *out = n;
    return ZL_OK;
}

static zl_status check(zl_lens l, double nm, void *out, size_t size, double *n)
{
    if (!out || !l.surfaces || !l.count) return ZL_INVALID;
    if (l.count > l.capacity || l.capacity > SIZE_MAX / sizeof(zl_surface))
        return ZL_CAPACITY;
    uintptr_t p = (uintptr_t)l.surfaces, q = (uintptr_t)out;
    size_t bytes = l.capacity * sizeof(zl_surface);
    if (p > UINTPTR_MAX - bytes || q > UINTPTR_MAX - size) return ZL_RANGE;
    if (p < q + size && q < p + bytes) return ZL_ALIAS;
    return zl_index(l.before, nm, n);
}

static zl_status surface(zl_surface s, double nm, double *n)
{
    if (!isfinite(s.radius) || !positive(s.aperture) ||
        !isfinite(s.thickness) || s.thickness < 0 ||
        (s.radius != 0 && s.aperture > fabs(s.radius))) return ZL_INVALID;
    return zl_index(s.after, nm, n);
}

static bool valid(zl_matrix m)
{
    return isfinite(m.a) && isfinite(m.b) && isfinite(m.c) && isfinite(m.d);
}

static zl_matrix advance(zl_matrix m, double power, double ratio, double gap)
{
    m.c = ratio * m.c - power * m.a;
    m.d = ratio * m.d - power * m.b;
    m.a += gap * m.c;
    m.b += gap * m.d;
    return m;
}

static zl_status compose(zl_lens l, double nm, double n, zl_system *s, zl_matrix *rear)
{
    zl_matrix m = {1, 0, 0, 1};
    double limit = INFINITY;
    for (size_t i = 0; i < l.count; ++i) {
        zl_surface t = l.surfaces[i];
        double next;
        zl_status status = surface(t, nm, &next);
        if (status != ZL_OK) return status;
        if (m.a != 0 && t.aperture / fabs(m.a) < limit) {
            limit = t.aperture / fabs(m.a);
            s->stop = i;
            s->entrance = m.b / m.a;
            *rear = (zl_matrix){1, 0, 0, 1};
        }
        double ratio = n / next;
        double power = t.radius == 0 ? 0 : (1 - ratio) / t.radius;
        double gap = i + 1 == l.count ? 0 : t.thickness;
        m = advance(m, power, ratio, gap);
        *rear = advance(*rear, power, ratio, gap);
        if (!valid(m) || !positive(ratio)) return ZL_RANGE;
        n = next;
    }
    s->matrix = m;
    s->diameter = 2 * limit;
    return ZL_OK;
}

zl_status zl_abcd(zl_lens l, double nm, zl_matrix *out)
{
    double n;
    zl_status status = check(l, nm, out, sizeof *out, &n);
    if (status != ZL_OK) return status;
    zl_system s = {0};
    zl_matrix rear = {0};
    status = compose(l, nm, n, &s, &rear);
    if (status == ZL_OK) *out = s.matrix;
    return status;
}

static double determinant(zl_matrix m)
{
    return m.a * m.d - m.b * m.c;
}

zl_status zl_analyse(zl_lens l, double nm, zl_system *out)
{
    double n;
    zl_status status = check(l, nm, out, sizeof *out, &n);
    if (status != ZL_OK) return status;
    zl_system s = {0};
    zl_matrix rear = {0};
    status = compose(l, nm, n, &s, &rear);
    if (status != ZL_OK) return status;
    zl_matrix m = s.matrix;
    if (!m.c || !rear.d || !positive(s.diameter)) return ZL_RANGE;
    s.efl = -1 / m.c;
    s.bfd = -m.a / m.c;
    s.front_plane = (m.d - determinant(m)) / m.c;
    s.back_plane = (1 - m.a) / m.c;
    s.exit = -rear.b / rear.d;
    s.exit_diameter = 2 * l.surfaces[s.stop].aperture * fabs(determinant(rear) / rear.d);
    s.f_number = fabs(s.efl) / s.diameter;
    if (!positive(s.f_number) || !positive(s.exit_diameter) || !isfinite(s.bfd) ||
        !isfinite(s.front_plane) || !isfinite(s.back_plane) ||
        !isfinite(s.entrance) || !isfinite(s.exit)) return ZL_RANGE;
    *out = s;
    return ZL_OK;
}

static bool normalize(zl_ray *r)
{
    double length = hypot(hypot(r->dx, r->dy), r->dz);
    if (!positive(length) || !positive(r->dz)) return false;
    r->dx /= length;
    r->dy /= length;
    r->dz /= length;
    return positive(r->dz);
}

/* Solve on the hemisphere containing the vertex. */
static zl_status sphere(const zl_ray *r, double h, double radius, double *distance)
{
    double b = r->x*r->dx + r->y*r->dy + (h - radius)*r->dz;
    double c = r->x*r->x + r->y*r->y + h*(h - 2*radius);
    double disc = b*b - c;
    if (!isfinite(disc)) return ZL_RANGE;
    if (disc < 0) return ZL_MISS;
    double root = copysign(sqrt(disc), radius);
    *distance = signbit(b) == signbit(root) ? -b - root : c / (-b + root);
    return ZL_OK;
}

static zl_status intersect(zl_ray *r, double z, zl_surface s)
{
    double h = r->z - z;
    double t = -h / r->dz;
    if (s.radius != 0) {
        zl_status status = sphere(r, h, s.radius, &t);
        if (status != ZL_OK) return status;
    }
    if (!isfinite(t)) return ZL_RANGE;
    if (t < 0) return ZL_MISS;
    r->x += t*r->dx;
    r->y += t*r->dy;
    r->z = s.radius == 0 ? z : r->z + t*r->dz;
    if (!isfinite(r->z) || !isfinite(r->x) || !isfinite(r->y)) return ZL_RANGE;
    if (s.radius != 0 && (r->z - z) / s.radius > 1) return ZL_MISS;
    return hypot(r->x, r->y) > s.aperture ? ZL_CLIPPED : ZL_OK;
}

static zl_status bend(zl_ray *r, double radius, double ratio)
{
    double x = radius ? r->x / radius : 0;
    double y = radius ? r->y / radius : 0;
    double z = -sqrt(fmax(0, 1 - x*x - y*y));
    double cos_i = -(x*r->dx + y*r->dy + z*r->dz);
    if (cos_i < 0) return ZL_MISS;
    double k = 1 - ratio*ratio*fmax(0, 1 - cos_i*cos_i);
    if (!isfinite(k) || !positive(ratio)) return ZL_RANGE;
    if (k < 0) return ZL_TIR;
    double scale = ratio*cos_i - sqrt(k);
    r->dx = ratio*r->dx + scale*x;
    r->dy = ratio*r->dy + scale*y;
    r->dz = ratio*r->dz + scale*z;
    return normalize(r) ? ZL_OK : ZL_MISS;
}

zl_status zl_trace(zl_lens l, double nm, zl_ray r, zl_ray *out)
{
    double n, z = 0;
    zl_status status = check(l, nm, out, sizeof *out, &n);
    if (status != ZL_OK) return status;
    if (!normalize(&r) || !isfinite(r.x) || !isfinite(r.y) || !isfinite(r.z))
        return ZL_INVALID;
    for (size_t i = 0; i < l.count; ++i) {
        zl_surface s = l.surfaces[i];
        double next;
        status = surface(s, nm, &next);
        if (status != ZL_OK) return status;
        status = intersect(&r, z, s);
        if (status != ZL_OK) return status;
        status = bend(&r, s.radius, n / next);
        if (status != ZL_OK) return status;
        n = next;
        z += s.thickness;
        if (!isfinite(z)) return ZL_RANGE;
    }
    *out = r;
    return ZL_OK;
}

static bool real_focus(zl_focus f)
{
    return positive(f.sensor) && isfinite(f.coc) && positive(f.hyperfocal);
}

zl_status zl_pull(zl_system s, double object, double sensor, double tolerance,
                  zl_focus *out)
{
    zl_matrix m = s.matrix;
    double det = determinant(m);
    if (!out || !positive(object) || !positive(sensor) || !positive(tolerance) ||
        !positive(s.diameter) || !valid(m) || !positive(det) || !(m.c < 0))
        return ZL_INVALID;
    double q = m.c*object + m.d;
    if (!isfinite(q) || q >= 0 || !positive(object + s.entrance)) return ZL_RANGE;
    zl_focus f;
    f.sensor = -(m.a*object + m.b) / q;
    double cone = s.diameter / (object + s.entrance) * (-q);
    f.coc = fabs(sensor - f.sensor) * cone;
    f.hyperfocal = (det * s.diameter / tolerance + m.d) / (-m.c);
    if (!positive(cone) || !real_focus(f)) return ZL_RANGE;
    *out = f;
    return ZL_OK;
}

zl_status zl_thin(double focal, double number, double object, double sensor,
                  double tolerance, zl_focus *out)
{
    if (!positive(focal) || !positive(number)) return ZL_INVALID;
    zl_system s = {.matrix = {1, 0, -1/focal, 1}, .diameter = focal/number};
    return zl_pull(s, object, sensor, tolerance, out);
}

zl_status zl_rgb(zl_lens l, double object, double height, zl_colour *out)
{
    const double nm[] = {656.27, 587.56, 486.13};
    double n;
    zl_status status = check(l, nm[0], out, sizeof *out, &n);
    if (status != ZL_OK) return status;
    if (!positive(object) || !isfinite(height)) return ZL_INVALID;
    zl_colour c;
    for (size_t i = 0; i < 3; ++i) {
        zl_matrix m;
        status = zl_abcd(l, nm[i], &m);
        if (status != ZL_OK) return status;
        double q = m.c*object + m.d;
        if (!isfinite(q) || q >= 0) return ZL_RANGE;
        c.sensor[i] = -(m.a*object + m.b) / q;
        c.height[i] = height * determinant(m) / q;
        if (!positive(c.sensor[i]) || !isfinite(c.height[i])) return ZL_RANGE;
    }
    c.longitudinal = c.sensor[2] - c.sensor[0];
    c.lateral = c.height[2] - c.height[0];
    if (!isfinite(c.lateral)) return ZL_RANGE;
    *out = c;
    return ZL_OK;
}

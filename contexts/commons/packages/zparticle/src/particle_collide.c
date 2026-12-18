/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Plane and sphere bounce, and the back-to-front depth sort.
 */
#include "zptc_internal.h"

#include <math.h>

#define ZPTC_BISECTIONS 48

/* Either a plane or a sphere, addressed by one index. */
typedef struct {
    const zptc_plane *plane;
    const zptc_sphere *sphere;
} zptc_solid;

static bool unit_range(float v)
{
    return v >= 0.0f && v <= 1.0f;
}

static zptc_status plane_check(const zptc_plane *p)
{
    if (!zptc_finite_all(p->normal, 3) || !isfinite(p->offset) ||
        !isfinite(p->restitution) || !isfinite(p->friction))
        return ZPTC_ERR_NONFINITE;
    double n2 = 0.0;
    for (int k = 0; k < 3; k++)
        n2 += (double)p->normal[k] * (double)p->normal[k];
    bool ok = fabs(n2 - 1.0) < 1e-4 && unit_range(p->restitution) &&
              unit_range(p->friction);
    return ok ? ZPTC_OK : ZPTC_ERR_ARGS;
}

static zptc_status sphere_check(const zptc_sphere *s)
{
    if (!zptc_finite_all(s->center, 3) || !isfinite(s->radius) ||
        !isfinite(s->restitution) || !isfinite(s->friction))
        return ZPTC_ERR_NONFINITE;
    bool ok = s->radius > 0.0f && unit_range(s->restitution) &&
              unit_range(s->friction);
    return ok ? ZPTC_OK : ZPTC_ERR_ARGS;
}

zptc_status zptc_colliders_check(const zptc_world *w)
{
    if ((w->plane_count && !w->planes) || (w->sphere_count && !w->spheres))
        return ZPTC_ERR_ARGS;
    zptc_status status = ZPTC_OK;
    for (size_t i = 0; status == ZPTC_OK && i < w->plane_count; i++)
        status = plane_check(&w->planes[i]);
    for (size_t i = 0; status == ZPTC_OK && i < w->sphere_count; i++)
        status = sphere_check(&w->spheres[i]);
    return status;
}

static zptc_solid solid_at(const zptc_world *w, size_t i)
{
    if (i < w->plane_count)
        return (zptc_solid){&w->planes[i], NULL};
    return (zptc_solid){NULL, &w->spheres[i - w->plane_count]};
}

/* Signed distance to the surface and the outward normal there. */
static double distance(zptc_solid s, const double p[3], double normal[3])
{
    if (s.plane) {
        double d = -(double)s.plane->offset;
        for (int k = 0; k < 3; k++) {
            normal[k] = s.plane->normal[k];
            d += normal[k] * p[k];
        }
        return d;
    }
    double length2 = 0.0;
    for (int k = 0; k < 3; k++) {
        normal[k] = p[k] - (double)s.sphere->center[k];
        length2 += normal[k] * normal[k];
    }
    double length = sqrt(length2);
    for (int k = 0; k < 3; k++)
        normal[k] = length > 0.0 ? normal[k] / length : (k == 1);
    return length - (double)s.sphere->radius;
}

static void at_time(const zptc_motion *m, double t, double p[3])
{
    for (int k = 0; k < 3; k++)
        p[k] = m->p[k] + (m->v[k] + m->c[k]) * t + 0.5 * m->a[k] * t * t;
}

/* True if a path starting at or below the surface is touching it at t = 0.
 * One that starts exactly on it, moving out, is departing instead. */
static bool starts_in_contact(zptc_solid s, const zptc_motion *m)
{
    double n[3], vn = 0.0;
    double start = distance(s, m->p, n);
    for (int k = 0; k < 3; k++)
        vn += (m->v[k] + m->c[k]) * n[k];
    return start < 0.0 || (start == 0.0 && !(vn > 0.0));
}

/* First time in [0, seconds] the path is inside, or -1. A path that enters
 * and leaves within one interval is not detected. */
static double impact_time(zptc_solid s, const zptc_motion *m, double seconds)
{
    double p[3], n[3];
    at_time(m, seconds, p);
    if (!(distance(s, p, n) < 0.0))
        return -1.0;
    if (starts_in_contact(s, m))
        return 0.0;
    double low = 0.0, high = seconds;
    for (int i = 0; i < ZPTC_BISECTIONS; i++) {
        double mid = 0.5 * (low + high);
        at_time(m, mid, p);
        if (distance(s, p, n) < 0.0)
            high = mid;
        else
            low = mid;
    }
    return low;
}

/* Put a penetrating point on the surface; return inward speed removed. */
static double respond(zptc_solid s, zptc_motion *m, double restitution,
                      double friction)
{
    double n[3];
    double depth = distance(s, m->p, n);
    double total[3], vn = 0.0;
    for (int k = 0; k < 3; k++) {
        if (depth < 0.0)
            m->p[k] -= depth * n[k];
        total[k] = m->v[k] + m->c[k];
        vn += total[k] * n[k];
    }
    if (!(vn < 0.0))
        return 0.0;
    for (int k = 0; k < 3; k++) {
        double tangent = total[k] - vn * n[k];
        m->v[k] = tangent * (1.0 - friction) - restitution * vn * n[k] -
                  m->c[k];
    }
    return -vn;
}

static double bounce(zptc_solid s, zptc_motion *m)
{
    if (s.plane)
        return respond(s, m, s.plane->restitution, s.plane->friction);
    return respond(s, m, s.sphere->restitution, s.sphere->friction);
}

static void integrate(zptc_motion *m, double seconds)
{
    double p[3];
    at_time(m, seconds, p);
    for (int k = 0; k < 3; k++) {
        m->p[k] = p[k];
        m->v[k] += m->a[k] * seconds;
    }
}

double zptc_advance(const zptc_world *w, double seconds, zptc_motion *m,
                    double contact[3])
{
    size_t count = w->plane_count + w->sphere_count, first = count;
    double when = seconds;
    for (size_t i = 0; i < count; i++) {
        double t = impact_time(solid_at(w, i), m, seconds);
        if (t >= 0.0 && (first == count || t < when)) {
            when = t;
            first = i;
        }
    }
    if (first == count) {
        integrate(m, seconds);
        return -1.0;
    }
    integrate(m, when);
    double speed = bounce(solid_at(w, first), m);
    for (int k = 0; k < 3; k++)
        contact[k] = m->p[k];
    integrate(m, seconds - when);
    /* Resting contact and second surfaces: project out, no rebound. */
    for (size_t i = 0; i < count; i++) {
        double n[3];
        zptc_solid s = solid_at(w, i);
        if (distance(s, m->p, n) < 0.0)
            (void)respond(s, m, 0.0, 0.0);
    }
    return speed;
}

static double depth_key(const zptc_pool *p, const float camera[3], uint32_t i)
{
    double x = (double)p->pos_x[i] - (double)camera[0];
    double y = (double)p->pos_y[i] - (double)camera[1];
    double z = (double)p->pos_z[i] - (double)camera[2];
    return x * x + y * y + z * z;
}

static void merge(const zptc_pool *p, const float camera[3],
                  const uint32_t *from, uint32_t *to, size_t low, size_t mid,
                  size_t high)
{
    size_t a = low, b = mid;
    for (size_t i = low; i < high; i++) {
        bool take_b = a >= mid ||
                      (b < high && depth_key(p, camera, from[b]) >
                                       depth_key(p, camera, from[a]));
        to[i] = take_b ? from[b++] : from[a++];
    }
}

static zptc_status sort_check(const zptc_pool *p, const float camera[3],
                              const uint32_t *order, const uint32_t *scratch)
{
    zptc_status status = zptc_pool_check(p);
    if (status != ZPTC_OK)
        return status;
    if (!camera || !order || !scratch)
        return ZPTC_ERR_ARGS;
    if (!zptc_finite_all(camera, 3))
        return ZPTC_ERR_NONFINITE;
    zptc_span spans[ZPTC_POOL_SPANS + 2];
    zptc_pool_spans(p, spans);
    spans[ZPTC_POOL_SPANS] = (zptc_span){order, p->alive * sizeof *order};
    spans[ZPTC_POOL_SPANS + 1] =
        (zptc_span){scratch, p->alive * sizeof *scratch};
    return zptc_spans_disjoint(spans, ZPTC_POOL_SPANS + 2) ? ZPTC_OK
                                                           : ZPTC_ERR_ALIAS;
}

/* Stable bottom-up merge sort: O(n log n) on any input. */
zptc_status zptc_depth_sort(const zptc_pool *p, const float camera[3],
                            uint32_t *order, uint32_t *scratch)
{
    zptc_status status = sort_check(p, camera, order, scratch);
    if (status != ZPTC_OK)
        return status;
    size_t n = p->alive;
    for (size_t i = 0; i < n; i++)
        order[i] = (uint32_t)i;
    uint32_t *from = order, *to = scratch;
    for (size_t width = 1; width < n; width *= 2) {
        for (size_t low = 0; low < n; low += 2 * width) {
            size_t mid = low + width < n ? low + width : n;
            size_t high = low + 2 * width < n ? low + 2 * width : n;
            merge(p, camera, from, to, low, mid, high);
        }
        uint32_t *swap = from;
        from = to;
        to = swap;
    }
    if (from != order)
        for (size_t i = 0; i < n; i++)
            order[i] = from[i];
    return ZPTC_OK;
}

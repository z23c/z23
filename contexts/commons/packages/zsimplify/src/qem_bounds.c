// SPDX-License-Identifier: Apache-2.0
// Purpose: Outward-rounded cluster spheres and hierarchy errors.
#include "zsmp_internal.h"

static double up(double x)
{
    return x == 0 ? 0 : nextafter(x, INFINITY);
}

// Round outward at every operation, including the coordinate differences.
double zs_distance(const double a[3], const double b[3])
{
    double sum = 0;
    for (int i = 0; i < 3; ++i) {
        double d = up(fabs(a[i]-b[i]));
        if (d) sum = up(sum + nextafter(d*d, INFINITY));
    }
    return up(sqrt(sum));
}

static zsim_cluster point(zsim_point p)
{
    return (zsim_cluster){.center = {p.xyz[0],p.xyz[1],p.xyz[2]}};
}

static void grow(zsim_cluster *s, zsim_cluster b)
{
    double d = zs_distance(s->center,b.center);
    if (d + b.radius <= s->radius) return;
    if (d + s->radius <= b.radius) {
        *s = b;
        return;
    }
    double r = 0.5*s->radius + 0.5*(d + b.radius);
    double shift = (r - s->radius)/d;
    for (int i = 0; i < 3; ++i)
        s->center[i] += shift*(b.center[i] - s->center[i]);
    s->radius = r;
}

static size_t farthest(const zsim_point *p, size_t n, size_t from)
{
    size_t best = from;
    double max = 0;
    zsim_cluster a = point(p[from]);
    for (size_t i = 0; i < n; ++i) {
        double d = zs_distance(a.center,point(p[i]).center);
        if (d > max) {
            max = d;
            best = i;
        }
    }
    return best;
}

static bool buffers(const void *p, size_t n, size_t size, zsim_cluster *out)
{
    zs_span s[] = {{p,n,size},{out,1,sizeof *out}};
    return zs_disjoint(s,2);
}

bool zsim_leaf(const zsim_point *p, size_t n, zsim_cluster *out)
{
    if (!buffers(p,n,sizeof *p,out)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!zs_finite(p[i])) return false;
    size_t a = farthest(p,n,0);
    zsim_cluster s = point(p[a]);
    grow(&s,point(p[farthest(p,n,a)]));
    for (size_t i = 0; i < n; ++i) grow(&s,point(p[i]));
    s.radius = 0;
    for (size_t i = 0; i < n; ++i)
        s.radius = fmax(s.radius,zs_distance(s.center,point(p[i]).center));
    *out = s;
    return true;
}

static bool valid(zsim_cluster s)
{
    for (int i = 0; i < 3; ++i)
        if (!isfinite(s.center[i])) return false;
    return isfinite(s.radius) && s.radius >= 0 && isfinite(s.error) && s.error >= 0;
}

bool zsim_parent(const zsim_cluster *c, size_t n, double q, double bound,
                 zsim_cluster *out)
{
    if (!buffers(c,n,sizeof *c,out) || !isfinite(q) || q < 0 ||
        !isfinite(bound) || bound < 0) return false;
    zsim_cluster s = c[0];
    double max = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!valid(c[i])) return false;
        grow(&s,c[i]);
        if (!valid(s)) return false;
        max = fmax(max,c[i].error);
    }
    // Refit at the stored center. Growth rounding cannot lose a child.
    s.radius = 0;
    for (size_t i = 0; i < n; ++i) {
        double d = zs_distance(s.center,c[i].center);
        s.radius = fmax(s.radius,d + c[i].radius);
    }
    s.radius = nextafter(s.radius,INFINITY);
    s.error = up(max + fmax(bound,up(sqrt(q))));
    if (!valid(s)) return false;
    *out = s;
    return true;
}

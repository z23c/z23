// SPDX-License-Identifier: Apache-2.0
#include "zbowl_internal.h"

static const double pi = 3.14159265358979323846;

static void outer(zb_tensor *t, zb_vec v, double k)
{
    double a[] = {v.x, v.y, v.z};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            t->a[i][j] += k * (a[i] * a[j]);
}

static void shift(zb_tensor *t, zb_vec v, double m)
{
    outer(t, v, -m);
    for (int i = 0; i < 3; ++i)
        t->a[i][i] += m * dot(v, v);
}

// Accumulate first moments and inertia about the geometric origin.
static void ellipsoid(zb_ball *b, zb_vec a, zb_vec c, double density)
{
    double m = 4 * pi / 3 * a.x * a.y * a.z * density;
    double s[] = {a.x, a.y, a.z};
    b->mass += m;
    b->com = add(b->com, scale(c, m));
    for (int i = 0; i < 3; ++i)
        b->inertia.a[i][i] += m * (dot(a, a) - s[i] * s[i]) / 5;
    shift(&b->inertia, c, m);
}

static bool drill(zb_ball *b, zb_hole h)
{
    double r = h.radius, d = h.depth;
    if (!(r > 0 && r < b->radius && d > 0 && d <= 2 * b->radius && h.density > 0))
        return false;
    if (!valid(h.center) || !(fabs(norm(h.axis) - 1) < 1e-12))
        return false;
    double axial = fabs(dot(h.center, h.axis)) + d / 2;
    double radial = norm(cross(h.center, h.axis)) + r;
    if (hypot(axial, radial) > b->radius + 1e-15)
        return false;
    double m = -pi * r * r * d * h.density;
    double transverse = m * (3 * r * r + d * d) / 12;
    b->mass += m;
    b->com = add(b->com, scale(h.center, m));
    for (int i = 0; i < 3; ++i)
        b->inertia.a[i][i] += transverse;
    outer(&b->inertia, h.axis, m * r * r / 2 - transverse);
    shift(&b->inertia, h.center, m);
    return true;
}

static void diagonalize(zb_tensor *t, int i, int j)
{
    double (*a)[3] = t->a;
    if (a[i][j] == 0)
        return;
    double theta = 0.5 * atan2(2 * a[i][j], a[j][j] - a[i][i]);
    double c = cos(theta), s = sin(theta);
    double x = a[i][i], y = a[j][j], z = 2 * s * c * a[i][j];
    a[i][i] = c * c * x + s * s * y - z;
    a[j][j] = s * s * x + c * c * y + z;
    a[i][j] = a[j][i] = 0;
    int k = 3 - i - j;
    x = a[i][k];
    y = a[j][k];
    a[i][k] = a[k][i] = c * x - s * y;
    a[j][k] = a[k][j] = s * x + c * y;
}

static void moments(zb_ball *b)
{
    zb_tensor t = b->inertia;
    for (int i = 0; i < 10; ++i) {
        diagonalize(&t, 0, 1);
        diagonalize(&t, 0, 2);
        diagonalize(&t, 1, 2);
    }
    for (int i = 0; i < 3; ++i) {
        double v = t.a[i][i];
        int j = i;
        while (j > 0 && b->principal[j - 1] > v) {
            b->principal[j] = b->principal[j - 1];
            --j;
        }
        b->principal[j] = v;
    }
    b->rg = sqrt(b->principal[0] / b->mass);
    double high = sqrt(b->principal[2] / b->mass);
    b->differential = high - b->rg;
    b->intermediate = high - sqrt(b->principal[1] / b->mass);
}

static bool invert(zb_ball *b)
{
    double (*a)[3] = b->inertia.a;
    zb_vec rows[3];
    for (int i = 0; i < 3; ++i)
        rows[i] = (zb_vec){a[i][0], a[i][1], a[i][2]};
    double det = dot(rows[0], cross(rows[1], rows[2]));
    if (!(det > 0 && isfinite(det)))
        return false;
    for (int i = 0; i < 3; ++i) {
        zb_vec v = scale(cross(rows[(i + 1) % 3], rows[(i + 2) % 3]), 1 / det);
        b->inverse.a[i][0] = v.x;
        b->inverse.a[i][1] = v.y;
        b->inverse.a[i][2] = v.z;
    }
    return true;
}

static bool core(zb_ball *b, const zb_spec *s)
{
    zb_vec a = s->axes;
    if (!valid(a) || !valid(s->offset) || !isfinite(s->core_density))
        return false;
    if (a.x == 0 && a.y == 0 && a.z == 0)
        return s->core_density == 0 && norm(s->offset) == 0;
    if (!(a.x > 0 && a.y > 0 && a.z > 0 && s->core_density > 0))
        return false;
    if (norm(s->offset) + fmax(a.x, fmax(a.y, a.z)) > s->radius)
        return false;
    ellipsoid(b, a, s->offset, s->core_density - s->density);
    return true;
}

// Require a separating plane for each pair of idealized drill volumes.
static double extent(zb_hole h, zb_vec n)
{
    return h.depth / 2 * fabs(dot(n, h.axis)) + h.radius * norm(cross(n, h.axis));
}

static bool separated(zb_hole a, zb_hole b)
{
    zb_vec d = add(a.center, scale(b.center, -1));
    zb_vec axes[] = {d,
                     a.axis,
                     b.axis,
                     cross(a.axis, b.axis),
                     cross(a.axis, cross(d, a.axis)),
                     cross(b.axis, cross(d, b.axis))};
    for (size_t i = 0; i < sizeof axes / sizeof *axes; ++i) {
        zb_vec n = axes[i];
        if (norm(n) > 0 && fabs(dot(d, n)) >= extent(a, n) + extent(b, n))
            return true;
    }
    return false;
}

static bool holes(zb_ball *b, const zb_spec *s)
{
    for (size_t i = 0; i < s->count; ++i) {
        if (!drill(b, s->holes[i]))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (!separated(s->holes[i], s->holes[j]))
                return false;
    }
    return true;
}

bool zbowl_build(const zb_spec *s, zb_ball *out)
{
    if (!s || !out || !(s->radius > 0 && s->density > 0) || s->count > 3)
        return false;
    double r = s->radius;
    zb_ball b = {.radius = r};
    ellipsoid(&b, (zb_vec){r, r, r}, (zb_vec){0}, s->density);
    if (!core(&b, s))
        return false;
    if (!holes(&b, s))
        return false;
    if (!(b.mass > 0 && isfinite(b.mass)))
        return false;
    b.com = scale(b.com, 1 / b.mass);
    shift(&b.inertia, b.com, -b.mass);
    moments(&b);
    if (!invert(&b) || !zb_valid_ball(&b))
        return false;
    *out = b;
    return true;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdualquat/zdualquat.h"
#include <math.h>
#include <string.h>

typedef zdq_quat Q;
typedef zdq_vec V;
typedef zdq_pose P;

static bool finite3(V v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static Q pure(V v) { return (Q){0, v.x, v.y, v.z}; }
static V xyz(Q q) { return (V){q.x, q.y, q.z}; }
static Q conjugate(Q q) { return (Q){q.w, -q.x, -q.y, -q.z}; }
static Q scale(Q q, double s) { return (Q){q.w*s, q.x*s, q.y*s, q.z*s}; }

static Q add(Q a, Q b)
{
    return (Q){a.w+b.w, a.x+b.x, a.y+b.y, a.z+b.z};
}

static double dot(Q a, Q b)
{
    return a.w*b.w + a.x*b.x + a.y*b.y + a.z*b.z;
}

static Q product(Q a, Q b)
{
    return (Q){a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z,
               a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
               a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
               a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w};
}

static Q translation(P q)
{
    return scale(product(q.dual, conjugate(q.real)), 2);
}

static bool unit(P q)
{
    Q d = q.dual;
    double norm = hypot(hypot(d.w, d.x), hypot(d.y, d.z));
    return fabs(dot(q.real, q.real)-1) < 1e-12 &&
           isfinite(norm) && fabs(dot(q.real, d)) <= 1e-12 * fmax(1.0, norm) &&
           finite3(xyz(translation(q)));
}

bool zdq_normalize(P q, P *out)
{
    Q r = q.real;
    double m = fmax(fmax(fabs(r.w),fabs(r.x)), fmax(fabs(r.y),fabs(r.z)));
    if (!(m > 0) || !isfinite(m)) return false;
    r = (Q){r.w/m, r.x/m, r.y/m, r.z/m};
    double n = hypot(hypot(r.w, r.x), hypot(r.y, r.z));
    if (!out || !(n > 0) || !isfinite(n)) return false;
    q.real = (Q){r.w/n, r.x/n, r.y/n, r.z/n};
    Q d = q.dual;
    d = (Q){(d.w/m)/n, (d.x/m)/n, (d.y/m)/n, (d.z/m)/n};
    q.dual = add(d, scale(q.real, -dot(q.real, d)));
    if (!unit(q)) return false;
    *out = q;
    return true;
}

bool zdq_make(Q r, V t, P *out)
{
    P q;
    if (!finite3(t) || !zdq_normalize((P){.real=r}, &q)) return false;
    q.dual = product(scale(pure(t), 0.5), q.real);
    return zdq_normalize(q, out);
}

bool zdq_inverse(P q, P *out)
{
    P inv = {conjugate(q.real), conjugate(q.dual)};
    if (!out || !unit(q) || !unit(inv)) return false;
    *out = inv;
    return true;
}

bool zdq_mul(P a, P b, P *out)
{
    if (!unit(a) || !unit(b)) return false;
    P p = {product(a.real, b.real),
           add(product(a.real, b.dual), product(a.dual, b.real))};
    return zdq_normalize(p, out);
}

static Q rotate(Q r, V v)
{
    return product(product(r, pure(v)), conjugate(r));
}

static bool save(V v, V *out)
{
    if (!out || !finite3(v)) return false;
    *out = v;
    return true;
}

bool zdq_direction(P q, V v, V *out)
{
    return unit(q) && save(xyz(rotate(q.real, v)), out);
}

bool zdq_point(P q, V v, V *out)
{
    return unit(q) && save(xyz(add(rotate(q.real, v), translation(q))), out);
}

bool zdq_to_matrix(P q, zdq_matrix *out)
{
    if (!out || !unit(q)) return false;
    V x = xyz(rotate(q.real, (V){1,0,0}));
    V y = xyz(rotate(q.real, (V){0,1,0}));
    V z = xyz(rotate(q.real, (V){0,0,1}));
    V t = xyz(translation(q));
    *out = (zdq_matrix){{{x.x,y.x,z.x,t.x}, {x.y,y.y,z.y,t.y},
                         {x.z,y.z,z.z,t.z}, {0,0,0,1}}};
    return true;
}

static bool matches(zdq_matrix a, zdq_matrix b)
{
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < (i == 3 ? 4 : 3); ++j)
            if (!(fabs(a.m[i][j]-b.m[i][j]) < 1e-12)) return false;
    return true;
}

bool zdq_from_matrix(zdq_matrix matrix, P *out)
{
    double (*m)[4] = matrix.m;
    double trace = m[0][0]+m[1][1]+m[2][2];
    Q r = {1+trace, m[2][1]-m[1][2], m[0][2]-m[2][0], m[1][0]-m[0][1]};
    if (trace <= 0) {
        int i = m[1][1] > m[0][0] ? 1 : 0;
        if (m[2][2] > m[i][i]) i = 2;
        int j = (i+1)%3, k = (i+2)%3;
        double v[3];
        v[i] = 1+m[i][i]-m[j][j]-m[k][k];
        v[j] = m[i][j]+m[j][i];
        v[k] = m[i][k]+m[k][i];
        r = (Q){m[k][j]-m[j][k], v[0], v[1], v[2]};
    }
    P q;
    zdq_matrix check;
    V t = {m[0][3], m[1][3], m[2][3]};
    if (!out || !zdq_make(r, t, &q) || !zdq_to_matrix(q, &check) ||
        !matches(matrix, check)) return false;
    *out = q;
    return true;
}

static P scaled(P p, double s)
{
    return (P){scale(p.real, s), scale(p.dual, s)};
}

static bool power_pose(P p, double t, P *out)
{
    Q r = p.real, d = pure(xyz(translation(p)));
    double s = hypot(hypot(r.x, r.y), r.z);
    if (s == 0) return zdq_make(r, xyz(scale(d, t)), out);
    Q axis = {0, r.x/s, r.y/s, r.z/s};
    double h = atan2(s, r.w), a = t*h;
    Q step = scale(axis, sin(a));
    step.w = cos(a);
    Q axial = scale(axis, dot(axis, d));
    Q radial = add(d, scale(axial, -1));
    /* In the perpendicular plane the chord ratio is
       exp(i*(t-1)*h) sin(t*h)/sin(h), with h the half angle. */
    double ratio = h < 1e-8 ? t : sin(a)/s;
    Q chord = add(scale(radial, cos(a-h)), scale(product(axis, radial), sin(a-h)));
    return zdq_make(step, xyz(add(scale(axial, t), scale(chord, ratio))), out);
}

static bool negative_sign(Q q)
{
    if (q.w != 0) return q.w < 0;
    if (q.x != 0) return q.x < 0;
    if (q.y != 0) return q.y < 0;
    return q.z < 0;
}

static bool reverse(Q a, Q b)
{
    double d = dot(a,b);
    return d == 0 ? negative_sign(a) != negative_sign(b) : d < 0;
}

bool zdq_sclerp(P a, P b, double t, P *out)
{
    P inv, relative, step;
    if (!out || !(t >= 0 && t <= 1) || !zdq_inverse(a, &inv) || !unit(b)) return false;
    if (t == 0 || t == 1) {
        *out = t == 0 ? a : b;
        return true;
    }
    if (reverse(a.real, b.real)) b = scaled(b, -1);
    return zdq_mul(inv, b, &relative) && power_pose(relative, t, &step) &&
           zdq_mul(a, step, out);
}

static bool span(const void *p, size_t n, size_t width)
{
    return p && n && n <= PTRDIFF_MAX/width && (uintptr_t)p <= UINTPTR_MAX-n*width;
}

bool zdq_blend(const P *bones, const double *w, size_t n, P *out)
{
    if (!out || !span(bones,n,sizeof *bones) || !span(w,n,sizeof *w)) return false;
    size_t best = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(w[i]) || w[i] < 0 || !unit(bones[i])) return false;
        if (w[i] > w[best]) best = i;
    }
    if (w[best] == 0) return false;
    P sum = {0};
    for (size_t i = 0; i < n; ++i) {
        double k = w[i]/w[best];
        if (reverse(bones[best].real, bones[i].real)) k = -k;
        P term = scaled(bones[i], k);
        sum.real = add(sum.real, term.real);
        sum.dual = add(sum.dual, term.dual);
    }
    return zdq_normalize(sum, out);
}

static bool overlap(const void *a, size_t na, const void *b, size_t nb)
{
    return (uintptr_t)a < (uintptr_t)b+nb && (uintptr_t)b < (uintptr_t)a+na;
}

bool zdq_skin(const P *bones, size_t n, const double *w, size_t nw,
              const zdq_vertex *in, size_t count, zdq_vertex *out, size_t cap)
{
    if (!span(bones,n,sizeof *bones) || !span(w,nw,sizeof *w) ||
        !span(in,count,sizeof *in) || !span(out,count,sizeof *out) ||
        count > cap || count > nw/n) return false;
    size_t bytes = count*sizeof *out;
    if (overlap(out,bytes,in,bytes) || overlap(out,bytes,w,nw*sizeof *w) ||
        overlap(out,bytes,bones,n*sizeof *bones)) return false;
    for (size_t i = 0; i < count; ++i) {
        P p;
        zdq_vertex v;
        if (!zdq_blend(bones, w+i*n, n, &p) ||
            !zdq_point(p, in[i].point, &v.point) ||
            !zdq_direction(p, in[i].normal, &v.normal)) return false;
        out[i] = v;
    }
    return true;
}

static uint64_t mix(uint64_t h, double x)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits = 0;
    if (x != 0) memcpy(&bits, &x, sizeof bits);
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (bits & 255))*UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

bool zdq_digest(const zdq_vertex *v, size_t count, uint64_t *out)
{
    if (!out || !span(v,count,sizeof *v) ||
        overlap(out,sizeof *out,v,count*sizeof *v)) return false;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        V p = v[i].point, n = v[i].normal;
        if (!finite3(p) || !finite3(n)) return false;
        h = mix(mix(mix(h,p.x),p.y),p.z);
        h = mix(mix(mix(h,n.x),n.y),n.z);
    }
    *out = h;
    return true;
}

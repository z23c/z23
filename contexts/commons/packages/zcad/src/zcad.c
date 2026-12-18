// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zcad/zcad.h"
#include <math.h>
#include <string.h>

typedef struct zcad_point Point;
typedef struct zcad_constraint Constraint;
typedef struct zcad_sketch Sketch;
typedef struct zcad_xy XY;
typedef struct zcad_vec Vec;
typedef struct zcad_mesh Mesh;

// Bound intermediate products as well as stored geometry.
static bool bounded(double x)
{
    return isfinite(x) && fabs(x) <= 1e9;
}

static struct zcad_param *lookup(struct zcad_param_table *t, const char *name)
{
    for (size_t i = 0; i < t->count; ++i)
        if (!strncmp(t->entries[i].name, name, 24))
            return &t->entries[i];
    return NULL;
}

bool zcad_param_add(struct zcad_param_table *t, const char *name, double value,
                    double lo, double hi)
{
    if (!t || t->count >= ZCAD_PARAMS || !name || !*name || strlen(name) >= 24)
        return false;
    if (!isfinite(value) || !isfinite(lo) || !isfinite(hi) ||
        value < lo || value > hi || lookup(t, name))
        return false;
    struct zcad_param p = {.value=value, .min_val=lo, .max_val=hi, .revision=1};
    memcpy(p.name, name, strlen(name) + 1);
    t->entries[t->count++] = p;
    return true;
}

bool zcad_param_set(struct zcad_param_table *t, const char *name, double value)
{
    if (!t || t->count > ZCAD_PARAMS || !name || !isfinite(value))
        return false;
    struct zcad_param *p = lookup(t, name);
    if (!p || p->revision == UINT64_MAX ||
        !(value >= p->min_val && value <= p->max_val))
        return false;
    p->value = value;
    ++p->revision;
    return true;
}

static bool valid_constraint(const Constraint *c, size_t n)
{
    if (c->a >= n || !bounded(c->value) || !bounded(c->y))
        return false;
    if (c->kind == ZCAD_CON_FIXED_XY)
        return true;
    if (c->b >= n)
        return false;
    switch (c->kind) {
    case ZCAD_CON_COINCIDENT:
    case ZCAD_CON_HORIZONTAL:
    case ZCAD_CON_VERTICAL: return true;
    case ZCAD_CON_DISTANCE:
    case ZCAD_CON_POINT_ON_CIRCLE: return c->value > 0;
    case ZCAD_CON_PERPENDICULAR:
    case ZCAD_CON_PARALLEL: return c->c < n && c->d < n;
    default: return false;
    }
}

static bool valid_sketch(const Sketch *s)
{
    if (!s || !s->point_count || s->point_count > ZCAD_POINTS ||
        s->constraint_count > ZCAD_CONSTRAINTS)
        return false;
    for (size_t i = 0; i < s->point_count; ++i)
        if (!bounded(s->points[i].x) || !bounded(s->points[i].y))
            return false;
    for (size_t i = 0; i < s->constraint_count; ++i)
        if (!valid_constraint(s->constraints+i, s->point_count))
            return false;
    return true;
}

enum { N = 2 * ZCAD_POINTS };
typedef struct {
    double matrix[N][N+1];
    double cost, peak;
} System;

static void accumulate(System *sys, size_t n, double r, const double j[N])
{
    sys->cost += r*r;
    sys->peak = fmax(sys->peak, fabs(r));
    for (size_t i = 0; i < n; ++i) {
        if (!j[i])
            continue;
        sys->matrix[i][n] -= j[i]*r;
        for (size_t k = 0; k < n; ++k)
            sys->matrix[i][k] += j[i]*j[k];
    }
}

static void gradient(double j[N], size_t i, XY g, double scale)
{
    j[2*i] += scale*g.x;
    j[2*i+1] += scale*g.y;
}

static XY delta(Point a, Point b)
{
    return (XY){a.x-b.x, a.y-b.y};
}

// Differentiate sin or cos of the difference of the two segment angles.
static bool angle_row(System *sys, const Sketch *s, const Constraint *c)
{
    XY u = delta(s->points[c->b], s->points[c->a]);
    XY v = delta(s->points[c->d], s->points[c->c]);
    double uu = u.x*u.x + u.y*u.y, vv = v.x*v.x + v.y*v.y;
    if (uu < 1e-24 || vv < 1e-24)
        return false;
    double norm = sqrt(uu*vv);
    double dot = (u.x*v.x + u.y*v.y)/norm;
    double cross = (u.x*v.y - u.y*v.x)/norm;
    bool parallel = c->kind == ZCAD_CON_PARALLEL;
    double slope = parallel ? dot : -cross;
    XY du = {-u.y/uu, u.x/uu}, dv = {-v.y/vv, v.x/vv};
    double j[N] = {};
    gradient(j, c->a, du, slope);
    gradient(j, c->b, du, -slope);
    gradient(j, c->c, dv, -slope);
    gradient(j, c->d, dv, slope);
    accumulate(sys, 2*s->point_count, parallel ? cross : dot, j);
    return true;
}

static void linear_rows(System *sys, const Sketch *s, const Constraint *c)
{
    bool pin = c->kind == ZCAD_CON_FIXED_XY;
    Point b = pin ? (Point){c->value, c->y, true} : s->points[c->b];
    XY r = delta(s->points[c->a], b);
    for (size_t k = 0; k < 2; ++k) {
        if ((!k && c->kind == ZCAD_CON_HORIZONTAL) ||
            (k && c->kind == ZCAD_CON_VERTICAL))
            continue;
        double j[N] = {};
        j[2*c->a+k] = 1;
        if (!pin)
            j[2*c->b+k] -= 1;
        accumulate(sys, 2*s->point_count, k ? r.y : r.x, j);
    }
}

static bool assemble(const Sketch *s, System *sys)
{
    *sys = (System){};
    for (size_t i = 0; i < s->constraint_count; ++i) {
        const Constraint *c = s->constraints+i;
        if (c->kind == ZCAD_CON_DISTANCE || c->kind == ZCAD_CON_POINT_ON_CIRCLE) {
            XY r = delta(s->points[c->a], s->points[c->b]);
            double length = hypot(r.x, r.y);
            XY g = length ? (XY){r.x/length, r.y/length} : (XY){1,0};
            double j[N] = {};
            gradient(j, c->a, g, 1);
            gradient(j, c->b, g, -1);
            accumulate(sys, 2*s->point_count, length-c->value, j);
        } else if (c->kind == ZCAD_CON_PARALLEL || c->kind == ZCAD_CON_PERPENDICULAR) {
            if (!angle_row(sys, s, c))
                return false;
        } else {
            linear_rows(sys, s, c);
        }
    }
    return true;
}

// Cholesky factorization of J^T J + lambda I with fixed variables eliminated.
static bool factor(double a[N][N+1], size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        for (size_t k = 0; k <= i; ++k) {
            double v = a[i][k];
            for (size_t m = 0; m < k; ++m)
                v -= a[i][m]*a[k][m];
            if (k == i) {
                if (v < 1e-20)
                    return false;
                a[i][k] = sqrt(v);
            } else {
                a[i][k] = v/a[k][k];
                if (fabs(a[i][k]) > 1e15)
                    return false;
            }
        }
    }
    return true;
}

static bool step(Sketch *s, double a[N][N+1], double damping)
{
    size_t n = 2*s->point_count;
    for (size_t i = 0; i < n; ++i) {
        if (s->points[i/2].fixed) {
            for (size_t k = 0; k < n; ++k) {
                a[i][k] = 0;
                a[k][i] = 0;
            }
            a[i][n] = 0;
        }
        a[i][i] += damping;
    }
    if (!factor(a, n))
        return false;
    for (size_t i = 0; i < n; ++i) {
        for (size_t k = 0; k < i; ++k)
            a[i][n] -= a[i][k]*a[k][n];
        a[i][n] /= a[i][i];
        if (fabs(a[i][n]) > 1e40)
            return false;
    }
    for (size_t i = n; i-- > 0;) {
        for (size_t k = i+1; k < n; ++k)
            a[i][n] -= a[k][i]*a[k][n];
        a[i][n] /= a[i][i];
        if (!bounded(a[i][n]))
            return false;
        Point *p = &s->points[i/2];
        if (!p->fixed)
            *(i%2 ? &p->y : &p->x) += a[i][n];
    }
    return true;
}

struct zcad_result zcad_sketch_solve(Sketch *s)
{
    if (!valid_sketch(s))
        return (struct zcad_result){};
    Sketch current = *s;
    double damping = 1e-3;
    System sys;
    for (unsigned i = 0; i <= 100; ++i) {
        if (!assemble(&current, &sys))
            break;
        if (sys.peak < 1e-12) {
            *s = current;
            return (struct zcad_result){true, i, sys.peak};
        }
        if (i == 100 || damping > 1e16)
            break;
        Sketch trial = current;
        double cost = sys.cost;
        if (step(&trial, sys.matrix, damping) && valid_sketch(&trial) &&
            assemble(&trial, &sys) && sys.cost < cost) {
            current = trial;
            damping = fmax(1e-14, damping*0.2);
        } else {
            damping *= 10;
        }
    }
    return (struct zcad_result){};
}

static double turn(XY a, XY b, XY c)
{
    return (b.x-a.x)*(c.y-a.y) - (b.y-a.y)*(c.x-a.x);
}

static bool overlaps(double a, double b, double c, double d)
{
    return fmax(a,b) >= fmin(c,d) && fmax(c,d) >= fmin(a,b);
}

static bool intersects(XY a, XY b, XY c, XY d)
{
    return overlaps(a.x,b.x,c.x,d.x) && overlaps(a.y,b.y,c.y,d.y) &&
           turn(a,b,c)*turn(a,b,d) <= 0 && turn(c,d,a)*turn(c,d,b) <= 0;
}

static bool profile_ok(const XY *p, size_t n)
{
    if (!p || n < 2 || n > ZCAD_PROFILE)
        return false;
    for (size_t i = 0; i < n; ++i)
        if (!bounded(p[i].x) || !bounded(p[i].y))
            return false;
    return true;
}

static bool polygon_ok(const XY *p, size_t n)
{
    double area = 0;
    for (size_t i = 0; i < n; ++i) {
        size_t next = (i+1)%n;
        if (fabs(turn(p[i], p[next], p[(i+2)%n])) < 1e-18)
            return false;
        area += turn(p[0], p[i], p[next]);
        for (size_t j = i+2; j < n; ++j) {
            size_t end = (j+1)%n;
            if (end != i && intersects(p[i], p[next], p[j], p[end]))
                return false;
        }
    }
    return area > 1e-18;
}

static void emit(Mesh *m, Vec a, Vec b, Vec c)
{
    m->triangles[m->count++] = (struct zcad_triangle){a,b,c};
}

static Vec lift(XY p, double z)
{
    return (Vec){p.x,p.y,z};
}

static bool is_ear(const XY *p, const size_t *ring, size_t n, size_t i)
{
    size_t j = (i+1)%n, k = (i+2)%n;
    XY a = p[ring[i]], b = p[ring[j]], c = p[ring[k]];
    if (turn(a,b,c) <= 1e-18)
        return false;
    for (size_t l = 0; l < n; ++l) {
        if (l == i || l == j || l == k)
            continue;
        XY q = p[ring[l]];
        if (turn(a,b,q) >= 0 && turn(b,c,q) >= 0 && turn(c,a,q) >= 0)
            return false;
    }
    return true;
}

static bool caps(const XY *p, size_t n, double h, Mesh *m)
{
    size_t ring[ZCAD_PROFILE];
    for (size_t i = 0; i < n; ++i)
        ring[i] = i;
    while (n >= 3) {
        size_t i = 0;
        while (i < n && !is_ear(p, ring, n, i))
            ++i;
        if (i == n)
            return false;
        size_t j = (i+1)%n;
        XY a = p[ring[i]], b = p[ring[j]], c = p[ring[(i+2)%n]];
        emit(m, lift(a,h), lift(b,h), lift(c,h));
        emit(m, lift(c,0), lift(b,0), lift(a,0));
        for (size_t k = j+1; k < n; ++k)
            ring[k-1] = ring[k];
        --n;
    }
    return true;
}

bool zcad_extrude_profile(const XY *p, size_t n, double h, Mesh *m)
{
    if (!m)
        return false;
    memset(m, 0, sizeof *m);
    if (!profile_ok(p,n) || n < 3 || n > (ZCAD_TRIANGLES+4)/4 ||
        !bounded(h) || h < 1e-12 || !polygon_ok(p,n))
        return false;
    if (!caps(p,n,h,m)) {
        memset(m, 0, sizeof *m);
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        XY a = p[i], b = p[(i+1)%n];
        emit(m, lift(a,0), lift(b,0), lift(b,h));
        emit(m, lift(a,0), lift(b,h), lift(a,h));
    }
    return true;
}

static Vec spin(XY rz, size_t index, size_t segments)
{
    double theta = 2*acos(-1.0)*(double)(index%segments)/(double)segments;
    return (Vec){rz.x*cos(theta), rz.x*sin(theta), rz.y};
}

bool zcad_revolve_profile(const XY *p, size_t n, size_t segments, Mesh *m)
{
    if (!m)
        return false;
    memset(m, 0, sizeof *m);
    if (!profile_ok(p,n) || segments < 3 || segments > ZCAD_TRIANGLES/(2*n))
        return false;
    for (size_t i = 0; i < n; ++i)
        if (p[i].x < 1e-12 || (i && p[i].y-p[i-1].y < 1e-12))
            return false;
    for (size_t k = 0; k < segments; ++k) {
        Vec a = spin(p[0],k,segments), b = spin(p[0],k+1,segments);
        emit(m, (Vec){0,0,a.z}, b, a);
        for (size_t i = 1; i < n; ++i) {
            Vec c = spin(p[i],k,segments), d = spin(p[i],k+1,segments);
            emit(m, a,b,d);
            emit(m, a,d,c);
            a = c;
            b = d;
        }
        emit(m, (Vec){0,0,a.z}, a,b);
    }
    return true;
}

static bool valid_vec(Vec v)
{
    return bounded(v.x) && bounded(v.y) && bounded(v.z);
}

static Vec cross(Vec a, Vec b)
{
    return (Vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double length(Vec v)
{
    return hypot(hypot(v.x,v.y),v.z);
}

static Vec unit(Vec v)
{
    double n = length(v);
    return (Vec){v.x/n,v.y/n,v.z/n};
}

// Complete each axis to a right-handed frame. Choose a seed away from the pole.
static void frame(Vec v, Vec rows[3])
{
    Vec z = unit(v);
    Vec seed = fabs(z.x) < 0.8 ? (Vec){1,0,0} : (Vec){0,1,0};
    Vec x = unit(cross(seed,z)), y = cross(z,x);
    rows[0] = (Vec){x.x,y.x,z.x};
    rows[1] = (Vec){x.y,y.y,z.y};
    rows[2] = (Vec){x.z,y.z,z.z};
}

static bool valid_face(struct zcad_face f)
{
    return valid_vec(f.origin) && valid_vec(f.axis) && length(f.axis) >= 1e-12;
}

bool zcad_mate_coaxial_planar(struct zcad_face a, struct zcad_face b,
                             struct zcad_transform *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!valid_face(a) || !valid_face(b))
        return false;
    Vec left[3], right[3];
    frame(a.axis,left);
    frame(b.axis,right);
    double target[] = {a.origin.x,a.origin.y,a.origin.z};
    for (size_t i = 0; i < 3; ++i) {
        double *r = out->rot+3*i;
        Vec u = left[i];
        for (size_t j = 0; j < 3; ++j) {
            Vec v = right[j];
            r[j] = u.x*v.x + u.y*v.y + u.z*v.z;
        }
        out->trans[i] = target[i] - (r[0]*b.origin.x+r[1]*b.origin.y+r[2]*b.origin.z);
    }
    return true;
}

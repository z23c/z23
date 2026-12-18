/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrope/zrope.h"

#include <math.h>
#include <stdint.h>

bool zr_capstan(double load, double mu, double radians, double *hold)
{
    if (!hold || !(load >= 0) || !(mu >= 0) || !(radians >= 0)) return false;
    double value = load * exp(mu * radians);
    if (!isfinite(value)) return false;
    *hold = value;
    return true;
}

bool zr_pulley(size_t strands, double efficiency, double *advantage)
{
    if (!advantage || !strands || !(efficiency > 0 && efficiency <= 1))
        return false;
    *advantage = efficiency == 1 ? (double)strands :
        -expm1((double)strands * log(efficiency)) / (1 - efficiency);
    return true;
}

static bool drum_ok(zr_drum *drum, double target, double acceleration,
                    double dt, double max_delta)
{
    return drum && isfinite(target) && acceleration > 0 && dt > 0
        && max_delta > 0 && isfinite(max_delta);
}

bool zr_winch(zr_drum *drum, double target, double acceleration,
              double dt, double max_delta)
{
    if (!drum_ok(drum, target, acceleration, dt, max_delta)) return false;
    double limit = acceleration * dt;
    double change = target - drum->speed;
    if (!isfinite(limit) || !isfinite(change) || !(drum->length > 0)) return false;
    if ((fabs(drum->speed) - limit) * dt > max_delta) return false;
    double speed = drum->speed + fmax(-limit, fmin(limit, change));
    double travel = dt * speed;
    if (!isfinite(travel)) return false;
    travel = fmax(-max_delta, fmin(max_delta, travel));
    double length = drum->length + travel;
    if (!(length > 0) || !isfinite(length) || !isfinite(travel / dt)) return false;
    *drum = (zr_drum){length, travel / dt};
    return true;
}

static bool separate(zr_vec *points, size_t count, zr_curve *curve)
{
    if (!points || !curve || count < 2 || count > SIZE_MAX / sizeof *points)
        return false;
    uintptr_t p = (uintptr_t)points, c = (uintptr_t)curve;
    return p <= c ? c - p >= count * sizeof *points : p - c >= sizeof *curve;
}

static bool shape(zr_vec l, zr_vec r, double length, zr_curve *curve)
{
    double dx = r.x - l.x, dy = r.y - l.y;
    if (!(dx > 0) || !(length > hypot(dx, dy)) || !isfinite(length)) return false;
    double ratio = sqrt(length - dy) * sqrt(length + dy) / dx;
    if (!(ratio > 1) || !isfinite(ratio)) return false;
    double lo = 0, hi = 710;
    if (ratio > sinh(hi) / hi) return false;
    for (int i = 0; i < 90; ++i) {
        double u = (lo + hi) / 2;
        if (sinh(u) / u < ratio) lo = u;
        else hi = u;
    }
    double a = dx / (lo + hi);
    double shift = atanh(dy / length);
    double x0 = l.x + dx / 2 - a * shift;
    double y0 = l.y - a * cosh(shift - hi);
    if (!(a > 0) || !isfinite(x0) || !isfinite(y0)) return false;
    *curve = (zr_curve){a, x0, y0};
    return true;
}

bool zr_catenary(zr_vec l, zr_vec r, double length, size_t n,
                 zr_vec *points, size_t capacity, zr_curve *curve)
{
    zr_curve c;
    if (n > capacity || !separate(points, n, curve) || !shape(l, r, length, &c))
        return false;
    double start = c.a * sinh((l.x - c.x0) / c.a);
    double stop = c.a * sinh((r.x - c.x0) / c.a);
    if (!(fabs((stop - start) / length - 1) < 1e-12)) return false;
    for (size_t i = 1; i < n - 1; ++i) {
        double s = start + length * ((double)i / (double)(n - 1));
        double x = c.x0 + c.a * asinh(s / c.a);
        double y = c.y0 + hypot(c.a, s);
        if (!isfinite(x) || !isfinite(y)) return false;
        points[i] = (zr_vec){x, y};
    }
    points[0] = l;
    points[n - 1] = r;
    *curve = c;
    return true;
}

static zr_vec add(zr_vec a, zr_vec b) { return (zr_vec){a.x+b.x, a.y+b.y}; }
static zr_vec sub(zr_vec a, zr_vec b) { return (zr_vec){a.x-b.x, a.y-b.y}; }
static zr_vec mul(zr_vec a, double s) { return (zr_vec){a.x*s, a.y*s}; }
static double dot(zr_vec a, zr_vec b) { return a.x*b.x + a.y*b.y; }
static zr_vec normal(zr_vec a) { return (zr_vec){-a.y, a.x}; }
static bool valid(zr_vec a) { return isfinite(a.x) && isfinite(a.y); }
static bool positive(double x) { return x > 0 && isfinite(x); }

static bool predict(zr_node *p, size_t n, double density, zr_vec g, double dt)
{
    for (size_t i = 0; i < n; ++i) {
        zr_node *v = p+i;
        if (!valid(v->position) || !valid(v->velocity) || !(v->payload >= 0))
            return false;
        double left = i ? p[i-1].rest : 0;
        double right = i+1 < n ? v->rest : 0;
        if (i+1 < n && !positive(right)) return false;
        double mass = v->payload + density * (0.5*left + 0.5*right);
        if (!positive(mass)) return false;
        v->weight = v->fixed ? 0 : 1/mass;
        v->stretch = v->bend = 0;
        v->predicted = v->position;
        if (!v->fixed)
            v->predicted = add(v->position, mul(add(v->velocity, mul(g, dt)), dt));
        if (!valid(v->predicted) || !isfinite(v->weight)) return false;
    }
    return true;
}

static bool stretch(zr_node *a, double compliance)
{
    zr_node *b = a+1;
    if (a->broken) return true;
    zr_vec d = sub(b->predicted, a->predicted);
    double length = hypot(d.x, d.y);
    double alpha = a->rest * compliance;
    double denom = a->weight + b->weight + alpha;
    if (!positive(length)) return false;
    if (denom == 0) return length == a->rest;
    if (!positive(denom)) return false;
    double delta = (a->rest - length - alpha*a->stretch) / denom;
    a->stretch += delta;
    zr_vec axis = mul(d, 1/length);
    a->predicted = sub(a->predicted, mul(axis, a->weight*delta));
    b->predicted = add(b->predicted, mul(axis, b->weight*delta));
    return isfinite(a->stretch) && valid(a->predicted) && valid(b->predicted);
}

/* Signed tangent rotation with energy EI angle^2 / (2 dual_length). */
static bool bend(zr_node *a, double compliance)
{
    zr_node *b = a+1, *c = a+2;
    if (a->broken || b->broken) return true;
    zr_vec u = sub(b->predicted, a->predicted);
    zr_vec v = sub(c->predicted, b->predicted);
    double uu = dot(u,u), vv = dot(v,v);
    if (!positive(uu) || !positive(vv)) return false;
    double angle = atan2(dot(normal(u),v), dot(u,v));
    zr_vec ga = mul(normal(u), 1/uu);
    zr_vec gc = mul(normal(v), 1/vv);
    zr_vec gb = mul(add(ga,gc), -1);
    double alpha = (0.5*a->rest + 0.5*b->rest)*compliance;
    double denom = alpha + a->weight*dot(ga,ga)
                 + b->weight*dot(gb,gb) + c->weight*dot(gc,gc);
    if (!positive(denom)) return false;
    double delta = (-angle - alpha*b->bend) / denom;
    b->bend += delta;
    a->predicted = add(a->predicted, mul(ga, a->weight*delta));
    b->predicted = add(b->predicted, mul(gb, b->weight*delta));
    c->predicted = add(c->predicted, mul(gc, c->weight*delta));
    return isfinite(b->bend) && valid(a->predicted)
        && valid(b->predicted) && valid(c->predicted);
}

static bool finish(zr_node *p, size_t n, double dt, double snap)
{
    for (size_t i = 0; i < n; ++i) {
        if (!valid(mul(sub(p[i].predicted, p[i].position), 1/dt))
            || !isfinite(p[i].stretch / (dt*dt))) return false;
    }
    for (size_t i = 0; i < n; ++i) {
        zr_node *v = p+i;
        v->velocity = mul(sub(v->predicted, v->position), 1/dt);
        v->position = v->predicted;
        v->tension = fmax(0, -v->stretch / (dt*dt));
        if (v->tension > snap) {
            v->broken = true;
            v->tension = 0;
        }
    }
    return true;
}

static bool material_ok(zr_material m)
{
    return positive(m.young) && positive(m.area) && positive(m.density)
        && positive(m.snap_tension) && m.rigidity >= 0 && isfinite(m.rigidity);
}

static bool project(zr_node *p, size_t n, unsigned iterations, double axial, double angular)
{
    for (unsigned k = 0; k < iterations; ++k) {
        if (angular)
            for (size_t i = 0; i+2 < n; ++i)
                if (!bend(p+i, angular)) return false;
        for (size_t i = 0; i+1 < n; ++i)
            if (!stretch(p+i, axial)) return false;
    }
    return true;
}

static bool step_ok(size_t capacity, size_t n, double dt, zr_vec g)
{
    return n >= 2 && n <= capacity && n <= SIZE_MAX / sizeof(zr_node)
        && valid(g) && positive(dt) && positive(dt*dt);
}

bool zr_step(zr_node *p, size_t capacity, size_t n, zr_material m,
             zr_vec g, double dt, unsigned iterations)
{
    if (!p || !iterations || !step_ok(capacity, n, dt, g)) return false;
    if (!material_ok(m)) return false;
    double axial = m.inextensible ? 0 : 1/(m.young*m.area*dt*dt);
    double angular = m.rigidity ? 1/(m.rigidity*dt*dt) : 0;
    if ((!m.inextensible && !positive(axial)) || (m.rigidity && !positive(angular)))
        return false;
    if (!predict(p, n, m.density, g, dt)) return false;
    if (!project(p, n, iterations, axial, angular)) return false;
    return finish(p, n, dt, m.snap_tension);
}

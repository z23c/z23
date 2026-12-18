/* SPDX-License-Identifier: Apache-2.0 */
#include "zbio_internal.h"
#include <float.h>

typedef struct zbio_point vec;
struct curve { vec a, b, c, d; };

static vec sub(vec a, vec b)
{
    return (vec){a.x - b.x, a.z - b.z};
}

static vec add(vec a, vec b, double k)
{
    return (vec){a.x + k * b.x, a.z + k * b.z};
}

static double dot(vec a, vec b)
{
    return a.x * b.x + a.z * b.z;
}

static double length(vec v)
{
    return hypot(v.x, v.z);
}

static vec lerp(vec a, vec b, double t)
{
    return add(a, sub(b, a), t);
}

/* Secants in centripetal time. Extend the endpoint chords linearly. */
static vec velocity(const vec *p, size_t i, size_t n)
{
    vec l = i ? sub(p[i], p[i-1]) : sub(p[1], p[0]);
    vec r = i+1 < n ? sub(p[i+1], p[i]) : l;
    double h = sqrt(length(l)), k = sqrt(length(r));
    return lerp(add((vec){0}, l, 1/h), add((vec){0}, r, 1/k), h/(h+k));
}

static struct curve segment(const struct zbio_knot *p)
{
    vec a = {0}, d = sub(p[1].point, p[0].point);
    double s = sqrt(length(sub(d, a))) / 3;
    return (struct curve){a, add(a, p[0].velocity, s), add(d, p[1].velocity, -s), d};
}

static vec derivative(struct curve q, double t)
{
    vec a = sub(q.b, q.a), b = sub(q.c, q.b), c = sub(q.d, q.c);
    return add((vec){0}, lerp(lerp(a,b,t), lerp(b,c,t), t), 3);
}

/* Composite four-point Gauss quadrature. */
static double arc_length(struct curve q, double end)
{
    double sum = 0, h = end / 32;
    for (int i = 1; i < 32; i += 2) {
        double x = i * h, a = h * 0.3399810435848563, b = h * 0.8611363115940526;
        sum += 0.6521451548625461 * (length(derivative(q,x-a)) + length(derivative(q,x+a)))
             + 0.3478548451374539 * (length(derivative(q,x-b)) + length(derivative(q,x+b)));
    }
    return sum * h;
}

static bool dimensions(size_t n, double width, double shoulder)
{
    return n >= 2 && n <= SIZE_MAX / sizeof(struct zbio_knot) &&
           width >= 0 && shoulder >= 1e-5 && width + shoulder <= 1e9;
}

/* An interior knot that nearly reverses, or nearly stalls, is a cusp. */
static bool cusp(const vec *p, size_t i, size_t n, vec v)
{
    if (!i || i+1 >= n)
        return false;
    vec l = sub(p[i], p[i-1]), r = sub(p[i+1], p[i]);
    double a = length(l), b = length(r);
    return dot(l,r) <= -0.95 * a * b || length(v) < 1e-6 * fmin(a,b);
}

bool zbio_road_init(struct zbio_road *road, const vec *points, size_t count,
                    double half_width, double shoulder, struct zbio_knot *knots)
{
    if (!road)
        return false;
    *road = (struct zbio_road){0};
    if (!points || !knots || !dimensions(count, half_width, shoulder))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_point(points[i]) ||
            (i && length(sub(points[i], points[i-1])) < 1e-5))
            return false;
    }
    for (size_t i = 0; i < count; ++i) {
        knots[i] = (struct zbio_knot){points[i], velocity(points,i,count), 0};
        if (length(knots[i].velocity) < 1e-9 || cusp(points,i,count,knots[i].velocity))
            return false;
        if (i) {
            struct curve q = segment(knots+i-1);
            knots[i].arc = knots[i-1].arc + arc_length(q,1);
            if (!(knots[i].arc > knots[i-1].arc))
                return false;
        }
    }
    *road = (struct zbio_road){knots, count, half_width, shoulder};
    return true;
}

static bool ready(const struct zbio_road *r)
{
    return r && r->knots && dimensions(r->count, r->half_width, r->shoulder);
}

bool zbio_road_eval(const struct zbio_road *road, double arc, struct zbio_frame *out)
{
    if (!ready(road) || !out || !(arc >= 0 && arc <= road->knots[road->count-1].arc))
        return false;
    const struct zbio_knot *p = road->knots;
    size_t i = 0;
    while (i+1 < road->count && p[i+1].arc <= arc)
        ++i;
    vec v = p[i].velocity;
    out->position = p[i].point;
    if (arc != p[i].arc) {
        struct curve q = segment(p+i);
        double lo = 0, hi = 1;
        for (int j = 0; j < 48; ++j) {
            double mid = (lo+hi)/2;
            if (arc_length(q,mid) < arc - p[i].arc)
                lo = mid;
            else
                hi = mid;
        }
        double t = (lo+hi)/2;
        vec a = lerp(q.a,q.b,t), b = lerp(q.b,q.c,t), c = lerp(q.c,q.d,t);
        out->position = add(p[i].point, lerp(lerp(a,b,t), lerp(b,c,t), t), 1);
        v = derivative(q,t);
    }
    double speed = length(v);
    if (!(speed > 0))
        return false;
    out->tangent = (vec){v.x/speed, v.z/speed};
    out->normal = (vec){-v.z/speed, v.x/speed};
    return true;
}

/* The difference from the linear cubic lies in the convex hull of
   the control differences. Its norm bounds the error of chord distance. */
static double closest(struct curve q, vec p, double best, unsigned depth)
{
    vec chord = sub(q.d,q.a);
    double sq = dot(chord,chord);
    double t = sq ? fmin(1, fmax(0, dot(sub(p,q.a),chord)/sq)) : 0;
    double d = length(sub(p,add(q.a,chord,t)));
    double error = fmax(length(sub(q.b,lerp(q.a,q.d,1.0/3))),
                        length(sub(q.c,lerp(q.a,q.d,2.0/3))));
    double lower = fmax(0, d-error);
    if (lower >= best)
        return best;
    if (error <= 1e-8 || depth == 28)
        return fmin(best, d);
    vec a = lerp(q.a,q.b,.5), b = lerp(q.b,q.c,.5), c = lerp(q.c,q.d,.5);
    vec l = lerp(a,b,.5), r = lerp(b,c,.5), m = lerp(l,r,.5);
    struct curve left = {q.a,a,l,m}, right = {m,r,c,q.d};
    best = closest(t < .5 ? left : right, p, best, depth+1);
    return closest(t < .5 ? right : left, p, best, depth+1);
}

bool zbio_road_distance(const struct zbio_road *road, vec p,
                        double *clearance, double *flatten)
{
    if (!ready(road) || !valid_point(p) || !clearance || !flatten)
        return false;
    double d = DBL_MAX;
    for (size_t i = 1; i < road->count; ++i)
        d = closest(segment(road->knots+i-1), sub(p, road->knots[i-1].point), d, 0);
    *clearance = d - road->half_width - road->shoulder;
    *flatten = 1 - ramp(0, road->shoulder, d - road->half_width);
    return true;
}

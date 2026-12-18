/* SPDX-License-Identifier: Apache-2.0 */
#include "zrr_internal.h"

static bool admissible(const zrr_chain *c) {
    return valid(c->hip) && valid(c->target) && valid(c->pole) && isfinite(c->upper + c->lower) &&
           c->upper > 0 && c->lower > 0 && c->min_bend_rad >= 0 && c->max_bend_rad <= acos(-1) &&
           c->min_bend_rad <= c->max_bend_rad;
}

static zrr_vec normalize(zrr_vec v) {
    double m = fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
    zrr_vec u = {v.x / m, v.y / m, v.z / m};
    return scale(u, 1 / length(u));
}

static zrr_vec side_axis(zrr_vec axis, zrr_vec pole) {
    zrr_vec normal = cross(axis, pole);
    if (length(normal) < 1e-12) {
        zrr_vec fallback = fabs(axis.x) < 0.8 ? (zrr_vec){1, 0, 0} : (zrr_vec){0, 1, 0};
        normal = cross(axis, fallback);
    }
    return cross(normalize(normal), axis);
}

/* Factored half-angle form of the cosine law preserves near-folded distances. */
static double bend_angle(double a, double b, double d) {
    if (d >= a + b)
        return 0;
    if (d <= fabs(a - b))
        return acos(-1);
    double m = fmax(a, b);
    double sum = (a + b) / m, diff = fabs(a - b) / m;
    d /= m;
    return 2 * atan2(sqrt((sum - d) * (sum + d)), sqrt((d - diff) * (d + diff)));
}

static bool solve(const zrr_chain *c, zrr_solution *out, double d, zrr_vec axis, zrr_vec side) {
    double a = c->upper, b = c->lower;
    double raw = bend_angle(a, b, d);
    double bend = fmin(c->max_bend_rad, fmax(c->min_bend_rad, raw));
    /* Rotate the planar pair so its sum lies on the reach axis. */
    double half = bend == acos(-1) ? 0 : cos(bend / 2);
    double x = half > 0.5 ? a + b * cos(bend) : (a - b) + b * (2 * half * half);
    double y = b * (2 * half * sin(bend / 2));
    double reach = hypot(x, y);
    double along = reach > 0 ? a * (x / reach) : 0;
    double height = reach > 0 ? a * (y / reach) : a;
    zrr_vec knee = add(c->hip, add(scale(axis, along), scale(side, height)));
    zrr_vec ankle = add(c->hip, scale(axis, reach));
    if (bend == raw && d >= fabs(a - b) && d <= a + b)
        ankle = c->target;
    if (!valid(knee) || !valid(ankle))
        return false;
    *out = (zrr_solution){knee, ankle, bend};
    return true;
}

bool zrr_ik(const zrr_chain *c, zrr_solution *out) {
    if (!c || !out || overlap(c, sizeof *c, out, sizeof *out) || !admissible(c))
        return false;
    zrr_vec delta = sub(c->target, c->hip);
    double d = length(delta);
    if (!isfinite(d) || length(c->pole) == 0)
        return false;
    zrr_vec axis = d > 0 ? normalize(delta) : (zrr_vec){0, -1, 0};
    return solve(c, out, d, axis, side_axis(axis, normalize(c->pole)));
}

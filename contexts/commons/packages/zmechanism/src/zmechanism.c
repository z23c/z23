/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmechanism/zmechanism.h"

#include <math.h>

static const double pi = 3.14159265358979323846;

/* Bound dimensional inputs before arithmetic, including products and powers. */
static bool scalar(double x) {
    return isfinite(x) && fabs(x) <= 1e20 && (x == 0 || fabs(x) >= 1e-20);
}

static bool positive(double x) {
    return scalar(x) && x > 0;
}

static bool valid_stage(zmec_gear_stage s) {
    return s.teeth_in && s.teeth_out && positive(s.eta) && s.eta <= 1 &&
           scalar(s.backlash_rad) && s.backlash_rad >= 0;
}

static bool accumulate(zmec_train *t, zmec_gear_stage s) {
    if (!valid_stage(s)) return false;
    double ratio = (double)s.teeth_out / s.teeth_in;
    t->ratio *= ratio;
    t->eta *= s.eta;
    t->backlash_rad = t->backlash_rad / ratio + s.backlash_rad;
    return t->ratio >= 1e-40 && t->ratio <= 1e40 && t->eta >= 1e-40 &&
           t->backlash_rad <= 1e40;
}

bool zmec_gear_train_eval(const zmec_gear_stage *stages, size_t count,
                          double speed, double torque, double load, zmec_train *out) {
    if (!out) return false;
    *out = (zmec_train){0};
    if (!stages || !count || count > SIZE_MAX / sizeof(*stages)) return false;
    if (!scalar(speed) || !scalar(torque) || !positive(load)) return false;
    zmec_train t = {.ratio = 1, .eta = 1};
    for (size_t i = 0; i < count; ++i)
        if (!accumulate(&t, stages[i])) return false;
    t.speed_rad_s = speed / t.ratio;
    t.torque_nm = torque * t.ratio * t.eta;
    t.reflected_kg_m2 = load / (t.ratio * t.ratio * t.eta);
    *out = t;
    return true;
}

bool zmec_gear_step_backlash(double width, double gap, double delta, zmec_backlash *out) {
    if (!out) return false;
    *out = (zmec_backlash){0};
    if (!isfinite(width) || width > 1e40 || !isfinite(gap) ||
        !isfinite(delta) || fabs(delta) > 1e40 || gap < 0 || gap > width)
        return false;
    if (delta >= width - gap)
        *out = (zmec_backlash){width, delta - (width - gap)};
    else if (delta <= -gap)
        *out = (zmec_backlash){0, delta + gap};
    else
        out->gap_rad = gap + delta;
    return true;
}

bool zmec_shaft_torsion(double shear, double diameter, double length,
                        double torque, zmec_shaft *out) {
    if (!out) return false;
    *out = (zmec_shaft){0};
    if (!positive(shear) || !positive(diameter) || !positive(length) || !scalar(torque))
        return false;
    double d2 = diameter * diameter;
    double polar = pi * d2 * d2 / 32;
    double k = shear * polar / length;
    *out = (zmec_shaft){polar, k, torque / k, torque * (diameter / 2) / polar};
    return true;
}

static bool valid_spring(zmec_spring s) {
    return positive(s.stiffness) && scalar(s.damping) && s.damping >= 0 &&
           scalar(s.rest) && scalar(s.min_pos) && scalar(s.max_pos) &&
           s.min_pos < s.max_pos && scalar(s.restitution) &&
           s.restitution >= 0 && s.restitution <= 1;
}

bool zmec_spring_damper_force(zmec_spring s, double x, double v, zmec_response *out) {
    if (!out) return false;
    *out = (zmec_response){0};
    if (!valid_spring(s) || !scalar(x) || !scalar(v)) return false;
    bool low = x <= s.min_pos;
    bool high = x >= s.max_pos;
    if (low) x = s.min_pos;
    if (high) x = s.max_pos;
    if ((low && v < 0) || (high && v > 0)) v *= -s.restitution;
    *out = (zmec_response){x, v, -s.stiffness * (x - s.rest) - s.damping * v, low || high};
    return true;
}

bool zmec_fourbar_grashof(zmec_links l, zmec_class *out) {
    if (!out) return false;
    *out = ZMEC_INVALID;
    long double a[] = {l.ground, l.crank, l.coupler, l.rocker};
    for (int i = 0; i < 4; ++i) {
        if (!positive((double)a[i])) return false;
        for (int j = i; j > 0 && a[j] < a[j-1]; --j) {
            long double tmp = a[j];
            a[j] = a[j-1];
            a[j-1] = tmp;
        }
    }
    /* Keep the shortest link resolved in sums and differences at tangency. */
    if (a[3] > 1e8L * a[0]) return false;
    long double excess = a[3] - a[2];
    if (excess >= a[1] + a[0]) return false;
    if (excess > a[1] - a[0]) *out = ZMEC_NON_GRASHOF;
    else if (excess == a[1] - a[0]) *out = ZMEC_CHANGE_POINT;
    else if (a[0] == l.ground) *out = ZMEC_DOUBLE_CRANK;
    else if (a[0] == l.coupler) *out = ZMEC_DOUBLE_ROCKER;
    else *out = ZMEC_CRANK_ROCKER;
    return true;
}

bool zmec_fourbar_solve(zmec_links l, double theta, int branch, zmec_pose *out) {
    if (!out) return false;
    *out = (zmec_pose){0};
    zmec_class kind;
    if (!zmec_fourbar_grashof(l, &kind) || !scalar(theta)) return false;
    if (branch != 1 && branch != -1) return false;

    long double x = l.ground - l.crank * cosl(theta);
    long double y = -l.crank * sinl(theta);
    long double d = hypotl(x, y);
    long double c = l.coupler, r = l.rocker;
    if (d == 0 || d > c + r || d < fabsl(c - r)) return false;

    /* Signed height from the factored triangle area, stable near tangency. */
    long double h = branch * sqrtl((c+r+d) * (c+r-d) * (d+fabsl(c-r)) *
                                  (d-fabsl(c-r))) / (2*d);
    long double along = ((c-r)*(c+r)/d + d) / 2;
    long double back = along - d;
    out->theta3_rad = (double)atan2l(along*y + h*x, along*x - h*y);
    out->theta4_rad = (double)atan2l(back*y + h*x, back*x - h*y);
    out->mu_rad = (double)atan2l(fabsl(h)*d, along*back + h*h);
    return true;
}

static bool valid_belt(double a, double b, double centers, double mu, double slack) {
    return positive(a) && positive(b) && positive(centers) &&
           centers - fmax(a,b) > fmin(a,b) &&
           positive(mu) && positive(slack);
}

bool zmec_pulley_eval(double a, double b, double centers, double mu, double slack,
                      double torque, double speed, zmec_pulley *out) {
    if (!out) return false;
    *out = (zmec_pulley){0};
    if (!valid_belt(a, b, centers, mu, slack) || !scalar(torque) || !scalar(speed))
        return false;
    /* Half-angle form avoids subtracting two nearly equal angles. */
    double clearance = (centers - fmax(a,b)) + fmin(a,b);
    double wrap = 4 * atan(sqrt(clearance / (centers + fabs(a-b))));
    double exponent = mu * wrap;
    if (exponent <= 0 || exponent > 600) return false;
    double limit = a * slack * expm1(exponent);
    double ratio = b / a;
    *out = (zmec_pulley){ratio, wrap, exp(exponent), limit, speed / ratio,
                         fabs(torque) > limit};
    return true;
}

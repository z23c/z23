/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool hand_unit(vec a, vec *out)
{
    double m = fmax(fabs(a.x), fmax(fabs(a.y), fabs(a.z)));
    if (!(m > 0) || !finite_vec(a)) return false;
    vec scaled = {a.x/m, a.y/m, a.z/m};
    *out = scale(scaled, 1 / length(scaled));
    return true;
}

static bool orientation(vec normal, vec forward, zdq_pose *rotation, zdq_matrix *inverse)
{
    vec y, hint, x;
    if (!hand_unit(normal, &y) || !hand_unit(forward, &hint)) return false;
    vec side = cross(hint, y);
    if (length(side) < 1e-12 || !hand_unit(side, &x)) return false;
    vec z = cross(x, y);
    zdq_matrix m = {{{x.x, y.x, z.x, 0}, {x.y, y.y, z.y, 0},
                     {x.z, y.z, z.z, 0}, {0, 0, 0, 1}}};
    *inverse = (zdq_matrix){{{x.x, x.y, x.z, 0}, {y.x, y.y, y.z, 0},
                             {z.x, z.y, z.z, 0}, {0, 0, 0, 1}}};
    return zdq_from_matrix(m, rotation);
}

static double softened_reach(double distance, double low, double high)
{
    double band = .08 * (high - low);
    double start = high - band;
    if (distance <= start || band == 0) return clamp(distance, low, high);
    return start - band * expm1((start - distance) / band);
}

static vec bend_direction(vec dir, vec pole, const zdq_matrix *inverse)
{
    vec side = {0}, p = {0};
    if (hand_unit(pole, &p)) {
        vec rejection = sub(p, scale(dir, dot(p, dir)));
        if (length(rejection) > 1e-12 && hand_unit(rejection, &side)) return side;
    }
    vec y = {inverse->m[1][0], inverse->m[1][1], inverse->m[1][2]};
    vec z = {inverse->m[2][0], inverse->m[2][1], inverse->m[2][2]};
    vec fallback = fabs(dot(dir, y)) < fabs(dot(dir, z)) ? y : z;
    if (!hand_unit(sub(fallback, scale(dir, dot(fallback, dir))), &side))
        return (vec){0, 1, 0};
    return side;
}

static vec place_elbow(vec dir, vec side, double reach, double upper, double lower)
{
    double a = upper / fmax(upper, lower);
    double b = lower / fmax(upper, lower);
    double d = reach / fmax(upper, lower);
    double c = d > 0 ? ((a - b) * (a + b) / d + d) / (2 * a) : 0;
    c = clamp(c, -1, 1);
    return scale(add(scale(dir, c), scale(side, sqrt((1 - c) * (1 + c)))), upper);
}

static bool bone_preserved(vec a, vec b, double expected)
{
    return fabs(length(sub(a, b)) / expected - 1) <= 1e-9;
}

bool hand_place(const struct zhandik_request *r, struct zhandik_result *out,
                vec *palm_shift, zdq_matrix *world_to_palm)
{
    zdq_pose rotation;
    if (!orientation(r->surface_normal, r->forward_hint, &rotation, world_to_palm))
        return false;
    vec root = {r->shoulder.x, r->shoulder.y, r->shoulder.z};
    vec pole = {r->pole.x, r->pole.y, r->pole.z};
    vec delta = sub(r->wrist_goal, root);
    double distance = length(delta);
    double low = fabs(r->upper_m - r->lower_m), high = r->upper_m + r->lower_m;
    if (!isfinite(distance) || !isfinite(high) || !finite_vec(sub(pole, root)))
        return false;
    vec dir = {-world_to_palm->m[2][0], -world_to_palm->m[2][1], -world_to_palm->m[2][2]};
    hand_unit(delta, &dir);
    double reach = softened_reach(distance, low, high);
    vec side = bend_direction(dir, sub(pole, root), world_to_palm);
    out->elbow = add(root, place_elbow(dir, side, reach, r->upper_m, r->lower_m));
    out->wrist = reach == distance ? r->wrist_goal : add(root, scale(dir, reach));
    out->reach_saturated = distance < low || distance > high;
    if (!zdq_make(rotation.real, out->wrist, &out->palm) ||
        !zdq_point(out->palm, (vec){0}, &out->wrist)) return false;
    *palm_shift = direction(world_to_palm, sub(out->wrist, r->wrist_goal));
    return finite_vec(*palm_shift) && bone_preserved(root, out->elbow, r->upper_m) &&
           bone_preserved(out->elbow, out->wrist, r->lower_m);
}

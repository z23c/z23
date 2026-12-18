/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

static const zg_vec3 axes[] = {{1,0,0}, {0,1,0}, {0,0,1}};

struct section {
    zg_vec3 origin, normal, tangent;
    double depth, half_width;
    bool round;
};

static bool valid_box(const zg_aabb *box)
{
    return zg_finite(box->min) && zg_finite(box->max) &&
           box->min.x <= box->max.x && box->min.y <= box->max.y && box->min.z <= box->max.z;
}

static bool valid_limits(const zg_request *r)
{
    return zcontract_si_finite_mass(r->mass_kg) &&
           zcontract_si_finite_mass(r->max_single_hand_kg) &&
           zcontract_si_finite_mass(r->max_two_hand_kg) &&
           r->max_two_hand_kg >= r->max_single_hand_kg &&
           zcontract_si_finite_dt(r->hand_span_m) &&
           zcontract_si_finite_dt(r->palm_thickness_m) &&
           zcontract_si_finite_dt(r->max_carry_span_m);
}

static bool valid_request(const zg_request *r)
{
    if (!r || !zg_valid_pose(&r->object_pose) || !valid_limits(r)) return false;
    if (r->hand_side != ZG_LEFT && r->hand_side != ZG_RIGHT) return false;
    if (r->obstacle_count && !r->obstacles) return false;
    for (size_t i = 0; i < r->obstacle_count; ++i)
        if (!valid_box(&r->obstacles[i])) return false;
    return true;
}

static double clearance_guard(const zg_request *r)
{
    double extent = fmax(zg_bound(&r->shape), zg_max_abs(r->object_pose.pos));
    extent = fmax(extent, fmax(r->hand_span_m, r->palm_thickness_m));
    return (64 * DBL_EPSILON) * extent;
}

static zg_vec3 tangent_to(zg_vec3 n)
{
    zg_vec3 ref = fabs(n.y) > 0.9 ? axes[0] : axes[1];
    zg_vec3 tangent = {0};
    (void)zg_unit(zg_sub(ref, zg_scale(n, zg_dot(ref, n))), &tangent);
    return tangent;
}

static struct section box_section(zg_vec3 half, zg_vec3 normal)
{
    const double h[] = {half.x, half.y, half.z};
    unsigned axis = normal.x != 0 ? 0 : (normal.y != 0 ? 1 : 2);
    unsigned i = (axis + 1) % 3, j = (axis + 2) % 3;
    unsigned narrow = h[i] <= h[j] ? i : j;
    return (struct section){{0}, normal, axes[narrow], h[axis], h[narrow], false};
}

static struct section make_section(const zg_shape *s, zg_vec3 n)
{
    switch (s->kind) {
    case ZG_BOX:
        return box_section(s->box_half_extents_m, n);
    case ZG_CYLINDER: {
        double r = s->cylinder.radius_m;
        if (n.y != 0)
            return (struct section){{0}, n, axes[0], s->cylinder.half_height_m, r, false};
        zg_vec3 tangent = zg_cross(n, axes[1]);
        double orient = fabs(n.x) >= fabs(n.z) ? n.x : n.z;
        if (orient < 0) tangent = zg_scale(tangent, -1);
        return (struct section){{0}, n, tangent, r, r, true};
    }
    case ZG_SPHERE:
        return (struct section){{0}, n, tangent_to(n),
                               s->sphere_radius_m, s->sphere_radius_m, true};
    case ZG_TORUS_HANDLE: {
        double r = s->torus.tube_radius_m;
        return (struct section){zg_scale(n, s->torus.major_radius_m), n, axes[1], r, r, true};
    }
    }
    return (struct section){0};
}

static zg_vec3 world_point(const zg_request *r, const struct section *s,
                           double normal, double tangent)
{
    zg_vec3 p = zg_add(s->origin, zg_add(zg_scale(s->normal, normal),
                                       zg_scale(s->tangent, tangent)));
    return zg_add(r->object_pose.pos, zg_rotate(r->object_pose.quat_xyzw, p));
}

static zg_digit round_digit(const zg_request *r, const struct section *s, double sign,
                            double pad, double guard, bool carry)
{
    double radius = s->depth;
    double sine = carry ? fmin(sqrt(0.5), r->hand_span_m * 0.22 / radius) : 1;
    double cosine = sqrt(fmax(0, 1 - sine*sine));
    double palm = radius + r->palm_thickness_m + guard;
    double center = radius + pad + guard;
    double tangent = center * sine;
    /* Intersect the palm's support plane with the pad's circular support
     * line. A pad behind the palm plane so obtained is reached from outside. */
    double elbow = fmax(tangent, (center - palm * cosine) / sine);
    return (zg_digit){
        world_point(r, s, radius*cosine, sign*radius*sine),
        {world_point(r, s, palm, sign*elbow),
         world_point(r, s, center*cosine, sign*tangent)}
    };
}

static zg_digit flat_digit(const zg_request *r, const struct section *s, double sign,
                           double pad, double guard, bool carry)
{
    double palm = s->depth + r->palm_thickness_m + guard;
    if (carry) {
        double t = sign * fmin(s->half_width*0.5, r->hand_span_m*0.22);
        return (zg_digit){world_point(r, s, s->depth, t),
                          {world_point(r, s, palm, t),
                           world_point(r, s, s->depth + pad + guard, t)}};
    }
    double t = sign * (s->half_width + pad + guard);
    return (zg_digit){world_point(r, s, 0, sign*s->half_width),
                      {world_point(r, s, palm, t), world_point(r, s, 0, t)}};
}

static zg_hand make_hand(const zg_request *r, struct section s, zg_hand_side side,
                         double guard, zg_grasp_kind kind)
{
    bool carry = kind == ZG_TWO_HAND_CARRY;
    const double palm = s.depth + r->palm_thickness_m + guard;
    double pad = fmin(r->palm_thickness_m * 0.5, r->hand_span_m * 0.04);
    pad = fmin(pad, fmin(s.depth, s.half_width) * 0.25);
    if (kind == ZG_PRECISION_PINCH) pad *= 0.5;
    const double sign = side == ZG_RIGHT ? 1 : -1;
    zg_quat object = r->object_pose.quat_xyzw;
    zg_vec3 n = zg_rotate(object, s.normal);
    zg_vec3 y = zg_rotate(object, zg_scale(s.tangent, sign));
    zg_quat wrist = zg_basis_quat(zg_cross(y, n), y, n);
    zg_digit (*make_digit)(const zg_request *, const struct section *, double,
                           double, double, bool) = s.round ? round_digit : flat_digit;
    double curl = carry ? 0.3 : 1 - fmin(0.85, 1.6 * (s.half_width / r->hand_span_m));
    return (zg_hand){
        .wrist = {world_point(r, &s, palm + r->palm_thickness_m, -sign*r->hand_span_m*0.25),
                  wrist},
        .side = side,
        .palm_center = world_point(r, &s, palm, 0),
        .palm_contact = world_point(r, &s, s.depth, 0),
        .palm_normal = n,
        .finger_curl = curl,
        .pad_radius_m = pad,
        .fingers = make_digit(r, &s, sign, pad, guard, carry || kind == ZG_LATERAL_KEY),
        .thumb = make_digit(r, &s, -sign, pad, guard, carry)
    };
}

static zg_grasp_kind posture(zg_shape_kind shape, double width_fraction)
{
    if (shape == ZG_SPHERE) return ZG_SPHERICAL_PALM;
    if (width_fraction <= 0.20) return ZG_PRECISION_PINCH;
    if (shape == ZG_BOX && width_fraction <= 0.45) return ZG_LATERAL_KEY;
    return ZG_POWER_CYLINDER;
}

static unsigned directions(zg_shape_kind shape, zg_vec3 preferred, zg_vec3 out[12])
{
    if (shape == ZG_BOX) {
        for (unsigned i = 0; i < 3; ++i) {
            out[2*i] = axes[i];
            out[2*i+1] = zg_scale(axes[i], -1);
        }
        return 6;
    }

    zg_vec3 radial = axes[0];
    (void)zg_unit((zg_vec3){preferred.x, 0, preferred.z}, &radial);
    zg_vec3 around = zg_cross(radial, axes[1]);
    const double d = sqrt(0.5);
    const double x[] = {1, d, 0, -d, -1, -d, 0, d};
    const double y[] = {0, d, 1, d, 0, -d, -1, -d};
    for (unsigned i = 0; i < 8; ++i)
        out[i] = zg_add(zg_scale(radial, x[i]), zg_scale(around, y[i]));
    if (shape == ZG_TORUS_HANDLE) return 8;
    out[8] = axes[1];
    out[9] = zg_scale(axes[1], -1);
    if (shape != ZG_SPHERE) return 10;
    out[10] = preferred;
    out[11] = zg_scale(preferred, -1);
    return 12;
}

struct search {
    const zg_request *r;
    zg_vec3 outward, travel;
    double guard;
    double best_score;
    bool feasible;
    zg_grasp best;
};

static void consider_single(struct search *s, zg_vec3 n)
{
    const zg_request *r = s->r;
    struct section sec = make_section(&r->shape, n);
    if (2 * sec.half_width > r->hand_span_m) return;
    double score = zg_dot(zg_rotate(r->object_pose.quat_xyzw, n), s->outward);
    if (score <= 0) return;
    s->feasible = true;
    if (score <= s->best_score) return;
    zg_grasp_kind kind = posture(r->shape.kind, zg_width(&r->shape) / r->hand_span_m);
    zg_grasp candidate = {.kind = kind, .hand_count = 1,
                          .hands = {make_hand(r, sec, r->hand_side, s->guard, kind)}};
    if (zg_blocked(r, &candidate.hands[0], s->travel)) return;
    s->best = candidate;
    s->best_score = score;
}

static void consider_carry(struct search *s, zg_vec3 n)
{
    const zg_request *r = s->r;
    zg_vec3 world = zg_rotate(r->object_pose.quat_xyzw, n);
    if (fabs(world.y) > 0.95) return;
    /* The requested hand leads; the other hand keeps its opposing contact. */
    double facing = zg_dot(world, s->outward);
    if (r->hand_side == ZG_LEFT) facing = -facing;
    if (facing <= 0) return;
    struct section right = make_section(&r->shape, n);
    double apart = zg_dot(right.origin, n) + right.depth +
                   2*r->palm_thickness_m + s->guard;
    double span = 2 * hypot(apart, r->hand_span_m*0.25);
    if (span > r->max_carry_span_m) return;
    s->feasible = true;
    double score = facing - fabs(world.y);
    if (score <= s->best_score) return;
    struct section left = make_section(&r->shape, zg_scale(n, -1));
    zg_grasp candidate = {.kind = ZG_TWO_HAND_CARRY, .hand_count = 2,
        .hands = {make_hand(r, left, ZG_LEFT, s->guard, ZG_TWO_HAND_CARRY),
                  make_hand(r, right, ZG_RIGHT, s->guard, ZG_TWO_HAND_CARRY)}};
    if (zg_blocked(r, &candidate.hands[0], s->travel) ||
        zg_blocked(r, &candidate.hands[1], s->travel)) return;
    s->best = candidate;
    s->best_score = score;
}

static zg_status synthesize(const zg_request *r, zg_vec3 outward, double guard, zg_grasp *out)
{
    zg_vec3 candidates[12];
    zg_vec3 preferred = zg_unrotate(r->object_pose.quat_xyzw, outward);
    unsigned count = directions(r->shape.kind, preferred, candidates);
    struct search search = {.r = r, .outward = outward, .guard = guard,
                            .travel = zg_scale(outward, r->hand_span_m * 0.5),
                            .best_score = -INFINITY};
    if (r->mass_kg <= r->max_single_hand_kg && zg_width(&r->shape) <= r->hand_span_m) {
        for (unsigned i = 0; i < count; ++i) consider_single(&search, candidates[i]);
    }
    if (!search.best.hand_count && r->mass_kg <= r->max_two_hand_kg) {
        for (unsigned i = 0; i < count; ++i) consider_carry(&search, candidates[i]);
    }
    if (!search.best.hand_count) return search.feasible ? ZG_OBSTRUCTED : ZG_UNREACHABLE;
    *out = search.best;
    return ZG_OK;
}

zg_status zg_solve_grasp(const zg_request *r, zg_grasp *out)
{
    if (!out || !valid_request(r)) return ZG_INVALID;
    zg_vec3 approach;
    if (!zg_unit(r->approach_dir, &approach)) return ZG_INVALID;
    double bound = zg_bound(&r->shape);
    if (!(bound > 0) || bound > DBL_MAX / 64) return ZG_INVALID;
    double guard = clearance_guard(r);
    if (guard == 0 || guard >= fmin(r->palm_thickness_m, r->hand_span_m) / 128)
        return ZG_INVALID;
    if (guard >= zg_min_dimension(&r->shape) * 0.125) return ZG_INVALID;
    if (fmax(zg_max_abs(r->object_pose.pos),
             fmax(r->hand_span_m, r->palm_thickness_m)) > DBL_MAX / 64)
        return ZG_INVALID;
    return synthesize(r, zg_scale(approach, -1), guard, out);
}

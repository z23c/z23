/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcharacter/zcharacter.h"

#include <float.h>
#include <math.h>
#include <string.h>

static const double k_pi = 3.14159265358979323846264338327950288;
static const double k_ground_snap = 0.06;
static const double k_epsilon = 1e-9;
static const double k_min_extent = 1e-6;
static const double k_number_limit = 1e100;
static const double k_scale_quantum = 1000000.0;
static const uint64_t k_fnv_offset = UINT64_C(14695981039346656037);
static const uint64_t k_fnv_prime = UINT64_C(1099511628211);

enum {
    ZCHAR_CONTACT_PLANE = 1,
    ZCHAR_CONTACT_AABB = 2,
    ZCHAR_SUPPORT_NONE = 0,
    ZCHAR_SUPPORT_GROUND = 1,
    ZCHAR_SUPPORT_STEEP = 2,
    ZCHAR_MAX_SLIDES = 8,
    ZCHAR_MAX_SUBSTEPS = 64
};

struct zchar_contact {
    double normal[3];
    double penetration;
    size_t index;
    int kind;
};

struct zchar_support {
    double normal[3];
    double penetration;
    bool found;
    bool walkable;
};

static double zchar_length3(double x, double y, double z)
{
    return hypot(x, hypot(y, z));
}

static double zchar_dot3(const double a[3], const double b[3])
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

static double zchar_clamp(double value, double low, double high)
{
    if (value < low)
        return low;
    if (value > high)
        return high;
    return value;
}

static bool zchar_finite3(const double v[3])
{
    return isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

static bool zchar_bounded3(const double v[3])
{
    return zchar_finite3(v) && fabs(v[0]) <= k_number_limit &&
           fabs(v[1]) <= k_number_limit && fabs(v[2]) <= k_number_limit;
}

static bool zchar_bounded(double value)
{
    return isfinite(value) && fabs(value) <= k_number_limit;
}

/* True when value can be a divisor without underflowing to zero. */
static bool zchar_safe_divisor(double value)
{
    return isfinite(value) && fabs(value) >= k_min_extent;
}

static bool zchar_divide(double numer, double denom, double *out)
{
    if (!isfinite(numer) || !zchar_safe_divisor(denom))
        return false;
    double value = numer / denom;
    if (!isfinite(value))
        return false;
    *out = value;
    return true;
}

static bool zchar_controller_shape_ok(const struct zchar_controller *c)
{
    if (!zchar_bounded(c->radius) || !zchar_bounded(c->height) ||
        !zchar_bounded(c->max_slope_deg) || !zchar_bounded(c->step_height))
        return false;
    return isfinite(c->radius) && c->radius >= k_min_extent &&
           c->height >= 2.0 * c->radius &&
           c->max_slope_deg >= 0.0 && c->max_slope_deg <= 89.0 &&
           c->step_height >= 0.0;
}

static bool zchar_controller_motion_ok(const struct zchar_controller *c)
{
    if (!zchar_bounded(c->gravity) || c->gravity < 0.0 ||
        !isfinite(c->air_control) || c->air_control < 0.0 ||
        c->air_control > 1.0)
        return false;
    if (!zchar_bounded(c->walk_speed) || !zchar_bounded(c->run_speed) ||
        c->walk_speed <= 0.0 || c->run_speed < c->walk_speed)
        return false;
    return zchar_bounded(c->acceleration) && c->acceleration >= 0.0 &&
           zchar_bounded(c->jump_speed) && c->jump_speed > 0.0;
}

static bool zchar_controller_config_ok(const struct zchar_controller *c)
{
    return zchar_controller_shape_ok(c) && zchar_controller_motion_ok(c);
}

static bool zchar_controller_ok(const struct zchar_controller *c)
{
    if (!c || !zchar_controller_config_ok(c))
        return false;
    if (!zchar_bounded3(c->position) || !zchar_bounded3(c->velocity) ||
        !zchar_bounded3(c->ground_normal))
        return false;
    if (!zchar_bounded(c->coyote_time) || c->coyote_time < 0.0 ||
        !zchar_bounded(c->jump_buffer) || c->jump_buffer < 0.0 ||
        !zchar_bounded(c->coyote_remaining) || c->coyote_remaining < 0.0 ||
        !zchar_bounded(c->jump_buffer_remaining) ||
        c->jump_buffer_remaining < 0.0)
        return false;
    return c->state >= ZCHAR_IDLE && c->state <= ZCHAR_CROUCH;
}

static bool zchar_plane_normal(const struct zchar_plane *plane, double out[3],
                               double *offset)
{
    if (!zchar_bounded3(plane->normal))
        return false;
    double length = zchar_length3(plane->normal[0], plane->normal[1],
                                  plane->normal[2]);
    /* Equivalent planes (n, d) and (k n, k d) must share one unit form. */
    if (!zchar_divide(plane->normal[0], length, &out[0]) ||
        !zchar_divide(plane->normal[1], length, &out[1]) ||
        !zchar_divide(plane->normal[2], length, &out[2]) ||
        !zchar_divide(plane->offset, length, offset))
        return false;
    return true;
}

static bool zchar_aabb_ok(const struct zchar_aabb *box)
{
    if (!zchar_bounded3(box->min) || !zchar_bounded3(box->max))
        return false;
    return box->min[0] <= box->max[0] && box->min[1] <= box->max[1] &&
           box->min[2] <= box->max[2];
}

static bool zchar_world_ok(const struct zchar_world *world)
{
    if (!world || world->aabb_count > ZCHAR_MAX_OBSTACLES ||
        world->plane_count > ZCHAR_MAX_OBSTACLES)
        return false;
    if ((world->aabb_count && !world->aabbs) ||
        (world->plane_count && !world->planes))
        return false;
    for (size_t i = 0; i < world->aabb_count; ++i) {
        if (!zchar_aabb_ok(&world->aabbs[i]))
            return false;
    }
    for (size_t i = 0; i < world->plane_count; ++i) {
        double normal[3];
        double offset = 0.0;
        if (!zchar_bounded(world->planes[i].offset) ||
            !zchar_plane_normal(&world->planes[i], normal, &offset))
            return false;
    }
    return true;
}

void zchar_controller_init(struct zchar_controller *c, double radius,
                           double height)
{
    if (!c)
        return;
    memset(c, 0, sizeof(*c));
    c->radius = radius;
    c->height = height;
    c->max_slope_deg = 50.0;
    c->step_height = 0.35;
    c->gravity = 20.0;
    c->air_control = 0.35;
    c->coyote_time = 0.12;
    c->jump_buffer = 0.12;
    c->walk_speed = 2.0;
    c->run_speed = 6.0;
    c->acceleration = 30.0;
    c->jump_speed = 7.0;
    c->ground_normal[1] = 1.0;
    c->state = ZCHAR_IDLE;
}

static bool zchar_plane_contact(const struct zchar_controller *c,
                                const struct zchar_plane *plane, size_t index,
                                struct zchar_contact *out)
{
    double normal[3];
    double offset = 0.0;
    if (!zchar_plane_normal(plane, normal, &offset))
        return false;
    double segment = c->height - 2.0 * c->radius;
    double along = zchar_dot3(normal, c->position) + c->radius * normal[1];
    if (normal[1] < 0.0)
        along += segment * normal[1];
    double penetration = c->radius - (along - offset);
    if (penetration < -k_ground_snap)
        return false;
    out->normal[0] = normal[0];
    out->normal[1] = normal[1];
    out->normal[2] = normal[2];
    out->penetration = penetration;
    out->index = index;
    out->kind = ZCHAR_CONTACT_PLANE;
    return true;
}

static void zchar_axis_contact(const struct zchar_controller *c,
                               const struct zchar_aabb *box,
                               struct zchar_contact *out)
{
    double best = box->max[0] + c->radius - c->position[0];
    out->normal[0] = 1.0;
    out->normal[1] = 0.0;
    out->normal[2] = 0.0;
    double candidate = c->position[0] - box->min[0] + c->radius;
    if (candidate < best) {
        best = candidate;
        out->normal[0] = -1.0;
    }
    candidate = box->max[2] + c->radius - c->position[2];
    if (candidate < best) {
        best = candidate;
        out->normal[0] = 0.0;
        out->normal[2] = 1.0;
    }
    candidate = c->position[2] - box->min[2] + c->radius;
    if (candidate < best) {
        best = candidate;
        out->normal[2] = -1.0;
    }
    candidate = box->max[1] - c->position[1];
    if (candidate < best) {
        best = candidate;
        out->normal[0] = 0.0;
        out->normal[1] = 1.0;
        out->normal[2] = 0.0;
    }
    candidate = c->position[1] + c->height - box->min[1];
    if (candidate < best) {
        best = candidate;
        out->normal[0] = 0.0;
        out->normal[1] = -1.0;
        out->normal[2] = 0.0;
    }
    out->penetration = best;
}

static bool zchar_aabb_contact(const struct zchar_controller *c,
                               const struct zchar_aabb *box, size_t index,
                               struct zchar_contact *out)
{
    double low = c->position[1] + c->radius;
    double high = c->position[1] + c->height - c->radius;
    double segment_y;
    double closest_y;
    if (low > box->max[1]) {
        segment_y = low;
        closest_y = box->max[1];
    } else if (high < box->min[1]) {
        segment_y = high;
        closest_y = box->min[1];
    } else {
        segment_y = zchar_clamp(low, box->min[1], box->max[1]);
        closest_y = segment_y;
    }
    double dx = c->position[0] -
                zchar_clamp(c->position[0], box->min[0], box->max[0]);
    double dy = segment_y - closest_y;
    double dz = c->position[2] -
                zchar_clamp(c->position[2], box->min[2], box->max[2]);
    double distance = zchar_length3(dx, dy, dz);
    if (zchar_safe_divisor(distance)) {
        double penetration = c->radius - distance;
        if (penetration < -k_ground_snap)
            return false;
        if (!zchar_divide(dx, distance, &out->normal[0]) ||
            !zchar_divide(dy, distance, &out->normal[1]) ||
            !zchar_divide(dz, distance, &out->normal[2]))
            return false;
        out->penetration = penetration;
    } else {
        zchar_axis_contact(c, box, out);
    }
    out->index = index;
    out->kind = ZCHAR_CONTACT_AABB;
    return true;
}

static bool zchar_deepest_contact(const struct zchar_controller *c,
                                  const struct zchar_world *world,
                                  double minimum, struct zchar_contact *best)
{
    bool found = false;
    double penetration = minimum;
    for (size_t i = 0; i < world->plane_count; ++i) {
        struct zchar_contact contact;
        if (!zchar_plane_contact(c, &world->planes[i], i, &contact) ||
            contact.penetration <= penetration)
            continue;
        *best = contact;
        penetration = contact.penetration;
        found = true;
    }
    for (size_t i = 0; i < world->aabb_count; ++i) {
        struct zchar_contact contact;
        if (!zchar_aabb_contact(c, &world->aabbs[i], i, &contact) ||
            contact.penetration <= penetration)
            continue;
        *best = contact;
        penetration = contact.penetration;
        found = true;
    }
    return found;
}

static void zchar_support_consider(const struct zchar_contact *contact,
                                   double slope_cos, struct zchar_support *best)
{
    if (contact->normal[1] <= 0.0 || contact->penetration > k_epsilon)
        return;
    bool walkable = contact->normal[1] >= slope_cos;
    if (best->found && best->walkable && !walkable)
        return;
    if (best->found && best->walkable == walkable &&
        fabs(best->penetration) <= fabs(contact->penetration))
        return;
    best->normal[0] = contact->normal[0];
    best->normal[1] = contact->normal[1];
    best->normal[2] = contact->normal[2];
    best->penetration = contact->penetration;
    best->walkable = walkable;
    best->found = true;
}

static struct zchar_support zchar_find_support(
    const struct zchar_controller *c, const struct zchar_world *world)
{
    struct zchar_support best = {0};
    double radians = 0.0;
    double slope_cos = 1.0;
    if (zchar_divide(c->max_slope_deg * k_pi, 180.0, &radians)) {
        double value = cos(radians);
        if (isfinite(value))
            slope_cos = value;
    }
    for (size_t i = 0; i < world->plane_count; ++i) {
        struct zchar_contact contact;
        if (zchar_plane_contact(c, &world->planes[i], i, &contact))
            zchar_support_consider(&contact, slope_cos, &best);
    }
    for (size_t i = 0; i < world->aabb_count; ++i) {
        struct zchar_contact contact;
        if (zchar_aabb_contact(c, &world->aabbs[i], i, &contact))
            zchar_support_consider(&contact, slope_cos, &best);
    }
    return best;
}

static int zchar_apply_support(struct zchar_controller *c,
                               const struct zchar_world *world)
{
    struct zchar_support support = zchar_find_support(c, world);
    if (!support.found || zchar_dot3(c->velocity, support.normal) > k_epsilon)
        return ZCHAR_SUPPORT_NONE;
    for (size_t i = 0; i < 3; ++i)
        c->position[i] += support.normal[i] * support.penetration;
    double into = zchar_dot3(c->velocity, support.normal);
    if (into < 0.0) {
        for (size_t i = 0; i < 3; ++i)
            c->velocity[i] -= support.normal[i] * into;
    }
    memcpy(c->ground_normal, support.normal, sizeof(c->ground_normal));
    return support.walkable ? ZCHAR_SUPPORT_GROUND : ZCHAR_SUPPORT_STEEP;
}

static bool zchar_capsule_clear(const struct zchar_controller *c,
                                const struct zchar_world *world)
{
    for (size_t i = 0; i < world->plane_count; ++i) {
        struct zchar_contact contact;
        if (zchar_plane_contact(c, &world->planes[i], i, &contact) &&
            contact.penetration > k_epsilon)
            return false;
    }
    for (size_t i = 0; i < world->aabb_count; ++i) {
        struct zchar_contact contact;
        if (zchar_aabb_contact(c, &world->aabbs[i], i, &contact) &&
            contact.penetration > k_epsilon)
            return false;
    }
    return true;
}

static bool zchar_try_step(struct zchar_controller *c,
                           const struct zchar_world *world, size_t index)
{
    double top = world->aabbs[index].max[1];
    double rise = top - c->position[1];
    if (rise <= k_epsilon || rise > c->step_height + k_epsilon)
        return false;
    struct zchar_controller lifted = *c;
    lifted.position[1] = top + k_epsilon;
    if (!zchar_capsule_clear(&lifted, world))
        return false;
    c->position[1] = lifted.position[1];
    return true;
}

static void zchar_remove_into_velocity(struct zchar_controller *c,
                                       const double normal[3])
{
    double into = zchar_dot3(c->velocity, normal);
    if (into >= 0.0)
        return;
    for (size_t i = 0; i < 3; ++i)
        c->velocity[i] -= normal[i] * into;
}

static void zchar_block_step(const struct zchar_controller *c,
                             const struct zchar_aabb *box,
                             struct zchar_contact *contact)
{
    double dx = c->position[0] -
                zchar_clamp(c->position[0], box->min[0], box->max[0]);
    double dz = c->position[2] -
                zchar_clamp(c->position[2], box->min[2], box->max[2]);
    double distance = hypot(dx, dz);
    double nx = 0.0;
    double nz = 0.0;
    if (!zchar_divide(dx, distance, &nx) || !zchar_divide(dz, distance, &nz))
        return;
    contact->normal[0] = nx;
    contact->normal[1] = 0.0;
    contact->normal[2] = nz;
    contact->penetration = c->radius - distance;
}

static void zchar_resolve_blocked_steps(struct zchar_controller *c,
                                        const struct zchar_world *world,
                                        bool allow_step)
{
    if (!allow_step)
        return;
    for (size_t i = 0; i < world->aabb_count; ++i) {
        struct zchar_contact contact;
        if (!zchar_aabb_contact(c, &world->aabbs[i], i, &contact) ||
            contact.normal[1] < 0.0 || contact.normal[1] >= 0.5)
            continue;
        double rise = world->aabbs[i].max[1] - c->position[1];
        if (rise <= k_epsilon || rise > c->step_height + k_epsilon)
            continue;
        struct zchar_controller probe = *c;
        if (zchar_try_step(&probe, world, i))
            continue;
        zchar_block_step(c, &world->aabbs[i], &contact);
        if (contact.penetration < -k_epsilon)
            continue;
        if (contact.penetration > 0.0) {
            for (size_t axis = 0; axis < 3; ++axis)
                c->position[axis] += contact.normal[axis] *
                                     (contact.penetration + k_epsilon);
        }
        zchar_remove_into_velocity(c, contact.normal);
    }
}

static bool zchar_move_substep(struct zchar_controller *c,
                               const struct zchar_world *world, double dt,
                               bool allow_step)
{
    for (size_t i = 0; i < 3; ++i)
        c->position[i] += c->velocity[i] * dt;
    for (int iteration = 0; iteration < ZCHAR_MAX_SLIDES; ++iteration) {
        struct zchar_contact contact;
        if (!zchar_deepest_contact(c, world, k_epsilon, &contact)) {
            zchar_resolve_blocked_steps(c, world, allow_step);
            return true;
        }
        double rise = contact.kind == ZCHAR_CONTACT_AABB
                          ? world->aabbs[contact.index].max[1] - c->position[1]
                          : 0.0;
        if (contact.kind == ZCHAR_CONTACT_AABB && allow_step &&
            contact.normal[1] >= 0.0 && contact.normal[1] < 0.5 &&
            rise > k_epsilon && rise <= c->step_height + k_epsilon) {
            if (zchar_try_step(c, world, contact.index))
                continue;
            zchar_block_step(c, &world->aabbs[contact.index], &contact);
        }
        if (contact.normal[1] < -0.5 && c->velocity[1] > 0.0)
            c->ceiling_hit = true;
        for (size_t i = 0; i < 3; ++i)
            c->position[i] += contact.normal[i] *
                              (contact.penetration + k_epsilon);
        zchar_remove_into_velocity(c, contact.normal);
    }
    struct zchar_contact remaining;
    return !zchar_deepest_contact(c, world, k_epsilon, &remaining);
}

static bool zchar_step_motion(struct zchar_controller *c,
                              const struct zchar_world *world, double dt,
                              bool allow_step)
{
    if (!isfinite(dt) || !(dt > 0.0))
        return false;
    double travel = zchar_length3(c->velocity[0] * dt, c->velocity[1] * dt,
                                  c->velocity[2] * dt);
    double half_radius = 0.5 * c->radius;
    if (!isfinite(travel) || !isfinite(half_radius) || !(half_radius > 0.0))
        return false;
    double needed = travel / half_radius;
    if (!isfinite(needed) || needed > ZCHAR_MAX_SUBSTEPS)
        return false;
    size_t count = (size_t)ceil(needed);
    if (count == 0)
        count = 1;
    double slice = 0.0;
    if (!zchar_divide(dt, (double)count, &slice) || !(slice > 0.0))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!zchar_move_substep(c, world, slice, allow_step))
            return false;
    }
    return true;
}

static void zchar_approach_horizontal(struct zchar_controller *c,
                                      const struct zchar_input *input,
                                      double acceleration, double dt)
{
    double x = input->move[0];
    double z = input->move[1];
    double length = hypot(x, z);
    if (length > 1.0) {
        if (!zchar_divide(x, length, &x) || !zchar_divide(z, length, &z)) {
            x = 0.0;
            z = 0.0;
        }
    }
    double speed = input->run ? c->run_speed : c->walk_speed;
    if (input->crouch)
        speed *= 0.5;
    double dx = x * speed - c->velocity[0];
    double dz = z * speed - c->velocity[2];
    double distance = hypot(dx, dz);
    double amount = acceleration * dt;
    double step_x = 0.0;
    double step_z = 0.0;
    if (!isfinite(distance) || !isfinite(amount) || distance <= amount ||
        !zchar_divide(dx * amount, distance, &step_x) ||
        !zchar_divide(dz * amount, distance, &step_z)) {
        c->velocity[0] = x * speed;
        c->velocity[2] = z * speed;
        return;
    }
    c->velocity[0] += step_x;
    c->velocity[2] += step_z;
}

static void zchar_slide_gravity(struct zchar_controller *c, double dt)
{
    const double *n = c->ground_normal;
    c->velocity[0] += c->gravity * n[0] * n[1] * dt;
    c->velocity[1] -= c->gravity * (1.0 - n[1] * n[1]) * dt;
    c->velocity[2] += c->gravity * n[2] * n[1] * dt;
}

static void zchar_prepare_velocity(struct zchar_controller *c,
                                   const struct zchar_input *input, int support,
                                   double dt)
{
    bool grounded = support == ZCHAR_SUPPORT_GROUND && c->grounded;
    double acceleration = c->acceleration *
                          (grounded ? 1.0 : c->air_control);
    zchar_approach_horizontal(c, input, acceleration, dt);
    if (support == ZCHAR_SUPPORT_STEEP && !c->grounded) {
        zchar_slide_gravity(c, dt);
    } else if (!c->grounded) {
        c->velocity[1] -= c->gravity * dt;
    } else if (c->ground_normal[1] > k_epsilon) {
        const double *n = c->ground_normal;
        double vertical = 0.0;
        double horizontal = -(n[0] * c->velocity[0] + n[2] * c->velocity[2]);
        if (zchar_divide(horizontal, n[1], &vertical))
            c->velocity[1] = vertical;
    }
}

static void zchar_expire(double *timer, double dt)
{
    *timer -= dt;
    if (*timer < 0.0)
        *timer = 0.0;
}

static void zchar_jump(struct zchar_controller *c)
{
    c->velocity[1] = c->jump_speed;
    c->grounded = false;
    c->coyote_remaining = 0.0;
    c->jump_buffer_remaining = 0.0;
}

static void zchar_update_state(struct zchar_controller *c, int support,
                               const struct zchar_input *input)
{
    c->grounded = support == ZCHAR_SUPPORT_GROUND;
    double speed = hypot(c->velocity[0], c->velocity[2]);
    if (support == ZCHAR_SUPPORT_STEEP) {
        c->state = ZCHAR_SLIDE;
    } else if (!c->grounded) {
        c->state = c->velocity[1] > 0.01 ? ZCHAR_JUMP : ZCHAR_FALL;
    } else if (input->crouch) {
        c->state = ZCHAR_CROUCH;
    } else if (input->run && speed > c->walk_speed + 0.01) {
        c->state = ZCHAR_RUN;
    } else if (speed > 0.05) {
        c->state = ZCHAR_WALK;
    } else {
        c->state = ZCHAR_IDLE;
    }
}

static bool zchar_step_args_ok(const struct zchar_controller *controller,
                               const struct zchar_input *input,
                               const struct zchar_world *world, double dt)
{
    if (!zchar_controller_ok(controller) || !input)
        return false;
    if (!isfinite(input->move[0]) || !isfinite(input->move[1]) ||
        !zchar_world_ok(world))
        return false;
    return isfinite(dt) && dt >= DBL_MIN && dt <= 0.25;
}

bool zchar_step(struct zchar_controller *controller,
                const struct zchar_input *input,
                const struct zchar_world *world, double dt)
{
    if (!zchar_step_args_ok(controller, input, world, dt))
        return false;
    struct zchar_controller next = *controller;
    next.ceiling_hit = false;
    if (input->jump)
        next.jump_buffer_remaining = next.jump_buffer;
    else
        zchar_expire(&next.jump_buffer_remaining, dt);
    int support = zchar_apply_support(&next, world);
    next.grounded = support == ZCHAR_SUPPORT_GROUND;
    if (next.grounded)
        next.coyote_remaining = next.coyote_time;
    else
        zchar_expire(&next.coyote_remaining, dt);
    if (next.jump_buffer_remaining > 0.0 &&
        (next.grounded || next.coyote_remaining > 0.0)) {
        zchar_jump(&next);
        support = ZCHAR_SUPPORT_NONE;
    }
    zchar_prepare_velocity(&next, input, support, dt);
    bool allow_step = (next.grounded || next.coyote_remaining > 0.0) &&
                      next.velocity[1] <= 0.1;
    if (!zchar_step_motion(&next, world, dt, allow_step))
        return false;
    support = zchar_apply_support(&next, world);
    next.grounded = support == ZCHAR_SUPPORT_GROUND;
    if (next.grounded) {
        next.coyote_remaining = next.coyote_time;
        if (next.jump_buffer_remaining > 0.0) {
            zchar_jump(&next);
            support = ZCHAR_SUPPORT_NONE;
        }
    }
    zchar_update_state(&next, support, input);
    if (!zchar_controller_ok(&next))
        return false;
    *controller = next;
    return true;
}

static bool zchar_name_ok(const char *name)
{
    if (!name)
        return false;
    for (size_t i = 0; i < ZCHAR_AVATAR_NAME_CAP; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == 0)
            return i > 0;
        bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        bool digit = c >= '0' && c <= '9';
        if (!alpha && !digit && c != '_' && c != '-')
            return false;
    }
    return false;
}

static void zchar_name_copy(char *dst, const char *src)
{
    size_t i = 0;
    while (src[i]) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static bool zchar_traits_ok(const double scale[3], const uint8_t color[4])
{
    if (!scale || !color || !zchar_finite3(scale))
        return false;
    for (size_t i = 0; i < 3; ++i) {
        if (scale[i] <= 0.0 || scale[i] > 1000.0)
            return false;
    }
    return true;
}

static bool zchar_avatar_ok(const struct zchar_avatar *avatar)
{
    if (!avatar || avatar->slot_count > ZCHAR_AVATAR_MAX_SLOTS ||
        !zchar_traits_ok(avatar->scale, avatar->color))
        return false;
    for (size_t i = 0; i < avatar->slot_count; ++i) {
        const struct zchar_avatar_slot *slot = &avatar->slots[i];
        if (!zchar_name_ok(slot->slot) || !zchar_name_ok(slot->item) ||
            !zchar_traits_ok(slot->scale, slot->color))
            return false;
        if (slot->kind != ZCHAR_EQUIPMENT && slot->kind != ZCHAR_COSMETIC)
            return false;
        if (i && strcmp(avatar->slots[i - 1].slot, slot->slot) >= 0)
            return false;
    }
    return true;
}

void zchar_avatar_init(struct zchar_avatar *avatar)
{
    if (!avatar)
        return;
    memset(avatar, 0, sizeof(*avatar));
    for (size_t i = 0; i < 3; ++i)
        avatar->scale[i] = 1.0;
    for (size_t i = 0; i < 4; ++i)
        avatar->color[i] = 255;
}

bool zchar_avatar_set_traits(struct zchar_avatar *avatar,
                             const double scale[3], const uint8_t color[4])
{
    if (!zchar_avatar_ok(avatar) || !zchar_traits_ok(scale, color))
        return false;
    struct zchar_avatar next = *avatar;
    memcpy(next.scale, scale, sizeof(next.scale));
    memcpy(next.color, color, sizeof(next.color));
    *avatar = next;
    return true;
}

bool zchar_avatar_set_slot(struct zchar_avatar *avatar, const char *slot,
                           const char *item, enum zchar_slot_kind kind,
                           const double scale[3], const uint8_t color[4])
{
    if (!zchar_avatar_ok(avatar) || !zchar_name_ok(slot) ||
        !zchar_name_ok(item) || !zchar_traits_ok(scale, color) ||
        (kind != ZCHAR_EQUIPMENT && kind != ZCHAR_COSMETIC))
        return false;
    struct zchar_avatar next = *avatar;
    size_t at = 0;
    while (at < next.slot_count && strcmp(next.slots[at].slot, slot) < 0)
        ++at;
    bool replace = at < next.slot_count &&
                   strcmp(next.slots[at].slot, slot) == 0;
    if (!replace && next.slot_count == ZCHAR_AVATAR_MAX_SLOTS)
        return false;
    if (!replace) {
        for (size_t i = next.slot_count; i > at; --i)
            next.slots[i] = next.slots[i - 1];
        ++next.slot_count;
    }
    memset(&next.slots[at], 0, sizeof(next.slots[at]));
    zchar_name_copy(next.slots[at].slot, slot);
    zchar_name_copy(next.slots[at].item, item);
    next.slots[at].kind = kind;
    memcpy(next.slots[at].scale, scale, sizeof(next.slots[at].scale));
    memcpy(next.slots[at].color, color, sizeof(next.slots[at].color));
    *avatar = next;
    return true;
}

bool zchar_avatar_clear_slot(struct zchar_avatar *avatar, const char *slot)
{
    if (!zchar_avatar_ok(avatar) || !zchar_name_ok(slot))
        return false;
    size_t at = 0;
    while (at < avatar->slot_count && strcmp(avatar->slots[at].slot, slot) != 0)
        ++at;
    if (at == avatar->slot_count)
        return false;
    struct zchar_avatar next = *avatar;
    for (size_t i = at + 1; i < next.slot_count; ++i)
        next.slots[i - 1] = next.slots[i];
    --next.slot_count;
    memset(&next.slots[next.slot_count], 0, sizeof(next.slots[0]));
    *avatar = next;
    return true;
}

const struct zchar_avatar_slot *zchar_avatar_get_slot(
    const struct zchar_avatar *avatar, const char *slot)
{
    if (!avatar || !slot || avatar->slot_count > ZCHAR_AVATAR_MAX_SLOTS)
        return NULL;
    for (size_t i = 0; i < avatar->slot_count; ++i) {
        if (strcmp(avatar->slots[i].slot, slot) == 0)
            return &avatar->slots[i];
    }
    return NULL;
}

static uint64_t zchar_hash_byte(uint64_t hash, uint8_t byte)
{
    return (hash ^ byte) * k_fnv_prime;
}

static uint64_t zchar_hash_u32(uint64_t hash, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        hash = zchar_hash_byte(hash, (uint8_t)(value >> (8 * i)));
    return hash;
}

static uint64_t zchar_hash_u64(uint64_t hash, uint64_t value)
{
    hash = zchar_hash_u32(hash, (uint32_t)value);
    return zchar_hash_u32(hash, (uint32_t)(value >> 32));
}

static uint64_t zchar_hash_bytes(uint64_t hash, const void *bytes, size_t size)
{
    const uint8_t *data = bytes;
    for (size_t i = 0; i < size; ++i)
        hash = zchar_hash_byte(hash, data[i]);
    return hash;
}

static uint64_t zchar_hash_name(uint64_t hash, const char *name)
{
    size_t size = strlen(name);
    hash = zchar_hash_u32(hash, (uint32_t)size);
    return zchar_hash_bytes(hash, name, size);
}

static uint64_t zchar_hash_traits(uint64_t hash, const double scale[3],
                                  const uint8_t color[4])
{
    for (size_t i = 0; i < 3; ++i) {
        uint64_t quantized = (uint64_t)(scale[i] * k_scale_quantum + 0.5);
        hash = zchar_hash_u64(hash, quantized);
    }
    return zchar_hash_bytes(hash, color, 4);
}

uint64_t zchar_avatar_digest(const struct zchar_avatar *avatar)
{
    if (!zchar_avatar_ok(avatar))
        return 0;
    static const char domain[] = "zcharacter.avatar.v1";
    uint64_t hash = k_fnv_offset;
    hash = zchar_hash_bytes(hash, domain, sizeof(domain) - 1);
    hash = zchar_hash_traits(hash, avatar->scale, avatar->color);
    hash = zchar_hash_u64(hash, avatar->slot_count);
    for (size_t i = 0; i < avatar->slot_count; ++i) {
        const struct zchar_avatar_slot *slot = &avatar->slots[i];
        hash = zchar_hash_name(hash, slot->slot);
        hash = zchar_hash_name(hash, slot->item);
        hash = zchar_hash_u32(hash, (uint32_t)slot->kind);
        hash = zchar_hash_traits(hash, slot->scale, slot->color);
    }
    return hash ? hash : 1;
}

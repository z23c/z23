/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Skeleton setup, XPBD substepping, contacts, impulses and the digest.
 */
#include <string.h>

#include "zrg_math.h"

enum { SUBSTEPS = 8, ITERATIONS = 12, SETTLE = 6 };

/* Shorter steps would underflow the squared substep that compliance divides by. */
static const double MIN_DT = 1e-6;

struct joint_seed { double x, y, z, radius, mass; };

static const struct joint_seed seeds[ZRG_NODE_COUNT] = {
    {0.00, 0.95, 0.00, 0.11, 11}, {0.00, 1.10, 0.01, 0.10, 8},
    {0.00, 1.30, 0.02, 0.12, 12}, {0.00, 1.62, 0.04, 0.10, 5},
    {0.19, 1.42, 0.02, 0.07, 3}, {0.21, 1.12, 0.02, 0.05, 2},
    {0.22, 0.86, 0.02, 0.04, 1},
    {-0.19, 1.42, 0.02, 0.07, 3}, {-0.21, 1.12, 0.02, 0.05, 2},
    {-0.22, 0.86, 0.02, 0.04, 1},
    {0.10, 0.92, 0.00, 0.08, 6}, {0.10, 0.50, 0.00, 0.06, 4},
    {0.10, 0.08, 0.00, 0.08, 2},
    {-0.10, 0.92, 0.00, 0.08, 6}, {-0.10, 0.50, 0.00, 0.06, 4},
    {-0.10, 0.08, 0.00, 0.08, 2},
};

static double span(const struct zrg_ragdoll *r, struct zrg_bone b)
{
    return v_len(v_sub(r->pos[b.child], r->pos[b.parent]));
}

bool zrg_init(struct zrg_ragdoll *r, double x, double floor_y, double z)
{
    if (!r || !isfinite(x) || !isfinite(floor_y) || !isfinite(z))
        return false;
    *r = (struct zrg_ragdoll){.floor_y = floor_y, .restitution = 0.2,
                              .friction = 0.6};
    for (int i = 0; i < ZRG_NODE_COUNT; ++i) {
        const struct joint_seed *s = &seeds[i];
        r->rest[i] = (V){s->x, s->y, s->z};
        r->pos[i] = (V){x + s->x, floor_y + s->y, z + s->z};
        r->radius[i] = s->radius;
        r->inv_mass[i] = 1.0 / s->mass;
    }
    for (int i = 0; i < ZRG_BONE_COUNT; ++i)
        r->bone_len[i] = span(r, zrg_bones[i]);
    for (int i = 0; i < ZRG_STRUT_COUNT; ++i)
        r->strut_len[i] = span(r, zrg_struts[i]);
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i)
        r->hinge_axis[i] = (V){1, 0, 0};
    return true;
}

/* XPBD distance constraint. Compliance is near rigid. */
static void solve_distance(struct zrg_ragdoll *r, struct zrg_bone b,
                           double rest, double alpha, double *lambda)
{
    double wa = r->inv_mass[b.parent], wb = r->inv_mass[b.child];
    V delta = v_sub(r->pos[b.child], r->pos[b.parent]);
    double len = v_len(delta);
    if (wa + wb <= 0 || len <= 1e-9)
        return;
    double step = (-(len - rest) - alpha * *lambda) / (wa + wb + alpha);
    *lambda += step;
    V fix = v_mul(delta, step / len);
    r->pos[b.parent] = v_sub(r->pos[b.parent], v_mul(fix, wa));
    r->pos[b.child] = v_add(r->pos[b.child], v_mul(fix, wb));
}

static void solve_lengths(struct zrg_ragdoll *r, double alpha, double *lambda)
{
    for (int i = 0; i < ZRG_STRUT_COUNT; ++i)
        solve_distance(r, zrg_struts[i], r->strut_len[i], alpha,
                       &lambda[ZRG_BONE_COUNT + i]);
    for (int i = 0; i < ZRG_BONE_COUNT; ++i)
        solve_distance(r, zrg_bones[i], r->bone_len[i], alpha, &lambda[i]);
}

/* Push a sphere out of one box through its nearest face. */
static void box_contact(const struct zrg_aabb *box, double radius, V *p, V *n)
{
    double depth[6] = {
        p->x - (box->min.x - radius), (box->max.x + radius) - p->x,
        p->y - (box->min.y - radius), (box->max.y + radius) - p->y,
        p->z - (box->min.z - radius), (box->max.z + radius) - p->z,
    };
    int best = 0;
    for (int i = 0; i < 6; ++i) {
        if (depth[i] <= 0)
            return;
        if (depth[i] < depth[best])
            best = i;
    }
    double sign = best % 2 ? 1.0 : -1.0;
    V normal = {best / 2 == 0 ? sign : 0, best / 2 == 1 ? sign : 0,
                best / 2 == 2 ? sign : 0};
    *p = v_add(*p, v_mul(normal, depth[best]));
    *n = normal;
}

static void solve_contacts(struct zrg_ragdoll *r, V *normals)
{
    for (int i = 0; i < ZRG_NODE_COUNT; ++i) {
        if (r->inv_mass[i] <= 0)
            continue;
        double low = r->floor_y + r->radius[i];
        if (r->pos[i].y < low) {
            r->pos[i].y = low;
            normals[i] = (V){0, 1, 0};
        }
        for (uint32_t k = 0; k < r->box_count; ++k)
            box_contact(&r->boxes[k], r->radius[i], &r->pos[i], &normals[i]);
    }
}

/* Restitution along the contact normal, friction across it. */
static void bounce(const struct zrg_ragdoll *r, V *vel, V before, V normal)
{
    if (v_dot(normal, normal) == 0)
        return;
    double incoming = v_dot(before, normal);
    double out = incoming < -0.5 ? -incoming * r->restitution : 0;
    V slide = v_reject(*vel, normal);
    *vel = v_add(v_mul(slide, 1.0 - r->friction * 0.25), v_mul(normal, out));
}

static void substep(struct zrg_ragdoll *r, double h)
{
    V old[ZRG_NODE_COUNT], before[ZRG_NODE_COUNT];
    V normals[ZRG_NODE_COUNT] = {0};
    double lambda[ZRG_BONE_COUNT + ZRG_STRUT_COUNT] = {0};
    double alpha = 1e-9 / (h * h);
    for (int i = 0; i < ZRG_NODE_COUNT; ++i) {
        old[i] = r->pos[i];
        if (r->inv_mass[i] > 0)
            r->vel[i].y -= 9.81 * h;
        else
            r->vel[i] = (V){0};
        before[i] = r->vel[i];
        r->pos[i] = v_add(r->pos[i], v_mul(r->vel[i], h));
    }
    zrg_update_axes(r);
    for (int pass = 0; pass < ITERATIONS; ++pass) {
        zrg_solve_posture(r);
        zrg_solve_limits(r);
        solve_lengths(r, alpha, lambda);
        solve_contacts(r, normals);
    }
    for (int pass = 0; pass < SETTLE; ++pass) {
        solve_lengths(r, alpha, lambda);
        solve_contacts(r, normals);
    }
    for (int i = 0; i < ZRG_NODE_COUNT; ++i) {
        r->vel[i] = v_mul(v_sub(r->pos[i], old[i]), 0.999 / h);
        bounce(r, &r->vel[i], before[i], normals[i]);
    }
    zrg_damp_posture(r, h);
}

static bool valid_state(const struct zrg_ragdoll *r)
{
    for (int i = 0; i < ZRG_NODE_COUNT; ++i)
        if (!v_finite(r->pos[i]) || !v_finite(r->vel[i])
            || !(r->inv_mass[i] >= 0) || !(r->radius[i] > 0))
            return false;
    return isfinite(r->floor_y) && (!r->box_count || r->boxes);
}

static bool valid_tuning(const struct zrg_ragdoll *r)
{
    return r->active_strength >= 0 && r->active_strength <= 1
        && r->restitution >= 0 && r->restitution <= 1
        && r->friction >= 0 && r->friction <= 1;
}

bool zrg_step(struct zrg_ragdoll *r, double dt)
{
    if (!r || !(dt >= MIN_DT && dt <= 0.05) || !valid_state(r) || !valid_tuning(r))
        return false;
    struct zrg_ragdoll next = *r;
    for (int i = 0; i < SUBSTEPS; ++i)
        substep(&next, dt / SUBSTEPS);
    if (!valid_state(&next))
        return false;
    *r = next;
    return true;
}

uint32_t zrg_blast(struct zrg_ragdoll *r, struct zrg_vec3 centre,
                   double radius, double impulse)
{
    if (!r || !v_finite(centre) || !(radius > 0) || !isfinite(radius)
        || !(impulse >= 0) || !isfinite(impulse))
        return 0;
    uint32_t reached = 0;
    for (int i = 0; i < ZRG_NODE_COUNT; ++i) {
        V away = v_sub(r->pos[i], centre);
        double distance = v_len(away);
        if (distance >= radius)
            continue;
        ++reached;
        double speed = impulse * (1.0 - distance / radius) * r->inv_mass[i];
        V push = v_mul(v_unit(away, (V){0, 1, 0}), fmin(speed, 30.0));
        r->vel[i] = v_add(r->vel[i], push);
    }
    return reached;
}

static uint64_t hash_vec(uint64_t h, V v)
{
    const double parts[3] = {v.x, v.y, v.z};
    for (int i = 0; i < 3; ++i) {
        uint64_t bits;
        static_assert(sizeof bits == sizeof parts[i]);
        memcpy(&bits, &parts[i], sizeof bits);
        for (int k = 0; k < 8; ++k, bits >>= 8)
            h = (h ^ (bits & 255u)) * 1099511628211ULL;
    }
    return h;
}

uint64_t zrg_digest(const struct zrg_ragdoll *r)
{
    if (!r)
        return 0;
    uint64_t h = 14695981039346656037ULL;
    for (int i = 0; i < ZRG_NODE_COUNT; ++i)
        h = hash_vec(hash_vec(h, r->pos[i]), r->vel[i]);
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i)
        h = hash_vec(h, r->hinge_axis[i]);
    return h;
}

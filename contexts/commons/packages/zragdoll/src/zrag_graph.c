/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zragdoll/zragdoll.h"

#include <float.h>
#include <math.h>

typedef struct zrag_vec3 Vec;
typedef struct { double x, y, z; } Wide;

static Wide widen(Vec a)
{
    return (Wide){a.x, a.y, a.z};
}

static Wide add(Wide a, Wide b)
{
    return (Wide){a.x + b.x, a.y + b.y, a.z + b.z};
}

static Wide sub(Wide a, Wide b)
{
    return (Wide){a.x - b.x, a.y - b.y, a.z - b.z};
}

static Wide scale(Wide a, double s)
{
    return (Wide){a.x * s, a.y * s, a.z * s};
}

static double length(Wide a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static bool fits(Wide a)
{
    return fabs(a.x) <= (double)FLT_MAX
        && fabs(a.y) <= (double)FLT_MAX && fabs(a.z) <= (double)FLT_MAX;
}

static Vec narrow(Wide a)
{
    return (Vec){(float)a.x, (float)a.y, (float)a.z};
}

static bool valid_node(const struct zrag_node *n)
{
    return fits(widen(n->pos)) && fits(widen(n->prev_pos)) && fits(widen(n->vel))
        && isfinite(n->inv_mass) && n->inv_mass >= 0 && isfinite(n->radius) && n->radius > 0;
}

static bool valid_joint(const struct zrag_joint *j, uint32_t count)
{
    return j->parent < count && j->child < count && j->child != j->parent
        && j->rest_len > 0 && isfinite(j->rest_len)
        && j->max_cone_cos >= -1 && j->max_cone_cos <= 1
        && fabs(length(widen(j->ref_axis)) - 1) <= 1e-6;
}

bool zrag_validate(const struct zrag_body *body)
{
    if (!body || !body->nodes || !body->node_count || body->node_count > ZRAG_MAX_NODES
        || (body->joint_count && !body->joints))
        return false;
    for (uint32_t i = 0; i < body->node_count; ++i)
        if (!valid_node(&body->nodes[i]))
            return false;
    for (uint32_t i = 0; i < body->joint_count; ++i)
        if (!valid_joint(&body->joints[i], body->node_count))
            return false;
    return true;
}

static Wide cone_direction(Wide delta, const struct zrag_joint *j)
{
    Wide axis = widen(j->ref_axis);
    axis = scale(axis, 1 / length(axis));
    double len = length(delta);
    if (len == 0)
        return axis;
    Wide dir = scale(delta, 1 / len);
    double cosine = dir.x * axis.x + dir.y * axis.y + dir.z * axis.z;
    double limit = j->max_cone_cos;
    if (cosine >= limit || limit == -1)
        return dir;
    Wide tangent = sub(dir, scale(axis, cosine));
    /* Antiparallel bones have no preferred meridian. Pick a stable perpendicular. */
    if (length(tangent) < 1e-8)
        tangent = fabs(axis.x) > 0.5 ? (Wide){-axis.y, axis.x, 0}
                                    : (Wide){0, -axis.z, axis.y};
    return add(scale(axis, limit), scale(tangent, sqrt(1 - limit * limit) / length(tangent)));
}

static void project(const struct zrag_body *body, Wide *pos, const struct zrag_joint *j)
{
    double a = body->nodes[j->parent].inv_mass;
    double b = body->nodes[j->child].inv_mass;
    if (a + b == 0)
        return;
    Wide delta = sub(pos[j->child], pos[j->parent]);
    Wide target = scale(cone_direction(delta, j), j->rest_len);
    /* Reconstruct around the mass center to avoid cancellation on long stretches. */
    Wide center = add(scale(pos[j->parent], b / (a + b)), scale(pos[j->child], a / (a + b)));
    pos[j->parent] = sub(center, scale(target, a / (a + b)));
    pos[j->child] = add(center, scale(target, b / (a + b)));
}

static bool finish_node(struct zrag_node *n, Wide p, double floor_y, double dt)
{
    if (n->inv_mass == 0)
        return true;
    if (!fits(p))
        return false;
    Vec next = narrow(p);
    Wide motion = sub(widen(next), widen(n->pos));
    if (p.y <= floor_y + (double)n->radius) {
        motion.x *= 0.75;
        motion.z *= 0.75;
        motion.y = 0;
    }
    Wide prev = sub(widen(next), motion);
    Wide vel = scale(motion, 1 / dt);
    if (!fits(prev) || !fits(vel))
        return false;
    n->prev_pos = narrow(prev);
    n->pos = next;
    n->vel = narrow(vel);
    return true;
}

static bool simulate(const struct zrag_body *body, double floor_y, Wide accel,
                     double dt, uint32_t iters)
{
    Wide pos[ZRAG_MAX_NODES];
    for (uint32_t i = 0; i < body->node_count; ++i) {
        const struct zrag_node *n = &body->nodes[i];
        pos[i] = widen(n->pos);
        if (n->inv_mass > 0)
            pos[i] = add(pos[i], add(sub(pos[i], widen(n->prev_pos)), scale(accel, dt * dt)));
    }
    for (uint32_t pass = 0; pass < iters; ++pass) {
        for (uint32_t k = 0; k < body->joint_count; ++k)
            project(body, pos, &body->joints[k]);
        for (uint32_t i = 0; i < body->node_count; ++i)
            if (body->nodes[i].inv_mass > 0)
                pos[i].y = fmax(pos[i].y, floor_y + (double)body->nodes[i].radius);
    }
    struct zrag_node result[ZRAG_MAX_NODES];
    for (uint32_t i = 0; i < body->node_count; ++i) {
        result[i] = body->nodes[i];
        if (!finish_node(&result[i], pos[i], floor_y, dt))
            return false;
    }
    for (uint32_t i = 0; i < body->node_count; ++i)
        body->nodes[i] = result[i];
    return true;
}

bool zrag_step(struct zrag_body *body, float floor_y, const float gravity[3],
               float dt_s, uint32_t solver_iters)
{
    if (!zrag_validate(body) || !gravity || !isfinite(floor_y)
        || !isfinite(dt_s) || dt_s <= 0 || !solver_iters)
        return false;
    Wide accel = {gravity[0], gravity[1], gravity[2]};
    return fits(accel) && simulate(body, floor_y, accel, dt_s, solver_iters);
}

static Vec blend(Vec target, Vec physical, double weight)
{
    if (weight == 0)
        return target;
    return narrow(add(scale(widen(target), 1 - weight), scale(widen(physical), weight)));
}

bool zrag_blend_pose(struct zrag_body *body, const Vec *anim_positions, float physics_weight)
{
    if (!zrag_validate(body) || !anim_positions || !(physics_weight >= 0 && physics_weight <= 1))
        return false;
    for (uint32_t i = 0; i < body->node_count; ++i)
        if (!fits(widen(anim_positions[i])))
            return false;
    if (physics_weight == 1)
        return true;
    for (uint32_t i = 0; i < body->node_count; ++i) {
        struct zrag_node *n = &body->nodes[i];
        n->pos = blend(anim_positions[i], n->pos, physics_weight);
        n->prev_pos = blend(anim_positions[i], n->prev_pos, physics_weight);
        n->vel = narrow(scale(widen(n->vel), physics_weight));
    }
    return true;
}

static bool valid_graph(const struct zrag_fracture *f)
{
    if (!f || !f->frag_count || f->frag_count > ZRAG_MAX_FRAGS || (f->bond_count && !f->bonds))
        return false;
    for (uint32_t i = 0; i < f->bond_count; ++i) {
        const struct zrag_bond *b = &f->bonds[i];
        if (b->frag_a >= f->frag_count || b->frag_b >= f->frag_count || b->frag_a == b->frag_b
            || !isfinite(b->strength) || b->strength < 0)
            return false;
    }
    return true;
}

bool zrag_fracture_apply_impulse(struct zrag_fracture *frac, const Vec *frag_centers,
                                 Vec impact_point, float impact_radius, float impulse_mag,
                                 uint32_t *out_broken_count)
{
    if (!out_broken_count)
        return false;
    *out_broken_count = 0;
    if (!valid_graph(frac) || !frag_centers || !fits(widen(impact_point))
        || !isfinite(impact_radius) || impact_radius <= 0 || !isfinite(impulse_mag) || impulse_mag < 0)
        return false;
    for (uint32_t i = 0; i < frac->frag_count; ++i)
        if (!fits(widen(frag_centers[i])))
            return false;
    for (uint32_t i = 0; i < frac->bond_count; ++i) {
        struct zrag_bond *b = &frac->bonds[i];
        Wide mid = scale(add(widen(frag_centers[b->frag_a]), widen(frag_centers[b->frag_b])), 0.5);
        double distance = length(sub(mid, widen(impact_point)));
        double stress = (double)impulse_mag * fmax(0, 1 - distance / (double)impact_radius);
        if (!b->broken && stress > (double)b->strength) {
            b->broken = true;
            ++*out_broken_count;
        }
    }
    return true;
}

static uint32_t visit_island(struct zrag_fracture *f, uint16_t root, uint16_t id)
{
    uint16_t queue[ZRAG_MAX_FRAGS];
    queue[0] = root;
    uint32_t tail = 1;
    bool anchored = false;
    f->island_ids[root] = id;
    for (uint32_t head = 0; head < tail; ++head) {
        uint16_t v = queue[head];
        anchored |= f->anchored[v];
        for (uint32_t i = 0; i < f->bond_count; ++i) {
            const struct zrag_bond *b = &f->bonds[i];
            if (b->broken || (b->frag_a != v && b->frag_b != v))
                continue;
            uint16_t peer = b->frag_a == v ? b->frag_b : b->frag_a;
            if (f->island_ids[peer] == UINT16_MAX) {
                f->island_ids[peer] = id;
                queue[tail++] = peer;
            }
        }
    }
    return anchored ? 0 : tail;
}

bool zrag_fracture_compute_islands(struct zrag_fracture *frac,
                                   uint32_t *out_island_count, uint32_t *out_detached_frags)
{
    if (out_island_count)
        *out_island_count = 0;
    if (out_detached_frags)
        *out_detached_frags = 0;
    if (!out_island_count || !out_detached_frags || out_island_count == out_detached_frags
        || !valid_graph(frac) || !frac->anchored || !frac->island_ids)
        return false;
    for (uint16_t i = 0; i < frac->frag_count; ++i)
        frac->island_ids[i] = UINT16_MAX;
    for (uint16_t i = 0; i < frac->frag_count; ++i) {
        if (frac->island_ids[i] == UINT16_MAX) {
            *out_detached_frags += visit_island(frac, i, (uint16_t)*out_island_count);
            ++*out_island_count;
        }
    }
    return true;
}

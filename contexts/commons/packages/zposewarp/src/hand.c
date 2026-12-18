/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "warp_internal.h"
#include "zikchain/zikchain.h"
#include <string.h>

typedef struct { double near, far; } reach;

static zik_vec to_zik(pw_vec v)
{
    return (zik_vec){v.x,v.y,v.z};
}

static pw_vec from_zik(zik_vec v)
{
    return (pw_vec){v.x,v.y,v.z};
}

static bool init_chain(const pw_frame *f, const uint32_t *chain, size_t count,
                        zik_node *nodes)
{
    if (!chain || count < 3 || count > f->rig.count || chain[0] >= f->rig.count)
        return false;
    pw_vec point = {0};
    for (size_t i = 1; i < count; ++i) {
        uint32_t parent = chain[i-1], joint = chain[i];
        if (joint >= f->rig.count || f->rig.bones[joint].parent_idx != (int32_t)parent)
            return false;
        pw_vec offset = pw_from(f->local[joint].t);
        if (pw_len(offset) <= 1e-12)
            return false;
        point = pw_add(point, pw_rotate(f->world[parent].r, offset));
        nodes[i].parent = i-1;
        nodes[i].position = to_zik(point);
    }
    return true;
}

static void chain_reach(const zik_node *nodes, size_t count, double *length, reach *reach_at)
{
    double longest = 0, total = 0;
    reach_at[count-1] = (reach){0,0};
    for (size_t i = count-1; i > 0; --i) {
        pw_vec link = pw_sub(from_zik(nodes[i].position), from_zik(nodes[i-1].position));
        length[i] = pw_len(link);
        longest = fmax(longest, length[i]);
        total += length[i];
        reach_at[i-1] = (reach){fmax(0, 2*longest-total), total};
    }
}

static pw_vec hand_goal(const zik_node *nodes, size_t count, reach bounds,
                       pw_vec target, bool *limited)
{
    double d = pw_len(target);
    double radius = fmax(bounds.near, fmin(bounds.far, d));
    *limited = fabs(d-radius) > 1e-9;
    if (d > 0)
        return pw_scale(target, radius/d);
    pw_vec axis = from_zik(nodes[count-1].position);
    double n = pw_len(axis);
    return n > 0 ? pw_scale(axis, radius/n) : (pw_vec){0,0,radius};
}

static pw_vec circle_offset(pw_vec delta, pw_vec guide, double length, double radius)
{
    double d = pw_len(delta);
    if (d == 0)
        return pw_scale(guide, length/pw_len(guide));
    pw_vec axis = pw_scale(delta, 1/d);
    pw_vec lateral = pw_sub(guide, pw_scale(axis, pw_dot(axis, guide)));
    if (pw_len(lateral) < 1e-9*pw_len(guide)) {
        pw_vec ref = fabs(axis.y) < .9 ? (pw_vec){0,1,0} : (pw_vec){0,0,1};
        lateral = pw_cross(axis, ref);
    }
    double along = .5*(length*length + (d-radius)*(d+radius))/d;
    along = fmax(-length, fmin(length, along));
    double height = sqrt((length-along)*(length+along));
    return pw_add(pw_scale(axis, along), pw_scale(lateral, height/pw_len(lateral)));
}

static pw_vec seed_link(pw_vec point, pw_vec target, pw_vec guide, double length, reach tail)
{
    pw_vec delta = pw_sub(target, point);
    double d = pw_len(delta);
    double lo = fmax(tail.near, fabs(d-length));
    double hi = fmin(tail.far, d+length);
    /* Keep the sampled guide where possible while leaving the remaining
     * links a reachable target. */
    double radius = fmin(hi, fmax(lo, pw_len(pw_sub(delta, guide))));
    if (radius <= 1e-12)
        return target;
    zfootik_limb limb = {
        .target = delta, .pole = guide, .upper = length, .lower = radius
    };
    zfootik_pose pose;
    zfootik_status status = zfootik_solve(&limb, 1, &pose, 1);
    /* The leg solver bounds segment ratios. A virtual tail can be much
     * longer than a single short link. */
    pw_vec offset = status == ZFOOTIK_OK || status == ZFOOTIK_LIMIT ?
        pose.joint : circle_offset(delta, guide, length, radius);
    return pw_add(point, offset);
}

/* Treat the remaining links as a virtual segment to construct a seed.
 * A final bounded chain solve checks the seed before using it. */
static void refine_arm(zik_node *nodes, size_t count, pw_vec target,
                       const double *length, const reach *bounds, zik_result *result)
{
    zik_node seed[ZSK_MAX_BONES];
    memcpy(seed, nodes, count*sizeof *nodes);
    pw_vec point = {0};
    for (size_t i = 1; i+1 < count; ++i) {
        pw_vec guide = pw_sub(from_zik(nodes[i].position), from_zik(nodes[i-1].position));
        point = seed_link(point, target, guide, length[i], bounds[i]);
        seed[i].position = to_zik(point);
    }
    seed[count-1].position = to_zik(target);
    zik_result refined;
    if (zik_fabrik(seed, count, ZSK_MAX_BONES, 1, .0001, &refined) &&
        refined.residual < result->residual) {
        memcpy(nodes, seed, count*sizeof *nodes);
        *result = refined;
    }
}

static bool apply_chain(pw_frame *f, const uint32_t *chain, size_t count,
                         const zik_node *nodes, double weight)
{
    zanim_quat parent = pw_parent(f, chain[0]);
    for (size_t i = 0; i+1 < count; ++i) {
        uint32_t joint = chain[i];
        zanim_quat sampled = f->local[joint].r;
        pw_vec dir = pw_sub(from_zik(nodes[i+1].position), from_zik(nodes[i].position));
        parent = pw_aim(f, joint, chain[i+1], parent, dir);
        f->local[joint].r = pw_blend(sampled, f->local[joint].r, weight);
        if (!pw_unit(f->local[joint].r))
            return false;
    }
    return true;
}

zpw_status zpw_hand_reach(zpw_rig rig, const uint32_t *chain, size_t count,
                          zanim_vec3 target, double weight)
{
    pw_frame f;
    zik_node nodes[ZSK_MAX_BONES] = {0};
    if (!pw_begin(&f, rig) || !init_chain(&f, chain, count, nodes) ||
        !pw_finite(pw_from(target)) || !(weight >= 0 && weight <= 1))
        return ZPW_INVALID;
    if (weight == 0)
        return ZPW_OK;
    double length[ZSK_MAX_BONES];
    reach bounds[ZSK_MAX_BONES];
    chain_reach(nodes, count, length, bounds);
    bool limited;
    pw_vec relative = pw_sub(pw_from(target), pw_from(f.world[chain[0]].t));
    pw_vec goal = hand_goal(nodes, count, bounds[0], relative, &limited);
    nodes[count-1].target = to_zik(goal);
    nodes[count-1].driven = true;
    zik_result result;
    if (!zik_fabrik(nodes, count, ZSK_MAX_BONES, 32, .0001, &result))
        return ZPW_INVALID;
    if (result.residual > .0001)
        refine_arm(nodes, count, goal, length, bounds, &result);
    if (!apply_chain(&f, chain, count, nodes, weight))
        return ZPW_INVALID;
    return pw_commit(&f, limited || result.residual > .0005 ? ZPW_LIMIT : ZPW_OK);
}

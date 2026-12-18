/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"

#include <float.h>
#include <math.h>
#include <string.h>

#define ZMM_BONE_EPSILON 1e-4f
#define ZMM_DIRECTION_EPSILON 1e-12f

static int zmm_vec_valid(zmm_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static zmm_vec3 zmm_vec_sub(zmm_vec3 a, zmm_vec3 b)
{
    zmm_vec3 r = {a.x - b.x, a.y - b.y, a.z - b.z};
    return r;
}

static float zmm_vec_length(zmm_vec3 v)
{
    return sqrtf(v.x * v.x + v.y * v.y + v.z * v.z);
}

static float zmm_distance(zmm_vec3 a, zmm_vec3 b)
{
    return zmm_vec_length(zmm_vec_sub(a, b));
}

static int zmm_spring_axis(float *offset, float *velocity, float dt, float omega)
{
    /* Preserve the ordinary float trajectory, widen before products can
       overflow or decay can underflow ahead of a large coefficient. */
    if ((double)omega * dt > 80 || omega > 1e10f || dt > 1e10f ||
        fabsf(*offset) > 1e10f || fabsf(*velocity) > 1e10f) {
        double t = (double)omega * dt;
        double e = exp(-t);
        double c = *velocity + (double)omega * *offset;
        double x = (*offset + c * dt) * e;
        double v = (*velocity - t * c) * e;
        if (fabs(x) > FLT_MAX || fabs(v) > FLT_MAX) return 0;
        *offset = (float)x;
        *velocity = (float)v;
        return 1;
    }
    float decay = expf(-omega * dt);
    float coefficient = *velocity + omega * *offset;
    float next_offset = (*offset + coefficient * dt) * decay;
    float next_velocity = (*velocity - omega * coefficient * dt) * decay;

    if (!isfinite(next_offset) || !isfinite(next_velocity)) return 0;
    *offset = next_offset;
    *velocity = next_velocity;
    return 1;
}

int zmm_inertialize_step(zmm_inertializer *state, float dt, float omega)
{
    zmm_inertializer next;

    if (state == NULL) return 0;
    if (!isfinite(dt) || !isfinite(omega) || dt < 0.0f || omega <= 0.0f)
        goto invalid;
    if (!zmm_vec_valid(state->offset) || !zmm_vec_valid(state->velocity))
        goto invalid;
    if (dt == 0.0f) return 1;
    next = *state;
    if (!zmm_spring_axis(&next.offset.x, &next.velocity.x, dt, omega) ||
        !zmm_spring_axis(&next.offset.y, &next.velocity.y, dt, omega) ||
        !zmm_spring_axis(&next.offset.z, &next.velocity.z, dt, omega))
        goto invalid;
    *state = next;
    return 1;

invalid:
    memset(state, 0, sizeof(*state));
    return 0;
}

static int zmm_place_joint(zmm_vec3 *joint, zmm_vec3 anchor,
    zmm_vec3 fallback, float bone_length)
{
    zmm_vec3 direction = zmm_vec_sub(*joint, anchor);
    float length = zmm_vec_length(direction);
    float scale;

    if (length <= ZMM_DIRECTION_EPSILON) {
        direction = fallback;
        length = zmm_vec_length(direction);
    }
    if (length <= ZMM_DIRECTION_EPSILON) {
        direction = (zmm_vec3){1.0f, 0.0f, 0.0f};
        length = 1.0f;
    }
    if (!isfinite(length)) return 0;
    scale = bone_length / length;
    joint->x = anchor.x + direction.x * scale;
    joint->y = anchor.y + direction.y * scale;
    joint->z = anchor.z + direction.z * scale;
    return zmm_vec_valid(*joint);
}

static int zmm_chain_valid(const zmm_chain *chain, zmm_vec3 target)
{
    size_t i;

    if (chain->joint_count < 2 || chain->joint_count > ZMM_MAX_CHAIN_JOINTS)
        return 0;
    if (!zmm_vec_valid(target)) return 0;
    for (i = 0; i < chain->joint_count; ++i) {
        if (!zmm_vec_valid(chain->joints[i])) return 0;
        if (i > 0 && (!isfinite(chain->bone_lengths[i - 1]) ||
            chain->bone_lengths[i - 1] <= 0.0f)) return 0;
    }
    return 1;
}

static int zmm_backward(zmm_vec3 *work, const zmm_vec3 *original,
    const float *lengths, size_t count, zmm_vec3 target)
{
    size_t i = count - 1;

    work[i] = target;
    while (i > 0) {
        zmm_vec3 fallback = zmm_vec_sub(original[i - 1], original[i]);
        if (!zmm_place_joint(&work[i - 1], work[i], fallback, lengths[i - 1]))
            return 0;
        --i;
    }
    return 1;
}

static int zmm_forward(zmm_vec3 *work, const zmm_vec3 *original,
    const float *lengths, size_t count, zmm_vec3 root)
{
    size_t i;

    work[0] = root;
    for (i = 1; i < count; ++i) {
        zmm_vec3 fallback = zmm_vec_sub(original[i], original[i - 1]);
        if (!zmm_place_joint(&work[i], work[i - 1], fallback, lengths[i - 1]))
            return 0;
    }
    return 1;
}

/* A collinear chain can be a fixed point of both FABRIK passes. Build
   a feasible triangle for each successive bone when iteration stalls. */
static zmm_vec3 zmm_bend(zmm_vec3 root, zmm_vec3 target, double bone,
    double distance, double remaining)
{
    if (distance == 0) return (zmm_vec3){root.x + (float)bone, root.y, root.z};
    double x = ((double)target.x - root.x) / distance;
    double y = ((double)target.y - root.y) / distance;
    double z = ((double)target.z - root.z) / distance;
    double along = (bone * bone + (distance - remaining) *
        (distance + remaining)) / (2 * distance);
    double height = sqrt(fmax(0, bone * bone - along * along));
    /* Perpendicular in the plane containing the larger lateral component. */
    double u = fabs(x) > fabs(z) ? x : z;
    double scale = height / hypot(u, y);
    return (zmm_vec3){
        (float)(root.x + along * x - (fabs(x) > fabs(z) ? y * scale : 0)),
        (float)(root.y + along * y + u * scale),
        (float)(root.z + along * z - (fabs(x) > fabs(z) ? 0 : y * scale))};
}

static void zmm_fold(zmm_vec3 *work, const float *lengths, size_t count,
    zmm_vec3 target)
{
    for (size_t i = 0; i + 2 < count; ++i) {
        double total = 0, longest = 0;
        for (size_t j = i + 1; j + 1 < count; ++j) {
            total += lengths[j];
            longest = fmax(longest, lengths[j]);
        }
        zmm_vec3 p = work[i];
        double d = hypot(hypot((double)target.x - p.x, (double)target.y - p.y),
            (double)target.z - p.z);
        double low = fmax(fabs(d - lengths[i]), 2 * longest - total);
        double high = fmin(d + lengths[i], total);
        work[i + 1] = zmm_bend(p, target, lengths[i], d, (low + high) / 2);
    }
}

static int zmm_lengths_valid(const zmm_vec3 *work, const zmm_chain *chain)
{
    for (size_t i = 0; i + 1 < chain->joint_count; ++i) {
        float length = zmm_distance(work[i], work[i + 1]);
        float bone = chain->bone_lengths[i];
        if (!isfinite(length) ||
            fabsf(length - bone) > ZMM_BONE_EPSILON * fminf(1, bone)) return 0;
    }
    return 1;
}

static int zmm_reachable(const zmm_chain *chain, zmm_vec3 target, float tolerance)
{
    double total = 0, longest = 0;
    for (size_t i = 1; i < chain->joint_count; ++i) {
        double bone = chain->bone_lengths[i - 1];
        total += bone;
        longest = fmax(longest, bone);
    }
    zmm_vec3 root = chain->joints[0];
    double reach = hypot(hypot((double)target.x - root.x, (double)target.y - root.y),
        (double)target.z - root.z);
    double slack = fmin(tolerance, ZMM_BONE_EPSILON);
    return reach <= total + slack && reach + slack >= 2 * longest - total;
}

static int zmm_solve_chain(zmm_chain *chain, zmm_vec3 target,
    float tolerance, unsigned max_iterations)
{
    zmm_vec3 original[ZMM_MAX_CHAIN_JOINTS];
    zmm_vec3 work[ZMM_MAX_CHAIN_JOINTS];
    zmm_vec3 root = chain->joints[0];
    size_t count = chain->joint_count;
    unsigned iteration;
    int converged;

    memcpy(original, chain->joints, count * sizeof(original[0]));
    memcpy(work, chain->joints, count * sizeof(work[0]));
    if (!zmm_reachable(chain, target, tolerance)) return 0;
    converged = 0;
    for (iteration = 0; !converged && iteration < max_iterations; ++iteration) {
        if (!zmm_backward(work, original, chain->bone_lengths, count, target) ||
            !zmm_forward(work, original, chain->bone_lengths, count, root))
            return 0;
        converged = zmm_distance(work[count - 1], target) <= tolerance;
    }
    work[count - 1] = target;
    if (!converged && count == 2) return 0;
    if (!converged || !zmm_lengths_valid(work, chain)) {
        zmm_fold(work, chain->bone_lengths, count, target);
        if (!zmm_lengths_valid(work, chain)) return 0;
    }
    memcpy(chain->joints, work, count * sizeof(work[0]));
    return 1;
}

static void zmm_zero_chains(zmm_chain *chains, size_t chain_count)
{
    memset(chains, 0, chain_count * sizeof(*chains));
}

int zmm_fabrik_solve(zmm_chain *chains, size_t chain_count,
    const zmm_vec3 *targets, float tolerance, unsigned max_iterations)
{
    size_t i;

    if (chains == NULL || chain_count == 0 || chain_count > ZMM_MAX_CHAINS)
        return 0;
    if (targets == NULL || !isfinite(tolerance) || tolerance <= 0.0f ||
        max_iterations == 0 || max_iterations > ZMM_FABRIK_MAX_ITERATIONS)
        goto invalid;
    for (i = 0; i < chain_count; ++i) {
        if (!zmm_chain_valid(&chains[i], targets[i])) goto invalid;
    }
    for (i = 0; i < chain_count; ++i) {
        if (!zmm_solve_chain(&chains[i], targets[i], tolerance, max_iterations))
            goto invalid;
    }
    return 1;

invalid:
    zmm_zero_chains(chains, chain_count);
    return 0;
}

static int zmm_lock_valid(const zmm_foot_lock_state *state, float terrain_height,
    const zmm_vec3 *desired, float dt, float blend_rate)
{
    if (!isfinite(terrain_height) || desired == NULL ||
        !zmm_vec_valid(*desired) || !isfinite(dt) || !isfinite(blend_rate) ||
        dt < 0.0f || blend_rate <= 0.0f || state->active > 1 ||
        !isfinite(state->blend) || state->blend < 0.0f || state->blend > 1.0f ||
        !zmm_vec_valid(state->locked_position)) return 0;
    return 1;
}

int zmm_foot_lock(zmm_foot_lock_state *state, unsigned stance,
    float terrain_height, const zmm_vec3 *desired, float dt,
    float blend_rate, zmm_vec3 *solved)
{
    zmm_foot_lock_state next;
    zmm_vec3 result;
    float step;
    float smooth;
    unsigned active = stance != 0;

    if (state == NULL || solved == NULL) goto invalid;
    if (stance > 1 || !zmm_lock_valid(state, terrain_height, desired, dt,
        blend_rate)) goto invalid;
    next = *state;
    if (active && !next.active) {
        next.locked_position = (zmm_vec3){desired->x, terrain_height, desired->z};
    }
    step = (float)fmin(1.0, (double)dt * blend_rate);
    if (active) next.blend = fminf(1.0f, next.blend + step);
    else next.blend = fmaxf(0.0f, next.blend - step);
    next.active = active;
    if (next.blend <= 0.0f) {
        result = *desired;
    } else if (next.blend >= 1.0f) {
        result = next.locked_position;
    } else {
        smooth = next.blend * next.blend * (3.0f - 2.0f * next.blend);
        result.x = desired->x + (next.locked_position.x - desired->x) * smooth;
        result.y = desired->y + (next.locked_position.y - desired->y) * smooth;
        result.z = desired->z + (next.locked_position.z - desired->z) * smooth;
    }
    if (!zmm_vec_valid(result)) goto invalid;
    *state = next;
    *solved = result;
    return 1;

invalid:
    if (state) memset(state, 0, sizeof(*state));
    if (solved) memset(solved, 0, sizeof(*solved));
    return 0;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Analytic two-bone and multi-bone FABRIK inverse kinematics.
 */
#include "zrg_math.h"

/* Largest bone length and coordinate the solvers accept, in metres. Far
 * beyond any body, and small enough that no squared term overflows. */
static const double REACH_LIMIT = 1e6;

static bool bounded_length(double len) { return len > 0 && len <= REACH_LIMIT; }

static bool bounded_point(V p)
{
    return fabs(p.x) <= REACH_LIMIT && fabs(p.y) <= REACH_LIMIT
        && fabs(p.z) <= REACH_LIMIT;
}

bool zrg_ik_two_bone(struct zrg_vec3 root, struct zrg_vec3 target,
                     struct zrg_vec3 pole, double len_a, double len_b,
                     struct zrg_vec3 *out_mid, struct zrg_vec3 *out_end)
{
    if (!out_mid || !out_end || !bounded_point(root) || !bounded_point(target)
        || !bounded_point(pole) || !bounded_length(len_a)
        || !bounded_length(len_b))
        return false;
    V to = v_sub(target, root);
    V hint = v_sub(pole, root);
    V dir = v_unit(to, v_unit(hint, (V){0, -1, 0}));
    double reach = fmin(fmax(v_len(to), fabs(len_a - len_b)), len_a + len_b);
    V bend = v_unit(v_reject(hint, dir), v_perpendicular(dir));
    double along = reach > 1e-9
        ? (len_a * len_a - len_b * len_b + reach * reach) / (2 * reach) : 0;
    double out = sqrt(fmax(0, len_a * len_a - along * along));
    *out_mid = v_add(root, v_add(v_mul(dir, along), v_mul(bend, out)));
    *out_end = v_add(root, v_mul(dir, reach));
    return true;
}

static bool valid_chain(const struct zrg_chain *c)
{
    if (!c || !c->joints || !c->lengths || !c->bones
        || c->bones > ZRG_MAX_CHAIN
        || !(c->max_bend >= 0 && c->max_bend <= 3.1415926535897932))
        return false;
    for (uint32_t i = 0; i < c->bones; ++i)
        if (!bounded_length(c->lengths[i]))
            return false;
    for (uint32_t i = 0; i <= c->bones; ++i)
        if (!bounded_point(c->joints[i]))
            return false;
    return true;
}

/* A straight chain aimed along its own line cannot fold by itself. */
static void seed_bend(const struct zrg_chain *c, V target)
{
    V root = c->joints[0];
    V line = v_unit(v_sub(target, root), (V){0, 1, 0});
    for (uint32_t i = 1; i <= c->bones; ++i)
        if (v_len(v_reject(v_sub(c->joints[i], root), line)) > 1e-6)
            return;
    V side = v_perpendicular(line);
    for (uint32_t i = 1; i < c->bones; ++i)
        c->joints[i] = v_add(c->joints[i], v_mul(side, 0.05 * c->lengths[i]));
}

/* Tip to root: pin the tip on the target and drag the chain behind it. */
static void reach_back(const struct zrg_chain *c, V target)
{
    V *p = c->joints;
    p[c->bones] = target;
    V next = {0};
    for (uint32_t i = c->bones; i-- > 0;) {
        V dir = v_unit(v_sub(p[i + 1], p[i]), (V){0, 1, 0});
        if (i + 1 < c->bones)
            dir = v_clamp_cone(dir, next, c->max_bend);
        p[i] = v_sub(p[i + 1], v_mul(dir, c->lengths[i]));
        next = dir;
    }
}

/* Root to tip: restore the fixed root, exact lengths and the cone limits. */
static void reach_forward(const struct zrg_chain *c, V root)
{
    V *p = c->joints;
    p[0] = root;
    V previous = {0};
    for (uint32_t i = 0; i < c->bones; ++i) {
        V dir = v_unit(v_sub(p[i + 1], p[i]), (V){0, 1, 0});
        if (i > 0)
            dir = v_clamp_cone(dir, previous, c->max_bend);
        p[i + 1] = v_add(p[i], v_mul(dir, c->lengths[i]));
        previous = dir;
    }
}

bool zrg_ik_fabrik(const struct zrg_chain *chain, struct zrg_vec3 target,
                   uint32_t max_iterations, double tolerance,
                   double *out_error)
{
    if (!out_error || !valid_chain(chain) || !v_finite(target)
        || !(tolerance >= 0))
        return false;
    V root = chain->joints[0];
    /* The tip distance must be representable before anything is moved. */
    if (!isfinite(v_len(v_sub(target, root))))
        return false;
    /* If the caller's chain already lands on the target, keep it untouched. */
    double error = v_len(v_sub(chain->joints[chain->bones], target));
    if (error <= tolerance) {
        *out_error = error;
        return true;
    }
    reach_forward(chain, root);
    error = v_len(v_sub(chain->joints[chain->bones], target));
    /* Seed a bend only when the chain still misses and iterations will run. */
    if (max_iterations > 0 && error > tolerance) {
        seed_bend(chain, target);
        reach_forward(chain, root);
        error = v_len(v_sub(chain->joints[chain->bones], target));
    }
    for (uint32_t i = 0; i < max_iterations && error > tolerance; ++i) {
        reach_back(chain, target);
        reach_forward(chain, root);
        error = v_len(v_sub(chain->joints[chain->bones], target));
    }
    *out_error = error;
    return true;
}

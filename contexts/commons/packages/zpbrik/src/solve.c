/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

enum { ROWS = 3 * (ZP_GOALS + 1), COLS = 3 * ZP_BONES + 2 };
typedef struct {
    int rows, cols;
    double j[ROWS][COLS], e[ROWS];
} system3;

static V flat(V p)
{
    p.y = 0;
    return p;
}
static double side(V a, V b, V p) { return cross(sub(b, a), sub(p, a)).y; }

static bool polygon(const zp_support *s)
{
    if (s->count < 3 || s->count > ZP_BONES)
        return false;
    for (int i = 0; i < s->count; i++)
        if (!valid(s->point[i]))
            return false;
    double direction = copysign(1, side(s->point[0], s->point[1], s->point[2]));
    for (int i = 0; i < s->count; i++) {
        int next = (i + 1) % s->count;
        for (int k = 0; k < s->count; k++) {
            if (k == i || k == next)
                continue;
            if (direction * side(s->point[i], s->point[next], s->point[k]) <= 1e-14)
                return false;
        }
    }
    return true;
}

static V correction(const zp_support *s, V p)
{
    p = flat(p);
    V best = {0};
    double distance = INFINITY;
    double direction = copysign(1, side(s->point[0], s->point[1], s->point[2]));
    bool inside = true;
    for (int i = 0; i < s->count; i++) {
        V a = flat(s->point[i]), b = flat(s->point[(i + 1) % s->count]);
        if (direction * side(a, b, p) < 0)
            inside = false;
        V d = sub(b, a);
        double t = dot(sub(p, a), d) / dot(d, d);
        V delta = sub(add(a, mul(d, fmin(1, fmax(0, t)))), p);
        if (len(delta) < distance) {
            best = delta;
            distance = len(delta);
        }
    }
    return inside ? (V){0} : best;
}

static const V basis[3] = {{1, 0, 0}, {0, 1, 0}, {0, 0, 1}};
static V axis(const zp_rig *r, int i, int k)
{
    const zp_bone *b = &r->bone[i];
    if (b->kind == ZP_HINGE)
        return k ? (V){0} : rotate(frame(r, i), unit(b->axis, basis[0]));
    return basis[k];
}

static void column(system3 *a, int c, V v)
{
    for (int k = 0; k < 3; k++)
        a->j[a->rows + k][c] = dot(v, basis[k]);
}
static double residual(system3 *a, V e)
{
    if (a) {
        for (int k = 0; k < 3; k++)
            a->e[a->rows++] = dot(e, basis[k]);
    }
    return dot(e, e);
}

static double goal_rows(const zp_rig *r, zp_goal g, system3 *a)
{
    zp_pose tip = r->world[g.tip];
    V delta = sub(g.target, tip.position);
    V forward = rotate(tip.rotation, basis[2]);
    V aim = unit(delta, forward);
    V e = g.look ? sub(aim, forward) : delta;
    if (!a)
        return dot(e, e);
    for (int i = g.tip; i >= 0; i = r->bone[i].parent) {
        for (int k = 0; k < 3; k++) {
            V w = axis(r, i, k);
            V v = cross(w, sub(tip.position, r->world[i].position));
            if (g.look) {
                V tangent = sub(v, mul(aim, dot(aim, v)));
                v = add(cross(w, forward), mul(tangent, 1 / fmax(1e-9, len(delta))));
            }
            column(a, 3 * i + k, v);
        }
    }
    for (int c = 3 * r->count; c < a->cols; c++) {
        V v = basis[2 * (c - 3 * r->count)];
        if (g.look)
            v = mul(sub(v, mul(aim, dot(aim, v))), 1 / fmax(1e-9, len(delta)));
        column(a, c, v);
    }
    return residual(a, e);
}

static double balance(const zp_rig *r, const zp_support *s, system3 *a)
{
    V e = correction(s, r->com);
    if (!a || len(e) == 0)
        return dot(e, e);
    double mass[ZP_BONES] = {0};
    V moment[ZP_BONES] = {0};
    for (int i = r->count - 1; i >= 0; i--) {
        const zp_bone *b = &r->bone[i];
        mass[i] += b->mass;
        moment[i] = add(moment[i], mul(r->world[i].position, b->mass));
        if (i) {
            mass[b->parent] += mass[i];
            moment[b->parent] = add(moment[b->parent], moment[i]);
        }
    }
    for (int i = 0; i < r->count; i++) {
        V arm = mul(sub(moment[i], mul(r->world[i].position, mass[i])), 1 / mass[0]);
        for (int k = 0; k < 3; k++)
            column(a, 3 * i + k, flat(cross(axis(r, i, k), arm)));
    }
    column(a, a->cols - 2, basis[0]);
    column(a, a->cols - 1, basis[2]);
    return residual(a, e);
}

static double evaluate(const zp_rig *r, const zp_goal *g, int n, const zp_support *s, system3 *a)
{
    double cost = 0;
    if (a)
        a->cols = 3 * r->count + (s ? 2 : 0);
    for (int i = 0; i < n; i++)
        cost += goal_rows(r, g[i], a);
    return cost + (s ? balance(r, s, a) : 0);
}

/* Solve (J J^T + lambda I)y = e by Cholesky, then apply J^T. */
static bool step(system3 *a, double lambda, double *dx)
{
    double l[ROWS][ROWS] = {0};
    for (int i = 0; i < a->rows; i++) {
        for (int j = 0; j <= i; j++) {
            double x = i == j ? lambda : 0;
            for (int k = 0; k < a->cols; k++)
                x += a->j[i][k] * a->j[j][k];
            for (int k = 0; k < j; k++)
                x -= l[i][k] * l[j][k];
            if (i == j && !(x > 0))
                return false;
            l[i][j] = i == j ? sqrt(x) : x / l[j][j];
        }
        for (int j = 0; j < i; j++)
            a->e[i] -= l[i][j] * a->e[j];
        a->e[i] /= l[i][i];
    }
    for (int i = a->rows - 1; i >= 0; i--) {
        for (int j = i + 1; j < a->rows; j++)
            a->e[i] -= l[j][i] * a->e[j];
        a->e[i] /= l[i][i];
        for (int k = 0; k < a->cols; k++)
            dx[k] += a->j[i][k] * a->e[i];
    }
    return true;
}

static bool apply(zp_rig *r, const double *dx, bool grounded)
{
    for (int i = 0; i < r->count; i++) {
        V v = {0};
        for (int k = 0; k < 3; k++)
            v = add(v, mul(axis(r, i, k), dx[3 * i + k]));
        double angle = len(v);
        if (!isfinite(angle))
            return false;
        Q inc = turn(unit(rotate(inv(frame(r, i)), v), basis[0]), fmin(angle, 0.4));
        r->bone[i].local = product(inc, r->bone[i].local);
    }
    if (grounded) {
        r->bone[0].offset.x += dx[3 * r->count];
        r->bone[0].offset.z += dx[3 * r->count + 1];
    }
    return zp_forward(r);
}

static bool goal_valid(zp_goal g, int count) { return g.tip >= 0 && g.tip < count && valid(g.target); }

static bool inputs(zp_rig *r, const zp_goal *g, int n, const zp_support *s)
{
    if (!r || n < 0 || n > ZP_GOALS || (!n && !s))
        return false;
    if (n && (!g || overlap(r, sizeof *r, g, n * sizeof *g)))
        return false;
    if (s && (overlap(r, sizeof *r, s, sizeof *s) || !polygon(s)))
        return false;
    for (int i = 0; i < n; i++)
        if (!goal_valid(g[i], r->count))
            return false;
    return true;
}

/* At a stationary straight pose try a geometric seed. Accept only a
   decrease in the joint objective, including every other contact. */
static bool escape(zp_rig *r, const zp_goal *g, int n, const zp_support *s, double cost)
{
    for (int i = 0; i < n; i++) {
        zp_rig trial = *r;
        int tip = g[i].tip;
        if (g[i].look) {
            Q f = frame(r, tip);
            V aim = unit(sub(g[i].target, r->world[tip].position), basis[2]);
            V forward = rotate(r->world[tip].rotation, basis[2]);
            Q world = product(align_vec(forward, aim), r->world[tip].rotation);
            trial.bone[tip].local = product(inv(f), world);
            if (!zp_forward(&trial))
                continue;
        } else if (!zp_fabrik(&trial, 0, tip, g[i].target, 2))
            continue;
        if (evaluate(&trial, g, n, s, NULL) < cost) {
            *r = trial;
            return true;
        }
    }
    return false;
}

static bool ground(zp_rig *r, const zp_support *s)
{
    V shift = correction(s, r->com);
    r->bone[0].offset = add(r->bone[0].offset, shift);
    return zp_forward(r);
}
bool zp_solve(zp_rig *r, const zp_goal *g, int n, const zp_support *s, int iterations)
{
    if (iterations < 1 || iterations > 4096 || !inputs(r, g, n, s))
        return false;
    zp_rig current = *r;
    if (!zp_update(&current))
        return false;
    double damping = 0.001;
    bool seeded = false;
    for (int it = 0; it < iterations; it++) {
        system3 a = {0};
        double cost = evaluate(&current, g, n, s, &a);
        if (cost < 1e-22)
            break;
        double dx[COLS] = {0};
        zp_rig trial = current;
        if (step(&a, damping, dx) && apply(&trial, dx, s != NULL) &&
            evaluate(&trial, g, n, s, NULL) < cost) {
            current = trial;
            damping = fmax(1e-10, damping * 0.4);
        } else {
            if (!seeded) {
                seeded = true;
                if (escape(&current, g, n, s, cost))
                    continue;
            }
            damping *= 5;
            if (damping > 1e10)
                break;
        }
    }
    if (s && !ground(&current, s))
        return false;
    *r = current;
    return true;
}

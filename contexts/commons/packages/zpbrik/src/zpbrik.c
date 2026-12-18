/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

static bool constrain(zp_bone *b)
{
    if (!rotation(b->local))
        return false;
    Q q = norm(b->local);
    if (q.w < 0)
        q = scale(q, -1);
    b->local = q;
    if (b->kind == ZP_FREE)
        return true;
    if (b->kind != ZP_HINGE && b->kind != ZP_CONE)
        return false;
    if (!valid(b->axis) || len(b->axis) < 1e-10)
        return false;
    if (!(b->low >= -PI && b->high <= PI && b->low <= b->high))
        return false;
    if (b->kind == ZP_CONE && !(b->swing >= 0 && b->swing <= PI))
        return false;
    V a = unit(b->axis, (V){0});
    double t = 2 * atan2(dot(a, xyz(q)), q.w);
    Q twist = turn(a, fmin(b->high, fmax(b->low, t)));
    b->local = twist;
    if (b->kind == ZP_CONE) {
        Q s = product(q, inv(turn(a, t)));
        V v = sub(xyz(s), mul(a, dot(a, xyz(s))));
        double angle = fmin(b->swing, 2 * atan2(len(v), fabs(s.w)));
        b->local = product(turn(unit(v, perpendicular(a)), angle), twist);
    }
    return true;
}

bool zp_forward(zp_rig *r)
{
    double mass = 0;
    V sum = {0};
    for (int i = 0; i < r->count; i++) {
        zp_bone *b = &r->bone[i];
        if (i == 0 ? b->parent != -1 : b->parent < 0 || b->parent >= i)
            return false;
        if (!valid(b->offset) || !scalar(b->mass) || b->mass < 0 || !constrain(b))
            return false;
        Q f = frame(r, i);
        V origin = i ? r->world[b->parent].position : (V){0};
        V p = add(origin, rotate(f, b->offset));
        r->world[i] = (zp_pose){p, product(f, b->local)};
        mass += b->mass;
        sum = add(sum, mul(p, b->mass));
    }
    if (mass < 1e-12)
        return false;
    r->com = mul(sum, 1 / mass);
    return true;
}

bool zp_update(zp_rig *r)
{
    if (!r || r->count < 1 || r->count > ZP_BONES)
        return false;
    zp_rig copy = *r;
    if (!zp_forward(&copy))
        return false;
    *r = copy;
    return true;
}

typedef struct {
    int n, index[ZP_BONES];
    V p[ZP_BONES];
    double length[ZP_BONES];
} limb;

static bool path(limb *l, zp_rig *r, int base, int tip)
{
    if (base < 0 || tip <= base || tip >= r->count)
        return false;
    for (int i = tip; i >= base; i = r->bone[i].parent) {
        int j = l->n++;
        l->index[j] = i;
        l->p[j] = r->world[i].position;
        if (i == base)
            return true;
        l->length[j] = len(r->bone[i].offset);
        if (l->length[j] < 1e-9)
            return false;
    }
    return false;
}

static bool sweep(limb *l, zp_rig *r, V target)
{
    l->p[0] = target;
    for (int j = 1; j < l->n; j++) {
        V d = sub(l->p[j], l->p[j - 1]);
        V old = sub(r->world[l->index[j]].position, r->world[l->index[j - 1]].position);
        l->p[j] = add(l->p[j - 1], mul(unit(d, unit(old, (V){1, 0, 0})), l->length[j - 1]));
    }
    for (int j = l->n - 1; j > 0; j--) {
        int i = l->index[j], child = l->index[j - 1];
        Q f = frame(r, i);
        V from = rotate(r->world[i].rotation, unit(r->bone[child].offset, (V){0}));
        V to = unit(sub(l->p[j - 1], r->world[i].position), from);
        Q world = product(align_vec(from, to), r->world[i].rotation);
        r->bone[i].local = product(inv(f), world);
        if (!zp_forward(r))
            return false;
    }
    for (int j = 0; j < l->n; j++)
        l->p[j] = r->world[l->index[j]].position;
    return true;
}

static void seed_bend(limb *l, V axis, double reach)
{
    if (l->n < 3 || len(axis) >= reach)
        return;
    V u = unit(axis, unit(sub(l->p[0], l->p[1]), (V){1, 0, 0}));
    if (len(cross(u, sub(l->p[0], l->p[1]))) < 1e-12)
        l->p[1] = add(l->p[1], mul(perpendicular(u), 0.1 * l->length[0]));
}

bool zp_fabrik(zp_rig *r, int base, int tip, V target, int iterations)
{
    if (!r || !valid(target) || iterations < 1 || iterations > 4096)
        return false;
    zp_rig copy = *r;
    limb l = {0};
    if (!zp_update(&copy) || !path(&l, &copy, base, tip))
        return false;
    V axis = sub(target, l.p[l.n - 1]);
    double reach = 0;
    for (int j = 0; j < l.n - 1; j++)
        reach += l.length[j];
    seed_bend(&l, axis, reach);
    for (int k = 0; k < iterations; k++) {
        double error = len(sub(l.p[0], target));
        if (error < 1e-10)
            break;
        if (len(axis) >= reach) {
            V u = unit(axis, (V){1, 0, 0});
            for (int j = l.n - 2; j >= 0; j--)
                l.p[j] = add(l.p[j + 1], mul(u, l.length[j]));
            target = l.p[0];
        }
        if (!sweep(&l, &copy, target))
            return false;
    }
    *r = copy;
    return true;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zkinematics/zkinematics.h"
#include <math.h>
#include <stdint.h>

static const zk_rotation identity = {{{1,0,0}, {0,1,0}, {0,0,1}}};

static zk_vec add(zk_vec a, zk_vec b)
{
    return (zk_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zk_vec scale(zk_vec v, double s)
{
    return (zk_vec){v.x*s, v.y*s, v.z*s};
}

static zk_vec cross(zk_vec a, zk_vec b)
{
    return (zk_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static zk_vec apply(zk_rotation r, zk_vec v)
{
    return add(add(scale(r.column[0], v.x), scale(r.column[1], v.y)),
               scale(r.column[2], v.z));
}

static zk_vec point(zk_frame f, zk_vec v)
{
    return add(f.origin, apply(f.rotation, v));
}

static bool valid(zk_vec v)
{
    return fabs(v.x) <= 1e12 && fabs(v.y) <= 1e12 && fabs(v.z) <= 1e12;
}

static bool angle_ok(zk_angle a)
{
    return a.min >= -1e12 && a.max <= 1e12 && a.min <= a.q && a.q <= a.max
        && a.min <= a.rest && a.rest <= a.max;
}

static bool joint_ok(const zk_joint *j, int i)
{
    if (j->parent < -1 || j->parent >= i || (i && j->parent < 0)) return false;
    if (j->dof != 1 && j->dof != 3) return false;
    if (!valid(j->offset) || !valid(j->centroid) || !valid(j->axis)) return false;
    return j->mass >= 0 && j->mass <= 1e12;
}

typedef struct {
    zk_pose pose;
    int first[ZK_JOINTS];
    zk_vec axes[ZK_DOF], center[ZK_JOINTS];
    double mass;
} chain;

static bool turn(chain *c, zk_frame *f, zk_vec axis, zk_angle a)
{
    double norm = hypot(hypot(axis.x, axis.y), axis.z);
    if (!(norm > 1e-12) || !angle_ok(a)) return false;
    axis = scale(axis, 1/norm);
    c->axes[c->pose.dof++] = apply(f->rotation, axis);
    zk_rotation old = f->rotation;
    for (int k = 0; k < 3; ++k) {
        zk_vec v = identity.column[k], w = cross(axis, v);
        zk_vec rotated = add(add(v, scale(w, sin(a.q))),
                             scale(cross(axis, w), 1-cos(a.q)));
        f->rotation.column[k] = apply(old, rotated);
    }
    return true;
}

static bool evaluate(const zk_body *b, chain *c)
{
    if (b->count < 1 || b->count > ZK_JOINTS) return false;
    for (int i = 0; i < b->count; ++i) {
        const zk_joint *j = &b->joint[i];
        if (!joint_ok(j, i)) return false;
        zk_frame f = i ? c->pose.frame[j->parent] : (zk_frame){.rotation=identity};
        f.origin = point(f, j->offset);
        c->first[i] = c->pose.dof;
        for (int k = 0; k < j->dof; ++k) {
            zk_vec axis = j->dof == 1 ? j->axis : identity.column[k];
            if (!turn(c, &f, axis, j->angle[k])) return false;
        }
        c->pose.frame[i] = f;
        c->center[i] = point(f, j->centroid);
        c->mass += j->mass;
    }
    if (c->mass < 1e-12) return false;
    for (int i = 0; i < b->count; ++i)
        c->pose.com = add(c->pose.com, scale(c->center[i], b->joint[i].mass/c->mass));
    return true;
}

static bool separate(const zk_body *b, const void *out, uintptr_t size)
{
    uintptr_t x = (uintptr_t)b, y = (uintptr_t)out;
    return b && out && (x <= y ? y-x >= sizeof *b : x-y >= size);
}

bool zk_forward(const zk_body *b, zk_pose *out)
{
    chain c = {};
    if (!separate(b, out, sizeof *out) || !evaluate(b, &c)) return false;
    *out = c.pose;
    return true;
}

static void accumulate(const zk_body *b, const chain *c, int i, zk_vec p,
                       double weight, zk_jacobian *out, bool angular)
{
    for (; i >= 0; i = b->joint[i].parent) {
        zk_vec arm = add(p, scale(c->pose.frame[i].origin, -1));
        for (int k = 0; k < b->joint[i].dof; ++k) {
            int n = c->first[i]+k;
            zk_vec v = cross(c->axes[n], arm);
            out->linear[n] = add(out->linear[n], scale(v, weight));
            if (angular) out->angular[n] = c->axes[n];
        }
    }
}

bool zk_measure(const zk_body *b, int joint, zk_vec local, zk_jacobian *out)
{
    chain c = {};
    if (!separate(b, out, sizeof *out) || !valid(local) || !evaluate(b, &c))
        return false;
    if (joint < ZK_COM || joint >= b->count) return false;
    *out = (zk_jacobian){.dof=c.pose.dof};
    if (joint == ZK_COM) {
        out->point = c.pose.com;
        for (int i = 0; i < b->count; ++i)
            accumulate(b, &c, i, c.center[i], b->joint[i].mass/c.mass, out, false);
    } else {
        out->point = point(c.pose.frame[joint], local);
        accumulate(b, &c, joint, out->point, 1, out, true);
    }
    return true;
}

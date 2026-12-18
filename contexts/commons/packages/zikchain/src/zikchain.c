/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

static const zik_vec forward = {0,0,1};
static const zik_vec lateral = {0,1,0};

static bool valid_limit(const zik_node *b)
{
    if (b->kind == ZIK_FREE) return true;
    if (!(b->low >= -ZIK_PI && b->low <= b->high && b->high <= ZIK_PI))
        return false;
    if (b->kind == ZIK_HINGE) return true;
    return b->kind == ZIK_CONE && b->swing >= 0 && b->swing <= ZIK_PI &&
           fabs(b->twist) <= ZIK_PI;
}

static bool valid_root(const zik_node *root)
{
    return bounded(root->position) && !root->driven && root->parent == 0 &&
           root->kind == ZIK_FREE;
}

static bool inspect(zik_node *a, size_t n, bool *straight)
{
    if (!valid_root(a)) return false;
    size_t goals = 0;
    double reach = 0;
    bool chain = true;
    for (size_t i = 1; i < n; ++i) {
        zik_node *b = a+i;
        if (b->parent >= i || !bounded(b->position) || !valid_limit(b)) return false;
        if (b->driven) {
            if (!bounded(b->target)) return false;
            ++goals;
        }
        chain &= b->parent == i-1 && b->kind == ZIK_FREE;
        b->length = norm(sub(b->position,a[b->parent].position));
        if (b->length < 1e-12) return false;
        reach += b->length;
    }
    *straight = chain && goals == 1 && a[n-1].driven &&
                norm(sub(a[n-1].target,a->position)) >= reach;
    return goals > 0;
}

static zik_quat local_frame(const zik_node *b, zik_vec d)
{
    if (b->kind == ZIK_HINGE) {
        double angle = atan2(d.x,d.z);
        if (angle < b->low || angle > b->high)
            angle = cos(angle-b->low) > cos(angle-b->high) ? b->low : b->high;
        return turn(lateral,angle);
    }
    zik_vec axis = cross(forward,d);
    double angle = atan2(norm(axis),d.z);
    double twist = 0;
    if (b->kind == ZIK_CONE) {
        angle = fmin(angle,b->swing);
        twist = clamp(b->twist,b->low,b->high);
    }
    return product(turn(unit(axis,lateral),angle),turn(forward,twist));
}

static void backward(zik_node *a, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        a[i].votes = a[i].driven;
        a[i].sum = a[i].driven ? a[i].target : (zik_vec){0};
    }
    for (size_t i = n-1; i; --i) {
        zik_node *b = a+i, *p = a+b->parent;
        if (!b->votes) continue;
        zik_vec old = b->position;
        b->position = scale(b->sum,1.0/b->votes);
        zik_vec dir = unit(sub(p->position,b->position),unit(sub(p->position,old),forward));
        zik_vec proposal = add(b->position,scale(dir,b->length));
        p->sum = add(p->sum,proposal);
        ++p->votes;
    }
}

static double outward(zik_node *a, size_t n, bool straight)
{
    double error = 0;
    for (size_t i = 1; i < n; ++i) {
        zik_node *b = a+i, *p = a+b->parent;
        zik_vec goal = straight ? a[n-1].target : b->position;
        zik_vec d = unit(sub(goal,p->position),forward);
        b->frame = product(p->frame,local_frame(b,rotate(inverse(p->frame),d)));
        b->position = add(p->position,scale(rotate(b->frame,forward),b->length));
        if (b->driven) error = fmax(error,norm(sub(b->position,b->target)));
    }
    return error;
}

/* Break a collinear fixed point with a transverse bend. */
static void bend(zik_node *a, size_t n)
{
    for (size_t i = n-1; i; --i) {
        zik_node *b = a+i;
        if (!b->parent) continue;
        zik_node *p = a+b->parent;
        zik_vec d = sub(b->position,p->position);
        zik_vec side = unit(cross(d,lateral),(zik_vec){1,0,0});
        p->position = add(p->position,scale(side,0.1*b->length));
    }
}

static void remember(zik_node *a, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        a[i].best = a[i].position;
        a[i].saved = a[i].frame;
    }
}

static uint64_t restore(zik_node *a, size_t n)
{
    uint64_t h = ZIK_OFFSET;
    for (size_t i = 0; i < n; ++i) {
        a[i].position = a[i].best;
        a[i].frame = a[i].saved;
        h = mix_vec(h,a[i].position);
        h = mix_vec(mix(h,a[i].frame.w),a[i].frame.v);
    }
    return h;
}

bool zik_fabrik(zik_node *a, size_t n, size_t cap,
                unsigned steps, double tol, zik_result *out)
{
    bool straight;
    if (!valid_array(a,n,cap,sizeof *a,steps,tol,out) || !inspect(a,n,&straight))
        return false;
    a->frame = (zik_quat){.w=1};
    double best = outward(a,n,false), last = INFINITY;
    remember(a,n);
    unsigned done = 0;
    while (done < steps && best > tol) {
        ++done;
        if (!straight) backward(a,n);
        double error = outward(a,n,straight);
        if (error < best) {
            best = error;
            remember(a,n);
        }
        if (straight) break;
        if (error == last && error > tol) bend(a,n);
        last = error;
    }
    *out = (zik_result){best,restore(a,n),done};
    return true;
}

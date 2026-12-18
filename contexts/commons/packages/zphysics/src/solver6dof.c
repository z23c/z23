/* SPDX-License-Identifier: Apache-2.0 */
#include "internal6.h"

typedef struct {
    Body6 *body;
    const double (*inv)[3];
    double arm[3];
} End;

static End endpoint(World *w, uint32_t i, const Point *p)
{
    End e = {.body=&w->bodies[i], .inv=w->nodes[i].inv};
    for (int k = 0; k < 3; ++k)
        e.arm[k] = p->point[k]-e.body->pos[k];
    return e;
}

static double speed(End e, const double axis[3])
{
    if (fixed(e.body))
        return 0;
    double v[3];
    cross(e.body->omega,e.arm,v);
    return inner(e.body->vel,axis)+inner(v,axis);
}

static double response(End e, const double axis[3])
{
    if (fixed(e.body))
        return 0;
    double t[3], sum = e.body->inv_mass;
    cross(e.arm,axis,t);
    for (int k = 0; k < 3; ++k)
        sum += t[k]*inner(e.inv[k],t);
    return sum;
}

static void push(End e, const double j[3], double sign)
{
    if (fixed(e.body))
        return;
    double t[3];
    cross(e.arm,j,t);
    for (int k = 0; k < 3; ++k) {
        e.body->vel[k] += sign*j[k]*e.body->inv_mass;
        e.body->omega[k] += sign*inner(e.inv[k],t);
    }
}

static void apply(End a, End b, const Patch *m, double n, double u, double v)
{
    double j[3];
    for (int k = 0; k < 3; ++k)
        j[k] = n*m->basis[0][k]+u*m->basis[1][k]+v*m->basis[2][k];
    push(a,j,-1);
    push(b,j,1);
}

static void prepare(End a, End b, Patch *m, Point *p, double bias)
{
    for (int k = 0; k < 3; ++k) {
        const double *dir = m->basis[k];
        p->mass[k] = 1/(response(a,dir)+response(b,dir));
    }
    double vn = speed(b,m->basis[0])-speed(a,m->basis[0]);
    double bounce = fmin(a.body->restitution,b.body->restitution);
    p->target = fmax(bias,-bounce*vn);
}

static void solve(End a, End b, Patch *m, Point *p)
{
    const double (*dir)[3] = m->basis;
    double vn = speed(b,dir[0])-speed(a,dir[0]);
    double n = fmax(0,p->jn+(p->target-vn)*p->mass[0]);
    apply(a,b,m,n-p->jn,0,0);
    double u = p->jt1-(speed(b,dir[1])-speed(a,dir[1]))*p->mass[1];
    double v = p->jt2-(speed(b,dir[2])-speed(a,dir[2]))*p->mass[2];
    double limit = n*sqrt(a.body->friction*b.body->friction);
    double length = sqrt(u*u+v*v);
    if (length > limit) {
        u *= limit/length;
        v *= limit/length;
    }
    apply(a,b,m,0,u-p->jt1,v-p->jt2);
    p->jn = n;
    p->jt1 = u;
    p->jt2 = v;
}

static bool active(const Body6 *b)
{
    return !fixed(b) && !b->sleeping;
}

enum Phase { PREPARE, WARM, SOLVE };

/* Reuse the lookup links after contact matching. */
static size_t active_list(World *w)
{
    size_t head = 0;
    for (size_t i = w->cache.count; i; --i) {
        Patch *m = &w->cache.current[i-1];
        if (active(&w->bodies[m->pair.a]) || active(&w->bodies[m->pair.b])) {
            m->next = head;
            head = i;
        }
    }
    return head;
}

static void pass(World *w, zphysics_settings s, enum Phase phase, size_t head)
{
    while (head) {
        Patch *m = &w->cache.current[head-1];
        head = m->next;
        double bias = s.baumgarte*fmax(0,m->depth-w->slop)/s.dt;
        for (unsigned k = 0; k < m->count; ++k) {
            Point *p = &m->points[k];
            End a = endpoint(w,m->pair.a,p), b = endpoint(w,m->pair.b,p);
            if (phase == PREPARE)
                prepare(a,b,m,p,bias);
            else if (phase == WARM)
                apply(a,b,m,p->jn,p->jt1,p->jt2);
            else
                solve(a,b,m,p);
        }
    }
}

static void accelerate(World *w, zphysics_settings s)
{
    double g[] = {s.gravity.x,s.gravity.y,s.gravity.z};
    double drag = 1/(1+s.dt*s.damping);
    for (size_t i = 0; i < w->count; ++i) {
        Body6 *b = &w->bodies[i];
        if (!active(b))
            continue;
        zphys_body6_inverse_inertia(b,w->nodes[i].inv);
        for (int k = 0; k < 3; ++k) {
            b->vel[k] = (b->vel[k]+s.dt*g[k])*drag;
            b->omega[k] *= drag;
        }
    }
}

static bool storage(const World *w)
{
    if (w->count > w->broadphase.capacity || w->count > UINT32_MAX ||
        w->cache.count > w->cache.capacity)
        return false;
    if (w->count && (!w->nodes || !w->bodies || !w->broadphase.bounds))
        return false;
    return !w->cache.capacity || (w->cache.current && w->cache.scratch &&
                                 w->cache.current != w->cache.scratch);
}

bool zphys_step6(World *w, zphysics_settings s)
{
    if (!w || !storage(w) || !(s.dt > 0) || !s.iterations)
        return false;
    for (size_t i = 0; i < w->count; ++i)
        zp_bounds(&w->bodies[i],&w->broadphase.bounds[i]);
    if (!zphys_sweep(&w->broadphase,w->count) || w->broadphase.count > w->cache.capacity)
        return false;
    zp_contacts(w);
    zp_islands(w);
    accelerate(w,s);
    size_t head = active_list(w);
    if (head) {
        pass(w,s,PREPARE,head);
        pass(w,s,WARM,head);
        for (unsigned i = 0; i < s.iterations; ++i)
            pass(w,s,SOLVE,head);
    }
    zp_sleep(w,s.dt);
    for (size_t i = 0; i < w->count; ++i) {
        zphys_body6_integrate(&w->bodies[i],s.dt);
        zp_bounds(&w->bodies[i],&w->broadphase.bounds[i]);
    }
    return true;
}
